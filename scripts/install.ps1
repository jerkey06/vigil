# Instalador de VIGIL para Windows. Se publica en cada release de GitHub:
#   irm https://github.com/jerkey06/vigil/releases/latest/download/install.ps1 | iex
#
# VIGIL_INSTALL_UV=1   instala uv sin preguntar (necesario sin terminal, p. ej. en CI)
# VIGIL_DOWNLOAD_URL   carpeta alternativa con los archivos del release (https:// o file:///)
#
# Solo ASCII: PowerShell 5.1 no lee como UTF-8 lo que descarga irm.

function Install-Vigil {
    # Con `irm | iex` un `exit` cierra la terminal del usuario: los errores van con throw.
    $ErrorActionPreference = 'Stop'
    $version = '@VERSION@' # lo sustituye scripts/build_release.sh
    $uvVersion = '0.13.17'

    function Find-Uv {
        $command = Get-Command uv -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($command) { return $command.Source }
        $dirs = @($env:UV_INSTALL_DIR, $env:XDG_BIN_HOME, "$env:USERPROFILE\.local\bin")
        foreach ($dir in $dirs) {
            if ($dir -and (Test-Path "$dir\uv.exe")) { return "$dir\uv.exe" }
        }
    }

    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $web = New-Object Net.WebClient
    $base = "https://github.com/jerkey06/vigil/releases/download/v$version"
    if ($env:VIGIL_DOWNLOAD_URL) { $base = $env:VIGIL_DOWNLOAD_URL }
    if ($base -notmatch '^(https|file)://') { throw 'VIGIL_DOWNLOAD_URL must be https:// or file://' }
    $wheel = "vigil_investigate-$version-py3-none-any.whl"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null

    try {
        Write-Host "Downloading VIGIL $version..."
        $web.DownloadFile("$base/$wheel", "$tmp\$wheel")
        $web.DownloadFile("$base/SHA256SUMS", "$tmp\SHA256SUMS")
        $expected = Get-Content "$tmp\SHA256SUMS" |
            ForEach-Object { , ($_ -split '\s+') } |
            Where-Object { $_[1] -eq $wheel } |
            ForEach-Object { $_[0] }
        if (-not $expected) { throw "SHA256SUMS has no entry for $wheel" }
        $actual = (Get-FileHash "$tmp\$wheel" -Algorithm SHA256).Hash
        if ($actual -ne $expected) { throw "SHA-256 mismatch for $wheel; nothing was installed" }

        $uv = Find-Uv
        if (-not $uv) {
            if ($env:VIGIL_INSTALL_UV -ne '1') {
                $answer = Read-Host 'VIGIL needs uv (https://docs.astral.sh/uv/), which is not installed. Install it? [y/N]'
                if ($answer -notmatch '^(y|yes|s|si)$') { throw 'uv is required; nothing was installed' }
            }
            $web.DownloadFile("https://astral.sh/uv/$uvVersion/install.ps1", "$tmp\uv-install.ps1")
            # Proceso aparte: el instalador de uv puede terminar con exit.
            $shell = (Get-Process -Id $PID).Path
            & $shell -NoProfile -ExecutionPolicy Bypass -File "$tmp\uv-install.ps1" | Out-Host
            if ($LASTEXITCODE -ne 0) { throw 'could not install uv' }
            $uv = Find-Uv
            if (-not $uv) { throw 'uv was installed but not found; open a new terminal and try again' }
        }

        # uv descarga Python 3.12 si falta. Sin --force: no pisa un `vigil` ajeno a uv.
        & $uv tool install --python 3.12 "$tmp\$wheel" | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'could not install VIGIL' }

        $bin = & $uv tool dir --bin
        & "$bin\vigil.exe" --version | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'VIGIL was installed but does not start' }
        if (($env:PATH -split ';') -notcontains $bin) {
            Write-Host "$bin is not in your PATH. Run '$uv tool update-shell' and open a new terminal."
        }
        Write-Host "Next step: run 'vigil init' (the managed database needs Docker)."
    }
    finally {
        $web.Dispose()
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}

Install-Vigil
