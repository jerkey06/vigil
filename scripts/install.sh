#!/bin/sh
# Instalador de VIGIL para Linux y macOS. Se publica en cada release de GitHub:
#   curl -fsSL https://github.com/jerkey06/vigil/releases/latest/download/install.sh | sh
#
# VIGIL_INSTALL_UV=1   instala uv sin preguntar (necesario sin terminal, p. ej. en CI)
# VIGIL_DOWNLOAD_URL   carpeta alternativa con los archivos del release (https:// o file://)
set -eu

VERSION="@VERSION@" # lo sustituye scripts/build_release.sh
UV_VERSION="0.13.17"

say() { printf '%s\n' "$*"; }
fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

fetch() { curl -fsSL --proto '=https,file' --retry 3 -o "$2" "$1" || fail "could not download $1"; }

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    else
        fail "sha256sum or shasum is required to verify the download"
    fi
}

find_uv() {
    if command -v uv 2>/dev/null; then return; fi
    # Recién instalado, uv todavía no está en el PATH de esta sesión.
    for dir in "${UV_INSTALL_DIR:-}" "${XDG_BIN_HOME:-}" "${XDG_DATA_HOME:+$XDG_DATA_HOME/../bin}" \
        "$HOME/.local/bin"; do
        if [ -n "$dir" ] && [ -x "$dir/uv" ]; then
            printf '%s\n' "$dir/uv"
            return
        fi
    done
}

confirm_uv() {
    [ "${VIGIL_INSTALL_UV:-}" != 1 ] || return 0
    # Con `curl | sh` la entrada estándar es el propio script: se pregunta en la terminal.
    if ! (: </dev/tty) 2>/dev/null; then
        fail "uv is required. Install it (https://docs.astral.sh/uv/) or set VIGIL_INSTALL_UV=1"
    fi
    printf 'VIGIL needs uv (https://docs.astral.sh/uv/), which is not installed. Install it? [y/N] ' >/dev/tty
    read -r answer </dev/tty || answer=""
    case "$answer" in
    [yY] | [yY][eE][sS] | [sS] | [sS][iI]) ;;
    *) fail "uv is required; nothing was installed" ;;
    esac
}

# Todo va dentro de main: si la descarga del script se corta, no se ejecuta a medias.
main() {
    case "$(uname -s)" in
    Linux | Darwin) ;;
    *) fail "unsupported system; on Windows, use install.ps1 from PowerShell" ;;
    esac
    command -v curl >/dev/null 2>&1 || fail "curl is required"

    base="${VIGIL_DOWNLOAD_URL:-https://github.com/jerkey06/vigil/releases/download/v$VERSION}"
    wheel="vigil_investigate-$VERSION-py3-none-any.whl"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM

    say "Downloading VIGIL $VERSION..."
    fetch "$base/$wheel" "$tmp/$wheel"
    fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
    expected="$(awk -v f="$wheel" '$2 == f { print $1 }' "$tmp/SHA256SUMS")"
    [ -n "$expected" ] || fail "SHA256SUMS has no entry for $wheel"
    actual="$(sha256 "$tmp/$wheel")"
    [ "$actual" = "$expected" ] || fail "SHA-256 mismatch for $wheel; nothing was installed"

    uv="$(find_uv)"
    if [ -z "$uv" ]; then
        confirm_uv
        fetch "https://astral.sh/uv/$UV_VERSION/install.sh" "$tmp/uv-install.sh"
        sh "$tmp/uv-install.sh" || fail "could not install uv"
        uv="$(find_uv)"
        [ -n "$uv" ] || fail "uv was installed but not found; open a new terminal and try again"
    fi

    # uv descarga Python 3.12 si no está. Sin --force: no pisa un `vigil` ajeno a uv.
    "$uv" tool install --python 3.12 "$tmp/$wheel" || fail "could not install VIGIL"

    bin="$("$uv" tool dir --bin)"
    "$bin/vigil" --version || fail "VIGIL was installed but does not start"
    case ":$PATH:" in
    *":$bin:"*) ;;
    *) say "" "$bin is not in your PATH. Run '$uv tool update-shell' and open a new terminal." ;;
    esac
    say "Next step: run 'vigil init' (the managed database needs Docker)."
}

main "$@"
