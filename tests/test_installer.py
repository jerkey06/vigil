"""install.sh con un uv falso: la instalación real en los tres sistemas la prueba release.yml."""

import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vigil_investigate import __version__
from vigil_investigate.cli.main import app

SCRIPTS = Path(__file__).parent.parent / "scripts"
WHEEL = "vigil_investigate-1.2.3-py3-none-any.whl"

posix = pytest.mark.skipif(sys.platform == "win32", reason="install.sh es para Linux y macOS")


@pytest.fixture
def release(tmp_path):
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / WHEEL).write_bytes(b"wheel")
    digest = hashlib.sha256(b"wheel").hexdigest()
    (dist / "SHA256SUMS").write_text(f"{digest}  {WHEEL}\n")
    script = (SCRIPTS / "install.sh").read_text(encoding="utf-8").replace("@VERSION@", "1.2.3")
    return dist, script


def _install(tmp_path, release, *, with_uv=True):
    dist, script = release
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    if with_uv:
        (bin_dir / "uv").write_text(
            f'#!/bin/sh\necho "$@" >> "{tmp_path}/uv.log"\n'
            f'case "$*" in "tool dir --bin") echo "{bin_dir}" ;; esac\n'
        )
        (bin_dir / "vigil").write_text('#!/bin/sh\necho "vigil 1.2.3"\n')
        for name in ("uv", "vigil"):
            (bin_dir / name).chmod(0o755)
    # PATH mínimo: un uv real de la máquina no debe entrar en la prueba.
    env = {
        "HOME": str(tmp_path),
        "PATH": os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"]),
        "VIGIL_DOWNLOAD_URL": f"file://{dist}",
    }
    return subprocess.run(
        ["sh"],
        input=script,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        start_new_session=True,  # sin terminal: no puede preguntar
    )


@posix
def test_installs_the_verified_wheel(tmp_path, release):
    res = _install(tmp_path, release)
    assert res.returncode == 0, res.stderr
    assert "vigil 1.2.3" in res.stdout
    assert re.search(rf"^tool install .*{WHEEL}$", (tmp_path / "uv.log").read_text(), re.MULTILINE)


@posix
@pytest.mark.parametrize(
    ("name", "content", "error"),
    [(WHEEL, "otro", "SHA-256 mismatch"), ("SHA256SUMS", f"abc  otro-{WHEEL}\n", "no entry")],
)
def test_does_not_install_an_unverified_wheel(tmp_path, release, name, content, error):
    (release[0] / name).write_text(content)
    res = _install(tmp_path, release)
    assert res.returncode == 1
    assert error in res.stderr
    assert not (tmp_path / "uv.log").exists()


@posix
def test_does_not_install_uv_without_permission(tmp_path, release):
    res = _install(tmp_path, release, with_uv=False)
    assert res.returncode == 1
    assert "VIGIL_INSTALL_UV=1" in res.stderr


def test_both_installers_pin_the_same_uv():
    sh = (SCRIPTS / "install.sh").read_text(encoding="utf-8")
    # PowerShell 5.1 no lee como UTF-8 lo que descarga irm: solo ASCII.
    ps1 = (SCRIPTS / "install.ps1").read_text(encoding="ascii")
    assert re.search(r'UV_VERSION="(.+)"', sh)[1] == re.search(r"uvVersion = '(.+)'", ps1)[1]


def test_version_works_with_a_broken_config(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    (tmp_path / "vigil").mkdir()
    (tmp_path / "vigil" / "config.toml").write_text("esto no es toml")
    res = CliRunner().invoke(app, ["--version"])
    assert res.exit_code == 0
    assert res.output.strip() == f"vigil {__version__}"
