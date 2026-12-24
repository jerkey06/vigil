"""Temas y símbolos de la terminal (H6-20)."""

import io
import re
from pathlib import Path

import pytest
from rich.table import Table

from vigil_investigate.cli import theme

CLI = Path(theme.__file__).parent


def _console(encoding="utf-8", **kwargs):
    raw = io.BytesIO()
    out = io.TextIOWrapper(raw, encoding=encoding, newline="")
    console = theme.VigilConsole(file=out, force_terminal=True, width=60, **kwargs)

    def text():
        out.flush()
        return raw.getvalue().decode(encoding)

    return console, text


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for var in ("NO_COLOR", "COLORFGBG", "FORCE_COLOR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")


@pytest.mark.parametrize(
    ("name", "background", "expected"),
    [
        ("dark", "0;15", "dark"),
        ("light", "", "light"),
        ("plain", "", "plain"),
        ("auto", "", "dark"),
        (None, "0;15", "light"),
        ("auto", "15;0", "dark"),
    ],
)
def test_resolve(monkeypatch, name, background, expected):
    monkeypatch.setenv("COLORFGBG", background)
    assert theme.resolve(name) == expected


def test_no_color_wins_over_the_setting(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert theme.resolve("dark") == "plain"


def test_every_theme_defines_the_same_styles():
    assert len({frozenset(styles) for styles in theme.THEMES.values()}) == 1


@pytest.mark.parametrize(("name", "code"), [("dark", "[32m"), ("light", "[38;5;22m")])
def test_themes_change_the_colors(name, code):
    console, text = _console(color_system="256")
    console.apply("plain")
    console.apply(name)  # se puede cambiar en la misma sesión
    console.print("listo", style="ok")
    assert code in text()


def test_plain_has_no_color():
    console, text = _console(color_system="256")
    console.apply("plain")
    console.print("mal", style="error")
    console.print("[red]rojo[/red]")
    assert not re.search(r"\x1b\[[0-9;]*(3[0-7]|38;)", text())


def test_without_unicode_symbols_become_ascii():
    console, text = _console("latin-1", color_system=None)
    table = Table("a")
    table.add_row("● ✓ ✗ ⚠ → — … · ×")
    console.print(table)
    console.print("● x → ok")
    assert "* + x ! > - . - x" in text() and "* x > ok" in text()
    assert console.spinner == "line"


def test_unicode_terminals_keep_the_symbols():
    console, text = _console(color_system=None)
    console.print("● x → ok")
    assert "● x → ok" in text()


def test_colors_live_only_in_the_theme():
    colors = r"(red|green|yellow|blue|cyan|magenta|dim)"
    hardcoded = re.compile(rf'style="[^"]*\b{colors}\b|\[/?{colors}\]')
    for path in CLI.glob("*.py"):
        if path.name != "theme.py":
            assert not hardcoded.search(path.read_text(encoding="utf-8")), path.name
