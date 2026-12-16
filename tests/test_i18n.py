import ast
import json
import re
import string
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

import vigil_investigate
from vigil_investigate import i18n
from vigil_investigate.app import config
from vigil_investigate.cli.main import app

PACKAGE = Path(vigil_investigate.__file__).parent
EN = json.loads((PACKAGE / "locales" / "en.json").read_text(encoding="utf-8"))


def _out(res) -> str:
    # sin colores (en GitHub Actions Typer los fuerza) ni los bordes de la ayuda
    return " ".join(re.sub(r"\x1b\[[0-9;]*m", "", res.output).replace("│", " ").split())


def _texts() -> set[str]:
    """Todo lo que pasa por el catálogo: literales de tr() y N_(), y la ayuda de la CLI."""
    found = set()
    for path in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and getattr(node.func, "id", None) in ("tr", "N_")
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ):
                found.add(node.args[0].value)
    pending = [typer.main.get_command(app)]
    while pending:
        cmd = pending.pop()
        found |= {cmd.help, cmd.short_help, *(getattr(p, "help", None) for p in cmd.params)}
        pending.extend(getattr(cmd, "commands", {}).values())
    return found - {None, ""}


def _fields(text: str) -> set[str]:
    return {name for _, name, _, _ in string.Formatter().parse(text) if name is not None}


def test_the_english_catalog_matches_the_code():
    texts = _texts()
    assert sorted(texts - EN.keys()) == []  # sin traducir
    assert sorted(EN.keys() - texts) == []  # sobrantes


@pytest.mark.parametrize("key", sorted(EN))
def test_translations_keep_the_placeholders(key):
    assert EN[key].strip()
    assert _fields(EN[key]) == _fields(key)


def test_unknown_language_and_missing_text_fall_back_to_spanish():
    i18n.set_language("fr")
    assert i18n.language() == "es"
    i18n.set_language("en")
    assert i18n.tr("Caso {state}.", state="x") == "Case x."
    assert i18n.tr("texto que no está en el catálogo") == "texto que no está en el catálogo"


def test_help_follows_the_configured_language(cfg, monkeypatch):
    cfg.write_text('[general]\nlanguage = "en"\n', encoding="utf-8")
    res = CliRunner().invoke(app, ["--help"])
    assert res.exit_code == 0, res.output
    assert "Without a command it opens the interactive session." in _out(res)
    assert "Lists the cases, from newest to oldest." in _out(res)
    assert "Starting config.toml" in _out(CliRunner().invoke(app, ["init", "--help"]))
    cfg.write_text('[general]\nlanguage = "es"\n', encoding="utf-8")
    monkeypatch.setenv("VIGIL_LANGUAGE", "")  # el arranque anterior lo dejó en el entorno
    assert "Sin comando abre la sesión interactiva." in _out(CliRunner().invoke(app, ["--help"]))


def test_language_is_read_before_startup(cfg, monkeypatch):
    assert config.language() == ""
    cfg.write_text('[general]\nlanguage = "en"\n', encoding="utf-8")
    assert config.language() == "en"
    monkeypatch.setenv("VIGIL_LANGUAGE", "es")  # el entorno manda sobre el archivo
    assert config.language() == "es"
    cfg.write_text("[roto", encoding="utf-8")
    monkeypatch.setenv("VIGIL_LANGUAGE", "")
    assert config.language() == ""  # el arranque explicará el error


def test_messages_follow_the_configured_language(cfg, monkeypatch):
    monkeypatch.setenv("VIGIL_LANGUAGE", "en")
    res = CliRunner().invoke(app, ["demo"])
    assert res.exit_code == 2
    assert "Check the installation with vigil doctor." in _out(res)
    res = CliRunner().invoke(app, ["doctor", "--no-check"])
    assert "Configuration" in res.output
    assert "failures" in res.output
    assert "warn " in res.output  # las marcas de estado también


def test_config_set_switches_the_language_at_once(cfg):
    res = CliRunner().invoke(app, ["config", "set", "general.language", "en"])
    assert res.exit_code == 0, res.output
    assert "general.language saved to" in _out(res)
    res = CliRunner().invoke(app, ["config", "set", "limits.max_tokens", "mucho"])
    assert "must be an integer" in _out(res)
