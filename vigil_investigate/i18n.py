"""Idioma de la interfaz (H6-10): español por defecto e inglés.

Los textos se escriben en español en el código y pasan por tr(). La clave del catálogo es el
propio texto, con marcadores {nombre} para lo variable, así que lo que falte en el catálogo
sale en español en lugar de romperse. Los informes tienen su propio idioma (--language).
"""

import json
from functools import cache
from pathlib import Path

LANGUAGES = ("es", "en")
DEFAULT = "es"

_current = DEFAULT


def set_language(language: str | None) -> None:
    global _current
    _current = language if language in LANGUAGES else DEFAULT


def language() -> str:
    return _current


@cache
def catalog(language: str) -> dict[str, str]:
    if language == DEFAULT:
        return {}
    path = Path(__file__).parent / "locales" / f"{language}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def N_(text: str) -> str:
    """Marca un texto para el catálogo sin traducirlo aún (tablas que se cargan al importar)."""
    return text


def tr(text: str, /, **values: object) -> str:
    """El texto en el idioma actual, con los marcadores {nombre} rellenos."""
    template = catalog(_current).get(text, text)
    return template.format(**values) if values else template
