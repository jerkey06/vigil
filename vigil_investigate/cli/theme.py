"""Sistema visual de la terminal (H6-20): colores, iconos y estados, en un solo sitio.

El resto de la CLI nombra estilos por lo que significan (ok, warn, error, muted, accent) y no
por su color. Temas: oscuro, claro y sin color; con NO_COLOR nunca hay color. Donde la terminal
no puede dibujar los símbolos (consola clásica de Windows, codificaciones que no son UTF) se
sustituyen al pintar por ASCII del mismo ancho, así que las tablas no se descuadran.
"""

import os
import sys
from collections.abc import Iterable
from typing import Any

from rich.console import Console
from rich.segment import Segment
from rich.theme import Theme

BULLET, OK, FAIL, WARN, ARROW = "●", "✓", "✗", "⚠", "→"
# Todo símbolo que imprime la CLI, también desde las traducciones: un carácter por otro.
_ASCII = str.maketrans(
    {BULLET: "*", OK: "+", FAIL: "x", WARN: "!", ARROW: ">", "—": "-", "–": "-", "…": ".",
     "·": "-", "×": "x", "↵": "/", "‹": "<", "›": ">"}
)  # fmt: skip

_DARK = {"ok": "green", "warn": "yellow", "error": "red", "muted": "dim", "accent": "bold cyan"}
# En fondo claro el amarillo y el verde de la paleta básica no se leen.
_LIGHT = {
    "ok": "dark_green",
    "warn": "dark_orange3",
    "error": "red3",
    "muted": "grey37",
    "accent": "bold blue",
}
_PLAIN = {"ok": "none", "warn": "bold", "error": "bold", "muted": "dim", "accent": "bold"}
THEMES = {"dark": _DARK, "light": _LIGHT, "plain": _PLAIN}

# Estado de una herramienta o de una comprobación → estilo.
STATUS = {"ok": "ok", "aviso": "warn", "fallo": "error"}


def resolve(name: str | None) -> str:
    """El tema que se usa: dark, light o plain. name es ui.theme; sin valor cuenta como auto."""
    if os.environ.get("NO_COLOR"):
        return "plain"
    if name in THEMES:
        return name
    # auto: algunas terminales publican "letra;fondo"; 7 y 15 son fondos claros.
    background = os.environ.get("COLORFGBG", "").rpartition(";")[2]
    return "light" if background in ("7", "15") else "dark"


class VigilConsole(Console):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(theme=Theme(_DARK), **kwargs)
        self._themed = False

    def apply(self, name: str | None) -> None:
        chosen = resolve(name)
        if self._themed:
            self.pop_theme()
        self.push_theme(Theme(THEMES[chosen]))
        self._themed = True
        self.no_color = chosen == "plain"

    @property
    def unicode(self) -> bool:
        if not self.encoding.lower().startswith("utf") or self.legacy_windows:
            return False
        # La consola clásica de Windows no trae todos los glifos; Windows Terminal y los
        # editores se anuncian.
        classic = sys.platform == "win32" and self.is_terminal
        return not classic or any(os.environ.get(v) for v in ("WT_SESSION", "TERM_PROGRAM"))

    @property
    def spinner(self) -> str:
        return "dots" if self.unicode else "line"

    def render(self, renderable: Any, options: Any = None) -> Iterable[Segment]:
        segments = super().render(renderable, options)
        if self.unicode:
            return segments
        return (Segment(s.text.translate(_ASCII), s.style, s.control) for s in segments)
