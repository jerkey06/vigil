"""Lo que se ve mientras el agente trabaja (H6-16): el texto que va llegando, la herramienta en
curso y la tecla Esc para interrumpir.

El texto parcial es un borrador: al terminar se borra y se imprime la respuesta definitiva, que
VIGIL pudo pedir corregir. Sin terminal no se muestra nada de esto.
"""

import os
import select
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, Self

from rich.console import Console, Group
from rich.live import Live
from rich.spinner import Spinner
from rich.text import Text

from vigil_investigate import interrupts
from vigil_investigate.i18n import tr

try:
    import termios
    import tty
except ImportError:  # Windows
    termios = tty = None  # type: ignore[assignment]

_ESC = b"\x1b"
_POLL_S = 0.1


class EscKey:
    """Avisa cuando se pulsa Esc a solas. Las flechas y otras teclas empiezan también por Esc,
    pero llegan en el mismo bloque. Lo tecleado mientras tanto se descarta: no puede contestar por
    adelantado a una petición de permiso."""

    def __init__(self, on_press: Callable[[], None]) -> None:
        self._on_press = on_press
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._saved: Any = None

    def start(self) -> None:
        if self._thread or not sys.stdin.isatty():
            return
        self._stop.clear()
        if termios is not None:
            fd = sys.stdin.fileno()
            self._saved = termios.tcgetattr(fd)
            tty.setcbreak(fd)  # Ctrl-C sigue siendo una señal
            target, args = self._watch, (fd,)
        else:
            target, args = self._watch_windows, ()
        self._thread = threading.Thread(target=target, args=args, name="vigil-esc", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread is None:
            return
        self._stop.set()
        self._thread.join()
        self._thread = None
        if termios is not None:
            # TCSAFLUSH descarta también lo que quedara sin leer.
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSAFLUSH, self._saved)

    def _watch(self, fd: int) -> None:
        while not self._stop.is_set():
            if select.select([fd], [], [], _POLL_S)[0]:
                data = os.read(fd, 1024)
                if not data:
                    return
                if data == _ESC:
                    self._on_press()

    def _watch_windows(self) -> None:
        import msvcrt

        while not self._stop.wait(_POLL_S):
            while msvcrt.kbhit():
                if msvcrt.getwch() == "\x1b":
                    self._on_press()


class Activity:
    def __init__(self, console: Console, clean: Callable[[str], Text]) -> None:
        self._console = console
        self._clean = clean  # quita las secuencias de terminal del texto del modelo
        self._live: Live | None = None
        self._esc = EscKey(interrupts.request)
        self._label = ""
        self._text = ""

    def __enter__(self) -> Self:
        self.thinking()
        self._start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop()

    def _start(self) -> None:
        if not self._console.is_terminal:
            return
        self._esc.start()
        self._live = Live(
            get_renderable=self._render, console=self._console, transient=True, refresh_per_second=8
        )
        self._live.start()

    def _stop(self) -> None:
        try:
            if self._live is not None:
                self._live.stop()
        finally:
            self._live = None
            self._esc.stop()

    @contextmanager
    def paused(self) -> Iterator[None]:
        """Devuelve la terminal para hacer una pregunta."""
        self._stop()
        try:
            yield
        finally:
            self._start()

    def thinking(self) -> None:
        self._label, self._text = tr("Pensando…"), ""

    def tool(self, name: str) -> None:
        self._label, self._text = tr("{name} en curso…", name=name), ""

    def text(self, text: str) -> None:
        self._label, self._text = tr("Escribiendo…"), text

    def _render(self) -> Group:
        hint = tr("(Esc o Ctrl-C para interrumpir)")
        # El spinner se crea aquí, pero gira con el reloj de la consola.
        # Cualquier Console vale en las pruebas; la de la CLI sabe si puede dibujar los puntos.
        frames = getattr(self._console, "spinner", "dots")
        spinner = Spinner(frames, Text.assemble(self._clean(self._label), " ", (hint, "muted")))
        spinner.start_time = 0.0
        if not self._text:
            return Group(spinner)
        # Solo el final: lo que no cabe en pantalla no se podría borrar después.
        room = max(self._console.height - 4, 1)
        tail = self._clean(self._text[-room * self._console.width :])
        lines = tail.wrap(self._console, self._console.width)[-room:]
        return Group(*[Text(line.plain, style="muted") for line in lines], spinner)
