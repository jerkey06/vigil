"""Interrupción segura con Ctrl-C (H6-16).

Dentro de held(), Ctrl-C solo corta donde allowed() lo admite: mientras responde el modelo o
trabaja una herramienta. En el resto (confirmar la transacción, escribir el ledger, deshacer) se
guarda y salta en el siguiente allowed(). Así una acción queda entera y registrada, o no queda.

Solo actúa en el hilo principal, que es donde Python entrega las señales; fuera de held(), Ctrl-C
hace lo de siempre.
"""

import signal
import threading
from collections.abc import Iterator
from contextlib import contextmanager

FORCE = 3  # tantas pulsaciones sin efecto salen de todos modos: algo se quedó colgado

_active = False
_open = False  # dentro de allowed()
_pending = 0


def _on_signal(signum: int, frame: object) -> None:
    global _open, _pending
    _pending += 1
    if _open or _pending >= FORCE:
        # Se cierra aquí mismo: una segunda pulsación no puede cortar la limpieza de la primera.
        _open, _pending = False, 0
        raise KeyboardInterrupt


@contextmanager
def held() -> Iterator[None]:
    global _active, _open, _pending
    if _active or threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.getsignal(signal.SIGINT)
    _active, _open, _pending = True, False, 0
    signal.signal(signal.SIGINT, _on_signal)
    try:
        yield
    finally:
        # Una pulsación que llegó cuando ya no quedaba nada que cortar se descarta.
        signal.signal(signal.SIGINT, previous or signal.default_int_handler)
        _active = False


@contextmanager
def allowed() -> Iterator[None]:
    global _open, _pending
    if not _active or threading.current_thread() is not threading.main_thread():
        yield
        return
    if _pending:
        _pending = 0
        raise KeyboardInterrupt
    _open = True
    try:
        yield
    finally:
        _open = False


def check() -> None:
    """Salta aquí si hay una pulsación guardada, antes de empezar algo que no hace falta."""
    with allowed():
        pass


def request() -> None:
    """Equivale a Ctrl-C, desde otro hilo (la tecla Esc)."""
    if hasattr(signal, "pthread_kill"):
        # Al hilo principal: así despierta también de una espera de red o de la base.
        signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
    else:
        signal.raise_signal(signal.SIGINT)
