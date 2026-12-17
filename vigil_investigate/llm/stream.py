"""Respuestas en streaming de una API de chat completions (H6-16).

open_stream lee en otro hilo para que Ctrl-C corte también mientras no llega nada. collect junta
los fragmentos (SSE) en el mismo objeto que devuelve la API sin streaming.
"""

import json
import queue
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from typing import Any

from vigil_investigate.llm.base import LLMError

# (url, cabeceras, cuerpo, timeout) -> (estado HTTP, líneas). Inyectable para las pruebas.
OpenStream = Callable[[str, dict[str, str], bytes, float], tuple[int, Iterator[bytes]]]
# Recibe todo el texto recibido hasta el momento, no solo lo nuevo.
OnText = Callable[[str], None]
_POLL_S = 0.1


def open_stream(
    opener: Callable[..., Any], url: str, headers: dict[str, str], body: bytes, timeout: float
) -> tuple[int, Iterator[bytes]]:
    items: queue.Queue[tuple[str, Any]] = queue.Queue()
    stop = threading.Event()

    def read() -> None:
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            try:
                response = opener(request, timeout=timeout)
            except urllib.error.HTTPError as e:
                response = e
            with response:
                items.put(("status", response.status))
                for line in response:
                    if stop.is_set():
                        return  # al cerrar la conexión, el proveedor deja de generar
                    items.put(("line", line))
            items.put(("end", None))
        except Exception as e:  # noqa: BLE001 — cualquier fallo de red llega al hilo que espera
            items.put(("error", getattr(e, "reason", None) or e))

    def take() -> tuple[str, Any]:
        while True:
            try:
                kind, value = items.get(timeout=_POLL_S)
            except queue.Empty:
                continue
            if kind == "error":
                host = urllib.parse.urlsplit(url).hostname
                raise LLMError(f"se perdió la conexión con {host}: {value}")
            return kind, value

    threading.Thread(target=read, name="vigil-llm", daemon=True).start()

    def lines() -> Iterator[bytes]:
        try:
            while True:
                kind, value = take()
                if kind == "end":
                    return
                yield value
        finally:
            stop.set()

    try:
        return take()[1], lines()
    except BaseException:
        stop.set()
        raise


def collect(lines: Iterator[bytes], on_text: OnText) -> bytes:
    """El cuerpo equivalente sin streaming. Si el servidor no usó SSE, el que mandó tal cual."""
    plain: list[bytes] = []
    out: dict[str, Any] = {}
    text, finish, done = "", None, False
    calls: list[dict[str, Any]] = []
    by_index: dict[int, dict[str, Any]] = {}
    events = False
    for line in lines:
        if not events and not line.startswith((b"data:", b":", b"event:", b"id:", b"retry:")):
            plain.append(line)
            continue
        events = True
        if not line.startswith(b"data:"):
            continue  # comentarios para mantener viva la conexión
        data = line.removeprefix(b"data:").strip()
        if data == b"[DONE]":
            done = True
            break
        try:
            chunk = json.loads(data)
        except ValueError:
            raise LLMError("la respuesta en streaming no es JSON") from None
        if not isinstance(chunk, dict):
            raise LLMError("la respuesta en streaming tiene un formato inesperado")
        out |= {k: chunk[k] for k in ("model", "provider", "usage", "error") if chunk.get(k)}
        for choice in (chunk.get("choices") or [])[:1]:
            if choice.get("error"):
                out["error"] = choice["error"]
            delta = choice.get("delta") or {}
            finish = choice.get("finish_reason") or finish
            if delta.get("content"):
                text += delta["content"]
                on_text(text)
            for part in delta.get("tool_calls") or []:
                _add_call(calls, by_index, part)
        if "error" in out:
            break
    if not events:
        return b"".join(plain)
    if "error" not in out and not done and finish is None:
        raise LLMError("la respuesta se cortó antes de terminar")
    message = {"content": text or None, "tool_calls": calls}
    return json.dumps(out | {"choices": [{"message": message, "finish_reason": finish}]}).encode()


def _add_call(
    calls: list[dict[str, Any]], by_index: dict[int, dict[str, Any]], part: dict[str, Any]
) -> None:
    index = part.get("index") or 0
    call = by_index.get(index)
    # Algún servidor local manda varias llamadas con el mismo índice y distinto id.
    if call is None or (part.get("id") and part["id"] != call["id"]):
        call = {
            "id": part.get("id") or f"call-{len(calls)}",
            "function": {"name": "", "arguments": ""},
        }
        by_index[index] = call
        calls.append(call)
    function = part.get("function") or {}
    call["function"]["name"] += function.get("name") or ""
    arguments = function.get("arguments") or ""
    if not isinstance(arguments, str):
        arguments = json.dumps(arguments)
    call["function"]["arguments"] += arguments
