# ruff: noqa: F811  (ws es un fixture importado)
"""Streaming e interrupción segura (H6-16): sin red y con datos sintéticos."""

import io
import json
import os
import re
import signal
import sys
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from rich.console import Console
from test_agent import INVESTIGATE, PATHS, Human, NoDb, Script, _text, ws  # noqa: F401
from test_cli import _session, _use

from vigil_investigate import interrupts
from vigil_investigate.app import agent as agent_app
from vigil_investigate.app import cases, trace
from vigil_investigate.app.agent import TOOLS, Agent
from vigil_investigate.app.verify import verify_case
from vigil_investigate.cli.activity import Activity, EscKey
from vigil_investigate.cli.main import _plain
from vigil_investigate.core.pseudonyms import Pseudonymizer
from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.evidence import ledger
from vigil_investigate.llm.base import LLMError, Message
from vigil_investigate.llm.local import LocalProvider
from vigil_investigate.llm.openrouter import OpenRouterProvider
from vigil_investigate.llm.stream import collect

HELLO = [Message(role="user", content="hola")]


def _sse(*chunks, done=True):
    lines = [b": OPENROUTER PROCESSING\n", b"\n"]
    for chunk in chunks:
        lines += [b"data: " + json.dumps(chunk).encode() + b"\n", b"\n"]
    return [*lines, b"data: [DONE]\n"] if done else lines


def _delta(finish=None, **delta):
    return {"model": "m", "choices": [{"delta": delta, "finish_reason": finish}]}


def _call(index, id=None, name=None, arguments=""):
    return {"index": index, "id": id, "function": {"name": name, "arguments": arguments}}


# --- Formato ---


def test_text_and_usage():
    seen, sent = [], {}

    def stream(url, headers, body, timeout):
        sent.update(json.loads(body))
        usage = {"usage": {"prompt_tokens": 7, "completion_tokens": 2, "cost": 0.000003}}
        return 200, iter(
            _sse(
                _delta(content="Ho"), _delta(content="la"), _delta("stop"), {"choices": []} | usage
            )
        )

    response = OpenRouterProvider("k", "m", stream=stream).stream(HELLO, [], seen.append)
    assert seen == ["Ho", "Hola"] and response.content == "Hola"
    assert response.usage.model_dump() == {"input_tokens": 7, "output_tokens": 2, "cost_micro": 3}
    assert sent["stream"] is True and "stream_options" not in sent

    LocalProvider("m", stream=stream).stream(HELLO, [], seen.append)
    assert sent["stream_options"] == {"include_usage": True}


def _parse(lines):
    provider = OpenRouterProvider("k", "m", stream=lambda *a: (200, iter(lines)))
    return provider.stream(HELLO, [], lambda text: None)


def test_tool_calls_arrive_in_pieces():
    response = _parse(
        _sse(
            _delta(tool_calls=[_call(0, "a", "open_case", '{"case')]),
            _delta(tool_calls=[_call(1, "b", "case_status")]),
            _delta("tool_calls", tool_calls=[_call(0, arguments='_id": "INC-1"}')]),
        )
    )
    assert [(c.id, c.name, c.arguments) for c in response.tool_calls] == [
        ("a", "open_case", {"case_id": "INC-1"}),
        ("b", "case_status", {}),
    ]
    # Servidores que repiten el índice.
    same = _parse(_sse(_delta("stop", tool_calls=[_call(0, "a", "x"), _call(0, "b", "y")])))
    assert [c.name for c in same.tool_calls] == ["x", "y"]


@pytest.mark.parametrize(
    ("lines", "error"),
    [
        (_sse(_delta(content="Ho"), done=False), "se cortó"),
        (_sse(_delta(content="Ho"), {"error": {"message": "sin cupo"}}), "sin cupo"),
        ([b"data: {roto\n"], "no es JSON"),
        ([b"data: 3\n"], "formato inesperado"),
        ([b"<html>\n"], "sin JSON"),
        ([b'{"error": {"message": "modelo desconocido"}}'], "modelo desconocido"),
    ],
)
def test_broken_streams_are_errors(lines, error):
    with pytest.raises(LLMError, match=error):
        _parse(lines)


def test_server_that_ignores_streaming():
    body = {"choices": [{"message": {"content": "hola"}, "finish_reason": "stop"}]}
    assert _parse(json.dumps(body, indent=1).encode().splitlines(True)).content == "hola"


def test_injected_post_never_opens_a_connection():
    body = json.dumps({"choices": [{"message": {"content": "x"}}]}).encode()
    provider = OpenRouterProvider("k", "m", post=lambda *a: (200, body))
    assert provider.stream(HELLO, [], lambda text: None).content == "x"


def test_partial_pseudonyms_are_never_shown():
    masker = Pseudonymizer({f"persona{n}": "user" for n in range(12)})
    masker.text(" ".join(f"persona{n}" for n in range(12)))
    full = "El usuario USER-12 entró en INC-1"
    shown = [masker.restore_partial(full[:n]) for n in range(len(full) + 1)]
    assert not any(re.search("USER|persona0", text) for text in shown)
    assert masker.restore_text(full) == "El usuario persona11 entró en INC-1"
    assert any("persona11" in text for text in shown)


# --- Servidor real en loopback ---


@pytest.fixture
def server():
    """Manda un fragmento y se queda esperando. closed se activa si el cliente cuelga."""
    closed, release = threading.Event(), threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            if self.path == "/mudo":
                release.wait(10)
                return
            self.send_response(200)
            self.end_headers()
            try:
                for n in range(500):
                    self.wfile.write(b"".join(_sse(_delta(content=f"{n} "), done=False)))
                    self.wfile.flush()
                    time.sleep(0.02)
            except OSError:
                closed.set()

        def log_message(self, *args):
            pass

    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    http.daemon_threads = True
    threading.Thread(target=http.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{http.server_port}", closed
    release.set()
    http.shutdown()
    http.server_close()


def _press_after(seconds):
    threading.Timer(seconds, interrupts.request).start()


def test_interrupting_the_model_keeps_the_draft_and_the_record(ws, conn, server):
    url, closed = server
    agent = Agent(ws, "ana", LocalProvider("m", url=f"{url}/v1"))
    case_id = agent.case_id = cases.open_case(conn, "ana").id
    seen = []
    _press_after(0.4)
    started = time.monotonic()
    reply = agent.ask("cuenta", on_text=seen.append)
    assert time.monotonic() - started < 3
    assert reply.interrupted and reply.text.startswith("0 1 2") and len(seen) > 2
    assert closed.wait(3)  # se cuelga: el proveedor deja de generar (y de cobrar)

    # Los datos salieron: la llamada queda en el ledger y el caso sigue íntegro.
    calls = [e.content for e in ledger.entries(conn, case_id) if e.entry_type == "llm_call"]
    assert [c["status"] for c in calls] == ["interrupted"]
    assert verify_case(conn, ws.store, case_id).ok

    # La conversación sigue, y el modelo sabe que se le cortó.
    agent._provider = Script("sigo")
    assert agent.ask("continúa").text == "sigo"
    assert "interrumpió esta respuesta" in _text(agent._provider.seen[0])


def test_interrupting_before_the_first_byte(server, monkeypatch):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "")
    _press_after(0.3)
    started = time.monotonic()
    agent = Agent(NoDb(), "ana", LocalProvider("m", url=f"{server[0]}/mudo"))
    reply = agent.ask("hola", on_text=lambda text: None)
    assert reply.interrupted and reply.text == "" and time.monotonic() - started < 3


# --- Herramientas ---


def _actions(conn, case_id):
    entries = ledger.entries(conn, case_id)
    return [
        (e.content["tool"], e.content["outcome"]) for e in entries if e.entry_type == "agent_action"
    ]


def _interrupt_in(monkeypatch, name, after):
    """La herramienta trabaja (o termina) y entonces llega Ctrl-C."""
    tool = TOOLS[name]

    def run(agent, conn, args):
        result = tool.run(agent, conn, args) if after else None
        signal.raise_signal(signal.SIGINT)
        return result

    monkeypatch.setitem(TOOLS, name, replace(tool, run=run))


@pytest.mark.parametrize("after", [False, True])
def test_interrupted_tool_leaves_nothing(ws, conn, tmp_path, monkeypatch, after):
    monkeypatch.chdir(tmp_path)
    agent = Agent(ws, "ana", Script([INVESTIGATE], "hecho ninguno"))
    case_id = agent.case_id = cases.open_case(conn, "ana").id
    total = len(cases.list_cases(conn))
    _interrupt_in(monkeypatch, "investigate_alert", after)
    seen = []
    reply = agent.ask(f"investiga {PATHS}", lambda n, e: seen.append((n, e)))
    assert reply.interrupted and seen == [
        ("investigate_alert", "interrumpida: no ha cambiado nada")
    ]
    assert agent.case_id == case_id and len(cases.list_cases(conn)) == total
    assert _actions(conn, case_id) == [("investigate_alert", "interrupted")]
    assert verify_case(conn, ws.store, case_id).ok

    # El historial es válido: cada llamada tiene su resultado.
    agent._provider = Script("sigo")
    agent.ask("sigue")
    sent = agent._provider.seen[0]
    asked = [c.id for m in sent for c in m.tool_calls]
    assert asked == [m.tool_call_id for m in sent if m.role == "tool"]


def test_interrupted_report_and_policy_are_undone(ws, conn, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    agent = Agent(ws, "ana", Script([INVESTIGATE], "Listo"))
    agent.ask(f"investiga {PATHS}")
    _interrupt_in(monkeypatch, "generate_report", after=True)
    agent._provider = Script([("generate_report", {"format": "json"})])
    assert agent.ask("genera el informe").interrupted
    assert list(tmp_path.glob("INC-*")) == []

    _interrupt_in(monkeypatch, "set_data_policy", after=True)
    agent._provider = Script([("set_data_policy", {"policy": "remote"})])
    assert agent.ask("política a remoto", confirm=Human(True)).interrupted
    assert cases.case_status(conn, agent.case_id).case.data_policy is DataPolicy.LOCAL
    assert agent._history_policy is DataPolicy.LOCAL


def test_the_commit_is_never_cut(ws, conn, monkeypatch):
    """Ctrl-C mientras se registra la acción: termina, queda entera y se para después."""
    record = trace.record_action

    def slow(*args, **kwargs):
        signal.raise_signal(signal.SIGINT)
        return record(*args, **kwargs)

    monkeypatch.setattr(trace, "record_action", slow)
    agent = Agent(ws, "ana", Script([("create_case", {})], "no se llega a pedir"))
    seen = []
    reply = agent.ask("crea un caso", lambda n, e: seen.append((n, e)))
    assert reply.interrupted and seen == [("create_case", None)]
    assert _actions(conn, agent.case_id) == [("create_case", "ok")]
    assert len(agent._provider.steps) == 1
    # La llamada siguiente no llegó a salir: no se registra como enviada.
    assert "llm_call" not in {e.entry_type for e in ledger.entries(conn, agent.case_id)}


def test_signals_while_held():
    before = signal.getsignal(signal.SIGINT)
    with interrupts.held():
        signal.raise_signal(signal.SIGINT)  # se guarda
        with pytest.raises(KeyboardInterrupt), interrupts.allowed():
            pytest.fail("no debía entrar")
        with pytest.raises(KeyboardInterrupt), interrupts.allowed():
            signal.raise_signal(signal.SIGINT)
        # Algo colgado: insistir sale de todos modos.
        signal.raise_signal(signal.SIGINT)
        signal.raise_signal(signal.SIGINT)
        with pytest.raises(KeyboardInterrupt):
            signal.raise_signal(signal.SIGINT)
        signal.raise_signal(signal.SIGINT)  # ya no hay nada que cortar: se descarta
    assert signal.getsignal(signal.SIGINT) is before


# --- Sesión ---


def test_session_without_a_terminal_only_shows_the_answer(ws, monkeypatch):
    class Streaming(Script):
        def stream(self, messages, tools, on_text):
            pytest.fail("sin terminal no hay borrador que enseñar")

    _use(monkeypatch, ws)
    script = Streaming("respuesta final")
    monkeypatch.setattr(agent_app, "provider_from_env", lambda: script)
    out = _session(["hola", "/salir"]).output
    assert "respuesta final" in out and "Pensando" not in out


def test_draft_shows_only_what_fits_and_is_clean():
    out = io.StringIO()
    console = Console(file=out, force_terminal=True, width=40, height=10)
    activity = Activity(console, _plain)
    activity.text("\n".join(f"línea {n}\x1b[2J\u202e" for n in range(50)))
    console.print(activity._render())
    text = out.getvalue()
    assert "línea 49" in text and "línea 40" not in text
    assert "\x1b[2J" not in text and "\u202e" not in text
    assert text.count("\n") <= 10


@pytest.mark.skipif(sys.platform == "win32", reason="usa una pseudoterminal")
def test_esc_key(monkeypatch):
    import pty
    import termios

    master, slave = pty.openpty()
    pressed = []
    with os.fdopen(slave, "r") as stdin:
        monkeypatch.setattr(sys, "stdin", stdin)
        before = termios.tcgetattr(slave)
        key = EscKey(lambda: pressed.append(1))
        key.start()
        for data in (b"\x1b[A", b"s\n", b"\x1b"):
            os.write(master, data)
            time.sleep(0.2)
        key.stop()
        assert pressed == [1]  # la flecha y las letras no cuentan
        assert termios.tcgetattr(slave) == before
    os.close(master)


def test_collect_ignores_other_events():
    body = json.loads(collect(iter([b"event: x\n", *_sse(_delta("stop", content="a"))]), print))
    assert body["choices"][0]["message"]["content"] == "a"
