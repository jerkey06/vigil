# ruff: noqa: F811  (ws es un fixture importado)
"""Política de datos en la conversación (H6-13): a dónde va cada mensaje. Datos sintéticos."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from test_agent import INVESTIGATE, PATHS, NoDb, Script, _text, ws  # noqa: F401
from test_cli import _session, _use

from vigil_investigate.app import agent as agent_app
from vigil_investigate.app import cases
from vigil_investigate.app.agent import Agent
from vigil_investigate.core.policy import PolicyViolation
from vigil_investigate.core.pseudonyms import Pseudonymizer
from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.llm.base import Message
from vigil_investigate.llm.local import LocalProvider
from vigil_investigate.llm.openrouter import OpenRouterProvider


def test_a_proxy_never_sees_what_goes_to_a_local_model(monkeypatch):
    """urllib manda por http_proxy también lo que va a loopback: el modelo local no sería local."""
    seen = {"modelo": 0, "proxy": 0}

    def serve(name):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                seen[name] += 1
                self.rfile.read(int(self.headers["Content-Length"]))
                body = json.dumps({"choices": [{"message": {"content": name}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    model, proxy = serve("modelo"), serve("proxy")
    try:
        for var in ("http_proxy", "HTTP_PROXY"):
            monkeypatch.setenv(var, f"http://127.0.0.1:{proxy.server_port}")
        for var in ("no_proxy", "NO_PROXY"):
            monkeypatch.setenv(var, "")
        url = f"http://127.0.0.1:{model.server_port}/v1/chat/completions"
        reply = LocalProvider("m", url=url).complete([Message(role="user", content="dato")])
    finally:
        for server in (model, proxy):
            server.shutdown()
            server.server_close()
    assert reply.content == "modelo" and seen == {"modelo": 1, "proxy": 0}


def test_known_names_after_a_json_escape_are_masked():
    masker = Pseudonymizer({"ana": "user", "srv01": "host"}, suffixes=[])
    text = json.dumps({"m": "usuario:\nana\tsrv01\r\nana\u0001ana"})
    masked = masker.text(text)
    assert "ana" not in masked and "srv01" not in masked
    assert json.loads(masker.restore_text(masked)) == json.loads(text)
    assert masker.text("banana mañana") == "banana mañana"


# --- Aviso de destino ---


def _ask(agent, text):
    sent = []
    reply = agent.ask(text, on_send=sent.append)
    return reply, sent


@pytest.mark.parametrize(
    ("policy", "remote", "pseudonymized"),
    [("local", False, False), ("remote", False, False), ("remote", True, False),
     ("remote_pseudonymized", True, True), ("remote_pseudonymized", False, False)],
)  # fmt: skip
def test_every_message_says_where_it_goes(monkeypatch, policy, remote, pseudonymized):
    monkeypatch.setenv("VIGIL_DATA_POLICY", policy)
    script = Script([("case_status", {})], "uno", "dos", remote=remote)
    agent = Agent(NoDb(), "ana", script)
    for text in ("a", "b"):  # una vez por mensaje, no por llamada
        _, sent = _ask(agent, text)
        assert [(d.model, d.remote, d.pseudonymized) for d in sent] == [
            ("modelo-x", remote, pseudonymized)
        ]


def test_a_blocked_message_announces_nothing(monkeypatch):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "local")
    sent = []
    with pytest.raises(PolicyViolation):
        Agent(NoDb(), "ana", Script("x", remote=True)).ask("hola", on_send=sent.append)
    assert sent == []


def test_providers_tell_their_real_host():
    assert OpenRouterProvider("k", "m").host == "openrouter.ai"
    assert LocalProvider("m").host == "127.0.0.1"
    assert LocalProvider("m", url="http://gpu.corp:8000/v1").host == "gpu.corp"


# --- Historial ---


def test_history_written_under_local_never_leaves_without_a_case(monkeypatch):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "local")
    script = Script("a", "b", "c")
    agent = Agent(NoDb(), "ana", script)
    agent.ask("DICHO-EN-LOCAL")
    script.remote = True  # /config llm.provider openrouter y general.data_policy remote
    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote")
    agent.ask("hola")
    assert "DICHO-EN-LOCAL" not in _text(script.seen[-1])
    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote_pseudonymized")  # más cerrada: se conserva
    agent.ask("sigue")
    assert "hola" in _text(script.seen[-1])


def test_opening_the_case_policy_drops_the_previous_history(ws, conn):
    script = Script("a", "b", "c")
    agent = Agent(ws, "ana", script)
    agent.case_id = cases.open_case(conn, "ana", DataPolicy.LOCAL).id
    agent.ask("DICHO-EN-LOCAL")
    agent.ask("otra")
    assert "DICHO-EN-LOCAL" in _text(script.seen[-1])
    cases.set_data_policy(conn, agent.case_id, DataPolicy.REMOTE, "ana")  # /politica remoto
    agent.ask("hola")
    assert "DICHO-EN-LOCAL" not in _text(script.seen[-1])


def test_history_is_kept_if_the_user_agreed_to_send_it(ws, conn):
    """La pregunta del agente avisa de que la conversación podrá salir."""
    script = Script("a", [("set_data_policy", {"policy": "remote"})], "b", "c")
    agent = Agent(ws, "ana", script)
    agent.case_id = cases.open_case(conn, "ana", DataPolicy.LOCAL).id
    agent.ask("DICHO-EN-LOCAL")
    agent.ask("cambia la política a remoto", confirm=lambda q: "esta conversación" in q)
    agent.ask("hola")
    assert "DICHO-EN-LOCAL" in _text(script.seen[-1])


# --- Lo que sale con seudónimos ---


def test_the_agent_does_not_send_who_or_where_the_analyst_is(
    ws,
    conn,
    tmp_path,
    monkeypatch,
):
    folder = tmp_path / "carpeta-de-ana"
    folder.mkdir()
    monkeypatch.chdir(folder)
    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote_pseudonymized")
    script = Script([INVESTIGATE], [("generate_report", {})], "listo", remote=True)
    agent = Agent(ws, "Ana Analista", script)
    agent.ask(f"investiga {PATHS} y genera el informe")
    sent = _text(script.seen[-1])
    assert "Ana Analista" not in sent and "carpeta-de-ana" not in sent
    assert f"{agent.case_id}-es.pdf" in sent
    # Los datos del caso salen con seudónimo (usuario y equipo de la alerta de demostración).
    assert "lab-ssh" not in sent and "operador" not in sent


def test_session_shows_the_destination(ws, monkeypatch):
    _use(monkeypatch, ws)
    script = Script("uno", "dos", "tres")
    script.host = "127.0.0.1"
    monkeypatch.setattr(agent_app, "provider_from_env", lambda: script)
    assert "→ modelo-x · en esta máquina (127.0.0.1)" in _session(["hola", "/salir"]).output
    script.remote, script.host = True, "llm.example"
    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote_pseudonymized")
    out = _session(["hola", "/salir"]).output
    assert "→ modelo-x · sale a llm.example, con seudónimos" in out
    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote")
    assert "→ modelo-x · sale a llm.example, sin seudónimos" in _session(["hola"]).output
