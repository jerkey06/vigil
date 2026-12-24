# ruff: noqa: F811  (ws es un fixture importado)
"""Historial por caso, --continue y resumen (H6-17). Datos sintéticos."""

from test_agent import Script, _text, ws  # noqa: F401
from test_cli import _use
from typer.testing import CliRunner

from vigil_investigate.app import agent as agent_app
from vigil_investigate.app import cases, history
from vigil_investigate.app.agent import Agent
from vigil_investigate.cli.main import app
from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.evidence import ledger
from vigil_investigate.llm.base import LLMError


def _talk(ws, *texts, analyst="ana"):
    """Un caso nuevo con una conversación ya guardada."""
    script = Script([("create_case", {})], *["anotado"] * len(texts))
    agent = Agent(ws, analyst, script)
    for text in texts:
        agent.ask(text)
    return agent.case_id


def test_a_new_session_continues_the_conversation_of_the_case(ws, conn):
    case_id = _talk(ws, "crea un caso, palabra NARANJA")
    script = Script("sí")
    agent = Agent(ws, "ana", script)
    assert agent.resume() == case_id == agent.case_id
    assert agent.last_exchange() == ("crea un caso, palabra NARANJA", "anotado")
    agent.ask("¿sigues?")
    assert "NARANJA" in _text(script.seen[0])
    assert len(history.load(conn, case_id).turns) == 2


def test_opening_a_case_recovers_its_history(ws):
    case_id = _talk(ws, "crea un caso, palabra NARANJA")
    script = Script([("open_case", {"case_id": case_id})], "abierto")
    Agent(ws, "ana", script).ask(f"abre {case_id}")
    assert "NARANJA" in _text(script.seen[-1])


def test_continue_picks_the_latest_case_of_the_analyst(ws):
    _talk(ws, "uno")
    second = _talk(ws, "dos")
    _talk(ws, "de otro", analyst="luis")
    assert Agent(ws, "ana", Script()).resume() == second
    assert Agent(ws, "eva", Script()).resume() is None


def test_saved_history_does_not_go_to_a_more_open_policy(ws, conn):
    case_id = _talk(ws, "crea un caso, palabra NARANJA")
    cases.set_data_policy(conn, case_id, DataPolicy.REMOTE, "ana")
    script = Script("hola", remote=True)
    agent = Agent(ws, "ana", script)
    agent.resume()
    assert agent.last_exchange() is None
    agent.ask("¿qué sabes?")
    assert "NARANJA" not in _text(script.seen[0])


def test_secrets_are_not_stored(ws, conn):
    case_id = _talk(ws, "crea un caso con Authorization: Bearer sk-or-v1-abcdef0123456789")
    assert "abcdef0123456789" not in _text(history.load(conn, case_id).turns[0])


def _long_conversation(ws, conn, monkeypatch, *steps, used: int):
    monkeypatch.setattr(agent_app, "SUMMARY_MIN_CHARS", 1)
    monkeypatch.setenv("VIGIL_MAX_TOKENS", "100000")
    case_id = _talk(ws, "crea un caso, palabra NARANJA", "palabra PERA")
    ledger.append(conn, case_id, "llm_call", {"input_tokens": used, "output_tokens": 0})
    script = Script(*steps)
    agent = Agent(ws, "ana", script)
    agent.resume()
    assert agent.ask("sigue").text == "hecho"
    return case_id, script


def test_near_the_token_limit_the_old_turns_are_summarized(ws, conn, monkeypatch):
    case_id, script = _long_conversation(
        ws, conn, monkeypatch, "RESUMEN: se creó el caso", "hecho", used=80_000
    )
    assert "NARANJA" in _text(script.seen[0]) and "PERA" not in _text(script.seen[0])
    sent = _text(script.seen[1])
    assert "RESUMEN" in sent and "PERA" in sent and "NARANJA" not in sent
    assert [m.role for m in script.seen[1]][:3] == ["system", "user", "assistant"]
    assert "RESUMEN" in _text(history.load(conn, case_id).turns[0])
    versions = [e.content.get("prompt_version") for e in ledger.entries(conn, case_id)]
    assert agent_app.SUMMARY_VERSION in versions


def test_far_from_the_limit_nothing_is_summarized(ws, conn, monkeypatch):
    _, script = _long_conversation(ws, conn, monkeypatch, "hecho", used=1_000)
    assert "NARANJA" in _text(script.seen[0])


def test_a_failed_summary_keeps_the_history(ws, conn, monkeypatch):
    _, script = _long_conversation(
        ws, conn, monkeypatch, LLMError("HTTP 500"), "hecho", used=80_000
    )
    assert "NARANJA" in _text(script.seen[1])


def test_continue_from_the_command_line(ws, monkeypatch):
    _use(monkeypatch, ws)
    monkeypatch.setenv("VIGIL_ANALYST", "ana")
    case_id = _talk(ws, "crea un caso, palabra NARANJA")
    res = CliRunner().invoke(app, ["--continue"], input="/salir\n")
    assert res.exit_code == 0, res.output
    assert f"Caso activo: {case_id}" in res.output and "NARANJA" in res.output


def test_continue_without_history_or_with_a_command(ws, monkeypatch):
    _use(monkeypatch, ws)
    monkeypatch.setenv("VIGIL_ANALYST", "nadie")
    res = CliRunner().invoke(app, ["-c"], input="/salir\n")
    assert "No hay ninguna conversación que reanudar." in res.output
    res = CliRunner().invoke(app, ["-c", "cases"])
    assert res.exit_code == 2
