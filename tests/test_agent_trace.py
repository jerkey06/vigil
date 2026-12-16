# ruff: noqa: F811  (ws es un fixture importado)
"""Trazabilidad de las acciones del agente (H6-15), con datos sintéticos."""

import json

import pytest
import sqlalchemy as sa
from test_agent import INVESTIGATE, PATHS, Human, Script, _last, ws  # noqa: F401
from test_cli import _session, _use

from vigil_investigate.app import cases, trace
from vigil_investigate.app.agent import MAX_CALLS, Agent
from vigil_investigate.app.verify import verify_case
from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.evidence import ledger
from vigil_investigate.storage.tables import ledger_entry


def _trace(conn, case_id):
    """Las acciones del caso, con el texto de su petición en vez del número de entrada."""
    chain = ledger.entries(conn, case_id)
    text = {e.seq: e.content["text"] for e in chain if e.entry_type == trace.REQUEST}
    return [
        e.content | {"seq": e.seq, "request": text[e.content["request_seq"]]}
        for e in chain
        if e.entry_type == trace.ACTION
    ]


def _short(actions):
    return [(a["request"], a["tool"], a["outcome"], a["authorization"]) for a in actions]


def test_every_action_leads_to_its_request(ws, conn, tmp_path, monkeypatch):
    monkeypatch.setenv("VIGIL_AGENT_PERMISSIONS", "ask")
    monkeypatch.chdir(tmp_path)
    script = Script(
        [INVESTIGATE], "hecho",
        [("case_status", {}), ("generate_report", {})], [("inventada", {"x": 1.5})], "listo",
    )  # fmt: skip
    agent = Agent(ws, "ana", script)
    first = f"investiga {PATHS}"
    agent.ask(first, confirm=Human(True))
    agent.ask("genera el PDF", confirm=Human(False))

    actions = _trace(conn, agent.case_id)
    assert _short(actions) == [
        (first, "investigate_alert", "ok", "user"),
        ("genera el PDF", "case_status", "ok", "read"),
        ("genera el PDF", "generate_report", "refused", None),
        ("genera el PDF", "inventada", "failed", None),
    ]
    # El caso entero, desde case_created, es efecto de la investigación.
    start, end = actions[0]["effects"]
    chain = ledger.entries(conn, agent.case_id)
    assert start == 1 and chain[end].entry_type == trace.REQUEST
    assert json.loads(actions[0]["arguments"]) == INVESTIGATE[1]
    assert [a["effects"] for a in actions[1:]] == [None] * 3
    # Una petición por mensaje, aunque origine varias acciones.
    requests = [e for e in chain if e.entry_type == trace.REQUEST]
    assert [r.content["analyst"] for r in requests] == ["ana", "ana"]

    report = verify_case(conn, ws.store, agent.case_id)
    assert report.ok, report.problems
    assert [a.tool for a in report.agent_actions] == [a["tool"] for a in actions]


def test_effects_point_to_what_the_action_wrote(ws, conn):
    agent = Agent(ws, "ana", Script([("set_data_policy", {"policy": "remote"})], "ok"))
    agent.case_id = cases.open_case(conn, "ana").id
    agent.ask("política a remoto", confirm=Human(True))
    (action,) = _trace(conn, agent.case_id)
    start, end = action["effects"]
    chain = ledger.entries(conn, agent.case_id)
    assert [e.entry_type for e in chain[start - 1 : end]] == ["data_policy_changed"]


def test_changing_case_is_recorded_in_both(ws, conn):
    one = cases.open_case(conn, "ana").id
    two = cases.open_case(conn, "ana").id
    agent = Agent(ws, "ana", Script([("open_case", {"case_id": two})], "ok", "nada"))
    agent.case_id = one
    agent.ask(f"abre {two}")
    for case_id in (one, two):
        (action,) = _trace(conn, case_id)
        assert (action["tool"], action["active_case"], action["effects"]) == (
            "open_case",
            two,
            None,
        )
        assert verify_case(conn, ws.store, case_id).ok


def test_an_action_that_cannot_be_recorded_does_not_happen(ws, conn, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("ledger no disponible")

    agent = Agent(ws, "ana", Script([("create_case", {})], "no"))
    before = len(cases.list_cases(conn))
    monkeypatch.setattr(trace, "record_action", broken)
    errors = []
    agent.ask("crea un caso", lambda n, e: errors.append(e))
    assert errors == ["ledger no disponible"]
    assert agent.case_id is None and len(cases.list_cases(conn)) == before


def test_a_failure_keeps_the_request_for_the_next_action(ws, conn):
    """La transacción deshecha no puede dejar a la acción siguiente sin petición."""
    attach = ("attach_file", {"path": "no-existe.log"})
    agent = Agent(ws, "ana", Script([attach, ("case_status", {})], "ok"))
    agent.case_id = cases.open_case(conn, "ana").id
    agent.ask("adjunta no-existe.log")
    actions = _trace(conn, agent.case_id)
    assert [(a["tool"], a["outcome"]) for a in actions] == [
        ("attach_file", "failed"), ("case_status", "ok"),
    ]  # fmt: skip
    assert actions[0]["request_seq"] == actions[1]["request_seq"]
    assert actions[0]["error"]


def test_secrets_and_odd_text_in_what_is_recorded(ws, conn):
    key = "sk-" + "a" * 24
    text = f"usa {key} y password=hunter22 \x00 " + "x" * 5000
    odd = {"a\x00": [key], "n": 0.5}
    agent = Agent(ws, "ana", Script([("falsa\x00", odd)], "ok"))
    agent.case_id = cases.open_case(conn, "ana").id
    agent.ask(text)
    stored = json.dumps([e.content for e in ledger.entries(conn, agent.case_id)])
    assert key not in stored and "hunter22" not in stored
    request = next(
        e.content for e in ledger.entries(conn, agent.case_id) if e.entry_type == trace.REQUEST
    )
    assert request["truncated"] is True and len(request["text"]) == trace.MAX_TEXT
    assert verify_case(conn, ws.store, agent.case_id).ok


def test_invalid_unicode_can_be_recorded(conn):
    case_id = cases.open_case(conn, "ana").id
    seq = trace.record_request(conn, case_id, "hola \udcff", "ana")
    trace.record_action(
        conn, case_id, request_seq=seq, tool="x\ud800", arguments={"a\ud800": "\ud800"},
        outcome="failed", authorization=None, active_case=case_id, error="\ud800",
    )  # fmt: skip
    assert len(trace.check(ledger.entries(conn, case_id))[0]) == 1


def test_a_flood_leaves_one_extra_entry(ws, conn):
    agent = Agent(ws, "ana", Script([("case_status", {})] * 200, "ok"))
    agent.case_id = cases.open_case(conn, "ana").id
    agent.ask("hola")
    actions = _trace(conn, agent.case_id)
    assert len(actions) == MAX_CALLS + 1 and actions[-1]["outcome"] == "failed"


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"request_seq": 999}, "falta la petición"),
        ({"request_seq": 1}, "falta la petición"),  # existe, pero no es una petición
        ({"effects": [5, 900]}, "efectos no están"),
        ({"outcome": "otro"}, "registro no válido"),
    ],
)
def test_verify_detects_an_action_without_its_request(ws, conn, change, problem):
    agent = Agent(ws, "ana", Script([("case_status", {})], "ok"))
    case_id = agent.case_id = cases.open_case(conn, "ana").id
    agent.ask("hola")
    good = next(e for e in ledger.entries(conn, case_id) if e.entry_type == trace.ACTION)
    # Encadenada como es debido: la cadena de hashes sola no lo vería.
    ledger.append(conn, case_id, trace.ACTION, good.content | change)
    report = verify_case(conn, ws.store, case_id)
    assert len(report.problems) == 1 and problem in report.problems[0]


def test_verify_detects_an_altered_request(ws, conn):
    agent = Agent(ws, "ana", Script([("case_status", {})], "ok"))
    case_id = agent.case_id = cases.open_case(conn, "ana").id
    agent.ask("hola")
    conn.execute(sa.text("RESET ROLE"))  # vigil_app no puede modificar el ledger
    conn.execute(
        sa.update(ledger_entry)
        .where(
            ledger_entry.c.investigation_id == case_id, ledger_entry.c.entry_type == trace.REQUEST
        )
        .values(content={"text": "otra cosa", "truncated": False, "analyst": "ana"})
    )
    assert any("content_hash" in p for p in verify_case(conn, ws.store, case_id).problems)


def test_the_model_does_not_get_old_requests_back(ws, conn):
    """verify_case no puede sacar por una política abierta lo escrito con una cerrada."""
    script = Script([("case_status", {})], "ok", [("verify_case", {})], "ok")
    agent = Agent(ws, "ana", script)
    agent.case_id = cases.open_case(conn, "ana").id
    agent.ask("DICHO-EN-LOCAL")
    cases.set_data_policy(conn, agent.case_id, DataPolicy.REMOTE, "ana")
    agent.ask("verifica")
    result = _last(script.seen[-1])["untrusted_data"]["result"]
    assert result["intact"] is True and "DICHO-EN-LOCAL" not in json.dumps(result)


def test_session_verify_counts_the_actions(ws, monkeypatch):
    from vigil_investigate.app import agent as agent_app

    _use(monkeypatch, ws)
    script = Script([("create_case", {})], "uno", [("case_status", {})], "dos")
    monkeypatch.setattr(agent_app, "provider_from_env", lambda: script)
    out = _session(["crea", "estado", "/verificar", "/salir"]).output
    assert "2 acciones del agente, todas con la petición que las originó" in out
