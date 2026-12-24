"""Agente conversacional (H6-11) con un modelo guionizado: sin red y con datos sintéticos."""

import json
import re
from contextlib import contextmanager

import pytest
import sqlalchemy as sa
from test_cli import FakeWorkspace, _session, _use

from vigil_investigate import demo
from vigil_investigate.app import agent as agent_app
from vigil_investigate.app import cases
from vigil_investigate.app.agent import MAX_STEPS, TOOLS, Agent
from vigil_investigate.cli import main as cli_main
from vigil_investigate.core.policy import PolicyViolation
from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.llm.base import LLMError, LLMResponse, ToolCall

PATHS = f"{demo.ALERT} con {demo.LOG}"
INVESTIGATE = ("investigate_alert", {"alert_path": str(demo.ALERT), "log_paths": [str(demo.LOG)]})


class Script:
    """Cada paso es un texto, una lista de (herramienta, argumentos), un error o una función
    que recibe los mensajes y devuelve uno de los anteriores."""

    name, model = "guion", "modelo-x"

    def __init__(self, *steps, remote=False):
        self.steps = list(steps)
        self.remote = remote
        self.seen = []

    def complete(self, messages, tools=(), response_schema=None):
        self.seen.append(list(messages))
        step = self.steps.pop(0)
        if callable(step):
            step = step(messages)
        if isinstance(step, Exception):
            raise step
        base = {"provider": self.name, "model": self.model}
        if isinstance(step, str):
            return LLMResponse(**base, content=step)
        n = len(self.seen)
        calls = [ToolCall(id=f"c{n}-{i}", name=t, arguments=a) for i, (t, a) in enumerate(step)]
        return LLMResponse(**base, tool_calls=calls)


class NoDb:
    store = None

    @contextmanager
    def transaction(self):
        yield None


def _last(messages) -> dict:
    """El resultado de la última herramienta, tal como lo ve el modelo."""
    assert messages[-1].role == "tool"
    return json.loads(messages[-1].content)


def _text(messages) -> str:
    return "\n".join(m.model_dump_json() for m in messages)


@pytest.fixture
def ws(conn, tmp_path, monkeypatch):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "")
    monkeypatch.setenv("VIGIL_INTEL_PROVIDERS", "")
    monkeypatch.setenv("VIGIL_AGENT_PERMISSIONS", "auto")  # los permisos, en su sección
    conn.execute(sa.text("SET LOCAL ROLE vigil_app"))
    return FakeWorkspace(conn, ArtifactStore(tmp_path / "store"))


# --- Sin base de datos ---


def test_human_decisions_are_not_tools():
    assert set(TOOLS) == {
        "create_case", "open_case", "list_cases", "attach_file", "investigate_alert",
        "case_status", "read_evidence", "verify_case", "generate_report",
        "set_data_policy",
    }  # fmt: skip


def test_bad_tool_calls_go_back_to_the_model(monkeypatch):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "")
    script = Script(
        [("approve_case", {}), ("case_status", {}), ("open_case", {"case_id": "no válido"})],
        "no puedo",
    )
    seen = []
    reply = Agent(NoDb(), "ana", script).ask("aprueba el caso", lambda n, e: seen.append((n, e)))
    assert reply.text == "no puedo"
    assert [n for n, e in seen if e] == ["approve_case", "case_status", "open_case"]
    results = [json.loads(m.content) for m in script.seen[1] if m.role == "tool"]
    assert [r["ok"] for r in results] == [False] * 3


@pytest.mark.parametrize(
    ("typed", "path", "allowed"),
    [
        ("investiga alerta.json con /var/log/auth.log.", "alerta.json", True),
        ("investiga alerta.json con /var/log/auth.log.", "/var/log/auth.log", True),
        ('abre "mis logs/a b.log"', "mis logs/a b.log", True),
        (r"abre C:\casos\a.eml", r"C:\casos\a.eml", True),
        ("investiga alerta.json con /var/log/auth.log", "/var/log/auth", False),
        ("investiga alerta.json con /var/log/auth.log", "auth.log", False),
        ("investiga alerta.json", "/home/ana/otro.json", False),
        ("investiga alerta.json", "alerta", False),
    ],
)
def test_only_paths_typed_by_the_user(typed, path, allowed):
    agent = Agent(NoDb(), "ana", Script())
    agent._typed.append(typed)
    if allowed:
        assert str(agent._path(path)) == path
    else:
        with pytest.raises(ValueError, match="no ha escrito la ruta"):
            agent._path(path)


def test_without_a_case_the_default_policy_applies(monkeypatch):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "")
    script = Script("hola", remote=True)
    with pytest.raises(PolicyViolation, match="solo local"):
        Agent(NoDb(), "ana", script).ask("hola")
    assert script.seen == []  # no salió nada

    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote_pseudonymized")
    script = Script(lambda m: f"visto {m[-1].content}", remote=True)
    reply = Agent(NoDb(), "ana", script).ask("mira ana@acme.com en 10.0.0.5")
    assert "ana@acme.com" not in _text(script.seen[0]) and "10.0.0.5" not in _text(script.seen[0])
    assert reply.text == "visto mira ana@acme.com en 10.0.0.5"


def test_the_loop_stops_and_history_is_bounded(monkeypatch):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "")
    script = Script(*[[("case_status", {})]] * MAX_STEPS, *["ok"] * (agent_app.MAX_TURNS + 1), "x")
    agent = Agent(NoDb(), "ana", script)
    assert f"He parado tras {MAX_STEPS} pasos" in agent.ask("primera").text
    for n in range(agent_app.MAX_TURNS + 1):
        agent.ask(f"pregunta {n}")
    agent.ask("última")
    sent = _text(script.seen[-1])
    assert "primera" not in sent and "pregunta 1" in sent


def test_a_failed_turn_leaves_no_trace_in_the_history(monkeypatch):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "")
    script = Script([("case_status", {})], LLMError("HTTP 429"), "hola")
    agent = Agent(NoDb(), "ana", script)
    with pytest.raises(LLMError):
        agent.ask("uno")
    assert agent.ask("dos").text == "hola"
    assert [m.role for m in script.seen[-1]] == ["system", "user"]


def test_reports_never_overwrite(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    agent = Agent(NoDb(), "ana", Script())
    paths = [agent._write_new("INC-1-es", "pdf", bytes([n])) for n in range(3)]
    assert [p.name for p in paths] == ["INC-1-es.pdf", "INC-1-es-2.pdf", "INC-1-es-3.pdf"]
    assert [p.read_bytes() for p in paths] == [b"\0", b"\1", b"\2"]


# --- Con PostgreSQL ---


def test_investigates_explains_and_reports_in_natural_language(ws, conn, tmp_path, monkeypatch):
    """El criterio de H6-11: investigar, preguntar el porqué y pedir el PDF sin comandos."""
    monkeypatch.chdir(tmp_path)
    found = {}

    def read_first(messages):
        result = _last(messages)["untrusted_data"]["result"]
        found["ev"] = result["assessment"]["evidence_ids"][0]
        return [("read_evidence", {"evidence_id": found["ev"]})]

    def explain(messages):
        assert _last(messages)["untrusted_data"]["result"]["id"] == found["ev"]
        return f"Hubo una ráfaga de fallos [{found['ev']}]."

    script = Script(
        [INVESTIGATE],
        "Caso investigado.",
        [("case_status", {})],
        read_first,
        explain,
        [("generate_report", {}), ("verify_case", {})],
        lambda m: f"Informe en {json.loads(m[-2].content)['untrusted_data']['result']['file']}",
    )
    agent = Agent(ws, "ana", script)
    tools = []
    agent.ask(f"investiga {PATHS}", lambda n, e: tools.append((n, e)))
    case_id = agent.case_id
    assert case_id and cases.case_status(conn, case_id).case.analyst == "ana"

    why = agent.ask("¿por qué esa clasificación?", lambda n, e: tools.append((n, e)))
    assert found["ev"] in why.text and why.unknown_citations == []

    agent.ask("genera el PDF", lambda n, e: tools.append((n, e)))
    assert (tmp_path / f"{case_id}-es.pdf").read_bytes().startswith(b"%PDF")
    assert _last(script.seen[-1])["untrusted_data"]["result"]["intact"] is True
    assert tools == [
        (name, None)
        for name in (
            "investigate_alert", "case_status", "read_evidence", "generate_report", "verify_case"
        )
    ]  # fmt: skip

    entries = ledger.entries(conn, case_id)
    calls = [e.content for e in entries if e.entry_type == "llm_call"]
    # La primera llamada fue antes de que existiera el caso.
    assert len(calls) == len(script.seen) - 1
    assert {c["prompt_version"] for c in calls} == {agent_app.PROMPT_VERSION}
    assert ledger.verify_chain(entries) == []


def test_invented_evidence_is_corrected_once_and_then_flagged(ws):
    script = Script([("create_case", {})], "Fue EV-000000000000.", "No hay evidencias.")
    agent = Agent(ws, "ana", script)
    assert agent.ask("crea un caso").text == "No hay evidencias."
    assert "EV-000000000000" in script.seen[-1][-1].content

    script.steps = ["EV-000000000000", "insisto: EV-000000000000"]
    assert agent.ask("¿seguro?").unknown_citations == ["EV-000000000000"]


def test_evidence_of_another_case_is_out_of_reach(ws, conn):
    script = Script([INVESTIGATE], "ok")
    agent = Agent(ws, "ana", script)
    agent.ask(f"investiga {PATHS}")
    foreign = cases.case_status(conn, agent.case_id).tool_runs[0].evidence_ids[0]

    script.steps = [[("create_case", {})], [("read_evidence", {"evidence_id": foreign})], foreign]
    script.steps += [foreign]
    errors = []
    reply = agent.ask("otro caso", lambda n, e: errors.append(e))
    assert errors[0] is None and "No existe la evidencia" in errors[1]
    assert reply.unknown_citations == [foreign]


def test_history_does_not_cross_to_another_case(ws, conn):
    """Lo hablado sobre un caso local no puede salir por otro con política remota."""
    remote = cases.open_case(conn, "ana", DataPolicy.REMOTE).id
    script = Script([("create_case", {})], "creado", "anotado")
    agent = Agent(ws, "ana", script)
    agent.ask("crea un caso")
    local = agent.case_id
    agent.ask("el equipo es EQUIPO-LOCAL")
    assert "crea un caso" in _text(script.seen[-1])  # mismo caso: conserva el contexto

    # Cambio a mitad de turno, con datos del caso local ya leídos en ese mismo turno.
    script.steps = [[("case_status", {})], [("open_case", {"case_id": remote})], "abierto"]
    agent.ask(f"abre {remote}")
    assert agent.case_id == remote
    assert local in _text(script.seen[-2])
    assert local not in _text(script.seen[-1]) and "EQUIPO-LOCAL" not in _text(script.seen[-1])

    # Y con el comando /abrir, que solo cambia case_id.
    agent.case_id = local
    script.steps = ["nada"]
    agent.ask("¿qué sabes?")
    sent = _text(script.seen[-1])
    assert "EQUIPO-LOCAL" in sent and f"abre {remote}" not in sent  # recupera solo lo suyo


def test_history_from_before_the_case_is_kept_only_under_the_same_policy(ws, conn):
    remote = cases.open_case(conn, "ana", DataPolicy.REMOTE).id
    script = Script("hola", [("open_case", {"case_id": remote})], "abierto")
    agent = Agent(ws, "ana", script)
    agent.ask("PREVIO")
    agent.ask("abre el caso")
    assert "PREVIO" not in _text(script.seen[-1])

    script = Script("hola", [("create_case", {}), ("case_status", {})], "creado")
    agent = Agent(ws, "ana", script)
    agent.ask("PREVIO")
    agent.ask("crea un caso")
    assert "PREVIO" in _text(script.seen[-1])
    assert [m.role for m in script.seen[-1]][-2:] == ["tool", "tool"]


def test_local_case_blocks_a_remote_model_and_records_it(ws, conn):
    script = Script("hola", remote=True)
    agent = Agent(ws, "ana", script)
    agent.case_id = cases.open_case(conn, "ana", DataPolicy.LOCAL).id
    with pytest.raises(PolicyViolation):
        agent.ask("hola")
    assert script.seen == []
    last = ledger.entries(conn, agent.case_id)[-1]
    assert (last.entry_type, last.content["status"]) == ("llm_call", "blocked")


def test_cases_opened_by_the_agent_follow_the_default_policy(ws, conn, monkeypatch):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote")
    agent = Agent(ws, "ana", Script([INVESTIGATE], "listo", remote=True))
    assert agent.ask(f"investiga {PATHS}").text == "listo"
    assert cases.case_status(conn, agent.case_id).case.data_policy is DataPolicy.REMOTE


def test_a_failed_investigation_leaves_no_case(ws, conn, tmp_path):
    bad = tmp_path / "mala.json"
    bad.write_text("{no es json", encoding="utf-8")
    before = len(cases.list_cases(conn))
    script = Script([("investigate_alert", {"alert_path": str(bad)})], "no se pudo")
    agent = Agent(ws, "ana", script)
    agent.ask(f"investiga {bad}")
    assert agent.case_id is None and len(cases.list_cases(conn)) == before
    assert "JSON válido" in _last(script.seen[-1])["untrusted_data"]["error"]


def test_session_talks_and_shares_the_case_with_the_commands(ws, conn, monkeypatch):
    _use(monkeypatch, ws)
    script = Script([INVESTIGATE], "[red]listo[/red]", "EV-000000000000", "EV-000000000000")
    monkeypatch.setattr(agent_app, "provider_from_env", lambda: script)
    names = iter(["inicial", "ana", "ana"])
    monkeypatch.setattr(cli_main, "_analyst", lambda: next(names))  # cambia durante la sesión
    res = _session([f"investiga {PATHS}", "/verificar", "¿y la evidencia?", "/salir"])
    assert res.exit_code == 0, res.output
    case_id = re.search(r"Caso activo: (INC-\d{5})", res.output)[1]
    assert cases.case_status(conn, case_id).case.analyst == "ana"
    assert "● investigate_alert → ok" in res.output
    assert "[red]listo[/red]" in res.output  # el markup del modelo no se interpreta
    assert f"{case_id}: íntegro" in res.output
    assert "cita evidencias que no existen en el caso: EV-000000000000" in res.output


# --- Permisos y confirmaciones (H6-12) ---


def test_every_tool_is_a_read_or_asks():
    reads = {name for name, tool in TOOLS.items() if tool.ask is None}
    assert reads == {"open_case", "list_cases", "case_status", "read_evidence", "verify_case"}
    assert [name for name, tool in TOOLS.items() if tool.always_ask] == ["set_data_policy"]


class Human:
    """Responde a cada pregunta y las guarda."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.asked = []

    def __call__(self, question):
        self.asked.append(question)
        return self.answers.pop(0)


@pytest.mark.parametrize("mode", ["", "ask", "AUTO", "otra cosa"])
def test_changes_need_permission(ws, conn, monkeypatch, mode):
    monkeypatch.setenv("VIGIL_AGENT_PERMISSIONS", mode)
    before = len(cases.list_cases(conn))
    script = Script([INVESTIGATE], "no lo hago", [INVESTIGATE], "hecho")
    agent = Agent(ws, "ana", script)
    human = Human(False, True)
    errors = []
    agent.ask(f"investiga {PATHS}", lambda n, e: errors.append(e), human)
    assert errors == ["El usuario no lo ha autorizado"]
    assert agent.case_id is None and len(cases.list_cases(conn)) == before
    assert _last(script.seen[-1])["ok"] is False

    agent.ask("ahora sí", confirm=human)  # un no vale para ese mensaje, no para siempre
    assert agent.case_id is not None
    assert human.asked[0] == human.asked[1]
    assert str(demo.ALERT) in human.asked[0] and str(demo.LOG) in human.asked[0]
    assert "política de datos: local" in human.asked[0]


def test_reads_run_without_asking(ws, conn, monkeypatch):
    monkeypatch.setenv("VIGIL_AGENT_PERMISSIONS", "ask")
    case_id = cases.open_case(conn, "ana").id
    reads = [("open_case", {"case_id": case_id}), ("case_status", {}), ("verify_case", {})]
    errors = []
    Agent(ws, "ana", Script([*reads, ("list_cases", {})], "ok")).ask(
        "mira", lambda n, e: errors.append(e), Human()
    )
    assert errors == [None] * 4


def test_without_anyone_to_ask_nothing_changes(ws, conn, monkeypatch):
    monkeypatch.setenv("VIGIL_AGENT_PERMISSIONS", "ask")
    agent = Agent(ws, "ana", Script([("create_case", {})], "no"))
    agent.ask("crea un caso")
    assert agent.case_id is None


def test_a_refusal_is_not_asked_again_in_the_same_message(ws, conn, tmp_path, monkeypatch):
    monkeypatch.setenv("VIGIL_AGENT_PERMISSIONS", "ask")
    one, two = tmp_path / "a.txt", tmp_path / "b.txt"
    one.write_text("a")
    two.write_text("b")
    first, second = ("attach_file", {"path": str(one)}), ("attach_file", {"path": str(two)})
    agent = Agent(ws, "ana", Script([first], [first, second], "ok"))
    agent.case_id = cases.open_case(conn, "ana").id
    human = Human(False, True)
    agent.ask(f"adjunta {one} y {two}", confirm=human)
    assert len(human.asked) == 2
    assert [a.name for a in cases.case_status(conn, agent.case_id).artifacts] == ["b.txt"]


def test_invalid_actions_fail_before_asking(ws, conn, monkeypatch):
    monkeypatch.setenv("VIGIL_AGENT_PERMISSIONS", "ask")
    script = Script(
        [("attach_file", {"path": "/etc/hostname"}), ("generate_report", {"format": "exe"})], "no"
    )
    agent = Agent(ws, "ana", script)
    agent.case_id = cases.open_case(conn, "ana").id
    errors = []
    agent.ask("adjunta algo", lambda n, e: errors.append(e), Human())  # Human() no responde nada
    assert "no ha escrito la ruta" in errors[0] and errors[1]


def test_changing_the_policy_asks_even_in_auto(ws, conn):
    change = ("set_data_policy", {"policy": "remote"})
    agent = Agent(ws, "ana", Script([change], "no", [change], "sí"))
    agent.case_id = cases.open_case(conn, "ana").id
    agent.ask("pon la política en remoto")  # sin nadie que confirme
    assert cases.case_status(conn, agent.case_id).case.data_policy is DataPolicy.LOCAL

    human = Human(True)
    agent.ask("cambia la política a remoto", confirm=human)
    assert "de local a remote" in human.asked[0] and "modelo remoto" in human.asked[0]
    assert cases.case_status(conn, agent.case_id).case.data_policy is DataPolicy.REMOTE
    changed = [
        e for e in ledger.entries(conn, agent.case_id) if e.entry_type == "data_policy_changed"
    ]
    assert [(e.content["by"], e.content["reason"]) for e in changed] == [
        ("ana", "pedido al agente y confirmado en la sesión")
    ]


def test_session_asks_before_acting(ws, conn, monkeypatch):
    _use(monkeypatch, ws)
    monkeypatch.setenv("VIGIL_AGENT_PERMISSIONS", "ask")
    create = [("create_case", {})]
    script = Script(create, "uno", create, "dos", create, "tres")
    monkeypatch.setattr(agent_app, "provider_from_env", lambda: script)
    res = _session(["crea", "", "crea", "s", "/verificar", "crea"])  # Enter, sí y fin de entrada
    assert res.exit_code == 0, res.output
    assert res.output.count("? Crear un caso nuevo") == 3
    assert res.output.count("¿Lo autorizas? (s/N)") == 3
    assert res.output.count("Caso activo: ") == 1
    assert res.output.count("El usuario no lo ha autorizado") == 2


# --- Correcciones antes de responder (H6-19) ---


@pytest.mark.parametrize(
    ("text", "language"),
    [
        ("Please investigate alert.json with auth.log", "en"),
        ("Generate the report in English as a Word document", "en"),
        ("¿Por qué esa clasificación? Explica los motivos de la decisión", "es"),
        ("El caso queda **inconclusive** con la evidencia EV-1", "es"),
        ("INC-00001", None),
        ("ok", None),
    ],
)
def test_written_in(text, language):
    assert agent_app._written_in(text) == language


ES = "La investigación de los archivos queda inconclusa por la falta de evidencia."
EN = "The case is inconclusive and the evidence was not enough."


@pytest.mark.parametrize(
    ("text", "answers", "expected"),
    [
        ("Please tell me what is in the case", [ES, EN], EN),
        ("Dime qué hay en el caso", [EN, ES], ES),
        ("Dime en inglés qué hay en el caso", [EN], EN),
        ("ok", [EN], EN),
        ("Please tell me what is in the case", [ES, ES], ES),  # se pide una sola vez
    ],
)
def test_answer_in_the_language_of_the_user(monkeypatch, text, answers, expected):
    monkeypatch.setenv("VIGIL_DATA_POLICY", "")
    script = Script(*answers)
    assert Agent(NoDb(), "ana", script).ask(text).text == expected
    assert script.steps == []


def test_what_was_read_must_be_cited(ws, conn):
    def read(messages):
        found = re.findall(r"EV-\w+", _text(messages))
        return [("read_evidence", {"evidence_id": found[0]})]

    def cite(messages):
        assert "Cita el ID" in messages[-1].content
        return f"Cinco fallos ({re.findall(r'EV-[0-9a-f]+', _text(messages))[0]})"

    agent = Agent(ws, "ana", Script([INVESTIGATE], read, "Cinco fallos", cite))
    assert "EV-" in agent.ask(f"investiga {PATHS}").text


def test_setting_the_same_policy_does_not_ask(ws, conn):
    human = Human(True)
    agent = Agent(ws, "ana", Script([("set_data_policy", {"policy": "local"})], "ok"))
    agent.case_id = cases.open_case(conn, "ana").id
    errors = []
    agent.ask("resume la política", lambda n, e: errors.append(e), human)
    assert errors == ["La política de datos ya es local"] and not human.asked
