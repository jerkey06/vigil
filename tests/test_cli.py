import json
import re
import stat
from contextlib import contextmanager
from datetime import UTC, datetime
from io import BytesIO

import pytest
import sqlalchemy as sa
from docx import Document
from typer.testing import CliRunner

from vigil_investigate.app import cases, investigations, reports, timeline, workspace
from vigil_investigate.cli import main as cli_main
from vigil_investigate.cli.main import app
from vigil_investigate.core import states
from vigil_investigate.core.events import query_events
from vigil_investigate.core.ingest import ingest
from vigil_investigate.domain.models import Investigation
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import evidence, investigation, ledger_entry
from vigil_investigate.tools.logs.query import QueryIn

runner = CliRunner()
PCAP = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 16


class FakeWorkspace:
    """Workspace sobre una conexión ya abierta: cada transacción es un savepoint, así que
    lo que confirma la CLI se deshace con el fixture conn."""

    def __init__(self, conn, store):
        self.conn = conn
        self.store = store

    @contextmanager
    def transaction(self):
        with self.conn.begin_nested():
            yield self.conn

    def close(self):
        pass


def _use(monkeypatch, ws):
    monkeypatch.setattr(workspace.Workspace, "from_env", classmethod(lambda cls: ws))
    monkeypatch.setattr(cli_main, "_first_run", lambda: False)  # instalación ya configurada
    monkeypatch.setattr(cli_main.console, "width", 200)  # sin cortes de línea en las aserciones


def _session(lines):
    return runner.invoke(app, [], input="".join(f"{line}\n" for line in lines))


# --- Sin base de datos ---


def test_help_shows_the_product_identity():
    res = runner.invoke(app, ["--help"])
    assert res.exit_code == 0
    assert "VIGIL" in res.output
    assert "AUTONOMOUS SECURITY INVESTIGATION AGENT" in res.output
    assert "Every alert has a story. VIGIL finds it." in res.output


def test_session_without_config_exits_2(monkeypatch):
    monkeypatch.delenv("VIGIL_DATABASE_URL", raising=False)
    monkeypatch.setattr(cli_main, "_first_run", lambda: False)  # config.toml sin base
    res = runner.invoke(app, [])
    assert res.exit_code == 2
    assert "VIGIL_DATABASE_URL" in res.output


def test_session_commands_without_case(monkeypatch, tmp_path):
    _use(monkeypatch, FakeWorkspace(None, ArtifactStore(tmp_path)))
    monkeypatch.setenv("VIGIL_LLM_MODEL", "")
    monkeypatch.setenv("SOC_LLM_MODEL", "")
    res = _session(["hola", "/ayuda", "/inventado", "/adjuntar x.pcap", "/estado", "/salir"])
    assert res.exit_code == 0
    assert "VIGIL — sesión interactiva" in res.output
    assert "vigil> " in res.output
    assert "Every alert has a story. VIGIL finds it." in res.output
    assert "Falta VIGIL_LLM_MODEL" in res.output  # sin modelo, los comandos siguen valiendo
    assert "/adjuntar <ruta>" in res.output
    assert "Comando desconocido: /inventado" in res.output
    assert res.output.count("No hay un caso abierto") == 2


def test_session_ends_on_eof(monkeypatch, tmp_path):
    _use(monkeypatch, FakeWorkspace(None, ArtifactStore(tmp_path)))
    assert runner.invoke(app, [], input="").exit_code == 0


def test_cases_json(monkeypatch, tmp_path):
    now = datetime(2026, 12, 8, tzinfo=UTC)
    items = [Investigation(id="INC-00002", analyst="ana", created_at=now, updated_at=now)]
    _use(monkeypatch, FakeWorkspace(None, ArtifactStore(tmp_path)))
    monkeypatch.setattr(cases, "list_cases", lambda conn, limit=50: items[:limit])

    @contextmanager
    def no_db(self):
        yield None

    monkeypatch.setattr(FakeWorkspace, "transaction", no_db)
    res = runner.invoke(app, ["cases", "--json"])
    assert res.exit_code == 0
    first = json.loads(res.output)[0]
    assert (first["id"], first["state"], first["analyst"]) == ("INC-00002", "RECIBIDA", "ana")
    assert "INC-00002" in runner.invoke(app, ["cases"]).output


# --- Con PostgreSQL ---


def test_exit_criterion_session_creates_case_and_verifies(conn, monkeypatch, tmp_path):
    """Criterio de salida de H1: vigil crea un caso, ejecuta artifact.describe sobre un
    archivo, la evidencia queda en el ledger y verify la valida; alterar el archivo o una
    fila del ledger hace fallar verify."""
    store = ArtifactStore(tmp_path / "store")
    _use(monkeypatch, FakeWorkspace(conn, store))
    sample = tmp_path / "captura.pcap"
    sample.write_bytes(PCAP)
    monkeypatch.setenv("VIGIL_ANALYST", "ana")

    res = _session(["/nuevo", f"/adjuntar {sample}", "/estado", "/verificar", "/salir"])
    assert res.exit_code == 0, res.output
    case_id = re.search(r"Caso (INC-\d{5}) creado", res.output).group(1)
    assert "artifact.describe → ok" in res.output
    assert "detected_type: pcap" in res.output
    assert re.search(r"evidencia EV-[0-9a-f]{12}", res.output)
    assert re.search(r"TR-[0-9a-f]{12} artifact\.describe: ok → EV-", res.output)
    # case_created, artifact_added y tool_run
    assert f"{case_id}: íntegro (3 entradas del ledger, 1 artefactos)" in res.output

    listed = runner.invoke(app, ["cases", "--json"])
    assert case_id in [c["id"] for c in json.loads(listed.output)]

    # Adjuntar otra vez el mismo archivo no duplica el original.
    again = _session([f"/abrir {case_id}", f"/adjuntar {sample}", "/estado"])
    assert again.output.count("original ART-") == 1

    sha = conn.execute(
        sa.text("select sha256 from artifact where investigation_id = :c"), {"c": case_id}
    ).scalar_one()
    path = store.root / sha[:2] / sha
    path.chmod(stat.S_IREAD | stat.S_IWRITE)
    path.write_bytes(PCAP + b"x")
    broken = _session([f"/abrir {case_id}", "/verificar"])
    assert "no coincide con su SHA-256" in broken.output

    path.write_bytes(PCAP)
    conn.execute(
        sa.update(ledger_entry)
        .where(ledger_entry.c.investigation_id == case_id, ledger_entry.c.seq == 2)
        .values(content={"artifact_id": "ART-otro"})
    )
    broken = _session([f"/abrir {case_id}", "/verificar"])
    assert "entrada 2: el contenido no coincide con content_hash" in broken.output


def test_closed_case_rejects_artifacts(conn, monkeypatch, tmp_path):
    case = states.create(conn)
    conn.execute(
        sa.update(investigation).where(investigation.c.id == case.id).values(state="CERRADA")
    )
    sample = tmp_path / "a.txt"
    sample.write_text("hola")
    with pytest.raises(ValueError, match="ya no admite cambios"):
        cases.add_artifact(conn, ArtifactStore(tmp_path / "s"), case.id, sample)


def test_timeline_paginates_utc_order_and_keeps_source_times(conn, monkeypatch, tmp_path):
    case_id = "INC-TEST-1"
    store = ArtifactStore(tmp_path / "store")
    _use(monkeypatch, FakeWorkspace(conn, store))
    sample = tmp_path / "auth.log"
    hours = [
        "2026-12-08T15:00:00+02:00",
        "Dec  8 11:59:00",
        "2026-12-08T07:00:00-06:00",
    ]
    sample.write_text(
        "\n".join(
            f"{time} srv sshd[1]: Accepted password for ana from 203.0.113.7 port 22 ssh2"
            for time in hours
        ),
        encoding="utf-8",
    )
    artifact = cases.add_artifact(conn, store, case_id, sample)
    ingest(conn, store, case_id, artifact.id, "linux_auth", year=2026)
    other = states.create(conn)
    foreign = cases.add_artifact(conn, store, other.id, sample)
    ingest(conn, store, other.id, foreign.id, "linux_auth", year=2026)
    reference = tmp_path / "reference.jsonl"
    reference.write_text('{"timestamp":"2026-12-08T13:01:00Z","user":"ana"}', encoding="utf-8")
    second_artifact = cases.add_artifact(conn, store, case_id, reference)
    ingest(conn, store, case_id, second_artifact.id, "app_json")
    previous = ledger.entries(conn, case_id)

    args = ["timeline", case_id, "--json", "--limit", "2"]
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    page = json.loads(first.output)
    assert page["case_id"] == case_id
    assert [e["time_original"] for e in page["events"]] == [hours[1], hours[0]]
    assert page["events"][0]["tz_source"] == "assumed"
    assert page["events"][1]["tz_source"] == "explicit"
    assert page["events"][0]["source_ref"] == "line:2"

    second = runner.invoke(app, [*args, "--cursor", json.dumps(page["next_cursor"])])
    assert second.exit_code == 0, second.output
    tail = json.loads(second.output)
    event, last = tail["events"]
    assert last["artifact_id"] == second_artifact.id
    assert tail["warnings"][0]["code"] == "source_offset_difference"
    assert event["time_original"] == hours[2] and event["source_ref"] == "line:3"
    assert event["artifact_id"] == artifact.id
    assert event["time_utc"] == page["events"][1]["time_utc"] == "2026-12-08T13:00:00Z"
    assert tail["next_cursor"] is None
    assert ledger.entries(conn, case_id) == previous

    rendered = runner.invoke(app, ["timeline", case_id])
    assert rendered.exit_code == 0 and "Zona desconocida" in rendered.output
    assert "line:2" in rendered.output
    assert "Desfases horarios distintos" in rendered.output


def test_timeline_distinguishes_unknown_and_empty_cases(conn):
    with pytest.raises(LookupError, match="No existe el caso"):
        timeline.case_timeline(conn, "INC-NO-EXISTE")
    page = timeline.case_timeline(conn, "INC-TEST-1")
    assert page.events == [] and page.next_cursor is None


def test_timeline_rejects_invalid_cursor_before_query():
    with pytest.raises(ValueError, match="id"):
        timeline.case_timeline(
            None, "INC-TEST-1", cursor='{"time_utc":"2026-12-08T13:00:00Z","id":0}'
        )


def test_playbooks_list_does_not_require_database(monkeypatch):
    monkeypatch.delenv("VIGIL_DATABASE_URL", raising=False)
    result = runner.invoke(app, ["playbooks", "list", "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == [
        {"id": "brute-force", "version": 2},
        {"id": "suspicious-powershell", "version": 2},
        {"id": "malware-hash", "version": 2},
        {"id": "suspicious-network-connection", "version": 1},
        {"id": "phishing", "version": 1},
    ]


@pytest.mark.parametrize("payload", ['{"alert_category": ', '{"alert_category":"unsupported"}'])
def test_investigate_rejects_invalid_alert(tmp_path, payload):
    path = tmp_path / "alert.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(ValueError, match="alert"):
        investigations.investigate_alert(None, None, path, (), "ana")


@pytest.mark.parametrize("with_telemetry", [False, True])
def test_investigate_and_report_on_authentication_alert(
    conn, monkeypatch, tmp_path, with_telemetry
):
    store = ArtifactStore(tmp_path / "store")
    _use(monkeypatch, FakeWorkspace(conn, store))
    conn.execute(sa.text("SET LOCAL ROLE vigil_app"))
    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote")
    monkeypatch.setenv("VIGIL_ANALYST", "ana")
    alert_path = tmp_path / "alert.json"
    alert_path.write_text(
        json.dumps(
            {
                "alert_category": "authentication_failure",
                "source": "synthetic",
                "rule": "SSH authentication",
                "source_ip": "203.0.113.7",
                "target_host": "srv",
                "target_account": "ana",
                "window": {"start": "2026-12-08T12:00:00Z", "end": "2026-12-08T12:01:00Z"},
                "log": "/outside-case.log",
            }
        ),
        encoding="utf-8",
    )
    args = ["investigate", str(alert_path), "--json"]
    if with_telemetry:
        auth_log = tmp_path / "auth.log"
        auth_log.write_text(
            "\n".join(
                f"2026-12-08T12:00:{second:02d}Z srv sshd[41]: {status} password "
                f"for ana from 203.0.113.7 port 22 ssh2"
                for second, status in enumerate(["Failed"] * 5 + ["Accepted"])
            )
            + "\n",
            encoding="utf-8",
        )
        args += ["--log", str(auth_log), "--log", str(auth_log)]

    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    case = data["case"]
    assert case["data_policy"] == "local"
    assert case["state"] == ("ANALIZADA" if with_telemetry else "ESPERANDO_ANALISTA")
    assert len(data["artifacts"]) == (2 if with_telemetry else 1)
    assert data["tool_runs"][0]["evidence_ids"]
    assert data["escalation_reasons"] == (["success_after.count > 0"] if with_telemetry else [])
    assert bool(data["telemetry_gaps"]) is not with_telemetry

    chain = ledger.entries(conn, case["id"])
    assert not ledger.verify_chain(chain)
    assert "alert_received" in {entry.entry_type for entry in chain}
    assert sum(entry.entry_type == "events_ingested" for entry in chain) == int(with_telemetry)
    export = ["report", case["id"], "--format", "json", "--language", "en"]
    rendered = runner.invoke(app, export)
    assert rendered.exit_code == 0, rendered.output
    report = json.loads(rendered.stdout)
    assert report["language"] == "en"
    assert report["executive_summary"]["what_was_detected"] == "SSH authentication"
    assert report["conclusion"]["classification"] == ("inconclusive" if with_telemetry else None)
    assert len(report["investigation_findings"]) == (2 if with_telemetry else 0)
    assert report["investigation_limitations"]
    assert ledger.entries(conn, case["id"]) == chain

    conn.execute(sa.text("RESET ROLE"))
    conn.execute(
        sa.update(evidence)
        .where(evidence.c.id == data["tool_runs"][0]["evidence_ids"][0])
        .values(content={"count": 999})
    )
    blocked = runner.invoke(app, export)
    assert blocked.exit_code == 2 and blocked.stdout == ""
    assert "invalid_evidence" in blocked.stderr


def test_attach_eml_persists_analysis_and_ledger(conn, monkeypatch, tmp_path):
    store = ArtifactStore(tmp_path / "store")
    _use(monkeypatch, FakeWorkspace(conn, store))
    sample = tmp_path / "observacion.EML"
    sample.write_bytes(
        b"From: ana@origen.example\r\n"
        b"Reply-To: otra@respuesta.example\r\n"
        b"Authentication-Results: mx.example; dmarc=fail\r\n"
        b"Subject: Prueba\r\n\r\nhttps://pagina.example/aviso\r\n"
    )
    result = _session(["/nuevo", f"/adjuntar {sample}", "/verificar", "/salir"])
    assert result.exit_code == 0, result.output
    assert "email.analyze → ok" in result.output
    assert "íntegro" in result.output
    row = conn.execute(sa.select(evidence).where(evidence.c.kind == "email.analyze.output")).one()
    assert row.content["authentication_verified"] is False
    assert row.content["sender_mismatches"][0]["compared_domain"] == "respuesta.example"
    assert row.content["urls"][0]["source_refs"] == ["mime:1"]
    entry = ledger.entries(conn, row.investigation_id)[-1]
    assert entry.content["tool"] == "email.analyze"
    assert entry.content["evidence"] == [{"id": row.id, "sha256": row.sha256}]


def test_investigate_ingests_web_application_and_wazuh_logs(conn, monkeypatch, tmp_path):
    _use(monkeypatch, FakeWorkspace(conn, ArtifactStore(tmp_path / "store")))
    alert = tmp_path / "alert.json"
    alert.write_text('{"alert_category":"authentication_failure"}', encoding="utf-8")
    logs = {
        "access.log": '192.0.2.10 - ana [08/Dec/2026:12:00:00 +0000] "GET /estado HTTP/1.1" 200 42',
        "app.json": '{"timestamp":"2026-12-08T12:00:01Z","host":"api"}',
        "app.csv": "timestamp,host\n2026-12-08T12:00:02Z,api",
        "alerts.json": json.dumps(
            {
                "timestamp": "2026-12-08T12:00:03Z",
                "agent": {"name": "srv"},
                "rule": {"groups": ["authentication_failed"]},
                "data": {"srcip": "192.0.2.11", "dstuser": "ana"},
            }
        ),
    }
    args = ["investigate", str(alert), "--json"]
    for name, text in logs.items():
        path = tmp_path / name
        path.write_text(text + "\n", encoding="utf-8")
        args.extend(["--log", str(path)])
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    case_id = json.loads(result.stdout)["case"]["id"]
    chain = ledger.entries(conn, case_id)
    ingested = [entry.content for entry in chain if entry.entry_type == "events_ingested"]
    assert [item["parser"] for item in ingested] == [
        "web_access@1",
        "app_json@1",
        "app_csv@1",
        "wazuh@1",
    ]
    assert all(item["count"] == 1 and len(item["events_sha256"]) == 64 for item in ingested)
    assert not ledger.verify_chain(chain)
    timeline = runner.invoke(app, ["timeline", case_id, "--json"])
    assert timeline.exit_code == 0, timeline.output
    assert [item["source_ref"] for item in json.loads(timeline.stdout)["events"]] == [
        "line:1",
        "line:1",
        "line:2",
        "line:1",
    ]
    result = query_events(conn, case_id, QueryIn(class_uid=0), timeout_s=30)
    assert [event.parser for event in result.events] == ["app_json@1", "app_csv@1"]


@pytest.mark.parametrize(("format_name", "magic"), [("pdf", b"%PDF-"), ("docx", b"PK")])
def test_binary_report_export_validates_and_writes_output(
    conn, monkeypatch, tmp_path, format_name, magic
):
    _use(monkeypatch, FakeWorkspace(conn, ArtifactStore(tmp_path / "store")))
    case_id = "INC-TEST-1"
    path = tmp_path / f"informe.{format_name}"
    args = ["report", case_id, "--format", format_name, "--language", "es"]
    result = runner.invoke(app, [*args, "--output", str(path)])
    assert result.exit_code == 0 and not result.stdout
    assert path.read_bytes().startswith(magic)
    stream = runner.invoke(app, args)
    assert stream.exit_code == 0 and stream.stdout_bytes.startswith(magic)

    def invalid(*args):
        raise ValueError("Informe de prueba inválido")

    monkeypatch.setattr(reports, "validate_report", invalid)
    before = path.read_bytes()
    failed = runner.invoke(app, [*args, "--output", str(path)])
    assert failed.exit_code == 2 and not failed.stdout
    assert "Informe de prueba inválido" in failed.stderr
    assert path.read_bytes() == before


def test_docx_export_with_institutional_template(conn, monkeypatch, tmp_path):
    _use(monkeypatch, FakeWorkspace(conn, ArtifactStore(tmp_path / "store")))
    template = tmp_path / "institucional.docx"
    output = tmp_path / "informe.docx"
    document = Document()
    document.add_heading("{{ titles.executive_summary }}", level=1)
    document.add_paragraph("{{ report.document_information.incident_id }}")
    document.save(template)
    args = [
        "report",
        "INC-TEST-1",
        "--format",
        "docx",
        "--language",
        "en",
        "--template",
        str(template),
    ]

    result = runner.invoke(app, [*args, "--output", str(output)])
    assert result.exit_code == 0 and not result.stdout
    rendered = Document(BytesIO(output.read_bytes()))
    assert [paragraph.text for paragraph in rendered.paragraphs] == [
        "Executive Summary",
        "INC-TEST-1",
    ]

    before = output.read_bytes()
    template.write_bytes(b"Plantilla invalida")
    failed = runner.invoke(app, [*args, "--output", str(output)])
    assert failed.exit_code == 2
    assert output.read_bytes() == before


@pytest.mark.parametrize(
    ("format_name", "error"),
    [("json", "--template requiere --format docx"), ("docx", "La salida debe ser distinta")],
)
def test_report_checks_template_options_before_opening_workspace(tmp_path, format_name, error):
    template = tmp_path / "institucional.docx"
    result = runner.invoke(
        app,
        [
            "report",
            "INC-TEST-1",
            "--format",
            format_name,
            "--template",
            str(template),
            "--output",
            str(template),
        ],
    )
    assert result.exit_code == 2
    assert error in result.stderr
