import json

import sqlalchemy as sa
from test_cli import FakeWorkspace, _use
from typer.testing import CliRunner

from vigil_investigate import demo
from vigil_investigate.cli import main as cli_main
from vigil_investigate.cli.main import app
from vigil_investigate.evidence.store import ArtifactStore


def _out(res) -> str:
    return " ".join(res.output.split())


def test_demo_data_is_synthetic_and_ships_with_the_package():
    alert = json.loads(demo.ALERT.read_text(encoding="utf-8"))
    assert alert["source"] == "vigil-demo"
    assert alert["source_ip"].startswith("203.0.113.")  # documentación (RFC 5737)
    assert "Failed password" in demo.LOG.read_text(encoding="utf-8")


def test_demo_investigates_the_synthetic_case_offline(conn, monkeypatch, tmp_path, net):
    _use(monkeypatch, FakeWorkspace(conn, ArtifactStore(tmp_path / "store")))
    conn.execute(sa.text("SET LOCAL ROLE vigil_app"))
    monkeypatch.setenv("VIGIL_INTEL_PROVIDERS", "otx")  # aun activada, la demo no consulta
    res = CliRunner().invoke(app, ["demo"])
    assert res.exit_code == 0, res.output
    case_id = res.output.split("Caso ", 1)[1].split()[0]
    assert "Escalamiento recomendado" in res.output
    assert f"vigil review {case_id}" in res.output
    assert f"vigil report {case_id} --format pdf" in res.output
    assert not net  # nada sale de la máquina


def test_demo_without_a_database_points_to_doctor(cfg):
    res = CliRunner().invoke(app, ["demo"])
    assert res.exit_code == 2
    assert "vigil doctor" in _out(res)


def test_first_run_launches_init(cfg, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_main, "_interactive", lambda: True)
    monkeypatch.setattr(cli_main, "init", lambda: calls.append("init"))
    monkeypatch.setattr(cli_main, "session", lambda resume: calls.append("session"))
    res = CliRunner().invoke(app, [])
    assert res.exit_code == 0, res.output
    assert "Primera vez con VIGIL" in res.output
    assert calls == ["init"]


def test_first_run_without_a_terminal_only_explains(cfg, monkeypatch):
    monkeypatch.setattr(cli_main, "_interactive", lambda: False)
    monkeypatch.setattr(cli_main, "init", lambda: (_ for _ in ()).throw(AssertionError))
    res = CliRunner().invoke(app, [])
    assert res.exit_code == 2
    assert "ejecuta vigil init" in _out(res)


def test_configured_or_compose_installs_open_the_session(cfg, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_main, "_interactive", lambda: True)
    monkeypatch.setattr(cli_main, "init", lambda: calls.append("init"))
    monkeypatch.setattr(cli_main, "session", lambda resume: calls.append("session"))
    monkeypatch.setenv("VIGIL_DATABASE_URL", "postgresql+psycopg://u:p@db/vigil")  # Compose
    assert CliRunner().invoke(app, []).exit_code == 0
    monkeypatch.setenv("VIGIL_DATABASE_URL", "")
    cfg.write_text('[general]\nanalyst = "ana"\n', encoding="utf-8")  # tras vigil init
    assert CliRunner().invoke(app, []).exit_code == 0
    assert calls == ["session", "session"]
