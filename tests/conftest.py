import json
import os
from datetime import UTC, datetime
from pathlib import Path

import keyring
import keyring.backend
import keyring.errors
import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from vigil_investigate import i18n
from vigil_investigate.storage.tables import investigation

CASE_ID = "INC-TEST-1"


@pytest.fixture(autouse=True)
def _no_user_config(tmp_path, monkeypatch):
    """Las pruebas nunca leen el config.toml real de quien las ejecuta."""
    from vigil_investigate.app import config

    monkeypatch.setenv("VIGIL_CONFIG_FILE", str(tmp_path / "sin-config.toml"))
    monkeypatch.setattr(config, "loaded", set())
    yield
    i18n.set_language(i18n.DEFAULT)  # una prueba en inglés no tiñe a las demás


class MemoryKeyring(keyring.backend.KeyringBackend):
    priority = 1

    def __init__(self) -> None:
        super().__init__()
        self.store: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        if self.store.pop((service, username), None) is None:
            raise keyring.errors.PasswordDeleteError(username)


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    """config.toml vacío en tmp_path y ninguna variable de configuración ni secreto definidos.

    Vacías y no borradas: una vacía cuenta como sin definir, y así monkeypatch deshace también
    lo que config.load escriba en el entorno durante la prueba.
    """
    from vigil_investigate.app import config
    from vigil_investigate.settings import legacy_name

    for var in [*config.KEYS.values(), *config.SECRETS]:
        monkeypatch.setenv(var, "")
        monkeypatch.setenv(legacy_name(var), "")
    path = tmp_path / "config.toml"
    monkeypatch.setenv("VIGIL_CONFIG_FILE", str(path))
    return path


@pytest.fixture
def net(monkeypatch):
    """Red falsa: OpenRouter acepta sk-buena, OTX y VirusTotal aceptan buena."""
    from vigil_investigate.tools import intel as intel_tools

    models = {"data": [{"id": "openai/gpt-4o-mini"}, {"id": "openai/gpt-4o"}, {"id": "x/otro"}]}
    calls = []

    def get(url, headers, timeout):
        calls.append((url, headers))
        if url.endswith("/models"):
            return 200, None, json.dumps(models).encode()
        good = headers.get("Authorization") == "Bearer sk-buena" or "buena" in (
            headers.get("X-OTX-API-KEY"),
            headers.get("x-apikey"),
        )
        return (200 if good else 401), None, b"{}"

    monkeypatch.setattr(intel_tools, "http_get", get)
    return calls


@pytest.fixture(autouse=True)
def memory_keyring(monkeypatch):
    """Ni el llavero real de quien ejecuta las pruebas ni secretos cargados de otra prueba."""
    from vigil_investigate.app import keychain

    previous = keyring.get_keyring()
    ring = MemoryKeyring()
    keyring.set_keyring(ring)
    monkeypatch.setattr(keychain, "loaded", {})
    yield ring
    keyring.set_keyring(previous)


@pytest.fixture(scope="session")
def engine():
    url = os.environ.get("VIGIL_DATABASE_URL")
    if not url:
        pytest.skip("requiere PostgreSQL (VIGIL_DATABASE_URL)")
    command.upgrade(Config(toml_file=str(Path(__file__).parents[1] / "pyproject.toml")), "head")
    eng = sa.create_engine(url)
    yield eng
    eng.dispose()


@pytest.fixture
def conn(engine):
    """Conexión con un caso de prueba; todo se deshace al terminar."""
    with engine.connect() as c:
        tx = c.begin()
        now = datetime.now(UTC)
        c.execute(
            sa.insert(investigation).values(
                id=CASE_ID, state="RECIBIDA", created_at=now, updated_at=now
            )
        )
        yield c
        tx.rollback()
