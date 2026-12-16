"""`vigil doctor` (H6-07): diagnóstico del entorno, cada fallo con su arreglo.

Cada comprobación captura sus propios errores: un fallo nunca impide ver los demás.
"""

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import sqlalchemy as sa
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory

from vigil_investigate import storage
from vigil_investigate.app import config, setup
from vigil_investigate.i18n import tr
from vigil_investigate.pcap.queue import QUEUE_ROOT
from vigil_investigate.settings import get_env
from vigil_investigate.storage.tables import metadata

Status = Literal["ok", "aviso", "fallo"]


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    detail: str
    fix: str = ""


def _python() -> Check:
    # El paquete exige 3.12 (requires-python): si esto corre, la versión vale.
    return Check(tr("Python"), "ok", ".".join(map(str, sys.version_info[:3])))


def _config() -> Check:
    path = config.config_path()
    if not path.is_file():
        return Check(
            tr("Configuración"), "aviso", tr("sin {path}", path=path), tr("Ejecuta vigil init")
        )
    try:
        config.read(path)
    except (ValueError, OSError) as e:
        return Check(tr("Configuración"), "fallo", str(e), tr("Corrígelo con vigil config edit"))
    return Check(tr("Configuración"), "ok", str(path))


def _docker() -> Check:
    if shutil.which("docker") is None:
        return Check(
            tr("Docker"),
            "aviso",
            tr("no está instalado"),
            tr("Hace falta para la base y el sandbox de TShark"),
        )
    try:
        done = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return Check(
            tr("Docker"),
            "aviso",
            tr("no responde: {e}", e=e),
            tr("Arranca Docker Desktop o dockerd"),
        )
    if done.returncode != 0:
        return Check(
            tr("Docker"),
            "aviso",
            tr("el servicio no responde"),
            tr("Arranca Docker Desktop o dockerd"),
        )
    return Check(tr("Docker"), "ok", tr("servidor {version}", version=done.stdout.strip()))


def _head() -> str | None:
    return ScriptDirectory(str(Path(storage.__file__).parent / "migrations")).get_current_head()


def _schema_gaps(conn: sa.Connection) -> list[str]:
    """Tablas o columnas del código que faltan en la base (pg_catalog, sin privilegios)."""
    inspector = sa.inspect(conn)
    gaps = []
    for table in metadata.sorted_tables:
        if not inspector.has_table(table.name):
            gaps.append(table.name)
            continue
        present = {c["name"] for c in inspector.get_columns(table.name)}
        gaps += [f"{table.name}.{c.name}" for c in table.columns if c.name not in present]
    return gaps


def _database() -> Check:
    fix_migrate = tr(
        "Aplica las migraciones: vigil init --yes --managed-db (base de vigil init) "
        "o docker compose run --rm migrate"
    )
    url = get_env("VIGIL_DATABASE_URL")
    if not url:
        return Check(
            tr("Base de datos"),
            "fallo",
            tr("falta VIGIL_DATABASE_URL"),
            tr("Créala con vigil init --yes --managed-db, o defínela con vigil secret set"),
        )
    # Sin connect_timeout, un host que no responde deja doctor colgado minutos.
    engine = sa.create_engine(url, connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as conn:
            conn.execute(sa.text("SELECT 1"))
            try:
                with conn.begin_nested():
                    current = MigrationContext.configure(conn).get_current_revision()
            except sa.exc.DBAPIError:
                current = None  # el rol de la aplicación no lee alembic_version
            gaps = _schema_gaps(conn)
    except sa.exc.SQLAlchemyError as e:
        detail = str(getattr(e, "orig", None) or e).splitlines()[0]
        return Check(
            tr("Base de datos"),
            "fallo",
            tr("no conecta: {detail}", detail=detail),
            tr(
                "Arráncala con vigil init --yes --managed-db (o docker compose up -d --wait db) "
                "y revisa VIGIL_DATABASE_URL"
            ),
        )
    finally:
        engine.dispose()
    head = _head()
    if current is not None and current != head:
        return Check(
            tr("Base de datos"),
            "fallo",
            tr("esquema {current}, el código pide {head}", current=current, head=head),
            fix_migrate,
        )
    if gaps:
        return Check(
            tr("Base de datos"), "fallo", tr("faltan {gaps}", gaps=", ".join(gaps[:5])), fix_migrate
        )
    return Check(
        tr("Base de datos"), "ok", tr("conectada, esquema {value}", value=current or tr("al día"))
    )


def _artifacts() -> Check:
    raw = get_env("VIGIL_ARTIFACT_DIR")
    if not raw:
        return Check(
            tr("Almacén de originales"),
            "fallo",
            tr("falta VIGIL_ARTIFACT_DIR"),
            tr("vigil config set general.artifact_dir <ruta>"),
        )
    path = Path(raw).expanduser()
    existing = next((p for p in (path, *path.parents) if p.exists()), None)
    if existing is None or not existing.is_dir() or not os.access(existing, os.W_OK):
        return Check(
            tr("Almacén de originales"),
            "fallo",
            tr("{path} no se puede escribir", path=path),
            tr("Elige otra carpeta o revisa sus permisos"),
        )
    return Check(tr("Almacén de originales"), "ok", str(path))


def _tshark() -> Check:
    if (QUEUE_ROOT / "inbox").is_dir() and (QUEUE_ROOT / "outbox").is_dir():
        return Check(
            tr("Sandbox de TShark"), "ok", tr("cola en {queue_root}", queue_root=QUEUE_ROOT)
        )
    return Check(
        tr("Sandbox de TShark"),
        "aviso",
        tr("sin cola de capturas: no se analizarán .pcap"),
        tr("Dentro de Compose: docker compose --profile pcap up -d tshark"),
    )


def _key(check_name: str, secret: str, online: bool) -> Check:
    value = get_env(secret)
    if not value:
        if secret in setup.OPTIONAL_KEYS:
            return Check(check_name, "ok", tr("sin {secret} (opcional)", secret=secret))
        return Check(
            check_name,
            "fallo",
            tr("falta {secret}", secret=secret),
            tr("vigil secret set {secret}", secret=secret),
        )
    if not online:
        return Check(check_name, "ok", tr("{secret} definida, sin comprobar", secret=secret))
    try:
        setup.check_key(secret, value)
    except ValueError as e:
        return Check(
            check_name, "fallo", str(e), tr("Cámbiala con vigil secret set {secret}", secret=secret)
        )
    except setup.Unreachable as e:
        return Check(
            check_name, "aviso", tr("no se pudo comprobar: {e}", e=e), tr("Revisa la conexión")
        )
    return Check(check_name, "ok", tr("{secret} válida", secret=secret))


def _model(online: bool) -> list[Check]:
    provider = get_env("VIGIL_LLM_PROVIDER", "openrouter")
    model = get_env("VIGIL_LLM_MODEL")
    checks = []
    if provider == "local":
        url = get_env("VIGIL_LOCAL_LLM_URL") or setup.DEFAULT_URL
        api_key = get_env("VIGIL_LOCAL_LLM_API_KEY")
        where = url
    else:
        checks.append(_key(tr("Clave de OpenRouter"), "OPENROUTER_API_KEY", online))
        url, api_key, where = None, get_env("OPENROUTER_API_KEY"), "OpenRouter"
    if not model:
        checks.append(
            Check(
                tr("Modelo"),
                "fallo",
                tr("falta VIGIL_LLM_MODEL"),
                tr("vigil config set llm.model <modelo>"),
            )
        )
        return checks
    if not online:
        checks.append(
            Check(
                tr("Modelo"),
                "ok",
                tr("{model} en {where}, sin comprobar", model=model, where=where),
            )
        )
        return checks
    try:
        setup.check_model(model, setup.list_models(provider, url, api_key))
    except ValueError as e:
        checks.append(
            Check(tr("Modelo"), "fallo", str(e), tr("vigil config set llm.model <modelo>"))
        )
    except setup.Unreachable as e:
        fix = (
            tr("Arranca el servidor local (p. ej. ollama serve)")
            if provider == "local"
            else tr("Revisa la conexión")
        )
        checks.append(
            Check(tr("Modelo"), "fallo" if provider == "local" else "aviso", f"{where}: {e}", fix)
        )
    else:
        checks.append(Check(tr("Modelo"), "ok", tr("{model} en {where}", model=model, where=where)))
    return checks


def _intel(online: bool) -> list[Check]:
    names = config.from_text("intel.providers", get_env("VIGIL_INTEL_PROVIDERS") or "")
    if not names:
        return [Check(tr("Inteligencia"), "ok", tr("ninguna fuente activada: los IOC no salen"))]
    checks = []
    for name in names:
        secret = setup.INTEL.get(str(name).lower())
        if secret is None:
            checks.append(
                Check(
                    tr("Inteligencia: {name}", name=name),
                    "fallo",
                    tr("proveedor desconocido"),
                    tr("vigil config set intel.providers otx,virustotal"),
                )
            )
        else:
            checks.append(_key(tr("Inteligencia: {name}", name=name), secret, online))
    return checks


def run(online: bool = True) -> list[Check]:
    """Todas las comprobaciones, en orden. online=False no sale a la red."""
    checks: list[Check] = []
    simple: list[Callable[[], Check]] = [_python, _config, _docker, _database, _artifacts, _tshark]
    for check in simple:
        checks.append(check())
    checks += _model(online)
    checks += _intel(online)
    return checks
