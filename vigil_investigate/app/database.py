"""Base de datos gestionada (H6-08): PostgreSQL en Docker, sin pasos manuales.

`vigil init` crea (o arranca) el contenedor vigil-db con un volumen propio, genera las
contraseñas, aplica las migraciones con el dueño de las tablas y crea el usuario de la
aplicación en el rol vigil_app. No usa compose.yaml: el paquete instalado no lo trae.

Las dos URL van al llavero antes de crear el contenedor, para no perder una contraseña si algo
falla a medias: VIGIL_DATABASE_URL (la aplicación) y VIGIL_DATABASE_OWNER_URL (migraciones).
"""

import os
import secrets
import socket
import subprocess
import time
from collections.abc import MutableMapping
from dataclasses import dataclass

import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from vigil_investigate.app import keychain
from vigil_investigate.i18n import tr
from vigil_investigate.settings import get_env

CONTAINER = "vigil-db"
VOLUME = "vigil-db-data"
IMAGE = "postgres:18"
DATABASE = "vigil"
OWNER = "vigil_owner"
APP_USER = "vigil_app_user"
DEFAULT_PORT = 5432
READY_TIMEOUT_S = 90


@dataclass(frozen=True)
class ManagedDb:
    port: int
    created: bool  # contenedor nuevo (frente a uno que ya existía)


def _docker(*args: str, password: str | None = None, timeout: float = 600) -> str:
    """Ejecuta docker; la contraseña va por el entorno del proceso, nunca en argv."""
    env = {**os.environ, "POSTGRES_PASSWORD": password} if password else None
    try:
        done = subprocess.run(
            ["docker", *args], capture_output=True, text=True, timeout=timeout, env=env, check=False
        )
    except FileNotFoundError:
        raise RuntimeError(
            tr("Docker no está instalado: hace falta para la base gestionada")
        ) from None
    except subprocess.TimeoutExpired:
        raise RuntimeError(tr("docker {args} no terminó a tiempo", args=args[0])) from None
    if done.returncode != 0:
        detail = (done.stderr or done.stdout).strip().splitlines()
        raise RuntimeError(
            tr(
                "docker {args} falló: {value}",
                args=args[0],
                value=detail[-1] if detail else done.returncode,
            )
        )
    return done.stdout.strip()


def _exists(kind: str, name: str) -> bool:
    try:
        _docker(kind, "inspect", name, timeout=30)
    except RuntimeError:
        return False
    return True


def container_state() -> str | None:
    """running, exited…, o None si el contenedor no existe."""
    if not _exists("container", CONTAINER):
        return None
    return _docker("container", "inspect", "-f", "{{.State.Status}}", CONTAINER, timeout=30)


def _free_port(preferred: int = DEFAULT_PORT) -> int:
    for port in (preferred, 0):  # 0: el sistema elige uno libre
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return s.getsockname()[1]
    raise RuntimeError(tr("No hay un puerto libre en 127.0.0.1"))


def url(user: str, password: str, port: int) -> str:
    # token_urlsafe solo usa letras, números, - y _: nada que escapar en la URL.
    return f"postgresql+psycopg://{user}:{password}@127.0.0.1:{port}/{DATABASE}"


def wait_ready(database_url: str, timeout_s: float = READY_TIMEOUT_S) -> None:
    """Espera a que acepte conexiones TCP. La inicialización de la imagen solo escucha en el
    socket local, así que esto no da por lista una base a medio crear."""
    engine = sa.create_engine(database_url, connect_args={"connect_timeout": 3})
    deadline = time.monotonic() + timeout_s
    try:
        while True:
            try:
                with engine.connect() as conn:
                    conn.execute(sa.text("SELECT 1"))
                return
            except sa.exc.OperationalError as e:
                if time.monotonic() > deadline:
                    detail = str(e.orig).splitlines()[0] if e.orig else type(e).__name__
                    raise RuntimeError(
                        tr("La base no respondió a tiempo: {detail}", detail=detail)
                    ) from None
                time.sleep(1)
    finally:
        engine.dispose()


def migrate(owner_url: str) -> None:
    """alembic upgrade head con el dueño de las tablas (env.py lee VIGIL_DATABASE_URL)."""
    cfg = Config()
    cfg.set_main_option("script_location", "vigil_investigate.storage:migrations")
    previous = os.environ.get("VIGIL_DATABASE_URL")
    os.environ["VIGIL_DATABASE_URL"] = owner_url
    try:
        command.upgrade(cfg, "head")
    finally:
        if previous is None:
            os.environ.pop("VIGIL_DATABASE_URL", None)
        else:
            os.environ["VIGIL_DATABASE_URL"] = previous


def ensure_app_user(owner_url: str, password: str, user: str = APP_USER) -> None:
    """Crea el usuario de la aplicación en vigil_app (de las migraciones) o le pone la clave."""
    if not password.replace("-", "").replace("_", "").isalnum():
        raise ValueError(tr("la contraseña generada solo puede tener letras, números, - y _"))
    engine = sa.create_engine(owner_url)
    try:
        with engine.begin() as conn:
            exists = conn.execute(
                sa.text("SELECT 1 FROM pg_roles WHERE rolname = :u"), {"u": user}
            ).first()
            # PASSWORD no admite parámetros; la clave ya está validada arriba.
            verb = "ALTER" if exists else "CREATE"
            conn.execute(sa.text(f"{verb} ROLE \"{user}\" LOGIN PASSWORD '{password}'"))
            conn.execute(sa.text(f'GRANT vigil_app TO "{user}"'))
    finally:
        engine.dispose()


def setup(environ: MutableMapping[str, str] = os.environ) -> ManagedDb:
    """Deja la base lista: contenedor arriba, esquema al día y usuario de la aplicación."""
    _docker("info", "--format", "{{.ServerVersion}}", timeout=30)
    state = container_state()
    owner_url = get_env("VIGIL_DATABASE_OWNER_URL", environ=environ)
    app_url = get_env("VIGIL_DATABASE_URL", environ=environ)
    if state is None:
        if owner_url is None and _exists("volume", VOLUME):
            raise RuntimeError(
                tr(
                    "El volumen {volume} ya existe y no hay VIGIL_DATABASE_OWNER_URL para entrar. "
                    "Si no necesitas sus datos: docker volume rm {volume}",
                    volume=VOLUME,
                )
            )
        if owner_url is None:
            port = _free_port()
            owner_url = url(OWNER, secrets.token_urlsafe(24), port)
        port = sa.engine.make_url(owner_url).port or DEFAULT_PORT
        app_url = url(APP_USER, secrets.token_urlsafe(24), port)
        _remember(owner_url, app_url, environ)  # antes de crear nada
        _docker(
            "run", "--detach", "--name", CONTAINER, "--restart", "unless-stopped",
            "--env", f"POSTGRES_DB={DATABASE}", "--env", f"POSTGRES_USER={OWNER}",
            "--env", "POSTGRES_PASSWORD",  # sin valor: lo toma del entorno de docker
            "--publish", f"127.0.0.1:{port}:5432",  # solo localhost, nunca la red
            "--volume", f"{VOLUME}:/var/lib/postgresql",
            IMAGE,
            password=sa.engine.make_url(owner_url).password,
        )  # fmt: skip
        created = True
    else:
        if owner_url is None:
            raise RuntimeError(
                tr(
                    "El contenedor {container} existe pero falta VIGIL_DATABASE_OWNER_URL "
                    "(vigil secret set VIGIL_DATABASE_OWNER_URL)",
                    container=CONTAINER,
                )
            )
        port = sa.engine.make_url(owner_url).port or DEFAULT_PORT
        if app_url is None or sa.engine.make_url(app_url).username != APP_USER:
            app_url = url(APP_USER, secrets.token_urlsafe(24), port)
            _remember(owner_url, app_url, environ)
        if state != "running":
            _docker("start", CONTAINER, timeout=60)
        created = False
    wait_ready(owner_url)
    try:
        migrate(owner_url)
        ensure_app_user(owner_url, sa.engine.make_url(app_url).password or "")
    except sa.exc.SQLAlchemyError as e:
        detail = str(getattr(e, "orig", None) or e).splitlines()[0]
        raise RuntimeError(tr("No se pudo preparar el esquema: {detail}", detail=detail)) from None
    return ManagedDb(port=port, created=created)


def _remember(owner_url: str, app_url: str, environ: MutableMapping[str, str]) -> None:
    for name, value in (("VIGIL_DATABASE_OWNER_URL", owner_url), ("VIGIL_DATABASE_URL", app_url)):
        keychain.store(name, value, environ)
        environ[name] = value
