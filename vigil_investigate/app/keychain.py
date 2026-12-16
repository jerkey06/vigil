"""Secretos en el llavero del sistema, con un archivo privado como respaldo.

Igual que el archivo de configuración, solo rellena variables de entorno vacías o sin definir:
el entorno (y el `.env` de Docker Compose) sigue mandando. El llavero se consulta primero; el
archivo `secrets.toml`, junto a `config.toml`, sirve donde no hay llavero (servidores sin
sesión gráfica, contenedores). Los valores nunca se imprimen ni van al TOML de configuración.
"""

import json
import os
import stat
import sys
import tomllib
from collections.abc import MutableMapping
from pathlib import Path

import keyring
from keyring.errors import KeyringError

from vigil_investigate.app.config import SECRETS, config_path, legacy_config_path
from vigil_investigate.i18n import N_, tr
from vigil_investigate.settings import LEGACY_SLUG, SLUG, get_env, legacy_name

SERVICE = SLUG
KEYRING = N_("llavero")
FILE = N_("archivo")

# Origen de cada variable que rellenó load(); lo muestra `vigil secret list`.
loaded: dict[str, str] = {}


def secrets_path(environ: MutableMapping[str, str] = os.environ) -> Path:
    return config_path(environ).with_name("secrets.toml")


def check_name(name: str) -> str:
    canonical = "VIGIL_" + name.removeprefix("SOC_") if name.startswith("SOC_") else name
    if canonical not in SECRETS:
        raise ValueError(
            tr("{name} no es un secreto conocido: {secrets}", name=name, secrets=", ".join(SECRETS))
        )
    return canonical


def _read_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    # shortcut: en Windows no se revisan las ACL; la carpeta de %APPDATA% ya es del usuario.
    if sys.platform != "win32" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ValueError(
            tr("{path} es legible por otros usuarios; ejecuta: chmod 600 {path}", path=path)
        )
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ValueError(tr("{path}: TOML no válido: {e}", path=path, e=e)) from None
    for name, value in data.items():
        check_name(name)
        if not isinstance(value, str):
            raise ValueError(tr("{path}: {name} debe ser texto", path=path, name=name))  # noqa: TRY004  # la CLI captura ValueError
    return data


def _write_file(path: Path, data: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # json.dumps produce una cadena básica de TOML válida con todo escapado.
    text = "".join(f"{name} = {json.dumps(value)}\n" for name, value in sorted(data.items()))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    if sys.platform != "win32":
        os.chmod(path, 0o600)  # por si el archivo ya existía con otros permisos


def _legacy_secrets_path(environ: MutableMapping[str, str]) -> Path | None:
    config = legacy_config_path(environ)
    return config.with_name("secrets.toml") if config is not None else None


def load(environ: MutableMapping[str, str] = os.environ) -> dict[str, str]:
    """Rellena los secretos ausentes sin mover ni imprimir los valores guardados."""
    missing = [name for name in SECRETS if not get_env(name, environ=environ)]
    if not missing:
        return {}

    found: dict[str, str] = {}
    use_keyring = True
    current_file = _read_file(secrets_path(environ))
    legacy_path = _legacy_secrets_path(environ)
    saved_legacy: dict[str, str] | None = None
    for name in missing:
        value = None
        location = KEYRING
        if use_keyring:
            try:
                value = keyring.get_password(SERVICE, name)
            except Exception:  # noqa: BLE001 — fallback al archivo si el llavero está indisponible
                use_keyring = False
        if not value and (value := get_env(name, environ=current_file)):
            location = FILE
        if not value and use_keyring:
            try:
                value = keyring.get_password(LEGACY_SLUG, legacy_name(name))
                location = N_("llavero (anterior)")
            except Exception:  # noqa: BLE001 — fallback al archivo si el llavero está indisponible
                use_keyring = False
        if not value and legacy_path is not None:
            if saved_legacy is None:
                saved_legacy = _read_file(legacy_path)
            value = get_env(name, environ=saved_legacy)
            location = N_("archivo (anterior)")
        if value:
            found[name] = location
            environ[name] = value
    loaded.update(found)
    return found


def store(name: str, value: str, environ: MutableMapping[str, str] = os.environ) -> str:
    """Guarda en el llavero o, si no hay, en el archivo privado. Devuelve dónde quedó."""
    name = check_name(name)
    if not value:
        raise ValueError(tr("El valor no puede estar vacío"))
    try:
        keyring.set_password(SERVICE, name, value)
    except KeyringError:
        path = secrets_path(environ)
        _write_file(path, _read_file(path) | {name: value})
        return tr("archivo {path}", path=path)
    return tr(KEYRING)


def remove(name: str, environ: MutableMapping[str, str] = os.environ) -> list[str]:
    """Borra el secreto del llavero y del archivo. Devuelve de dónde se borró."""
    name = check_name(name)
    removed = []
    for service, item in ((SERVICE, name), (LEGACY_SLUG, legacy_name(name))):
        try:
            keyring.delete_password(service, item)
            if KEYRING not in removed:
                removed.append(KEYRING)
        except KeyringError:  # no estaba o no hay llavero
            pass
    for path in (secrets_path(environ), _legacy_secrets_path(environ)):
        if path is None:
            continue
        data = _read_file(path)
        aliases = {name, legacy_name(name)}
        if aliases & data.keys():
            _write_file(path, {key: value for key, value in data.items() if key not in aliases})
            if FILE not in removed:
                removed.append(FILE)
    loaded.pop(name, None)
    return removed


def sources(environ: MutableMapping[str, str] = os.environ) -> dict[str, str]:
    """De dónde viene cada secreto en esta ejecución, sin mostrar su valor."""
    return {
        name: loaded.get(name)
        or (N_("entorno") if get_env(name, environ=environ) else N_("sin definir"))
        for name in SECRETS
    }
