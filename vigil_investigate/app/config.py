"""Archivo de configuración de usuario (TOML), por debajo de las variables de entorno.

Precedencia: variable de entorno no vacía > archivo > valor por defecto del código. El archivo
solo rellena las variables que faltan, así que el resto del código sigue leyendo el entorno y
el `.env` de Docker Compose funciona igual que antes. Los secretos nunca van en el archivo.
"""

import json
import os
import sys
import tomllib
from collections.abc import Mapping, MutableMapping
from pathlib import Path

from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.i18n import tr
from vigil_investigate.settings import LEGACY_SLUG, SLUG, get_env

# Clave del archivo (sección.clave) → variable de entorno que rellena.
KEYS = {
    "general.language": "VIGIL_LANGUAGE",
    "general.analyst": "VIGIL_ANALYST",
    "general.artifact_dir": "VIGIL_ARTIFACT_DIR",
    "general.data_policy": "VIGIL_DATA_POLICY",
    "general.internal_domains": "VIGIL_INTERNAL_DOMAINS",
    "llm.provider": "VIGIL_LLM_PROVIDER",
    "llm.model": "VIGIL_LLM_MODEL",
    "llm.local_url": "VIGIL_LOCAL_LLM_URL",
    "agent.permissions": "VIGIL_AGENT_PERMISSIONS",
    "intel.providers": "VIGIL_INTEL_PROVIDERS",
    "limits.max_tool_calls": "VIGIL_MAX_TOOL_CALLS",
    "limits.max_tokens": "VIGIL_MAX_TOKENS",
    "signing.key": "VIGIL_SIGNING_KEY",
    "signing.public_key": "VIGIL_SIGNING_PUBLIC_KEY",
    "logs.level": "VIGIL_LOG_LEVEL",
    "logs.file": "VIGIL_LOG_FILE",
    "ui.theme": "VIGIL_THEME",
}
_LISTS = {"general.internal_domains", "intel.providers"}
_INTS = {"limits.max_tool_calls", "limits.max_tokens"}
# En TOML no hay shell que expanda "~".
_PATHS = {"general.artifact_dir", "signing.key", "signing.public_key", "logs.file"}
CHOICES = {
    "general.language": ("es", "en"),
    "general.data_policy": tuple(p.value for p in DataPolicy),
    "llm.provider": ("openrouter", "local"),
    "agent.permissions": ("ask", "auto"),
    "intel.providers": ("otx", "virustotal"),
    "ui.theme": ("auto", "dark", "light", "plain"),
}
# Secretos: solo por entorno, .env o `vigil secret set` (llavero del sistema, ver keychain).
SECRETS = (
    "VIGIL_DATABASE_URL",
    "VIGIL_DATABASE_OWNER_URL",  # base gestionada por vigil init (migraciones)
    "VIGIL_API_TOKEN",
    "OPENROUTER_API_KEY",
    "VIGIL_LOCAL_LLM_API_KEY",
    "OTX_API_KEY",
    "VIRUSTOTAL_API_KEY",
)


# Variables que rellenó load() desde el archivo (para saber el origen de cada valor).
loaded: set[str] = set()


def config_path(environ: MutableMapping[str, str] = os.environ) -> Path:
    """VIGIL_CONFIG_FILE, o config.toml en la carpeta de configuración del sistema."""
    if explicit := get_env("VIGIL_CONFIG_FILE", environ=environ):
        return Path(explicit).expanduser()
    home = Path.home()
    if sys.platform == "win32":
        base = Path(environ.get("APPDATA") or home / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    else:
        base = Path(environ.get("XDG_CONFIG_HOME") or home / ".config")
    return base / SLUG / "config.toml"


def data_dir(environ: MutableMapping[str, str] = os.environ) -> Path:
    """Carpeta de datos del usuario (por omisión, el almacén de originales va dentro)."""
    home = Path.home()
    if sys.platform == "win32":
        base = Path(environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    else:
        base = Path(environ.get("XDG_DATA_HOME") or home / ".local" / "share")
    return base / SLUG


def legacy_config_path(environ: MutableMapping[str, str]) -> Path | None:
    if get_env("VIGIL_CONFIG_FILE", environ=environ):
        return None
    return config_path(environ).parent.with_name(LEGACY_SLUG) / "config.toml"


def _flatten(data: dict, path: Path) -> dict[str, object]:
    flat = {}
    for section, values in data.items():
        if not isinstance(values, dict):
            # ValueError, no TypeError: es un error del archivo del usuario y la CLI lo muestra.
            raise ValueError(  # noqa: TRY004
                tr(
                    "{path}: '{section}' debe ser una sección ([{section}])",
                    path=path,
                    section=section,
                )
            )
        flat.update({f"{section}.{key}": value for key, value in values.items()})
    return flat


def _as_env(key: str, value: object, path: Path) -> str:
    if key in _LISTS and isinstance(value, list) and all(isinstance(v, str) for v in value):
        if key in CHOICES and (bad := [v for v in value if v.lower() not in CHOICES[key]]):
            raise ValueError(
                tr(
                    "{path}: {key} solo admite {choices}, no {bad!r}",
                    path=path,
                    key=key,
                    choices=", ".join(CHOICES[key]),
                    bad=bad,
                )
            )
        return ",".join(value)
    # bool es subclase de int: se descarta antes.
    if key in _INTS and isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, str) and key in CHOICES and value not in CHOICES[key]:
        raise ValueError(
            tr(
                "{path}: {key} debe ser uno de {choices}, no {value!r}",
                path=path,
                key=key,
                choices=", ".join(CHOICES[key]),
                value=value,
            )
        )
    if isinstance(value, str) and key not in _INTS:
        return os.path.expanduser(value) if key in _PATHS else value
    expected = (
        tr("un entero")
        if key in _INTS
        else tr("una lista de textos")
        if key in _LISTS
        else tr("texto")
    )
    raise ValueError(
        tr(
            "{path}: {key} debe ser {expected}, no {value!r}",
            path=path,
            key=key,
            expected=expected,
            value=value,
        )
    )


def check_key(key: str, where: str = "") -> None:
    if key in KEYS:
        return
    if any(s in key.upper().replace(".", "_") for s in ("KEY", "TOKEN", "PASSWORD", "URL")):
        hint = tr(
            " Los secretos van en vigil secret set o en el entorno: {secrets}.",
            secrets=", ".join(SECRETS),
        )
    else:
        hint = tr(" Claves válidas: {keys}.", keys=", ".join(KEYS))
    raise ValueError(tr("{where}clave desconocida {key}.{hint}", where=where, key=key, hint=hint))


def read(path: Path) -> dict[str, object]:
    """Lee y valida el archivo; devuelve sección.clave → valor tal como está en el TOML."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ValueError(tr("{path}: TOML no válido: {e}", path=path, e=e)) from None
    flat = _flatten(data, path)
    for key, value in flat.items():
        check_key(key, f"{path}: ")
        _as_env(key, value, path)
    return flat


def parse(path: Path) -> dict[str, str]:
    """Lee y valida el archivo; devuelve variable de entorno → valor."""
    return {KEYS[key]: _as_env(key, value, path) for key, value in read(path).items()}


def _toml(value: object) -> str:
    # Las cadenas JSON son cadenas básicas de TOML válidas (mismos escapes).
    if isinstance(value, list):
        return "[" + ", ".join(json.dumps(v, ensure_ascii=False) for v in value) + "]"
    return str(value) if isinstance(value, int) else json.dumps(value, ensure_ascii=False)


def save(values: Mapping[str, object], environ: MutableMapping[str, str] = os.environ) -> Path:
    """Escribe las claves dadas (sección.clave) en el archivo y conserva las que ya tenía.

    Si solo existe el archivo de la instalación anterior, se parte de él y se escribe el nuevo.
    shortcut: se reescribe entero y se pierden los comentarios del usuario; si molesta,
    editar el texto con tomlkit.
    """
    path = config_path(environ)
    source = path if path.is_file() else legacy_config_path(environ)
    data = read(source) if source is not None and source.is_file() else {}
    data.update(values)
    sections: dict[str, list[str]] = {}
    for key in sorted(data, key=lambda k: list(KEYS).index(k) if k in KEYS else -1):
        check_key(key)
        _as_env(key, data[key], path)
        section, name = key.split(".", 1)
        sections.setdefault(section, []).append(f"{name} = {_toml(data[key])}")
    text = "\n\n".join(f"[{s}]\n" + "\n".join(lines) for s, lines in sections.items()) + "\n"
    tomllib.loads(text)  # nunca dejar un archivo que luego no arranque
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
    return path


def load(environ: MutableMapping[str, str] = os.environ) -> Path | None:
    """Rellena las variables vacías o sin definir con el archivo. Devuelve su ruta si existe."""
    path = config_path(environ)
    if not path.is_file():
        legacy = legacy_config_path(environ)
        if legacy is None or not legacy.is_file():
            return None
        path = legacy
    for var, value in parse(path).items():
        if not get_env(var, environ=environ):
            environ[var] = value
            loaded.add(var)
    return path


def language(environ: Mapping[str, str] = os.environ) -> str:
    """Idioma de la interfaz antes de cargar nada (la ayuda se imprime antes del arranque)."""
    if value := get_env("VIGIL_LANGUAGE", environ=environ):
        return value
    try:
        return str(read(config_path(environ)).get("general.language", ""))
    except (ValueError, OSError):  # sin archivo o roto: el arranque lo explica después
        return ""


def from_text(key: str, text: str) -> object:
    """Convierte lo que escribe el analista (vigil config set) al tipo de la clave."""
    check_key(key)
    if key in _LISTS:
        return [part.strip() for part in text.split(",") if part.strip()]
    if key in _INTS:
        try:
            return int(text)
        except ValueError:
            raise ValueError(
                tr("{key} debe ser un entero, no {text!r}", key=key, text=text)
            ) from None
    return text


def origin(key: str, environ: MutableMapping[str, str] = os.environ) -> str:
    """De dónde sale el valor efectivo: archivo, entorno o sin definir."""
    var = KEYS[key]
    if var in loaded:
        return tr("archivo")
    return tr("entorno ({var})", var=var) if get_env(var, environ=environ) else tr("sin definir")


def set_value(
    key: str, text: str, environ: MutableMapping[str, str] = os.environ
) -> tuple[Path, str | None]:
    """Guarda la clave en el archivo y la aplica ya en este proceso si nada la tapa.

    Devuelve la ruta y, si una variable de entorno sigue mandando, su nombre.
    """
    path = save({key: from_text(key, text)}, environ)
    var = KEYS[key]
    if get_env(var, environ=environ) and var not in loaded:
        return path, var
    environ[var] = _as_env(key, from_text(key, text), path)
    loaded.add(var)
    return path, None
