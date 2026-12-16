"""Asistente `vigil init` (H6-05): modelos disponibles y comprobación de claves en línea.

La CLI hace las preguntas; aquí solo está lo que necesita la red. Todo error de red sale como
Unreachable: el asistente avisa y sigue, porque no saber no es lo mismo que una clave mala.
"""

import difflib
import json

from vigil_investigate.branding import NAME
from vigil_investigate.core.limits import Limits
from vigil_investigate.i18n import tr
from vigil_investigate.llm import DEFAULT_URL
from vigil_investigate.tools import intel as intel_tools
from vigil_investigate.tools.intel import ProviderError

OPENROUTER = "https://openrouter.ai/api/v1"
DEFAULT_MODEL = "openai/gpt-4o-mini"
INTEL = {"otx": "OTX_API_KEY", "virustotal": "VIRUSTOTAL_API_KEY"}  # = config.CHOICES
OPTIONAL_KEYS = {"OTX_API_KEY"}  # OTX responde también sin clave
TIMEOUT_S = 15

# Petición más barata que distingue una clave buena de una mala (401/403).
_CHECKS = {
    "OPENROUTER_API_KEY": lambda v: (f"{OPENROUTER}/key", {"Authorization": f"Bearer {v}"}),
    "OTX_API_KEY": lambda v: ("https://otx.alienvault.com/api/v1/users/me", {"X-OTX-API-KEY": v}),
    # Gasta una consulta de la cuota (4/min en la gratuita) con una IP pública cualquiera.
    "VIRUSTOTAL_API_KEY": lambda v: (
        "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
        {"x-apikey": v},
    ),
}


class Unreachable(RuntimeError):
    """No se pudo comprobar (sin red, cuota agotada, respuesta inesperada)."""


def default_limits() -> Limits:
    return Limits()


def _get(url: str, headers: dict[str, str]) -> tuple[int, bytes]:
    headers = {"Accept": "application/json", "User-Agent": NAME, **headers}
    try:
        status, _, body = intel_tools.http_get(url, headers, TIMEOUT_S)
    except ProviderError as e:
        raise Unreachable(str(e)) from None
    return status, body


def check_key(name: str, value: str) -> None:
    """ValueError si el servicio rechaza la clave; Unreachable si no se pudo saber."""
    url, headers = _CHECKS[name](value)
    status, _ = _get(url, headers)
    if status in (401, 403):
        raise ValueError(tr("{name}: el servicio rechazó la clave", name=name))
    if status != 200:
        raise Unreachable(
            tr("{name}: respuesta inesperada HTTP {status}", name=name, status=status)
        )


def models_url(provider: str, local_url: str | None = None) -> str:
    if provider == "local":
        return (local_url or DEFAULT_URL).removesuffix("/chat/completions") + "/models"
    return f"{OPENROUTER}/models"


def list_models(
    provider: str, local_url: str | None = None, api_key: str | None = None
) -> list[str]:
    """Identificadores de modelo que ofrece el proveedor (OpenRouter o el servidor local)."""
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    status, body = _get(models_url(provider, local_url), headers)
    if status != 200:
        raise Unreachable(tr("la lista de modelos respondió HTTP {status}", status=status))
    try:
        return sorted(str(m["id"]) for m in json.loads(body)["data"])
    except (ValueError, KeyError, TypeError):
        raise Unreachable(tr("la lista de modelos no tiene el formato esperado")) from None


def check_model(model: str, models: list[str]) -> None:
    """ValueError, con los nombres más parecidos, si el modelo no está en la lista."""
    if model in models:
        return
    near = [m for m in models if model.lower() in m.lower()]
    near = (near or difflib.get_close_matches(model, models, n=5, cutoff=0.5))[:5]
    hint = tr(" ¿Quizá {near}?", near=", ".join(near)) if near else ""
    raise ValueError(tr("el proveedor no ofrece el modelo {model}.{hint}", model=model, hint=hint))
