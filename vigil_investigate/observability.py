"""Logs técnicos estructurados (diseño técnico §9 y §10).

Una línea JSON por evento, con case_id y tool_run_id tomados del contexto (log_context).
Todo texto pasa por redact() antes de escribirse: los secretos no llegan a los logs. La
evidencia original no se toca; esto solo afecta a los logs técnicos.

Configuración: VIGIL_LOG_LEVEL (WARNING por defecto) y VIGIL_LOG_FILE (stderr por defecto).
"""

import json
import logging
import os
import re
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any, TextIO
from urllib.parse import urlsplit

from vigil_investigate.settings import get_env

LOGGER = "vigil_investigate"
MASK = "***"

_context: ContextVar[dict[str, str]] = ContextVar("vigil_log_context")


@contextmanager
def log_context(**fields: str | None) -> Iterator[None]:
    """Añade campos (case_id, tool_run_id…) a todos los logs dentro del bloque."""
    token = _context.set({**_context.get({}), **{k: v for k, v in fields.items() if v}})
    try:
        yield
    finally:
        _context.reset(token)


# --- Redacción ---

_KEYS = (
    r"password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|client[_-]?secret|authorization|cookie"
)
# Claves de un dict que se ocultan enteras: terminan en la palabra (db_password sí, input_tokens no).
_SENSITIVE_KEY = re.compile(rf"(?i)(?:^|[_-])(?:{_KEYS})$")
_PATTERNS = [
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
        ),
        "[clave privada redactada]",
    ),
    (re.compile(r"(?<=://)([^/\s:@]+):[^@\s/]+@"), rf"\1:{MASK}@"),  # usuario:clave@ en URLs
    # Authorization: Basic xxx / Bearer xxx: se ocultan el esquema y la credencial.
    (
        re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?)(?:\w+\s+)?[^\s\"',;&}]+"),
        rf"\1{MASK}",
    ),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), f"Bearer {MASK}"),
    (re.compile(rf"(?i)((?:{_KEYS})[\"']?\s*[:=]\s*[\"']?)[^\s\"',;&}}]+"), rf"\1{MASK}"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), f"sk-{MASK}"),  # claves de API de proveedores LLM
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), f"AKIA{MASK}"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), f"gh_{MASK}"),
    (re.compile(r"\beyJ[\w-]+\.eyJ[\w-]+\.[\w-]+"), "[JWT redactado]"),
]
_SECRET_ENV = re.compile(r"(?i)password|passwd|secret|token|api_?key|private_key|credential")
_MIN_SECRET = 6  # valores más cortos darían falsos positivos por todo el texto

_known_secrets: list[str] = []


def secrets_from_env(env: dict[str, str]) -> list[str]:
    """Valores de variables con nombre de secreto y claves dentro de URLs (VIGIL_DATABASE_URL)."""
    found = {v for k, v in env.items() if _SECRET_ENV.search(k)}
    for v in env.values():
        if "://" in v:
            try:
                found.add(urlsplit(v).password or "")
            except ValueError:
                pass
    return sorted((s for s in found if len(s) >= _MIN_SECRET), key=len, reverse=True)


def redact(text: str) -> str:
    for secret in _known_secrets:
        text = text.replace(secret, MASK)
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {
            str(k): MASK if _SENSITIVE_KEY.search(str(k)) else _redact_value(v)
            for k, v in value.items()
        }
    if isinstance(value, list | tuple | set):
        return [_redact_value(v) for v in value]
    if value is None or isinstance(value, bool | int | float):
        return value
    return redact(str(value))


# --- Formato ---

_STANDARD = set(vars(logging.LogRecord("", 0, "", 0, "", None, None))) | {"message", "asctime"}


class _ContextFilter(logging.Filter):
    """Copia el contexto al registro en el hilo que emite (las herramientas corren en otro)."""

    def filter(self, record: logging.LogRecord) -> bool:
        for key, value in _context.get({}).items():
            if not hasattr(record, key):
                setattr(record, key, value)
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        line: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        line.update({k: v for k, v in vars(record).items() if k not in _STANDARD})
        if record.exc_info:
            line["exc"] = self.formatException(record.exc_info)
        return json.dumps(_redact_value(line), ensure_ascii=False)


def configure(stream: TextIO | None = None) -> None:
    """Instala el handler JSON en el logger vigil_investigate. Idempotente."""
    level = get_env("VIGIL_LOG_LEVEL", "WARNING").upper()
    if level not in logging.getLevelNamesMapping():
        raise ValueError(f"VIGIL_LOG_LEVEL no válido: {level}")
    path = get_env("VIGIL_LOG_FILE")
    handler = (
        logging.FileHandler(path, encoding="utf-8")
        if path and stream is None
        else logging.StreamHandler(stream or sys.stderr)
    )
    handler.addFilter(_ContextFilter())
    handler.setFormatter(JsonFormatter())

    _known_secrets[:] = secrets_from_env(dict(os.environ))
    logger = logging.getLogger(LOGGER)
    for old in [h for h in logger.handlers if isinstance(h.formatter, JsonFormatter)]:
        logger.removeHandler(old)
        old.close()
    logger.addHandler(handler)
    logger.setLevel(level)
    # Al interrumpir una consulta, psycopg avisa por stderr de que la deshizo: es lo esperado.
    logging.getLogger("psycopg").addHandler(logging.NullHandler())
