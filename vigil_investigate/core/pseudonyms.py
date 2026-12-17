"""Seudonimización para la política "remoto con seudonimización" (H3-13, diseño técnico §9).

Antes de enviar un caso a un proveedor remoto se reemplazan por seudónimos (HOST-1, USER-2…):
- los usuarios y equipos conocidos del caso: los de sus eventos y los de la alerta;
- los correos, las IP no públicas y los dominios internos que aparezcan en el texto.

Las IP públicas y los hashes quedan tal cual: son los IOC que se analizan. La respuesta del
modelo se restaura antes de usarla, así que el resto del sistema solo ve valores reales.

Los seudónimos se numeran por orden de aparición en los mensajes. Como cada llamada reenvía
la conversación entera, el mismo valor recibe el mismo seudónimo en todas las llamadas del
caso, sin guardar la tabla en ningún sitio.
"""

import json
import re
from collections.abc import Iterable
from ipaddress import ip_address
from typing import Any

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.llm.base import LLMResponse, Message, ToolCall
from vigil_investigate.storage.tables import alert, event
from vigil_investigate.tools.intel.guards import internal_suffixes

MAX_KNOWN = 10_000
_ALERT_FIELDS = ("target_account", "target_host", "user", "host", "hostname", "username")
_EMAIL = re.compile(
    r"(?<![\w.+%-])[\w.+%-]{1,64}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}(?![\w-])", re.IGNORECASE
)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]|\.\d)")
_DOMAIN = re.compile(r"(?<![\w.@/-])(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}(?![\w-]|\.\w)", re.IGNORECASE)
# El comienzo de palabra cuenta también tras un escape de JSON: en "\\nana", la "n" no es del nombre.
_ESCAPED = r"(?<=\\[nrtbf])|(?<=\\u[0-9a-f]{4})"
_TOKEN = re.compile(rf"(?:\b|{_ESCAPED})(?:USER|HOST|EMAIL|IP|DOMAIN)-\d+\b")

_PARTIAL = re.compile(r"[A-Z]+(?:-\d*)?$")


def known_entities(conn: Connection, case_id: str) -> dict[str, str]:
    """valor → tipo ("user" o "host") de los usuarios y equipos del caso."""
    known: dict[str, str] = {}
    for column, kind in ((event.c.user, "user"), (event.c.host, "host")):
        rows = conn.execute(
            sa.select(column)
            .where(event.c.investigation_id == case_id, column.is_not(None))
            .distinct()
            .limit(MAX_KNOWN)
        )
        known |= {value: kind for (value,) in rows}
    for (payload,) in conn.execute(
        sa.select(alert.c.payload).where(alert.c.investigation_id == case_id)
    ):
        for field in _ALERT_FIELDS:
            value = payload.get(field) if isinstance(payload, dict) else None
            if isinstance(value, str):
                known.setdefault(value, "host" if "host" in field else "user")
    return known


class Pseudonymizer:
    def __init__(self, known: dict[str, str], suffixes: Iterable[str] | None = None) -> None:
        self._suffixes = tuple(internal_suffixes() if suffixes is None else suffixes)
        # forma en el texto (casefold) → (tipo, valor canónico)
        self._kind: dict[str, tuple[str, str]] = {}
        for value, kind in known.items():
            value = value.strip()
            if len(value) < 2:
                continue  # "-" o una letra suelta reemplazarían texto cualquiera
            # También la forma escapada en JSON: "CORP\\ana" aparece como "CORP\\\\ana".
            for form in {value, json.dumps(value, ensure_ascii=False)[1:-1]}:
                self._kind.setdefault(form.casefold(), (kind, value))
        forms = sorted(self._kind, key=len, reverse=True)  # el más largo primero
        self._known = (
            re.compile(
                rf"(?:(?<![\w@-])|{_ESCAPED})"
                r"(?:" + "|".join(re.escape(f) for f in forms) + r")(?![\w@-])",
                re.IGNORECASE,
            )
            if forms
            else None
        )
        self.forward: dict[tuple[str, str], str] = {}  # (tipo, valor normalizado) → seudónimo
        self.backward: dict[str, str] = {}  # seudónimo → valor original

    def _token(self, kind: str, value: str) -> str:
        key = (kind, value.casefold())
        token = self.forward.get(key)
        if token is None:
            count = sum(1 for k in self.forward if k[0] == kind) + 1
            token = f"{kind.upper()}-{count}"
            self.forward[key] = token
            self.backward[token] = value
        return token

    def _internal(self, domain: str) -> bool:
        d = domain.lower().rstrip(".")
        return any(d == s or d.endswith("." + s) for s in self._suffixes)

    def text(self, text: str) -> str:
        text = _EMAIL.sub(lambda m: self._token("email", m[0]), text)
        if self._known is not None:
            text = self._known.sub(lambda m: self._token(*self._kind[m[0].casefold()]), text)

        def ip(m: re.Match) -> str:
            try:
                public = ip_address(m[0]).is_global
            except ValueError:
                return m[0]
            return m[0] if public else self._token("ip", m[0])

        text = _IPV4.sub(ip, text)
        # shortcut: las IPv6 no se seudonimizan aún; los logs del proyecto usan IPv4.
        return _DOMAIN.sub(
            lambda m: self._token("domain", m[0]) if self._internal(m[0]) else m[0], text
        )

    def _value(self, value: Any, fn) -> Any:
        if isinstance(value, str):
            return fn(value)
        if isinstance(value, list):
            return [self._value(v, fn) for v in value]
        if isinstance(value, dict):
            return {k: self._value(v, fn) for k, v in value.items()}
        return value

    def messages(self, messages: Iterable[Message]) -> list[Message]:
        out = []
        for m in messages:
            calls = [
                c.model_copy(update={"arguments": self._value(c.arguments, self.text)})
                for c in m.tool_calls
            ]
            content = self.text(m.content) if m.content is not None else None
            out.append(m.model_copy(update={"content": content, "tool_calls": calls}))
        return out

    def restore_text(self, text: str) -> str:
        return _TOKEN.sub(lambda m: self.backward.get(m[0], m[0]), text)

    def restore_partial(self, text: str) -> str:
        """Un texto que aún se está recibiendo. Retiene el final si puede ser medio seudónimo:
        USER-1 puede acabar siendo USER-12."""
        return self.restore_text(_PARTIAL.sub("", text))

    def _restore_content(self, content: str) -> str:
        # Un JSON se restaura por valores: "CORP\\ana" debe volver escapado, no roto.
        try:
            parsed = json.loads(content)
        except ValueError:
            return self.restore_text(content)
        if not isinstance(parsed, dict | list):
            return self.restore_text(content)
        return json.dumps(self._value(parsed, self.restore_text), ensure_ascii=False)

    def restore(self, response: LLMResponse) -> LLMResponse:
        calls = [
            ToolCall(id=c.id, name=c.name, arguments=self._value(c.arguments, self.restore_text))
            for c in response.tool_calls
        ]
        return response.model_copy(
            update={
                "content": (
                    self._restore_content(response.content)
                    if response.content is not None
                    else None
                ),
                "tool_calls": calls,
                "structured": self._value(response.structured, self.restore_text),
            }
        )
