"""Trazabilidad de lo que decide el agente (H6-15), en el ledger del caso.

    user_request  la petición del usuario, una vez por mensaje y caso
    agent_action  cada herramienta que pidió el modelo: la petición que la originó, los
                  argumentos, quién la autorizó, cómo acabó y las entradas que produjo

Una acción que cambia algo se registra en la misma transacción que sus efectos: si no queda
registrada, tampoco ocurre. `vigil verify` comprueba que cada acción lleve a su petición.
"""

import hashlib
import json
from typing import Any, Literal

import sqlalchemy as sa
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy.engine import Connection

from vigil_investigate.domain.models import LedgerEntry
from vigil_investigate.evidence import ledger
from vigil_investigate.i18n import tr
from vigil_investigate.observability import redact
from vigil_investigate.storage.tables import ledger_entry

REQUEST, ACTION = "user_request", "agent_action"
MAX_TEXT = 4000
MAX_ERROR = 300

# ok; refused: no la autorizó el usuario; failed: no válida o falló; interrupted: la cortó el
# usuario. Salvo con ok, no cambió nada.
Outcome = Literal["ok", "refused", "failed", "interrupted"]
# read: lectura, no necesita permiso; user: lo confirmó; auto: agent.permissions = "auto".
Authorization = Literal["read", "user", "auto"]


class _Action(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_seq: int
    tool: str
    arguments: str | None  # JSON; None si no cabe: queda su hash
    arguments_sha256: str
    outcome: Outcome
    authorization: Authorization | None  # None si no llegó a autorizarse
    active_case: str | None  # caso activo después de la acción
    effects: tuple[int, int] | None  # primera y última entrada del ledger que produjo
    error: str | None


class AgentAction(BaseModel):
    """Una acción del agente, para quien audita."""

    seq: int
    request: str
    tool: str
    outcome: Outcome
    authorization: Authorization | None


def _clean(text: str) -> str:
    """Sin secretos, y sin lo que JSONB o UTF-8 no admiten. El ledger no se puede borrar."""
    return redact(text.replace("\x00", "")).encode("utf-8", "replace").decode("utf-8")


def _clean_value(value: Any) -> Any:
    if isinstance(value, str):
        return _clean(value)
    if isinstance(value, dict):
        return {_clean(str(k)): _clean_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_value(v) for v in value]
    return value


def last_seq(conn: Connection, case_id: str) -> int:
    return conn.execute(
        sa.select(sa.func.coalesce(sa.func.max(ledger_entry.c.seq), 0)).where(
            ledger_entry.c.investigation_id == case_id
        )
    ).scalar_one()


def record_request(conn: Connection, case_id: str, text: str, analyst: str) -> int:
    clean = _clean(text)
    content = {
        "text": clean[:MAX_TEXT],
        "truncated": len(clean) > MAX_TEXT,
        "analyst": _clean(analyst),
    }
    return ledger.append(conn, case_id, REQUEST, content).seq


def record_action(
    conn: Connection,
    case_id: str,
    *,
    request_seq: int,
    tool: str,
    arguments: dict[str, Any],
    outcome: Outcome,
    authorization: Authorization | None,
    active_case: str | None,
    effects: tuple[int, int] | None = None,
    error: str | None = None,
) -> None:
    # Texto y no objeto: los argumentos los propone el modelo y el ledger no admite floats.
    encoded = json.dumps(_clean_value(arguments), sort_keys=True, ensure_ascii=False)
    action = _Action(
        request_seq=request_seq,
        tool=_clean(tool)[:100],
        arguments=encoded if len(encoded) <= MAX_TEXT else None,
        arguments_sha256=hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
        outcome=outcome,
        authorization=authorization,
        active_case=active_case,
        effects=effects,
        error=_clean(error)[:MAX_ERROR] if error else None,
    )
    ledger.append(conn, case_id, ACTION, action.model_dump(mode="json"))


def check(chain: list[LedgerEntry]) -> tuple[list[AgentAction], list[str]]:
    """Las acciones del agente en el caso y los problemas de su registro."""
    requests = {
        e.seq: e.content["text"]
        for e in chain
        if e.entry_type == REQUEST and isinstance(e.content.get("text"), str)
    }
    actions, problems = [], []
    for entry in chain:
        if entry.entry_type != ACTION:
            continue
        try:
            action = _Action.model_validate(entry.content)
        except ValidationError:
            problems.append(tr("acción del agente {seq}: registro no válido", seq=entry.seq))
            continue
        request = requests.get(action.request_seq)
        if request is None or action.request_seq >= entry.seq:
            problems.append(
                tr("acción del agente {seq}: falta la petición que la originó", seq=entry.seq)
            )
            continue
        if action.effects and not 1 <= action.effects[0] <= action.effects[1] < entry.seq:
            problems.append(
                tr("acción del agente {seq}: sus efectos no están en el ledger", seq=entry.seq)
            )
        actions.append(
            AgentAction(
                seq=entry.seq,
                request=request,
                tool=action.tool,
                outcome=action.outcome,
                authorization=action.authorization,
            )
        )
    return actions, problems
