"""Historial de la conversación con el agente, persistente por caso (H6-17).

Guarda lo que el modelo necesita para seguir la conversación, con los valores reales: la
seudonimización se aplica al enviar. Quién puede recibirlo lo decide el agente con la
política guardada (H6-13).
"""

from dataclasses import dataclass
from datetime import UTC, datetime

import sqlalchemy as sa
from pydantic import TypeAdapter, ValidationError
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import Connection

from vigil_investigate.app.trace import clean_value
from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.llm.base import Message
from vigil_investigate.storage.tables import chat_history

_TURNS = TypeAdapter(list[list[Message]])


@dataclass(frozen=True)
class History:
    data_policy: DataPolicy
    turns: list[list[Message]]


def save(
    conn: Connection,
    case_id: str,
    analyst: str,
    data_policy: DataPolicy,
    turns: list[list[Message]],
) -> None:
    """Sustituye el historial del caso."""
    # shortcut: con dos sesiones a la vez sobre un caso gana la última que escribe.
    values = {
        "analyst": clean_value(analyst)[:128],
        "data_policy": data_policy,
        "turns": clean_value(_TURNS.dump_python(turns, mode="json")),  # sin secretos ni NUL
        "updated_at": datetime.now(UTC),
    }
    statement = insert(chat_history).values(investigation_id=case_id, **values)
    conn.execute(statement.on_conflict_do_update(index_elements=["investigation_id"], set_=values))


def load(conn: Connection, case_id: str) -> History | None:
    """None si no hay historial o no se puede leer: se empieza de cero."""
    row = conn.execute(
        sa.select(chat_history.c.data_policy, chat_history.c.turns).where(
            chat_history.c.investigation_id == case_id
        )
    ).one_or_none()
    if row is None:
        return None
    try:
        return History(row.data_policy, _TURNS.validate_python(row.turns))
    except ValidationError:
        return None


def latest(conn: Connection, analyst: str) -> str | None:
    """El caso de la última conversación del analista."""
    return conn.execute(
        sa.select(chat_history.c.investigation_id)
        .where(chat_history.c.analyst == clean_value(analyst)[:128])
        .order_by(chat_history.c.updated_at.desc())
        .limit(1)
    ).scalar_one_or_none()
