"""Contexto de activos (H5-07, PRD §5.12): inventario importado desde CSV o YAML.

El inventario es global. Al investigar, el equipo de la alerta se busca aquí. La copia que usa
cada caso queda en su ledger (asset_context): la criticidad la da el inventario, nunca la
alerta, y alimenta la matriz de severidad (impacto observado × criticidad).
"""

import csv
import hashlib
import io
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import sqlalchemy as sa
import yaml
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, ValidationError, field_validator
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import Connection

from vigil_investigate.domain.models import Severity
from vigil_investigate.i18n import tr
from vigil_investigate.storage.tables import asset

MAX_BYTES = 10 * 1024 * 1024
MAX_ASSETS = 50_000
_BATCH = 1000  # 9 columnas por fila: lejos del límite de 65 535 parámetros
_Text = Annotated[str, Field(min_length=1, max_length=256)]


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    hostname: _Text
    criticality: Severity
    ip: IPvAnyAddress | None = None
    os: _Text | None = None
    function: _Text | None = None
    owner: _Text | None = None
    internet_exposed: bool = False

    @field_validator("hostname", "criticality", mode="before")
    @classmethod
    def _lower(cls, value: Any) -> Any:
        # Los equipos se comparan sin distinguir mayúsculas, como en DNS.
        return value.strip().lower() if isinstance(value, str) else value


def _rows(path: Path, data: bytes) -> list[dict]:
    text = data.decode("utf-8-sig")
    if path.suffix.lower() == ".csv":
        # Celda vacía = sin dato: se aplica el valor por omisión.
        return [{k: v for k, v in row.items() if v} for row in csv.DictReader(io.StringIO(text))]
    if path.suffix.lower() in (".yaml", ".yml"):
        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict) and set(loaded) == {"assets"}:
            loaded = loaded["assets"]
        if not isinstance(loaded, list) or not all(isinstance(r, dict) for r in loaded):
            raise ValueError(tr("El YAML debe ser una lista de activos (o assets: [...])"))
        return loaded
    raise ValueError(tr("El inventario debe ser .csv, .yaml o .yml"))


def parse_inventory(path: Path) -> tuple[list[Asset], str]:
    """Valida todo el archivo antes de importar nada. Devuelve los activos y su SHA-256."""
    path = path.expanduser()
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(tr("El inventario supera el tamaño máximo (10 MB)"))
    data = path.read_bytes()
    rows = _rows(path, data)
    if not rows:
        raise ValueError(tr("El inventario no tiene activos"))
    if len(rows) > MAX_ASSETS:
        raise ValueError(tr("El inventario supera {max_assets} activos", max_assets=MAX_ASSETS))
    assets, seen = [], set()
    for n, row in enumerate(rows, start=1):
        try:
            item = Asset.model_validate(row)
        except ValidationError as e:
            problems = "; ".join(
                f"{'.'.join(map(str, err['loc'])) or 'fila'}: {err['msg']}" for err in e.errors()
            )
            raise ValueError(tr("Activo {n}: {problems}", n=n, problems=problems)) from None
        if item.hostname in seen:
            raise ValueError(
                tr("Activo {n}: {hostname} está repetido", n=n, hostname=item.hostname)
            )
        seen.add(item.hostname)
        assets.append(item)
    return assets, hashlib.sha256(data).hexdigest()


def import_inventory(conn: Connection, path: Path) -> tuple[int, int]:
    """Inserta o actualiza por nombre de equipo. Devuelve (nuevos, actualizados)."""
    assets, digest = parse_inventory(path)
    now = datetime.now(UTC)
    rows = [
        a.model_dump(mode="json") | {"source_sha256": digest, "updated_at": now} for a in assets
    ]
    updated = 0
    for start in range(0, len(rows), _BATCH):
        batch = rows[start : start + _BATCH]
        names = [r["hostname"] for r in batch]
        updated += len(
            conn.execute(sa.select(asset.c.hostname).where(asset.c.hostname.in_(names))).all()
        )
        stmt = insert(asset).values(batch)
        conn.execute(
            stmt.on_conflict_do_update(
                index_elements=[asset.c.hostname],
                set_={c: stmt.excluded[c] for c in batch[0] if c != "hostname"},
            )
        )
    return len(rows) - updated, updated


_COLUMNS = [asset.c[name] for name in Asset.model_fields]


def find(conn: Connection, hostname: str) -> Asset | None:
    row = conn.execute(
        sa.select(*_COLUMNS).where(asset.c.hostname == hostname.strip().lower())
    ).one_or_none()
    return Asset.model_validate(row._asdict()) if row else None


def list_assets(conn: Connection) -> list[Asset]:
    rows = conn.execute(sa.select(*_COLUMNS).order_by(asset.c.hostname))
    return [Asset.model_validate(r._asdict()) for r in rows]
