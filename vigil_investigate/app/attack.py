"""Casos de uso de MITRE ATT&CK: cargar el catálogo y mapear técnicas en un caso."""

from pathlib import Path

from sqlalchemy.engine import Connection

from vigil_investigate.app.cases import _writable
from vigil_investigate.core import attack
from vigil_investigate.domain.attack import Catalog, TechniqueMapping, TelemetrySuggestion
from vigil_investigate.i18n import tr
from vigil_investigate.tools.mitre.catalog import MAX_BYTES, parse_bundle


def load_catalog(conn: Connection, path: Path, version: str | None = None) -> tuple[Catalog, bool]:
    """Carga el bundle STIX oficial. Devuelve el catálogo y si era nuevo."""
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(tr("El bundle supera el tamaño máximo"))
    catalog = parse_bundle(path.read_bytes(), version)
    return catalog, attack.load_catalog(conn, catalog)


def versions(conn: Connection) -> list[str]:
    return attack.versions(conn)


def propose_technique(
    conn: Connection,
    case_id: str,
    technique_id: str,
    justification: str,
    evidence_ids: tuple[str, ...] = (),
    tactic: str | None = None,
    proposed_by: str = "model",
) -> TechniqueMapping:
    _writable(conn, case_id)
    return attack.propose_mapping(
        conn, case_id, technique_id, justification, evidence_ids, tactic, proposed_by
    )


def confirm_technique(
    conn: Connection, case_id: str, mapping_id: str, analyst: str
) -> TechniqueMapping:
    _writable(conn, case_id)
    return attack.confirm_mapping(conn, case_id, mapping_id, analyst)


def missing_telemetry(
    conn: Connection, case_id: str
) -> tuple[list[TelemetrySuggestion], list[str]]:
    """Telemetría que ATT&CK usa para detectar las técnicas del caso y que el caso no tiene."""
    return attack.missing_telemetry(conn, case_id)
