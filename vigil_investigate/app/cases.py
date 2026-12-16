"""Casos de uso del caso: abrir, adjuntar originales, ejecutar herramientas y consultar.

Cada función trabaja dentro de la transacción de conn; quien llama decide cuándo confirmar
(Workspace.transaction). La CLI y la API llaman aquí, nunca a core ni a storage.
"""

import logging
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from pydantic import BaseModel, JsonValue
from sqlalchemy.engine import Connection

from vigil_investigate.core import assessment, intel, policy, states
from vigil_investigate.core.findings import validate_finding
from vigil_investigate.core.playbook_runner import PlaybookResult, run_playbook
from vigil_investigate.core.tools import ToolRunner, default_registry
from vigil_investigate.domain.assessment import AssessmentFacts, AssessmentResult
from vigil_investigate.domain.findings import Claim, FindingResult
from vigil_investigate.domain.models import Artifact, DataPolicy, Investigation, ToolStatus
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.citations import read_citations
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.i18n import tr
from vigil_investigate.llm.base import LLMProvider, Message
from vigil_investigate.observability import log_context
from vigil_investigate.playbooks.schema import StepSelection, load_playbook
from vigil_investigate.settings import get_env
from vigil_investigate.storage.tables import artifact, evidence, investigation, tool_run
from vigil_investigate.tools.contract import ToolResult
from vigil_investigate.tools.intel import IntelProvider

log = logging.getLogger(__name__)

FINAL = {S.CERRADA, S.ESCALADA}


class ToolRunView(BaseModel):
    id: str
    tool_name: str
    status: ToolStatus | None
    evidence_ids: list[str]


class CaseStatus(BaseModel):
    case: Investigation
    reason: str | None  # motivo del último cambio de estado
    artifacts: list[Artifact]
    tool_runs: list[ToolRunView]


class EvidenceView(BaseModel):
    id: str
    kind: str
    tool_name: str
    content: dict[str, Any]


def default_policy() -> DataPolicy:
    """VIGIL_DATA_POLICY para los casos nuevos: local (por defecto) o remote."""
    raw = get_env("VIGIL_DATA_POLICY") or DataPolicy.LOCAL.value
    try:
        return DataPolicy(raw)
    except ValueError:
        raise ValueError(
            tr("VIGIL_DATA_POLICY debe ser local, remote_pseudonymized o remote: {raw!r}", raw=raw)
        ) from None


def open_case(
    conn: Connection, analyst: str | None, data_policy: DataPolicy | None = None
) -> Investigation:
    return states.create(conn, analyst, data_policy or default_policy())


def set_data_policy(
    conn: Connection,
    case_id: str,
    data_policy: DataPolicy,
    analyst: str,
    reason: str | None = None,
) -> Investigation:
    _writable(conn, case_id)
    return policy.set_policy(conn, case_id, data_policy, analyst, reason)


def list_cases(conn: Connection, limit: int = 50) -> list[Investigation]:
    rows = conn.execute(
        sa.select(investigation)
        .order_by(investigation.c.created_at.desc(), investigation.c.id.desc())
        .limit(limit)
    )
    return [Investigation.model_validate(r._asdict()) for r in rows]


def _writable(conn: Connection, case_id: str) -> None:
    case = states.get(conn, case_id)
    if case.state in FINAL:
        raise ValueError(
            tr(
                "El caso {case_id} está {case_state} y ya no admite cambios",
                case_id=case_id,
                case_state=case.state,
            )
        )


def add_artifact(
    conn: Connection,
    store: ArtifactStore,
    case_id: str,
    path: Path,
    *,
    contents: bytes | None = None,
) -> Artifact:
    """Registra el archivo en el caso. contents permite usar los bytes ya leídos."""
    _writable(conn, case_id)
    with path.open("rb") if contents is None else BytesIO(contents) as source:
        sha256, size = store.put(source)
    existing = conn.execute(
        sa.select(artifact).where(
            artifact.c.investigation_id == case_id, artifact.c.sha256 == sha256
        )
    ).first()
    if existing is not None:
        return Artifact.model_validate(existing._asdict())

    item = Artifact(
        id=f"ART-{secrets.token_hex(6)}",
        investigation_id=case_id,
        sha256=sha256,
        name=path.name,
        size_bytes=size,
        media_type="application/octet-stream",  # el tipo real lo detecta artifact.describe
        added_at=datetime.now(UTC),
    )
    conn.execute(sa.insert(artifact).values(**item.model_dump()))
    ledger.append(
        conn,
        case_id,
        "artifact_added",
        {"artifact_id": item.id, "name": item.name, "sha256": sha256, "size_bytes": size},
        created_at=item.added_at,
    )
    with log_context(case_id=case_id):
        log.info("original añadido", extra={"artifact_id": item.id, "size_bytes": size})
    return item


def approve_intel_lookup(
    conn: Connection, case_id: str, ioc_id: str, analyst: str, reason: str | None = None
) -> str:
    """Aprueba consultar fuera un IOC que lo requiere; devuelve su valor."""
    _writable(conn, case_id)
    return intel.approve_lookup(conn, case_id, ioc_id, analyst, reason).value


def run_tool(
    conn: Connection,
    store: ArtifactStore,
    case_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    intel_providers: list[IntelProvider] | None = None,
) -> ToolResult:
    _writable(conn, case_id)
    runner = ToolRunner(default_registry(), store, intel_providers=intel_providers)
    return runner.run(conn, case_id, tool_name, arguments)


def attach(
    conn: Connection, store: ArtifactStore, case_id: str, path: Path
) -> tuple[Artifact, dict[str, ToolResult]]:
    """Añade un original y lo describe; si es un correo, analiza también cabeceras y MIME."""
    item = add_artifact(conn, store, case_id, path)
    args = {"artifact_id": item.id}
    described = run_tool(conn, store, case_id, "artifact.describe", args)
    results = {"artifact.describe": described}
    if (
        Path(item.name).suffix.casefold() == ".eml"
        or described.summary.get("detected_type") == "email"
    ):
        results["email.analyze"] = run_tool(conn, store, case_id, "email.analyze", args)
    return item, results


def read_evidence(conn: Connection, case_id: str, evidence_id: str) -> EvidenceView:
    """Una evidencia del caso, solo si su contenido coincide con su hash."""
    cited, invalid = read_citations(conn, case_id, [evidence_id])
    if evidence_id in invalid:
        raise ValueError(
            tr("La evidencia {evidence_id} no coincide con su hash", evidence_id=evidence_id)
        )
    if evidence_id not in cited:
        raise LookupError(
            tr(
                "No existe la evidencia {evidence_id} en el caso {case_id}",
                evidence_id=evidence_id,
                case_id=case_id,
            )
        )
    kind, tool_name = conn.execute(
        sa.select(evidence.c.kind, tool_run.c.tool_name)
        .join(tool_run, tool_run.c.id == evidence.c.tool_run_id)
        .where(evidence.c.id == evidence_id)
    ).one()
    return EvidenceView(id=evidence_id, kind=kind, tool_name=tool_name, content=cited[evidence_id])


def case_status(conn: Connection, case_id: str) -> CaseStatus:
    case, reason = states.resume(conn, case_id)
    arts = conn.execute(
        sa.select(artifact)
        .where(artifact.c.investigation_id == case_id)
        .order_by(artifact.c.added_at)
    )
    evs: dict[str, list[str]] = {}
    for run_id, ev_id in conn.execute(
        sa.select(evidence.c.tool_run_id, evidence.c.id)
        .where(evidence.c.investigation_id == case_id)
        .order_by(evidence.c.created_at)
    ):
        evs.setdefault(run_id, []).append(ev_id)
    runs = conn.execute(
        sa.select(tool_run.c.id, tool_run.c.tool_name, tool_run.c.status)
        .where(tool_run.c.investigation_id == case_id)
        .order_by(tool_run.c.started_at)
    )
    return CaseStatus(
        case=case,
        reason=reason,
        artifacts=[Artifact.model_validate(a._asdict()) for a in arts],
        tool_runs=[
            ToolRunView(
                id=r.id, tool_name=r.tool_name, status=r.status, evidence_ids=evs.get(r.id, [])
            )
            for r in runs
        ],
    )


def execute_playbook(
    conn: Connection,
    store: ArtifactStore,
    case_id: str,
    definition: str,
    facts: dict[str, JsonValue],
    selection: StepSelection | None = None,
) -> PlaybookResult:
    """Valida el YAML y ejecuta el plan con los permisos de lectura del caso."""
    return run_playbook(
        conn,
        case_id,
        load_playbook(definition),
        facts,
        ToolRunner(default_registry(), store),
        selection,
    )


def review_claim(
    conn: Connection,
    case_id: str,
    proposal: Claim | dict[str, Any],
    *,
    provider: LLMProvider | None = None,
    messages: Sequence[Message] = (),
) -> FindingResult:
    """Comprueba una propuesta del caso y conserva sus intentos en el ledger."""
    _writable(conn, case_id)
    return validate_finding(conn, case_id, proposal, provider=provider, messages=messages)


def assess_case(
    conn: Connection,
    case_id: str,
    facts: AssessmentFacts,
    *,
    analyst: str | None = None,
) -> AssessmentResult:
    """Evalúa hechos confirmados y deja el caso analizado para revisión."""
    return assessment.assess_case(conn, case_id, facts, analyst=analyst)
