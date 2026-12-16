"""Caso de uso: verificar la integridad de un caso (vigil verify).

Recalcula la cadena del ledger y el hash de cada original del almacén. En un caso aprobado
comprueba además la versión final del informe contra sus hashes del ledger y la firma Ed25519
de esa entrada, con la clave pública del entorno (nunca con una guardada en la base). Las
acciones del agente tienen que llevar a la petición del usuario que las originó (H6-15).
"""

import hashlib
from pathlib import Path

import sqlalchemy as sa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel
from sqlalchemy.engine import Connection

from vigil_investigate.app import trace
from vigil_investigate.app.workspace import Workspace
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.domain.models import LedgerEntry
from vigil_investigate.evidence import ledger, signing
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.i18n import tr
from vigil_investigate.storage.tables import artifact, final_report, investigation


class VerifyReport(BaseModel):
    case_id: str
    ledger_entries: int
    artifacts: int
    problems: list[str]
    signed_by: str | None = None  # huella de la clave si la firma es válida
    agent_actions: list[trace.AgentAction] = []

    @property
    def ok(self) -> bool:
        return not self.problems


def _final_problems(
    conn: Connection, case_id: str, chain: list[LedgerEntry], public: Ed25519PublicKey | None
) -> tuple[list[str], str | None]:
    final = next((e for e in reversed(chain) if e.entry_type == "report_final"), None)
    if final is None:
        return [], None
    problems = []
    rows = conn.execute(
        sa.select(final_report.c.language, final_report.c.sha256, final_report.c.content).where(
            final_report.c.investigation_id == case_id
        )
    )
    stored = {r.language: r for r in rows}
    for language, meta in final.content.get("reports", {}).items():
        row = stored.pop(language, None)
        if row is None:
            problems.append(tr("versión final ({language}): falta en la base", language=language))
        elif hashlib.sha256(row.content.encode("utf-8")).hexdigest() != meta.get("sha256"):
            problems.append(
                tr(
                    "versión final ({language}): no coincide con su hash del ledger",
                    language=language,
                )
            )
    problems += [
        tr("versión final ({language}): no figura en el ledger", language=lang) for lang in stored
    ]

    signature = next(
        (
            e
            for e in chain
            if e.entry_type == "report_signature" and e.content.get("signed_seq") == final.seq
        ),
        None,
    )
    if signature is None:
        return [*problems, tr("la versión final no está firmada")], None
    if signature.content.get("signed_hash") != final.entry_hash:
        return [*problems, tr("la firma no corresponde a la versión final")], None
    if public is None:
        return [
            *problems,
            tr("firma sin comprobar: falta VIGIL_SIGNING_PUBLIC_KEY (o VIGIL_SIGNING_KEY)"),
        ], None
    if error := signing.check(public, case_id, signature.content):
        return [*problems, tr("firma: {error}", error=error)], None
    return problems, signing.fingerprint(public)


def verify_case(
    conn: Connection,
    store: ArtifactStore,
    case_id: str,
    public_key: Ed25519PublicKey | None = None,
) -> VerifyReport:
    state = conn.execute(
        sa.select(investigation.c.state).where(investigation.c.id == case_id)
    ).scalar_one_or_none()
    if state is None:
        raise LookupError(tr("No existe el caso {case_id}", case_id=case_id))

    chain = ledger.entries(conn, case_id)
    problems = [f"ledger, {p}" for p in ledger.verify_chain(chain)]

    agent_actions, trace_problems = trace.check(chain)
    problems += trace_problems

    files = conn.execute(
        sa.select(artifact.c.id, artifact.c.name, artifact.c.sha256)
        .where(artifact.c.investigation_id == case_id)
        .order_by(artifact.c.id)
    ).all()
    for f in files:
        try:
            intact = store.verify(f.sha256)
        except FileNotFoundError:
            problems.append(
                tr("artefacto {id} ({name}): falta el original en el almacén", id=f.id, name=f.name)
            )
            continue
        if not intact:
            problems.append(
                tr(
                    "artefacto {id} ({name}): el original no coincide con su SHA-256",
                    id=f.id,
                    name=f.name,
                )
            )

    final_problems, signed_by = _final_problems(conn, case_id, chain, public_key)
    problems += final_problems
    approved = any(e.entry_type == "report_final" for e in chain)
    if state in (S.CERRADA, S.ESCALADA) and not approved:
        problems.append(tr("caso aprobado sin versión final firmada"))
    return VerifyReport(
        case_id=case_id,
        ledger_entries=len(chain),
        artifacts=len(files),
        problems=problems,
        signed_by=signed_by,
        agent_actions=agent_actions,
    )


def verify_with_env_key(conn: Connection, store: ArtifactStore, case_id: str) -> VerifyReport:
    """verify_case con la clave pública del entorno (VIGIL_SIGNING_PUBLIC_KEY o VIGIL_SIGNING_KEY)."""
    return verify_case(conn, store, case_id, signing.public_key_from_env())


def verify(case_id: str) -> VerifyReport:
    """verify_case con la configuración del entorno (VIGIL_DATABASE_URL, VIGIL_ARTIFACT_DIR)."""
    ws = Workspace.from_env()
    try:
        with ws.transaction() as conn:
            return verify_with_env_key(conn, ws.store, case_id)
    finally:
        ws.close()


def generate_signing_key(path: Path) -> str:
    """Crea la clave Ed25519 de firma (path y path.pub) y devuelve su huella."""
    return signing.generate(path)
