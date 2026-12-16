"""`vigil review`: resumen para revisar, correcciones y decisión del analista (H5-05)."""

from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel
from sqlalchemy.engine import Connection

from vigil_investigate.app import reports
from vigil_investigate.core import review, states
from vigil_investigate.domain.assessment import AssessmentResult
from vigil_investigate.domain.models import Investigation
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger, signing
from vigil_investigate.i18n import tr
from vigil_investigate.reporting.models import ReportWarning
from vigil_investigate.reporting.validation import (
    ReportValidationError,
    report_warnings,
    validate_report,
)

Decision = Literal["approve", "escalate", "more"]
_TARGETS = {"approve": S.CERRADA, "escalate": S.ESCALADA, "more": S.RECOLECTANDO}
Correction = review.Correction
TransitionError = states.TransitionError


class ReviewView(BaseModel):
    case: Investigation
    assessment: AssessmentResult | None
    corrections: int  # correcciones del analista sobre la evaluación vigente
    escalation_reasons: list[str]
    report_issues: list[str]  # validaciones bloqueantes que impiden aprobar o escalar
    report_warnings: list[ReportWarning]


def _report_diagnostics(conn: Connection, case_id: str) -> tuple[list[str], list[ReportWarning]]:
    report = reports.build_incident_report(conn, case_id)
    try:
        warnings = validate_report(report, report)
    except ReportValidationError as e:
        return [f"{i.path} ({i.code}) {i.detail}" for i in e.issues], report_warnings(report)
    return [], warnings


def review_summary(conn: Connection, case_id: str) -> ReviewView:
    """Lo que el analista necesita para decidir. No cambia el caso."""
    case = states.get(conn, case_id)
    entries = ledger.entries(conn, case_id)
    entry = review.latest_assessment(entries)
    playbook = next((e for e in reversed(entries) if e.entry_type == "playbook_finished"), None)
    reviewable = case.state in (S.ANALIZADA, S.EN_REVISION)
    issues, warnings = _report_diagnostics(conn, case_id) if reviewable else ([], [])
    return ReviewView(
        case=case,
        assessment=AssessmentResult.model_validate(entry.content) if entry else None,
        corrections=sum(
            1 for e in entries if e.entry_type == "case_assessment" and "correction" in e.content
        ),
        escalation_reasons=list(playbook.content.get("escalation_reasons", [])) if playbook else [],
        report_issues=issues,
        report_warnings=warnings,
    )


def correct_case(
    conn: Connection, case_id: str, analyst: str, correction: Correction
) -> AssessmentResult:
    return review.correct(conn, case_id, analyst, correction)


def decide_case(
    conn: Connection,
    case_id: str,
    analyst: str,
    decision: Decision,
    reason: str | None = None,
    *,
    signer: Ed25519PrivateKey | None = None,
) -> Investigation:
    """Aprobar o escalar exige que el informe supere las validaciones bloqueantes y una clave
    de firma (VIGIL_SIGNING_KEY, o signer): deja la versión final del informe, inmutable y firmada.
    """
    if decision == "more":
        return review.decide(conn, case_id, analyst, _TARGETS[decision], reason)
    case = states.get(conn, case_id)
    if case.state not in (S.ANALIZADA, S.EN_REVISION):
        raise states.TransitionError(
            tr(
                "El caso {case_id} está {state}: solo se revisa un caso analizado",
                case_id=case_id,
                state=case.state,
            )
        )
    validate_report(*([reports.build_incident_report(conn, case_id)] * 2))
    signer = signer or signing.private_key_from_env()  # antes de cambiar nada
    with conn.begin_nested():
        case = review.decide(conn, case_id, analyst, _TARGETS[decision], reason)
        finals = {}
        for language in reports.LANGUAGES:
            report = reports.build_incident_report(conn, case_id, language=language)
            report.warnings = validate_report(report, report)
            finals[language] = report.to_json()
        review.finalize(conn, case_id, finals, signer)
    return case
