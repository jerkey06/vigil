"""Abre un caso local desde una alerta y ejecuta el playbook de su categoría."""

import json
import re
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, BinaryIO, Literal

import sqlalchemy as sa
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    IPvAnyAddress,
    StringConstraints,
    field_validator,
    model_validator,
)
from sqlalchemy.engine import Connection

from vigil_investigate.app import assets, cases
from vigil_investigate.core.ingest import ingest
from vigil_investigate.core.playbook_runner import TelemetryGap
from vigil_investigate.domain.assessment import AssessmentFacts
from vigil_investigate.domain.models import Alert, DataPolicy
from vigil_investigate.domain.models import InvestigationState as State
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.citations import read_citations
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.i18n import tr
from vigil_investigate.pcap.queue import MAX_CAPTURE_BYTES
from vigil_investigate.playbooks import builtin_definition, builtin_ids
from vigil_investigate.playbooks.schema import load_playbook
from vigil_investigate.storage.tables import alert
from vigil_investigate.tools.intel import IntelProvider
from vigil_investigate.tools.ioc import ioc_id
from vigil_investigate.tools.logs import (
    linux_auth,
    powershell,
    structured,
    sysmon,
    web_access,
    windows_security,
)

_MAX_ALERT_BYTES = 1024 * 1024
Source = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]
FileHash = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        pattern=r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$",
    ),
]
# Categoría de la alerta → playbook incluido con el paquete.
PLAYBOOKS = {
    "authentication_failure": "brute-force",
    "suspicious_powershell": "suspicious-powershell",
    "malware_hash": "malware-hash",
    "suspicious_network_connection": "suspicious-network-connection",
    "phishing": "phishing",
}
_ARTIFACT_PLAYBOOKS = {"suspicious-network-connection", "phishing"}
OBSERVATION_LABELS = {
    "brute-force": {
        "failures": "fallos de inicio de sesión",
        "success_after": "inicios de sesión correctos después de los fallos",
    },
    "suspicious-powershell": {
        "script_blocks": "bloques de PowerShell",
        "sigma": "coincidencias de reglas Sigma",
    },
    "malware-hash": {"executions": "ejecuciones del archivo con el hash de la alerta"},
    "suspicious-network-connection": {"capture": "paquetes"},
    "phishing": {"mail": "cabeceras"},
}
# Proveedor del log de Windows → parser. Sin proveedor reconocido, Seguridad.
_WINDOWS_PARSERS = {
    windows_security.PROVIDER: windows_security.NAME,
    sysmon.PROVIDER: sysmon.NAME,
    powershell.PROVIDER: powershell.NAME,
}
_WINDOWS_SUFFIXES = {".evtx", ".xml"}


class _Window(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    start: AwareDatetime | None = None
    end: AwareDatetime | None = None

    @model_validator(mode="after")
    def _ordered(self) -> "_Window":
        if self.start is not None and self.end is not None and self.start >= self.end:
            raise ValueError(tr("window.start debe ser anterior a window.end"))
        return self


class _AlertInput(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)

    alert_category: Literal[
        "authentication_failure",
        "suspicious_powershell",
        "malware_hash",
        "suspicious_network_connection",
        "phishing",
    ]
    source: Source = "json"
    rule: Label | None = None
    source_ip: IPvAnyAddress | None = None
    target_account: Label | None = None
    target_host: Label | None = None
    file_hash: FileHash | None = None
    detected_at: AwareDatetime | None = None
    window: _Window | None = None

    @field_validator("file_hash")
    @classmethod
    def _lower(cls, value: str | None) -> str | None:
        return value.lower() if value else value


class InvestigationRun(cases.CaseStatus):
    missing_data: list[str]
    telemetry_gaps: list[TelemetryGap]
    escalation_reasons: list[str]


def list_playbooks() -> list[tuple[str, int]]:
    definitions = (load_playbook(builtin_definition(name)) for name in builtin_ids())
    return [(item.id, item.version) for item in definitions]


def _read_alert(path: Path) -> tuple[bytes, dict, _AlertInput]:
    with path.open("rb") as source:
        raw = source.read(_MAX_ALERT_BYTES + 1)
    if len(raw) > _MAX_ALERT_BYTES:
        raise ValueError(tr("La alerta supera 1 MiB"))
    try:
        payload = json.loads(raw.decode("utf-8-sig"))
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        encoded.encode("utf-8")
    except (ValueError, RecursionError):
        raise ValueError(tr("La alerta debe ser un objeto JSON válido en UTF-8")) from None
    return raw, payload, _AlertInput.model_validate(payload)


def evidence_record_count(tool: str | None, content: dict) -> int | None:
    """Cuenta registros observables en una salida citada, incluso si no hubo indicios."""
    if tool == "pcap.analyze":
        packets = content.get("packets")
        return packets if type(packets) is int and packets >= 0 else None
    field = "headers" if tool == "email.analyze" else "events"
    records = content.get(field, content.get("matches"))
    return len(records) if isinstance(records, list) else None


def _observation(playbook: str, step: str, tool: str, content: dict) -> str | None:
    records = evidence_record_count(tool, content)
    if not records:
        return None
    if playbook == "suspicious-network-connection" and step == "capture":
        claim = f"La captura contiene {records} paquetes."
        if content["analysis"]["findings"]:
            claim += " El análisis registró indicios de red referenciados por trama."
        return claim
    if playbook == "phishing" and step == "mail":
        claim = "Se analizaron las cabeceras del correo original."
        if content["sender_mismatches"]:
            claim += " Se observaron discrepancias de dominio."
        if any(
            item["method"] == "dmarc" and item["result"] == "fail"
            for item in content["authentication_claims"]
        ):
            claim += " El correo declara un fallo DMARC."
        return claim
    label = OBSERVATION_LABELS.get(playbook, {}).get(step)
    if label is None:
        return None
    return f"La consulta registró {records} {label}."


def _record_observations(conn: Connection, case_id: str, playbook: str) -> tuple[str, ...]:
    allowed = {"ok", "partial"} if playbook in _ARTIFACT_PLAYBOOKS else {"ok"}
    observed = []
    for entry in ledger.entries(conn, case_id):
        if entry.entry_type != "playbook_step" or entry.content["status"] not in allowed:
            continue
        refs = entry.content["evidence_ids"]
        cited, _ = read_citations(conn, case_id, refs)
        for ref, content in cited.items():
            claim = _observation(playbook, entry.content["step_id"], entry.content["tool"], content)
            if claim is None:
                continue
            result = cases.review_claim(
                conn,
                case_id,
                {
                    "claim": claim,
                    "kind": "observed",
                    "evidence_ids": [ref],
                    "entities": [],
                },
            )
            if result.status == "validated":
                observed.append(ref)
    return tuple(observed)


def _parser(path: Path, source: BinaryIO) -> str:
    suffix = path.suffix.lower()
    if suffix in _WINDOWS_SUFFIXES:
        found = windows_security.provider(source)
        return _WINDOWS_PARSERS.get(found or "", windows_security.NAME)
    if suffix == ".csv":
        return structured.APP_CSV
    if path.name.lower().endswith(".wazuh.json"):
        return structured.WAZUH

    preview = source.read(64 * 1024).decode("utf-8-sig", "replace")
    if suffix in {".json", ".jsonl", ".ndjson"} or preview.lstrip().startswith(("{", "[")):
        if "__REALTIME_TIMESTAMP" in preview and '"MESSAGE"' in preview:
            return linux_auth.NAME
        if (
            re.search(r'"_index"\s*:\s*"wazuh-', preview)
            or re.search(r'"(?:rule|decoder)"\s*:\s*\{', preview)
            and re.search(r'"(?:agent|manager)"\s*:\s*\{', preview)
        ):
            return structured.WAZUH
        return structured.APP_JSON
    if any(web_access.recognized(line) for line in preview.split("\n", 32)[:32]):
        return web_access.NAME
    return linux_auth.NAME


def _reputation(
    conn: Connection,
    store: ArtifactStore,
    case_id: str,
    artifact_id: str,
    file_hash: str | None,
    intel_providers: list[IntelProvider] | None,
) -> dict:
    """Reputación del hash de la alerta en los proveedores activados (VIGIL_INTEL_PROVIDERS).

    Solo sale el hash, nunca el archivo. Sin proveedores, intel.lookup queda como no
    disponible y el estado es "unverified".
    """
    if file_hash is None:
        return {"status": "unverified"}
    cases.run_tool(conn, store, case_id, "ioc.extract", {"artifact_id": artifact_id})
    run = cases.run_tool(
        conn,
        store,
        case_id,
        "intel.lookup",
        {"ioc_ids": [ioc_id("hash", file_hash)]},
        intel_providers=intel_providers,
    )
    results = (run.summary or {}).get("results") or []
    return {"status": results[0]["status"] if results else "unverified"}


def investigate_alert(
    conn: Connection,
    store: ArtifactStore,
    alert_path: Path,
    logs: Sequence[Path],
    analyst: str,
    *,
    artifact_path: Path | None = None,
    assess: bool = True,
    intel_providers: list[IntelProvider] | None = None,
    data_policy: DataPolicy = DataPolicy.LOCAL,
) -> InvestigationRun:
    """Conserva los originales y ejecuta solo el playbook local incluido con el paquete."""
    raw, payload, inputs = _read_alert(alert_path)
    playbook = PLAYBOOKS[inputs.alert_category]
    if artifact_path is not None:
        if playbook not in _ARTIFACT_PLAYBOOKS:
            raise ValueError(tr("--artifact se usa con suspicious_network_connection o phishing"))
        artifact_path = artifact_path.expanduser()
        if not artifact_path.is_file():
            raise ValueError(tr("--artifact debe apuntar a un archivo regular"))
        if (
            playbook == "suspicious-network-connection"
            and artifact_path.stat().st_size > MAX_CAPTURE_BYTES
        ):
            raise ValueError(tr("La captura supera el límite de 500 MB"))
    case = cases.open_case(conn, analyst, data_policy)
    original = cases.add_artifact(conn, store, case.id, alert_path, contents=raw)
    item = Alert(
        id=f"AL-{secrets.token_hex(6)}",
        investigation_id=case.id,
        source=inputs.source,
        rule=inputs.rule,
        payload=payload,
        received_at=datetime.now(UTC),
    )
    try:
        conn.execute(sa.insert(alert).values(**item.model_dump()))
    except sa.exc.DataError:
        raise ValueError(
            tr("La alerta contiene datos incompatibles con el almacenamiento")
        ) from None
    ledger.append(
        conn,
        case.id,
        "alert_received",
        {"alert_id": item.id, "artifact_id": original.id},
        created_at=item.received_at,
    )

    seen = set()
    for path in logs:
        log = cases.add_artifact(conn, store, case.id, path)
        with store.open(log.sha256) as source:
            parser = _parser(path, source)
        if (log.id, parser) not in seen:
            ingest(conn, store, case.id, log.id, parser)
            seen.add((log.id, parser))

    facts = payload | inputs.model_dump(mode="json")
    # Como la reputación, la criticidad la da el inventario: la alerta no puede traer la suya.
    facts.pop("asset", None)
    found = assets.find(conn, inputs.target_host) if inputs.target_host else None
    if found is not None:
        facts["asset"] = found.model_dump(mode="json")
        ledger.append(conn, case.id, "asset_context", {"asset": facts["asset"]})
    if playbook in _ARTIFACT_PLAYBOOKS:
        attached = (
            cases.add_artifact(conn, store, case.id, artifact_path)
            if artifact_path is not None
            else None
        )
        facts["artifact_id"] = attached.id if attached else None
    if playbook == "malware-hash":
        # La calcula la aplicación: la alerta no puede traer su propia reputación.
        facts["reputation"] = _reputation(
            conn, store, case.id, original.id, inputs.file_hash, intel_providers
        )
    result = cases.execute_playbook(conn, store, case.id, builtin_definition(playbook), facts)
    observed = _record_observations(conn, case.id, playbook)
    if assess and result.state == State.RECOLECTANDO:
        cases.assess_case(
            conn,
            case.id,
            AssessmentFacts(
                activity_observed=observed,
                asset_criticality=found.criticality if found else None,
            ),
        )
    return InvestigationRun(
        **cases.case_status(conn, case.id).model_dump(),
        missing_data=result.missing_data,
        telemetry_gaps=result.telemetry_gaps,
        escalation_reasons=result.escalation_reasons,
    )
