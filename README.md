<div align="center">

# VIGIL

**AUTONOMOUS SECURITY INVESTIGATION AGENT**

*Every alert has a story. VIGIL finds it.*

VIGIL monitors signals, investigates alerts, and correlates evidence to help you understand
what is happening across your infrastructure.

[![CI](https://github.com/jerkey06/vigil/actions/workflows/ci.yml/badge.svg)](https://github.com/jerkey06/vigil/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![PostgreSQL 18](https://img.shields.io/badge/PostgreSQL-18-4169E1.svg?logo=postgresql&logoColor=white)](compose.yaml)
[![Status: v0.1.0.dev0](https://img.shields.io/badge/status-pre--release-orange.svg)](vigil_investigate/__init__.py)
[![Ruff](https://img.shields.io/badge/lint-ruff-261230.svg)](https://github.com/astral-sh/ruff)

[User guide](docs/guia-usuario.md) ·
[Extensions](docs/extension.md) ·
[Technical design](docs/diseno-tecnico.md) ·
[Product requirements](docs/prd.md) ·
[Contributing](CONTRIBUTING.md) ·
[Security](SECURITY.md)

</div>

---

VIGIL is an open-source security investigation agent. It investigates alerts and correlates
evidence from logs, packet captures, and email using versioned playbooks. Every original file
and tool result is recorded in a tamper-evident, hash-chained *Evidence Ledger*. Every claim
in a report must cite that evidence. A human analyst closes or escalates each case, and the
final report is signed with Ed25519. The agent never takes response actions: it does not
block, delete, or isolate anything. It sends no data externally unless configured to do so.
The report supports Spanish and English.

## Contents

- [Why VIGIL](#why-vigil)
- [Features](#features)
- [How it works](#how-it-works)
- [In action](#in-action)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Included playbooks](#included-playbooks)
- [Supported data sources](#supported-data-sources)
- [Security and privacy](#security-and-privacy)
- [Quality and evaluation](#quality-and-evaluation)
- [Architecture](#architecture)
- [Configuration](#configuration)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License and notices](#license-and-notices)

## Why VIGIL

Security teams repeat the same steps for many alerts:

- open the logs;
- filter by host and time window;
- check an IP address's reputation;
- copy evidence into a report.

LLM-only assistants can speed this up, but their conclusions are difficult to audit.

VIGIL takes a different approach:

- **The procedure is deterministic.** Each alert category runs a versioned YAML playbook
  that can be reviewed in a pull request.
- **Evidence comes first.** A claim without valid evidence in the ledger cannot appear in the
  report.
- **Missing data never means nothing happened.** If telemetry is missing, the case moves to
  `ESPERANDO_ANALISTA` and the report states what is missing.
- **A human makes the decision.** The agent recommends; the analyst approves, corrects, or
  escalates. Each correction is recorded with its rationale.

## Features

| | |
| --- | --- |
| 🔎 **Guided investigations** | Five playbooks (brute force, suspicious PowerShell, malware hash, suspicious network connection, and phishing) with explicit escalation conditions |
| 🧾 **Evidence Ledger** | Append-only SHA-256 hash chain with content-addressed originals. `vigil verify` detects tampering |
| ✍️ **Signed reports** | 15 sections in Spanish or English, exportable to JSON, PDF, and DOCX (with an institutional template). IOC values are defanged (`hxxp`, `[.]`), and approved reports receive an Ed25519 signature |
| 🧠 **Optional, bounded LLM** | OpenRouter or a local model (Ollama or another OpenAI-compatible server). The model proposes; the application validates every claim and tool call |
| 🕵️ **Privacy by design** | Three data policies: `local`, `remote_pseudonymized`, and `remote`. Under pseudonymization, users, hosts, IPs, and internal domains are replaced before sending |
| 🌐 **Threat intelligence** | AlienVault OTX and VirusTotal, with caching, quotas, and cautious aggregation. One source alone is not sufficient corroboration |
| 🎯 **MITRE ATT&CK and Sigma** | Versioned ATT&CK catalog and SigmaHQ rules evaluated by a dedicated engine, with author attribution |
| 📦 **Isolated packet capture analysis** | TShark runs in a read-only, unprivileged container without network access and with CPU and memory limits |
| 🏢 **Asset context** | A CSV or YAML inventory supplies asset criticality, which can raise severity and escalation |
| 🔌 **CLI and local API** | Typer and Rich CLI, plus a loopback-only FastAPI service protected by a Bearer token |
| 💾 **Verifiable backup** | Database and original-file backup and restore, with a SHA-256 manifest |

## How it works

```mermaid
flowchart LR
    A[JSON alert] --> P{Playbook<br/>by category}
    L[Logs, PCAP, .eml] --> I[Ingest and<br/>OCSF normalization]
    I --> S[(Original file store<br/>SHA-256)]
    I --> E[(Events)]
    P --> T[Approved local tools<br/>logs.query · sigma · pcap<br/>email · intel]
    E --> T
    T --> LG[(Evidence Ledger<br/>hash chain)]
    LG --> EV[Assessment<br/>classification · confidence<br/>severity · escalation]
    EV --> R{Analyst<br/>review}
    R -->|approve / escalate| F[Final report<br/>Ed25519 signed]
    R -->|correct| EV
    R -->|investigate further| P
```

Each case follows an explicit state machine; invalid transitions are rejected:

```mermaid
stateDiagram-v2
    [*] --> RECIBIDA
    RECIBIDA --> PLANIFICADA
    PLANIFICADA --> RECOLECTANDO
    PLANIFICADA --> ESPERANDO_ANALISTA
    RECOLECTANDO --> ANALIZADA
    RECOLECTANDO --> ESPERANDO_ANALISTA
    ESPERANDO_ANALISTA --> RECOLECTANDO
    ESPERANDO_ANALISTA --> ANALIZADA
    ANALIZADA --> EN_REVISION
    EN_REVISION --> CERRADA
    EN_REVISION --> ESCALADA
    EN_REVISION --> RECOLECTANDO
    CERRADA --> [*]
    ESCALADA --> [*]
```

## In action

These captures show a real run of the bundled synthetic SSH brute-force scenario. The
investigation starts as `inconclusive`; the analyst then records an explicit correction and
escalates the case. The final report is generated in English and its signature and evidence
ledger are verified.

**1. Investigate.** VIGIL runs the playbook against the synthetic alert and log file.

<img src="docs/img/cli-investigate.svg" alt="Real VIGIL CLI output investigating synthetic case INC-00001" width="100%">

**2. Review.** The analyst records the corrected classification and escalation rationale.

<img src="docs/img/cli-review.svg" alt="Real VIGIL CLI output showing analyst review and escalation" width="100%">

**3. Verify.** VIGIL confirms the ledger, artifacts, and signed final report are intact.

<img src="docs/img/cli-verify.svg" alt="Real VIGIL CLI output verifying the signed case" width="100%">

**4. Report.** The PDF has 15 sections. Findings cite evidence and ledger entries, originals
include their SHA-256 hashes, and IOC values are defanged (for example, `auth[.]log`).

<table>
  <tr>
    <td width="50%"><img src="docs/img/informe-resumen.png" alt="First page of the PDF report"></td>
    <td width="50%"><img src="docs/img/informe-evidencias.png" alt="Evidence and original-file details in the PDF report"></td>
  </tr>
</table>

## Quick start

### With pip and Docker

```bash
pip install git+https://github.com/jerkey06/vigil.git
vigil init      # configure and start PostgreSQL in Docker (vigil-db container)
vigil doctor    # check that everything is ready
vigil demo      # investigate a synthetic brute-force case
```

### With Docker Compose

```bash
git clone https://github.com/jerkey06/vigil.git vigil
cd vigil
cp .env.example .env                  # change the passwords
docker compose up -d --wait db        # PostgreSQL 18 on 127.0.0.1
docker compose run --rm --build app   # apply migrations and open the CLI
```

### For development

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e . --group dev                        # pip 25.1 or later
pytest && ruff check . && lint-imports
```

See the [user guide](docs/guia-usuario.md) for all prerequisites.

## Usage

The main executable is `vigil`. See the [user guide](docs/guia-usuario.md) to migrate from an
earlier installation.

```bash
# 1. Context: asset inventory and MITRE's official ATT&CK catalog
vigil assets import inventory.csv
vigil attack load enterprise-attack.json

# 2. Investigate an alert and its logs
vigil investigate alert.json --log auth.log
vigil cases
vigil timeline INC-00001

# 3. Review: correct, escalate, or approve
vigil review INC-00001
vigil review INC-00001 --clasificacion true_positive --motivo "Unauthorized access confirmed"
vigil review INC-00001 --escalar --motivo "Compromised account"

# 4. Signed report and integrity verification
vigil keygen ~/.config/vigil/signing.pem
vigil report INC-00001 --format pdf --language en --output report.pdf
vigil verify INC-00001
```

An alert is a small JSON document (synthetic example):

```json
{
  "alert_category": "authentication_failure",
  "source": "synthetic-sensor",
  "rule": "SSH failures followed by a successful login",
  "source_ip": "203.0.113.31",
  "target_account": "operator",
  "target_host": "lab-ssh",
  "window": { "start": "2026-10-02T12:00:00Z", "end": "2026-10-02T12:01:00Z" }
}
```

<details>
<summary><b>All CLI commands</b></summary>

| Command | Description |
| --- | --- |
| `vigil` | Interactive session for a case (`/help`) |
| `vigil investigate` | Create a case and run its alert playbook |
| `vigil cases` | List cases |
| `vigil timeline` | Show case events in UTC, with each source's original time |
| `vigil review` | Correct the assessment, approve, escalate, or request more investigation |
| `vigil corrections` | Review analyst corrections and recurring patterns |
| `vigil report` | Export a report (JSON, PDF, or DOCX; `es` or `en`) |
| `vigil verify` | Verify the ledger chain, original files, and signature |
| `vigil keygen` | Create an Ed25519 signing key |
| `vigil analyze` | Analyze a packet capture or email |
| `vigil reputation` | Look up an IOC with enabled providers |
| `vigil playbooks` | List available playbooks |
| `vigil attack` | Browse the versioned MITRE ATT&CK catalog |
| `vigil assets` | Manage the asset inventory |
| `vigil llm` | Test a model outside a case |
| `vigil api` | Start the local API at `http://127.0.0.1:8765/api/v1` |

</details>

<details>
<summary><b>Report sections</b></summary>

1. Document information
2. Executive summary
3. Incident classification
4. Incident details
5. Affected assets
6. Indicators of compromise
7. MITRE ATT&CK mapping
8. Timeline
9. Investigation findings
10. Evidence
11. Impact assessment
12. Recommendations
13. Escalation notes
14. Investigation limitations
15. Conclusion

</details>

## Included playbooks

| Alert category | Playbook | Escalates when |
| --- | --- | --- |
| `authentication_failure` | `brute-force` | A successful login follows the failures, or the asset has high or critical severity |
| `suspicious_powershell` | `suspicious-powershell` | High-severity Sigma rules match, or the asset has high or critical severity |
| `malware_hash` | `malware-hash` | The hash was executed, its malicious reputation is corroborated, or the asset has high or critical severity |
| `suspicious_network_connection` | `suspicious-network-connection` | The capture shows beaconing, unusual DNS, or unusually high outbound traffic |
| `phishing` | `phishing` | The sender does not match or DMARC fails |

Playbooks are declarative YAML. They can use only approved local tools (never response
actions). See [how to add a playbook](docs/extension.md#4-playbook).

## Supported data sources

| Type | Formats |
| --- | --- |
| Linux | `auth.log`, syslog (BSD and ISO 8601), and JSON journal |
| Windows | Security, Sysmon, and PowerShell Operational (`.evtx` or exported XML) |
| Web | Common and Combined Log Format |
| Applications | Structured JSON and CSV |
| SIEM | Wazuh alerts exported as JSON |
| Network | PCAP and PCAPNG (up to 500 MB) |
| Email | `.eml`: headers, authentication, links, and attachments; attachments are never opened |

Data is normalized to OCSF-style events. Each event retains a pointer to its original line or
record and the time zone used to interpret it.

## Security and privacy

VIGIL processes hostile data by design. It is built so that neither the data nor the model can
take control:

- **No destructive actions.** Tools are for reading and analysis. There is no tool to block,
  delete, or isolate.
- **Instruction injection.** Log, email, and alert content is treated as data. Adversarial
  injection scenarios are part of evaluation.
- **Tamper-evident ledger.** The application role can only insert and read ledger entries, so
  the application itself cannot rewrite a case's history.
- **Controlled outbound access:**
  - private IP addresses and internal domains are never queried externally;
  - URLs with parameters require analyst approval;
  - files are never sent to external providers.
- **Secrets stay out of code and the database.** Keys live in environment variables or the
  system keychain and are redacted from logs. Gitleaks scans every pull request.
- **Loopback-only API,** protected by a token of at least 32 characters, with no CORS and
  `Host` validation.

Found a vulnerability? Report it privately as described in [SECURITY.md](SECURITY.md).

## Quality and evaluation

- **Tests:** more than 650 tests with pytest against real PostgreSQL.
- **Architecture contracts:** import-linter prevents the CLI and API from bypassing the
  application layer and prevents tools from importing the LLM.
- **Licensing:** CI rejects GPL or AGPL runtime dependencies. See the full
  [third-party license review](docs/licencias-terceros.md).
- **Synthetic scenarios:** 25 under [`evals/`](evals/): malicious, benign, and inconclusive
  cases for each playbook, a log-injection case, a smoke test, and eight adversarial cases:
  incomplete logs, contradictory events, false IOC, malformed files, unavailable sources,
  alert injection, inconsistent timestamps, and no results. CI runs them three times and the
  harness approves and signs each investigated case.
- **Measured performance** ([details](docs/rendimiento-h5-11.md)):
  - analyzes a 500 MB PCAP;
  - handles one million events in a case (about 6,800 events/s);
  - runs three investigations concurrently.

## Architecture

Modular monolith in Python 3.12 with strict layers:

```text
vigil_investigate/
├── cli/        Typer + Rich         ┐ may import only app and domain
├── api/        local FastAPI         ┘
├── app/        use cases (investigate, review, report, verify…)
├── core/       engine: states, playbooks, ingestion, assessment, limits, LLM
├── domain/     Pydantic models with no internal dependencies
├── playbooks/  versioned YAML + schema and conditions
├── tools/      logs, sigma, mitre, intel, email, pcap (no LLM dependency)
├── evidence/   ledger, original-file store, Ed25519 signing
├── reporting/  JSON, PDF (ReportLab), DOCX (docform)
├── llm/        OpenRouter and local models, with recording and replay
├── storage/    SQLAlchemy Core + Alembic migrations
└── pcap/       isolated TShark worker
```

**Stack:** Pydantic v2; SQLAlchemy Core on PostgreSQL 18 (psycopg 3) with Alembic; Typer
and Rich for the CLI; FastAPI and Uvicorn for the API; ReportLab and docform for reports;
cryptography for signing.

The rationale for these decisions is in the [technical design](docs/diseno-tecnico.md).

## Configuration

Everything is configured with environment variables; [`.env.example`](.env.example) is a
starting point.

| Variable | Purpose |
| --- | --- |
| `VIGIL_DATABASE_URL` | PostgreSQL connection |
| `VIGIL_ARTIFACT_DIR` | Original-file store |
| `VIGIL_DATA_POLICY` | `local`, `remote_pseudonymized`, or `remote` |
| `VIGIL_LLM_PROVIDER`, `VIGIL_LLM_MODEL` | `openrouter` or `local`, and the model |
| `VIGIL_INTEL_PROVIDERS` | `otx`, `virustotal`, or both (empty: neither) |
| `VIGIL_SIGNING_KEY` | Ed25519 key for signing approved cases |
| `VIGIL_API_TOKEN` | Local API token |

`vigil init` prompts for required settings, checks keys and the model, and saves preferences
in a user `config.toml` and secrets in the system keychain (`vigil secret set` updates them
individually). Use `vigil config set` or `/config` in a session to change settings. `vigil
doctor` checks readiness and suggests fixes. The [user guide](docs/guia-usuario.md) documents
all options and the config file format.

## Roadmap

Development follows milestones H0–H5 in the [development plan](docs/plan-desarrollo.md). The
MVP milestones are complete:

- [x] **H0, groundwork:** licensing, providers, data, and retention decisions.
- [x] **H1, foundation:** ledger, original-file store, state machine, and LLM providers.
- [x] **H2, first complete case:** end-to-end brute-force investigation.
- [x] **H3, enrichment:** PowerShell and malware hash, with Sigma, ATT&CK, and threat intel.
- [x] **H4, network and email:** suspicious connections and phishing.
- [x] **H5, final report:** human review, signing, asset inventory, local API, adversarial
  evaluation, performance, and documentation.

The next milestone is H6 in the [user experience plan](docs/plan-experiencia.md):

- [ ] **H6, user experience:** move beyond the pre-release phase.
  - One-command installation from GitHub Releases (`curl … | sh`, or PowerShell on Windows) and
    `vigil init` setup for API keys, language, appearance, and model.
  - Natural-language conversational sessions with the same evidence, permission, and data
    policy rules.
  - Terminal themes, autocomplete, tool rendering, and a status bar.

Other planned work:

- [ ] Web interface and conversational API session.
- [ ] Analyst authentication and multi-user workflows.
- [ ] More SIEM and threat-intelligence connectors.
- [ ] Show each Sigma rule's author beside its match in exported reports.

## Contributing

Contributions are welcome!

1. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [extension guide](docs/extension.md).
2. Open an issue or pick up an existing one.
3. Use one branch and pull request per task; CI must pass.

**Golden rule:** only synthetic or public data belongs in this repository. Never upload real
organizational logs, packet captures, or email.

## License and notices

Released under the [Apache-2.0](LICENSE) license. See [NOTICE](NOTICE) for third-party
notices:

- **SigmaHQ rules:** Detection Rule License 1.1.
- **MITRE ATT&CK®:** © The MITRE Corporation, reproduced with permission.
- **TShark:** GPL-2.0-or-later; used only as an external process in the optional sandbox image.

VIGIL supports investigations. It does not replace an analyst's judgment and is not legal or
compliance advice.
