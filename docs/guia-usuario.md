# VIGIL User Guide

VIGIL investigates security alerts on an analyst's workstation or a team server. It runs
deterministic playbooks against the files you provide and preserves every original and result
in a hash chain called the *Evidence Ledger*. It proposes a conclusion with supporting
evidence; you close or escalate the case with a signed report.

The agent never takes response actions: it does not block, delete, or isolate anything. It
does not send data externally unless you explicitly configure it to do so.

This guide covers day-to-day use. [CONTRIBUTING.md](../CONTRIBUTING.md) documents commands and
development, while the [extension guide](extension.md) explains how to add connectors and
playbooks.

## 1. Installation

### With Docker Compose (recommended)

```bash
cp .env.example .env              # change POSTGRES_PASSWORD
docker compose up -d --wait db    # PostgreSQL 18 on 127.0.0.1:5432
docker compose run --rm --build app
```

The `migrate` service applies database migrations before the application starts. To analyze
network captures, also start the TShark sandbox with `--profile pcap` (§5).

### With the installer

Available from the first published release (`v0.2.0`). It needs no prior Python installation;
Docker is still required for the managed database.

```bash
# Linux and macOS
curl -fsSL https://github.com/jerkey06/vigil/releases/latest/download/install.sh | sh
```

```powershell
# Windows
irm https://github.com/jerkey06/vigil/releases/latest/download/install.ps1 | iex
```

The installer downloads the package from GitHub Releases, checks its SHA-256, and installs it
in its own environment with [uv](https://docs.astral.sh/uv/). If uv is missing, it asks before
installing it; without a terminal, set `VIGIL_INSTALL_UV=1` to accept. Python dependencies come
from PyPI. Then run `vigil init`, as described below.

To upgrade, run the installer again, followed by `vigil init --yes --managed-db` to apply
database migrations. To install a specific version, replace `latest/download` with
`download/vX.Y.Z`. To uninstall, run `uv tool uninstall vigil-investigate`; cases and settings
are kept.

The SHA-256 detects a damaged download. To also verify that a file was built by this
repository's release workflow, download it and use the GitHub CLI:

```bash
gh attestation verify vigil_investigate-X.Y.Z-py3-none-any.whl --repo jerkey06/vigil
```

### With pip

Requires Python 3.12 or later and Docker for the database.

```bash
pip install .
vigil init        # prompts for settings and prepares PostgreSQL in Docker
vigil doctor      # checks that everything is ready
vigil demo        # investigates a synthetic SSH brute-force case
```

On first launch, running `vigil` without arguments starts `vigil init` if neither `config.toml`
nor `VIGIL_DATABASE_URL` is present. A Compose installation already has the URL and opens the
session as usual. Without an interactive terminal, VIGIL tells you to run `vigil init`.

`vigil demo` investigates an included synthetic alert in seconds: a burst of SSH failures
followed by a login, using a documentation IP address (RFC 5737). It does not query threat
intelligence sources, even if they are enabled. It shows the new case and commands to review
it, generate a report, and verify the ledger. The case is stored like any other case, with
source `vigil-demo`.

`vigil init` creates a `vigil-db` container (PostgreSQL 18, volume `vigil-db-data`, published
only on `127.0.0.1`), generates passwords, applies migrations as the table owner, and creates
`vigil_app_user` as a member of role `vigil_app`. Both connection URLs go into the system
keychain: `VIGIL_DATABASE_URL` for the application and `VIGIL_DATABASE_OWNER_URL` for
migrations. If the container already exists, it starts it and applies pending migrations, so
`vigil init --yes --managed-db` also works after an upgrade. Docker restarts the container
automatically (`--restart unless-stopped`). Docker downloads the PostgreSQL image on first run.

If you prefer your own PostgreSQL 18 database, decline managed setup (or pass
`--no-managed-db`), run `alembic upgrade head` as the database owner, and set
`VIGIL_DATABASE_URL` to the application user and `VIGIL_ARTIFACT_DIR` to the original-file
store.

The application connects with role `vigil_app`, which can only insert and read ledger entries,
final report versions, and threat-intelligence results. Even the application itself cannot
rewrite a case's history.

### Upgrading an existing installation

If you already have a clone, update its remote from the project directory:

```bash
git remote set-url origin https://github.com/jerkey06/vigil.git
```

For a Python installation, create a new virtual environment and install from this repository
with `pip install .`. The package is named `vigil-investigate`, its module is
`vigil_investigate`, and the main command is `vigil`. The `soc` executable remains available
temporarily for existing scripts.

Use `VIGIL_*` variables to configure VIGIL. A non-empty `VIGIL_*` value takes precedence over
its `SOC_*` equivalent. The application uses the `vigil` config directory and keychain
service, and can read the old config and keychain locations during the transition. For
personal settings, copy `config.toml` to the new directory and keep the originals until you
have verified the upgrade. `vigil secret set` writes to the new location.

**Docker Compose with existing data.** First create a
[consistent backup](../CONTRIBUTING.md). To continue using old volumes, pass `-p soc-agent`
to every command, or use the project name with which they were created. Keep the old
`POSTGRES_DB` and `POSTGRES_USER` values in `.env`. The previous defaults were `soc_agent` and
`soc_owner`. Also set `VIGIL_DB_APP_USER=soc_app_user` if that was your application user.
Compose accepts `SOC_APP_PASSWORD` during the transition. Set `VIGIL_APP_PASSWORD` to the
existing password.

```bash
docker compose -p soc-agent up -d --wait db
docker compose -p soc-agent run --rm --build migrate
docker compose -p soc-agent run --rm --build app vigil cases
```

Verify a known case with `vigil verify` and the original public key before resuming service.
The upgrade applies the `vigil_app` permissions migration and preserves the signing protocol
for existing reports. To return to the previous version after VIGIL has signed cases, restore
the earlier copy in a separate environment. The previous version understands only the
historical signing domain. Keep both environments if you need to retain new cases.

**Move data to the new names.** To also use the `vigil` Compose project, `vigil` database,
and `vigil_app_user`, restore the backup into a new installation. For a rehearsal, use a
different Compose project, an empty database, and a new artifact store. If both projects
publish PostgreSQL, assign the destination a different `POSTGRES_PORT`. Run
`docker compose up -d --wait db` to start only the destination database before restoring. This
creates the roles needed to recover historical permissions. Restore to a new path. If the
original-file volume is already mounted, use a new subdirectory, for example
`/home/vigil/artifacts/restored`, and set `VIGIL_ARTIFACT_DIR` to the same path for the
destination application.

Follow the [restore procedure](../CONTRIBUTING.md). After restoring, apply migrations as
`vigil_owner`. Then connect as `vigil_app_user` and check the cases, the JSON for an approved
report, and its signature with the original public key. Keep the source and backup until all
checks are complete. For the final migration, take the last backup with the source application
stopped if you need to preserve every change made during the rehearsal.

## 2. Configuration

The quickest option is the [`vigil init` wizard](#the-vigil-init-wizard), which prompts for
settings and saves them. Under the hood, settings use environment variables or, except for
secrets, the [configuration file](#configuration-file). Only the first two variables below
are required.

| Variable | Purpose |
| --- | --- |
| `VIGIL_DATABASE_URL` | PostgreSQL connection for the application user |
| `VIGIL_DATABASE_OWNER_URL` | Table-owner connection for migrations of the database created by `vigil init` |
| `VIGIL_ARTIFACT_DIR` | SHA-256-addressed original-file store |
| `VIGIL_ANALYST` | Analyst name recorded for human actions (defaults to the system user) |
| `VIGIL_DATA_POLICY` | Policy for new cases: `local` (default), `remote_pseudonymized`, or `remote` |
| `VIGIL_AGENT_PERMISSIONS` | Agent permissions: `ask` (default) prompts before every change; `auto` prompts only before changing the data policy |
| `VIGIL_LLM_PROVIDER`, `VIGIL_LLM_MODEL` | Model: `openrouter` (default, with `OPENROUTER_API_KEY`) or `local` |
| `VIGIL_LOCAL_LLM_URL`, `VIGIL_LOCAL_LLM_API_KEY` | OpenAI-compatible server for `local` (Ollama on loopback by default) |
| `VIGIL_INTEL_PROVIDERS` | Enabled threat-intelligence providers: `otx`, `virustotal`, or both. Empty means none |
| `OTX_API_KEY`, `VIRUSTOTAL_API_KEY` | User-supplied provider keys |
| `VIGIL_INTERNAL_DOMAINS` | Internal domain suffixes that are never queried externally |
| `VIGIL_MAX_TOOL_CALLS`, `VIGIL_MAX_TOKENS` | Per-investigation limits |
| `VIGIL_SIGNING_KEY` | Ed25519 private key used to sign approved cases (§6) |
| `VIGIL_SIGNING_PUBLIC_KEY` | Public key for verification without the private key |
| `VIGIL_API_TOKEN` | Local API token (§8) |
| `VIGIL_LOG_LEVEL`, `VIGIL_LOG_FILE` | Structured logs (`WARNING` and stderr by default) |
| `VIGIL_LANGUAGE` | Interface language and default report language: `es` (default) or `en` |
| `VIGIL_THEME` | Appearance: `auto`, `dark`, `light`, or `plain` (no color). `NO_COLOR` always disables color; terminals without Unicode get ASCII symbols |

API keys are never stored in the database or written to logs.

**Language.** Messages, prompts, help (`--help`), and diagnostics use the language configured
by `general.language`. The wizard switches language as soon as you choose one, and
`vigil config set general.language en` takes effect immediately. Session command names
(`/nuevo`, `/abrir`, and others), case states (`ANALIZADA`, and others), Spanish `review`
options (`--aprobar`, also available as `--approve`), saved case content (rationales and
telemetry gaps), and some internal-layer errors remain in Spanish. Translations are in
`vigil_investigate/locales/en.json`; their keys are the Spanish source strings.

### The `vigil init` wizard

```bash
vigil init
```

The wizard prompts in this order: language, appearance, model provider, OpenRouter key (or
local server URL), model, data policy, analyst name, original-file directory, internal
domains, threat-intelligence providers and their keys, per-investigation limits, and whether
to prepare the database in Docker (§1). Press Enter to accept the value in brackets, which is
the current setting; rerun the wizard to change a value.

Each key is tested against its service immediately. If rejected, the wizard prompts again. It
looks up the model in the OpenRouter or local-server model list and suggests similar names if
it cannot find it. Without network access, it warns and still saves settings; `--no-check`
skips all checks. Testing VirusTotal uses one request from its quota.

Settings go into the [configuration file](#configuration-file), which is rewritten without
comments; keys go into the [system keychain](#secrets-in-the-system-keychain).

Options passed on the command line are not prompted for. For scripts or teams, `--yes` skips
all questions and writes only the options and values from `--from-file`, a starter
`config.toml` with the same format. `--yes` does not prompt for keys; store them with
`vigil secret set`.

```bash
vigil init --yes --from-file team.toml --analyst ana --language en
vigil init --provider local --model llama3.1:8b --data-policy local
```

### Changing a setting later

```bash
vigil config list                       # each setting, its source, and its value
vigil config get llm.model
vigil config set llm.model openai/gpt-4o
vigil config set general.internal_domains "acme.local, corp.acme.com"   # comma-separated lists
vigil config edit                       # opens config.toml and validates it when closed
```

`set` validates the key and value as it does during startup, then saves to the
[configuration file](#configuration-file). If a non-empty environment variable overrides
that setting, VIGIL warns you: the file changes, but the environment variable still takes
precedence. `edit` uses `$VISUAL`, `$EDITOR`, Notepad on Windows, or `vi` elsewhere. It reports
an error if the file is invalid when you close the editor. If the file is broken, other
commands will not start, but `vigil config` and `vigil doctor` still work so you can fix it.
Secrets are managed separately with `vigil secret set`.

In the interactive session, `/config` provides the same functions as `list`, `get`, and `set`
(`/config llm.model openai/gpt-4o`); changes apply immediately without restarting.

### Checking the installation

```bash
vigil doctor              # with a network connection: tests keys and looks up the model
vigil doctor --no-check   # keeps all checks local
```

Checks run in this order: Python, configuration file, Docker, database and migrations,
original-file store, TShark sandbox, provider key and model, then enabled threat-intelligence
sources and keys. Each line shows `ok`, `warning`, or `failure`; warnings and failures include
a suggested fix. The command exits with code 1 if anything fails, so it also works in scripts.

A warning does not prevent other work: without Docker or the sandbox, captures cannot be
analyzed, and an unresponsive service does not prove that a key is invalid. Checking
VirusTotal uses one request from its quota.

### Configuration file

Non-secret settings can also go into a TOML file so you do not have to repeat environment
variables in each terminal. `vigil` looks for it here:

| System | Path |
| --- | --- |
| Windows | `%APPDATA%\vigil\config.toml` |
| macOS | `~/Library/Application Support/vigil/config.toml` |
| Linux | `$XDG_CONFIG_HOME/vigil/config.toml` (defaults under `~/.config/…`) |

Set `VIGIL_CONFIG_FILE` to use another file. A non-empty environment variable always
overrides the file; an empty value counts as undefined. This lets Docker Compose's `.env`
continue to take precedence.

```toml
[general]
language = "en"
analyst = "ana"
artifact_dir = "~/vigil/artifacts"
data_policy = "local"
internal_domains = ["acme.local", "corp.acme.com"]

[llm]
provider = "openrouter"
model = "openai/gpt-4o-mini"
# local_url = "http://127.0.0.1:11434/v1/chat/completions"

[agent]
permissions = "ask"

[intel]
providers = ["otx"]

[limits]
max_tool_calls = 30
max_tokens = 200000

[signing]
# key = "~/vigil/signing.pem"
# public_key = "~/vigil/signing.pub.pem"

[logs]
level = "WARNING"
# file = "~/vigil/vigil.log"

[ui]
theme = "auto"
```

An unknown key, incorrect type, or unsupported value stops `vigil` with an explanation.
Secrets (`VIGIL_DATABASE_URL`, `VIGIL_DATABASE_OWNER_URL`, `VIGIL_API_TOKEN`,
`OPENROUTER_API_KEY`, `VIGIL_LOCAL_LLM_API_KEY`, `OTX_API_KEY`, and `VIRUSTOTAL_API_KEY`) are
not accepted in the file; store them in the keychain or environment.

### Secrets in the system keychain

```bash
vigil secret set OPENROUTER_API_KEY          # prompts without displaying the value
echo "$KEY" | vigil secret set OTX_API_KEY   # or reads from stdin for scripts
vigil secret list                            # shows each secret's source, never its value
vigil secret delete OTX_API_KEY
```

`vigil secret set` stores the value in the system keychain (Credential Manager on Windows,
Keychain on macOS, Secret Service on Linux). Where there is no keychain, such as a server
without a graphical session or a container, it stores the value in `secrets.toml` beside
`config.toml`, with permissions `600`. If other users can read that file, `vigil` refuses to
use it. On Windows, file permissions are not checked because `%APPDATA%` is already private
to the user.

The value is never passed as a command-line argument, so it does not end up in terminal
history. At startup, `vigil` fills missing secrets from the keychain and then the file. A
non-empty environment variable, such as one from Docker Compose's `.env`, always takes
precedence. Loaded values are redacted from logs just like environment values.

**Privacy.** With `local`, no case data leaves the machine. `remote_pseudonymized` replaces
users, hosts, email addresses, IP addresses, and internal domains with pseudonyms before
sending anything to a remote model. `remote` sends data as-is and requires analyst
authorization. For real data, use a local model or the pseudonymized policy. VirusTotal's
public API prohibits commercial use; review its terms before enabling it.

## 3. Workflow

### 3.1 Asset inventory (one-time setup)

Asset criticality affects severity and escalation.

```bash
vigil assets import inventory.csv    # hostname, criticality, ip, os, function, owner, internet_exposed
vigil assets list
```

### 3.2 ATT&CK catalog (optional)

Download MITRE's official STIX bundle and load it. A loaded version cannot be replaced.

```bash
vigil attack load enterprise-attack-18.1.json
```

### 3.3 Investigating an alert

An alert is JSON containing the category and scope. Each category activates its playbook.

| `alert_category` | Playbook | Files |
| --- | --- | --- |
| `authentication_failure` | `brute-force` | auth.log, journal, Windows Security (EVTX or XML) |
| `suspicious_powershell` | `suspicious-powershell` | Sysmon and PowerShell Operational |
| `malware_hash` | `malware-hash` | Sysmon; hash reputation from enabled providers |
| `suspicious_network_connection` | `suspicious-network-connection` | `--artifact capture.pcap` |
| `phishing` | `phishing` | `--artifact email.eml` |

```bash
vigil investigate alert.json --log auth.log --log auth.log.1
vigil investigate phishing.json --artifact email.eml
vigil cases
vigil timeline INC-00142
```

A case ends up in one of these states:

| State | Meaning |
| --- | --- |
| `ANALIZADA` | An assessment is available: classification, confidence, severity, and applied rule |
| `ESPERANDO_ANALISTA` | Telemetry is missing or the data is inconclusive; the report states what is missing |

Missing data never means “nothing happened.”

### 3.4 Review, approve, or escalate

```bash
vigil review INC-00142                                  # assessment, escalation, and blockers
vigil review INC-00142 --clasificacion true_positive --motivo "Unauthorized access confirmed"
vigil review INC-00142 --escalar --motivo "Compromised account"
vigil review INC-00142 --aprobar
vigil review INC-00142 --mas "VPN logs are missing"   # returns to collection
```

Each correction is recorded in the ledger with the rule being corrected and its rationale.
`vigil corrections` lists them and groups recurring patterns; it does not change rules or
policies.

### 3.5 Reports

```bash
vigil report INC-00142 --format pdf --language en --output report.pdf
vigil report INC-00142 --format docx --language en --output report.docx
vigil report INC-00142                                   # validated JSON
```

Without `--language`, the report uses the interface language (`general.language`).

The report contains the PRD's 15 sections and defangs IOCs in PDF and DOCX (`hxxp`, `[.]`). A
claim without valid evidence is not exported. Approved cases are always exported from their
signed final version.

## 4. Interactive session

Run `vigil` without arguments to open a session where you can use natural language:

```text
vigil> investigate alert.json with auth.log
vigil> why was it classified that way?
vigil> generate the report in English
```

The agent can create, open, and list cases; attach files; investigate alerts; check status;
explain evidence; verify integrity; and generate reports. It shows every tool it uses and
saves reports in the current directory without overwriting existing files.

- **Model:** a model must be configured (`llm.provider` and `llm.model`). Commands still work
  without one.
- **Files:** the agent opens only paths you typed, exactly as entered.
- **Interrupting:** press Esc or Ctrl-C while the agent works. The running tool is rolled back as
  a whole: no half-created case or report is left behind. Anything that had already finished is
  kept, and you can continue the conversation. Keys typed while the agent works are discarded, so
  they cannot answer a permission prompt in advance. At the `vigil>` prompt, Ctrl-C ends the session.
- **Drafts:** text appears while the model writes it. It is a draft: the final answer replaces it,
  and may differ if VIGIL asked the model to correct it.
- **Evidence:** if a response cites evidence that does not exist in the case, VIGIL asks the
  model to correct it. If it persists, the session warns you.
- **Permissions:** read-only queries are allowed. Creating a case, attaching files,
  investigating, generating a report, or changing the data policy requires your permission
  first, with the files and case shown; Enter means no. Set `/config agent.permissions auto`
  to skip prompts except when changing the data policy, which always requires confirmation.
- **Hostile files:** originals and evidence reach the model as data, without invisible
  characters or chat markers. A file can still mislead the model, so check its answers against
  the evidence. A file cannot open other files, change the data policy (you are prompted only
  if your message asks for that), or approve a report.
- **What it cannot do:** approve, close, escalate, or sign a case, or authorize external
  lookups. Use `vigil review` and `/aprobar` for those actions.
- **Data policy:** the active case's policy determines whether the model can receive the
  conversation. Without an open case, and for cases opened by the agent, `general.data_policy`
  applies. With `local`, a remote provider such as OpenRouter is blocked.
- **Case changes:** a conversation about one case is not passed to another case. Each case keeps
  its own, and opening the case again recovers it.
- **Resuming:** `vigil --continue` (or `-c`) reopens the case of your last conversation and shows
  the last exchange. If the case's data policy is now more open than the one the conversation was
  written under, it is not recovered.
- **Long conversations:** the last 10 messages are kept. Once a case has used 70% of
  `limits.max_tokens`, a long history is replaced by a summary written by the model.
- **Where it is stored:** the conversation, including what the agent read from the case, is saved
  in the database with real values and is part of backups. Recognizable passwords and keys are
  redacted.

- **Activity log:** With a case open, your request and every tool the agent uses are recorded in the case ledger: what it did, the arguments, whether you authorized it, and how it ended, including rejected actions. Recognizable passwords and keys are redacted, but do not enter secrets in chat; the ledger cannot be deleted.

Other commands include `/nuevo`, `/abrir <case>`, `/politica local|seudonimizado|remoto`, and
`/config`; `/ayuda` lists them.

## 5. Packet captures and email

```bash
docker compose --profile pcap up -d tshark
vigil analyze capture.pcap     # TShark runs in a network-disabled, unprivileged, read-only container
vigil analyze email.eml        # headers, links, and attachments; attachments are never opened
```

Encrypted content is not inspected. Captures larger than 500 MB and malformed captures fail
in a controlled way.

## 6. Integrity and signatures

When a case is approved or escalated, VIGIL stores the final report version and signs it with
Ed25519. Create a key once and keep it outside the database and repository:

```bash
vigil keygen ~/.config/vigil/signing.pem
export VIGIL_SIGNING_KEY=~/.config/vigil/signing.pem
vigil verify INC-00142        # ledger chain, originals, final version, and signature
```

`vigil verify` also checks that each agent action links back to the request that originated it.
Use `--json` to list these actions under `agent_actions`.

Auditors need only the public key (`VIGIL_SIGNING_PUBLIC_KEY=signing.pem.pub`).

## 7. Backups

`python scripts/backup.py backup <destination>` copies the database and referenced originals
with a SHA-256 manifest. `restore` recovers them into an empty database. Store signing keys
separately. The steps are in [CONTRIBUTING.md](../CONTRIBUTING.md). There is no automatic
deletion; each team sets its own retention policy (decision Q6).

## 8. Local API

```bash
export VIGIL_API_TOKEN=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
vigil api                     # http://127.0.0.1:8765/api/v1
```

The API listens only on loopback and requires `Authorization: Bearer <token>`. It exposes the
same use cases as the CLI. See [CONTRIBUTING.md](../CONTRIBUTING.md) for the routes.

## 9. Known MVP limitations

- **One analyst at a time.** The analyst identity is set with `VIGIL_ANALYST` and is not
  authenticated.
- **Severity.** It requires evidence of observed impact. Until that is available, the report
  records a limitation and the analyst sets severity during review.
- **Precision and recall.** These are not published; fifteen scenarios are not enough to
  estimate them.
- **Threat-intelligence providers.** The set is small (OTX and VirusTotal). Wazuh is supported
  only as exported JSON.
- **Performance.** Measurements are in [performance-h5-11.md](rendimiento-h5-11.md).
