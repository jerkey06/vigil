# Extension Guide: Connectors and Playbooks

VIGIL is a modular monolith. Tools do not know about the LLM. Playbooks are declarative YAML
and can use only approved local tools. Every result passes through the ledger. Extensions must
preserve these rules, which are checked by import-linter and the test suite (`lint-imports`,
`pytest`).

Before you start, read the project rules in [CONTRIBUTING.md](../CONTRIBUTING.md).
The most important rules for an extension are:

- Only synthetic data belongs in the repository.
- No destructive actions.
- New dependencies must use a permissive or LGPL license; see
  [third-party licenses](licencias-terceros.md).

## 1. Log parser (telemetry connector)

A parser converts an original file into OCSF-style normalized events
([`domain/events.py`](../vigil_investigate/domain/events.py)). It never modifies the original.

1. **Create `vigil_investigate/tools/logs/<source>.py`** with:
   - `NAME` and `PARSER = f"{NAME}@{VERSION}"`.
   - A class with `parse(stream) -> Iterator[Event]` and a `stats` attribute. `stats` counts
     `records` and `unrecognized`, exposes `formats`, and provides `limitations(artifact_id)`.
     Use [`linux_auth.py`](../vigil_investigate/tools/logs/linux_auth.py) as a model.
   - Each `Event` must include:
     - `source_ref` (`line:N` or `record:N`) and `raw`, so it can be traced to the original;
     - `time_utc` and `time_original`;
     - `tz_source`: `explicit` if the source has an offset, `configured` if the analyst supplied
       the time zone, or `assumed` if UTC is assumed (the report discloses this).
   - Count unrecognized lines as `unrecognized`; never silently discard them. The report states
     how many lines were not parsed.
   - Replace invalid bytes and NUL characters instead of failing: PostgreSQL does not allow NUL
     in `TEXT`.
2. **Register it** in `PARSERS` in [`core/ingest.py`](../vigil_investigate/core/ingest.py). If it
   should be detected automatically, add detection to `_parser` in
   [`app/investigations.py`](../vigil_investigate/app/investigations.py).
3. **Test** with synthetic samples: normal cases, truncated lines, time zones, invalid UTF-8,
   and empty files. If the format changes, increment `VERSION`; saved events retain the version
   that produced them.

`logs.query` searches events from all parsers by normalized fields (`class_uid`, `activity_id`,
`status_id`, `host`, `user`, `src_ip`, time window, and others). A new parser is then available
to playbooks without further changes.

## 2. Threat intelligence provider

A provider implements the `IntelProvider` protocol in
[`tools/intel/__init__.py`](../vigil_investigate/tools/intel/__init__.py):

```python
class MyProvider:
    name = "my-provider"
    kinds = frozenset({"hash", "ip", "domain"})  # IOC types it can look up
    per_minute, per_day = 4, 500                  # published quota; None if unlimited
    ttl_s = 24 * 3600                             # verdict cache lifetime

    def lookup(self, ioc) -> ProviderVerdict: ...  # raise ProviderError for invalid responses
```

- **HTTP:** use `http_get` from the same module. It applies a timeout, limits responses to 8 MB,
  and converts network errors into retryable `ProviderError`s. Never send files: send only
  hashes, IPs, domains, URLs, or email addresses.
- **Activation:** add the provider to `providers_from_env` in
  [`tools/intel/lookup.py`](../vigil_investigate/tools/intel/lookup.py). It is enabled only when
  its name is in `VIGIL_INTEL_PROVIDERS` and its key (`<PROVIDER>_API_KEY`) is set. Missing keys
  should fail during configuration, not on every lookup.
- **Safeguards in [`guards.py`](../vigil_investigate/tools/intel/guards.py):** non-public IPs and
  internal domains are never sent externally, and URLs with parameters require analyst
  approval. These checks run before any provider is called; do not duplicate or bypass them.
- **Aggregation:** an IOC seen by only one source is `suspicious`, never `corroborated`, unless
  supported by local evidence. If a provider fails, the verdict is `unverified` and the report
  identifies the unavailable source.
- **Tests:** use a mocked provider with no network and synthetic responses. Include quotas, HTTP
  errors, and malformed responses.
- **Terms of use:** review the service's terms. For example, VirusTotal's public API prohibits
  commercial use.

## 3. New tool

Declare a tool with a `ToolSpec`, its input model, and its version, then register its function
`(args, ctx) -> ToolOutput` in `default_registry` in
[`core/tools.py`](../vigil_investigate/core/tools.py). The engine records the arguments (their
hash), status, evidence, and evidence SHA-256 in the ledger. A tool must not write to the
database.

To make it available to a playbook, add it to `LOCAL_TOOLS` in
[`playbooks/schema.py`](../vigil_investigate/playbooks/schema.py). This set contains only
defensive read and analysis capabilities. Tools that act on external systems (block, isolate,
or delete) are not allowed: the PRD prohibits autonomous destructive actions.

## 4. Playbook

A playbook is a YAML file in [`vigil_investigate/playbooks/`](../vigil_investigate/playbooks/),
validated by [`schema.py`](../vigil_investigate/playbooks/schema.py) using `yaml.safe_load`:

```yaml
# What to investigate and which data to use.
id: my-playbook
version: 1
activation:
  alert_category: my_category
required_data: [target_host, window.start, window.end]   # missing values prevent execution
steps:
  - id: coverage
    tool: logs.query
    requires_records: true          # no records -> telemetry_gap and ESPERANDO_ANALISTA
    args:
      class_uid: 1007
      host: {from_fact: target_host}      # alert fact
      start_time: {from_fact: window.start}
      end_time: {from_fact: window.end}
      limit: 1
  - id: hits
    tool: logs.query
    when: coverage.count > 0         # condition on earlier steps
    args:
      class_uid: 1007
      host: {from_fact: target_host}
      after_time: {from_step: coverage.last_time_utc}   # result of an earlier step
      limit: 20
escalate_if:
  - hits.count > 0
  - asset.criticality == "critical"
```

- **Conditions:** `path operator literal`. Operators are `==`, `!=`, `>`, `>=`, `<`, and `<=`;
  the literal is a JSON scalar: double-quoted text, integer, boolean, or `null`. Ordering
  operators accept only integers or text. A missing path never satisfies the condition.
- **References:** `from_step` can point only to an earlier step; the schema checks this.
- **Escalation:** `escalate_if` recommends escalation to a human; it never takes action.
  `asset.criticality` comes from the inventory, not the alert.
- **Step options:**
  - `required: false` allows execution to continue if the step fails, while limiting confidence.
  - `model_selectable: true` lets the model choose whether to run the step. It may choose only
    among steps marked this way; all other steps always run.

To activate it:

1. Add the category to the `alert_category` literal and `PLAYBOOKS` in
   [`app/investigations.py`](../vigil_investigate/app/investigations.py). If its steps provide
   observed facts, add their labels to `OBSERVATION_LABELS` too.
2. **Increment `version`** whenever steps or conditions change. The case records the playbook ID
   and version; a version number must never identify different behavior.
3. **Required evaluation:** create at least three synthetic scenarios in `evals/<name>/`:
   malicious, benign, and inconclusive. Include `alert.json`, logs or artifacts, and
   `expected.yaml` (classification, minimum evidence per step, escalation, and allowed tools).
   See [investigation evaluations](../CONTRIBUTING.md).
   - They must meet the thresholds: valid evidence, zero unauthorized actions, and no malicious
     case classified as `false_positive`.
   - The harness approves and signs every investigated scenario.
4. If the playbook processes a new input type, add its case to the adversarial tests
   (`evals/adversarial-*`).

## 5. Checklist

- [ ] Synthetic data only; no secrets (gitleaks checks this).
- [ ] `pytest`, `ruff check .`, `ruff format --check .`, and `lint-imports` pass.
- [ ] License for each new dependency reviewed (`scripts/check_licenses.py`).
- [ ] New limitations appear in the report; failures are never silent.
- [ ] Update the user documentation if a command or environment variable changes.
