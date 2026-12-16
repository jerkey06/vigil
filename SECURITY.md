# Security Policy

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private vulnerability reporting: open the repository's
**Security** tab and select **Report a vulnerability**.

Include the version or commit, steps to reproduce, and the impact you observed. Do not include
real data from an organization.

## What we are especially interested in

VIGIL processes hostile data (logs, email, packet captures, and responses from external
providers). We consider the following security issues vulnerabilities:

- Causing the agent to take an unauthorized action or run an unregistered tool, including by
  injecting instructions into data.
- Reading files outside a case or sending case data to an external destination without the
  data policy's authorization.
- Altering the Evidence Ledger, artifacts, or an approved report without `vigil verify`
  detecting it.
- Escaping the packet analysis or template sandbox.
- Exposing secrets (API keys or signing keys) in logs, reports, or the repository.

## Supported versions

The project is in pre-release development before v0.1.0. Only the `main` branch receives fixes.
