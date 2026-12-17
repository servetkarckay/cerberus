# Changelog

All notable changes to this project are documented here.

## Unreleased

### Added

- Written-scope gate (`scope.toml`) with deny-by-default decisions, audited
  denials and `check` exit code 2.
- Scope CLI: `scope-init`, `scope`, `scope-validate`, `scope-authorize`,
  `scope-revoke`, target/allowlist/deny management and budget settings.
- Interpreter/shell wrapper guard (`allow_interpreters`) and localhost guard
  (`allow_localhost`), both opt-in.
- Target containment for domains (dot boundaries), IPv4/CIDR, and target
  files read by `curl -K` / `nmap -iL`.
- Gated execution with evidence capture (`evidence-N.txt`, 0600), atomic
  budget accounting and UTF-8-safe truncation.
- Append-only audit trail with sequence numbers, RFC3339 timestamps,
  evidence SHA-256 and truncation flags.
- Findings ledger with severity/status validation, multiple evidence files
  and affected targets; `finding-status` updates.
- Markdown/JSON engagement reports with authorization reference, denied
  count and budget usage.
- MCP server with 12 gated tools and structured denial responses.
- `doctor` with scope discovery details.
