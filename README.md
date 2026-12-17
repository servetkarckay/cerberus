# Cerberus

Authorized-only security testing harness for OpenCode. Every command passes
through a written-scope gate before it runs: scope is the authorization
contract, executions are audited with evidence, budgets are enforced, and
findings feed an engagement report. Comes with a CLI and an MCP server so
agents can drive it safely.

## Why

Offensive tooling is easy to run and hard to run *accountably*. Cerberus makes
authorization the first-class input: with no written scope, nothing runs.
Denials are audited, evidence is captured per execution, and every target
must be inside the scope you wrote down.

## Features

- **Written scope contract** (`scope.toml`): `authorized`, `authorization_ref`,
  `targets`, `tool_allowlist`, `deny`, budgets, and opt-ins
  (`allow_localhost`, `allow_interpreters`).
- **Deny-by-default gate** checks, in order: unquoted shell operators, deny
  patterns, argv-prefix allowlist, interpreter/shell wrappers, target
  containment (dot-boundary domains, IPv4/CIDR, `curl -K` / `nmap -iL`
  target files) and the tool-call budget.
- **Opt-ins instead of silent convenience**: localhost/127.0.0.1/::1 and
  wrappers like `sh -c`, `python -c`, `env`, `timeout` are denied unless the
  scope explicitly enables them.
- **Audit trail** (`audit.jsonl`, append-only): every gate decision and
  execution with `seq`, unix + RFC3339 timestamps, evidence SHA-256 and a
  truncated flag.
- **Evidence capture**: output stored as `evidence/evidence-N.txt` (0600,
  directories 0700), truncated on UTF-8 boundaries to `max_evidence_bytes`,
  numbered atomically under a file lock so parallel calls never collide.
- **Budget enforcement**: `max_tool_calls` blocks further executions; the
  check and the record are atomic.
- **Findings ledger**: severity- and status-validated (`open`, `verified`,
  `false-positive`, `remediated`), with multiple evidence files and affected
  targets.
- **Reports**: Markdown and JSON with authorization reference, scope summary,
  denied-command count and budget usage in the header.
- **MCP server**: 12 gated tools for agents (see below).
- **Doctor**: reports the selected `scope.toml` (upward search, max 8 levels),
  audit stats and MCP registration.

## Requirements

- Rust toolchain (`cargo`) to build.
- Node.js only for `install.sh` (merging the MCP entry into `opencode.json`).
- Linux/macOS (file locking uses `flock`).

## Installation

```bash
cd /root/cerberus
./install.sh
```

The installer builds the release binary, installs it to
`~/.config/opencode/bin/cerberus`, links `/usr/local/bin/cerberus`, initializes
`~/.cerberus`, and registers the MCP server in
`~/.config/opencode/opencode.json` (existing entries are preserved).

## Quick start

```bash
cerberus scope-init --targets example.com,10.0.0.0/24 --authorization-ref ticket-42
# edit scope.toml: fill tool_allowlist, set authorized = true (only with written permission)
cerberus scope                                  # authorization status and budget usage
cerberus check "curl https://example.com"        # gate verdict without running (exit 2 = denied)
cerberus run -- curl -s https://example.com      # gated execution with evidence
cerberus finding-add "Open admin panel" high --detail "Exposed without auth." \
    --evidence-file evidence/evidence-1.txt --status open --target example.com
cerberus finding-status CER-001 verified
cerberus report
```

## Safety model

Cerberus only executes commands that are allowlisted **and** in scope **and**
within budget. It never runs pipelines, redirections, chaining or command
substitution - it gates whole simple commands only. Testing systems without
explicit written authorization is strictly prohibited; the scope file exists
to make that authorization checkable.

## Configuration

`scope.toml` (searched upward from the working directory):

| Key | Meaning |
|---|---|
| `authorized` | Must be `true`; only with written permission. |
| `authorization_ref` | Ticket/contract reference for the permission. |
| `targets` | Domains (dot-boundary suffix) and IPv4/CIDR ranges. |
| `tool_allowlist` | argv-prefix globs, e.g. `"nmap *"`. |
| `deny` | Commands denied regardless of the allowlist. |
| `max_tool_calls` | Execution budget. |
| `max_evidence_bytes` | Per-evidence truncation limit. |
| `allow_localhost` | Allow localhost/127.0.0.1/::1 targets (default false). |
| `allow_interpreters` | Allow shell/interpreter wrappers (default false). |

Environment: `CERBERUS_HOME` (state dir), `CERBERUS_REPO` (project root for
scope discovery), `OPENCODE_CONFIG_DIR` (MCP registration path).

## MCP tools

`cerberus_scope_status`, `cerberus_scope_validate`, `cerberus_target_check`,
`cerberus_gate_check`, `cerberus_tool_run`, `cerberus_finding_add`,
`cerberus_finding_status`, `cerberus_findings`, `cerberus_report_generate`,
`cerberus_audit_tail`, `cerberus_audit_stats`, `cerberus_evidence_list`.

Denials return structured JSON (`denied`, `reason`, `hint`) so an agent can
see why and avoid retrying the same banned command.

## Architecture

| File | Responsibility |
|---|---|
| `src/gate.rs` | Gate ordering, wrapper/target checks, atomic gated execution. |
| `src/scope.rs` | Scope contract: loading, validation, matching, discovery. |
| `src/audit.rs` | Append-only audit trail, budget accounting, evidence index. |
| `src/report.rs` | Findings ledger and Markdown/JSON reports. |
| `src/mcp.rs` | MCP stdio server with gated tools. |
| `src/main.rs` | CLI commands and dispatch. |
| `src/util.rs` | State paths, atomic writes, locking, timestamps. |

## Development

```bash
cargo test --offline
cargo build --release --offline
./tests/smoke.sh
```

Unit tests pin the security guarantees: deny-by-default without a scope,
domain dot-boundary and CIDR matching, rejection of unquoted shell operators,
interpreter/localhost opt-ins, target-file scope checking, UTF-8-safe
truncation, budget exhaustion and audit integrity fields.

## License

The package manifest declares MIT. The `LICENSE` file is currently missing
from the repository and must be restored (with the correct copyright holder)
before publishing.

## Support

Use the repository issue tracker for questions and bug reports. Security
problems: report privately - the contact is not yet documented in
`SECURITY.md` (owner decision).
