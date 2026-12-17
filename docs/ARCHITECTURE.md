# Architecture

## Architecture summary

- Modules: 8 across 2 language group(s)
- Layer `integrations`: 1 module(s) [TypeScript]
- Layer `src`: 7 module(s) [Rust]
- Import edges: external=18, local=19, std=15, unresolved=2
- HTTP routes: 0 (0 verified, 0 inferred)
- Layers are derived from directory structure and imports; nothing is assumed that the code does not show.

> Status: `inferred` (medium) - id `architecture-summary`
> Sources: `integrations/opencode/plugin/index.ts`, `src/audit.rs`, `src/gate.rs`, `src/main.rs`, `src/mcp.rs`, `src/report.rs`, `src/scope.rs`, `src/util.rs`

```mermaid
flowchart LR
  integrations["integrations (2 files)"]
  src["src (7 files)"]
  tests["tests (1 files)"]
```
