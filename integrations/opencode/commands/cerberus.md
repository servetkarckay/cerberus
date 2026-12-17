---
description: Cerberus authorized-testing harness status (scope, findings, audit)
---

Use Cerberus to inspect the current engagement for `$ARGUMENTS` (default: status).

Run the installed CLI in the current working directory:

```bash
cerberus doctor
cerberus scope
cerberus findings
cerberus audit-tail --limit 10
```

- If `$ARGUMENTS` starts with `report`, run `cerberus report` and summarize the generated report.
- If `$ARGUMENTS` starts with `finding`, add a finding with `cerberus finding-add <title> <severity> --detail "..."` (severity: critical, high, medium, low, info).

Rules: Cerberus is deny-by-default. Without a written, explicitly authorized
scope.toml every command is refused. Never help bypass the scope gate; testing
systems without explicit authorization is strictly prohibited.
