#!/usr/bin/env bash
# Smoke tests for Cerberus using an isolated state directory and engagement.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CERBERUS_BIN:-$REPO/target/release/cerberus}"
[ -x "$BIN" ] || { echo "binary not built: $BIN" >&2; exit 1; }
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export CERBERUS_HOME="$TMP/home"
ENG="$TMP/engagement"
mkdir -p "$ENG"
cd "$ENG"

fail() { echo "FAIL: $*" >&2; exit 1; }

# 1. Deny-by-default: everything refused without a scope file.
"$BIN" check curl https://example.com > "$TMP/no-scope.txt" 2>&1 && fail "check without scope accepted" || true
grep -q "no written scope" "$TMP/no-scope.txt" || fail "no-scope error missing"
"$BIN" run -- echo hi >/dev/null 2>&1 && fail "run without scope accepted" || true

# 2. Scope template is created and never overwritten.
"$BIN" scope-init --targets example.com,10.0.0.0/24 --authorization-ref ticket-42 >/dev/null
[ -f scope.toml ] || fail "scope.toml not created"
"$BIN" scope-init --targets other.com >/dev/null 2>&1 && fail "scope-init overwrote contract" || true
"$BIN" check curl https://example.com > "$TMP/unsigned.txt" 2>&1 && fail "unsigned scope accepted" || true
grep -q "not authorized" "$TMP/unsigned.txt" || fail "unsigned error missing"

# 3. Authorize, extend allowlist, verify gate decisions.
sed -i 's/^authorized = false/authorized = true/' scope.toml
"$BIN" check curl https://example.com >/dev/null 2>&1 && fail "empty allowlist accepted" || true
python3 - <<'PY'
s = open("scope.toml").read()
s = s.replace("tool_allowlist = [", 'tool_allowlist = [\n    "curl *",\n    "sh -c *",\n    "nmap *",')
open("scope.toml", "w").write(s)
PY

# Interpreter wrappers and localhost are denied unless the scope opts in.
"$BIN" check "sh -c curl https://example.com" > "$TMP/wrap-deny.txt" 2>&1 && fail "interpreter wrapper accepted by default" || true
grep -q "allow_interpreters" "$TMP/wrap-deny.txt" || fail "wrapper reason missing"
"$BIN" check "curl http://127.0.0.1" > "$TMP/lo-deny.txt" 2>&1 && fail "localhost accepted by default" || true
grep -q "allow_localhost" "$TMP/lo-deny.txt" || fail "localhost reason missing"
sed -i 's/^allow_interpreters = false/allow_interpreters = true/; s/^allow_localhost = false/allow_localhost = true/' scope.toml
"$BIN" check "sh -c curl https://example.com" > "$TMP/wrap-allow.txt"
grep -q "ALLOW:" "$TMP/wrap-allow.txt" || fail "wrapper opt-in failed"
"$BIN" check "curl http://127.0.0.1:8080" > "$TMP/lo-allow.txt"
grep -q "ALLOW:" "$TMP/lo-allow.txt" || fail "localhost opt-in failed"

"$BIN" check curl https://example.com > "$TMP/allow.txt"
grep -q "ALLOW:" "$TMP/allow.txt" || fail "in-scope command denied"
"$BIN" check curl https://sub.example.com > "$TMP/suffix.txt"
grep -q "ALLOW:" "$TMP/suffix.txt" || fail "domain suffix match failed"
"$BIN" check "nmap 10.0.0.5" > "$TMP/ip.txt"
grep -q "ALLOW:" "$TMP/ip.txt" || fail "CIDR match failed"
"$BIN" check curl https://evil.com > "$TMP/out.txt" 2>&1 && fail "out-of-scope host accepted" || true
grep -q "outside the authorized scope" "$TMP/out.txt" || fail "out-of-scope reason missing"
"$BIN" check "rm -rf /tmp/x" > "$TMP/deny.txt" 2>&1 && fail "deny pattern accepted" || true
grep -q "deny pattern" "$TMP/deny.txt" || fail "deny reason missing"
"$BIN" check "nc 10.0.0.5 4444" > "$TMP/notlisted.txt" 2>&1 && fail "non-allowlisted accepted" || true
grep -q "not in the tool allowlist" "$TMP/notlisted.txt" || fail "allowlist reason missing"
"$BIN" check "curl https://example.com && cat /etc/passwd" > "$TMP/ops.txt" 2>&1 && fail "shell operators accepted" || true
grep -q "unsafe shell operators" "$TMP/ops.txt" || fail "operator reason missing"

# 4. Gated run with evidence capture and quoted operators inside argv.
"$BIN" run -- sh -c "echo recon-output; echo ERROR: probe detail" > "$TMP/run.json"
grep -q '"gate": {' "$TMP/run.json" || fail "run json missing gate"
grep -q "recon-output" "$TMP/run.json" || fail "run output missing"
grep -q '"evidence_sha256"' "$TMP/run.json" || fail "evidence sha missing from run record"
grep -q '"evidence_truncated"' "$TMP/run.json" || fail "evidence truncated flag missing"
[ -f "$CERBERUS_HOME/engagements/"*/evidence/evidence-*.txt ] || fail "evidence file missing"
EV=$(ls "$CERBERUS_HOME/engagements/"*/evidence/evidence-*.txt | head -1)
[ "$(stat -c '%a' "$EV")" = "600" ] || fail "evidence file perms not 0600: $(stat -c '%a' "$EV")"
AUD="$CERBERUS_HOME/engagements/"*/audit.jsonl
grep -q '"seq":1' $AUD || fail "audit seq missing"
grep -q '"ts_rfc3339"' $AUD || fail "audit rfc3339 timestamp missing"

# 5. Findings and report.
"$BIN" finding-add "Open admin panel" high --detail "Admin panel exposed without auth." \
    --evidence-file evidence/evidence-1.txt >/dev/null
"$BIN" findings --json | grep -q '"severity": "high"' || fail "finding json missing"
"$BIN" finding-status CER-001 verified >/dev/null
"$BIN" findings --json | grep -q '"status": "verified"' || fail "finding status update failed"
"$BIN" report >/dev/null
REPORT=$(ls "$CERBERUS_HOME/engagements/"*/report.md)
grep -q "Cerberus engagement report" "$REPORT" || fail "report title missing"
grep -q "ticket-42" "$REPORT" || fail "report authorization ref missing"
grep -q "CER-001" "$REPORT" || fail "report finding missing"
grep -q "authorization_ref" "$REPORT" || fail "report header missing authorization_ref"
grep -q "budget usage" "$REPORT" || fail "report header missing budget usage"
grep -q "denied commands" "$REPORT" || fail "report header missing denied count"
grep -q "(verified)" "$REPORT" || fail "report finding status missing"

# 7. MCP protocol: initialize, tools/list, gate_check allow and deny, tool_run denial for unknown host.
python3 - "$BIN" "$ENG" <<'PY'
import json, os, subprocess, sys
binary, eng = sys.argv[1], sys.argv[2]
msgs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
     "params": {"name": "cerberus_gate_check", "arguments": {"command": "curl https://example.com"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
     "params": {"name": "cerberus_tool_run", "arguments": {"command": "curl https://evil.com"}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
     "params": {"name": "cerberus_finding_add", "arguments": {
         "title": "Info disclosure", "severity": "low",
         "detail": "Server banner reveals version."}}},
]
env = dict(os.environ, CERBERUS_REPO=eng)
proc = subprocess.run([binary, "mcp"], input="\n".join(json.dumps(m) for m in msgs),
                      capture_output=True, text=True, env=env)
assert proc.returncode == 0, proc.stderr
by_id = {}
for line in proc.stdout.splitlines():
    if not line.strip():
        continue
    msg = json.loads(line)
    if msg.get("id") is not None:
        by_id[msg["id"]] = msg
assert by_id[1]["result"]["serverInfo"]["name"] == "cerberus", by_id[1]
names = [t["name"] for t in by_id[2]["result"]["tools"]]
assert "cerberus_tool_run" in names and "cerberus_finding_add" in names, names
gate = json.loads(by_id[3]["result"]["content"][0]["text"])
assert gate["allowed"] is True, gate
deny = json.loads(by_id[4]["result"]["content"][0]["text"])
assert deny["denied"] is True, deny
assert "outside the authorized scope" in deny["reason"], deny
finding = json.loads(by_id[5]["result"]["content"][0]["text"])
assert finding["severity"] == "low", finding
print("mcp protocol ok")
PY

# 7b. Budget: tiny max_tool_calls denies further runs.
python3 - <<'PY'
s = open("scope.toml").read()
s = s.replace("max_tool_calls = 200", "max_tool_calls = 1")
open("scope.toml", "w").write(s)
PY
"$BIN" run -- sh -c "echo third" > "$TMP/budget.txt" 2>&1 && fail "budget not enforced" || true
grep -q "budget exhausted" "$TMP/budget.txt" || fail "budget reason missing"

# 8. Doctor.
"$BIN" doctor --json | grep -q '"scope_present": true' || fail "doctor failed"

# 9. ASCII-only CLI sanity.
"$BIN" scope --json > "$TMP/scope.json"
if LC_ALL=C grep -nP '[^\x00-\x7F]' "$TMP/scope.json" "$TMP/allow.txt" "$TMP/out.txt" "$TMP/report" 2>/dev/null; then
  fail "non-ASCII CLI output"
fi

echo "smoke tests passed"
