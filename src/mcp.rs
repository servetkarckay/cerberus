//! MCP stdio server (newline-delimited JSON-RPC 2.0). Every tool is gated:
//! the scope file is the source of truth, and the server denies execution
//! when scope is missing, unauthorized, or exhausted.

use crate::util::{self, log_error};
use crate::{audit, gate, report, scope};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

const PROTOCOL_VERSION: &str = "2024-11-05";

fn tool_defs() -> Vec<Value> {
    vec![
        json!({
            "name": "cerberus_scope_status",
            "description": "Authorization scope status: targets, allowlist, budgets and usage. Read-only.",
            "inputSchema": {"type": "object", "properties": {}}
        }),
        json!({
            "name": "cerberus_scope_validate",
            "description": "Validate scope.toml and report configuration issues. Read-only.",
            "inputSchema": {"type": "object", "properties": {}}
        }),
        json!({
            "name": "cerberus_target_check",
            "description": "Check whether a host/domain/IP is inside the authorized scope. Read-only.",
            "inputSchema": {"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}
        }),
        json!({
            "name": "cerberus_gate_check",
            "description": "Check whether a command would be allowed by the written scope WITHOUT running it. Read-only.",
            "inputSchema": {"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}
        }),
        json!({
            "name": "cerberus_tool_run",
            "description": "Run an allowlisted, in-scope command and capture output as evidence. Denied unless the written scope authorizes the command and every target.",
            "inputSchema": {"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}
        }),
        json!({
            "name": "cerberus_finding_add",
            "description": "Record a finding (severity: critical, high, medium, low, info; status: open, verified, false-positive, remediated) with optional evidence file references and affected targets.",
            "inputSchema": {"type":"object","properties":{"title":{"type":"string"},"severity":{"type":"string"},"detail":{"type":"string"},"evidence_file":{"type":"string"},"evidence_files":{"type":"array","items":{"type":"string"}},"status":{"type":"string"},"targets":{"type":"array","items":{"type":"string"}}},"required":["title","severity","detail"]}
        }),
        json!({
            "name": "cerberus_findings",
            "description": "List recorded findings, optionally filtered by severity. Read-only.",
            "inputSchema": {"type":"object","properties":{"severity":{"type":"string"}}}
        }),
        json!({
            "name": "cerberus_finding_status",
            "description": "Update a finding's status: open, verified, false-positive or remediated. Denies invalid status values with the accepted list.",
            "inputSchema": {"type":"object","properties":{"id":{"type":"string"},"status":{"type":"string"}},"required":["id","status"]}
        }),
        json!({
            "name": "cerberus_report_generate",
            "description": "Generate the engagement markdown report from scope, findings and audit trail. Returns the report path.",
            "inputSchema": {"type":"object","properties":{}}
        }),
        json!({
            "name": "cerberus_audit_tail",
            "description": "Read the last audit entries (gate decisions and executions). Read-only.",
            "inputSchema": {"type":"object","properties":{"limit":{"type":"integer"}}}
        }),
        json!({
            "name": "cerberus_audit_stats",
            "description": "Audit statistics (decisions, denied, allowed, executions, evidence files). Read-only.",
            "inputSchema": {"type":"object","properties":{}}
        }),
        json!({
            "name": "cerberus_evidence_list",
            "description": "List captured evidence files. Read-only.",
            "inputSchema": {"type":"object","properties":{}}
        }),
    ]
}

fn text_result(text: String, is_error: bool) -> Value {
    json!({ "content": [{"type":"text","text": text}], "isError": is_error })
}

fn call_tool(name: &str, args: &Value) -> Value {
    let result = std::panic::catch_unwind(|| -> anyhow::Result<String> {
        match name {
            "cerberus_scope_status" => {
                let sc = scope::load_raw()?;
                Ok(serde_json::to_string_pretty(&scope::summary(&sc, audit::tool_calls_used()))?)
            }
            "cerberus_scope_validate" => {
                let sc = scope::load_raw()?;
                let issues = scope::validate(&sc);
                Ok(serde_json::to_string_pretty(&json!({"ok": issues.is_empty(), "issues": issues, "scope_file": scope::scope_path().display().to_string()}))?)
            }
            "cerberus_target_check" => {
                let host = args.get("host").and_then(Value::as_str).unwrap_or("");
                if host.trim().is_empty() { anyhow::bail!("host is required"); }
                let sc = scope::load_raw()?;
                let matched = scope::matches_target(&sc, host);
                let in_scope = matched != scope::TargetMatch::No;
                let kind = match matched { scope::TargetMatch::Domain => "domain", scope::TargetMatch::Ip => "ip/cidr", scope::TargetMatch::No => "none" };
                Ok(serde_json::to_string_pretty(&json!({"host": host, "in_scope": in_scope, "match": kind}))?)
            }
            "cerberus_gate_check" => {
                let command = args.get("command").and_then(Value::as_str).unwrap_or("").to_string();
                if command.trim().is_empty() { anyhow::bail!("command is required"); }
                let sc = scope::load_raw().unwrap_or_default();
                let verdict = gate::check(&sc, &command);
                if scope::scope_file_present() { let _ = audit::record_decision(&command, verdict.allowed, &verdict.reason); }
                Ok(serde_json::to_string_pretty(&json!({"command": command, "allowed": verdict.allowed, "reason": verdict.reason}))?)
            }
            "cerberus_tool_run" => {
                let command = args.get("command").and_then(Value::as_str).unwrap_or("").to_string();
                if command.trim().is_empty() {
                    return Ok(serde_json::to_string_pretty(&json!({"error": "command is required"}))?);
                }
                // Structured denial so the agent sees WHY and does not retry
                // the same banned command and burn budget.
                let sc = match scope::load() {
                    Ok(sc) => sc,
                    Err(e) => {
                        return Ok(serde_json::to_string_pretty(&json!({
                            "denied": true,
                            "reason": format!("{}", e),
                            "hint": "fix the scope contract first; do not retry this command",
                        }))?)
                    }
                };
                let words = match util::split_words(&command) {
                    Some(w) => w,
                    None => {
                        return Ok(serde_json::to_string_pretty(&json!({
                            "denied": true,
                            "reason": "unsafe shell operators outside quotes (pipes, redirection, chaining, substitution are never executed)",
                        }))?)
                    }
                };
                match gate::gated_run_argv(&sc, &words) {
                    Ok(out) => Ok(serde_json::to_string_pretty(&out)?),
                    // Structured denial so the agent sees WHY and does not
                    // retry the same banned command and burn budget.
                    Err(e) => {
                        let reason = format!("{}", e);
                        let reason = reason.strip_prefix("denied: ").unwrap_or(&reason).to_string();
                        Ok(serde_json::to_string_pretty(&json!({
                            "denied": true,
                            "reason": reason,
                            "hint": "adjust scope/allowlist or the command; do not retry unchanged",
                        }))?)
                    }
                }
            }
            "cerberus_finding_add" => {
                let title = args.get("title").and_then(Value::as_str).unwrap_or("");
                let severity = args.get("severity").and_then(Value::as_str).unwrap_or("");
                let detail = args.get("detail").and_then(Value::as_str).unwrap_or("");
                let evidence = args.get("evidence_file").and_then(Value::as_str);
                let mut files: Vec<String> = args
                    .get("evidence_files")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                if let Some(ev) = evidence {
                    if !files.iter().any(|f| f == ev) {
                        files.push(ev.to_string());
                    }
                }
                let status = args.get("status").and_then(Value::as_str);
                let targets: Vec<String> = args
                    .get("targets")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                if !severity.is_empty() && !report::severity_valid(severity) {
                    return Ok(serde_json::to_string_pretty(&json!({
                        "error": "invalid severity",
                        "got": severity,
                        "expected": ["critical", "high", "medium", "low", "info"],
                    }))?);
                }
                if let Some(st) = status {
                    if !report::status_valid(st) {
                        return Ok(serde_json::to_string_pretty(&json!({
                            "error": "invalid status",
                            "got": st,
                            "expected": ["open", "verified", "false-positive", "remediated"],
                        }))?);
                    }
                }
                let f = report::add(title, severity, detail, None, &files, status, &targets)?;
                Ok(serde_json::to_string_pretty(&json!({"id": f.id, "severity": f.severity, "title": f.title, "status": f.status}))?)
            }
            "cerberus_finding_status" => {
                let id = args.get("id").and_then(Value::as_str).unwrap_or("");
                let status = args.get("status").and_then(Value::as_str).unwrap_or("");
                if !report::status_valid(status) {
                    return Ok(serde_json::to_string_pretty(&json!({
                        "error": "invalid status",
                        "got": status,
                        "expected": ["open", "verified", "false-positive", "remediated"],
                    }))?);
                }
                match report::set_status(id, status) {
                    Ok(f) => Ok(serde_json::to_string_pretty(&json!({"id": f.id, "status": f.status}))?),
                    Err(e) => Ok(serde_json::to_string_pretty(&json!({"error": format!("{}", e)}))?),
                }
            }
            "cerberus_findings" => {
                let mut items = report::all();
                if let Some(sev) = args.get("severity").and_then(Value::as_str) {
                    let sev = sev.to_ascii_lowercase();
                    items.retain(|f| f.severity == sev);
                }
                Ok(serde_json::to_string_pretty(&json!({"count": items.len(), "findings": items}))?)
            }
            "cerberus_report_generate" => {
                let sc = scope::load_raw().unwrap_or_default();
                let path = report::generate(&sc)?;
                Ok(serde_json::to_string_pretty(&json!({"report": path.display().to_string(), "stats": audit::stats()}))?)
            }
            "cerberus_audit_tail" => {
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
                Ok(serde_json::to_string_pretty(&audit::tail(limit))?)
            }
            "cerberus_audit_stats" => {
                Ok(serde_json::to_string_pretty(&audit::stats())?)
            }
            "cerberus_evidence_list" => {
                Ok(serde_json::to_string_pretty(&audit::list_evidence())?)
            }
            other => anyhow::bail!("unknown tool '{}'", other),
        }
    });
    match result {
        Ok(Ok(text)) => text_result(text, false),
        Ok(Err(e)) => text_result(format!("Cerberus: {:#}", e), true),
        Err(_) => {
            log_error("mcp tool panicked");
            text_result("Cerberus error: internal panic; failing closed.".to_string(), true)
        }
    }
}

fn handle(request: &Value) -> Option<Value> {
    let method = request.get("method").and_then(Value::as_str)?;
    let id = request.get("id").cloned();
    let response = match method {
        "initialize" => json!({
            "jsonrpc":"2.0","id":id,"result":{
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name":"cerberus","version": env!("CARGO_PKG_VERSION")}
            }
        }),
        "ping" => json!({"jsonrpc":"2.0","id":id,"result":{}}),
        "tools/list" => json!({"jsonrpc":"2.0","id":id,"result":{"tools": tool_defs()}}),
        "tools/call" => {
            let name = request.pointer("/params/name").and_then(Value::as_str).unwrap_or("").to_string();
            let args = request.pointer("/params/arguments").cloned().unwrap_or(json!({}));
            json!({"jsonrpc":"2.0","id":id,"result": call_tool(&name, &args)})
        }
        m if m.starts_with("notifications/") => return None,
        other => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":format!("Method not found: {}", other)}}),
    };
    Some(response)
}

pub fn run() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() { continue; }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(msg) => handle(&msg),
            Err(_) => Some(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})),
        };
        if let Some(resp) = response {
            if let Ok(text) = serde_json::to_string(&resp) {
                let _ = writeln!(out, "{}", text);
                let _ = out.flush();
            }
        }
    }
    0
}
