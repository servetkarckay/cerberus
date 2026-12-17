//! Append-only audit trail and budget accounting. Every decision and every
//! gated execution is recorded; nothing is deletable through the tool.

use crate::util;
use anyhow::Result;
use serde_json::json;
use std::path::PathBuf;

pub fn engagement_dir() -> PathBuf {
    let repo = util::repo_dir();
    let key = util::sha256_hex(repo.to_string_lossy().as_bytes())[..24].to_string();
    util::state_dir().join("engagements").join(key)
}

pub fn audit_path() -> PathBuf {
    engagement_dir().join("audit.jsonl")
}

pub fn findings_path() -> PathBuf {
    engagement_dir().join("findings.jsonl")
}

pub fn evidence_dir() -> PathBuf {
    engagement_dir().join("evidence")
}

pub fn record_decision(command: &str, allowed: bool, reason: &str) -> Result<()> {
    let _lock = util::flock(&audit_path())?;
    let entry = json!({
        "seq": next_seq(),
        "ts": util::unix_now(),
        "ts_rfc3339": util::rfc3339(util::unix_now()),
        "type": "gate",
        "command": command,
        "allowed": allowed,
        "reason": reason,
    });
    util::append_line(&audit_path(), &serde_json::to_string(&entry)?)
}

/// Full execution record with evidence integrity fields. Callers must hold
/// the audit lock (gated_run does) so seq and evidence numbering stay
/// consistent.
pub fn record_execution_full(
    command: &str,
    exit_code: Option<i32>,
    evidence_file: Option<&str>,
    evidence_chars: usize,
    evidence_sha256: Option<&str>,
    evidence_truncated: Option<bool>,
) -> Result<()> {
    let entry = json!({
        "seq": next_seq(),
        "ts": util::unix_now(),
        "ts_rfc3339": util::rfc3339(util::unix_now()),
        "type": "execution",
        "command": command,
        "exit_code": exit_code,
        "evidence_file": evidence_file,
        "evidence_sha256": evidence_sha256,
        "evidence_truncated": evidence_truncated,
        "evidence_chars": evidence_chars,
    });
    util::append_line(&audit_path(), &serde_json::to_string(&entry)?)
}

/// Next audit sequence number (current line count + 1). Call under the
/// audit lock.
fn next_seq() -> u64 {
    std::fs::read_to_string(audit_path())
        .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count() as u64 + 1)
        .unwrap_or(1)
}

pub fn tool_calls_used() -> u64 {
    let Ok(text) = std::fs::read_to_string(audit_path()) else {
        return 0;
    };
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["type"] == "execution")
        .count() as u64
}

pub fn tail(limit: usize) -> Vec<serde_json::Value> {
    let Ok(text) = std::fs::read_to_string(audit_path()) else {
        return Vec::new();
    };
    let entries: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let start = entries.len().saturating_sub(limit);
    entries[start..].to_vec()
}

pub fn stats() -> serde_json::Value {
    let Ok(text) = std::fs::read_to_string(audit_path()) else {
        return json!({
            "gate_decisions": 0, "denied": 0, "allowed": 0, "executions": 0, "evidence_files": 0
        });
    };
    let entries: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let gate: Vec<&serde_json::Value> = entries.iter().filter(|e| e["type"] == "gate").collect();
    let denied = gate.iter().filter(|e| e["allowed"] == false).count();
    let executions = entries.iter().filter(|e| e["type"] == "execution").count();
    let evidence_files = entries
        .iter()
        .filter(|e| e["type"] == "execution" && e["evidence_file"].is_string())
        .count();
    json!({
        "gate_decisions": gate.len(),
        "denied": denied,
        "allowed": gate.len().saturating_sub(denied),
        "executions": executions,
        "evidence_files": evidence_files,
    })
}

pub fn list_evidence() -> Vec<serde_json::Value> {
    let dir = evidence_dir();
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return out;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let meta = e.metadata().ok();
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let name = e.file_name().to_string_lossy().to_string();
        out.push(json!({
            "name": name,
            "path": p.display().to_string(),
            "bytes": size,
        }));
    }
    out
}
