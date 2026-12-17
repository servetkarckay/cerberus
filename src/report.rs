//! Findings ledger and markdown/json report generation.

use crate::{audit, scope, util};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub ts: i64,
    pub id: String,
    pub title: String,
    pub severity: String,
    pub detail: String,
    /// Kept for backward compatibility; mirrored into `evidence_files`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_file: Option<String>,
    #[serde(default)]
    pub evidence_files: Vec<String>,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default)]
    pub targets: Vec<String>,
}

const STATUSES: [&str; 4] = ["open", "verified", "false-positive", "remediated"];

fn default_status() -> String {
    "open".to_string()
}

pub fn status_valid(s: &str) -> bool {
    STATUSES.contains(&s.to_ascii_lowercase().as_str())
}

const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];

pub fn severity_valid(s: &str) -> bool {
    SEVERITIES.contains(&s.to_ascii_lowercase().as_str())
}

pub fn add(
    title: &str,
    severity: &str,
    detail: &str,
    evidence_file: Option<&str>,
    evidence_files: &[String],
    status: Option<&str>,
    targets: &[String],
) -> Result<Finding> {
    let sev = severity.to_ascii_lowercase();
    if !severity_valid(&sev) {
        anyhow::bail!("invalid severity '{}'; expected one of: {}", severity, SEVERITIES.join(", "));
    }
    let st = status.unwrap_or("open").to_ascii_lowercase();
    if !status_valid(&st) {
        anyhow::bail!("invalid status '{}'; expected one of: {}", status.unwrap_or(""), STATUSES.join(", "));
    }
    let mut files: Vec<String> = evidence_files.to_vec();
    if let Some(ev) = evidence_file {
        if !files.iter().any(|f| f == ev) {
            files.push(ev.to_string());
        }
    }
    let _lock = util::flock(&audit::findings_path())?;
    let existing = std::fs::read_to_string(audit::findings_path())
        .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count() as u64)
        .unwrap_or(0);
    let finding = Finding {
        ts: util::unix_now(),
        id: format!("CER-{:03}", existing + 1),
        title: title.trim().to_string(),
        severity: sev,
        detail: detail.trim().to_string(),
        evidence_file: None,
        evidence_files: files,
        status: st,
        targets: targets.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect(),
    };
    util::append_line(&audit::findings_path(), &serde_json::to_string(&finding)?)?;
    Ok(finding)
}

/// Update a finding's status in place (atomic rewrite under lock).
pub fn set_status(id: &str, status: &str) -> Result<Finding> {
    let st = status.trim().to_ascii_lowercase();
    if !status_valid(&st) {
        anyhow::bail!("invalid status '{}'; expected one of: {}", status, STATUSES.join(", "));
    }
    let _lock = util::flock(&audit::findings_path())?;
    let path = audit::findings_path();
    let text = std::fs::read_to_string(&path)
        .map_err(|_| anyhow::anyhow!("no findings recorded yet"))?;
    let mut updated: Option<Finding> = None;
    let mut out_lines = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Finding>(line) {
            Ok(mut f) => {
                if f.id == id {
                    f.status = st.clone();
                    updated = Some(f.clone());
                }
                out_lines.push(serde_json::to_string(&f)?);
            }
            Err(_) => out_lines.push(line.to_string()),
        }
    }
    let Some(f) = updated else {
        anyhow::bail!("finding id not found: {}", id);
    };
    let mut out = out_lines.join("\n");
    out.push('\n');
    util::atomic_write(&path, out.as_bytes())?;
    Ok(f)
}

pub fn all() -> Vec<Finding> {
    let Ok(text) = std::fs::read_to_string(audit::findings_path()) else {
        return Vec::new();
    };
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}


pub fn report_json(scope: &scope::Scope) -> serde_json::Value {
    let findings = all();
    let stats = audit::stats();
    let evidence = audit::list_evidence();
    let used = audit::tool_calls_used();
    let pct = if scope.max_tool_calls > 0 {
        (used * 100) / scope.max_tool_calls
    } else {
        0
    };
    json!({
        "authorization_ref": scope.authorization_ref,
        "budget": {"used": used, "max": scope.max_tool_calls, "percent": pct},
        "denied": stats["denied"],
        "scope": scope::summary(scope, used),
        "stats": stats,
        "findings": findings,
        "evidence": evidence,
    })
}

pub fn generate(scope: &scope::Scope) -> Result<PathBuf> {
    let findings = all();
    let stats = audit::stats();
    let used = audit::tool_calls_used();
    let pct = if scope.max_tool_calls > 0 {
        (used * 100) / scope.max_tool_calls
    } else {
        0
    };
    let mut md = String::new();
    md.push_str("# Cerberus engagement report\n\n");
    // Header: scope + authorization + budget at a glance for audit triage.
    md.push_str(&format!(
        "- authorization_ref: `{}`\n- scope: {} target(s), {} allowlist entries\n- denied commands: {}\n- budget usage: {}/{} tool calls ({}%)\n\n",
        if scope.authorization_ref.is_empty() { "(none)" } else { &scope.authorization_ref },
        scope.targets.len(),
        scope.tool_allowlist.len(),
        stats["denied"],
        used,
        scope.max_tool_calls,
        pct,
    ));
    md.push_str("> Authorized-only testing. Generated from the Cerberus audit trail and evidence files.\n\n");
    md.push_str("## Scope\n\n");
    md.push_str(&format!(
        "- authorization reference: `{}`\n- authorized: {}\n- targets: {}\n- tool allowlist entries: {}\n- tool calls executed: {}\n- max tool calls: {}\n\n",
        if scope.authorization_ref.is_empty() { "(none)" } else { &scope.authorization_ref },
        scope.authorized,
        if scope.targets.is_empty() { "(none)".to_string() } else { scope.targets.iter().map(|t| format!("`{}`", t)).collect::<Vec<_>>().join(", ") },
        scope.tool_allowlist.len(),
        stats["executions"].as_u64().unwrap_or(0),
        scope.max_tool_calls,
    ));
    md.push_str(&format!("## Findings ({})\n\n", findings.len()));
    if findings.is_empty() {
        md.push_str("No findings recorded.\n\n");
    }
    for f in &findings {
        md.push_str(&format!("### {} [{}] {} ({})\n\n{}\n", f.id, f.severity.to_uppercase(), f.title, f.status, f.detail));
        if !f.targets.is_empty() {
            md.push_str(&format!(
                "\nTargets: {}\n",
                f.targets.iter().map(|t| format!("`{}`", t)).collect::<Vec<_>>().join(", ")
            ));
        }
        for ev in &f.evidence_files {
            md.push_str(&format!("\nEvidence: `{}`\n", ev));
        }
        md.push('\n');
    }
    md.push_str("## Audit summary\n\n");
    md.push_str(&format!(
        "- gate decisions: {} ({} denied, {} allowed)\n- executions: {}\n- evidence files: {}\n\n",
        stats["gate_decisions"], stats["denied"], stats["allowed"], stats["executions"], stats["evidence_files"],
    ));
    // evidence index
    let evidence = audit::list_evidence();
    if !evidence.is_empty() {
        md.push_str("## Evidence index\n\n");
        for e in &evidence {
            md.push_str(&format!("- `{}` ({} bytes)\n", e["name"].as_str().unwrap_or(""), e["bytes"]));
        }
        md.push('\n');
    }
    let path = audit::engagement_dir().join("report.md");
    util::atomic_write(&path, md.as_bytes())?;
    Ok(path)
}
