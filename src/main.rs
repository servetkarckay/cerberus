#[macro_use]
mod util;

mod audit;
mod gate;
mod mcp;
mod report;
mod scope;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::path::PathBuf;
use util::{ensure_dir, state_dir};

#[derive(Parser, Debug)]
#[command(
    name = "cerberus",
    version,
    about = "Cerberus: authorized-only security testing harness - written scope, gate, audit, findings, reports"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Create a scope.toml template (never overwrites an existing contract)
    ScopeInit {
        /// Comma-separated authorized targets (domains, IPv4, CIDR)
        #[arg(long)]
        targets: Option<String>,
        /// Reference to the written authorization (ticket, contract)
        #[arg(long)]
        authorization_ref: Option<String>,
    },
    /// Show scope status and budget usage (works even when not authorized)
    Scope {
        #[arg(long)]
        json: bool,
    },
    /// Validate scope.toml and report issues
    ScopeValidate {
        #[arg(long)]
        json: bool,
    },
    /// Mark scope as authorized (only after written permission exists)
    ScopeAuthorize {
        /// Written authorization reference (ticket/contract)
        #[arg(long)]
        authorization_ref: String,
    },
    /// Revoke authorization (sets authorized=false)
    ScopeRevoke,
    /// Add a target to scope
    ScopeAddTarget { target: String },
    /// Remove a target from scope
    ScopeRemoveTarget { target: String },
    /// Add an allowlist pattern
    ScopeAllow { pattern: String },
    /// Remove an allowlist pattern
    ScopeDisallow { pattern: String },
    /// Add a deny pattern
    ScopeDeny { pattern: String },
    /// Remove a deny pattern
    ScopeUndeny { pattern: String },
    /// Set engagement budgets
    ScopeBudget {
        #[arg(long)]
        max_tool_calls: Option<u64>,
        #[arg(long)]
        max_evidence_bytes: Option<u64>,
    },
    /// Check whether a host is inside the authorized scope
    TargetCheck {
        host: String,
        #[arg(long)]
        json: bool,
    },
    /// Check a command against the gate WITHOUT running it
    Check {
        /// The command to check
        #[arg(allow_hyphen_values = true, trailing_var_arg = true)]
        cmd: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Run a gate-checked, allowlisted command and capture evidence
    Run {
        /// The command to run
        #[arg(allow_hyphen_values = true, trailing_var_arg = true)]
        cmd: Vec<String>,
    },
    /// Record a finding
    FindingAdd {
        title: String,
        /// critical, high, medium, low, info
        severity: String,
        #[arg(long)]
        detail: String,
        #[arg(long)]
        evidence_file: Option<String>,
        /// Additional evidence files (repeatable)
        #[arg(long)]
        evidence: Vec<String>,
        /// Initial status: open, verified, false-positive, remediated
        #[arg(long)]
        status: Option<String>,
        /// Affected target host/IP (repeatable)
        #[arg(long)]
        target: Vec<String>,
    },
    /// Update a finding's status (open, verified, false-positive, remediated)
    FindingStatus { id: String, status: String },
    /// List recorded findings
    Findings {
        #[arg(long)]
        json: bool,
        /// Filter by severity
        #[arg(long)]
        severity: Option<String>,
    },
    /// Generate the engagement report
    Report {
        #[arg(long)]
        json: bool,
    },
    /// Show the last audit entries
    AuditTail {
        #[arg(long, default_value = "20")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Show audit statistics
    AuditStats {
        #[arg(long)]
        json: bool,
    },
    /// List captured evidence files
    EvidenceList {
        #[arg(long)]
        json: bool,
    },
    /// Print one evidence file
    EvidenceShow { name: String },
    /// Run the MCP stdio server
    Mcp,
    /// Installation and configuration health check
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Create the state directory
    Init,
    /// Print version
    Version,
}

fn run_scope_init(targets: Option<&str>, authorization_ref: Option<&str>) -> Result<()> {
    let path = scope::init(targets, authorization_ref)?;
    crate::outln!("wrote {}", path.display());
    crate::outln!("next steps:");
    crate::outln!("  1. fill in targets and tool_allowlist for this engagement");
    crate::outln!("  2. run: cerberus scope-authorize --authorization-ref <ticket-or-contract>");
    crate::outln!("  3. verify: cerberus scope-validate && cerberus scope");
    Ok(())
}

fn run_scope(json_out: bool) -> Result<()> {
    let sc = scope::load_raw()?;
    let used = audit::tool_calls_used();
    let value = scope::summary(&sc, used);
    if json_out {
        crate::outln!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    let status = if sc.authorized { "AUTHORIZED" } else { "NOT AUTHORIZED" };
    crate::outln!("status: {}", status);
    crate::outln!("authorization_ref: {}", if sc.authorization_ref.is_empty() { "(empty)" } else { &sc.authorization_ref });
    crate::outln!("targets: {}", if sc.targets.is_empty() { "(none)".to_string() } else { sc.targets.join(", ") });
    crate::outln!("allowlist entries: {}", sc.tool_allowlist.len());
    crate::outln!("deny entries: {}", sc.deny.len());
    crate::outln!("budget: {}/{} tool calls", used, sc.max_tool_calls);
    crate::outln!("max evidence bytes: {}", sc.max_evidence_bytes);
    let issues = scope::validate(&sc);
    if !issues.is_empty() {
        crate::outln!("validation issues:");
        for i in issues {
            crate::outln!("  - {}", i);
        }
    }
    Ok(())
}

fn run_scope_validate(json_out: bool) -> Result<i32> {
    let sc = scope::load_raw()?;
    let issues = scope::validate(&sc);
    if json_out {
        crate::outln!("{}", serde_json::to_string_pretty(&json!({"ok": issues.is_empty(), "issues": issues}))?);
    } else if issues.is_empty() {
        crate::outln!("scope is valid");
    } else {
        crate::outln!("scope has {} issue(s):", issues.len());
        for i in &issues {
            crate::outln!("  - {}", i);
        }
    }
    Ok(if issues.is_empty() { 0 } else { 1 })
}

fn mutate_scope<F: FnOnce(&mut scope::Scope) -> Result<String>>(f: F) -> Result<()> {
    let mut sc = scope::load_raw()?;
    let msg = f(&mut sc)?;
    let path = scope::save(&sc)?;
    crate::outln!("{} ({})", msg, path.display());
    Ok(())
}

fn run_check(cmd: &[String], json_out: bool) -> Result<i32> {
    if cmd.is_empty() {
        anyhow::bail!("command is required");
    }
    // Accept: --json/--cmd flags mixed in, single-string command, or argv.
    let mut json_out = json_out;
    let mut filtered: Vec<String> = Vec::new();
    for c in cmd {
        if c == "--json" { json_out = true; continue; }
        filtered.push(c.clone());
    }
    let (argv, unsafe_command): (Vec<String>, bool) = if filtered.len() == 1 {
        match util::split_words(&filtered[0]) {
            Some(words) => (words, false),
            // Operators outside quotes in a single string: never fall back to
            // treating the whole string as one argv element - the allowlist
            // glob would match it and smuggle a second command.
            None => (filtered.clone(), true),
        }
    } else {
        (filtered, false)
    };
    let sc = scope::load_raw().unwrap_or_default();
    let verdict = if unsafe_command {
        gate::Verdict {
            allowed: false,
            reason: "unsafe shell operators (pipes, redirection, chaining) outside quotes".to_string(),
        }
    } else {
        gate::check_argv(&sc, &argv)
    };
    // record decision when scope file exists
    if scope::scope_file_present() {
        let _ = audit::record_decision(&argv.join(" "), verdict.allowed, &verdict.reason);
    }
    let out = json!({
        "command": argv.join(" "),
        "allowed": verdict.allowed,
        "reason": verdict.reason,
    });
    if json_out {
        crate::outln!("{}", serde_json::to_string_pretty(&out)?);
    } else if verdict.allowed {
        crate::outln!("ALLOW: {}", verdict.reason);
    } else {
        crate::outln!("DENY: {}", verdict.reason);
    }
    Ok(if verdict.allowed { 0 } else { 2 })
}

fn run_run(cmd: &[String]) -> Result<i32> {
    if cmd.is_empty() {
        anyhow::bail!("command is required");
    }
    let argv: Vec<String> = if cmd.len() == 1 {
        match util::split_words(&cmd[0]) {
            Some(words) => words,
            None => anyhow::bail!(
                "unsafe shell operators (pipes, redirection, chaining) outside quotes"
            ),
        }
    } else {
        cmd.to_vec()
    };
    let sc = scope::load()?; // strict: must be authorized
    let result = gate::gated_run_argv(&sc, &argv)?;
    crate::outln!("{}", serde_json::to_string_pretty(&result)?);
    let code = result["exit_code"].as_i64().unwrap_or(1) as i32;
    Ok(code)
}

fn run_target_check(host: &str, json_out: bool) -> Result<()> {
    let sc = scope::load_raw()?;
    let matched = scope::matches_target(&sc, host);
    let in_scope = matched != scope::TargetMatch::No;
    let kind = match matched {
        scope::TargetMatch::Domain => "domain",
        scope::TargetMatch::Ip => "ip/cidr",
        scope::TargetMatch::No => "none",
    };
    if json_out {
        crate::outln!("{}", serde_json::to_string_pretty(&json!({"host": host, "in_scope": in_scope, "match": kind}))?);
    } else {
        crate::outln!("{}: {} ({})", host, if in_scope { "IN SCOPE" } else { "OUT OF SCOPE" }, kind);
    }
    Ok(())
}

fn run_findings(json_out: bool, severity: Option<&str>) -> Result<()> {
    let mut items = report::all();
    if let Some(sev) = severity {
        let sev = sev.to_ascii_lowercase();
        items.retain(|f| f.severity == sev);
    }
    if json_out {
        crate::outln!("{}", serde_json::to_string_pretty(&json!({"count": items.len(), "findings": items}))?);
    } else if items.is_empty() {
        crate::outln!("no findings");
    } else {
        for f in &items {
            crate::outln!("{} [{}] {} ({}) - {}", f.id, f.severity.to_uppercase(), f.title, f.status, f.detail);
            for ev in &f.evidence_files {
                crate::outln!("  evidence: {}", ev);
            }
            if !f.targets.is_empty() {
                crate::outln!("  targets: {}", f.targets.join(", "));
            }
        }
    }
    Ok(())
}

fn run_report(json_out: bool) -> Result<()> {
    let sc = scope::load_raw().unwrap_or_default();
    let path = report::generate(&sc)?;
    if json_out {
        let v = report::report_json(&sc);
        crate::outln!("{}", serde_json::to_string_pretty(&v)?);
        crate::outln!("report written: {}", path.display());
    } else {
        crate::outln!("report written: {}", path.display());
    }
    Ok(())
}

fn run_doctor(json_out: bool) -> Result<()> {
    let state = state_dir();
    let writable = ensure_dir(&state).is_ok();
    let scope_present = scope::scope_file_present();
    let scope_result = scope::load_raw();
    let (scope_ok, scope_authorized, scope_issues) = match &scope_result {
        Ok(sc) => (scope::validate(sc).is_empty(), sc.authorized, scope::validate(sc)),
        Err(e) => (false, false, vec![format!("{}", e)]),
    };
    let stats = audit::stats();
    let home = util::home_dir();
    let opencode_dir = std::env::var("OPENCODE_CONFIG_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config").join("opencode"));
    let mcp_registered = std::fs::read_to_string(opencode_dir.join("opencode.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.pointer("/mcp/cerberus").cloned())
        .is_some();
    let value = json!({
        "ok": writable,
        "version": env!("CARGO_PKG_VERSION"),
        "state_directory": state.display().to_string(),
        "state_writable": writable,
        "scope_file": scope::scope_path().display().to_string(),
        "scope_file_found": scope_present,
        "scope_search": format!("upward search from {} (max {} levels)", util::repo_dir().display(), scope::SCOPE_SEARCH_DEPTH),
        "allow_localhost": scope_result.as_ref().map(|s| s.allow_localhost).unwrap_or(false),
        "allow_interpreters": scope_result.as_ref().map(|s| s.allow_interpreters).unwrap_or(false),
        "scope_present": scope_present,
        "scope_valid": scope_ok,
        "scope_authorized": scope_authorized,
        "scope_issues": scope_issues,
        "audit": stats,
        "mcp_registered": mcp_registered,
    });
    if json_out {
        crate::outln!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        crate::outln!("Cerberus {}", env!("CARGO_PKG_VERSION"));
        crate::outln!("state directory: {} (writable: {})", state.display(), writable);
        crate::outln!("scope file: {} (present: {}, authorized: {}, valid: {})", scope::scope_path().display(), scope_present, scope_authorized, scope_ok);
        if !scope_present {
            crate::outln!("scope search: no scope.toml found upward from {} (max {} levels) - create one with: cerberus scope-init", util::repo_dir().display(), scope::SCOPE_SEARCH_DEPTH);
        }
        for i in &scope_issues {
            crate::outln!("  issue: {}", i);
        }
        crate::outln!("audit: {} decisions, {} executions, {} denied", stats["gate_decisions"], stats["executions"], stats["denied"]);
        crate::outln!("mcp registered: {}", mcp_registered);
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let result = (|| -> Result<i32> {
        match cli.command {
            Commands::ScopeInit { targets, authorization_ref } => {
                run_scope_init(targets.as_deref(), authorization_ref.as_deref())?;
                Ok(0)
            }
            Commands::Scope { json } => { run_scope(json)?; Ok(0) }
            Commands::ScopeValidate { json } => run_scope_validate(json),
            Commands::ScopeAuthorize { authorization_ref } => {
                mutate_scope(|sc| { sc.authorized = true; sc.authorization_ref = authorization_ref.trim().to_string(); Ok("scope authorized".into()) })?; Ok(0)
            }
            Commands::ScopeRevoke => {
                mutate_scope(|sc| { sc.authorized = false; Ok("scope authorization revoked".into()) })?; Ok(0)
            }
            Commands::ScopeAddTarget { target } => { mutate_scope(|sc| { Ok(if scope::add_target(sc, &target) { format!("added target {}", target) } else { format!("target {} already present or empty", target) }) })?; Ok(0) }
            Commands::ScopeRemoveTarget { target } => { mutate_scope(|sc| { Ok(if scope::remove_target(sc, &target) { format!("removed target {}", target) } else { format!("target {} not found", target) }) })?; Ok(0) }
            Commands::ScopeAllow { pattern } => { mutate_scope(|sc| { Ok(if scope::add_allow(sc, &pattern) { format!("allowlisted {}", pattern) } else { format!("allowlist entry {} already present or empty", pattern) }) })?; Ok(0) }
            Commands::ScopeDisallow { pattern } => { mutate_scope(|sc| { Ok(if scope::remove_allow(sc, &pattern) { format!("removed allowlist {}", pattern) } else { format!("allowlist entry {} not found", pattern) }) })?; Ok(0) }
            Commands::ScopeDeny { pattern } => { mutate_scope(|sc| { Ok(if scope::add_deny(sc, &pattern) { format!("deny added {}", pattern) } else { format!("deny entry {} already present or empty", pattern) }) })?; Ok(0) }
            Commands::ScopeUndeny { pattern } => { mutate_scope(|sc| { Ok(if scope::remove_deny(sc, &pattern) { format!("removed deny {}", pattern) } else { format!("deny entry {} not found", pattern) }) })?; Ok(0) }
            Commands::ScopeBudget { max_tool_calls, max_evidence_bytes } => {
                mutate_scope(|sc| {
                    if let Some(n) = max_tool_calls { sc.max_tool_calls = n; }
                    if let Some(n) = max_evidence_bytes { sc.max_evidence_bytes = n; }
                    Ok(format!("budget set (max_tool_calls={}, max_evidence_bytes={})", sc.max_tool_calls, sc.max_evidence_bytes))
                })?; Ok(0)
            }
            Commands::TargetCheck { host, json } => { run_target_check(&host, json)?; Ok(0) }
            Commands::Check { cmd, json } => run_check(&cmd, json),
            Commands::Run { cmd } => run_run(&cmd),
            Commands::FindingAdd { title, severity, detail, evidence_file, evidence, status, target } => {
                let f = report::add(&title, &severity, &detail, evidence_file.as_deref(), &evidence, status.as_deref(), &target)?;
                crate::outln!("recorded {} [{}] {} ({})", f.id, f.severity, f.title, f.status);
                Ok(0)
            }
            Commands::FindingStatus { id, status } => {
                let f = report::set_status(&id, &status)?;
                crate::outln!("{} status -> {}", f.id, f.status);
                Ok(0)
            }
            Commands::Findings { json, severity } => { run_findings(json, severity.as_deref())?; Ok(0) }
            Commands::Report { json } => { run_report(json)?; Ok(0) }
            Commands::AuditTail { limit, json } => {
                let entries = audit::tail(limit);
                if json { crate::outln!("{}", serde_json::to_string_pretty(&entries)?); }
                else { for e in &entries { crate::outln!("{}", serde_json::to_string(e)?); } }
                Ok(0)
            }
            Commands::AuditStats { json } => {
                let s = audit::stats();
                if json { crate::outln!("{}", serde_json::to_string_pretty(&s)?); }
                else { crate::outln!("gate decisions: {} (allowed {}, denied {}) | executions: {} | evidence files: {}",
                    s["gate_decisions"], s["allowed"], s["denied"], s["executions"], s["evidence_files"]); }
                Ok(0)
            }
            Commands::EvidenceList { json } => {
                let items = audit::list_evidence();
                if json { crate::outln!("{}", serde_json::to_string_pretty(&items)?); }
                else if items.is_empty() { crate::outln!("no evidence"); }
                else { for e in &items { crate::outln!("{} ({} bytes)", e["name"].as_str().unwrap_or(""), e["bytes"]); } }
                Ok(0)
            }
            Commands::EvidenceShow { name } => {
                let path = audit::evidence_dir().join(&name);
                let text = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
                crate::out!("{}", text);
                Ok(0)
            }
            Commands::Mcp => { let code = mcp::run(); std::process::exit(code); }
            Commands::Doctor { json } => { run_doctor(json)?; Ok(0) }
            Commands::Init => { ensure_dir(&state_dir())?; crate::outln!("state directory ready at {}", state_dir().display()); Ok(0) }
            Commands::Version => { crate::outln!("cerberus {}", env!("CARGO_PKG_VERSION")); Ok(0) }
        }
    })();
    match result {
        Ok(code) => { if code != 0 { std::process::exit(code); } }
        Err(e) => { eprintln!("cerberus: {:#}", e); std::process::exit(1); }
    }
}
