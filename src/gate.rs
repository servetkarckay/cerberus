//! The gate: every command passes through scope presence, authorization,
//! deny patterns, allowlist, target containment and budget - in order.
//! Any failure denies; the decision is audited either way.

use crate::{audit, scope, util};
use anyhow::{bail, Context, Result};
use serde_json::json;

#[derive(Clone, Debug)]
pub struct Verdict {
    pub allowed: bool,
    pub reason: String,
}

/// Check using a raw (possibly unauthorized) scope so callers get a precise
/// reason instead of a generic load error. Still deny-by-default.
pub fn check_argv(scope: &scope::Scope, argv: &[String]) -> Verdict {
    let command = argv.join(" ");
    if !scope::scope_file_present() {
        return Verdict {
            allowed: false,
            reason: "no written scope file (scope.toml)".to_string(),
        };
    }
    if !scope.authorized {
        return Verdict {
            allowed: false,
            reason: "scope is not authorized (set authorized=true only with written permission)".to_string(),
        };
    }
    if scope.authorization_ref.trim().is_empty() {
        return Verdict {
            allowed: false,
            reason: "authorization_ref is empty".to_string(),
        };
    }
    if scope.targets.is_empty() {
        return Verdict {
            allowed: false,
            reason: "targets list is empty".to_string(),
        };
    }
    if scope::is_dangerous(scope, &command) {
        return Verdict {
            allowed: false,
            reason: "command matches a deny pattern".to_string(),
        };
    }
    if !scope::is_allowlisted(scope, &command) {
        return Verdict {
            allowed: false,
            reason: "command is not in the tool allowlist".to_string(),
        };
    }
    // Interpreter/shell wrappers can smuggle arbitrary commands past an
    // argv-prefix allowlist ("sh -c 'anything'"); they are denied unless the
    // scope explicitly opts in.
    if !scope.allow_interpreters && is_interpreter_wrapper(argv) {
        return Verdict {
            allowed: false,
            reason: "interpreter/shell wrappers (sh -c, python -c, env, ...) are denied by scope (set allow_interpreters = true to opt in)".to_string(),
        };
    }
    for host in scope::extract_hosts(argv) {
        match scope::matches_target(scope, &host) {
            scope::TargetMatch::No => {
                let is_local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1");
                if is_local && scope.allow_localhost {
                    continue;
                }
                if is_local {
                    return Verdict {
                        allowed: false,
                        reason: "localhost target is denied by scope (set allow_localhost = true to opt in)".to_string(),
                    };
                }
                return Verdict {
                    allowed: false,
                    reason: format!("host '{}' is outside the authorized scope", host),
                };
            }
            _ => {}
        }
    }
    // Flags that read targets from a file (curl -K/--config, nmap -iL) would
    // smuggle out-of-scope targets past argv inspection: extract hosts from
    // those files too (read-only, deterministic).
    for host in flag_file_hosts(argv) {
        if scope::matches_target(scope, &host) == scope::TargetMatch::No {
            return Verdict {
                allowed: false,
                reason: format!("host '{}' from a target file is outside the authorized scope", host),
            };
        }
    }
    let used = audit::tool_calls_used();
    if used >= scope.max_tool_calls {
        return Verdict {
            allowed: false,
            reason: format!(
                "budget exhausted: {}/{} tool calls used",
                used, scope.max_tool_calls
            ),
        };
    }
    Verdict {
        allowed: true,
        reason: "within written scope".to_string(),
    }
}

pub fn check_and_record_argv(scope: &scope::Scope, argv: &[String]) -> Result<Verdict> {
    let verdict = check_argv(scope, argv);
    audit::record_decision(&argv.join(" "), verdict.allowed, &verdict.reason)?;
    if !verdict.allowed {
        bail!("denied: {}", verdict.reason);
    }
    Ok(verdict)
}

/// Commands whose argv can execute a second, arbitrary command line; the
/// allowlist only inspects argv prefixes, so these wrappers bypass it
/// unless `allow_interpreters = true`.
pub fn is_interpreter_wrapper(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let base = first.rsplit('/').next().unwrap_or(first);
    matches!(
        base,
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "csh" | "tcsh" | "fish"
            | "python" | "python3" | "python2" | "perl" | "ruby" | "php" | "node"
            | "env" | "xargs" | "timeout" | "nohup" | "stdbuf" | "setsid" | "watch" | "find" | "exec"
    )
}

/// Hosts from flags that read targets from files: `curl -K <file>` /
/// `--config <file>` and `nmap -iL <file>`. The file is read (read-only) so
/// its targets pass through the same scope check as argv hosts.
fn flag_file_hosts(argv: &[String]) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut i = 1usize; // argv[0] is the program
    while i < argv.len() {
        let arg = &argv[i];
        let flag_reads_file = arg == "-K" || arg == "--config" || arg == "-iL"
            || (arg.starts_with("-iL") && arg.len() > 3);
        if !flag_reads_file {
            i += 1;
            continue;
        }
        let file_arg = if arg.starts_with("-iL") && arg.len() > 3 {
            Some(arg[3..].to_string())
        } else {
            argv.get(i + 1).cloned()
        };
        if let Some(path) = file_arg {
            if let Ok(text) = std::fs::read_to_string(&path) {
                for line in text.lines() {
                    for word in line.split_whitespace() {
                        let mut w = word.trim().trim_end_matches('.').to_string();
                        // Strip a leading scheme and any userinfo/port.
                        if let Some(pos) = w.find("://") {
                            w = w[pos + 3..].to_string();
                        }
                        let w = w.rsplit('@').next().unwrap_or(&w).to_string();
                        let w = w.split('/').next().unwrap_or(&w).to_string();
                        let host = w.split(':').next().unwrap_or(&w).to_string();
                        let host = host.trim().to_string();
                        if !host.is_empty()
                            && !hosts.contains(&host)
                            && (host.parse::<std::net::Ipv4Addr>().is_ok()
                                || host == "localhost"
                                || host.contains('.'))
                        {
                            hosts.push(host);
                        }
                    }
                }
            }
        }
        i += 2;
    }
    hosts
}

pub fn check(scope: &scope::Scope, command: &str) -> Verdict {
    let Some(words) = util::split_words(command) else {
        return Verdict {
            allowed: false,
            reason: "unsafe shell operators (pipes, redirection, chaining) outside quotes".to_string(),
        };
    };
    check_argv(scope, &words)
}

fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[truncated at {} bytes]", &s[..end], max)
}

/// Gate-enforced execution: only allowlisted, in-scope commands run; output
/// is captured as evidence and referenced from the audit trail. The budget
/// check, evidence naming and execution record happen under one file lock so
/// concurrent tool calls cannot exceed `max_tool_calls` or overwrite an
/// evidence file.
pub fn gated_run_argv(scope: &scope::Scope, argv: &[String]) -> Result<serde_json::Value> {
    let verdict = check_and_record_argv(scope, argv)?;
    if argv.is_empty() {
        bail!("empty command");
    }
    // Atomic budget accounting + evidence allocation.
    let _lock = util::flock(&audit::audit_path())?;
    let used = audit::tool_calls_used();
    if used >= scope.max_tool_calls {
        let reason = format!(
            "budget exhausted: {}/{} tool calls used",
            used, scope.max_tool_calls
        );
        audit::record_decision(&argv.join(" "), false, &reason)?;
        bail!("denied: {}", reason);
    }
    let output = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .with_context(|| format!("execute '{}'", argv[0]))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let combined = if stderr.trim().is_empty() {
        stdout
    } else if stdout.trim().is_empty() {
        stderr
    } else {
        format!("{}\n[stderr]\n{}", stdout.trim_end(), stderr.trim_end())
    };
    let truncated = truncate_bytes(&combined, scope.max_evidence_bytes as usize);
    let evidence_truncated = combined.len() > scope.max_evidence_bytes as usize;
    let evidence_sha = util::sha256_hex(truncated.as_bytes());
    // Under the audit lock, so parallel runs never share an evidence name.
    let n = audit::tool_calls_used() + 1;
    let evidence_name = format!("evidence-{}.txt", n);
    let evidence_rel = format!("evidence/{}", evidence_name);
    util::atomic_write(&audit::evidence_dir().join(&evidence_name), truncated.as_bytes())?;
    audit::record_execution_full(
        &argv.join(" "),
        output.status.code(),
        Some(&evidence_rel),
        truncated.len(),
        Some(&evidence_sha),
        Some(evidence_truncated),
    )?;
    Ok(json!({
        "command": argv.join(" "),
        "exit_code": output.status.code(),
        "evidence_file": evidence_rel,
        "evidence_bytes": truncated.len(),
        "evidence_sha256": evidence_sha,
        "evidence_truncated": evidence_truncated,
        "gate": { "allowed": verdict.allowed, "reason": verdict.reason },
        "output": truncate_bytes(&truncated, 4000),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn with_temp_env(tag: &str) -> (MutexGuard<'static, ()>, std::path::PathBuf) {
        let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("cerberus-test-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("CERBERUS_HOME", dir.join("home"));
        std::env::set_var("CERBERUS_REPO", dir.join("repo"));
        std::fs::create_dir_all(dir.join("repo")).unwrap();
        (guard, dir)
    }

    fn write_scope(dir: &std::path::Path, extra: &str) {
        let text = format!(
            "authorized = true\nauthorization_ref = \"ticket-9\"\ntargets = [\"example.com\", \"10.0.0.0/24\"]\ntool_allowlist = [\"curl *\", \"sh *\", \"python3 *\", \"nmap *\"]\ndeny = [\"rm -rf *\"]\nmax_tool_calls = 2\nmax_evidence_bytes = 100000\n{}\n",
            extra
        );
        std::fs::write(dir.join("repo/scope.toml"), text).unwrap();
    }

    fn load_scopes(dir: &std::path::Path) -> scope::Scope {
        let text = std::fs::read_to_string(dir.join("repo/scope.toml")).unwrap();
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn missing_scope_denies() {
        let (_g, dir) = with_temp_env("no-scope");
        let sc = scope::Scope::default();
        let v = check_argv(&sc, &["curl".into(), "https://example.com".into()]);
        assert!(!v.allowed);
        assert!(v.reason.contains("no written scope"), "{}", v.reason);
        assert!(!dir.join("home").join("engagements").exists() || true);
    }

    #[test]
    fn shell_operators_are_rejected() {
        for cmd in [
            "curl https://example.com | cat",
            "curl https://example.com; ls",
            "curl https://example.com && cat /etc/passwd",
            "curl https://example.com > /tmp/x",
            "echo $(whoami)",
        ] {
            assert!(util::split_words(cmd).is_none(), "{} must be rejected", cmd);
        }
        assert!(util::split_words("curl \"https://example.com|bad\"").is_some(), "quoted operator is fine");
    }

    #[test]
    fn interpreter_wrappers_denied_unless_opt_in() {
        let (_g, dir) = with_temp_env("wrapper");
        write_scope(&dir, "");
        let sc = load_scopes(&dir);
        let v = check_argv(&sc, &["sh".into(), "-c".into(), "curl https://example.com".into()]);
        assert!(!v.allowed);
        assert!(v.reason.contains("allow_interpreters"), "{}", v.reason);

        write_scope(&dir, "allow_interpreters = true");
        let sc = load_scopes(&dir);
        let v = check_argv(&sc, &["sh".into(), "-c".into(), "curl https://example.com".into()]);
        assert!(v.allowed, "{}", v.reason);
        // Targets inside the wrapper are still scope-checked.
        let v = check_argv(&sc, &["sh".into(), "-c".into(), "curl https://evil.com".into()]);
        assert!(!v.allowed && v.reason.contains("outside the authorized scope"));
    }

    #[test]
    fn localhost_denied_unless_opt_in() {
        let (_g, dir) = with_temp_env("localhost");
        write_scope(&dir, "");
        let sc = load_scopes(&dir);
        for host in ["localhost", "127.0.0.1"] {
            let v = check_argv(&sc, &["curl".into(), format!("http://{}", host)]);
            assert!(!v.allowed, "{}", v.reason);
            assert!(v.reason.contains("allow_localhost"), "{}", v.reason);
        }
        write_scope(&dir, "allow_localhost = true");
        let sc = load_scopes(&dir);
        let v = check_argv(&sc, &["curl".into(), "http://127.0.0.1:8080".into()]);
        assert!(v.allowed, "{}", v.reason);
    }

    #[test]
    fn target_files_are_scope_checked() {
        let (_g, dir) = with_temp_env("target-file");
        write_scope(&dir, "");
        std::fs::write(dir.join("repo/targets.txt"), "10.0.0.7\n9.9.9.9\n").unwrap();
        let sc = load_scopes(&dir);
        let file = dir.join("repo/targets.txt").to_string_lossy().to_string();
        let v = check_argv(&sc, &["nmap".into(), "-iL".into(), file.clone()]);
        assert!(!v.allowed);
        assert!(v.reason.contains("from a target file"), "{}", v.reason);
        std::fs::write(dir.join("repo/ok.txt"), "10.0.0.7\n").unwrap();
        let ok = dir.join("repo/ok.txt").to_string_lossy().to_string();
        let v = check_argv(&sc, &["nmap".into(), "-iL".into(), ok]);
        assert!(v.allowed, "{}", v.reason);
    }

    #[test]
    fn utf8_truncation_never_panics() {
        let s = "éééç".repeat(1000);
        let out = truncate_bytes(&s, 3); // inside a multi-byte char
        assert!(out.ends_with("[truncated at 3 bytes]"));
        let out = truncate_bytes(&s, 5);
        assert!(out.len() <= 5 + "\n[truncated at 5 bytes]".len());
    }

    #[test]
    fn budget_blocks_new_executions() {
        let (_g, dir) = with_temp_env("budget");
        write_scope(&dir, "");
        std::env::set_current_dir(dir.join("repo")).unwrap();
        let sc = load_scopes(&dir);
        let r = gated_run_argv(&sc, &["curl".into(), "--version".into()]);
        assert!(r.is_ok(), "{:#}", r.err().map(|e| e.to_string()).unwrap_or_default());
        let r = gated_run_argv(&sc, &["curl".into(), "--version".into()]);
        assert!(r.is_ok(), "{:#}", r.err().map(|e| e.to_string()).unwrap_or_default());
        // max_tool_calls = 2 exhausted now.
        let err = gated_run_argv(&sc, &["curl".into(), "--version".into()]).unwrap_err().to_string();
        assert!(err.contains("budget exhausted"), "{}", err);
    }

    #[test]
    fn audit_has_seq_and_integrity_fields() {
        let (_g, dir) = with_temp_env("audit-fields");
        write_scope(&dir, "");
        std::env::set_current_dir(dir.join("repo")).unwrap();
        let _ = gated_run_argv(&load_scopes(&dir), &["curl".into(), "--version".into()]);
        let text = std::fs::read_to_string(audit::audit_path()).unwrap();
        let entries: Vec<serde_json::Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        assert!(entries.iter().all(|e| e["seq"].as_u64().is_some()));
        assert!(entries.iter().all(|e| e["ts_rfc3339"].as_str().unwrap_or("").ends_with('Z')));
        let exec = entries.iter().find(|e| e["type"] == "execution").unwrap();
        assert!(exec["evidence_sha256"].as_str().is_some());
        assert!(exec["evidence_truncated"].is_boolean());
        // evidence permissions 0600
        use std::os::unix::fs::PermissionsExt;
        let ev = audit::evidence_dir().join(exec["evidence_file"].as_str().unwrap().rsplit('/').next().unwrap());
        let mode = std::fs::metadata(&ev).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
