//! Written scope: the engagement's authorization contract. Deny-by-default:
//! a missing, unsigned or invalid scope file denies everything.

use crate::util;
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::Ipv4Addr;
use std::path::PathBuf;

pub const SCOPE_TEMPLATE: &str = r#"# Cerberus engagement scope - WRITTEN AUTHORIZATION REQUIRED.
# Testing systems without explicit authorization is strictly prohibited.
# Set `authorized = true` ONLY after you hold written permission for every
# target listed below, and reference that written authorization.

authorized = false
authorization_ref = ""          # e.g. "ticket-123" or contract reference

# Targets you are authorized to test: domains (suffix match on dot
# boundaries) and IPv4 addresses or CIDR ranges.
targets = [
    # "example.com",
    # "10.0.0.0/24",
]

# Tools the engagement may run, as argv-prefix globs ("*" = anything after).
tool_allowlist = [
    # "nmap *",
    # "curl *",
    # "dig *",
    # "openssl *",
]

# Commands denied regardless of the allowlist.
deny = [
    "rm -rf *",
    "sudo *",
    "dd *",
    "mkfs*",
    "shutdown*",
    "reboot*",
    "chmod 777 *",
]

# Engagement budgets.
max_tool_calls = 200
max_evidence_bytes = 1048576

# Localhost / 127.0.0.1 / ::1 targets are denied unless this is true.
allow_localhost = false

# Interpreter/shell wrappers (sh -c, bash -lc, python3 -c, perl -e, env,
# timeout ...) are denied unless this is true; they can smuggle arbitrary
# commands past argv-prefix allowlisting.
allow_interpreters = false
"#;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Scope {
    pub authorized: bool,
    pub authorization_ref: String,
    pub targets: Vec<String>,
    pub tool_allowlist: Vec<String>,
    pub deny: Vec<String>,
    #[serde(default = "default_max_tool_calls")]
    pub max_tool_calls: u64,
    #[serde(default = "default_max_evidence_bytes")]
    pub max_evidence_bytes: u64,
    /// Allow localhost/127.0.0.1/::1 as targets (default false).
    #[serde(default)]
    pub allow_localhost: bool,
    /// Allow interpreter/shell wrapper commands (default false).
    #[serde(default)]
    pub allow_interpreters: bool,
}

impl Default for Scope {
    fn default() -> Self {
        Self {
            authorized: false,
            authorization_ref: String::new(),
            targets: Vec::new(),
            tool_allowlist: Vec::new(),
            deny: vec![
                "rm -rf *".into(),
                "sudo *".into(),
                "dd *".into(),
                "mkfs*".into(),
                "shutdown*".into(),
                "reboot*".into(),
                "chmod 777 *".into(),
            ],
            max_tool_calls: default_max_tool_calls(),
            max_evidence_bytes: default_max_evidence_bytes(),
            allow_localhost: false,
            allow_interpreters: false,
        }
    }
}

fn default_max_tool_calls() -> u64 {
    200
}

fn default_max_evidence_bytes() -> u64 {
    1_048_576
}

/// How many parent directories scope discovery walks up from the repo dir
/// before giving up.
pub const SCOPE_SEARCH_DEPTH: usize = 8;

/// The scope.toml actually selected during upward search, if any.
pub fn scope_selected_path() -> Option<PathBuf> {
    let repo = util::repo_dir();
    let mut dir = repo.clone();
    for _ in 0..SCOPE_SEARCH_DEPTH {
        let candidate = dir.join("scope.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

pub fn scope_path() -> PathBuf {
    scope_selected_path().unwrap_or_else(|| util::repo_dir().join("scope.toml"))
}

pub fn load_raw() -> Result<Scope> {
    let path = scope_path();
    if !path.is_file() {
        bail!(
            "no written scope: create one first with `cerberus scope-init` at {}",
            path.display()
        );
    }
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let scope: Scope = toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    Ok(scope)
}

/// Strict load: requires a present, authorized, referenced scope with targets.
pub fn load() -> Result<Scope> {
    let scope = load_raw()?;
    let path = scope_path();
    if !scope.authorized {
        bail!(
            "scope is not authorized: set `authorized = true` in {} only with written permission",
            path.display()
        );
    }
    if scope.authorization_ref.trim().is_empty() {
        bail!(
            "authorization_ref is empty: reference the written permission in {}",
            path.display()
        );
    }
    if scope.targets.is_empty() {
        bail!("targets list is empty: add authorized targets to {}", path.display());
    }
    Ok(scope)
}

pub fn init(targets: Option<&str>, authorization_ref: Option<&str>) -> Result<PathBuf> {
    let path = scope_path();
    if path.is_file() {
        bail!(
            "scope already exists at {} - refusing to overwrite; edit it in place",
            path.display()
        );
    }
    let mut content = SCOPE_TEMPLATE.to_string();
    if let Some(targets_str) = targets {
        let t_list: Vec<&str> = targets_str
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if !t_list.is_empty() {
            let toml_targets = t_list
                .iter()
                .map(|t| format!("\"{}\"", t))
                .collect::<Vec<_>>()
                .join(", ");
            content = content.replace("targets = [\n    # \"example.com\",\n    # \"10.0.0.0/24\",\n]", &format!("targets = [{}]", toml_targets));
            content = content.replace("targets = []", &format!("targets = [{}]", toml_targets));
        }
    }
    if let Some(auth_ref) = authorization_ref {
        content = content.replace(
            "authorization_ref = \"\"",
            &format!("authorization_ref = \"{}\"", auth_ref.trim().replace('"', "")),
        );
    }
    util::atomic_write(&path, content.as_bytes())?;
    Ok(path)
}

pub fn save(scope: &Scope) -> Result<PathBuf> {
    let path = scope_path();
    let text = toml::to_string_pretty(scope).context("serialize scope")?;
    let header = "# Cerberus engagement scope - WRITTEN AUTHORIZATION REQUIRED.\n# Testing systems without explicit authorization is strictly prohibited.\n\n";
    util::atomic_write(&path, format!("{}{}", header, text).as_bytes())?;
    Ok(path)
}

pub fn summary(scope: &Scope, audit_count: u64) -> serde_json::Value {
    json!({
        "scope_file": scope_path().display().to_string(),
        "authorized": scope.authorized,
        "authorization_ref": scope.authorization_ref,
        "targets": scope.targets,
        "tool_allowlist": scope.tool_allowlist,
        "deny": scope.deny,
        "max_tool_calls": scope.max_tool_calls,
        "tool_calls_used": audit_count,
        "max_evidence_bytes": scope.max_evidence_bytes,
        "allow_localhost": scope.allow_localhost,
        "allow_interpreters": scope.allow_interpreters,
    })
}

pub fn validate(scope: &Scope) -> Vec<String> {
    let mut issues = Vec::new();
    if !scope.authorized {
        issues.push("authorized is false (gate will deny all commands)".into());
    }
    if scope.authorization_ref.trim().is_empty() {
        issues.push("authorization_ref is empty".into());
    }
    if scope.targets.is_empty() {
        issues.push("targets list is empty".into());
    }
    for t in &scope.targets {
        let t = t.trim();
        if t.is_empty() {
            issues.push("empty target entry".into());
            continue;
        }
        let ip_ok = t.parse::<Ipv4Addr>().is_ok();
        let cidr_ok = {
            let parts: Vec<&str> = t.split('/').collect();
            parts.len() == 2
                && parts[0].parse::<Ipv4Addr>().is_ok()
                && parts[1].parse::<u8>().map(|n| n <= 32).unwrap_or(false)
        };
        let domain_ok = Regex::new(r"^([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$")
            .map(|r| r.is_match(t))
            .unwrap_or(false)
            || t == "localhost";
        if !(ip_ok || cidr_ok || domain_ok) {
            issues.push(format!("target '{}' is not a recognized domain, IPv4, or CIDR", t));
        }
    }
    if scope.tool_allowlist.is_empty() {
        issues.push("tool_allowlist is empty (all commands will be denied)".into());
    }
    if scope.max_tool_calls == 0 {
        issues.push("max_tool_calls is 0 (budget exhausted immediately)".into());
    }
    if scope.max_evidence_bytes == 0 {
        issues.push("max_evidence_bytes is 0 (evidence capture will be empty)".into());
    }
    issues
}

pub fn add_target(scope: &mut Scope, target: &str) -> bool {
    let t = target.trim().to_string();
    if t.is_empty() || scope.targets.iter().any(|x| x == &t) {
        return false;
    }
    scope.targets.push(t);
    true
}

pub fn remove_target(scope: &mut Scope, target: &str) -> bool {
    let before = scope.targets.len();
    scope.targets.retain(|x| x != target.trim());
    scope.targets.len() != before
}

pub fn add_allow(scope: &mut Scope, pattern: &str) -> bool {
    let p = pattern.trim().to_string();
    if p.is_empty() || scope.tool_allowlist.iter().any(|x| x == &p) {
        return false;
    }
    scope.tool_allowlist.push(p);
    true
}

pub fn remove_allow(scope: &mut Scope, pattern: &str) -> bool {
    let before = scope.tool_allowlist.len();
    scope.tool_allowlist.retain(|x| x != pattern.trim());
    scope.tool_allowlist.len() != before
}

pub fn add_deny(scope: &mut Scope, pattern: &str) -> bool {
    let p = pattern.trim().to_string();
    if p.is_empty() || scope.deny.iter().any(|x| x == &p) {
        return false;
    }
    scope.deny.push(p);
    true
}

pub fn remove_deny(scope: &mut Scope, pattern: &str) -> bool {
    let before = scope.deny.len();
    scope.deny.retain(|x| x != pattern.trim());
    scope.deny.len() != before
}

/// Glob-ish match: "nmap *" matches any command starting with "nmap ";
/// "mkfs*" matches any command starting with "mkfs"; a pattern without "*"
/// matches only the exact command line.
pub fn glob_match(pattern: &str, command: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        if prefix.ends_with(' ') {
            let p = prefix.trim_end();
            command == p || command.starts_with(&format!("{} ", p))
        } else {
            command.starts_with(prefix)
        }
    } else {
        command == pattern
    }
}

fn parse_ipv4(text: &str) -> Option<u32> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out: u32 = 0;
    for p in parts {
        let v: u8 = p.parse().ok()?;
        out = (out << 8) | v as u32;
    }
    Some(out)
}

fn ip_in_cidr(ip: u32, cidr: &str) -> bool {
    let (addr, bits) = match cidr.split_once('/') {
        Some((a, b)) => (a, b),
        None => return parse_ipv4(cidr) == Some(ip),
    };
    let Ok(bits): std::result::Result<u32, _> = bits.parse() else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let Some(base) = parse_ipv4(addr) else {
        return false;
    };
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    (ip & mask) == (base & mask)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetMatch {
    Domain,
    Ip,
    No,
}

/// Match a hostname/address against the scope: dot-boundary suffix for
/// domains, exact/CIDR for IPv4.
pub fn matches_target(scope: &Scope, host: &str) -> TargetMatch {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return TargetMatch::No;
    }
    let ip = parse_ipv4(&host);
    for target in &scope.targets {
        let t = target.trim();
        if let Some(ip_val) = ip {
            if ip_in_cidr(ip_val, t) {
                return TargetMatch::Ip;
            }
        }
        let tl = t.trim_end_matches('.').to_ascii_lowercase();
        if tl.contains('/') || tl.parse::<Ipv4Addr>().is_ok() {
            continue;
        }
        if host == tl || host.ends_with(&format!(".{}", tl)) {
            return TargetMatch::Domain;
        }
    }
    TargetMatch::No
}

/// Extract candidate hosts from command arguments: bare hostnames, IPs and
/// URL authorities.
pub fn extract_hosts(args: &[String]) -> Vec<String> {
    // '@' is legal inside an authority (userinfo@host:port); userinfo and the
    // port are stripped below.
    let url_re = Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/\s]+)").unwrap();
    let host_re = Regex::new(r"^([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$").unwrap();
    let mut hosts = Vec::new();
    for arg in args {
        // Interpreter-wrapper payloads (sh -c "curl https://x") are single
        // arguments containing whole command lines: extract candidates from
        // every whitespace-separated token, not just whole args.
        for arg in arg.split_whitespace() {
            let candidate = if let Some(c) = url_re.captures(arg) {
                let authority = c[1].to_string();
                authority
                    .rsplit('@')
                    .next()
                    .unwrap_or(&authority)
                    .split(':')
                    .next()
                    .unwrap_or(&authority)
                    .to_string()
            } else if arg.starts_with('-') {
                continue;
            } else if arg.parse::<Ipv4Addr>().is_ok() || host_re.is_match(arg) {
                arg.trim_end_matches('/').split(':').next().unwrap_or(arg).to_string()
            } else if arg.contains(':') && arg.contains('.') {
                // host:port
                arg.trim_end_matches('/').split(':').next().unwrap_or(arg).to_string()
            } else {
                continue;
            };
            let candidate = candidate.trim().to_string();
            if !candidate.is_empty() && !candidate.contains(' ') && !hosts.contains(&candidate) {
                hosts.push(candidate);
            }
        }
    }
    hosts
}

pub fn is_dangerous(scope: &Scope, command: &str) -> bool {
    scope.deny.iter().any(|p| glob_match(p, command))
}

pub fn is_allowlisted(scope: &Scope, command: &str) -> bool {
    scope.tool_allowlist.iter().any(|p| glob_match(p, command))
}

pub fn scope_file_present() -> bool {
    scope_path().is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        let mut s = Scope::default();
        s.authorized = true;
        s.authorization_ref = "ticket-1".into();
        s.targets = vec!["example.com".into(), "10.0.0.0/24".into()];
        s
    }

    #[test]
    fn domain_boundary_matches_suffix_only_on_dots() {
        let s = scope();
        assert_eq!(matches_target(&s, "example.com"), TargetMatch::Domain);
        assert_eq!(matches_target(&s, "api.example.com"), TargetMatch::Domain);
        assert_eq!(matches_target(&s, "badexample.com"), TargetMatch::No, "suffix must respect dot boundaries");
        assert_eq!(matches_target(&s, "example.com.evil.io"), TargetMatch::No);
        assert_eq!(matches_target(&s, "Example.COM."), TargetMatch::Domain);
    }

    #[test]
    fn cidr_contains_only_in_range() {
        let s = scope();
        assert_eq!(matches_target(&s, "10.0.0.5"), TargetMatch::Ip);
        assert_eq!(matches_target(&s, "10.0.0.254"), TargetMatch::Ip);
        assert_eq!(matches_target(&s, "10.0.1.1"), TargetMatch::No);
        assert_eq!(matches_target(&s, "11.0.0.1"), TargetMatch::No);
    }

    #[test]
    fn extracts_hosts_from_urls_userinfo_and_ports() {
        let hosts = extract_hosts(&[
            "curl".into(),
            "https://user:pass@api.example.com:8443/path".into(),
            "10.0.0.9:8080".into(),
            "--silent".into(),
        ]);
        println!("hosts: {:?}", hosts);
        assert!(hosts.contains(&"api.example.com".to_string()), "{:?}", hosts);
        assert!(hosts.contains(&"10.0.0.9".to_string()), "{:?}", hosts);
    }
}
