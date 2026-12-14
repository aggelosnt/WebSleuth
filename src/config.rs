//! Validated scan configuration.
//!
//! `ScanConfig` is the *trusted* representation of what the user asked for.
//! It is produced by `TryFrom<ScanArgs>` in `cli.rs`, which enforces the
//! safety policy. Every downstream module receives a `ScanConfig` and can
//! assume it has already been validated.

use std::time::Duration;

use url::Url;

use crate::error::{Result, WebSleuthError};

/// What format the report should be rendered in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Terminal,
    Json,
}

/// A validated request to scan a single target.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub target: Url,
    pub timeout: Duration,
    pub output: OutputFormat,
    pub follow_redirects: bool,
    pub allow_external: bool,
    pub user_agent: String,
    pub verbose: bool,
}

/// Default User-Agent: identifies the tool honestly. Never spoof.
pub fn default_user_agent() -> String {
    format!("WebSleuth/{}", env!("CARGO_PKG_VERSION"))
}

/// Parse a raw target string and enforce the safety policy.
///
/// `allow_external` is the explicit opt-in required to scan anything that
/// isn't loopback.
pub fn parse_target(raw: &str, allow_external: bool) -> Result<Url> {
    let url = Url::parse(raw)?;
    ensure_target_allowed(&url, allow_external)?;
    Ok(url)
}

/// Safety gate: refuse non-loopback targets unless explicitly authorized.
pub fn ensure_target_allowed(url: &Url, allow_external: bool) -> Result<()> {
    if is_localhost(url) || allow_external {
        return Ok(());
    }
    let host = url.host_str().unwrap_or("<unknown>").to_string();
    Err(WebSleuthError::ExternalTargetNotAllowed { host })
}

/// True iff the URL's host is loopback.
///
/// Handles the three `url::Host` variants:
/// - `Domain("localhost")` — case-insensitive, because DNS hostnames are.
/// - `Ipv4(127.x.x.x)`     — `Ipv4Addr::is_loopback()` covers the whole /8.
/// - `Ipv6(::1)`           — `Ipv6Addr::is_loopback()`.
///
/// A bare `host_str() == "localhost"` check would wrongly reject
/// `http://127.0.0.1:8080/` and `http://[::1]:8080/`, which is a security
/// bug in the *other* direction (false negatives are dangerous; false
/// positives are merely annoying).
pub fn is_localhost(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}
