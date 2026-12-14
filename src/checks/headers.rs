//! HTTP security header analysis.
//!
//! Checks presence and basic configuration of the security-related response
//! headers. Severities reflect that these are defense-in-depth controls, not
//! exploitable vulnerabilities on their own.

use reqwest::header::HeaderMap;

use crate::checks::Check;
use crate::models::{Category, Finding, Severity};
use crate::scanner::FetchedResponse;

/// Inspects standard HTTP security headers.
pub struct HeadersCheck;

impl Check for HeadersCheck {
    fn name(&self) -> &'static str {
        "security-headers"
    }

    fn run(&self, response: &FetchedResponse) -> Vec<Finding> {
        let mut findings = Vec::new();
        let headers = &response.headers;

        check_csp(headers, &mut findings);
        check_hsts(headers, response.final_url.scheme(), &mut findings);
        check_xcto(headers, &mut findings);
        check_xfo(headers, &mut findings);
        check_referrer_policy(headers, &mut findings);
        check_permissions_policy(headers, &mut findings);

        findings
    }
}

// ─────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn header_values(headers: &HeaderMap, name: &str) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_owned)
        .collect()
}

// ─────────────────────────────────────────────────────────────────────
// Content-Security-Policy
// ─────────────────────────────────────────────────────────────────────

fn check_csp(headers: &HeaderMap, findings: &mut Vec<Finding>) {
    let values = header_values(headers, "content-security-policy");
    if values.is_empty() {
        findings.push(
            Finding::new(
                "header.missing.csp",
                "Missing Content-Security-Policy header",
                Severity::Medium,
                Category::Headers,
                "No Content-Security-Policy (CSP) header was observed. CSP is a \
                 defence-in-depth control that restricts where scripts, styles and \
                 other resources may load from, reducing the impact of XSS. It does \
                 not replace correct output encoding.",
            )
            .with_remediation(
                "Define a Content-Security-Policy restricting sources to trusted \
                 origins. Start in report-only mode, then enforce.",
            )
            .with_reference("https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"),
        );
        return;
    }

    // Multiple CSP headers are AND'ed by browsers; joining for our simple
    // substring checks is adequate.
    let combined = values.join("; ").to_ascii_lowercase();

    if combined.contains("'unsafe-inline'") {
        findings.push(
            Finding::new(
                "header.csp.unsafe_inline",
                "CSP allows 'unsafe-inline'",
                Severity::Low,
                Category::Headers,
                "Content-Security-Policy contains 'unsafe-inline', permitting inline \
                 <script> and style blocks. This substantially weakens CSP's XSS \
                 mitigation.",
            )
            .with_evidence("CSP contains 'unsafe-inline'")
            .with_remediation("Use nonces or hashes instead of 'unsafe-inline'."),
        );
    }

    if combined.contains("'unsafe-eval'") {
        findings.push(
            Finding::new(
                "header.csp.unsafe_eval",
                "CSP allows 'unsafe-eval'",
                Severity::Low,
                Category::Headers,
                "Content-Security-Policy contains 'unsafe-eval', permitting eval(), \
                 new Function() and similar dynamic code execution.",
            )
            .with_evidence("CSP contains 'unsafe-eval'")
            .with_remediation("Remove 'unsafe-eval' and refactor eval() usage."),
        );
    }
}

// ─────────────────────────────────────────────────────────────────────
// Strict-Transport-Security
// ─────────────────────────────────────────────────────────────────────

fn check_hsts(headers: &HeaderMap, scheme: &str, findings: &mut Vec<Finding>) {
    let value = header_str(headers, "strict-transport-security");

    match (scheme, value) {
        (_, Some(v)) => {
            match parse_max_age(v) {
                Some(0) => findings.push(
                    Finding::new(
                        "header.hsts.disabled",
                        "HSTS max-age is 0 (disabled)",
                        Severity::Low,
                        Category::Headers,
                        "Strict-Transport-Security is present but sets max-age=0, \
                         which tells browsers to stop enforcing HSTS for this host.",
                    )
                    .with_evidence(format!("Strict-Transport-Security: {v}"))
                    .with_remediation("Set max-age to at least 15552000 (180 days)."),
                ),
                Some(age) if age < 15_552_000 => findings.push(
                    Finding::new(
                        "header.hsts.low_max_age",
                        "HSTS max-age below recommended minimum",
                        Severity::Low,
                        Category::Headers,
                        "Strict-Transport-Security max-age is below 180 days. A short \
                         max-age reduces protection and blocks HSTS preload eligibility.",
                    )
                    .with_evidence(format!("Strict-Transport-Security: max-age={age}"))
                    .with_remediation(
                        "Use max-age=31536000 (1 year) with includeSubDomains.",
                    ),
                ),
                _ => {}
            }
        }
        ("https", None) => findings.push(
            Finding::new(
                "header.missing.hsts",
                "Missing Strict-Transport-Security header",
                Severity::Medium,
                Category::Headers,
                "The target is served over HTTPS but does not send \
                 Strict-Transport-Security. Without HSTS the first request can be \
                 downgraded to plain HTTP (SSL-stripping).",
            )
            .with_remediation(
                "Send Strict-Transport-Security: max-age=31536000; includeSubDomains \
                 on HTTPS responses.",
            )
            .with_reference(
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
            ),
        ),
        ("http", None) => findings.push(
            Finding::new(
                "header.hsts.not_applicable_http",
                "Strict-Transport-Security not applicable over HTTP",
                Severity::Info,
                Category::Headers,
                "The target is served over plain HTTP. Browsers ignore HSTS headers \
                 received over HTTP, so HSTS cannot be meaningfully assessed here.",
            )
            .with_remediation("Serve the target over HTTPS and rescan to assess HSTS."),
        ),
        _ => {}
    }
}

fn parse_max_age(value: &str) -> Option<u64> {
    for part in value.split(';') {
        if let Some(rest) = part.trim().strip_prefix("max-age=") {
            return rest.trim().parse::<u64>().ok();
        }
    }
    None
}

// ─────────────────────────────────────────────────────────────────────
// X-Content-Type-Options
// ─────────────────────────────────────────────────────────────────────

fn check_xcto(headers: &HeaderMap, findings: &mut Vec<Finding>) {
    match header_str(headers, "x-content-type-options") {
        None => findings.push(
            Finding::new(
                "header.missing.xcto",
                "Missing X-Content-Type-Options header",
                Severity::Low,
                Category::Headers,
                "Without X-Content-Type-Options: nosniff, browsers may MIME-sniff \
                 responses and treat e.g. a text/plain body as HTML or JavaScript. \
                 This contributes to some XSS and drive-by download scenarios.",
            )
            .with_remediation("Send X-Content-Type-Options: nosniff on all responses."),
        ),
        Some(v) if !v.eq_ignore_ascii_case("nosniff") => findings.push(
            Finding::new(
                "header.misconfigured.xcto",
                "X-Content-Type-Options has unexpected value",
                Severity::Low,
                Category::Headers,
                "X-Content-Type-Options is present but is not the only valid value \
                 `nosniff`. Browsers may ignore it.",
            )
            .with_evidence(format!("X-Content-Type-Options: {v}"))
            .with_remediation("Set X-Content-Type-Options to exactly `nosniff`."),
        ),
        Some(_) => {}
    }
}

// ─────────────────────────────────────────────────────────────────────
// X-Frame-Options
// ─────────────────────────────────────────────────────────────────────

fn check_xfo(headers: &HeaderMap, findings: &mut Vec<Finding>) {
    match header_str(headers, "x-frame-options") {
        None => findings.push(
            Finding::new(
                "header.missing.xfo",
                "Missing X-Frame-Options header",
                Severity::Low,
                Category::Headers,
                "No X-Frame-Options header was observed. Without it (and without a \
                 CSP frame-ancestors directive), the page can be embedded in a frame \
                 on another origin, enabling clickjacking. Modern deployments often \
                 rely on CSP frame-ancestors instead.",
            )
            .with_remediation(
                "Send X-Frame-Options: DENY or SAMEORIGIN, or a CSP frame-ancestors \
                 directive.",
            ),
        ),
        Some(v) => {
            let upper = v.trim().to_ascii_uppercase();
            if upper != "DENY" && upper != "SAMEORIGIN" {
                findings.push(
                    Finding::new(
                        "header.misconfigured.xfo",
                        "X-Frame-Options has non-standard value",
                        Severity::Low,
                        Category::Headers,
                        "X-Frame-Options should be DENY or SAMEORIGIN. The observed \
                         value is non-standard and may be ignored by browsers.",
                    )
                    .with_evidence(format!("X-Frame-Options: {v}"))
                    .with_remediation("Set X-Frame-Options to DENY or SAMEORIGIN."),
                );
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// Referrer-Policy
// ─────────────────────────────────────────────────────────────────────

fn check_referrer_policy(headers: &HeaderMap, findings: &mut Vec<Finding>) {
    match header_str(headers, "referrer-policy") {
        None => findings.push(
            Finding::new(
                "header.missing.referrer_policy",
                "Missing Referrer-Policy header",
                Severity::Low,
                Category::Headers,
                "Without a Referrer-Policy, browsers use their default, which can \
                 leak full URLs (including query strings) to other origins via the \
                 Referer header.",
            )
            .with_remediation(
                "Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
            ),
        ),
        Some(v) if v.trim().eq_ignore_ascii_case("unsafe-url") => findings.push(
            Finding::new(
                "header.referrer_policy.unsafe_url",
                "Referrer-Policy is set to unsafe-url",
                Severity::Medium,
                Category::Headers,
                "Referrer-Policy: unsafe-url sends the full URL including query string \
                 as the Referer to every destination, potentially leaking tokens or \
                 identifiers to third parties.",
            )
            .with_evidence("Referrer-Policy: unsafe-url")
            .with_remediation("Use strict-origin-when-cross-origin or no-referrer."),
        ),
        Some(_) => {}
    }
}

// ─────────────────────────────────────────────────────────────────────
// Permissions-Policy
// ─────────────────────────────────────────────────────────────────────

fn check_permissions_policy(headers: &HeaderMap, findings: &mut Vec<Finding>) {
    if header_str(headers, "permissions-policy").is_none() {
        findings.push(
            Finding::new(
                "header.missing.permissions_policy",
                "Missing Permissions-Policy header",
                Severity::Info,
                Category::Headers,
                "No Permissions-Policy header was observed. This header lets sites \
                 selectively disable browser features (camera, geolocation, etc.). \
                 Absence is not a vulnerability, but restricting unused features \
                 reduces impact if the site is compromised.",
            )
            .with_remediation(
                "Add Permissions-Policy restricting unused features, e.g. \
                 camera=(), microphone=(), geolocation=().",
            ),
        );
    }
}
