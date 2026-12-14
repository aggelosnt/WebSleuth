//! Human-readable terminal report.
//!
//! Pure function: takes a `Report`, returns a formatted `String`. The caller
//! writes it to stdout. This keeps formatting testable without capturing I/O.

use std::cmp::Reverse;
use std::fmt::Write as _;

use colored::{ColoredString, Colorize};

use crate::models::{Finding, Report, Severity};

/// Render a report as colored terminal text.
pub fn render(report: &Report) -> String {
    let mut out = String::new();

    let _ = writeln!(
        out,
        "{}",
        format!("WebSleuth v{}", env!("CARGO_PKG_VERSION")).bold()
    );
    let _ = writeln!(out, "target:             {}", report.target);
    let _ = writeln!(out, "timestamp:          {}", report.timestamp);
    if let Some(status) = report.http_status {
        let _ = writeln!(out, "http_status:        {status}");
    }
    let _ = writeln!(out, "duration_ms:        {}", report.duration_ms);
    let _ = writeln!(
        out,
        "checks_performed:   {}",
        report.checks_performed.join(", ")
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "{}", summary_line(report).bold());
    let _ = writeln!(out);

    if report.findings.is_empty() {
        let _ = writeln!(out, "{}", "No issues found by the enabled checks.".green());
        return out;
    }

    // Terminal view is sorted by severity (most severe first).
    let mut findings: Vec<&Finding> = report.findings.iter().collect();
    findings.sort_by_key(|finding| Reverse(finding.severity));

    for f in findings {
        let _ = writeln!(out, "{} {} — {}", severity_label(f.severity), f.id, f.title);
        let _ = writeln!(out, "       {}", f.description);
        if let Some(ev) = &f.evidence {
            let _ = writeln!(out, "       evidence:    {ev}");
        }
        if let Some(rem) = &f.remediation {
            let _ = writeln!(out, "       remediation: {rem}");
        }
        if !f.references.is_empty() {
            let _ = writeln!(out, "       references:  {}", f.references.join(", "));
        }
        let _ = writeln!(out);
    }

    out
}

fn summary_line(report: &Report) -> String {
    let order = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    let mut parts = Vec::new();
    for sev in order {
        let count = report.summary.by_severity.get(&sev).copied().unwrap_or(0);
        if count > 0 {
            parts.push(format!("{count} {}", sev.as_str()));
        }
    }

    if parts.is_empty() {
        format!("findings: {} (none)", report.summary.total)
    } else {
        format!("findings: {} ({})", report.summary.total, parts.join(", "))
    }
}

fn severity_label(severity: Severity) -> ColoredString {
    let label = match severity {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    };
    let tag = format!("[{label:<8}]");

    match severity {
        Severity::Critical => tag.red().bold(),
        Severity::High => tag.red(),
        Severity::Medium => tag.yellow(),
        Severity::Low => tag.cyan(),
        Severity::Info => tag.blue(),
    }
}
