//! Report model: the complete result of a scan.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::models::finding::{Finding, Severity};

/// Top-level report for one scan.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub target: String,

    /// RFC 3339 timestamp of when the scan started.
    pub timestamp: String,

    pub duration_ms: u64,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,

    /// Human-readable names of checks that ran, e.g. `"security-headers"`.
    pub checks_performed: Vec<String>,

    pub findings: Vec<Finding>,

    pub summary: Summary,
}

/// Aggregate counts. `BTreeMap` (not `HashMap`) so JSON output is
/// deterministic across runs — important for diffing and tests.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Summary {
    pub total: usize,
    pub by_severity: BTreeMap<Severity, usize>,
}

impl Report {
    pub fn new(target: impl Into<String>, timestamp: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            timestamp: timestamp.into(),
            duration_ms: 0,
            http_status: None,
            checks_performed: Vec::new(),
            findings: Vec::new(),
            summary: Summary::default(),
        }
    }

    /// Recompute the summary after all findings have been pushed.
    ///
    /// The scanner calls this exactly once, at the end, so callers don't
    /// have to remember to keep `summary` in sync while pushing findings.
    pub fn finalize(&mut self, duration_ms: u64) {
        self.duration_ms = duration_ms;
        let mut by_severity: BTreeMap<Severity, usize> = BTreeMap::new();
        for f in &self.findings {
            *by_severity.entry(f.severity).or_insert(0) += 1;
        }
        self.summary = Summary {
            total: self.findings.len(),
            by_severity,
        };
    }
}
