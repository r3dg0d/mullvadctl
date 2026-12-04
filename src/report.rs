//! `privsec.report/v1` envelope (see privsec-tools docs/schema).

use chrono::{DateTime, Utc};
use serde::Serialize;

pub const SCHEMA: &str = "privsec.report/v1";

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    AttentionRecommended,
    ConfigurationIssue,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Observed,
    Unavailable,
    Unverified,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    #[allow(dead_code)]
    Low,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub source: String,
    pub observation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub check: String,
    pub title: String,
    pub severity: Severity,
    pub status: Status,
    pub confidence: Confidence,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remediation_hints: Vec<String>,
}

impl Finding {
    pub fn new(id: &str, check: &str, severity: Severity, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            check: check.into(),
            title: title.into(),
            severity,
            status: Status::Observed,
            confidence: Confidence::High,
            evidence: vec![],
            limitation: None,
            remediation_hints: vec![],
        }
    }
    pub fn status(mut self, s: Status) -> Self {
        self.status = s;
        self
    }
    pub fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }
    pub fn evidence(mut self, source: &str, obs: impl Into<String>) -> Self {
        self.evidence.push(Evidence {
            source: source.into(),
            observation: obs.into(),
        });
        self
    }
    pub fn limitation(mut self, l: impl Into<String>) -> Self {
        self.limitation = Some(l.into());
        self
    }
    pub fn hint(mut self, h: impl Into<String>) -> Self {
        self.remediation_hints.push(h.into());
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Operation {
    pub id: String,
    pub kind: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorEntry {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report<D: Serialize> {
    pub schema: &'static str,
    pub tool: &'static str,
    pub version: &'static str,
    pub operation: Operation,
    /// succeeded | partial | failed | unavailable | unverified | cancelled
    pub state: &'static str,
    pub findings: Vec<Finding>,
    pub limitations: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ErrorEntry>,
    /// Tool-specific structured data for UIs (additive to the envelope).
    pub details: D,
}

pub fn operation(kind: &str, started: DateTime<Utc>) -> Operation {
    let now = Utc::now();
    Operation {
        id: format!(
            "{}-{}",
            started.format("%Y%m%dT%H%M%S%.3fZ"),
            std::process::id()
        ),
        kind: kind.into(),
        started_at: started.to_rfc3339(),
        finished_at: now.to_rfc3339(),
        duration_ms: (now - started).num_milliseconds().max(0) as u64,
    }
}
