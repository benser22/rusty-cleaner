//! Model for the JSON report published by `scan`.
//!
//! `schema_version` is part of the contract: consumers check
//! the version before interpreting the rest.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::domain::assessment::{Recommendation, Value};
use crate::domain::finding::Finding;

/// Classic scan report.
#[derive(Serialize)]
pub struct ScanReport {
    pub schema_version: u32,
    /// Version of the tool that generated it.
    pub tool: String,
    /// Generation instant (RFC 3339).
    pub generated_at: String,
    /// Totals by recommendation and by value.
    pub summary: ReportSummary,
    pub findings: Vec<Finding>,
    /// Findings marked `Keep`: listed with their reason, never cleanable.
    pub protected: Vec<Finding>,
    pub warnings: Vec<String>,
}

/// Count and size of one bucket.
#[derive(Serialize, Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Totals {
    pub count: usize,
    pub bytes: u64,
}

/// Report totals. `recoverable_bytes` is what can go to the Recycle Bin
/// (`Safe` + `Review`); the protected `Keep` data stays out.
#[derive(Serialize, Default, Debug)]
pub struct ReportSummary {
    pub safe: Totals,
    pub review: Totals,
    pub keep: Totals,
    pub recoverable_bytes: u64,
    pub by_value: BTreeMap<Value, Totals>,
}

impl ScanReport {
    /// Builds the report from the findings of a scan. Pure: the caller
    /// injects the tool version and the generation instant.
    pub fn new(
        tool: String,
        generated_at: String,
        findings: Vec<Finding>,
        warnings: Vec<String>,
    ) -> Self {
        let summary = ReportSummary::from_findings(&findings);
        let protected = findings
            .iter()
            .filter(|finding| finding.recommendation() == Recommendation::Keep)
            .cloned()
            .collect();
        Self {
            schema_version: 2,
            tool,
            generated_at,
            summary,
            findings,
            protected,
            warnings,
        }
    }
}

impl ReportSummary {
    /// Totals of a set of findings by recommendation and by value. Shared
    /// by the JSON report, the terminal table and the HTML report.
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Self::default();
        for finding in findings {
            let bucket = match finding.recommendation() {
                Recommendation::Safe => &mut summary.safe,
                Recommendation::Review => &mut summary.review,
                Recommendation::Keep => &mut summary.keep,
            };
            bucket.count += 1;
            bucket.bytes += finding.size_bytes;

            let value = finding
                .assessment
                .as_ref()
                .map(|assessment| assessment.value)
                .unwrap_or(Value::Unknown);
            let entry = summary.by_value.entry(value).or_default();
            entry.count += 1;
            entry.bytes += finding.size_bytes;
        }
        summary.recoverable_bytes = summary.safe.bytes + summary.review.bytes;
        summary
    }

    /// Totals of one recommendation bucket.
    pub fn totals(&self, recommendation: Recommendation) -> Totals {
        match recommendation {
            Recommendation::Safe => self.safe,
            Recommendation::Review => self.review,
            Recommendation::Keep => self.keep,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::assessment::{
        Assessment, Confidence, Reason, Recommendation, Signal, Value,
    };
    use crate::domain::finding::Kind;
    use crate::domain::rule::Category;

    fn finding(recommendation: Recommendation, value: Value, size_bytes: u64) -> Finding {
        Finding {
            rule_id: "test".into(),
            app: "test".into(),
            category: Some(Category::Temp),
            path: r"C:\u\Temp\x".into(),
            kind: Kind::File,
            size_bytes,
            review: false,
            modified: None,
            assessment: Some(Assessment {
                recommendation,
                confidence: Confidence::High,
                value,
                score: None,
                reasons: vec![Reason {
                    code: Signal::KnownFixedRule,
                    detail: "prueba".into(),
                    weight: 0,
                }],
                what_if: "prueba".into(),
                regenerate: None,
                native_command: None,
                requires_admin: false,
            }),
        }
    }

    #[test]
    fn totals_returns_the_bucket_of_each_recommendation() {
        let summary = ReportSummary::from_findings(&[
            finding(Recommendation::Safe, Value::RegeneratesInstantly, 10),
            finding(Recommendation::Keep, Value::UserData, 30),
        ]);

        assert_eq!(summary.totals(Recommendation::Safe).bytes, 10);
        assert_eq!(summary.totals(Recommendation::Review), Totals::default());
        assert_eq!(summary.totals(Recommendation::Keep).count, 1);
    }

    #[test]
    fn summary_counts_recommendations_and_values() {
        let report = ScanReport::new(
            "test".into(),
            "now".into(),
            vec![
                finding(Recommendation::Safe, Value::RegeneratesInstantly, 10),
                finding(Recommendation::Review, Value::RegeneratesOnDownload, 20),
                finding(Recommendation::Keep, Value::UserData, 30),
            ],
            Vec::new(),
        );

        assert_eq!(
            report.summary.safe,
            Totals {
                count: 1,
                bytes: 10
            }
        );
        assert_eq!(
            report.summary.review,
            Totals {
                count: 1,
                bytes: 20
            }
        );
        assert_eq!(
            report.summary.keep,
            Totals {
                count: 1,
                bytes: 30
            }
        );
        assert_eq!(report.summary.recoverable_bytes, 30);
        assert_eq!(report.summary.by_value.len(), 3);
        assert_eq!(report.protected.len(), 1);
        assert_eq!(report.protected[0].size_bytes, 30);
    }
}
