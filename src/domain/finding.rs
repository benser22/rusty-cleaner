//! Finding: the result unit of every scan.

use serde::{Deserialize, Serialize};
use std::time::SystemTime;

use crate::domain::assessment::{Assessment, Recommendation};
use crate::domain::rule::Category;

/// Detected item kind.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory (measured recursively).
    Directory,
    /// A registry or system entry shown as evidence. Its `path` is
    /// synthetic (`HKCU\\...`) and it can never be sent to the trash.
    Registry,
}

/// An item found by `scan` or `find`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Finding {
    /// Catalog rule that produced it (`"find"` for manual searches).
    pub rule_id: String,
    /// Associated application name.
    pub app: String,
    /// Trash category; `None` for manual searches (`find`).
    #[serde(default)]
    pub category: Option<Category>,
    /// Full path as displayed and revalidated.
    pub path: String,
    /// Item kind.
    pub kind: Kind,
    /// Size in bytes (whole tree if a directory).
    pub size_bytes: u64,
    /// Big folder (> 2 GB): listed, but never preselected and worth
    /// a second look before cleaning.
    #[serde(default)]
    pub review: bool,
    /// Most recent modification date, if readable.
    pub modified: Option<SystemTime>,
    /// Explainable assessment. Old reports do not carry it and are treated
    /// as `Review` by the cleaner.
    #[serde(default)]
    pub assessment: Option<Assessment>,
}

impl Finding {
    /// Recommendation of the finding. Old reports without an assessment
    /// are treated as `Review`: never preselected, but cleanable.
    pub fn recommendation(&self) -> Recommendation {
        self.assessment
            .as_ref()
            .map(|assessment| assessment.recommendation)
            .unwrap_or(Recommendation::Review)
    }

    /// True when the finding can be selected for cleaning. `Keep` is
    /// reserved for user data and hard-protected paths, and registry
    /// entries are evidence-only until system actions exist.
    pub fn is_selectable(&self) -> bool {
        self.kind != Kind::Registry && self.recommendation() != Recommendation::Keep
    }
}
