//! Explainable assessment of a finding.
//!
//! Every finding can answer three questions: how safe it is to delete
//! (`Recommendation`), what is lost (`Value`) and why the engine thinks so
//! (`Reason`). The assessment is data, not logic: the engine fills it in and
//! the presentation layer only reads it.

use serde::{Deserialize, Serialize};

/// How safe it is to delete a finding. The order matters: `Safe` is the
/// least risky and `Keep` the most protective, so `min` caps and `max`
/// degrades.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Recommendation {
    /// Regenerable cache or log: it can be preselected.
    Safe,
    /// It may be useful or hold data: the user decides.
    Review,
    /// User data, app in use, shared or system path: never delete.
    Keep,
}

/// What is lost if the finding is deleted.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Value {
    /// Regenerates by itself, with no noticeable cost (thumbnail, shader).
    RegeneratesInstantly,
    /// It is downloaded again (model, Playwright browser, package).
    RegeneratesOnDownload,
    /// It is rebuilt by compiling (target, DerivedDataCache, build cache).
    RegeneratesOnRebuild,
    /// Settings or sessions are lost, but the app keeps working.
    LosesSettings,
    /// Personal data, saves, licences, credentials or projects.
    UserData,
    /// Not enough evidence; treated as `Review`.
    Unknown,
}

/// How strong the evidence is. Kept lowercase for compatibility with the
/// deep engine reports.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// Stable signal code, used by tests and filters. Weights live in
/// `engine::score`; this enum only names them.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    KnownFixedRule,
    KnownCache,
    DiagnosticOld,
    OrphanEvidence,
    AppAbsent,
    Stale,
    NativeCommand,
    SizeHigh,
    UserContent,
    Credentials,
    ProjectOrSave,
    VirtualDisk,
    AppInUse,
    AppInstalled,
    SharedRoot,
    GenericUncertain,
    LargeReview,
    RequiresAdmin,
    RecentlyUsed,
    SingleWitness,
    /// Signal from a newer version: keep reading without failing.
    #[serde(other)]
    Unknown,
}

/// One explainable reason behind an assessment.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Reason {
    /// Stable signal for tests and filters (for example `known_cache`).
    pub code: Signal,
    /// Human text in Spanish.
    pub detail: String,
    /// Weight applied to the score; `0` when the fixed rule has no score.
    pub weight: i16,
}

/// Complete assessment of one finding.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Assessment {
    pub recommendation: Recommendation,
    pub confidence: Confidence,
    pub value: Value,
    /// `None` for anchored fixed rules: they use their class, not a score.
    pub score: Option<i16>,
    pub reasons: Vec<Reason>,
    /// «If you delete it...» in one sentence.
    pub what_if: String,
    /// How it comes back, when it does: "se regenera al abrir", "pnpm install".
    pub regenerate: Option<String>,
    /// Recommended native command, when one exists.
    pub native_command: Option<String>,
    /// Requires elevation; never preselected.
    pub requires_admin: bool,
}

impl Assessment {
    /// True when the user may preselect this finding.
    pub fn is_safe(&self) -> bool {
        self.recommendation == Recommendation::Safe
    }
}
