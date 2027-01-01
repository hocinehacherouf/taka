//! The result every renderer reads.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::advisories::Advisory;
use crate::model::{Dated, Dependency, EcosystemId, Facts, Signal};
use crate::plan::Plan;
use crate::policy::{Action, Verdict};
use crate::version::UpdateType;

/// Changes only when the JSON report breaks its readers.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub command: String,
    pub generated_at: jiff::Timestamp,
    pub summary: Summary,
    pub dependencies: Vec<DependencyReport>,
    /// The versions that updates bring into a lock file beside their own, each as `check` judges it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entering: Vec<DependencyReport>,
    pub errors: Vec<ReportError>,
    /// Only `plan` writes one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<Plan>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Summary {
    pub dependencies: usize,
    pub unresolved: usize,
    pub findings: BTreeMap<Action, usize>,
    /// Verdicts on the proposals and on what was held back.
    pub proposals: BTreeMap<Action, usize>,
    /// `<ecosystem>: <fact key>`, once each.
    pub not_assessed: Vec<String>,
    pub libyears: BTreeMap<EcosystemId, f64>,
    pub libyears_total: f64,
    /// Dependencies left out of the libyears for want of a date.
    pub undated: usize,
    /// Transitive packages checked against advisories, and nothing else.
    pub advisories_only: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DependencyReport {
    pub dependency: Dependency,
    pub exact_version: Option<String>,
    pub release_date: Signal<Dated>,
    pub facts: Facts,
    pub finding: Verdict,
    /// Whether to adopt the dependency at all. Only `check` answers.
    pub adoption: Option<Verdict>,
    /// Those that affect the current reference.
    pub advisories: Vec<AdvisoryReport>,
    /// `None` when the versions could not be listed.
    pub newest: Option<String>,
    pub proposal: Option<Proposal>,
    /// The newest candidate, when it is not the proposal. For a transitive package, the version that
    /// leaves the fewest advisories, when that is fewer than the proposal.
    pub held_back: Option<Proposal>,
    /// The newest version newer than the proposal that the project's Rust is too old for. For a
    /// transitive package, the one that leaves the fewest advisories. Only `plan` answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub newer_rust: Option<NewerRust>,
    /// Why no update is proposed for a vulnerable transitive package. Only `plan` answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unfixed: Option<String>,
    pub candidates_capped: bool,
}

impl DependencyReport {
    /// The stricter of the finding and the adoption verdict; the finding when they tie.
    pub fn verdict(&self) -> &Verdict {
        match &self.adoption {
            Some(adoption) if adoption.action > self.finding.action => adoption,
            _ => &self.finding,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Proposal {
    pub version: String,
    pub pin: Signal<String>,
    pub update_type: UpdateType,
    pub facts: Facts,
    pub verdict: Verdict,
    /// When a `wait` verdict ends.
    pub eligible_on: Option<jiff::civil::Date>,
    /// Ids of the advisories that affect the current reference and not this one.
    pub fixes: Vec<String>,
}

/// A version left out of the candidates: `--accept` cannot select it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NewerRust {
    pub version: String,
    /// The Rust it needs, and the one declared.
    pub reason: String,
    /// What the rules say of it otherwise.
    pub verdict: Verdict,
    /// Ids of the advisories that it fixes and the proposal, if any, does not.
    pub fixes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AdvisoryReport {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    /// `None` when the list of exploited vulnerabilities could not be read.
    pub exploited: Option<bool>,
    pub epss: Option<f64>,
    pub fixed_in: Vec<String>,
}

impl From<&Advisory> for AdvisoryReport {
    fn from(advisory: &Advisory) -> Self {
        AdvisoryReport {
            id: advisory.id.clone(),
            aliases: advisory.aliases.clone(),
            summary: advisory.summary.clone(),
            exploited: advisory.exploited,
            epss: advisory.epss,
            fixed_in: advisory.fixed_in(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportError {
    /// A file path, a dependency name or a source name.
    pub scope: String,
    pub message: String,
}
