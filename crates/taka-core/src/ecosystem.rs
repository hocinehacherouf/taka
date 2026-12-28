//! What an ecosystem must provide.

use std::collections::BTreeMap;
use std::path::Path;

use crate::advisories::Advisory;
use crate::fetch::{Fetch, SourceError};
use crate::model::{Dated, Dependency, EcosystemId, Facts, Release, Signal};

/// Environment variables, passed in so tests never read the process environment.
pub type Env = BTreeMap<String, String>;

/// What a network query needs.
pub struct Net<'a> {
    pub fetch: &'a dyn Fetch,
    pub github_api_url: &'a str,
    pub now: jiff::Timestamp,
    pub env: &'a Env,
}

pub trait Ecosystem: Sync {
    fn id(&self) -> EcosystemId;
    /// Whether this ecosystem reads the file at `path`, relative to the scanned root.
    fn matches(&self, path: &Path) -> bool;
    fn extract(&self, path: &Path, content: &str) -> Result<Vec<Dependency>, String>;
    /// For `taka check`: the dependency has no location.
    fn parse_arg(&self, arg: &str) -> Option<Dependency>;
    /// Every known version, current included, pin filled when the listing gives it.
    fn versions(&self, dep: &Dependency, net: &Net) -> Result<Vec<Release>, SourceError>;
    /// Digest or commit of that version.
    fn pin_of(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<String>;
    fn date(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<Dated>;
    /// pinned, moved_tag, eol, archived.
    fn current_facts(&self, dep: &Dependency, versions: &[Release], net: &Net) -> Facts;
    fn advisories(
        &self,
        dep: &Dependency,
        versions: &[Release],
        net: &Net,
    ) -> Signal<Vec<Advisory>>;
}
