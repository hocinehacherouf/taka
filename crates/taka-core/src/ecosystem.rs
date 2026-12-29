//! What an ecosystem must provide.

use std::collections::BTreeMap;
use std::path::Path;

use crate::advisories::Advisory;
use crate::fetch::{Fetch, SourceError, host_of};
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

impl Net<'_> {
    /// `GITHUB_TOKEN`, only for GitHub's own API or a URL the user named in
    /// `TAKA_GITHUB_API_URL`: the scanned repository's configuration picks the API URL.
    pub fn github_token(&self) -> Option<&str> {
        let trusted = host_of(self.github_api_url).eq_ignore_ascii_case("api.github.com")
            || self
                .env
                .get("TAKA_GITHUB_API_URL")
                .is_some_and(|url| url == self.github_api_url);
        let token = self.env.get("GITHUB_TOKEN").map(String::as_str);
        token.filter(|t| trusted && !t.is_empty())
    }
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
    fn advisories(&self, dep: &Dependency, net: &Net) -> Signal<Vec<Advisory>>;
    /// The line with `dep`'s reference replaced by `version` and, when given, `pin`.
    /// Pure text. `Err` says why the line cannot be rewritten.
    fn rewrite(
        &self,
        dep: &Dependency,
        line: &str,
        version: &str,
        pin: Option<&str>,
    ) -> Result<String, String>;
}

/// What is before and after the one occurrence of `raw` on `line`.
pub(crate) fn around<'a>(line: &'a str, raw: &str) -> Result<(&'a str, &'a str), String> {
    match line.split_once(raw) {
        Some((before, after)) if !after.contains(raw) => Ok((before, after)),
        Some(_) => Err(format!("`{raw}` is on the line more than once")),
        None => Err(format!("`{raw}` is not on the line")),
    }
}
