//! What an ecosystem must provide.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::advisories::{self, Advisory};
use crate::fetch::{Fetch, SourceError, host_of};
use crate::model::{Dated, Dependency, EcosystemId, Fact, Facts, Release, Signal, fact};
use crate::parse::MAX_BYTES;
use crate::policy::Verdict;
use crate::report::ReportError;
use crate::version::VersionOrder;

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

/// What an update changes in a lock file beside the version and checksum of its own entry.
/// Each package is "name version"; each list is sorted.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LockChange {
    /// The version updated stays beside the new one: a package from crates.io still needs it. Only the
    /// project's own packages then name the new one; another that does says so in `entries`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kept: bool,
    /// What the entry names from now on, and no longer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<String>,
    /// The other entries that change, sorted by name and version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<EntryChange>,
    /// The entries that nothing needs any more.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
}

/// An entry that moves, is added, or only gains or loses dependencies.
/// What names a package that moves follows it, but see [`LockChange::kept`]: `added` and `dropped`
/// are what changes after that.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EntryChange {
    pub name: String,
    /// The version locked before. None for a package that is added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    pub version: String,
    /// None when the version stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<String>,
}

/// A line of a manifest that an update changes together with the lock file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequirementChange {
    /// Relative to the scanned root, with `/`.
    pub path: String,
    pub line: u32,
    /// The whole line, without its ending.
    pub before: String,
    pub after: String,
}

/// The verdict on a version that would enter a lock file: its name, the version it takes the place
/// of if it moves one, and the version.
pub type MayEnter<'a> = dyn Fn(&str, Option<&str>, &str) -> Result<Verdict, ReportError> + 'a;

/// A file an ecosystem matched, for [`Ecosystem::pair`].
#[derive(Debug)]
pub struct ExtractedFile {
    /// Relative to the scanned root.
    pub path: PathBuf,
    /// Empty when the file could not be read.
    pub content: String,
    /// What `extract` answered. An error goes to the report as this file's.
    pub dependencies: Result<Vec<Dependency>, String>,
}

pub trait Ecosystem: Sync {
    fn id(&self) -> EcosystemId;
    /// Whether this ecosystem reads the file at `path`, relative to the scanned root.
    fn matches(&self, path: &Path) -> bool;
    fn extract(&self, path: &Path, content: &str) -> Result<Vec<Dependency>, String>;
    /// The largest size of the file at `path` that is read.
    fn max_bytes(&self, _path: &Path) -> u64 {
        MAX_BYTES
    }
    /// Sees every file of this ecosystem at once, after `extract` and before anything is
    /// judged: a lock file can speak for the manifest beside it.
    fn pair(&self, _files: &mut [ExtractedFile]) {}
    /// The files at a project root that can send a package elsewhere than its public registry.
    /// Those they include are read too: see [`Ecosystem::includes`].
    fn settings(&self) -> &'static [&'static str] {
        &[]
    }
    /// The files the one at `path` reads its packages or options from.
    fn includes(&self, _path: &Path, _content: &str) -> Vec<PathBuf> {
        Vec::new()
    }
    /// Why `file`, one of `settings`, takes `name` from elsewhere than its public registry.
    fn routed(&self, name: &str, file: &ExtractedFile) -> Option<String> {
        let mut declared = file.dependencies.iter().flatten();
        declared.find_map(|dep| dep.foreign.clone().filter(|_| dep.name == name))
    }
    /// A manifest that declares `dep` alone, as its file name and content.
    /// `files` are the `settings` that are there.
    fn declare(
        &self,
        _dep: &Dependency,
        _files: &[ExtractedFile],
    ) -> Option<(&'static str, String)> {
        None
    }
    /// For `taka check`: the dependency has no location.
    fn parse_arg(&self, arg: &str) -> Option<Dependency>;
    fn version_order(&self) -> VersionOrder {
        VersionOrder::Tag
    }
    /// The name OSV gives this ecosystem, for one whose packages have a name and an exact
    /// version. Its transitive dependencies are then judged from OSV alone, and its registry
    /// can withdraw a version.
    fn osv_ecosystem(&self) -> Option<&'static str> {
        None
    }
    /// The version to match with advisories. `None` when it is not known.
    fn exact_version(
        &self,
        version: Option<&str>,
        _pin: Option<&str>,
        _versions: &[Release],
    ) -> Option<String> {
        let version = version.filter(|v| self.version_order().reads(v));
        version.map(String::from)
    }
    /// Every known version, current included, pin filled when the listing gives it.
    fn versions(&self, dep: &Dependency, net: &Net) -> Result<Vec<Release>, SourceError>;
    /// Why the package in use is not the one of its name that `versions` lists, if so.
    fn not_listed_as(&self, _dep: &Dependency, _versions: &[Release]) -> Option<String> {
        None
    }
    /// Digest or commit of that version.
    fn pin_of(&self, _dep: &Dependency, _version: &str, _net: &Net) -> Signal<String> {
        Signal::NotApplicable
    }
    /// Whether `version`, the one in use, can be proposed again with a first or a new pin.
    fn repins(&self, _dep: &Dependency, _version: &str, _versions: &[Release]) -> bool {
        false
    }
    fn date(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<Dated>;
    /// pinned, moved_tag, eol, archived.
    fn current_facts(&self, dep: &Dependency, _versions: &[Release], _net: &Net) -> Facts {
        Facts::from([
            (fact::PINNED, Fact::Bool(dep.reference.pin.is_some())),
            (fact::MOVED_TAG, Fact::NotApplicable),
            (fact::EOL, Fact::NotApplicable),
            (fact::ARCHIVED, Fact::NotApplicable),
        ])
    }
    /// Those of every version: the caller matches them.
    fn advisories(&self, dep: &Dependency, net: &Net) -> Signal<Vec<Advisory>> {
        let Some(ecosystem) = self.osv_ecosystem() else {
            return Signal::NotAssessed;
        };
        match advisories::for_package(ecosystem, &dep.name, self.version_order(), net) {
            Ok(found) => Signal::Value(found),
            Err(error) => Signal::Unknown(error.to_string()),
        }
    }
    /// The line with `dep`'s reference replaced by `version` and, when given, `pin`.
    /// Pure text. `Err` says why the line cannot be rewritten.
    fn rewrite(
        &self,
        dep: &Dependency,
        line: &str,
        version: &str,
        pin: Option<&str>,
    ) -> Result<String, String>;
    /// Whether what the project declares for `dep` admits `version`.
    fn admits(&self, _dep: &Dependency, _version: &str) -> bool {
        true
    }
    /// The lines of `manifests`, each a path and its text, that keep `dep`, an entry of their lock file,
    /// from `version`, in the order given then by line. Pure text. `Err` says why one is not rewritten.
    fn requirements(
        &self,
        _dep: &Dependency,
        _version: &str,
        _manifests: &[(&Path, &str)],
    ) -> Result<Vec<RequirementChange>, String> {
        Ok(Vec::new())
    }
    /// `lock` with `dep`, an entry as the lock file alone reads, at `version`, changed as
    /// `change` says and no further. Pure text.
    fn relock(
        &self,
        _dep: &Dependency,
        _lock: &str,
        _version: &str,
        _pin: Option<&str>,
        _change: &LockChange,
    ) -> Result<String, String> {
        Err("taka does not write this lock file yet".into())
    }
    /// What `relock` has to change for that update, from what the registry says and `manifests`,
    /// those of the whole lock file: each a path, its text, and its text as the update leaves it.
    /// `judge` says what may enter beside `dep`: only what it allows does.
    /// `Err` says why it cannot be written and, when a source failed to answer, that failure.
    fn relocks(
        &self,
        _dep: &Dependency,
        _lock: &str,
        _version: &str,
        _manifests: &[(&Path, &str, &str)],
        _judge: &MayEnter,
        _net: &Net,
    ) -> Result<LockChange, (String, Option<ReportError>)> {
        Err(("taka does not write this lock file yet".into(), None))
    }
}

/// For a manifest whose lock file could not be read: the versions in use are there, so nothing
/// is looked up.
pub(crate) fn lock_not_read(dependencies: &mut [Dependency]) {
    for dep in dependencies {
        dep.reference.version = None;
        dep.reference.unresolved = true;
        dep.unresolved_reason = Some("lockfile not read".into());
    }
}

/// The places of a lock file's entries by name: the direct ones, then the transitive ones.
pub(crate) type ByName = HashMap<String, [Vec<usize>; 2]>;

/// `key` gives the spellings of one name the same key.
///
/// shortcut: only the first 100 entries of a name are matched with a declaration, so that a
/// crafted file cannot have each declaration read them all. The others stay in the report, at
/// their lock file line. Raise it if a real project locks more.
pub(crate) fn by_name(locked: &[Dependency], key: impl Fn(&str) -> String) -> ByName {
    let mut places = ByName::new();
    for (at, dep) in locked.iter().enumerate() {
        let of_name = &mut places.entry(key(&dep.name)).or_default()[usize::from(dep.transitive)];
        if of_name.len() < 100 {
            of_name.push(at);
        }
    }
    places
}

/// The largest size at which one of `ecosystems` reads the file at `path`.
pub(crate) fn max_bytes(ecosystems: &[&dyn Ecosystem], path: &Path) -> u64 {
    let readers = ecosystems.iter().filter(|e| e.matches(path));
    let largest = readers.map(|e| e.max_bytes(path)).max();
    largest.unwrap_or(MAX_BYTES)
}

/// What is before and after the one occurrence of `raw` on `line`.
pub(crate) fn around<'a>(line: &'a str, raw: &str) -> Result<(&'a str, &'a str), String> {
    match line.split_once(raw) {
        Some((before, after)) if !after.contains(raw) => Ok((before, after)),
        Some(_) => Err(format!("`{raw}` is on the line more than once")),
        None => Err(format!("`{raw}` is not on the line")),
    }
}
