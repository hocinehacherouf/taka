//! Python packages used by pip and uv.

mod index;
mod project;
mod requirements;

use std::path::Path;

use crate::ecosystem::{Ecosystem, ExtractedFile, Net};
use crate::fetch::SourceError;
use crate::model::{
    Dated, Dependency, EcosystemId, Location, PinSource, Reference, Release, Signal,
};
use crate::parse::{MAX_BYTES, MAX_LOCKFILE_BYTES, made_of};
use crate::version::VersionOrder;

const FOREIGN: &str = "not from pypi.org";
const NO_LOCK: &str = "no lockfile: the version in use is not known";
const LOCK: &str = "uv.lock";
const MANIFEST: &str = "pyproject.toml";

pub struct Pypi;

fn file_name(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

/// Whether the file is directly under a `requirements` directory.
fn in_requirements(path: &Path) -> bool {
    path.parent()
        .is_some_and(|d| file_name(d) == "requirements")
}

impl Ecosystem for Pypi {
    fn id(&self) -> EcosystemId {
        EcosystemId::Pypi
    }

    fn matches(&self, path: &Path) -> bool {
        let name = file_name(path);
        let listed = name.starts_with("requirements") || name.starts_with("constraints");
        name == LOCK
            || name == MANIFEST
            || (name.ends_with(".txt") && (listed || in_requirements(path)))
    }

    fn max_bytes(&self, path: &Path) -> u64 {
        match file_name(path) {
            LOCK => MAX_LOCKFILE_BYTES,
            _ => MAX_BYTES,
        }
    }

    fn extract(&self, path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
        match file_name(path) {
            LOCK => project::lock(path, content),
            MANIFEST => project::manifest(path, content),
            // Read for its options alone, by `pair`: what it pins is not installed by it.
            name if name.starts_with("constraints") && !in_requirements(path) => Ok(Vec::new()),
            _ => Ok(requirements::extract(path, content)),
        }
    }

    fn pair(&self, files: &mut [ExtractedFile]) {
        requirements::inherit(files);
        project::inherit(files);
        project::pair(files);
    }

    fn parse_arg(&self, arg: &str) -> Option<Dependency> {
        let (name, version) = arg.split_once("==").or_else(|| arg.split_once('@'))?;
        let known = is_name(name) && self.version_order().reads(version);
        known.then(|| Dependency {
            reference: Reference {
                version: Some(version.into()),
                ..no_reference()
            },
            ..dependency(name, arg, None)
        })
    }

    fn version_order(&self) -> VersionOrder {
        VersionOrder::Pep440
    }

    fn osv_ecosystem(&self) -> Option<&'static str> {
        Some("PyPI")
    }

    fn versions(&self, dep: &Dependency, net: &Net) -> Result<Vec<Release>, SourceError> {
        index::versions(&dep.name, net)
    }

    fn date(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<Dated> {
        index::date(&dep.name, version, net)
    }

    fn rewrite(
        &self,
        dep: &Dependency,
        _line: &str,
        _version: &str,
        _pin: Option<&str>,
    ) -> Result<String, String> {
        // A direct dependency of a lock file is reported at its manifest line.
        let file = match (&dep.reference.pin_source, &dep.location) {
            (Some(PinSource::Lockfile), _) => LOCK,
            (_, Some(location)) => file_name(&location.path),
            _ => "this file",
        };
        Err(format!("taka does not write {file} yet"))
    }
}

/// A project name as PEP 503 normalises it, to compare two spellings.
pub(crate) fn normalise(name: &str) -> String {
    let words = name.split(['-', '_', '.']).filter(|word| !word.is_empty());
    let name = words.collect::<Vec<_>>().join("-");
    name.to_ascii_lowercase()
}

fn is_name(name: &str) -> bool {
    made_of(name, "-_.") && name.starts_with(|c: char| c.is_ascii_alphanumeric())
}

fn no_reference() -> Reference {
    Reference {
        version: None,
        pin: None,
        pin_source: None,
        unresolved: false,
    }
}

/// A direct dependency of which nothing but the name is known yet.
fn dependency(name: &str, raw: &str, location: Option<Location>) -> Dependency {
    Dependency {
        ecosystem: EcosystemId::Pypi,
        name: normalise(name),
        reference: no_reference(),
        location,
        raw: raw.into(),
        transitive: false,
        unresolved_reason: None,
        foreign: None,
    }
}

fn unresolve(dep: &mut Dependency, reason: &str) {
    dep.reference.version = None;
    dep.reference.unresolved = true;
    dep.unresolved_reason = Some(reason.into());
}

/// A PEP 508 requirement, as far as taka reads one.
struct Requirement<'a> {
    name: &'a str,
    /// The version after `==` or `===`, when that is the whole specifier.
    pinned: Option<&'a str>,
    url: bool,
}

/// `None` when `text` is not a requirement.
fn requirement(text: &str) -> Option<Requirement<'_>> {
    let text = text.split(';').next().unwrap_or_default().trim();
    let end = text.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c)));
    let (name, mut rest) = text.split_at(end.unwrap_or(text.len()));
    rest = rest.trim_start();
    if let Some(extras) = rest.strip_prefix('[') {
        rest = extras.split_once(']')?.1.trim_start();
    }
    let url = rest.starts_with('@');
    let specifier = rest.trim_matches(['(', ')']).trim();
    let known = url || specifier.is_empty() || specifier.starts_with(['<', '>', '=', '!', '~']);
    let exact = specifier.strip_prefix("===");
    let pinned = exact
        .or_else(|| specifier.strip_prefix("=="))
        .map(str::trim)
        .filter(|v| VersionOrder::Pep440.reads(v));
    (is_name(name) && known).then_some(Requirement { name, pinned, url })
}

fn is_vcs(word: &str) -> bool {
    ["git+", "hg+", "svn+", "bzr+"]
        .iter()
        .any(|v| word.starts_with(v))
}

/// A requirement that names its package, without a lock file to say more. A URL can hold a
/// password, so the text of such a requirement is not kept.
fn declared(text: &str, location: Location) -> Dependency {
    let Some(found) = requirement(text) else {
        let name = text.split_whitespace().next().unwrap_or(text);
        // The SCP form of a repository has no `://`.
        if text.contains("://") || is_vcs(name) {
            let name = url_name(name);
            let mut dep = dependency(&name, &name, Some(location));
            dep.foreign = Some(FOREIGN.into());
            return dep;
        }
        let mut dep = dependency(name, text, Some(location));
        unresolve(&mut dep, "not a requirement taka can read");
        return dep;
    };
    let secret = found.url || text.contains("://");
    let raw = if secret { found.name } else { text };
    let mut dep = dependency(found.name, raw, Some(location));
    match found.pinned {
        _ if found.url => dep.foreign = Some(FOREIGN.into()),
        Some(version) => dep.reference.version = Some(version.into()),
        None => unresolve(&mut dep, NO_LOCK),
    }
    dep
}

/// What to call a URL that names no package: its `#egg=`, else its last part. Never the
/// user or password before the host, nor the query.
fn url_name(url: &str) -> String {
    let (url, fragment) = url.split_once('#').unwrap_or((url, ""));
    if let Some(egg) = fragment.split('&').find_map(|p| p.strip_prefix("egg=")) {
        return egg.split('[').next().unwrap_or(egg).into();
    }
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let rest = rest.split('?').next().unwrap_or(rest).trim_end_matches('/');
    let last = match rest.rsplit_once('/') {
        Some((_, last)) => last,
        None => rest.rsplit('@').next().unwrap_or(rest),
    };
    last.into()
}
