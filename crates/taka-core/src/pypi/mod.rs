//! Python packages used by pip and uv.

mod index;
mod project;
mod requirements;

use std::path::{Path, PathBuf};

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
/// Read to know where packages come from, by `pair`.
const SETTINGS: [&str; 3] = ["uv.toml", "pip.conf", "pip.ini"];
const REQUIREMENTS: &str = "requirements.txt";
/// `SETTINGS`, and what else holds for requirements installed at the root.
const ROOT_SETTINGS: [&str; 5] = ["uv.toml", "pip.conf", "pip.ini", MANIFEST, REQUIREMENTS];

pub struct Pypi;

fn file_name(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

/// Whether the settings file `name` makes pip or uv look somewhere else than PyPI.
fn names_index(name: &str, content: &str) -> Result<bool, String> {
    if name == "uv.toml" {
        return project::settings(content);
    }
    // pip takes `_` for `-`, and `:` for `=`, in any section.
    let keys = content
        .lines()
        .filter_map(|line| line.split(['=', ':']).next());
    let mut keys = keys.map(|key| key.trim().replace('_', "-").to_ascii_lowercase());
    let options = ["index-url", "extra-index-url", "find-links"];
    Ok(keys.any(|key| options.contains(&key.trim_start_matches("--"))))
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
            || SETTINGS.contains(&name)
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
            name if SETTINGS.contains(&name) => names_index(name, content).map(|_| Vec::new()),
            // Read for its options alone, by `pair`: what it pins is not installed by it.
            name if name.starts_with("constraints") && !in_requirements(path) => Ok(Vec::new()),
            _ => Ok(requirements::extract(path, content)),
        }
    }

    fn pair(&self, files: &mut [ExtractedFile]) {
        // The settings of a directory hold for all below it, but for what a lock file says.
        // Those of a `pyproject.toml` are for requirements files: its workspace is `pair`ed above.
        let settings = files.iter().filter_map(|file| {
            let name = file_name(&file.path);
            let manifest = name == MANIFEST;
            let names = match manifest {
                true => project::manifest_settings(&file.content),
                false if SETTINGS.contains(&name) => names_index(name, &file.content),
                false => return None,
            };
            // One that cannot be read may name an index.
            let holds = file.dependencies.is_err() || names != Ok(false);
            holds.then_some((file.path.parent()?.to_path_buf(), manifest))
        });
        let settings: Vec<_> = settings.collect();
        requirements::inherit(files, |path| {
            settings.iter().any(|(above, _)| path.starts_with(above))
        });
        project::pair(files);
        for file in files.iter_mut().filter(|f| file_name(&f.path) != LOCK) {
            let listed = file_name(&file.path).ends_with(".txt");
            let mut held = settings.iter().filter(|(_, manifest)| listed || !manifest);
            if held.any(|(above, _)| file.path.starts_with(above)) {
                all_foreign(file.dependencies.as_deref_mut().unwrap_or_default());
            }
        }
    }

    fn settings(&self) -> &'static [&'static str] {
        &ROOT_SETTINGS
    }

    fn routed(&self, name: &str, file: &ExtractedFile) -> Option<String> {
        let manifest = file_name(&file.path) == MANIFEST;
        // A source of the project's own is not on PyPI either.
        if manifest && project::sourced(&file.content, name) {
            return Some(FOREIGN.into());
        }
        let mut declared = file.dependencies.iter().flatten();
        declared.find_map(|dep| dep.foreign.clone().filter(|_| dep.name == name))
    }

    fn includes(&self, path: &Path, content: &str) -> Vec<PathBuf> {
        match file_name(path).ends_with(".txt") {
            true => requirements::included(path, content),
            false => Vec::new(),
        }
    }

    fn declare(&self, dep: &Dependency, files: &[ExtractedFile]) -> Option<(&'static str, String)> {
        let version = dep.reference.version.as_deref()?;
        let mut content = format!("{}=={version}\n", dep.name);
        // Installed with the project's own, so that their options hold for it, as `pair`
        // reads them. The declaration is one directory below the root.
        if files.iter().any(|f| f.path == Path::new(REQUIREMENTS)) {
            content += &format!("-r ../{REQUIREMENTS}\n");
        }
        Some((REQUIREMENTS, content))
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
        locked: None,
    }
}

fn all_foreign(dependencies: &mut [Dependency]) {
    for dep in dependencies {
        dep.foreign = Some(FOREIGN.into());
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
