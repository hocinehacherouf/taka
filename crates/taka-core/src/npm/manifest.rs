//! `package.json`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use super::{NOT_NPM, dependency, directory, inside};
use crate::model::Dependency;

const NO_LOCK: &str = "no lockfile: the version in use is not known";

/// One line of a manifest's dependencies.
pub(super) struct Declared {
    pub name: String,
    spec: String,
    pub line: u32,
}

/// Where each line of a text starts, to place many borrowed keys without reading it again.
pub(super) struct Lines<'a>(&'a str, Vec<usize>);

impl<'a> Lines<'a> {
    pub fn new(content: &'a str) -> Self {
        let ends = content.match_indices('\n').map(|(at, _)| at);
        Lines(content, ends.collect())
    }

    /// The 1-based line of `part`, which is borrowed from the content.
    pub fn of(&self, part: &str) -> u32 {
        let offset = part.as_ptr() as usize - self.0.as_ptr() as usize;
        let line = 1 + self.1.partition_point(|end| *end < offset);
        u32::try_from(line).unwrap_or(u32::MAX)
    }
}

/// What the manifest installs. `peerDependencies` are asked of the host, not installed.
pub(super) fn declared(content: &str) -> Result<Vec<Declared>, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Manifest<'a> {
        #[serde(borrow, default)]
        dependencies: BTreeMap<&'a str, Cow<'a, str>>,
        #[serde(borrow, default)]
        dev_dependencies: BTreeMap<&'a str, Cow<'a, str>>,
        #[serde(borrow, default)]
        optional_dependencies: BTreeMap<&'a str, Cow<'a, str>>,
    }
    // npm accepts a byte order mark.
    let content = content.trim_start_matches('\u{feff}');
    let manifest: Manifest = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let lines = Lines::new(content);
    let all = [
        manifest.dependencies,
        manifest.dev_dependencies,
        manifest.optional_dependencies,
    ];
    Ok(all
        .into_iter()
        .flatten()
        .map(|(name, spec)| Declared {
            name: name.into(),
            spec: spec.into_owned(),
            line: lines.of(name),
        })
        .collect())
}

/// What a manifest depends on beyond the names a lock file accounts for.
pub(super) fn read(
    path: &Path,
    content: &str,
    accounted: &BTreeSet<String>,
) -> Result<Vec<Dependency>, String> {
    let dir = directory(path);
    let declared = declared(content)?.into_iter();
    let declared = declared.filter(|d| !accounted.contains(&d.name));
    Ok(declared.filter_map(|d| judge(path, dir, &d)).collect())
}

/// For a manifest whose lock file could not be read: the versions in use are there, so nothing
/// is looked up.
pub(super) fn unread(dependencies: &mut [Dependency]) {
    for dep in dependencies {
        dep.reference.version = None;
        dep.reference.unresolved = true;
        dep.unresolved_reason = Some("lockfile not read".into());
    }
}

enum Spec {
    /// The project's own code.
    Own,
    Elsewhere,
    Exact,
    Unknown,
}

fn classify(dir: &Path, spec: &str) -> Spec {
    if spec.starts_with("workspace:") {
        return Spec::Own;
    }
    let prefixed = ["file:", "link:", "portal:"]
        .iter()
        .find_map(|p| spec.strip_prefix(p));
    let bare = spec.starts_with(['.', '/']) || spec.starts_with("~/");
    if let Some(path) = prefixed.or(bare.then_some(spec)) {
        return if inside(dir, path) {
            Spec::Own
        } else {
            Spec::Elsewhere
        };
    }
    if semver::Version::parse(spec).is_ok() {
        Spec::Exact
    } else if spec.starts_with("catalog:") {
        Spec::Unknown
    } else if spec.contains([':', '/']) {
        // Git, a URL, a `user/repository` shorthand or another protocol.
        Spec::Elsewhere
    } else {
        Spec::Unknown
    }
}

fn judge(path: &Path, dir: &Path, declared: &Declared) -> Option<Dependency> {
    let (mut name, mut spec) = (declared.name.as_str(), declared.spec.trim());
    if let Some(alias) = spec.strip_prefix("npm:") {
        // The first `@` of a scoped name is its own.
        let at = alias.get(1..).and_then(|rest| rest.find('@'));
        (name, spec) = match at {
            Some(at) => (&alias[..=at], &alias[at + 2..]),
            None => (alias, ""),
        };
    }
    let kind = classify(dir, spec);
    // A URL can hold a password: it is not copied into the report.
    let raw = match kind {
        Spec::Own => return None,
        Spec::Elsewhere => name.into(),
        Spec::Exact | Spec::Unknown => format!("{name}@{spec}"),
    };
    let version = matches!(kind, Spec::Exact).then(|| spec.into());
    let mut dep = dependency(name, version, None, path, declared.line, raw);
    match kind {
        Spec::Elsewhere => dep.foreign = Some(NOT_NPM.into()),
        Spec::Unknown => {
            dep.reference.unresolved = true;
            dep.unresolved_reason = Some(NO_LOCK.into());
        }
        Spec::Own | Spec::Exact => {}
    }
    Some(dep)
}
