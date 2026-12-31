//! `package.json`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use super::{NOT_NPM, dependency, directory};
use crate::model::Dependency;
use crate::parse::{Lines, inside};

const NO_LOCK: &str = "no lockfile: the version in use is not known";

/// One line of a manifest's dependencies.
pub(super) struct Declared {
    /// The one it is installed under: an alias names another package.
    pub name: String,
    pub dependency: Dependency,
    /// Whether a lock file speaks for it.
    pub accounted: bool,
}

/// The name, specification and line of each dependency. `peerDependencies` are asked of the
/// host, not installed.
fn specs(content: &str) -> Result<Vec<(String, String, u32)>, String> {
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
    let specs = all.into_iter().flatten();
    let specs = specs.map(|(name, spec)| (name.into(), spec.into_owned(), lines.of(name)));
    Ok(specs.collect())
}

/// What the manifest installs, but the project's own code.
pub(super) fn declared(path: &Path, content: &str) -> Result<Vec<Declared>, String> {
    let declared = specs(content)?
        .into_iter()
        .filter_map(|(name, spec, line)| {
            Some(Declared {
                dependency: judge(path, &name, &spec, line)?,
                name,
                accounted: false,
            })
        });
    Ok(declared.collect())
}

/// Whether what is installed under `name` is not the registry package of that name: the
/// project's own code, an alias of another, or from elsewhere.
pub(super) fn routed(path: &Path, content: &str, name: &str) -> bool {
    specs(content).is_ok_and(|specs| {
        specs.iter().any(|(key, spec, line)| {
            let found = judge(path, key, spec, *line);
            match found {
                Some(dep) if dep.name == name => dep.foreign.is_some(),
                _ => key == name,
            }
        })
    })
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
        return if inside(dir, path).is_some() {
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

fn judge(path: &Path, name: &str, spec: &str, line: u32) -> Option<Dependency> {
    let (mut name, mut spec) = (name, spec.trim());
    if let Some(alias) = spec.strip_prefix("npm:") {
        // The first `@` of a scoped name is its own.
        let at = alias.get(1..).and_then(|rest| rest.find('@'));
        (name, spec) = match at {
            Some(at) => (&alias[..=at], &alias[at + 2..]),
            None => (alias, ""),
        };
    }
    let kind = classify(directory(path), spec);
    // A URL can hold a password: it is not copied into the report.
    let raw = match kind {
        Spec::Own => return None,
        Spec::Elsewhere => name.into(),
        Spec::Exact | Spec::Unknown => format!("{name}@{spec}"),
    };
    let version = matches!(kind, Spec::Exact).then(|| spec.into());
    let mut dep = dependency(name, version, None, path, line, raw);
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
