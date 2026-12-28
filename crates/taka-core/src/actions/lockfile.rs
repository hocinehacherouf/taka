//! Reads `actions.lock`, the commits GitHub locked for a repository.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;
use serde_saphyr::Spanned;

use crate::actions::files::{action_dependency, is_commit};
use crate::docker::files::yaml_documents;
use crate::model::{Dependency, EcosystemId, Location, PinSource};

const VERSION: &str = "v0.0.3";

#[derive(Debug, Default)]
pub struct Lock {
    /// `owner/repo@ref` -> (40-hex commit, line).
    pub commits: BTreeMap<String, (String, u32)>,
}

#[derive(Deserialize)]
struct Header {
    version: String,
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    dependencies: BTreeMap<String, Entry>,
}

#[derive(Deserialize)]
struct Entry {
    commit: Spanned<String>,
}

pub fn parse_lock(content: &str) -> Result<Lock, String> {
    // The version first: another one may not have the same layout.
    let version = yaml_documents::<Header>(content)?
        .pop()
        .ok_or("empty actions.lock")?
        .version;
    if version != VERSION {
        return Err(format!("unsupported actions.lock version {version}"));
    }
    let mut lock = Lock::default();
    for file in yaml_documents::<File>(content)? {
        for (key, entry) in file.dependencies {
            let line = u32::try_from(entry.commit.defined.line()).unwrap_or(u32::MAX);
            let commit = entry.commit.value;
            let commit = commit
                .strip_prefix("sha1-")
                .filter(|c| is_commit(c))
                .ok_or_else(|| format!("line {line}: not a sha1 commit"))?;
            lock.commits.insert(key, (commit.to_string(), line));
        }
    }
    Ok(lock)
}

/// The reference as the lock keys it: what follows the `@`.
fn key(dep: &Dependency) -> Option<String> {
    let reference = &dep.reference;
    let git_ref = match reference.pin_source {
        Some(PinSource::Inline) => &reference.pin,
        _ => &reference.version,
    };
    Some(format!("{}@{}", dep.name, git_ref.as_ref()?))
}

/// Pins what the workflows leave unpinned, and adds what only the lock names.
pub fn apply_lock(deps: &mut Vec<Dependency>, lock: &Lock, lock_path: &Path) {
    let used: BTreeSet<String> = deps
        .iter()
        .filter(|d| d.ecosystem == EcosystemId::GithubActions)
        .filter_map(key)
        .collect();
    for (name, &(_, line)) in &lock.commits {
        let location = Location {
            path: lock_path.to_path_buf(),
            line,
        };
        if !used.contains(name)
            && let Some(mut dep) = action_dependency(name, "", Some(location))
        {
            dep.transitive = true;
            deps.push(dep);
        }
    }
    for dep in deps {
        if dep.ecosystem == EcosystemId::GithubActions
            && dep.reference.pin.is_none()
            && let Some((commit, _)) = key(dep).and_then(|k| lock.commits.get(&k))
        {
            dep.reference.pin = Some(commit.clone());
            dep.reference.pin_source = Some(PinSource::Lockfile);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::actions::{GithubActions, LOCK_PATH};
    use crate::config;
    use crate::discovery::{Discovered, discover};

    fn fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/repos/actions-locked")
    }

    fn run(root: &Path) -> Discovered {
        let config = config::load(root, None).unwrap();
        discover(root, &config, &[&GithubActions])
    }

    #[test]
    fn lock_gives_pins_and_transitives() {
        let found = run(&fixture());
        assert!(found.errors.is_empty(), "{:?}", found.errors);
        let rows: Vec<_> = found
            .dependencies
            .iter()
            .map(|d| {
                let pin = d.reference.pin.as_deref().unwrap();
                let at = d.location.as_ref().unwrap();
                let source = d.reference.pin_source;
                (
                    d.name.as_str(),
                    pin,
                    source,
                    d.transitive,
                    at.path.as_path(),
                )
            })
            .collect();
        let source = Some(PinSource::Lockfile);
        assert_eq!(
            rows,
            [
                (
                    "actions/cache",
                    "13aacd865c20de90d75de3b17ebe84f7a17d57d2",
                    source,
                    true,
                    Path::new(LOCK_PATH)
                ),
                (
                    "actions/checkout",
                    "3d3c42e5aac5ba805825da76410c181273ba90b1",
                    source,
                    false,
                    Path::new(".github/workflows/ci.yml")
                ),
            ]
        );
    }

    #[test]
    fn a_key_used_by_a_sha_pinned_step_is_not_a_transitive() {
        let sha = "3d3c42e5aac5ba805825da76410c181273ba90b1";
        let name = format!("actions/checkout@{sha}");
        let mut deps = vec![action_dependency(&name, "", None).unwrap()];
        let lock = Lock {
            commits: [(name, (sha.to_string(), 1))].into(),
        };
        apply_lock(&mut deps, &lock, Path::new(LOCK_PATH));
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].reference.pin_source, Some(PinSource::Inline));
    }

    #[test]
    fn unknown_lock_version_is_reported() {
        let root = std::env::temp_dir().join(format!("taka-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(".github/workflows")).unwrap();
        let workflow = ".github/workflows/ci.yml";
        fs::copy(fixture().join(workflow), root.join(workflow)).unwrap();
        let lock = fs::read_to_string(fixture().join(LOCK_PATH)).unwrap();
        fs::write(root.join(LOCK_PATH), lock.replace(VERSION, "v0.1.0")).unwrap();
        let found = run(&root);
        fs::remove_dir_all(&root).unwrap();

        assert_eq!(found.errors.len(), 1);
        assert_eq!(found.errors[0].path, Path::new(LOCK_PATH));
        let message = &found.errors[0].message;
        assert!(
            message.contains("unsupported actions.lock version v0.1.0"),
            "{message}"
        );
        assert_eq!(found.dependencies.len(), 1);
        assert_eq!(found.dependencies[0].reference.pin, None);
    }
}
