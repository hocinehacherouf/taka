//! Actions and reusable workflows used by GitHub Actions.

pub mod files;
pub mod github;
pub mod lockfile;

use std::path::Path;

use crate::advisories::Advisory;
use crate::ecosystem::{Ecosystem, Net};
use crate::fetch::SourceError;
use crate::model::{
    DateOrigin, Dated, Dependency, EcosystemId, Fact, Facts, Release, Signal, fact,
};
use crate::version::TagVersion;
use files::is_commit;

/// The one lock file of a repository, relative to its root.
pub const LOCK_PATH: &str = ".github/workflows/actions.lock";

pub struct GithubActions;

impl Ecosystem for GithubActions {
    fn id(&self) -> EcosystemId {
        EcosystemId::GithubActions
    }

    fn matches(&self, path: &Path) -> bool {
        let yaml = path.extension().is_some_and(|e| e == "yml" || e == "yaml");
        let workflow = path.parent() == Some(Path::new(".github/workflows"));
        let action = path.file_stem().is_some_and(|s| s == "action");
        path == Path::new(LOCK_PATH) || (yaml && (workflow || action))
    }

    /// Nothing for the lock file: `discover` applies it to the whole repository.
    fn extract(&self, path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
        if path == Path::new(LOCK_PATH) {
            return Ok(Vec::new());
        }
        files::extract_workflow(path, content)
    }

    fn parse_arg(&self, arg: &str) -> Option<Dependency> {
        files::action_dependency(arg, "", None).filter(|d| !d.reference.unresolved)
    }

    fn versions(&self, dep: &Dependency, net: &Net) -> Result<Vec<Release>, SourceError> {
        github::tags(repo_of(dep)?, net)
    }

    fn pin_of(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<String> {
        match commit_of(dep, version, net) {
            Ok(commit) => Signal::Value(commit),
            Err(error) => Signal::Unknown(error.to_string()),
        }
    }

    /// The release date; for a tag without a release, the date of its commit.
    fn date(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<Dated> {
        let dated = repo_of(dep).and_then(|repo| {
            if let Some(at) = github::release_date(repo, version, net)? {
                let origin = DateOrigin::Registry;
                return Ok(Dated { at, origin });
            }
            let commit = commit_of(dep, version, net)?;
            let at = github::commit_date(repo, &commit, net)?;
            let origin = DateOrigin::Publisher;
            Ok(Dated { at, origin })
        });
        match dated {
            Ok(dated) => Signal::Value(dated),
            Err(error) => Signal::Unknown(error.to_string()),
        }
    }

    fn current_facts(&self, dep: &Dependency, versions: &[Release], net: &Net) -> Facts {
        let version = dep.reference.version.as_deref();
        let pin = dep.reference.pin.as_deref();
        // A branch such as `main` is not reported as pinned.
        let branch = version.is_some_and(|v| TagVersion::parse(v).is_none() && !is_commit(v));
        let archived = match repo_of(dep).and_then(|repo| github::archived(repo, net)) {
            Ok(archived) => Fact::Bool(archived),
            Err(error) => Fact::Unknown(error.to_string()),
        };
        Facts::from([
            (fact::PINNED, Fact::Bool(pin.is_some() && !branch)),
            (fact::MOVED_TAG, moved_tag(dep, versions, net)),
            (fact::ARCHIVED, archived),
            (fact::EOL, Fact::NotApplicable),
        ])
    }

    fn advisories(&self, _: &Dependency, _: &[Release], _: &Net) -> Signal<Vec<Advisory>> {
        Signal::NotAssessed
    }
}

/// `owner/repo`: the name of a resolved reference, checked before it goes into a URL.
fn repo_of(dep: &Dependency) -> Result<&str, SourceError> {
    if dep.reference.unresolved {
        let text = format!("not an action reference: {}", dep.raw);
        return Err(SourceError::Unexpected(text));
    }
    Ok(&dep.name)
}

fn commit_of(dep: &Dependency, tag: &str, net: &Net) -> Result<String, SourceError> {
    let tags = github::tags(repo_of(dep)?, net)?;
    let found = tags.into_iter().find(|r| r.version == tag);
    found.and_then(|r| r.pin).ok_or(SourceError::NotFound)
}

/// Whether the exact tag written next to the pinned commit still points to it. Floating
/// tags move by design.
fn moved_tag(dep: &Dependency, versions: &[Release], net: &Net) -> Fact {
    let (Some(version), Some(pin)) = (&dep.reference.version, &dep.reference.pin) else {
        return Fact::NotApplicable;
    };
    if !TagVersion::parse(version).is_some_and(|v| v.is_exact()) {
        return Fact::NotApplicable;
    }
    // An empty list may mean the listing failed: ask again to know which.
    let listed;
    let tags = if versions.is_empty() {
        listed = match repo_of(dep).and_then(|repo| github::tags(repo, net)) {
            Ok(tags) => tags,
            Err(error) => return Fact::Unknown(error.to_string()),
        };
        &listed
    } else {
        versions
    };
    let commit = tags.iter().find(|r| r.version == *version);
    let commit = commit.and_then(|r| r.pin.as_deref());
    Fact::Bool(commit.is_none_or(|c| !c.eq_ignore_ascii_case(pin)))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn matches_file_names() {
        for name in [
            ".github/workflows/ci.yml",
            ".github/workflows/ci.yaml",
            "action.yml",
            "a/b/action.yaml",
            LOCK_PATH,
        ] {
            assert!(GithubActions.matches(Path::new(name)), "{name}");
        }
        for name in [
            "ci.yml",
            ".github/workflows/sub/ci.yml",
            "a/.github/workflows/actions.lock",
            "my-action.yml",
        ] {
            assert!(!GithubActions.matches(Path::new(name)), "{name}");
        }
    }
}
