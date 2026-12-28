//! Actions and reusable workflows used by GitHub Actions.

pub mod files;
pub mod lockfile;

use std::path::Path;

use crate::advisories::Advisory;
use crate::ecosystem::{Ecosystem, Net};
use crate::fetch::SourceError;
use crate::model::{Dated, Dependency, EcosystemId, Facts, Release, Signal};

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

    fn versions(&self, _: &Dependency, _: &Net) -> Result<Vec<Release>, SourceError> {
        unimplemented!("Task 9")
    }

    fn pin_of(&self, _: &Dependency, _: &str, _: &Net) -> Signal<String> {
        unimplemented!("Task 9")
    }

    fn date(&self, _: &Dependency, _: &str, _: &Net) -> Signal<Dated> {
        unimplemented!("Task 9")
    }

    fn current_facts(&self, _: &Dependency, _: &[Release], _: &Net) -> Facts {
        unimplemented!("Task 9")
    }

    fn advisories(&self, _: &Dependency, _: &[Release], _: &Net) -> Signal<Vec<Advisory>> {
        unimplemented!("Task 9")
    }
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
