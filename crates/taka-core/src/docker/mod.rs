//! Container images in Dockerfiles and Compose files.

pub mod files;
pub mod image_ref;

use std::path::Path;

use crate::advisories::Advisory;
use crate::ecosystem::{Ecosystem, Net};
use crate::fetch::SourceError;
use crate::model::{Dated, Dependency, EcosystemId, Facts, Release, Signal};

pub struct Docker;

fn file_name(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

fn is_compose(name: &str) -> bool {
    let yaml = name.ends_with(".yaml") || name.ends_with(".yml");
    matches!(name, "compose.yaml" | "compose.yml") || (yaml && name.starts_with("docker-compose"))
}

impl Ecosystem for Docker {
    fn id(&self) -> EcosystemId {
        EcosystemId::Docker
    }

    fn matches(&self, path: &Path) -> bool {
        let name = file_name(path);
        is_compose(name)
            || name == "Dockerfile"
            || name.starts_with("Dockerfile.")
            || name.ends_with(".Dockerfile")
    }

    fn extract(&self, path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
        if is_compose(file_name(path)) {
            files::extract_compose(path, content)
        } else {
            Ok(files::extract_dockerfile(path, content))
        }
    }

    fn parse_arg(&self, arg: &str) -> Option<Dependency> {
        Some(image_ref::image_dependency(arg, None)).filter(|d| !d.reference.unresolved)
    }

    fn versions(&self, _: &Dependency, _: &Net) -> Result<Vec<Release>, SourceError> {
        unimplemented!("Task 8")
    }

    fn pin_of(&self, _: &Dependency, _: &str, _: &Net) -> Signal<String> {
        unimplemented!("Task 8")
    }

    fn date(&self, _: &Dependency, _: &str, _: &Net) -> Signal<Dated> {
        unimplemented!("Task 8")
    }

    fn current_facts(&self, _: &Dependency, _: &[Release], _: &Net) -> Facts {
        unimplemented!("Task 8")
    }

    fn advisories(&self, _: &Dependency, _: &[Release], _: &Net) -> Signal<Vec<Advisory>> {
        unimplemented!("Task 8")
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn matches_file_names() {
        for name in [
            "Dockerfile",
            "a/Dockerfile.dev",
            "web.Dockerfile",
            "compose.yaml",
            "compose.yml",
            "docker-compose.yaml",
            "docker-compose.prod.yml",
        ] {
            assert!(Docker.matches(Path::new(name)), "{name}");
        }
        for name in [
            "dockerfile.txt",
            "my-compose.yaml",
            "compose.prod.yaml",
            "Dockerfile/x",
        ] {
            assert!(!Docker.matches(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn parse_arg_builds_a_dependency_without_location() {
        let dep = Docker.parse_arg("nginx:1.27").unwrap();
        assert_eq!(dep.name, "docker.io/library/nginx");
        assert_eq!(dep.reference.version.as_deref(), Some("1.27"));
        assert_eq!(dep.location, None);
        assert_eq!(Docker.parse_arg("${IMAGE}"), None);
    }
}
