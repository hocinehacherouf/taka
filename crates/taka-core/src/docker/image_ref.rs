//! Image references: `[registry/]repository[:tag][@sha256:digest]`.

use crate::model::{Dependency, EcosystemId, Location, PinSource, Reference};

const DOCKER_HUB: &str = "docker.io";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

/// Whether `s` is not empty and holds only ASCII letters, digits and `extra`.
pub(crate) fn made_of(s: &str, extra: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

pub(crate) fn valid_tag(tag: &str) -> bool {
    made_of(tag, "_.-") && !tag.starts_with(['.', '-'])
}

/// `None` for anything else: the parts end up in registry URLs.
pub fn parse_image(s: &str) -> Option<ImageRef> {
    let (name, digest) = match s.split_once('@') {
        Some((name, digest)) => {
            let hex = digest.strip_prefix("sha256:")?;
            made_of(hex, "").then_some((name, Some(digest)))?
        }
        None => (s, None),
    };
    // A colon before the last `/` belongs to the registry's port.
    let (name, tag) = match name.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => (name, Some(tag)),
        _ => (name, None),
    };
    if tag.is_some_and(|t| !valid_tag(t)) {
        return None;
    }
    let (registry, repository) = match name.split_once('/') {
        Some((host, rest)) if host == "localhost" || host.contains(['.', ':']) => (host, rest),
        _ => (DOCKER_HUB, name),
    };
    // Docker Hub's other names.
    let registry = match registry {
        "index.docker.io" | "registry-1.docker.io" => DOCKER_HUB,
        other => other,
    };
    let dots = |p: &str| p == "." || p == "..";
    let part = |p: &str| made_of(p, "._-") && !dots(p);
    if dots(registry) || !made_of(registry, ".:-[]") || !repository.split('/').all(part) {
        return None;
    }
    let repository = if registry == DOCKER_HUB && !repository.contains('/') {
        format!("library/{repository}")
    } else {
        repository.to_string()
    };
    Some(ImageRef {
        registry: registry.to_string(),
        repository,
        tag: tag
            .or(digest.is_none().then_some("latest"))
            .map(str::to_string),
        digest: digest.map(str::to_string),
    })
}

/// A variable or a text that is not an image reference gives an unresolved dependency.
pub fn image_dependency(raw: &str, location: Option<Location>) -> Dependency {
    let image = parse_image(raw);
    let unresolved = image.is_none();
    let (name, version, pin) = match image {
        Some(i) => (format!("{}/{}", i.registry, i.repository), i.tag, i.digest),
        None => (raw.to_string(), None, None),
    };
    Dependency {
        ecosystem: EcosystemId::Docker,
        name,
        reference: Reference {
            version,
            pin_source: pin.is_some().then_some(PinSource::Inline),
            pin,
            unresolved,
        },
        location,
        raw: raw.to_string(),
        transitive: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_image_table() {
        let cases = [
            ("nginx", "docker.io", "library/nginx", Some("latest"), None),
            (
                "nginx:1.27",
                "docker.io",
                "library/nginx",
                Some("1.27"),
                None,
            ),
            (
                "docker.io/nginx",
                "docker.io",
                "library/nginx",
                Some("latest"),
                None,
            ),
            (
                "bitnami/redis:7",
                "docker.io",
                "bitnami/redis",
                Some("7"),
                None,
            ),
            (
                "ghcr.io/astral-sh/uv:0.4.0",
                "ghcr.io",
                "astral-sh/uv",
                Some("0.4.0"),
                None,
            ),
            (
                "localhost:5000/app:1",
                "localhost:5000",
                "app",
                Some("1"),
                None,
            ),
            (
                "nginx:1.27@sha256:abc",
                "docker.io",
                "library/nginx",
                Some("1.27"),
                Some("sha256:abc"),
            ),
            (
                "nginx@sha256:abc",
                "docker.io",
                "library/nginx",
                None,
                Some("sha256:abc"),
            ),
        ];
        let cases = cases.into_iter().chain([
            (
                "index.docker.io/nginx",
                "docker.io",
                "library/nginx",
                Some("latest"),
                None,
            ),
            (
                "registry-1.docker.io/bitnami/redis:7",
                "docker.io",
                "bitnami/redis",
                Some("7"),
                None,
            ),
        ]);
        for (text, registry, repository, tag, digest) in cases {
            let want = ImageRef {
                registry: registry.into(),
                repository: repository.into(),
                tag: tag.map(Into::into),
                digest: digest.map(Into::into),
            };
            assert_eq!(parse_image(text), Some(want), "{text}");
        }
    }

    #[test]
    fn parse_image_refuses_what_could_not_go_in_a_url() {
        for text in [
            "",
            "nginx:",
            "a b",
            "ghcr.io/../x",
            "ghcr.io//x",
            "x?y=1",
            "x:1#2",
            "nginx@md5:abc",
            "nginx@sha256:",
            "user@ghcr.io/x",
            "../x",
        ] {
            assert_eq!(parse_image(text), None, "{text}");
        }
        let dep = image_dependency("x?y", None);
        assert!(dep.reference.unresolved);
        assert_eq!((dep.name.as_str(), dep.reference.version), ("x?y", None));
    }
}
