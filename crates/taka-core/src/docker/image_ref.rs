//! Image references: `[registry/]repository[:tag][@sha256:digest]`.

use crate::ecosystem::around;
use crate::model::{Dependency, EcosystemId, Location, PinSource, Reference};
use crate::parse::made_of;

const DOCKER_HUB: &str = "docker.io";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

pub(crate) fn valid_tag(tag: &str) -> bool {
    made_of(tag, "_.-") && !tag.starts_with(['.', '-'])
}

fn valid_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| made_of(hex, ""))
}

/// The name and the tag of a reference without its digest.
fn split_tag(name: &str) -> (&str, Option<&str>) {
    // A colon before the last `/` belongs to the registry's port.
    match name.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => (name, Some(tag)),
        _ => (name, None),
    }
}

/// `None` for anything else: the parts end up in registry URLs.
pub fn parse_image(s: &str) -> Option<ImageRef> {
    let (name, digest) = match s.split_once('@') {
        Some((name, digest)) => valid_digest(digest).then_some((name, Some(digest)))?,
        None => (s, None),
    };
    let (name, tag) = split_tag(name);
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

/// `line` with the reference `raw` moved to `tag`, and to `digest` or to no digest.
pub(crate) fn rewrite_image(
    raw: &str,
    line: &str,
    tag: &str,
    digest: Option<&str>,
) -> Result<String, String> {
    if !valid_tag(tag) || digest.is_some_and(|d| !valid_digest(d)) {
        return Err("not a tag or a digest".into());
    }
    let (before, after) = around(line, raw)?;
    let name = raw.split_once('@').map_or(raw, |(name, _)| name);
    let (name, _) = split_tag(name);
    let at = if digest.is_some() { "@" } else { "" };
    let digest = digest.unwrap_or_default();
    Ok(format!("{before}{name}:{tag}{at}{digest}{after}"))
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
        unresolved_reason: None,
        foreign: None,
        locked: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docker::Docker;
    use crate::ecosystem::Ecosystem;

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

    #[test]
    fn rewrite_table() {
        let pin = Some("sha256:bbbb");
        let pinned = "    image: \"ghcr.io/acme/app:1.2.0@sha256:aaaa\"";
        let cases = [
            (
                "FROM nginx:1.27.0 AS web",
                "nginx:1.27.0",
                "1.27.3",
                None,
                Some("FROM nginx:1.27.3 AS web"),
            ),
            (
                "FROM nginx:1.27.0",
                "nginx:1.27.0",
                "1.27.3",
                pin,
                Some("FROM nginx:1.27.3@sha256:bbbb"),
            ),
            (
                pinned,
                "ghcr.io/acme/app:1.2.0@sha256:aaaa",
                "1.3.0",
                pin,
                Some("    image: \"ghcr.io/acme/app:1.3.0@sha256:bbbb\""),
            ),
            (
                "      uses: docker://alpine:3.20",
                "alpine:3.20",
                "3.21",
                None,
                Some("      uses: docker://alpine:3.21"),
            ),
            (
                "FROM localhost:5000/app",
                "localhost:5000/app",
                "2",
                None,
                Some("FROM localhost:5000/app:2"),
            ),
            (
                "FROM nginx",
                "nginx",
                "1.27.3",
                None,
                Some("FROM nginx:1.27.3"),
            ),
            (
                "COPY --from=nginx:1.27.0 /a /b # nginx:1.27.0",
                "nginx:1.27.0",
                "1.27.3",
                None,
                None,
            ),
            // What comes from a plan file must not add text of its own to the line.
            ("FROM nginx", "nginx", "1\nRUN x", None, None),
            ("FROM nginx", "nginx", "1", Some("sha256:b\nRUN x"), None),
        ];
        for (line, raw, version, pin, want) in cases {
            let dep = image_dependency(raw, None);
            let got = Docker::default().rewrite(&dep, line, version, pin);
            assert_eq!(got.ok().as_deref(), want, "{line}");
        }
    }
}
