//! Container images in Dockerfiles and Compose files.

pub mod dates;
pub mod files;
pub mod image_ref;
pub mod registry;

use std::path::Path;

use crate::advisories::Advisory;
use crate::ecosystem::{Ecosystem, Net};
use crate::fetch::SourceError;
use crate::model::{Dated, Dependency, EcosystemId, Fact, Facts, PinSource, Release, Signal, fact};
use image_ref::{ImageRef, parse_image};
use registry::Tokens;

/// Holds the registry tokens of one run.
#[derive(Default)]
pub struct Docker {
    tokens: Tokens,
}

fn image_of(dep: &Dependency) -> Result<ImageRef, SourceError> {
    parse_image(&dep.name)
        .ok_or_else(|| SourceError::Unexpected(format!("not an image reference: {}", dep.name)))
}

fn file_name(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

fn is_compose(name: &str) -> bool {
    let yaml = name.ends_with(".yaml") || name.ends_with(".yml");
    yaml && (name.starts_with("compose.") || name.starts_with("docker-compose"))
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

    fn versions(&self, dep: &Dependency, net: &Net) -> Result<Vec<Release>, SourceError> {
        let tags = registry::list_tags(&image_of(dep)?, net, &self.tokens)?;
        let releases = tags.into_iter();
        Ok(releases
            .map(|version| Release {
                version,
                pin: None,
                withdrawn: false,
                unusable: None,
            })
            .collect())
    }

    fn pin_of(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<String> {
        match image_of(dep)
            .and_then(|image| registry::digest_of(&image, version, net, &self.tokens))
        {
            Ok(digest) => Signal::Value(digest),
            Err(error) => Signal::Unknown(error.to_string()),
        }
    }

    /// A tag can be pushed again. A digest that only a lock file holds is not rewritten.
    fn repins(&self, dep: &Dependency, _: &str, _: &[Release]) -> bool {
        let reference = &dep.reference;
        reference.pin.is_none()
            || (reference.pin_source == Some(PinSource::Inline) && reference.version.is_some())
    }

    fn date(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<Dated> {
        match image_of(dep) {
            Ok(image) => dates::tag_date(&image, version, net, &self.tokens),
            Err(error) => Signal::Unknown(error.to_string()),
        }
    }

    fn rewrite(
        &self,
        dep: &Dependency,
        line: &str,
        version: &str,
        pin: Option<&str>,
    ) -> Result<String, String> {
        image_ref::rewrite_image(&dep.raw, line, version, pin)
    }

    fn current_facts(&self, dep: &Dependency, _: &[Release], net: &Net) -> Facts {
        let eol = match image_of(dep) {
            Ok(image) => {
                let tag = dep.reference.version.as_deref().unwrap_or_default();
                dates::eol(&image, tag, net)
            }
            Err(error) => Fact::Unknown(error.to_string()),
        };
        Facts::from([
            (fact::PINNED, Fact::Bool(dep.reference.pin.is_some())),
            (fact::MOVED_TAG, Fact::NotApplicable),
            (fact::ARCHIVED, Fact::NotApplicable),
            (fact::EOL, eol),
        ])
    }

    fn advisories(&self, _: &Dependency, _: &Net) -> Signal<Vec<Advisory>> {
        Signal::NotAssessed
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::dates::{config_created, tag_date};
    use super::registry::{digest_of, list_tags};
    use super::*;
    use crate::ecosystem::Env;
    use crate::fetch::{CachedFetch, Fetch, FixtureFetch, Request};
    use crate::model::DateOrigin;

    const INDEX_DIGEST: &str =
        "sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1";
    const CONFIG_DIGEST: &str =
        "sha256:83b2b6703a620bf2e001ab57f7adc414d891787b3c59859b1b62909e48dd2242";

    fn fixtures() -> FixtureFetch {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/http/docker");
        FixtureFetch::new(&dir)
    }

    fn net<'a>(fetch: &'a dyn Fetch, env: &'a Env) -> Net<'a> {
        Net {
            fetch,
            github_api_url: "https://api.github.com",
            now: "2026-12-28T00:00:00Z".parse().unwrap(),
            env,
        }
    }

    fn env(pairs: &[(&str, &str)]) -> Env {
        pairs.iter().map(|&(k, v)| (k.into(), v.into())).collect()
    }

    fn image(text: &str) -> ImageRef {
        parse_image(text).unwrap()
    }

    fn authorization(req: &Request) -> Option<&str> {
        let header = req.headers.iter().find(|(n, _)| n == "Authorization");
        header.map(|(_, v)| v.as_str())
    }

    fn dated(at: &str, origin: DateOrigin) -> Signal<Dated> {
        Signal::Value(Dated {
            at: at.parse().unwrap(),
            origin,
        })
    }

    #[test]
    fn tags_follow_auth_challenge_and_pagination() {
        let (fetch, env) = (fixtures(), Env::new());
        let tags = list_tags(&image("alpine"), &net(&fetch, &env), &Tokens::default()).unwrap();
        assert_eq!(tags.len(), 12);
        assert!(tags.contains(&"2.6".into()) && tags.contains(&"3.21".into()));
        // One token exchange serves both pages, and it is never cached.
        let requests = fetch.requests();
        let exchanges: Vec<_> = requests
            .iter()
            .filter(|r| r.url.contains("/token?"))
            .collect();
        assert_eq!(exchanges.len(), 1);
        assert!(exchanges[0].ttl.is_zero());
    }

    #[test]
    fn digest_from_header() {
        let (fetch, env) = (fixtures(), Env::new());
        let digest = digest_of(
            &image("alpine"),
            "3.19",
            &net(&fetch, &env),
            &Tokens::default(),
        )
        .unwrap();
        assert_eq!(digest, INDEX_DIGEST);
    }

    #[test]
    fn hub_date_is_registry_origin() {
        let (fetch, env) = (fixtures(), Env::new());
        let date = tag_date(
            &image("alpine"),
            "3.19",
            &net(&fetch, &env),
            &Tokens::default(),
        );
        let want = dated("2025-10-09T00:24:20.169455Z", DateOrigin::Registry);
        assert_eq!(date, want);
    }

    #[test]
    fn falls_back_to_created_with_publisher_origin() {
        let (fetch, env) = (fixtures(), Env::new());
        let date = tag_date(
            &image("quay.io/org/alpine"),
            "3.19",
            &net(&fetch, &env),
            &Tokens::default(),
        );
        assert_eq!(date, dated("2025-10-08T11:10:40Z", DateOrigin::Publisher));
    }

    #[test]
    fn epoch_created_is_discarded() {
        let (fetch, env) = (fixtures(), Env::new());
        let date = tag_date(
            &image("epoch.example/app"),
            "1",
            &net(&fetch, &env),
            &Tokens::default(),
        );
        assert_eq!(date, Signal::Unknown("no release date available".into()));
    }

    #[test]
    fn ghcr_without_token_skips_packages_api() {
        let (fetch, env) = (fixtures(), Env::new());
        let date = tag_date(
            &image("ghcr.io/acme/tools/app"),
            "1.0",
            &net(&fetch, &env),
            &Tokens::default(),
        );
        assert_eq!(date, dated("2025-10-08T11:10:40Z", DateOrigin::Publisher));
        let requests = fetch.requests();
        assert!(!requests.iter().any(|r| r.url.contains("api.github.com")));
    }

    #[test]
    fn ghcr_with_token_reads_the_packages_api() {
        let (fetch, env) = (fixtures(), env(&[("GITHUB_TOKEN", "gh-t")]));
        let date = tag_date(
            &image("ghcr.io/acme/tools/app"),
            "1.0",
            &net(&fetch, &env),
            &Tokens::default(),
        );
        assert_eq!(date, dated("2025-01-02T03:04:05Z", DateOrigin::Registry));
        for req in fetch.requests() {
            let github = req.url.starts_with("https://api.github.com/");
            assert_eq!(
                authorization(&req) == Some("Bearer gh-t"),
                github,
                "{}",
                req.url
            );
        }
        // A repository that points the API elsewhere gets no token.
        let fetch = fixtures();
        let evil = Net {
            github_api_url: "https://evil.example",
            ..net(&fetch, &env)
        };
        tag_date(
            &image("ghcr.io/acme/tools/app"),
            "1.0",
            &evil,
            &Tokens::default(),
        );
        assert!(fetch.requests().iter().all(|r| !r.url.contains("evil")));
    }

    #[test]
    fn private_image_is_unknown() {
        let docker = Docker::default();
        let (fetch, env) = (fixtures(), Env::new());
        let dep = docker.parse_arg("private.example/team/app:1").unwrap();
        let versions = docker.versions(&dep, &net(&fetch, &env));
        assert!(matches!(versions, Err(SourceError::AuthRequired)));
    }

    #[test]
    fn basic_credentials_only_go_to_the_token_realm() {
        let hub = "https://auth.docker.io/token?";
        let lookalike = "https://registry-example.com/token?";
        // The image, the variable's value, and the realm that gets the credentials.
        let table = [
            ("alpine", "registry-1.docker.io=u:p", Some(hub)),
            ("alpine", "Docker.IO=u:p", Some(hub)),
            ("alpine", "u:p", None),
            (
                "registry-example.com/app",
                "registry-example.com=u:p",
                Some(lookalike),
            ),
            ("registry-example.com/app", "registry.example.com=u:p", None),
        ];
        for (name, value, realm) in table {
            let env = env(&[("TAKA_REGISTRY_AUTH_ANY", value)]);
            let fetch = fixtures();
            list_tags(&image(name), &net(&fetch, &env), &Tokens::default()).unwrap();
            let mut sent = false;
            for req in fetch.requests() {
                if authorization(&req).is_some_and(|v| v.starts_with("Basic ")) {
                    assert_eq!(authorization(&req), Some("Basic dTpw"));
                    assert!(realm.is_some_and(|r| req.url.starts_with(r)), "{}", req.url);
                    sent = true;
                }
            }
            assert_eq!(sent, realm.is_some(), "{name} with {value}");
        }
    }

    #[test]
    fn more_than_twenty_tag_pages_is_an_error() {
        let (fetch, env) = (fixtures(), Env::new());
        let tags = list_tags(
            &image("endless.example/app"),
            &net(&fetch, &env),
            &Tokens::default(),
        );
        assert!(matches!(tags, Err(SourceError::Unexpected(_))), "{tags:?}");
        assert_eq!(fetch.requests().len(), 20);
    }

    /// The registry has a date and could not give it: the publisher's proves less.
    #[test]
    fn failed_registry_date_is_not_replaced_by_the_publishers() {
        let (fetch, env) = (fixtures(), Env::new());
        let date = tag_date(
            &image("broken"),
            "1",
            &net(&fetch, &env),
            &Tokens::default(),
        );
        let want = "hub.docker.com: unexpected status 500";
        assert_eq!(date, Signal::Unknown(want.into()));
    }

    #[test]
    fn no_layer_is_ever_requested() {
        let (fetch, env) = (fixtures(), Env::new());
        let docker = Docker::default();
        let dep = docker.parse_arg("alpine:3.19").unwrap();
        let net = net(&fetch, &env);
        docker.versions(&dep, &net).unwrap();
        assert_eq!(
            docker.pin_of(&dep, "3.19", &net),
            Signal::Value(INDEX_DIGEST.into())
        );
        assert!(matches!(docker.date(&dep, "3.19", &net), Signal::Value(_)));
        let created = config_created(&image("alpine"), "3.19", &net, &docker.tokens).unwrap();
        assert!(created.is_some());
        // The run holds the token: one exchange for all of the above.
        let exchanges = fetch.requests();
        let exchanges = exchanges.iter().filter(|r| r.url.contains("/token?"));
        assert_eq!(exchanges.count(), 1);
        let requests = fetch.requests();
        let blobs: Vec<_> = requests
            .iter()
            .map(|r| &r.url)
            .filter(|u| u.contains("/blobs/"))
            .collect();
        assert!(!blobs.is_empty());
        assert!(
            blobs.iter().all(|u| u.ends_with(CONFIG_DIGEST)),
            "{blobs:?}"
        );
    }

    #[test]
    fn hostile_registry_answers_are_refused() {
        let (fetch, env) = (fixtures(), env(&[]));
        let net = net(&fetch, &env);
        let evil = image("evil.example/app");
        // A next page on another host, then a digest that would rewrite the URL.
        assert!(matches!(
            list_tags(&evil, &net, &Tokens::default()),
            Err(SourceError::Unexpected(_))
        ));
        assert!(matches!(
            config_created(&evil, "1", &net, &Tokens::default()),
            Err(SourceError::Unexpected(_))
        ));
        assert_eq!(fetch.requests().len(), 2);
    }

    #[test]
    fn offline_reads_what_an_authenticated_scan_cached() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::new();
        let online = CachedFetch::new(fixtures(), dir.path().into(), false);
        let tags = list_tags(&image("alpine"), &net(&online, &env), &Tokens::default()).unwrap();
        let offline = CachedFetch::new(fixtures(), dir.path().into(), true);
        let again = list_tags(&image("alpine"), &net(&offline, &env), &Tokens::default()).unwrap();
        assert_eq!(again, tags);
    }

    #[test]
    fn matches_file_names() {
        let docker = Docker::default();
        for name in [
            "Dockerfile",
            "a/Dockerfile.dev",
            "web.Dockerfile",
            "compose.yaml",
            "compose.yml",
            "compose.override.yaml",
            "docker-compose.yaml",
            "docker-compose.prod.yml",
        ] {
            assert!(docker.matches(Path::new(name)), "{name}");
        }
        for name in [
            "dockerfile.txt",
            "my-compose.yaml",
            "compose.json",
            "Dockerfile/x",
        ] {
            assert!(!docker.matches(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn parse_arg_builds_a_dependency_without_location() {
        let docker = Docker::default();
        let dep = docker.parse_arg("nginx:1.27").unwrap();
        assert_eq!(dep.name, "docker.io/library/nginx");
        assert_eq!(dep.reference.version.as_deref(), Some("1.27"));
        assert_eq!(dep.location, None);
        assert_eq!(docker.parse_arg("${IMAGE}"), None);
    }
}
