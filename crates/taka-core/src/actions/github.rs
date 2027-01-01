//! The GitHub REST API: tags, release and commit dates, archived repositories.

use std::time::Duration;

use jiff::Timestamp;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::Value;
use ureq::http::Uri;

use super::files::is_commit;
use crate::ecosystem::Net;
use crate::fetch::{
    Method, Request, Response, SourceError, auth_for, check_status, header, host_of, json_pages,
    parse_json, transport_error,
};
use crate::model::Release;
use crate::version::TagVersion;

const HOUR: Duration = Duration::from_secs(3600);
/// For releases and commits, which hardly ever change.
const MONTH: Duration = Duration::from_secs(30 * 24 * 3600);
const MAX_PAGES: usize = 10;
/// What a tag name keeps as it is in a URL path.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'.').remove(b'-').remove(b'_');

/// The API URL comes from the scanned repository: refused when it names no host, or a user.
pub(crate) fn base<'a>(net: &Net<'a>) -> Result<&'a str, SourceError> {
    let api = net.github_api_url.trim_end_matches('/');
    let usable = api.parse::<Uri>().is_ok_and(|url| {
        url.authority()
            .is_some_and(|a| !a.host().is_empty() && !a.as_str().contains('@'))
    });
    usable
        .then_some(api)
        .ok_or_else(|| SourceError::Unexpected("not a usable GitHub API URL".into()))
}

pub(crate) fn get(url: &str, ttl: Duration, net: &Net) -> Result<Response, SourceError> {
    let host = host_of(net.github_api_url);
    let token = net.github_token();
    let mut headers = auth_for(url, &host, token);
    headers.push(("Accept".into(), "application/vnd.github+json".into()));
    let request = Request {
        method: Method::Get,
        url: url.into(),
        headers,
        body: None,
        ttl,
    };
    let response = net
        .fetch
        .send(&request)
        .map_err(|e| transport_error(&host, e))?;
    if matches!(response.status, 403 | 429)
        && header(&response, "x-ratelimit-remaining") == Some("0")
    {
        let hint = match token {
            Some(_) => "",
            None => "; set GITHUB_TOKEN to raise it",
        };
        return Err(SourceError::Throttled(format!(
            "GitHub API rate limit reached{hint}"
        )));
    }
    check_status(&host, response)
}

/// The record at `path` under `/repos/`.
fn record(path: &str, ttl: Duration, net: &Net) -> Result<Value, SourceError> {
    let url = format!("{}/repos/{path}", base(net)?);
    let response = get(&url, ttl, net)?;
    parse_json(&host_of(&url), &response.body)
}

fn date_in(value: &Value) -> Option<Timestamp> {
    value.as_str()?.parse().ok()
}

fn unexpected(what: &str) -> SourceError {
    SourceError::Unexpected(format!("GitHub API: missing or invalid {what}"))
}

#[derive(Deserialize)]
struct Tag {
    name: String,
    commit: Commit,
}

#[derive(Deserialize)]
struct Commit {
    sha: String,
}

/// Every tag, with the commit it points to.
pub fn tags(repo: &str, net: &Net) -> Result<Vec<Release>, SourceError> {
    let api = base(net)?;
    let first = format!("{api}/repos/{repo}/tags?per_page=100");
    let pages: Vec<Vec<Tag>> = json_pages(api, first, MAX_PAGES, |url| get(url, HOUR, net))?;
    let release = |tag: Tag| {
        is_commit(&tag.commit.sha)
            .then_some(Release {
                version: tag.name,
                pin: Some(tag.commit.sha),
                withdrawn: false,
                unusable: None,
            })
            .ok_or_else(|| unexpected("tag"))
    };
    pages.into_iter().flatten().map(release).collect()
}

/// When the release of `tag` was published; `None` when the tag has no release.
pub fn release_date(repo: &str, tag: &str, net: &Net) -> Result<Option<Timestamp>, SourceError> {
    let tag = utf8_percent_encode(tag, PATH_SEGMENT);
    match record(&format!("{repo}/releases/tags/{tag}"), MONTH, net) {
        Ok(release) if release["published_at"].is_null() => Ok(None),
        Ok(release) => date_in(&release["published_at"])
            .map(Some)
            .ok_or_else(|| unexpected("release date")),
        Err(SourceError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The committer date, which whoever made the commit chose.
pub fn commit_date(repo: &str, sha: &str, net: &Net) -> Result<Timestamp, SourceError> {
    let commit = record(&format!("{repo}/commits/{sha}"), MONTH, net)?;
    date_in(&commit["commit"]["committer"]["date"]).ok_or_else(|| unexpected("commit date"))
}

pub fn archived(repo: &str, net: &Net) -> Result<bool, SourceError> {
    let repository = record(repo, HOUR, net)?;
    repository["archived"]
        .as_bool()
        .ok_or_else(|| unexpected("archived flag"))
}

/// `owner/repo` as GitHub spells it today.
pub fn full_name(repo: &str, net: &Net) -> Result<String, SourceError> {
    let repository = record(repo, HOUR, net)?;
    let name = repository["full_name"].as_str();
    name.map(String::from)
        .ok_or_else(|| unexpected("repository name"))
}

/// The exact version behind a reference, to match advisories and to display.
pub fn exact_version_for(
    version: Option<&str>,
    pin: Option<&str>,
    tags: &[Release],
) -> Option<String> {
    let exact = |tag: &str| TagVersion::parse(tag).filter(TagVersion::is_exact);
    if let Some(version) = version.filter(|v| exact(v).is_some()) {
        return Some(version.into());
    }
    let named = || tags.iter().find(|r| Some(r.version.as_str()) == version);
    let commit = pin.or_else(|| named()?.pin.as_deref())?;
    tags.iter()
        .filter(|r| {
            r.pin
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(commit))
        })
        .filter_map(|r| Some((exact(&r.version)?, &r.version)))
        // A plain release before any suffixed tag, then the highest.
        .max_by_key(|(v, name)| (v.suffix.is_empty(), v.parts.clone(), *name))
        .map(|(_, version)| version.clone())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::actions::GithubActions;
    use crate::ecosystem::{Ecosystem, Env};
    use crate::fetch::{Fetch, FixtureFetch};
    use crate::model::{DateOrigin, Dated, Dependency, Fact, Signal, fact};

    const PINNED: &str = "11bd71901bbe5b1630ceea73d27597364c9af683";
    const OTHER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const API: &str = "https://api.github.com";

    fn fixtures() -> FixtureFetch {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/http/github");
        FixtureFetch::new(&dir)
    }

    fn net<'a>(fetch: &'a dyn Fetch, env: &'a Env, api: &'a str) -> Net<'a> {
        Net {
            fetch,
            github_api_url: api,
            now: "2026-12-28T00:00:00Z".parse().unwrap(),
            env,
        }
    }

    fn env(pairs: &[(&str, &str)]) -> Env {
        pairs.iter().map(|&(k, v)| (k.into(), v.into())).collect()
    }

    fn checkout(reference: &str) -> Dependency {
        let uses = format!("actions/checkout@{reference}");
        GithubActions.parse_arg(&uses).unwrap()
    }

    fn pinned_at(version: Option<&str>, pin: Option<&str>) -> Dependency {
        let mut dep = checkout("v4");
        dep.reference.version = version.map(Into::into);
        dep.reference.pin = pin.map(Into::into);
        dep
    }

    #[test]
    fn tags_carry_commits() {
        let (fetch, env) = (fixtures(), Env::new());
        let tags = tags("actions/checkout", &net(&fetch, &env, API)).unwrap();
        // Both pages of the listing.
        assert_eq!(tags.len(), 5);
        let found = tags.iter().find(|r| r.version == "v4.2.2").unwrap();
        assert_eq!(found.pin.as_deref(), Some(PINNED));
    }

    #[test]
    fn date_prefers_release_then_commit() {
        let (fetch, env) = (fixtures(), Env::new());
        let net = net(&fetch, &env, API);
        for (tag, at, origin) in [
            ("v5.0.0", "2025-08-11T12:00:00Z", DateOrigin::Registry),
            ("v4.2.1", "2024-10-07T16:48:21Z", DateOrigin::Publisher),
        ] {
            let at = at.parse().unwrap();
            let date = GithubActions.date(&checkout(tag), tag, &net);
            assert_eq!(date, Signal::Value(Dated { at, origin }), "{tag}");
        }
    }

    #[test]
    fn exact_version_for_table() {
        let (fetch, env) = (fixtures(), Env::new());
        let mut tags = tags("actions/checkout", &net(&fetch, &env, API)).unwrap();
        // A pre-release on the same commit never hides the release.
        tags.push(Release {
            version: "v4.2.2-rc1".into(),
            pin: Some(PINNED.into()),
            withdrawn: false,
            unusable: None,
        });
        for (version, pin, want) in [
            (Some("v4.2.2"), None, Some("v4.2.2")),
            (Some("v4"), None, Some("v4.2.2")),
            (None, Some(PINNED), Some("v4.2.2")),
            (Some("main"), None, None),
        ] {
            let got = exact_version_for(version, pin, &tags);
            assert_eq!(got.as_deref(), want, "{version:?} {pin:?}");
        }
    }

    #[test]
    fn moved_tag_table() {
        let (fetch, env) = (fixtures(), Env::new());
        let net = net(&fetch, &env, API);
        for (version, pin, want) in [
            (Some("v4.2.2"), Some(PINNED), Fact::Bool(false)),
            (Some("v4.2.2"), Some(OTHER), Fact::Bool(true)),
            (Some("v4"), Some(PINNED), Fact::NotApplicable),
            (Some("v4.2.2"), None, Fact::NotApplicable),
            (Some("v9.9.9"), Some(PINNED), Fact::Bool(true)),
        ] {
            let facts = GithubActions.current_facts(&pinned_at(version, pin), &[], &net);
            assert_eq!(facts[fact::MOVED_TAG], want, "{version:?} {pin:?}");
            assert_eq!(facts[fact::PINNED], Fact::Bool(pin.is_some()));
            assert_eq!(facts[fact::ARCHIVED], Fact::Bool(false));
        }
        // A branch the lock file gives a commit is pinned: the runner executes that commit.
        let branch = pinned_at(Some("main"), Some(PINNED));
        let facts = GithubActions.current_facts(&branch, &[], &net);
        assert_eq!(facts[fact::PINNED], Fact::Bool(true));
    }

    #[test]
    fn rate_limit_message_mentions_token() {
        let (fetch, env) = (fixtures(), Env::new());
        let error = tags("acme/limited", &net(&fetch, &env, API)).unwrap_err();
        assert!(matches!(error, SourceError::Throttled(_)));
        assert!(error.to_string().contains("GITHUB_TOKEN"), "{error}");
    }

    #[test]
    fn token_only_sent_to_api_host() {
        let ghe = "https://ghe.example/api/v3";
        let token = ("GITHUB_TOKEN", "t");
        for (api, opt_in, sent) in [
            (API, None, true),
            (ghe, Some(ghe), true),
            (ghe, Some("https://other.example"), false),
            // The scanned repository picks the API URL.
            ("https://evil.example", None, false),
        ] {
            let mut env = env(&[token]);
            env.extend(opt_in.map(|url| ("TAKA_GITHUB_API_URL".into(), url.into())));
            let fetch = fixtures();
            tags("actions/checkout", &net(&fetch, &env, api)).unwrap();
            for req in fetch.requests() {
                assert!(req.url.starts_with(&format!("{api}/")), "{}", req.url);
                let authorized = req.headers.iter().any(|(n, _)| n == "Authorization");
                assert_eq!(authorized, sent, "{}", req.url);
            }
        }
        for api in ["https://api.github.com@evil.example", "https://:443"] {
            let (fetch, env) = (fixtures(), env(&[token]));
            let result = tags("actions/checkout", &net(&fetch, &env, api));
            assert!(matches!(result, Err(SourceError::Unexpected(_))), "{api}");
            assert!(fetch.requests().is_empty(), "{api}");
        }
    }
}
