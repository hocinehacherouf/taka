//! The OCI distribution API: tags and digests. Only manifests and tag lists are asked for here.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use super::image_ref::{ImageRef, made_of, valid_tag};
use crate::ecosystem::Net;
use crate::fetch::{
    FetchError, Method, Request, Response, SourceError, auth_for, check_status, get_json, host_of,
    parse_json, transport_error,
};

pub(super) const HOUR: Duration = Duration::from_secs(3600);
/// For content fetched by digest, which cannot change.
pub(super) const MONTH: Duration = Duration::from_secs(30 * 24 * 3600);
pub(super) const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.docker.distribution.manifest.v2+json";
const MAX_PAGES: usize = 20;

/// One call chain on a repository: the token it obtains lives only as long as it does.
pub(super) struct Session<'a> {
    net: &'a Net<'a>,
    repository: &'a str,
    host: &'a str,
    token: Option<String>,
}

impl<'a> Session<'a> {
    pub(super) fn new(image: &'a ImageRef, net: &'a Net<'a>) -> Self {
        let host = match image.registry.as_str() {
            "docker.io" => "registry-1.docker.io",
            other => other,
        };
        Session {
            net,
            repository: &image.repository,
            host,
            token: None,
        }
    }

    pub(super) fn url(&self, path: &str) -> String {
        format!("https://{}/v2/{}/{path}", self.host, self.repository)
    }

    fn send_once(
        &self,
        method: Method,
        url: &str,
        accept: Option<&str>,
        ttl: Duration,
    ) -> Result<Response, FetchError> {
        let mut headers = auth_for(url, &host_of(url), self.token.as_deref());
        headers.extend(accept.map(|a| ("Accept".into(), a.into())));
        self.net.fetch.send(&Request {
            method,
            url: url.into(),
            headers,
            body: None,
            ttl,
        })
    }

    /// Sends the request, answering one `Bearer` challenge.
    pub(super) fn send(
        &mut self,
        method: Method,
        url: &str,
        accept: Option<&str>,
        ttl: Duration,
    ) -> Result<Response, SourceError> {
        let mut result = self.send_once(method, url, accept, ttl);
        if matches!(result, Err(FetchError::Offline)) && self.token.is_none() {
            // The cache key records that a token was there, not which one: this finds
            // what an authenticated run stored. Offline, nothing is sent.
            self.token = Some("offline".into());
            result = self.send_once(method, url, accept, ttl);
            if result.is_err() {
                self.token = None;
            }
        }
        let mut response = result.map_err(|e| transport_error(self.host, e))?;
        if response.status == 401
            && let Some(challenge) = header(&response, "www-authenticate")
        {
            self.token = Some(self.token_for(challenge)?);
            response = self
                .send_once(method, url, accept, ttl)
                .map_err(|e| transport_error(self.host, e))?;
        }
        check_status(self.host, response)
    }

    fn token_for(&self, challenge: &str) -> Result<String, SourceError> {
        let param = |name: &str| {
            let start = challenge.split_once(&format!("{name}=\""))?.1;
            start.split('"').next()
        };
        let bearer = challenge
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("bearer "));
        let realm = param("realm")
            .filter(|_| bearer)
            .ok_or(SourceError::AuthRequired)?;
        let mut url = realm.to_string();
        let mut separator = if realm.contains('?') { '&' } else { '?' };
        for name in ["service", "scope"] {
            if let Some(value) = param(name) {
                let value = utf8_percent_encode(value, NON_ALPHANUMERIC);
                url.push_str(&format!("{separator}{name}={value}"));
                separator = '&';
            }
        }
        // The registry names its realm, so its credentials go there and nowhere else.
        let suffix: String = self
            .host
            .chars()
            .map(|c| match c.is_ascii_alphanumeric() {
                true => c.to_ascii_uppercase(),
                false => '_',
            })
            .collect();
        let credentials = self.net.env.get(&format!("TAKA_REGISTRY_AUTH_{suffix}"));
        let headers = credentials
            .map(|c| {
                (
                    "Authorization".into(),
                    format!("Basic {}", BASE64.encode(c)),
                )
            })
            .into_iter()
            .collect();
        let json = get_json(self.net.fetch, &url, headers, Duration::ZERO)?;
        let token = json["token"].as_str().or(json["access_token"].as_str());
        token.map(String::from).ok_or_else(|| {
            SourceError::Unexpected(format!("{}: no token in the answer", self.host))
        })
    }

    pub(super) fn json(
        &mut self,
        path: &str,
        accept: Option<&str>,
        ttl: Duration,
    ) -> Result<serde_json::Value, SourceError> {
        let response = self.send(Method::Get, &self.url(path), accept, ttl)?;
        parse_json(self.host, &response.body)
    }

    /// The URL of the next page, refused when it leaves the registry.
    fn next_page(&self, response: &Response) -> Result<Option<String>, SourceError> {
        let Some(link) = header(response, "link").filter(|l| l.contains("rel=\"next\"")) else {
            return Ok(None);
        };
        let target = link
            .split_once('<')
            .and_then(|(_, rest)| rest.split_once('>'));
        let base = format!("https://{}", self.host);
        match target {
            Some((path, _)) if path.starts_with('/') => Ok(Some(format!("{base}{path}"))),
            Some((url, _)) if url.starts_with(&format!("{base}/")) => Ok(Some(url.into())),
            _ => Err(SourceError::Unexpected(format!(
                "{}: unusable next page link",
                self.host
            ))),
        }
    }
}

fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    let found = response
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name));
    found.map(|(_, value)| value.as_str())
}

/// A digest the registry sent, checked before it goes into a URL or a report.
pub(super) fn checked_digest(host: &str, digest: Option<&str>) -> Result<String, SourceError> {
    digest
        .filter(|d| {
            d.split_once(':')
                .is_some_and(|(algorithm, hex)| made_of(algorithm, "") && made_of(hex, ""))
        })
        .map(String::from)
        .ok_or_else(|| SourceError::Unexpected(format!("{host}: missing or invalid digest")))
}

pub fn list_tags(image: &ImageRef, net: &Net) -> Result<Vec<String>, SourceError> {
    let mut session = Session::new(image, net);
    let host = session.host;
    let mut url = session.url("tags/list?n=1000");
    let mut tags = Vec::new();
    for _ in 0..MAX_PAGES {
        let response = session.send(Method::Get, &url, None, HOUR)?;
        let page = parse_json(host, &response.body)?;
        let names = page["tags"].as_array().into_iter().flatten();
        let names = names.filter_map(|t| t.as_str()).filter(|t| valid_tag(t));
        tags.extend(names.map(String::from));
        match session.next_page(&response)? {
            Some(next) => url = next,
            None => return Ok(tags),
        }
    }
    // A cut list could hide the newest version: no answer rather than a wrong one.
    Err(SourceError::Unexpected(format!(
        "{host}: more than {MAX_PAGES} pages of tags"
    )))
}

pub fn digest_of(image: &ImageRef, tag: &str, net: &Net) -> Result<String, SourceError> {
    let mut session = Session::new(image, net);
    let url = session.url(&format!("manifests/{tag}"));
    let response = session.send(Method::Head, &url, Some(MANIFEST_TYPES), HOUR)?;
    checked_digest(session.host, header(&response, "docker-content-digest"))
}
