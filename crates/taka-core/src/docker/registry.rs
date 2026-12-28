//! The OCI distribution API: tags and digests. Only manifests and tag lists are asked for here.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;

use super::image_ref::{ImageRef, valid_tag};
use crate::ecosystem::Net;
use crate::fetch::{
    FetchError, Method, Request, Response, SourceError, auth_for, check_status, get_json, header,
    host_of, json_pages, parse_json, transport_error,
};
use crate::parse::made_of;

pub(super) const HOUR: Duration = Duration::from_secs(3600);
/// For content fetched by digest, which cannot change.
pub(super) const MONTH: Duration = Duration::from_secs(30 * 24 * 3600);
pub(super) const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.docker.distribution.manifest.v2+json";
const MAX_PAGES: usize = 20;

/// Bearer tokens held for the run, never on disk, by registry host and repository. Not by
/// what the challenge says: a hostile registry could name another's scope and get its token.
#[derive(Default)]
pub struct Tokens(Mutex<BTreeMap<(String, String), String>>);

/// One call chain on a repository.
pub(super) struct Session<'a> {
    net: &'a Net<'a>,
    tokens: &'a Tokens,
    repository: &'a str,
    host: &'a str,
    token: Option<String>,
}

impl<'a> Session<'a> {
    pub(super) fn new(image: &'a ImageRef, net: &'a Net<'a>, tokens: &'a Tokens) -> Self {
        let host = match image.registry.as_str() {
            "docker.io" => "registry-1.docker.io",
            other => other,
        };
        let key = (host.to_string(), image.repository.clone());
        let token = tokens.0.lock().unwrap().get(&key).cloned();
        Session {
            net,
            tokens,
            repository: &image.repository,
            host,
            token,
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
            let token = self.token_for(challenge)?;
            let key = (self.host.to_string(), self.repository.to_string());
            self.tokens.0.lock().unwrap().insert(key, token.clone());
            self.token = Some(token);
            response = self
                .send_once(method, url, accept, ttl)
                .map_err(|e| transport_error(self.host, e))?;
        }
        check_status(self.host, response)
    }

    /// `user:password` for this exact host, from a `TAKA_REGISTRY_AUTH_*` variable holding
    /// `host=user:password`. The name's suffix means nothing: it cannot spell a host.
    fn credentials(&self) -> Option<&'a str> {
        let is_host = |host: &str| {
            host.eq_ignore_ascii_case(self.host)
                || (self.host == "registry-1.docker.io" && host.eq_ignore_ascii_case("docker.io"))
        };
        let mut variables = self
            .net
            .env
            .iter()
            .filter(|(name, _)| name.starts_with("TAKA_REGISTRY_AUTH_"));
        variables.find_map(|(name, value)| match value.split_once('=') {
            Some((host, credentials)) => is_host(host).then_some(credentials),
            None => {
                log::warn!("{name} ignored: expected host=user:password");
                None
            }
        })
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
        let headers = self
            .credentials()
            .map(|c| {
                let value = format!("Basic {}", BASE64.encode(c));
                ("Authorization".into(), value)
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

/// The one part of a listing that is read: some registries add a large `manifest` map.
#[derive(Deserialize)]
struct TagPage {
    tags: Option<Vec<String>>,
}

pub fn list_tags(image: &ImageRef, net: &Net, tokens: &Tokens) -> Result<Vec<String>, SourceError> {
    let mut session = Session::new(image, net, tokens);
    let base = format!("https://{}", session.host);
    let first = session.url("tags/list?n=1000");
    let pages: Vec<TagPage> = json_pages(&base, first, MAX_PAGES, |url| {
        session.send(Method::Get, url, None, HOUR)
    })?;
    let names = pages.into_iter().filter_map(|page| page.tags).flatten();
    Ok(names.filter(|t| valid_tag(t)).collect())
}

pub fn digest_of(
    image: &ImageRef,
    tag: &str,
    net: &Net,
    tokens: &Tokens,
) -> Result<String, SourceError> {
    let mut session = Session::new(image, net, tokens);
    let url = session.url(&format!("manifests/{tag}"));
    let response = session.send(Method::Head, &url, Some(MANIFEST_TYPES), HOUR)?;
    checked_digest(session.host, header(&response, "docker-content-digest"))
}
