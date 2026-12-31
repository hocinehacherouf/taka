//! The only door to the network: every source goes through [`Fetch`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ureq::config::RedirectAuthHeaders;
use ureq::http::Uri;

/// For one answer, and for all the pages of a tag listing: `gcr.io/distroless/base` sends
/// 14.5 MB at once.
const MAX_BODY: u64 = 32 * 1024 * 1024;
/// For the document of an npm package, which holds every version: `vite`'s is 39 MB.
pub(crate) const MAX_NPM_DOCUMENT: u64 = 128 * 1024 * 1024;
/// For an answer kept as a `Value`, which takes many times more memory than its text. The
/// largest known one, the CISA KEV catalogue, is about 2 MB.
const MAX_VALUE: usize = 8 * 1024 * 1024;
/// The longest a 404 is believed: what is missing may be published later.
const MISSING_TTL: Duration = Duration::from_secs(3600);

pub const OFFLINE_MISS: &str = "offline and not in cache";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Post,
}

impl Method {
    fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
            Method::Post => "POST",
        }
    }
}

/// No `Debug`: the headers carry tokens.
#[derive(Clone)]
pub struct Request {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// How long a cached answer stays valid; zero means never written to disk.
    pub ttl: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub enum FetchError {
    Offline,
    NotHttps(String),
    TooLarge,
    Timeout,
    Transport(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Offline => f.write_str(OFFLINE_MISS),
            FetchError::NotHttps(url) => write!(f, "not an https URL: {url}"),
            FetchError::TooLarge => f.write_str("response larger than 32 MiB"),
            FetchError::Timeout => f.write_str("timed out"),
            FetchError::Transport(cause) => f.write_str(cause),
        }
    }
}

impl std::error::Error for FetchError {}

impl From<ureq::Error> for FetchError {
    fn from(error: ureq::Error) -> Self {
        match error {
            ureq::Error::RequireHttpsOnly(url) => FetchError::NotHttps(url),
            ureq::Error::BodyExceedsLimit(_) => FetchError::TooLarge,
            ureq::Error::Timeout(_) => FetchError::Timeout,
            other => FetchError::Transport(other.to_string()),
        }
    }
}

pub trait Fetch: Sync {
    fn send(&self, req: &Request) -> Result<Response, FetchError>;
}

/// The real HTTPS client.
pub struct HttpFetch {
    agent: ureq::Agent,
}

impl HttpFetch {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(30)))
            .max_redirects(5)
            .redirect_auth_headers(RedirectAuthHeaders::Never)
            .user_agent(concat!("taka/", env!("CARGO_PKG_VERSION")))
            .build();
        HttpFetch {
            agent: config.new_agent(),
        }
    }

    fn send_once(&self, req: &Request) -> Result<Response, FetchError> {
        let mut builder = ureq::http::Request::builder()
            .method(req.method.as_str())
            .uri(&req.url);
        for (name, value) in &req.headers {
            builder = builder.header(name, value);
        }
        let invalid = |e: ureq::http::Error| FetchError::Transport(e.to_string());
        let mut res = match &req.body {
            Some(body) => self.agent.run(builder.body(&body[..]).map_err(invalid)?),
            None => self.agent.run(builder.body(()).map_err(invalid)?),
        }?;
        let headers = res.headers().iter().map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes());
            (name.to_string(), value.into_owned())
        });
        Ok(Response {
            status: res.status().as_u16(),
            headers: headers.collect(),
            body: res
                .body_mut()
                .with_config()
                .limit(max_body(&req.url))
                .read_to_vec()?,
        })
    }
}

/// The most read of the answer at `url`.
fn max_body(url: &str) -> u64 {
    if url.starts_with("https://registry.npmjs.org/") {
        MAX_NPM_DOCUMENT
    } else {
        MAX_BODY
    }
}

impl Default for HttpFetch {
    fn default() -> Self {
        Self::new()
    }
}

impl Fetch for HttpFetch {
    fn send(&self, req: &Request) -> Result<Response, FetchError> {
        for wait in [1, 2, 4] {
            let res = self.send_once(req)?;
            if res.status != 429 && res.status < 500 {
                return Ok(res);
            }
            std::thread::sleep(Duration::from_secs(wait));
        }
        self.send_once(req)
    }
}

// shortcut: the body is stored as a JSON array, about 4 bytes per byte, so that a torn
// write never parses; switch to a binary layout if the cache grows too large.
#[derive(Serialize, Deserialize)]
struct Entry {
    stored_at: SystemTime,
    response: Response,
}

fn header_values<'a>(req: &'a Request, name: &'a str) -> impl Iterator<Item = &'a str> {
    let named = req
        .headers
        .iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name));
    named.map(|(_, value)| value.as_str())
}

/// Creates the cache directory, private to its owner: it holds private repository metadata.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// A disk cache in front of another [`Fetch`]. Request headers are never stored; only the
/// `Accept` values and whether `Authorization` is present are part of the key.
pub struct CachedFetch<F> {
    inner: F,
    dir: PathBuf,
    offline: bool,
}

impl<F: Fetch> CachedFetch<F> {
    pub fn new(inner: F, dir: PathBuf, offline: bool) -> Self {
        CachedFetch {
            inner,
            dir,
            offline,
        }
    }

    fn path(&self, req: &Request) -> PathBuf {
        let mut hash = Sha256::new();
        // No method, URL or header value holds a NUL, so the parts cannot run together.
        for part in [req.method.as_str(), "\0", &req.url, "\0"] {
            hash.update(part);
        }
        for value in header_values(req, "accept") {
            hash.update(value);
            hash.update(",");
        }
        // Whether there is a token, never the token itself.
        let authorized = header_values(req, "authorization").next().is_some();
        hash.update([0, u8::from(authorized)]);
        hash.update(req.body.as_deref().unwrap_or_default());
        let name: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        self.dir.join(name)
    }
}

impl<F: Fetch> Fetch for CachedFetch<F> {
    fn send(&self, req: &Request) -> Result<Response, FetchError> {
        // Never the headers: they carry tokens.
        log::debug!("{} {}", req.method.as_str(), req.url);
        let path = self.path(req);
        let entry = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Entry>(&bytes).ok());
        if let Some(entry) = entry {
            let ttl = match entry.response.status {
                404 => req.ttl.min(MISSING_TTL),
                _ => req.ttl,
            };
            // Offline, an old answer beats none.
            if self.offline || entry.stored_at.elapsed().is_ok_and(|age| age < ttl) {
                return Ok(entry.response);
            }
        }
        if self.offline {
            return Err(FetchError::Offline);
        }
        let response = self.inner.send(req)?;
        let storable = matches!(response.status, 200..=299 | 404) && !req.ttl.is_zero();
        if storable {
            let entry = Entry {
                stored_at: SystemTime::now(),
                response: response.clone(),
            };
            // Best effort: a cache that cannot be written only costs another request.
            if let Ok(bytes) = serde_json::to_vec(&entry) {
                let _ = create_private_dir(&self.dir).and_then(|()| std::fs::write(path, bytes));
            }
        }
        Ok(response)
    }
}

#[derive(Deserialize)]
struct Fixture {
    method: String,
    url: String,
    /// Matches only requests with (or without) an `Authorization` header.
    authorized: Option<bool>,
    /// Matches only requests whose body contains this text.
    body_contains: Option<String>,
    #[serde(default)]
    status: u16,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    body_file: Option<String>,
    body: Option<String>,
    error: Option<String>,
}

/// Answers from `<dir>/index.json`, for tests.
pub struct FixtureFetch {
    dir: PathBuf,
    fixtures: Vec<Fixture>,
    requests: Mutex<Vec<Request>>,
}

impl FixtureFetch {
    /// Panics on a missing or invalid index: a broken fixture is a broken test.
    pub fn new(dir: &Path) -> Self {
        let index = dir.join("index.json");
        let fixtures = std::fs::read(&index)
            .map_err(|e| e.to_string())
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| e.to_string()))
            .unwrap_or_else(|e| panic!("{}: {e}", index.display()));
        FixtureFetch {
            dir: dir.to_path_buf(),
            fixtures,
            requests: Mutex::default(),
        }
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

impl Fetch for FixtureFetch {
    fn send(&self, req: &Request) -> Result<Response, FetchError> {
        self.requests.lock().unwrap().push(req.clone());
        let method = req.method.as_str();
        let authorized = header_values(req, "authorization").next().is_some();
        let sent = String::from_utf8_lossy(req.body.as_deref().unwrap_or_default());
        let fixture = self
            .fixtures
            .iter()
            .filter(|f| f.authorized.is_none_or(|a| a == authorized))
            .filter(|f| {
                f.body_contains
                    .as_deref()
                    .is_none_or(|text| sent.contains(text))
            })
            .find(|f| f.method == method && f.url == req.url)
            .ok_or_else(|| FetchError::Transport(format!("no fixture for {method} {}", req.url)))?;
        match fixture.error.as_deref() {
            None => {}
            Some("timeout") => return Err(FetchError::Timeout),
            Some(other) => panic!("fixture {method} {}: unknown error {other:?}", req.url),
        }
        let body = match &fixture.body_file {
            Some(name) => std::fs::read(self.dir.join(name))
                .map_err(|e| FetchError::Transport(format!("{name}: {e}")))?,
            None => fixture.body.clone().unwrap_or_default().into_bytes(),
        };
        Ok(Response {
            status: fixture.status,
            headers: fixture.headers.clone().into_iter().collect(),
            body,
        })
    }
}

/// Why a source could not answer. `Display` gives the report text.
#[derive(Debug)]
pub enum SourceError {
    Unreachable(String),
    AuthRequired,
    NotFound,
    Throttled(String),
    Unexpected(String),
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceError::AuthRequired => f.write_str("authentication required"),
            SourceError::NotFound => f.write_str("not found"),
            SourceError::Unreachable(text)
            | SourceError::Throttled(text)
            | SourceError::Unexpected(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for SourceError {}

pub(crate) fn host_of(url: &str) -> String {
    let host = url
        .parse::<Uri>()
        .ok()
        .and_then(|u| u.host().map(String::from));
    host.unwrap_or_else(|| url.into())
}

/// The `Authorization` header for `url`, only when it is an https URL on `host`.
pub fn auth_for(url: &str, host: &str, token: Option<&str>) -> Vec<(String, String)> {
    let own_host = url.parse::<Uri>().is_ok_and(|u| {
        u.scheme_str() == Some("https") && u.host().is_some_and(|h| h.eq_ignore_ascii_case(host))
    });
    token
        .filter(|_| own_host)
        .map(|t| ("Authorization".into(), format!("Bearer {t}")))
        .into_iter()
        .collect()
}

pub fn get_json(
    fetch: &dyn Fetch,
    url: &str,
    headers: Vec<(String, String)>,
    ttl: Duration,
) -> Result<serde_json::Value, SourceError> {
    let req = Request {
        method: Method::Get,
        url: url.into(),
        headers,
        body: None,
        ttl,
    };
    send_json(fetch, &req)
}

/// The JSON a successful answer to `req` holds.
pub(crate) fn send_json(
    fetch: &dyn Fetch,
    req: &Request,
) -> Result<serde_json::Value, SourceError> {
    let host = host_of(&req.url);
    let res = fetch.send(req).map_err(|e| transport_error(&host, e))?;
    parse_json(&host, &check_status(&host, res)?.body)
}

pub(crate) fn transport_error(host: &str, error: FetchError) -> SourceError {
    match error {
        FetchError::Offline => SourceError::Unreachable(OFFLINE_MISS.into()),
        FetchError::TooLarge => SourceError::Unexpected(format!("{host}: {error}")),
        other => SourceError::Unreachable(format!("{host} unreachable: {other}")),
    }
}

pub(crate) fn parse_json(host: &str, body: &[u8]) -> Result<serde_json::Value, SourceError> {
    if body.len() > MAX_VALUE {
        let text = format!("{host}: response larger than 8 MiB");
        return Err(SourceError::Unexpected(text));
    }
    parse_as(host, body)
}

fn parse_as<T: DeserializeOwned>(host: &str, body: &[u8]) -> Result<T, SourceError> {
    serde_json::from_slice(body)
        .map_err(|e| SourceError::Unexpected(format!("{host}: invalid JSON: {e}")))
}

pub(crate) fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    let found = response
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name));
    found.map(|(_, value)| value.as_str())
}

/// The URL of the next page, refused when it leaves `base`.
fn next_page(base: &str, response: &Response) -> Result<Option<String>, SourceError> {
    let Some(link) = header(response, "link") else {
        return Ok(None);
    };
    // GitHub lists `prev`, `next`, `last` and `first` in one header.
    let Some(next) = link.split(", <").find(|l| l.contains("rel=\"next\"")) else {
        return Ok(None);
    };
    let target = next.trim_start_matches('<').split_once('>');
    match target {
        Some((path, _)) if path.starts_with('/') => Ok(Some(format!("{base}{path}"))),
        Some((url, _)) if url.starts_with(&format!("{base}/")) => Ok(Some(url.into())),
        _ => Err(SourceError::Unexpected(format!(
            "{}: unusable next page link",
            host_of(base)
        ))),
    }
}

/// Every page of a tag listing, following `Link` headers that stay under `base`. `T` holds
/// only what is used of a page.
pub(crate) fn json_pages<T: DeserializeOwned>(
    base: &str,
    first: String,
    max: usize,
    mut send: impl FnMut(&str) -> Result<Response, SourceError>,
) -> Result<Vec<T>, SourceError> {
    let mut url = first;
    let mut pages = Vec::new();
    let mut size = 0;
    for _ in 0..max {
        let response = send(&url)?;
        size += response.body.len() as u64;
        if size > MAX_BODY {
            return Err(transport_error(&host_of(base), FetchError::TooLarge));
        }
        pages.push(parse_as(&host_of(base), &response.body)?);
        match next_page(base, &response)? {
            Some(next) => url = next,
            None => return Ok(pages),
        }
    }
    // A cut list could hide the newest version: no answer rather than a wrong one.
    Err(SourceError::Unexpected(format!(
        "{}: more than {max} pages of tags",
        host_of(base)
    )))
}

/// The response itself when it succeeded.
pub(crate) fn check_status(host: &str, res: Response) -> Result<Response, SourceError> {
    match res.status {
        200..=299 => Ok(res),
        401 | 403 => Err(SourceError::AuthRequired),
        404 => Err(SourceError::NotFound),
        429 => Err(SourceError::Throttled(format!(
            "{host} throttled the request"
        ))),
        status => Err(SourceError::Unexpected(format!(
            "{host}: unexpected status {status}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn get(url: &str) -> Request {
        Request {
            method: Method::Get,
            url: url.into(),
            headers: vec![],
            body: None,
            ttl: Duration::from_secs(3600),
        }
    }

    /// Answers the given statuses in order, then repeats the last one.
    struct Stub(&'static [u16], AtomicUsize);

    impl Fetch for Stub {
        fn send(&self, _: &Request) -> Result<Response, FetchError> {
            let n = self.1.fetch_add(1, Ordering::Relaxed);
            Ok(Response {
                status: self.0[n.min(self.0.len() - 1)],
                headers: vec![],
                body: b"{}".to_vec(),
            })
        }
    }

    fn cached(
        statuses: &'static [u16],
        dir: &tempfile::TempDir,
        offline: bool,
    ) -> CachedFetch<Stub> {
        let stub = Stub(statuses, AtomicUsize::new(0));
        CachedFetch::new(stub, dir.path().into(), offline)
    }

    fn calls(fetch: &CachedFetch<Stub>) -> usize {
        fetch.inner.1.load(Ordering::Relaxed)
    }

    #[test]
    fn only_npm_documents_may_be_larger() {
        let npm = "https://registry.npmjs.org/vite";
        assert_eq!(max_body(npm), MAX_NPM_DOCUMENT);
        for url in [
            "https://registry.npmjs.org.example/vite",
            "https://api.osv.dev/v1/query",
        ] {
            assert_eq!(max_body(url), MAX_BODY, "{url}");
        }
    }

    #[test]
    fn http_refuses_plain_http() {
        let res = HttpFetch::new().send(&get("http://example.com"));
        assert!(matches!(res, Err(FetchError::NotHttps(_))));
    }

    #[test]
    fn cache_hits_within_ttl_and_misses_after() {
        let dir = tempfile::tempdir().unwrap();
        let fetch = cached(&[200], &dir, false);
        let mut req = get("https://example.com/a");
        fetch.send(&req).unwrap();
        assert_eq!(fetch.send(&req).unwrap().body, b"{}");
        assert_eq!(calls(&fetch), 1);
        req.ttl = Duration::ZERO;
        fetch.send(&req).unwrap();
        assert_eq!(calls(&fetch), 2);

        // What is missing may appear later: a 404 lasts an hour at most.
        let fetch = cached(&[404], &dir, false);
        let mut req = get("https://example.com/missing");
        req.ttl = Duration::from_secs(30 * 24 * 3600);
        fetch.send(&req).unwrap();
        let path = fetch.path(&req);
        let mut entry: Entry = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        entry.stored_at -= Duration::from_secs(2 * 3600);
        std::fs::write(&path, serde_json::to_vec(&entry).unwrap()).unwrap();
        fetch.send(&req).unwrap();
        assert_eq!(calls(&fetch), 2);
    }

    #[test]
    fn zero_ttl_responses_are_not_written() {
        // Token exchanges use a zero ttl: their body must never reach the disk.
        let dir = tempfile::tempdir().unwrap();
        let mut req = get("https://example.com/token");
        req.ttl = Duration::ZERO;
        cached(&[200], &dir, false).send(&req).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn offline_miss_is_offline_error() {
        let dir = tempfile::tempdir().unwrap();
        let fetch = cached(&[200], &dir, true);
        let res = fetch.send(&get("https://example.com/a"));
        assert!(matches!(res, Err(FetchError::Offline)));
        assert_eq!(calls(&fetch), 0);

        // What the cache holds answers offline whatever its age.
        let req = get("https://example.com/missing");
        cached(&[404], &dir, false).send(&req).unwrap();
        let path = fetch.path(&req);
        let mut entry: Entry = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        entry.stored_at -= Duration::from_secs(2 * 3600);
        std::fs::write(&path, serde_json::to_vec(&entry).unwrap()).unwrap();
        assert_eq!(fetch.send(&req).unwrap().status, 404);
    }

    #[test]
    fn errors_and_5xx_are_not_cached() {
        let dir = tempfile::tempdir().unwrap();
        let fetch = cached(&[500, 200], &dir, false);
        let req = get("https://example.com/a");
        assert_eq!(fetch.send(&req).unwrap().status, 500);
        assert_eq!(fetch.send(&req).unwrap().status, 200);
        assert_eq!(calls(&fetch), 2);
    }

    #[test]
    fn cache_key_separates_authorization_presence_and_accept() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("cache");
        let fetch = CachedFetch::new(Stub(&[200], AtomicUsize::new(0)), dir.clone(), false);
        let table: [&[(&str, &str)]; 4] = [
            &[],
            &[("Authorization", "Bearer t")],
            &[("Accept", "application/a")],
            &[("Accept", "application/b")],
        ];
        for (seen, headers) in table.into_iter().enumerate() {
            let mut req = get("https://example.com/a");
            req.headers = headers.iter().map(|&(n, v)| (n.into(), v.into())).collect();
            fetch.send(&req).unwrap();
            fetch.send(&req).unwrap();
            assert_eq!(calls(&fetch), seen + 1, "{headers:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn token_never_leaks() {
        let dir = tempfile::tempdir().unwrap();
        let mut req = get("https://example.com/a");
        req.headers = auth_for(&req.url, "example.com", Some("s3cr3t-token"));
        assert_eq!(req.headers[0].1, "Bearer s3cr3t-token");
        let fetch = cached(&[200], &dir, false);
        fetch.send(&req).unwrap();
        // Another token hits the same entry: its value is no part of the key.
        req.headers = auth_for(&req.url, "example.com", Some("0ther-token"));
        fetch.send(&req).unwrap();
        assert_eq!(calls(&fetch), 1);
        let files: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(files.len(), 1);
        for file in files {
            let content = std::fs::read(file.unwrap().path()).unwrap();
            assert!(!String::from_utf8_lossy(&content).contains("s3cr3t-token"));
        }
    }

    #[test]
    fn auth_for_scopes_token_to_host() {
        let sent = |url| !auth_for(url, "api.github.com", Some("t")).is_empty();
        assert!(sent("https://api.github.com/repos/a/b"));
        for url in [
            "https://evil.example/x",
            "https://api.github.com.evil.example/x",
            "https://api.github.com@evil.example/x",
            "http://api.github.com/repos/a/b",
        ] {
            assert!(!sent(url), "{url}");
        }
    }

    /// A hostile registry cannot make a run hold gigabytes of tags, and a real one, such as
    /// `gcr.io/distroless`, may list all of its tags in one large page.
    #[test]
    fn pages_share_one_size_limit() {
        let list = |page_size: usize, link: &str| {
            let mut calls = 0;
            let first = "https://h.example/1".into();
            let pages = json_pages::<String>("https://h.example", first, 20, |_| {
                calls += 1;
                Ok(Response {
                    status: 200,
                    headers: vec![("link".into(), link.into())],
                    body: format!("\"{}\"", "a".repeat(page_size)).into_bytes(),
                })
            });
            (pages.map(|p| p.len()).map_err(|e| e.to_string()), calls)
        };
        assert_eq!(list(10 << 20, ""), (Ok(1), 1));
        let error = "h.example: response larger than 32 MiB".to_string();
        assert_eq!(list(12 << 20, "</next>; rel=\"next\""), (Err(error), 3));
        let refused = transport_error("h.example", FetchError::TooLarge).to_string();
        assert_eq!(refused, "h.example: response larger than 32 MiB");
    }

    #[test]
    fn get_json_maps_statuses() {
        let dir = tempfile::tempdir().unwrap();
        let index = r#"[
            {"method": "GET", "url": "https://h.example/401", "status": 401},
            {"method": "GET", "url": "https://h.example/404", "status": 404},
            {"method": "GET", "url": "https://h.example/429", "status": 429},
            {"method": "GET", "url": "https://h.example/bad", "status": 200, "body": "not json"},
            {"method": "GET", "url": "https://h.example/slow", "error": "timeout"},
            {"method": "GET", "url": "https://h.example/ok", "status": 200, "body_file": "ok.json"}
        ]"#;
        std::fs::write(dir.path().join("index.json"), index).unwrap();
        std::fs::write(dir.path().join("ok.json"), r#"{"a": 1}"#).unwrap();
        let fixture = FixtureFetch::new(dir.path());
        let json = |path: &str| {
            let url = format!("https://h.example/{path}");
            get_json(&fixture, &url, vec![], Duration::ZERO)
        };
        assert!(matches!(json("401"), Err(SourceError::AuthRequired)));
        assert!(matches!(json("404"), Err(SourceError::NotFound)));
        assert!(matches!(json("429"), Err(SourceError::Throttled(_))));
        assert!(matches!(json("bad"), Err(SourceError::Unexpected(_))));
        let slow = json("slow").unwrap_err().to_string();
        assert_eq!(slow, "h.example unreachable: timed out");
        assert_eq!(json("ok").unwrap()["a"], 1);
        assert_eq!(fixture.requests().len(), 6);

        let empty = tempfile::tempdir().unwrap();
        let offline = cached(&[200], &empty, true);
        let miss = get_json(&offline, "https://h.example/ok", vec![], Duration::ZERO);
        assert_eq!(miss.unwrap_err().to_string(), OFFLINE_MISS);
    }
}
