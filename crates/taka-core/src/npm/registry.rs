//! The package documents of registry.npmjs.org.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use super::HOST;
use crate::ecosystem::Net;
use crate::fetch::{
    FetchError, MAX_NPM_DOCUMENT, Method, Request, SourceError, check_status, transport_error,
};
use crate::parse::made_of;

/// A new version or a deprecation shows after an hour at most.
const TTL: Duration = Duration::from_secs(3600);

/// The full document: the abbreviated one has no release dates.
#[derive(Deserialize)]
pub(super) struct Document {
    pub versions: BTreeMap<String, Listed>,
    /// By version; `unpublished` is an object, hence `Value`.
    #[serde(default)]
    pub time: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
pub(super) struct Listed {
    deprecated: Option<Value>,
    #[serde(default)]
    pub dist: Dist,
}

impl Listed {
    /// An empty message lifts a deprecation.
    pub fn deprecated(&self) -> bool {
        self.deprecated
            .as_ref()
            .is_some_and(|notice| !matches!(notice.as_str(), Some("")) && *notice != false)
    }
}

#[derive(Deserialize, Default)]
pub(super) struct Dist {
    pub integrity: Option<String>,
}

/// Whether `name` can be a package's: it goes into a URL.
pub(super) fn is_name(name: &str) -> bool {
    let bare = match name.strip_prefix('@') {
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, bare)) if made_of(scope, "-._~") => bare,
            _ => return false,
        },
        None => name,
    };
    made_of(bare, "-._~!*'()") && !bare.starts_with('.')
}

// shortcut: the document is read again from the disk cache for each date asked; keep it for
// the run if large packages make a scan slow.
pub(super) fn document(name: &str, net: &Net) -> Result<Document, SourceError> {
    if !is_name(name) {
        return Err(SourceError::Unexpected(format!(
            "not a package name: {name}"
        )));
    }
    let request = Request {
        method: Method::Get,
        url: format!("https://{HOST}/{}", name.replace('/', "%2f")),
        headers: Vec::new(),
        body: None,
        ttl: TTL,
    };
    let response = net.fetch.send(&request).map_err(|error| match error {
        FetchError::TooLarge => SourceError::Unexpected(format!(
            "{HOST}: response larger than {} MiB",
            MAX_NPM_DOCUMENT >> 20
        )),
        other => transport_error(HOST, other),
    })?;
    let body = check_status(HOST, response)?.body;
    serde_json::from_slice(&body)
        .map_err(|e| SourceError::Unexpected(format!("{HOST}: invalid JSON: {e}")))
}
