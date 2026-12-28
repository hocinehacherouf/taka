//! When an image tag was released.

use std::collections::BTreeMap;

use jiff::Timestamp;

use super::image_ref::ImageRef;
use super::registry::{HOUR, MANIFEST_TYPES, MONTH, Session, Tokens, checked_digest};
use crate::advisories::eol_cycle;
use crate::ecosystem::Net;
use crate::fetch::{SourceError, auth_for, get_json, host_of};
use crate::model::{DateOrigin, Dated, Fact, NO_RELEASE_DATE, Signal};
use crate::version::TagVersion;

/// No image is older than Docker itself; reproducible builds often say 1970.
const OLDEST: &str = "2013-01-01T00:00:00Z";
const MAX_PAGES: usize = 5;
const PER_PAGE: usize = 100;
const EOL_MAP: &str = include_str!("../../presets/eol-map.yaml");

fn timestamp(value: &serde_json::Value) -> Option<Timestamp> {
    value.as_str()?.parse().ok()
}

/// The `created` field of the image config, set by whoever built the image.
pub fn config_created(
    image: &ImageRef,
    tag: &str,
    net: &Net,
    tokens: &Tokens,
) -> Result<Option<Timestamp>, SourceError> {
    let mut session = Session::new(image, net, tokens);
    let mut manifest = session.json(&format!("manifests/{tag}"), Some(MANIFEST_TYPES), HOUR)?;
    if let Some(entries) = manifest["manifests"].as_array() {
        let amd64 = |m: &&serde_json::Value| {
            m["platform"]["os"] == "linux" && m["platform"]["architecture"] == "amd64"
        };
        let entry = entries.iter().find(amd64).or(entries.first());
        let digest = entry.and_then(|m| m["digest"].as_str());
        let digest = checked_digest(&image.registry, digest)?;
        let path = format!("manifests/{digest}");
        manifest = session.json(&path, Some(MANIFEST_TYPES), MONTH)?;
    }
    let digest = checked_digest(&image.registry, manifest["config"]["digest"].as_str())?;
    // A small JSON document: the only blob ever asked for, never a layer.
    let config = session.json(&format!("blobs/{digest}"), None, MONTH)?;
    let oldest: Timestamp = OLDEST.parse().expect("a valid constant");
    Ok(timestamp(&config["created"]).filter(|at| (oldest..=net.now).contains(at)))
}

fn hub_date(image: &ImageRef, tag: &str, net: &Net) -> Result<Option<Timestamp>, SourceError> {
    let Some((namespace, name)) = image.repository.split_once('/') else {
        return Ok(None);
    };
    let url =
        format!("https://hub.docker.com/v2/namespaces/{namespace}/repositories/{name}/tags/{tag}");
    let json = get_json(net.fetch, &url, vec![], HOUR)?;
    Ok(timestamp(&json["tag_last_pushed"]))
}

/// The GitHub Packages API: the only way to a server-side date on `ghcr.io`.
fn ghcr_date(
    image: &ImageRef,
    tag: &str,
    net: &Net,
    token: &str,
) -> Result<Option<Timestamp>, SourceError> {
    let Some((owner, name)) = image.repository.split_once('/') else {
        return Ok(None);
    };
    let name = name.replace('/', "%2F");
    let api = net.github_api_url;
    let page = |kind: &str, number: usize| {
        let url = format!(
            "{api}/{kind}/{owner}/packages/container/{name}/versions\
             ?per_page={PER_PAGE}&page={number}"
        );
        let headers = auth_for(&url, &host_of(api), Some(token));
        get_json(net.fetch, &url, headers, HOUR)
    };
    let mut kind = "orgs";
    for number in 1..=MAX_PAGES {
        let mut json = page(kind, number);
        if number == 1 && matches!(json, Err(SourceError::NotFound)) {
            kind = "users";
            json = page(kind, number);
        }
        let json = json?;
        let versions = json.as_array().map(Vec::as_slice).unwrap_or_default();
        let tagged = versions.iter().find(|v| {
            let tags = v["metadata"]["container"]["tags"].as_array();
            tags.is_some_and(|tags| tags.iter().any(|t| t == tag))
        });
        if let Some(version) = tagged {
            return Ok(timestamp(&version["created_at"]));
        }
        if versions.len() < PER_PAGE {
            break;
        }
    }
    Ok(None)
}

/// The registry's own date when it has one, else the publisher's.
pub fn tag_date(image: &ImageRef, tag: &str, net: &Net, tokens: &Tokens) -> Signal<Dated> {
    let registry = match image.registry.as_str() {
        "docker.io" => Some(hub_date(image, tag, net)),
        "ghcr.io" => net
            .github_token()
            .map(|token| ghcr_date(image, tag, net, token)),
        _ => None,
    };
    let mut first_error = None;
    let mut answered = false;
    let mut take = |step: Result<Option<Timestamp>, SourceError>, origin| match step {
        Ok(at) => {
            answered = true;
            at.map(|at| Signal::Value(Dated { at, origin }))
        }
        Err(error) => {
            first_error.get_or_insert(error);
            None
        }
    };
    if let Some(dated) = registry.and_then(|step| take(step, DateOrigin::Registry)) {
        return dated;
    }
    if let Some(dated) = take(
        config_created(image, tag, net, tokens),
        DateOrigin::Publisher,
    ) {
        return dated;
    }
    match first_error {
        Some(error) if !answered => Signal::Unknown(error.to_string()),
        _ => Signal::Unknown(NO_RELEASE_DATE.into()),
    }
}

/// The endoflife.date product of a Docker Hub official image.
fn eol_product(image: &ImageRef) -> Option<String> {
    let name = image.repository.strip_prefix("library/")?;
    let mut products: BTreeMap<String, String> =
        serde_saphyr::from_str(EOL_MAP).expect("a valid preset");
    products
        .remove(name)
        .filter(|_| image.registry == "docker.io")
}

/// Whether the tag's release line is past its end of life. Not assessed when the tag, such
/// as `latest` or `bookworm`, does not name a line the source lists.
pub fn eol(image: &ImageRef, tag: &str, net: &Net) -> Fact {
    let Some(product) = eol_product(image) else {
        return Fact::NotApplicable;
    };
    let Some(version) = TagVersion::parse(tag) else {
        return Fact::NotAssessed;
    };
    match eol_cycle(&product, &version.parts, net) {
        Ok(Some(ended)) => Fact::Bool(ended),
        Ok(None) => Fact::NotAssessed,
        Err(error) => Fact::Unknown(error.to_string()),
    }
}
