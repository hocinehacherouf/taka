//! When an image tag was released.

use std::collections::BTreeMap;

use jiff::Timestamp;

use super::image_ref::ImageRef;
use super::registry::{HOUR, MANIFEST_TYPES, MONTH, Session, Tokens, checked_digest};
use crate::actions::github;
use crate::advisories::eol_cycle;
use crate::ecosystem::Net;
use crate::fetch::{SourceError, get_json, host_of, parse_json};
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
fn ghcr_date(image: &ImageRef, tag: &str, net: &Net) -> Result<Option<Timestamp>, SourceError> {
    let Some((owner, name)) = image.repository.split_once('/') else {
        return Ok(None);
    };
    let name = name.replace('/', "%2F");
    let api = github::base(net)?;
    let page = |kind: &str, number: usize| {
        let url = format!(
            "{api}/{kind}/{owner}/packages/container/{name}/versions\
             ?per_page={PER_PAGE}&page={number}"
        );
        parse_json(&host_of(api), &github::get(&url, HOUR, net)?.body)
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

/// The registry's own date, or the publisher's when the registry has none. A registry that
/// fails to answer gives an unknown date: the publisher can write any.
pub fn tag_date(image: &ImageRef, tag: &str, net: &Net, tokens: &Tokens) -> Signal<Dated> {
    let registry = match image.registry.as_str() {
        "docker.io" => hub_date(image, tag, net),
        "ghcr.io" if net.github_token().is_some() => ghcr_date(image, tag, net),
        _ => Ok(None),
    };
    let none = match &registry {
        Ok(at) => at.is_none(),
        Err(SourceError::NotFound) => true,
        // A token without `read:packages` is common.
        Err(SourceError::AuthRequired) => image.registry == "ghcr.io",
        Err(_) => false,
    };
    let (step, origin) = match none {
        true => (
            config_created(image, tag, net, tokens),
            DateOrigin::Publisher,
        ),
        false => (registry, DateOrigin::Registry),
    };
    match step {
        Ok(Some(at)) => Signal::Value(Dated { at, origin }),
        Ok(None) => Signal::Unknown(NO_RELEASE_DATE.into()),
        Err(error) => Signal::Unknown(error.to_string()),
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
