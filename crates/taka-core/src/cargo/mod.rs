//! Rust crates used by Cargo.

mod files;

use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use crate::ecosystem::{Change, Ecosystem, ExtractedFile, Net};
use crate::fetch::{Method, Request, SourceError, check_status, transport_error};
use crate::model::{
    DateOrigin, Dated, Dependency, EcosystemId, NO_RELEASE_DATE, PinSource, Reference, Release,
    Signal,
};
use crate::parse::{MAX_BYTES, MAX_LOCKFILE_BYTES, made_of};
use crate::version::VersionOrder;

const INDEX_HOST: &str = "index.crates.io";
const INDEX_TTL: Duration = Duration::from_secs(3600);

pub struct Cargo;

/// One version of a crate, as its index file lists it.
#[derive(Deserialize)]
struct IndexLine {
    vers: String,
    cksum: String,
    #[serde(default)]
    yanked: bool,
    pubtime: Option<jiff::Timestamp>,
}

fn is_crate_name(name: &str) -> bool {
    made_of(name, "-_")
}

/// The index file of `dep`, from the sparse index: no rate limit, unlike the API.
fn index(dep: &Dependency, net: &Net) -> Result<Vec<IndexLine>, SourceError> {
    // The name comes from a file of the scanned repository and goes into a URL.
    if !is_crate_name(&dep.name) {
        return Err(SourceError::Unexpected("not a crate name".into()));
    }
    let name = dep.name.to_ascii_lowercase();
    let prefix = match name.len() {
        length @ (1 | 2) => length.to_string(),
        3 => format!("3/{}", &name[..1]),
        _ => format!("{}/{}", &name[..2], &name[2..4]),
    };
    let request = Request {
        method: Method::Get,
        url: format!("https://{INDEX_HOST}/{prefix}/{name}"),
        headers: Vec::new(),
        body: None,
        ttl: INDEX_TTL,
    };
    let response = net.fetch.send(&request);
    let response = response.map_err(|e| transport_error(INDEX_HOST, e))?;
    let body = check_status(INDEX_HOST, response)?.body;
    let lines = body.split(|byte| *byte == b'\n').filter(|l| !l.is_empty());
    lines
        .map(|line| {
            serde_json::from_slice(line)
                .map_err(|e| SourceError::Unexpected(format!("{INDEX_HOST}: {e}")))
        })
        .collect()
}

impl Ecosystem for Cargo {
    fn id(&self) -> EcosystemId {
        EcosystemId::Cargo
    }

    fn matches(&self, path: &Path) -> bool {
        let name = path.file_name();
        name.is_some_and(|n| n == files::MANIFEST || n == files::LOCK) || files::is_config(path)
    }

    fn extract(&self, path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
        if files::is_config(path) {
            // Only read to know where crates come from: see `pair`.
            files::replaces_crates_io(content)?;
            Ok(Vec::new())
        } else if path.ends_with(files::LOCK) {
            files::lockfile(path, content, &Default::default())
        } else {
            files::manifest(path, content)
        }
    }

    fn max_bytes(&self, path: &Path) -> u64 {
        if path.ends_with(files::LOCK) {
            MAX_LOCKFILE_BYTES
        } else {
            MAX_BYTES
        }
    }

    fn pair(&self, files: &mut [ExtractedFile]) {
        files::pair(files);
    }

    fn settings(&self) -> &'static [&'static str] {
        // The manifest for its `[patch]` and `[replace]`.
        &[".cargo/config.toml", ".cargo/config", files::MANIFEST]
    }

    fn routed(&self, name: &str, file: &ExtractedFile) -> Option<String> {
        let key = files::crate_key(name);
        if files::from_path(&file.content).contains(&key) {
            return Some(files::FOREIGN.into());
        }
        let mut declared = file.dependencies.iter().flatten();
        declared.find_map(|dep| {
            let foreign = dep.foreign.clone();
            foreign.filter(|_| files::crate_key(&dep.name) == key)
        })
    }

    fn declare(&self, dep: &Dependency, _: &[ExtractedFile]) -> Option<(&'static str, String)> {
        let version = dep.reference.version.as_deref()?;
        // `parse_arg` let neither hold a quote.
        let manifest = format!("[dependencies]\n{} = \"={version}\"\n", dep.name);
        Some((files::MANIFEST, manifest))
    }

    fn parse_arg(&self, arg: &str) -> Option<Dependency> {
        let (name, version) = arg.split_once('@')?;
        if !is_crate_name(name) || !self.version_order().reads(version) {
            return None;
        }
        Some(Dependency {
            ecosystem: EcosystemId::Cargo,
            name: name.into(),
            reference: Reference {
                version: Some(version.into()),
                pin: None,
                pin_source: None,
                unresolved: false,
            },
            location: None,
            raw: arg.into(),
            transitive: false,
            unresolved_reason: None,
            foreign: None,
            locked: None,
        })
    }

    fn version_order(&self) -> VersionOrder {
        VersionOrder::Semver
    }

    fn osv_ecosystem(&self) -> Option<&'static str> {
        Some("crates.io")
    }

    fn versions(&self, dep: &Dependency, net: &Net) -> Result<Vec<Release>, SourceError> {
        let releases = index(dep, net)?.into_iter().map(|line| Release {
            version: line.vers,
            pin: Some(line.cksum),
            withdrawn: line.yanked,
        });
        Ok(releases.collect())
    }

    fn date(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<Dated> {
        let lines = match index(dep, net) {
            Ok(lines) => lines,
            Err(error) => return Signal::Unknown(error.to_string()),
        };
        let line = lines.into_iter().find(|line| line.vers == version);
        match line.and_then(|line| line.pubtime) {
            Some(at) => Signal::Value(Dated {
                at,
                origin: DateOrigin::Registry,
            }),
            None => Signal::Unknown(NO_RELEASE_DATE.into()),
        }
    }

    fn rewrite(
        &self,
        dep: &Dependency,
        _line: &str,
        _version: &str,
        _pin: Option<&str>,
    ) -> Result<String, String> {
        let file = match dep.reference.pin_source {
            Some(PinSource::Lockfile) => files::LOCK,
            _ => files::MANIFEST,
        };
        Err(format!("taka does not write {file} yet"))
    }

    fn relock(
        &self,
        dep: &Dependency,
        lock: &str,
        version: &str,
        pin: Option<&str>,
    ) -> Result<Vec<Change>, String> {
        files::relock(dep, lock, version, pin)
    }
}
