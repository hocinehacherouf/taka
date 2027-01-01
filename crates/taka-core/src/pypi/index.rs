//! The Simple API of PyPI: the files of a project, from which its versions come.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use super::normalise;
use crate::ecosystem::Net;
use crate::fetch::{Method, Request, SourceError, check_status, json_pages, transport_error};
use crate::model::{DateOrigin, Dated, NO_RELEASE_DATE, Release, Signal};
use crate::parse::made_of;
use crate::pep440::Version;

const HOST: &str = "pypi.org";
const TTL: Duration = Duration::from_secs(3600);
/// PyPI asks for one request at a time.
static SERIAL: Mutex<()> = Mutex::new(());

#[derive(Deserialize)]
struct Project {
    files: Vec<File>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct File {
    filename: String,
    #[serde(default)]
    hashes: BTreeMap<String, String>,
    /// `false`, `true` or the reason.
    #[serde(default)]
    yanked: Value,
    upload_time: Option<jiff::Timestamp>,
}

impl File {
    fn yanked(&self) -> bool {
        !matches!(self.yanked, Value::Null | Value::Bool(false))
    }
}

fn files(name: &str, net: &Net) -> Result<Vec<File>, SourceError> {
    // The name comes from a scanned file and goes into a URL.
    if !made_of(name, "-") {
        return Err(SourceError::Unexpected(format!("{HOST}: unusable name")));
    }
    let base = format!("https://{HOST}");
    let url = format!("{base}/simple/{name}/");
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let pages: Vec<Project> = json_pages(&base, url, 1, |url| {
        let request = Request {
            method: Method::Get,
            url: url.into(),
            headers: vec![(
                "Accept".into(),
                "application/vnd.pypi.simple.v1+json".into(),
            )],
            body: None,
            ttl: TTL,
        };
        let response = net.fetch.send(&request);
        check_status(HOST, response.map_err(|e| transport_error(HOST, e))?)
    })?;
    Ok(pages.into_iter().flat_map(|p| p.files).collect())
}

/// The version in the name of a file of the project `name`: `name-version.tar.gz` for a
/// source distribution, `name-version-....whl` for a wheel.
fn version_in<'a>(filename: &'a str, name: &str) -> Option<&'a str> {
    if let Some(wheel) = filename.strip_suffix(".whl") {
        let mut parts = wheel.split('-');
        let found = parts.next()?;
        return parts.next().filter(|_| normalise(found) == name);
    }
    let sdist = [".tar.gz", ".zip", ".tar.bz2"]
        .iter()
        .find_map(|end| filename.strip_suffix(end))?;
    // Either part can hold a dash.
    let splits = sdist
        .match_indices('-')
        .map(|(at, _)| (&sdist[..at], &sdist[at + 1..]));
    let mut ours = splits.filter(|(found, _)| normalise(found) == name);
    ours.find_map(|(_, version)| Version::parse(version).map(|_| version))
}

pub(super) fn versions(name: &str, net: &Net) -> Result<Vec<Release>, SourceError> {
    let files = files(name, net)?;
    let mut found: BTreeMap<Version, (&str, Vec<&File>)> = BTreeMap::new();
    for file in &files {
        let Some(version) = version_in(&file.filename, name) else {
            continue;
        };
        if let Some(parsed) = Version::parse(version) {
            let entry = found.entry(parsed).or_insert((version, Vec::new()));
            entry.1.push(file);
        }
    }
    let release = |(version, files): (&str, Vec<&File>)| {
        let sdist = files.iter().filter(|f| !f.filename.ends_with(".whl"));
        let hash = sdist.chain(&files).find_map(|f| f.hashes.get("sha256"));
        Release {
            version: version.into(),
            pin: hash.map(|hash| format!("sha256:{hash}")),
            withdrawn: files.iter().all(|f| f.yanked()),
            unusable: None,
        }
    };
    Ok(found.into_values().map(release).collect())
}

/// When the first file of the version was uploaded.
pub(super) fn date(name: &str, version: &str, net: &Net) -> Signal<Dated> {
    let files = match files(name, net) {
        Ok(files) => files,
        Err(error) => return Signal::Unknown(error.to_string()),
    };
    let wanted = Version::parse(version);
    let of_version = files.iter().filter(|f| {
        let found = version_in(&f.filename, name).and_then(Version::parse);
        wanted.is_some() && found == wanted
    });
    match of_version.filter_map(|f| f.upload_time).min() {
        Some(at) => Signal::Value(Dated {
            at,
            origin: DateOrigin::Registry,
        }),
        None => Signal::Unknown(NO_RELEASE_DATE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_versions() {
        for (filename, version) in [
            ("zope.interface-5.0.0.tar.gz", Some("5.0.0")),
            ("Zope_Interface-6.0-cp312-cp312-macosx.whl", Some("6.0")),
            ("zope-interface-3.3.0.zip", Some("3.3.0")),
            ("zope.interface-4.0.0-1.tar.gz", Some("4.0.0-1")),
            ("zope.interface-3.0.win32.exe", None),
            ("zope.interfaces-1.0.tar.gz", None),
            ("other-1.0-py3-none-any.whl", None),
        ] {
            assert_eq!(
                version_in(filename, "zope-interface"),
                version,
                "{filename}"
            );
        }
    }
}
