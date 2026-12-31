//! Rust crates used by Cargo.

mod files;
mod graph;
mod lock;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;

use crate::ecosystem::{Ecosystem, ExtractedFile, LockChange, Net};
use crate::engine::in_parallel;
use crate::fetch::{Method, Request, SourceError, check_status, transport_error};
use crate::model::{
    DateOrigin, Dated, Declared, Dependency, EcosystemId, NO_RELEASE_DATE, PinSource, Reference,
    Release, Signal,
};
use crate::parse::{MAX_BYTES, MAX_LOCKFILE_BYTES, made_of};
use crate::report::ReportError;
use crate::version::VersionOrder;

const INDEX_HOST: &str = "index.crates.io";
const INDEX_TTL: Duration = Duration::from_secs(3600);

/// What the index said of one version.
struct Said {
    yanked: bool,
    cksum: String,
    rust_version: Option<String>,
    package: Result<Arc<graph::Package>, String>,
}

/// None for a version the index does not list; Err when the source did not answer.
type Answer = Result<Option<Arc<Said>>, String>;

/// A crate and a version.
type Asked = (String, String);

/// Keeps what the index said for the run, failures included: each update of a lock file is
/// checked against all of it.
#[derive(Default)]
pub struct Cargo {
    said: Mutex<BTreeMap<Asked, Answer>>,
}

impl Cargo {
    /// The answer for each of `wanted`, asking once for each crate not yet known.
    fn said(&self, wanted: &BTreeSet<Asked>, net: &Net) -> BTreeMap<Asked, Answer> {
        let mut said = self.said.lock().unwrap();
        let mut missing: BTreeMap<&String, Vec<&String>> = BTreeMap::new();
        for key @ (name, version) in wanted {
            if !said.contains_key(key) {
                missing.entry(name).or_default().push(version);
            }
        }
        let missing: Vec<_> = missing.into_iter().collect();
        let answers = in_parallel(&missing, |(name, versions)| {
            let lines = index(name, net).map_err(|e| e.to_string());
            let answer = |version: &String| -> Answer {
                let lines = lines.as_ref().map_err(String::clone)?;
                let line = lines.iter().find(|line| line.vers == *version);
                Ok(line.map(|line| {
                    Arc::new(Said {
                        yanked: line.yanked,
                        cksum: line.cksum.clone(),
                        rust_version: line.rust_version.clone(),
                        package: graph::listed(line).map(Arc::new),
                    })
                }))
            };
            let answered = versions.iter();
            let answered =
                answered.map(|&version| ((name.to_string(), version.clone()), answer(version)));
            answered.collect::<Vec<_>>()
        });
        said.extend(answers.into_iter().flatten());
        let known = wanted.iter();
        let known = known.filter_map(|key| Some((key.clone(), said.get(key)?.clone())));
        known.collect()
    }
}

/// One version of a crate, as its index file lists it.
#[derive(Deserialize)]
struct IndexLine {
    vers: String,
    cksum: String,
    #[serde(default)]
    yanked: bool,
    pubtime: Option<jiff::Timestamp>,
    rust_version: Option<String>,
    /// The format of the line: cargo skips one above 2.
    v: Option<u32>,
    deps: Option<Vec<IndexDep>>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    /// The features in a newer syntax, added to `features`.
    features2: Option<BTreeMap<String, Vec<String>>>,
    links: Option<String>,
}

#[derive(Deserialize)]
struct IndexDep {
    name: String,
    /// The crate, when `name` renames it.
    package: Option<String>,
    req: String,
    kind: Option<String>,
    #[serde(default)]
    optional: bool,
    /// On when left out.
    default_features: Option<bool>,
    #[serde(default)]
    features: Vec<String>,
    registry: Option<String>,
}

fn requirement(text: &str) -> Result<semver::VersionReq, String> {
    semver::VersionReq::parse(text).map_err(|_| format!("`{text}`, which does not parse"))
}

/// The requirement of a manifest that keeps `dep` from `version`: no cargo command changes that.
fn held_back_by(dep: &Dependency, version: &str) -> Option<String> {
    let declared = dep.locked.as_ref()?.declared.as_ref().ok()?;
    let old = semver::Version::parse(dep.reference.version.as_deref()?).ok()?;
    let new = semver::Version::parse(version).ok()?;
    let change = |declared: &Declared, why: &str| {
        let (path, text) = (declared.path.display(), &declared.requirement);
        format!("{path} requires `{text}`, which {why}; change that requirement first")
    };
    let outside = format!("does not admit {new}");
    // A declaration that admits neither version is another entry's, unless all of them do.
    let mut ours = false;
    for one in declared {
        let Ok(wanted) = requirement(&one.requirement) else {
            return Some(change(one, "does not parse"));
        };
        match (wanted.matches(&old), wanted.matches(&new)) {
            (true, false) => return Some(change(one, &outside)),
            (old, new) => ours |= old || new,
        }
    }
    let first = declared.first().filter(|_| !ours);
    first.map(|one| change(one, &outside))
}

/// Whether `lock` is small enough to be written.
pub(crate) fn writable(dep: &Dependency, version: &str, lock: &str) -> Result<(), String> {
    // shortcut: no lock file above 4 MiB is written, as each update parses it a few times: about
    // 3 s per update on a 30 MiB file. Parse it once per file if a real project has a larger one.
    if lock.len() > 4 * 1024 * 1024 {
        let why = "taka does not write a lock file larger than 4 MiB".into();
        return Err(with_command(dep, version, why));
    }
    Ok(())
}

/// `why` taka does not write the update, and the command that does it.
fn with_command(dep: &Dependency, version: &str, why: String) -> String {
    let old = dep.reference.version.as_deref().unwrap_or_default();
    // No command from a name or version that could be more than that in a shell.
    let is_version = |v: &str| semver::Version::parse(v).is_ok();
    if !is_crate_name(&dep.name) || !is_version(old) || !is_version(version) {
        return why;
    }
    let name = &dep.name;
    format!("{why}; run cargo update -p {name}@{old} --precise {version}")
}

fn is_crate_name(name: &str) -> bool {
    made_of(name, "-_")
}

/// The index file of the crate `name`, from the sparse index: no rate limit, unlike the API.
fn index(name: &str, net: &Net) -> Result<Vec<IndexLine>, SourceError> {
    // The name comes from a file of the scanned repository and goes into a URL.
    if !is_crate_name(name) {
        return Err(SourceError::Unexpected("not a crate name".into()));
    }
    let name = name.to_ascii_lowercase();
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
        let releases = index(&dep.name, net)?.into_iter().map(|line| Release {
            version: line.vers,
            pin: Some(line.cksum),
            withdrawn: line.yanked,
        });
        Ok(releases.collect())
    }

    fn date(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<Dated> {
        let lines = match index(&dep.name, net) {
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
        match dep.reference.pin_source {
            // An entry that declarations cover is written through `relock`.
            Some(PinSource::Lockfile) => Err("no manifest that was read declares it".into()),
            _ => Err(format!("taka does not write {} yet", files::MANIFEST)),
        }
    }

    fn admits(&self, dep: &Dependency, version: &str) -> bool {
        held_back_by(dep, version).is_none()
    }

    fn relock(
        &self,
        dep: &Dependency,
        content: &str,
        version: &str,
        pin: Option<&str>,
        change: &LockChange,
    ) -> Result<String, String> {
        let written = || {
            let lock = lock::Lock::read(content)?;
            let old = dep.reference.version.as_deref().unwrap_or_default();
            let old = lock.entry(&dep.name, old)?;
            Ok(lock.updated(&old, version, pin, change)?.text())
        };
        written().map_err(|why| with_command(dep, version, why))
    }

    fn relocks(
        &self,
        dep: &Dependency,
        lock: &str,
        version: &str,
        manifests: &[(&Path, &str)],
        net: &Net,
    ) -> Result<LockChange, (String, Option<ReportError>)> {
        if let Some(why) = held_back_by(dep, version) {
            return Err((why, None));
        }
        let cargo = |why| (with_command(dep, version, why), None);
        let entry = dep.locked.as_ref();
        let entry = entry.ok_or_else(|| cargo("what declares the entry is not known".into()))?;
        if let Err(why) = &entry.declared {
            return Err(cargo(why.clone()));
        }
        // Before anything is sent: the name of a package from elsewhere stays here.
        if dep.foreign.is_some() {
            return Err(cargo(files::FOREIGN.into()));
        }
        let lock = lock::Lock::read(lock).map_err(cargo)?;
        let old = dep.reference.version.as_deref().unwrap_or_default();
        let old = lock.entry(&dep.name, old).map_err(cargo)?;
        let root = entry.at.path.parent().unwrap_or(Path::new(""));
        let members = graph::members(root, manifests).map_err(cargo)?;
        let (registry, path): (Vec<_>, Vec<_>) =
            lock.packages.keys().partition(|id| id.source.is_some());
        let own: Result<Vec<_>, String> = path
            .into_iter()
            .map(|id| {
                let found = members.packages.get(&(id.name.clone(), id.version.clone()));
                let why = || format!("no manifest that was read is of {}", id.label());
                Ok((id.clone(), found.ok_or_else(why)?.clone()))
            })
            .collect();
        let own = own.map_err(cargo)?;

        let new = lock::Id {
            version: lock::version_of(version).map_err(cargo)?,
            ..old.clone()
        };
        let registry: Vec<&lock::Id> = registry.into_iter().chain([&new]).collect();
        let asked = |id: &lock::Id| (id.name.clone(), id.version.to_string());
        let answers = self.said(&registry.iter().map(|id| asked(id)).collect(), net);
        let mut said = Vec::new();
        for id in registry {
            match answers.get(&asked(id)) {
                Some(Ok(Some(one))) => said.push((id, one)),
                Some(Err(message)) => {
                    let why = format!("{}: {message}", id.name);
                    let failed = ReportError {
                        scope: id.name.clone(),
                        message: message.clone(),
                    };
                    return Err((with_command(dep, version, why), Some(failed)));
                }
                _ => return Err(cargo(format!("{} is not in the index", id.label()))),
            }
        }
        let mut packages: graph::Packages = own.into_iter().collect();
        for &(id, one) in &said {
            let package = one.package.as_ref();
            let package = package.map_err(|why| cargo(format!("{}: {why}", id.label())))?;
            packages.insert(id.clone(), package.clone());
        }

        // The new version is the last asked.
        let (_, next) = said
            .pop()
            .ok_or_else(|| cargo("nothing to update".into()))?;
        if next.yanked {
            return Err(cargo(format!("{} is yanked", new.label())));
        }
        if let (Some(needs), Some(declared)) = (&next.rust_version, &members.rust) {
            let needs = graph::rust_version(needs).map_err(cargo)?;
            if needs > *declared {
                let short = |v: &semver::Version| match v.patch {
                    0 => format!("{}.{}", v.major, v.minor),
                    _ => v.to_string(),
                };
                let why = format!(
                    "{} {version} needs Rust {}, more than the {} a manifest declares",
                    dep.name,
                    short(&needs),
                    short(declared)
                );
                // No command: cargo would lock it too.
                return Err((why, None));
            }
        }
        // Nothing yet: what would enter is not judged.
        let offers = graph::Offers {
            versions: &|_| Ok(Vec::new()),
            package: &|_| Err("it is not offered".into()),
            kept_out: &|_| Ok(None),
        };
        let found = graph::solve(&lock, &packages, &old, version, &next.cksum, &offers);
        found.map_err(|stop| {
            let why = if stop.command {
                with_command(dep, version, stop.why)
            } else {
                stop.why
            };
            (why, stop.failed)
        })
    }
}
