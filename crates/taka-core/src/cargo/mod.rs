//! Rust crates used by Cargo.

mod files;
mod graph;
mod lock;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;

use crate::ecosystem::{Ecosystem, ExtractedFile, LockChange, MayEnter, Net, RequirementChange};
use crate::engine::in_parallel;
use crate::fetch::{Method, Request, SourceError, check_status, transport_error};
use crate::model::{
    DateOrigin, Dated, Declared, Dependency, EcosystemId, NO_RELEASE_DATE, PinSource, Reference,
    Release, Signal,
};
use crate::parse::{MAX_BYTES, MAX_LOCKFILE_BYTES, made_of};
use crate::policy::Action;
use crate::report::ReportError;
use crate::version::{VersionOrder, range};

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

/// The versions of a crate that cargo could lock, newest first; Err when the index did not answer.
type Listed = Result<Arc<Vec<(semver::Version, Arc<IndexLine>)>>, String>;

/// Keeps what the index said for the run, failures included: each update of a lock file is
/// checked against all of it.
#[derive(Default)]
pub struct Cargo {
    said: Mutex<BTreeMap<Asked, Answer>>,
    /// Only of the crates a search looks at: those of a whole lock file are hundreds of MB.
    listed: Mutex<BTreeMap<String, Listed>>,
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

    fn listed(&self, name: &str, net: &Net) -> Listed {
        let mut listed = self.listed.lock().unwrap();
        let read = || {
            let lines = index(name, net).map_err(|e| e.to_string())?;
            let usable = lines
                .into_iter()
                .filter(|line| !line.yanked && line.v.is_none_or(|v| v <= 2));
            let parsed = usable.filter_map(|line| {
                let version = semver::Version::parse(&line.vers).ok()?;
                Some((version, Arc::new(line)))
            });
            let mut versions: Vec<_> = parsed.collect();
            versions.sort_by(|(a, _), (b, _)| b.cmp(a));
            Ok(Arc::new(versions))
        };
        listed.entry(name.into()).or_insert_with(read).clone()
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

/// Whether a requirement among `declared` keeps the package at `old` from `new`.
fn held_back_by(declared: &[Declared], old: &semver::Version, new: &semver::Version) -> bool {
    // A declaration that admits neither version is another entry's, unless all of them do.
    let mut ours = declared.is_empty();
    for one in declared {
        let Ok(wanted) = requirement(&one.requirement) else {
            return true;
        };
        match (wanted.matches(old), wanted.matches(new)) {
            (true, false) => return true,
            (old, new) => ours |= old || new,
        }
    }
    !ours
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

pub(crate) fn is_lock(path: &str) -> bool {
    Path::new(path).ends_with(files::LOCK)
}

/// The first package of `manifests` that the lock file `other` takes from a path, by its name.
pub(crate) fn also_locked(manifests: &[(&Path, &str)], other: &str) -> Option<String> {
    let (taken, _) = files::members(other);
    let names = manifests.iter();
    let mut names = names.filter_map(|(_, content)| files::package_name(content));
    names.find(|name| taken.contains(name))
}

/// Whether what admits `old` can admit `new`. No requirement that a stable version meets admits a
/// pre-release of another version.
fn same_range(old: &semver::Version, new: &semver::Version) -> bool {
    range(old) == range(new) && (new.pre.is_empty() || !old.pre.is_empty())
}

/// `why` taka does not write the update, and the command that does it if its range stays.
fn with_command(dep: &Dependency, version: &str, why: String) -> String {
    let old = dep.reference.version.as_deref().unwrap_or_default();
    // No command from a name or version that could be more than that in a shell.
    let versions = (semver::Version::parse(old), semver::Version::parse(version));
    let same = matches!(&versions, (Ok(old), Ok(new)) if same_range(old, new));
    if !is_crate_name(&dep.name) || !same {
        return why;
    }
    let name = &dep.name;
    format!("{why}; run cargo update -p {name}@{old} --precise {version}")
}

/// Why a version with this `rust-version` is too new for the project, if so.
fn too_new(
    needs: Option<&str>,
    declared: Option<&semver::Version>,
) -> Result<Option<String>, String> {
    let (Some(needs), Some(declared)) = (needs, declared) else {
        return Ok(None);
    };
    let needs = graph::rust_version(needs)?;
    let short = |v: &semver::Version| match v.patch {
        0 => format!("{}.{}", v.major, v.minor),
        _ => v.to_string(),
    };
    let (new, old) = (short(&needs), short(declared));
    Ok((needs > *declared)
        .then(|| format!("needs Rust {new}, more than the {old} a manifest declares")))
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
        let rust = dep.locked.as_ref().and_then(|entry| entry.rust.as_ref());
        let releases = index(&dep.name, net)?.into_iter().map(|line| {
            let unusable = too_new(line.rust_version.as_deref(), rust)
                .unwrap_or_else(|why| Some(format!("cannot be read: {why}")));
            Release {
                version: line.vers,
                pin: Some(line.cksum),
                withdrawn: line.yanked,
                unusable,
            }
        });
        Ok(releases.collect())
    }

    fn not_listed_as(&self, dep: &Dependency, versions: &[Release]) -> Option<String> {
        if dep.reference.pin_source != Some(PinSource::Lockfile) {
            return None;
        }
        let version = dep.reference.version.as_deref()?;
        let listed = versions.iter().find(|release| release.version == version)?;
        (listed.pin != dep.reference.pin)
            .then(|| "the checksum in Cargo.lock is not that of crates.io".into())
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
            _ => Err("no lockfile: taka changes a requirement only together with one".into()),
        }
    }

    fn admits(&self, dep: &Dependency, version: &str) -> bool {
        let declared = dep
            .locked
            .as_ref()
            .and_then(|entry| entry.declared.as_ref().ok());
        let old = dep.reference.version.as_deref().unwrap_or_default();
        match (declared, lock::version_of(old), lock::version_of(version)) {
            (Some(declared), Ok(old), Ok(new)) => !held_back_by(declared, &old, &new),
            _ => true,
        }
    }

    fn requirements(
        &self,
        dep: &Dependency,
        version: &str,
        manifests: &[(&Path, &str)],
    ) -> Result<Vec<RequirementChange>, String> {
        let old = dep.reference.version.as_deref().unwrap_or_default();
        let (old, new) = (lock::version_of(old)?, lock::version_of(version)?);
        let mut changes = Vec::new();
        for &(path, content) in manifests {
            let found = files::requirements(path, content, &dep.name, &old, &new)?;
            changes.extend(found);
        }
        Ok(changes)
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
            // No requirement that taka writes could admit another range.
            if dep.transitive && !same_range(&old.version, &lock::version_of(version)?) {
                return Err(format!(
                    "{version} is not in the range of {}, and a package that needs {} must change for that",
                    old.version, dep.name
                ));
            }
            Ok(lock.updated(&old, version, pin, change)?.text())
        };
        written().map_err(|why| with_command(dep, version, why))
    }

    fn relocks(
        &self,
        dep: &Dependency,
        lock: &str,
        version: &str,
        manifests: &[(&Path, &str, &str)],
        judge: &MayEnter,
        net: &Net,
    ) -> Result<LockChange, (String, Option<ReportError>)> {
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
        // The lock file is that of the manifests as they are, the new one of those the update leaves.
        let was: Vec<_> = manifests
            .iter()
            .map(|&(path, was, _)| (path, was))
            .collect();
        let now: Vec<_> = manifests
            .iter()
            .map(|&(path, _, now)| (path, now))
            .collect();
        let was = graph::members(root, &was).map_err(cargo)?;
        let members = graph::members(root, &now).map_err(cargo)?;
        // What is neither a member nor from crates.io is left out: the graph takes it as fixed.
        let known = |members: graph::Members| {
            let mut packages = BTreeMap::new();
            for ((name, version), package) in members.packages {
                let id = lock::Id {
                    name,
                    version,
                    source: None,
                };
                if !lock.packages.contains_key(&id) {
                    let why = format!("{} is a member, and is not locked", id.label());
                    return Err(cargo(why));
                }
                packages.insert(id, package);
            }
            Ok(graph::Known {
                packages,
                patches: members.patches.map_err(cargo)?,
            })
        };
        let rust = members.rust.clone();
        let (mut was, mut known) = (known(was)?, known(members)?);

        let new = lock::Id {
            version: lock::version_of(version).map_err(cargo)?,
            ..old.clone()
        };
        // No other name is sent.
        let registry = lock.packages.keys().filter(|id| id.listed());
        let registry: Vec<&lock::Id> = registry.chain([&new]).collect();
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
                    // No command: cargo could lock what could not be judged.
                    return Err((why, Some(failed)));
                }
                _ => return Err(cargo(format!("{} is not in the index", id.label()))),
            }
        }
        for &(id, one) in &said {
            let package = one.package.as_ref();
            let package = package.map_err(|why| cargo(format!("{}: {why}", id.label())))?;
            was.packages.insert(id.clone(), package.clone());
            known.packages.insert(id.clone(), package.clone());
        }

        // The new version is the last asked.
        let (_, next) = said
            .pop()
            .ok_or_else(|| cargo("nothing to update".into()))?;
        if next.yanked {
            return Err(cargo(format!("{} is yanked", new.label())));
        }
        let rust = rust.as_ref();
        if let Some(why) = too_new(next.rust_version.as_deref(), rust).map_err(cargo)? {
            // No command: cargo would lock it too.
            return Err((format!("{} {version} {why}", dep.name), None));
        }

        let failed = |error: ReportError| graph::Stop {
            why: format!("{}: {}", error.scope, error.message),
            failed: Some(error),
        };
        let line = |id: &lock::Id| -> Result<Arc<IndexLine>, String> {
            let listed = self.listed(&id.name, net)?;
            let line = listed.iter().find(|(version, _)| *version == id.version);
            let line = line.map(|(_, line)| line.clone());
            line.ok_or_else(|| "it is not in the index".into())
        };
        let offers = graph::Offers {
            versions: &|name| {
                let listed = self.listed(name, net).map_err(|message| {
                    failed(ReportError {
                        scope: name.into(),
                        message,
                    })
                })?;
                Ok(listed.iter().map(|(version, _)| version.clone()).collect())
            },
            package: &|id| graph::listed(&*line(id)?).map(Arc::new),
            too_new: &|id| {
                let newer = line(id).and_then(|line| too_new(line.rust_version.as_deref(), rust));
                newer.unwrap_or_else(|why| Some(format!("cannot be read: {why}")))
            },
            kept_out: &|from, id| {
                let from = from.map(|from| from.version.to_string());
                let verdict = judge(&id.name, from.as_deref(), &id.version.to_string());
                let verdict = verdict.map_err(failed)?;
                let (action, rule) = (verdict.action, verdict.rule);
                let why = || format!("is {} ({rule})", action.name());
                Ok((action != Action::Allow).then(why))
            },
        };
        let found = graph::solve(&lock, &was, &known, &old, version, &next.cksum, &offers);
        // No command: most would fail, and the others would lock versions nobody judged.
        found.map_err(|stop| (stop.why, stop.failed))
    }
}
