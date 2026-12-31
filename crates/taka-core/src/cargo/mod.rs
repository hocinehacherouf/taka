//! Rust crates used by Cargo.

mod files;
#[cfg_attr(not(test), expect(dead_code))]
mod graph;
mod lock;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use crate::ecosystem::{Ecosystem, ExtractedFile, LockChange, Net};
use crate::fetch::{Method, Request, SourceError, check_status, transport_error};
use crate::model::{
    DateOrigin, Dated, Declared, Dependency, EcosystemId, NO_RELEASE_DATE, PinSource, Reference,
    Release, Signal,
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
    /// The format of the line: cargo skips one above 2.
    v: Option<u32>,
    deps: Option<Vec<IndexDep>>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    /// The features in a newer syntax, added to `features`.
    features2: Option<BTreeMap<String, Vec<String>>>,
    links: Option<String>,
}

#[derive(Clone, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct IndexDep {
    // First, so that sorted lists are sorted by name.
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
    target: Option<String>,
    registry: Option<String>,
}

impl IndexDep {
    fn krate(&self) -> String {
        files::crate_key(self.package.as_ref().unwrap_or(&self.name))
    }
}

fn requirement(text: &str) -> Result<semver::VersionReq, String> {
    semver::VersionReq::parse(text).map_err(|_| format!("`{text}`, which does not parse"))
}

/// Whether the requirement `text` admits `old`, when it admits `new` just as it does `old`:
/// else cargo could move an edge between locked versions.
fn keeps(text: &str, old: &semver::Version, new: &semver::Version) -> Result<bool, String> {
    let wanted = requirement(text)?;
    match (wanted.matches(old), wanted.matches(new)) {
        (true, false) => Err(format!("`{text}`, which does not admit {new}")),
        (false, true) => Err(format!("`{text}`, which admits {new} but not {old}")),
        (admits, _) => Ok(admits),
    }
}

/// The line of `version`, and what it depends on but for development.
fn listed<'a>(
    lines: &'a [IndexLine],
    name: &str,
    version: &str,
) -> Result<(&'a IndexLine, Vec<&'a IndexDep>), String> {
    let line = lines.iter().find(|line| line.vers == version);
    let line = line.ok_or_else(|| format!("{name} {version} is not in the index"))?;
    if line.v.is_some_and(|v| v > 2) {
        return Err(format!("{name} {version} is in a newer index format"));
    }
    let deps = line.deps.as_ref();
    let deps =
        deps.ok_or_else(|| format!("the index lists no dependencies for {name} {version}"))?;
    let used = deps.iter().filter(|d| d.kind.as_deref() != Some("dev"));
    Ok((line, used.collect()))
}

/// Each dependency without its requirement, and that requirement, in one order.
fn shape<'a>(deps: &[&'a IndexDep]) -> Vec<(IndexDep, &'a str)> {
    let without = |dep: &'a IndexDep| {
        let mut rest = dep.clone();
        rest.req.clear();
        rest.features.sort();
        rest.kind.take_if(|kind| kind == "normal");
        (rest, dep.req.as_str())
    };
    let mut shape: Vec<_> = deps.iter().map(|&dep| without(dep)).collect();
    shape.sort();
    shape
}

/// Each feature and what it turns on, in one order.
fn features(line: &IndexLine) -> BTreeMap<&str, Vec<&str>> {
    let mut all: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, on) in line.features.iter().chain(line.features2.iter().flatten()) {
        all.entry(name)
            .or_default()
            .extend(on.iter().map(String::as_str));
    }
    all.values_mut().for_each(|on| on.sort());
    all
}

/// Whether, by the index, `dep` can go to `version` and every other package stay.
/// `failed` gets the answer the index did not give, if that is why.
fn unchanged(
    dep: &Dependency,
    lock: &str,
    version: &str,
    net: &Net,
    failed: &mut Option<String>,
) -> Result<(), String> {
    let name = dep.name.as_str();
    let old = dep.reference.version.as_deref().unwrap_or_default();
    let new =
        semver::Version::parse(version).map_err(|_| format!("`{version}` is not a version"))?;

    let old_version =
        semver::Version::parse(old).map_err(|_| format!("`{old}` is not a version"))?;

    let entry = dep.locked.as_ref();
    let entry = entry.ok_or("what declares the entry is not known")?;
    // Every declaration of the name: one that admits neither version is another entry's.
    let mut admits_old = false;
    for declared in entry.declared.as_ref().map_err(String::clone)? {
        admits_old |= keeps(&declared.requirement, &old_version, &new)
            .map_err(|why| format!("{} requires {why}", declared.path.display()))?;
    }
    if !admits_old {
        return Err(format!("no declaration of {name} admits {old}"));
    }
    // Before anything is sent: the name of a package from elsewhere stays here.
    if dep.foreign.is_some() {
        return Err(files::FOREIGN.into());
    }
    let around = files::around(lock, name, old)?;
    // Each dependent is one index fetch, and a crafted lock file can list thousands.
    //
    // shortcut: at most 1,000 dependents. Raise it if a real workspace locks more.
    if around.dependents.len() > 1000 {
        return Err(format!("more than 1,000 dependents of {name} {old}"));
    }

    let mut fetched = |name: &str| {
        index(name, net).map_err(|e| {
            *failed = Some(e.to_string());
            format!("{name}: {e}")
        })
    };
    let lines = fetched(name)?;
    let (next, next_deps) = listed(&lines, name, version)?;
    if next.yanked {
        return Err(format!("{name} {version} is yanked"));
    }
    let (now, now_deps) = listed(&lines, name, old)?;
    let (before, after) = (shape(&now_deps), shape(&next_deps));
    let rests = |shape: &[(IndexDep, &str)]| -> Vec<IndexDep> {
        shape.iter().map(|(rest, _)| rest.clone()).collect()
    };
    let (rest_before, rest_after) = (rests(&before), rests(&after));
    if rest_before != rest_after {
        let at = (0..).find(|&i| rest_before.get(i) != rest_after.get(i));
        let differ = at.and_then(|i| {
            let both = [rest_before.get(i), rest_after.get(i)];
            both.into_iter().flatten().min()
        });
        let krate = differ.map(IndexDep::krate).unwrap_or_default();
        return Err(format!(
            "{name} {version} changes the dependency on `{krate}`"
        ));
    }
    if features(now) != features(next) {
        return Err(format!("{name} {version} changes the features"));
    }
    if now.links != next.links {
        return Err(format!("{name} {version} changes `links`"));
    }

    // Cargo gives each requirement the lowest locked version that fits: one more or one fewer
    // to choose from can move an edge.
    let locked: Vec<(String, semver::Version)> = around
        .locked
        .iter()
        .map(|(of, at)| {
            let at = semver::Version::parse(at).map_err(|_| format!("`{at}` is not a version"))?;
            Ok((files::crate_key(of), at))
        })
        .collect::<Result<_, String>>()?;
    for ((_, was), (dep, wants)) in before.iter().zip(&after) {
        if was == wants {
            continue;
        }
        let krate = dep.krate();
        let admitted = |text: &str| -> Result<Vec<&semver::Version>, String> {
            let wanted = requirement(text)
                .map_err(|why| format!("{name} {version} requires {krate} {why}"))?;
            let of_crate = locked.iter().filter(|(of, _)| *of == krate);
            let fits = of_crate.map(|(_, at)| at).filter(|at| wanted.matches(at));
            Ok(fits.collect())
        };
        if admitted(was)? != admitted(wants)? {
            return Err(format!(
                "{name} {version} requires {krate} `{wants}`, which admits other locked versions than `{was}`"
            ));
        }
    }

    let key = files::crate_key(name);
    for (dependent, at, crates_io) in &around.dependents {
        if !crates_io {
            return Err(format!(
                "{dependent} {at}, not from crates.io, depends on {name} {old}"
            ));
        }
        let lines = fetched(dependent)?;
        let (_, deps) = listed(&lines, dependent, at)?;
        // Every requirement it has on the package: it may have several, renamed or of another kind.
        let mut admits_old = false;
        for wanted in deps.iter().filter(|d| d.krate() == key) {
            admits_old |= keeps(&wanted.req, &old_version, &new)
                .map_err(|why| format!("{dependent} {at} requires {name} {why}"))?;
        }
        if !admits_old {
            return Err(format!(
                "{dependent} {at} has no requirement in the index that admits {name} {old}"
            ));
        }
    }
    Ok(())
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
            let (new, computed) =
                lock.updated(&old, version, pin, &change.added, &change.dropped)?;
            if computed != *change {
                return Err("the change is not the one this lock file gives".into());
            }
            Ok(new.text())
        };
        written().map_err(|why| with_command(dep, version, why))
    }

    fn relocks(
        &self,
        dep: &Dependency,
        lock: &str,
        version: &str,
        net: &Net,
    ) -> Result<LockChange, (String, Option<String>)> {
        if let Some(why) = held_back_by(dep, version) {
            return Err((why, None));
        }
        let mut failed = None;
        unchanged(dep, lock, version, net, &mut failed)
            .map(|()| LockChange::default())
            .map_err(|why| (with_command(dep, version, why), failed))
    }
}
