//! `Cargo.toml`, `Cargo.lock` and `.cargo/config.toml`, and how they speak for each other.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use toml::{Spanned, Value};

use crate::ecosystem::ExtractedFile;
use crate::model::{Dependency, EcosystemId, Location, PinSource, Reference};
use crate::parse::{line_at, toml_document};

pub(super) const MANIFEST: &str = "Cargo.toml";
pub(super) const LOCK: &str = "Cargo.lock";
const CRATES_IO: [&str; 2] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];
const FOREIGN: &str = "not from crates.io";
const NO_LOCK: &str = "no lockfile: the version in use is not known";
const NOT_LOCKED: &str = "not in Cargo.lock: the version in use is not known";

pub(super) fn is_config(path: &Path) -> bool {
    path.parent().is_some_and(|p| p.ends_with(".cargo"))
        && path
            .file_name()
            .is_some_and(|n| n == "config.toml" || n == "config")
}

#[derive(Deserialize)]
struct Lock {
    version: Option<i64>,
    #[serde(default)]
    package: Vec<Locked>,
}

#[derive(Deserialize)]
struct Locked {
    name: Spanned<String>,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

fn dependency(name: &str, path: &Path, line: u32) -> Dependency {
    Dependency {
        ecosystem: EcosystemId::Cargo,
        name: name.into(),
        reference: Reference {
            version: None,
            pin: None,
            pin_source: None,
            unresolved: false,
        },
        location: Some(Location {
            path: path.into(),
            line,
        }),
        raw: String::new(),
        transitive: false,
        unresolved_reason: None,
        foreign: None,
    }
}

/// A source without the commit that a `dependencies` entry leaves out.
fn without_commit(source: &str) -> &str {
    source.split_once('#').map_or(source, |(url, _)| url)
}

/// Every package with a source. Those without one are the project's own, and what they
/// name is direct.
pub(super) fn lockfile(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    let lock: Lock = toml_document(content)?;
    match lock.version {
        Some(3 | 4) => {}
        Some(other) => return Err(format!("lockfile version {other} is not read")),
        None => return Err("a lockfile without `version` (1 or 2) is not read".into()),
    }
    // Written `name`, `name version` or `name version (source)`, as short as is unambiguous.
    let mut direct = BTreeSet::new();
    for package in lock.package.iter().filter(|p| p.source.is_none()) {
        for named in &package.dependencies {
            let mut parts = named.split(' ');
            let name = parts.next().unwrap_or_default();
            let version = parts.next();
            let source = parts.next().map(|s| s.trim_matches(['(', ')']));
            direct.insert((name, version, source.map(without_commit)));
        }
    }
    let found = lock.package.iter().filter_map(|package| {
        let source = package.source.as_deref()?;
        let name = package.name.get_ref().as_str();
        let version = package.version.as_str();
        let line = line_at(content, package.name.span().start);
        let mut dep = dependency(name, path, line);
        dep.raw = version.into();
        dep.reference.version = Some(version.into());
        dep.reference.pin = package.checksum.clone();
        dep.reference.pin_source = package.checksum.as_ref().map(|_| PinSource::Lockfile);
        dep.transitive = ![
            (name, None, None),
            (name, Some(version), None),
            (name, Some(version), Some(without_commit(source))),
        ]
        .iter()
        .any(|named| direct.contains(named));
        dep.foreign = (!CRATES_IO.contains(&source)).then(|| FOREIGN.into());
        Some(dep)
    });
    Ok(found.collect())
}

type Table = BTreeMap<Spanned<String>, Value>;

#[derive(Deserialize)]
struct Tables {
    #[serde(default)]
    dependencies: Table,
    #[serde(default, rename = "dev-dependencies", alias = "dev_dependencies")]
    dev: Table,
    #[serde(default, rename = "build-dependencies", alias = "build_dependencies")]
    build: Table,
}

/// The rest of a manifest. `serde(flatten)` would lose the places `Spanned` gives.
#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    target: BTreeMap<String, Tables>,
    workspace: Option<Tables>,
}

/// Whether `relative`, from the directory `dir` of the scanned root, stays under that root.
fn inside(dir: &Path, relative: &str) -> bool {
    let mut depth = dir.components().count();
    Path::new(relative).components().all(|part| match part {
        Component::Normal(_) => {
            depth += 1;
            true
        }
        Component::CurDir => true,
        Component::ParentDir => depth.checked_sub(1).map(|d| depth = d).is_some(),
        Component::RootDir | Component::Prefix(_) => false,
    })
}

/// Every declaration but those of the project's own code. A version is known only when the
/// requirement is exact.
pub(super) fn manifest(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    let top: Tables = toml_document(content)?;
    let rest: Manifest = toml_document(content)?;
    let dir = path.parent().unwrap_or(Path::new(""));
    let tables = [top].into_iter().chain(rest.target.into_values());
    let found = tables
        .chain(rest.workspace)
        .flat_map(|t| [t.dependencies, t.dev, t.build])
        .flatten()
        .filter_map(|(key, spec)| {
            let text = |field: &str| spec.get(field).and_then(Value::as_str);
            let elsewhere = ["git", "registry", "registry-index"];
            let mut foreign = elsewhere.iter().any(|f| spec.get(f).is_some());
            if let Some(local) = text("path").filter(|_| !foreign) {
                if inside(dir, local) {
                    return None;
                }
                foreign = true;
            }
            if spec.get("workspace").is_some() {
                return None;
            }
            let name = text("package").unwrap_or(key.get_ref());
            let requirement = spec.as_str().or_else(|| text("version"));
            let mut dep = dependency(name, path, line_at(content, key.span().start));
            dep.raw = requirement.unwrap_or_default().into();
            let exact = dep.raw.trim().strip_prefix('=').map(str::trim);
            let exact = exact.filter(|v| semver::Version::parse(v).is_ok());
            dep.reference.version = exact.map(String::from);
            dep.reference.unresolved = exact.is_none();
            dep.unresolved_reason = exact.is_none().then(|| NO_LOCK.into());
            dep.foreign = foreign.then(|| FOREIGN.into());
            Some(dep)
        });
    Ok(found.collect())
}

/// Whether a configuration takes crates.io elsewhere.
pub(super) fn replaces_crates_io(content: &str) -> Result<bool, String> {
    let config: toml::Table = toml_document(content)?;
    let source = config.get("source").and_then(|s| s.get("crates-io"));
    Ok(source.is_some_and(|s| s.get("replace-with").is_some()))
}

fn package_name(content: &str) -> Option<String> {
    let manifest: toml::Table = toml_document(content).ok()?;
    let name = manifest.get("package")?.get("name")?;
    name.as_str().map(String::from)
}

/// The names of the packages a lock file has no source for: its workspace.
fn members(content: &str) -> BTreeSet<String> {
    let packages = toml_document::<Lock>(content).map(|lock| lock.package);
    let own = packages.unwrap_or_default().into_iter();
    own.filter(|p| p.source.is_none())
        .map(|p| p.name.into_inner())
        .collect()
}

/// Cargo takes `a_b` for the crate `a-b`.
fn same_crate(a: &str, b: &str) -> bool {
    a.replace('_', "-") == b.replace('_', "-")
}

/// The entries of a lock file that the declaration `declared` of one of its members names.
fn locked_as(declared: &Dependency, locked: &[Dependency]) -> Vec<usize> {
    let named = |i: &usize| {
        let entry = &locked[*i];
        !entry.transitive && same_crate(&entry.name, &declared.name)
    };
    let mut found: Vec<usize> = (0..locked.len()).filter(named).collect();
    let same_source = |i: &usize| locked[*i].foreign.is_some() == declared.foreign.is_some();
    // A registry declaration that was patched is locked from elsewhere. The reverse would
    // hide a foreign declaration behind a crate of the same name.
    if declared.foreign.is_some() || found.iter().any(same_source) {
        found.retain(same_source);
    }
    if found.len() > 1
        && let Ok(wanted) = semver::VersionReq::parse(&declared.raw)
    {
        found.retain(|&i| {
            let version = locked[i].reference.version.as_deref();
            let version = version.and_then(|v| semver::Version::parse(v).ok());
            version.is_some_and(|v| wanted.matches(&v))
        });
    }
    found
}

/// The lock file of a manifest's own directory, else of a workspace above that lists it,
/// gives its direct dependencies their manifest line; the declarations it covers are then
/// left out. Under a replaced crates.io, what no lock file covers is foreign.
pub(super) fn pair(files: &mut [ExtractedFile]) {
    // The first manifest to declare a dependency gives its place.
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let dir_of = |path: &Path| path.parent().map(PathBuf::from).unwrap_or_default();
    let mut locks = BTreeMap::new();
    let mut replaced = Vec::new();
    for (index, file) in files.iter().enumerate() {
        if file.path.ends_with(LOCK) && file.dependencies.is_ok() {
            locks.insert(dir_of(&file.path), (index, members(&file.content)));
        } else if is_config(&file.path) {
            // One that cannot be read may replace it too.
            if replaces_crates_io(&file.content).unwrap_or(true) || file.dependencies.is_err() {
                replaced.push(dir_of(&dir_of(&file.path)));
            }
        }
    }
    for index in 0..files.len() {
        let file = &mut files[index];
        if !file.path.ends_with(MANIFEST) {
            continue;
        }
        let Ok(declared) = &mut file.dependencies else {
            continue;
        };
        let declared = std::mem::take(declared);
        let dir = dir_of(&file.path);
        let name = package_name(&file.content);
        let lock = dir.ancestors().find_map(|above| {
            let (lock, members) = locks.get(above)?;
            let covers = above == dir || name.as_ref().is_some_and(|n| members.contains(n));
            covers.then_some(*lock)
        });
        let under_replaced = replaced.iter().any(|r| dir.starts_with(r));
        let mut left = Vec::new();
        for mut dep in declared {
            if let Some(lock) = lock {
                let lock_path = files[lock].path.clone();
                if let Ok(locked) = &mut files[lock].dependencies {
                    let found = locked_as(&dep, locked);
                    for &i in &found {
                        let entry = &mut locked[i];
                        if entry.location.as_ref().is_some_and(|l| l.path == lock_path) {
                            entry.location = dep.location.clone();
                            entry.raw = dep.raw.clone();
                        }
                    }
                    if !found.is_empty() {
                        continue;
                    }
                }
            }
            if under_replaced {
                dep.foreign = Some(FOREIGN.into());
            } else if lock.is_some() && dep.reference.unresolved {
                dep.unresolved_reason = Some(NOT_LOCKED.into());
            }
            left.push(dep);
        }
        files[index].dependencies = Ok(left);
    }
}
