//! `Cargo.toml`, `Cargo.lock` and `.cargo/config.toml`, and how they speak for each other.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use toml::{Spanned, Value};

use crate::ecosystem::{ByName, ExtractedFile, by_name, lock_not_read};
use crate::model::{Dependency, EcosystemId, Location, PinSource, Reference};
use crate::parse::{Lines, inside, toml_document};

pub(super) const MANIFEST: &str = "Cargo.toml";
pub(super) const LOCK: &str = "Cargo.lock";
const CRATES_IO: [&str; 2] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];
pub(super) const FOREIGN: &str = "not from crates.io";
const NO_LOCK: &str = "no lockfile: the version in use is not known";
const NOT_LOCKED: &str = "not in Cargo.lock";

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

/// Every package with a source, and those `outside` names: without a source they are locked
/// from a path, here one that leaves the scanned root. The others without a source are the
/// project's own, and what they name is direct.
pub(super) fn lockfile(
    path: &Path,
    content: &str,
    outside: &BTreeSet<String>,
) -> Result<Vec<Dependency>, String> {
    let lock: Lock = toml_document(content)?;
    match lock.version {
        Some(3 | 4) => {}
        Some(other) => return Err(format!("lockfile version {other} is not read")),
        None => return Err("a lockfile without `version` (1 or 2) is not read".into()),
    }
    let own = |p: &&Locked| p.source.is_none() && !outside.contains(p.name.get_ref());
    // Written `name`, `name version` or `name version (source)`, as short as is unambiguous.
    let mut direct = BTreeSet::new();
    for package in lock.package.iter().filter(own) {
        for named in &package.dependencies {
            let mut parts = named.split(' ');
            let name = parts.next().unwrap_or_default();
            let version = parts.next();
            let source = parts.next().map(|s| s.trim_matches(['(', ')']));
            direct.insert((name, version, source.map(without_commit)));
        }
    }
    let lines = Lines::new(content);
    let found = lock.package.iter().filter_map(|package| {
        if own(&package) {
            return None;
        }
        // Empty for a path.
        let source = package.source.as_deref().unwrap_or_default();
        let name = package.name.get_ref().as_str();
        let version = package.version.as_str();
        let line = lines.at(package.name.span().start);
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

fn from_registry_or_git(spec: &Value) -> bool {
    let elsewhere = ["git", "registry", "registry-index"];
    elsewhere.iter().any(|field| spec.get(field).is_some())
}

fn leaves_root(dir: &Path, spec: &Value) -> bool {
    let path = spec.get("path").and_then(Value::as_str);
    path.is_some_and(|path| inside(dir, path).is_none())
}

/// The entries of a table that may not be there.
fn entries(table: Option<&Value>) -> impl Iterator<Item = (&String, &Value)> {
    table.and_then(Value::as_table).into_iter().flatten()
}

/// Names a manifest or configuration takes from somewhere taka cannot judge, each with the
/// directory it says so from.
#[derive(Default)]
struct Elsewhere {
    /// By `[patch]` or `[replace]`: declarations of these names are foreign.
    patched: Vec<(PathBuf, String)>,
    /// By a path that leaves the scanned root: a lock file has no source for these.
    outside: Vec<(PathBuf, String)>,
    /// By any path, wherever it leads: `check` sends none of these names anywhere.
    local: Vec<String>,
}

impl Elsewhere {
    /// Adds what `content`, a manifest or configuration, says for the directory `dir`.
    fn read(&mut self, dir: &Path, content: &str) {
        let Ok(file) = toml_document::<toml::Table>(content) else {
            return;
        };
        let name_of = |key: &str, spec: &Value| {
            let renamed = spec.get("package").and_then(Value::as_str);
            // A `[replace]` key is `name:version`, maybe after a `url#`.
            let key = key.rsplit('#').next().unwrap_or(key);
            let key = key.split([':', '@']).next().unwrap_or(key);
            renamed.unwrap_or(key).to_string()
        };

        let tables = entries(file.get("target")).map(|(_, target)| target.as_table());
        let workspace = file.get("workspace").and_then(Value::as_table);
        for table in tables.chain([Some(&file), workspace]).flatten() {
            for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
                for (key, spec) in entries(table.get(kind)) {
                    if spec.get("path").is_some() {
                        self.local.push(name_of(key, spec));
                    }
                    if !from_registry_or_git(spec) && leaves_root(dir, spec) {
                        self.outside.push((dir.into(), name_of(key, spec)));
                    }
                }
            }
        }

        let patches = entries(file.get("patch"));
        let patches = patches.flat_map(|(_, of)| entries(Some(of)));
        for (key, spec) in patches.chain(entries(file.get("replace"))) {
            if spec.get("path").is_some() {
                self.local.push(name_of(key, spec));
            }
            let outside = leaves_root(dir, spec);
            if outside {
                self.outside.push((dir.into(), name_of(key, spec)));
            }
            if outside || from_registry_or_git(spec) {
                self.patched.push((dir.into(), name_of(key, spec)));
            }
        }
    }
}

/// The names a manifest or configuration takes from a path, as `crate_key`s.
pub(super) fn from_path(content: &str) -> BTreeSet<String> {
    let mut elsewhere = Elsewhere::default();
    elsewhere.read(Path::new(""), content);
    elsewhere.local.iter().map(|name| crate_key(name)).collect()
}

/// Every declaration but those of the project's own code. A version is known only when the
/// requirement is exact.
pub(super) fn manifest(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    let top: Tables = toml_document(content)?;
    let rest: Manifest = toml_document(content)?;
    let dir = path.parent().unwrap_or(Path::new(""));
    let tables = [top].into_iter().chain(rest.target.into_values());
    let lines = Lines::new(content);
    let found = tables
        .chain(rest.workspace)
        .flat_map(|t| [t.dependencies, t.dev, t.build])
        .flatten()
        .filter_map(|(key, spec)| {
            let text = |field: &str| spec.get(field).and_then(Value::as_str);
            let mut foreign = from_registry_or_git(&spec);
            if !foreign && text("path").is_some() {
                if !leaves_root(dir, &spec) {
                    return None;
                }
                foreign = true;
            }
            if spec.get("workspace").is_some() {
                return None;
            }
            let name = text("package").unwrap_or(key.get_ref());
            let requirement = spec.as_str().or_else(|| text("version"));
            let mut dep = dependency(name, path, lines.at(key.span().start));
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

/// Whether a configuration may build other code than the locked one: it overrides paths, or
/// includes a file, which taka does not read and which could.
fn may_override(content: &str) -> bool {
    let config = toml_document::<toml::Table>(content);
    config.is_ok_and(|c| c.contains_key("paths") || c.contains_key("include"))
}

/// Whether a configuration takes crates.io elsewhere, overrides paths, or includes a file, which taka does not
/// read and which could.
pub(super) fn replaces_crates_io(content: &str) -> Result<bool, String> {
    let config: toml::Table = toml_document(content)?;
    let source = config.get("source").and_then(|s| s.get("crates-io"));
    let replaced = source.is_some_and(|s| s.get("replace-with").is_some());
    Ok(replaced || config.contains_key("include") || config.contains_key("paths"))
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
pub(super) fn crate_key(name: &str) -> String {
    name.replace('_', "-")
}

/// The entries of a lock file that the declaration `declared` of one of its members names:
/// the direct ones, else what is locked for another package and fits.
fn locked_as(declared: &Dependency, locked: &[Dependency], places: &ByName) -> Vec<usize> {
    let Some([direct, transitive]) = places.get(&crate_key(&declared.name)) else {
        return Vec::new();
    };
    let wanted = semver::VersionReq::parse(&declared.raw).ok();
    let fits = |i: &usize| {
        let version = locked[*i].reference.version.as_deref();
        let version = version.and_then(|v| semver::Version::parse(v).ok());
        let matches = |wanted: &semver::VersionReq| version.is_some_and(|v| wanted.matches(&v));
        wanted.as_ref().is_none_or(matches)
    };
    let mut found = direct.clone();
    if found.is_empty() {
        found = transitive.iter().copied().filter(fits).collect();
    }
    let same_source = |i: &usize| locked[*i].foreign.is_some() == declared.foreign.is_some();
    // A registry declaration that was patched is locked from elsewhere. The reverse would
    // hide a foreign declaration behind a crate of the same name.
    if declared.foreign.is_some() || found.iter().any(same_source) {
        found.retain(same_source);
    }
    found.retain(fits);
    found
}

/// The lock file of a manifest's own directory, else of its workspace above that lists it,
/// gives its direct dependencies their manifest line; the declarations it covers are then
/// left out. Under a replaced crates.io, what no lock file covers is foreign, as it is under a
/// manifest that cannot be read: it may be the workspace's and patch it. So is a patched
/// declaration, under the directory of the patch.
pub(super) fn pair(files: &mut [ExtractedFile]) {
    // The first manifest to declare a dependency gives its place.
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let dir_of = |path: &Path| path.parent().map(PathBuf::from).unwrap_or_default();
    let mut locks = BTreeMap::new();
    // The directories of the lock files that could not be read.
    let mut refused = Vec::new();
    let mut replaced = Vec::new();
    let mut overridden = Vec::new();
    let mut elsewhere = Elsewhere::default();
    // The directories of the manifests that start a workspace.
    let mut roots = BTreeSet::new();
    let mut packages = BTreeSet::new();
    // Those of `elsewhere.outside` a configuration says: Cargo also reads it from above.
    let mut configured = Vec::new();
    for (index, file) in files.iter().enumerate() {
        if file.path.ends_with(LOCK) {
            match file.dependencies {
                Ok(_) => {
                    locks.insert(dir_of(&file.path), (index, members(&file.content)));
                }
                Err(_) => refused.push(dir_of(&file.path)),
            }
        } else if file.path.ends_with(MANIFEST) {
            let dir = dir_of(&file.path);
            elsewhere.read(&dir, &file.content);
            packages.extend(package_name(&file.content));
            let manifest = toml_document::<toml::Table>(&file.content);
            if manifest.is_ok_and(|m| m.contains_key("workspace")) {
                roots.insert(dir.clone());
            }
            if file.dependencies.is_err() {
                replaced.push(dir);
            }
        } else if is_config(&file.path) {
            // Its paths start beside `.cargo`.
            let dir = dir_of(&dir_of(&file.path));
            let before = elsewhere.outside.len();
            elsewhere.read(&dir, &file.content);
            configured.extend_from_slice(&elsewhere.outside[before..]);
            // One that cannot be read may replace it too.
            if replaces_crates_io(&file.content).unwrap_or(true) || file.dependencies.is_err() {
                replaced.push(dir.clone());
            }
            // One that cannot be read may override too.
            if file.dependencies.is_err() || may_override(&file.content) {
                overridden.push(dir);
            }
        }
    }
    for (dir, (index, members)) in &locks {
        let under = elsewhere.outside.iter().filter(|(d, _)| d.starts_with(dir));
        let under = under.chain(configured.iter().filter(|(d, _)| dir.starts_with(d)));
        let mut outside: BTreeSet<String> = under.map(|(_, name)| name.clone()).collect();
        // No manifest here names it: it is not the project's code.
        outside.extend(members.difference(&packages).cloned());
        if !outside.is_empty() {
            let file = &mut files[*index];
            file.dependencies = lockfile(&file.path, &file.content, &outside);
        }
        // The lock file keeps the registry's source for what a configuration overrides.
        if overridden.iter().any(|o| dir.starts_with(o))
            && let Ok(locked) = &mut files[*index].dependencies
        {
            for dep in locked {
                dep.foreign = Some(FOREIGN.into());
            }
        }
    }
    // Before any entry moves: which are direct is what the lock file says.
    let places: BTreeMap<usize, ByName> = locks
        .values()
        .map(|(index, _)| {
            let locked = files[*index].dependencies.as_deref().unwrap_or_default();
            (*index, by_name(locked, crate_key))
        })
        .collect();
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
        // Nothing above the nearest workspace speaks for this manifest.
        let root = dir.ancestors().find(|above| roots.contains(*above));
        let within = |above: &&Path| root.is_none_or(|root| above.starts_with(root));
        let lock = dir.ancestors().take_while(within).find_map(|above| {
            let (lock, members) = locks.get(above)?;
            let covers = above == dir || name.as_ref().is_some_and(|n| members.contains(n));
            covers.then_some(*lock)
        });
        let under_replaced = replaced.iter().any(|r| dir.starts_with(r));
        let patched = elsewhere.patched.iter();
        let patched = patched.filter(|(d, _)| dir.starts_with(d));
        let patched: BTreeSet<String> = patched.map(|(_, name)| crate_key(name)).collect();
        let mut left = Vec::new();
        for mut dep in declared {
            if patched.contains(&crate_key(&dep.name)) {
                dep.foreign = Some(FOREIGN.into());
            }
            if let Some(lock) = lock {
                let lock_path = files[lock].path.clone();
                if let Ok(locked) = &mut files[lock].dependencies {
                    let found = locked_as(&dep, locked, &places[&lock]);
                    for &i in &found {
                        let entry = &mut locked[i];
                        entry.transitive = false;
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
        // What a lock file that was not read covers is not read as lockless.
        if lock.is_none() && refused.iter().any(|r| dir.starts_with(r)) {
            lock_not_read(&mut left);
        }
        files[index].dependencies = Ok(left);
    }
}
