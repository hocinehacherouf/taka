//! `Cargo.toml`, `Cargo.lock` and `.cargo/config.toml`, and how they speak for each other.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use toml::{Spanned, Value};

use crate::ecosystem::{ByName, Change, ExtractedFile, by_name, lock_not_read};
use crate::model::{Declared, Dependency, EcosystemId, Location, LockEntry, PinSource, Reference};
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
const MOVED: &str = "the entry would move";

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
    #[serde(default)]
    patch: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct Locked {
    name: Spanned<String>,
    version: Spanned<String>,
    source: Option<String>,
    checksum: Option<Spanned<String>>,
    #[serde(default)]
    dependencies: Vec<Spanned<String>>,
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
        locked: None,
    }
}

/// A source without the commit that a `dependencies` entry leaves out.
fn without_commit(source: &str) -> &str {
    source.split_once('#').map_or(source, |(url, _)| url)
}

/// What a `dependencies` string names: `name`, `name version` or `name version (source)`, as
/// short as is unambiguous. In the order cargo sorts a list.
type Named<'a> = (&'a str, Option<&'a str>, Option<&'a str>);

fn named(text: &str) -> Named<'_> {
    let mut parts = text.split(' ');
    let name = parts.next().unwrap_or_default();
    let version = parts.next();
    // One of each: a git branch may hold parentheses of its own.
    let source = parts.next().map(|s| {
        let inner = s.strip_prefix('(').and_then(|s| s.strip_suffix(')'));
        inner.unwrap_or(s)
    });
    (name, version, source.map(without_commit))
}

fn parsed(content: &str) -> Result<Lock, String> {
    let lock: Lock = toml_document(content)?;
    match lock.version {
        Some(3 | 4) => Ok(lock),
        Some(other) => Err(format!("lockfile version {other} is not read")),
        None => Err("a lockfile without `version` (1 or 2) is not read".into()),
    }
}

/// A `dependencies` string that does not name exactly one package: cargo writes none such.
fn dangling(packages: &[Locked]) -> Option<&str> {
    // For each spelling, how many packages it fits, and how many of those have no source.
    let mut fits: HashMap<Named, (usize, usize)> = HashMap::new();
    for package in packages {
        let name = package.name.get_ref().as_str();
        let version = Some(package.version.get_ref().as_str());
        let source = package.source.as_deref().map(without_commit);
        let full = source.map(|source| (name, version, Some(source)));
        let spellings = [(name, None, None), (name, version, None)];
        for spelling in spellings.into_iter().chain(full) {
            let (all, sourceless) = fits.entry(spelling).or_default();
            *all += 1;
            *sourceless += usize::from(source.is_none());
        }
    }
    let mut texts = packages.iter().flat_map(|p| &p.dependencies);
    let found = texts.find(|text| {
        let spelling = named(text.get_ref());
        let (all, sourceless) = fits.get(&spelling).copied().unwrap_or_default();
        // A path is written without its source, even beside a crate of its name and version.
        let path = spelling.1.is_some() && spelling.2.is_none() && sourceless == 1;
        all != 1 && !path
    });
    found.map(|text| text.get_ref().as_str())
}

/// Every package with a source, and those `outside` names: without a source they are locked
/// from a path, here one that leaves the scanned root. The others without a source are the
/// project's own, and what they name is direct.
pub(super) fn lockfile(
    path: &Path,
    content: &str,
    outside: &BTreeSet<String>,
) -> Result<Vec<Dependency>, String> {
    let lock = parsed(content)?;
    if let Some(text) = dangling(&lock.package) {
        return Err(format!("`{text}` names no package, or more than one"));
    }
    let own = |p: &&Locked| p.source.is_none() && !outside.contains(p.name.get_ref());
    let mut direct = BTreeSet::new();
    for package in lock.package.iter().filter(own) {
        direct.extend(package.dependencies.iter().map(|d| named(d.get_ref())));
    }
    let lines = Lines::new(content);
    let found = lock.package.iter().filter_map(|package| {
        if own(&package) {
            return None;
        }
        // Empty for a path.
        let source = package.source.as_deref().unwrap_or_default();
        let name = package.name.get_ref().as_str();
        let version = package.version.get_ref().as_str();
        let line = lines.at(package.name.span().start);
        let mut dep = dependency(name, path, line);
        dep.raw = version.into();
        dep.reference.version = Some(version.into());
        dep.reference.pin = package.checksum.as_ref().map(|c| c.get_ref().clone());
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

/// Cargo locks one version of a crate per range: a major, or under 0 a minor or a patch.
fn range(version: &semver::Version) -> (u64, u64, u64) {
    match (version.major, version.minor) {
        (0, 0) => (0, 0, version.patch),
        (0, minor) => (0, minor, 0),
        (major, _) => (major, 0, 0),
    }
}

/// The one entry of `name` at `version`, and its place among the packages.
fn only<'a>(lock: &'a Lock, name: &str, version: &str) -> Result<(usize, &'a Locked), String> {
    let is_it = |p: &Locked| p.name.get_ref() == name && p.version.get_ref() == version;
    let mut entries = lock.package.iter().enumerate().filter(|(_, p)| is_it(p));
    match (entries.next(), entries.next()) {
        (Some(entry), None) => Ok(entry),
        _ => Err(format!("`{name} {version}` is not locked exactly once")),
    }
}

/// What the lock file has around one of its crates.io entries.
pub(super) struct Around {
    /// The name and version of every package of the lock file.
    pub locked: Vec<(String, String)>,
    /// Those of each package with a source that names the entry, and whether it is crates.io.
    pub dependents: Vec<(String, String, bool)>,
}

pub(super) fn around(content: &str, name: &str, version: &str) -> Result<Around, String> {
    let lock = parsed(content)?;
    let (_, entry) = only(&lock, name, version)?;
    if entry.source.as_deref() != Some(CRATES_IO[0]) {
        return Err(FOREIGN.into());
    }
    let fits = |(of, at, _): Named, p: &Locked| {
        p.name.get_ref() == of && at.is_none_or(|at| p.version.get_ref() == at)
    };
    let pair = |p: &Locked| (p.name.get_ref().clone(), p.version.get_ref().clone());
    // Without a source it is the project's own: what its manifest asks is in `declared`.
    let dependents = lock.package.iter().filter_map(|p| {
        let source = p.source.as_deref()?;
        let mut list = p.dependencies.iter();
        let names_it = list.any(|text| fits(named(text.get_ref()), entry));
        let (of, at) = pair(p);
        names_it.then(|| (of, at, source == CRATES_IO[0]))
    });
    Ok(Around {
        locked: lock.package.iter().map(pair).collect(),
        dependents: dependents.collect(),
    })
}

/// The lines of the lock file `content` that take `dep` to `version`, when only its entry and
/// the strings that name it change. Lines are replaced, never moved.
pub(super) fn relock(
    dep: &Dependency,
    content: &str,
    version: &str,
    pin: Option<&str>,
) -> Result<Vec<Change>, String> {
    let lock = parsed(content)?;
    let name = dep.name.as_str();
    let old = dep.reference.version.as_deref().unwrap_or_default();
    let (at, entry) = only(&lock, name, old)?;
    if entry.source.as_deref() != Some(CRATES_IO[0]) {
        return Err(FOREIGN.into());
    }
    let checksum = entry.checksum.as_ref().ok_or("the entry has no checksum")?;
    let parse =
        |text: &str| semver::Version::parse(text).map_err(|_| format!("`{text}` is not a version"));
    let new = parse(version)?;
    if !new.cmp_precedence(&parse(old)?).is_gt() {
        return Err(format!("{version} is not newer than {old}"));
    }
    let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let pin = pin
        .filter(|pin| pin.len() == 64 && pin.bytes().all(hex))
        .ok_or("the new checksum is not 64 lowercase hexadecimal characters")?;
    for (index, other) in lock.package.iter().enumerate() {
        if index == at || other.name.get_ref() != name {
            continue;
        }
        let other = parse(other.version.get_ref())?;
        if range(&other) == range(&new) {
            return Err(format!(
                "`{name} {other}` is also locked, in the range of {new}"
            ));
        }
        // Packages of one name are sorted by version.
        if (index < at) != (other < new) {
            return Err(MOVED.into());
        }
    }

    let lines = Lines::new(content);
    let text: Vec<&str> = content.lines().collect();
    let mut changes = Vec::new();
    let mut change = |offset: usize, before: String, after: String| {
        let line = lines.at(offset);
        if text.get(line as usize - 1) != Some(&before.as_str()) {
            return Err(format!("line {line} is not in cargo's spelling"));
        }
        changes.push(Change {
            line,
            before,
            after,
        });
        Ok(())
    };
    let field = |key: &str, value: &str| format!("{key} = \"{value}\"");
    change(
        entry.version.span().start,
        field("version", old),
        field("version", version),
    )?;
    change(
        checksum.span().start,
        field("checksum", checksum.get_ref()),
        field("checksum", pin),
    )?;
    // How a `dependencies` list may name the entry other than by its name alone.
    let source = format!(" ({})", CRATES_IO[0]);
    let spellings = ["", &source].map(|source| {
        (
            format!("{name} {old}{source}"),
            format!("{name} {version}{source}"),
        )
    });
    for package in &lock.package {
        let mut list = Vec::new();
        let mut renamed = false;
        for dependency in &package.dependencies {
            let was = dependency.get_ref();
            let Some((_, now)) = spellings.iter().find(|(old, _)| old == was) else {
                list.push(named(was));
                continue;
            };
            let item = |text: &str| format!(" \"{text}\",");
            change(dependency.span().start, item(was), item(now))?;
            list.push(named(now));
            renamed = true;
        }
        // Sources are left as they are, and cargo does not order them as text.
        if renamed && !list.is_sorted_by_key(|&(name, version, _)| (name, version)) {
            return Err(MOVED.into());
        }
    }
    changes.sort_by_key(|change| change.line);
    Ok(changes)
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
    // `crates-io` is the name cargo gives crates.io itself.
    let registry = spec.get("registry");
    registry.is_some_and(|name| name.as_str() != Some("crates-io"))
        || ["git", "registry-index"]
            .iter()
            .any(|field| spec.get(field).is_some())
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
    /// By `[patch]` or `[replace]`, wherever to: a lock file may not follow the requirements.
    overrides: Vec<(PathBuf, String)>,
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
            self.overrides.push((dir.into(), name_of(key, spec)));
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

/// Whether a configuration takes crates.io elsewhere, overrides paths, or includes a file,
/// which taka does not read and which could.
pub(super) fn replaces_crates_io(content: &str) -> Result<bool, String> {
    let config: toml::Table = toml_document(content)?;
    let source = config.get("source").and_then(|s| s.get("crates-io"));
    let replaced = source.is_some_and(|s| s.get("replace-with").is_some());
    Ok(replaced || may_override(content))
}

fn package_name(content: &str) -> Option<String> {
    let manifest: toml::Table = toml_document(content).ok()?;
    let name = manifest.get("package")?.get("name")?;
    name.as_str().map(String::from)
}

/// The names of the packages a lock file has no source for, its workspace, and whether it
/// lists a patch it does not use.
fn members(content: &str) -> (BTreeSet<String>, bool) {
    let Ok(lock) = toml_document::<Lock>(content) else {
        return Default::default();
    };
    let own = lock.package.into_iter().filter(|p| p.source.is_none());
    let own = own.map(|p| p.name.into_inner()).collect();
    (own, lock.patch.contains_key("unused"))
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

/// A crafted manifest can declare one package many thousand times, or with a huge requirement,
/// and each declaration is copied into every entry of that name.
///
/// shortcut: at most 100 declarations of a name and 256 bytes of requirement. Raise them if a
/// real workspace has more.
fn declare(declared: &mut Result<Vec<Declared>, String>, path: &Path, requirement: &str) {
    match declared {
        Ok(_) if requirement.len() > 256 => {
            *declared = Err("a requirement is longer than 256 bytes".into())
        }
        Ok(all) if all.len() < 100 => all.push(Declared {
            path: path.into(),
            requirement: requirement.into(),
        }),
        Ok(_) => *declared = Err("too many declarations".into()),
        Err(_) => {}
    }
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
    // The directories of the manifests that could not be read.
    let mut unread = Vec::new();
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
                unread.push(dir.clone());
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
    // For each lock file, the names it locks from a path that was not scanned.
    let mut away = BTreeMap::new();
    for (dir, (index, (members, _))) in &locks {
        let under = elsewhere.outside.iter().filter(|(d, _)| d.starts_with(dir));
        let under = under.chain(configured.iter().filter(|(d, _)| dir.starts_with(d)));
        let mut outside: BTreeSet<String> = under.map(|(_, name)| name.clone()).collect();
        // No manifest here names it: it is not the project's code.
        outside.extend(members.difference(&packages).cloned());
        if !outside.is_empty() {
            let file = &mut files[*index];
            file.dependencies = lockfile(&file.path, &file.content, &outside);
        }
        away.insert(*index, outside);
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
    // For each lock file, the packages whose manifest's declarations are bound to it.
    let mut covered: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    // For each lock file and name, every declaration of the manifests it covers.
    let mut asked: BTreeMap<(usize, String), Result<Vec<Declared>, String>> = BTreeMap::new();
    // For each lock file, the names of those of its declarations that no entry answers.
    let mut unbound: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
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
            let (lock, (members, _)) = locks.get(above)?;
            let covers = above == dir || name.as_ref().is_some_and(|n| members.contains(n));
            covers.then_some(*lock)
        });
        if let Some(lock) = lock {
            covered.entry(lock).or_default().extend(name.clone());
        }
        let under_replaced = replaced.iter().any(|r| dir.starts_with(r));
        let patched = elsewhere.patched.iter();
        let patched = patched.filter(|(d, _)| dir.starts_with(d));
        let patched: BTreeSet<String> = patched.map(|(_, name)| crate_key(name)).collect();
        let mut left = Vec::new();
        for mut dep in declared {
            if patched.contains(&crate_key(&dep.name)) {
                dep.foreign = Some(FOREIGN.into());
            }
            if let (Some(lock), Some(at)) = (lock, &dep.location) {
                let all = asked.entry((lock, crate_key(&dep.name)));
                declare(all.or_insert_with(|| Ok(Vec::new())), &at.path, &dep.raw);
            }
            if let Some(lock) = lock {
                let lock_path = files[lock].path.clone();
                if let Ok(locked) = &mut files[lock].dependencies {
                    let found = locked_as(&dep, locked, &places[&lock]);
                    for &i in &found {
                        let entry = &mut locked[i];
                        entry.transitive = false;
                        if let Some(at) = entry.location.as_ref().filter(|l| l.path == lock_path) {
                            entry.locked = Some(LockEntry {
                                at: at.clone(),
                                declared: Ok(Vec::new()),
                            });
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
            if let Some(lock) = lock {
                unbound
                    .entry(lock)
                    .or_default()
                    .insert(crate_key(&dep.name));
            }
            left.push(dep);
        }
        // What a lock file that was not read covers is not read as lockless.
        if lock.is_none() && refused.iter().any(|r| dir.starts_with(r)) {
            lock_not_read(&mut left);
        }
        files[index].dependencies = Ok(left);
    }
    // The declarations of an entry are all known only when every manifest of the lock file's
    // packages was read and bound to it, and nothing overrides them.
    for (dir, (index, (members, unused))) in &locks {
        let bound = covered.get(index);
        // A scanned manifest of the same name as an outside package is not its manifest.
        let missing = members.iter().find(|member| {
            away[index].contains(*member) || !bound.is_some_and(|names| names.contains(*member))
        });
        let incomplete = if unread.iter().any(|u| u.starts_with(dir)) {
            Some("a manifest could not be read".into())
        } else if let Some(member) = missing {
            Some(format!(
                "the manifest of `{member}` was not read for this lock file"
            ))
        } else {
            unused.then(|| "the lock file has an unused patch".into())
        };
        let near = |d: &PathBuf| d.starts_with(dir) || dir.starts_with(d);
        let overrides = elsewhere.overrides.iter().filter(|(d, _)| near(d));
        let overrides: BTreeSet<String> = overrides.map(|(_, name)| crate_key(name)).collect();
        for dep in files[*index].dependencies.iter_mut().flatten() {
            let Some(entry) = &mut dep.locked else {
                continue;
            };
            let key = crate_key(&dep.name);
            let by_name = || {
                if overrides.contains(&key) {
                    return Some(format!("`{}` is patched or replaced", dep.name));
                }
                let missed = unbound.get(index).is_some_and(|names| names.contains(&key));
                missed.then(|| format!("a declaration of `{}` is bound to no entry", dep.name))
            };
            entry.declared = match incomplete.clone().or_else(by_name) {
                Some(why) => Err(why),
                None => asked
                    .get(&(*index, key.clone()))
                    .cloned()
                    .unwrap_or_else(|| Ok(Vec::new())),
            };
        }
    }
}
