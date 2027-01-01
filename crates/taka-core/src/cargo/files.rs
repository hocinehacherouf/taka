//! `Cargo.toml`, `Cargo.lock` and `.cargo/config.toml`, and how they speak for each other.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use globset::GlobSet;
use serde::Deserialize;
use toml::de::{DeTable, DeValue};
use toml::{Spanned, Value};

use super::{graph, requirement};
use crate::discovery::ignore_set;
use crate::ecosystem::{ByName, ExtractedFile, RequirementChange, by_name, lock_not_read};
use crate::model::{Declared, Dependency, EcosystemId, Location, LockEntry, PinSource, Reference};
use crate::parse::{Lines, inside, slashed, toml_document};

pub(super) const MANIFEST: &str = "Cargo.toml";
pub(super) const LOCK: &str = "Cargo.lock";
pub(super) const CRATES_IO: [&str; 2] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];
pub(super) const FOREIGN: &str = "not from crates.io";
const NO_LOCK: &str = "no lockfile: the version in use is not known";
const NOT_LOCKED: &str = "not in Cargo.lock";
const ON_PURPOSE: &str = "which holds the version on purpose; change it by hand";

pub(super) fn is_config(path: &Path) -> bool {
    path.parent().is_some_and(|p| p.ends_with(".cargo"))
        && path
            .file_name()
            .is_some_and(|n| n == "config.toml" || n == "config")
}

#[derive(Deserialize)]
pub(super) struct Lock {
    version: Option<i64>,
    #[serde(default)]
    pub(super) package: Vec<Locked>,
    #[serde(default)]
    patch: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
pub(super) struct Locked {
    pub(super) name: Spanned<String>,
    pub(super) version: Spanned<String>,
    pub(super) source: Option<String>,
    pub(super) checksum: Option<Spanned<String>>,
    #[serde(default)]
    pub(super) dependencies: Vec<Spanned<String>>,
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
pub(super) fn without_commit(source: &str) -> &str {
    source.split_once('#').map_or(source, |(url, _)| url)
}

/// What a `dependencies` string names: `name`, `name version` or `name version (source)`, as
/// short as is unambiguous. In the order cargo sorts a list.
pub(super) type Named<'a> = (&'a str, Option<&'a str>, Option<&'a str>);

pub(super) fn named(text: &str) -> Named<'_> {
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

pub(super) fn parsed(content: &str) -> Result<Lock, String> {
    let lock: Lock = toml_document(content)?;
    match lock.version {
        Some(3 | 4) => Ok(lock),
        Some(other) => Err(format!("lockfile version {other} is not read")),
        None => Err("a lockfile without `version` (1 or 2) is not read".into()),
    }
}

/// A `dependencies` string that does not name exactly one package: cargo writes none such.
pub(super) fn dangling(packages: &[Locked]) -> Option<&str> {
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

pub(super) type Table = BTreeMap<Spanned<String>, Value>;

#[derive(Deserialize)]
pub(super) struct Tables {
    #[serde(default)]
    pub(super) dependencies: Table,
    #[serde(default, rename = "dev-dependencies", alias = "dev_dependencies")]
    pub(super) dev: Table,
    #[serde(default, rename = "build-dependencies", alias = "build_dependencies")]
    pub(super) build: Table,
}

/// The rest of a manifest. `serde(flatten)` would lose the places `Spanned` gives.
#[derive(Deserialize)]
pub(super) struct Manifest {
    #[serde(default)]
    pub(super) target: BTreeMap<String, Tables>,
    pub(super) workspace: Option<Tables>,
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
    /// By `[patch]` or `[replace]`, wherever to: declarations of these names are foreign.
    patched: Vec<(PathBuf, String)>,
    /// The directory of each `[replace]` entry, and of each `[patch]` one that is in a
    /// configuration or of another source than crates.io: the graph check does not model them.
    overrides: Vec<PathBuf>,
    /// The directory of each manifest with a `[patch.crates-io]`: the graph check reads only that
    /// of the manifest beside the lock file.
    patches: Vec<PathBuf>,
    /// By a path that leaves the scanned root: a lock file has no source for these.
    outside: Vec<(PathBuf, String)>,
    /// By any path, wherever it leads: `check` sends none of these names anywhere.
    local: Vec<String>,
}

impl Elsewhere {
    /// Adds what `content`, a manifest or, if `config`, a configuration, says for the directory
    /// `dir`.
    fn read(&mut self, dir: &Path, content: &str, config: bool) {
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
        let patches = patches.flat_map(|(of, table)| {
            let modelled = of == "crates-io" && !config;
            entries(Some(table)).map(move |entry| (modelled, entry))
        });
        let replaced = entries(file.get("replace")).map(|entry| (false, entry));
        for (modelled, (key, spec)) in patches.chain(replaced) {
            if spec.get("path").is_some() {
                self.local.push(name_of(key, spec));
            }
            if leaves_root(dir, spec) {
                self.outside.push((dir.into(), name_of(key, spec)));
            }
            let all = if modelled {
                &mut self.patches
            } else {
                &mut self.overrides
            };
            all.push(dir.into());
            self.patched.push((dir.into(), name_of(key, spec)));
        }
    }
}

/// The names a manifest or configuration takes from a path, as `crate_key`s.
pub(super) fn from_path(content: &str) -> BTreeSet<String> {
    let mut elsewhere = Elsewhere::default();
    elsewhere.read(Path::new(""), content, false);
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

/// What `requirement`, which keeps `version` out, becomes.
fn renewed(requirement: &str, version: &semver::Version) -> Result<String, String> {
    let parsed = super::requirement(requirement)?;
    let [one] = &parsed.comparators[..] else {
        return Err(ON_PURPOSE.into());
    };
    // A pre-release may hold an `x`.
    let numbers = requirement.split(['-', '+']).next().unwrap_or_default();
    if one.op != semver::Op::Caret || numbers.contains(['*', 'x', 'X']) {
        return Err(ON_PURPOSE.into());
    }
    let full = !one.pre.is_empty() || !version.pre.is_empty();
    let parts = match (one.minor, one.patch) {
        _ if full => 3,
        (None, _) => 1,
        (_, None) => 2,
        _ => 3,
    };
    let numbers = [version.major, version.minor, version.patch];
    let numbers: Vec<String> = numbers[..parts].iter().map(u64::to_string).collect();
    let mut text = numbers.join(".");
    if !version.pre.is_empty() {
        text = format!("{text}-{}", version.pre);
    }
    let start = requirement.find(|c: char| c.is_ascii_digit());
    let start = &requirement[..start.unwrap_or_default()];
    let end = &requirement[requirement.trim_end().len()..];
    Ok(format!("{start}{text}{end}"))
}

/// The requirement of `spec`, with its place, if it declares the crate `name` from crates.io.
fn required<'a>(
    key: &str,
    spec: &'a Spanned<DeValue>,
    name: &str,
) -> Option<(&'a str, Range<usize>)> {
    let (mut package, mut version) = (key, spec);
    if let Some(table) = spec.get_ref().as_table() {
        let text = |field: &str| table.get(field).and_then(|value| value.get_ref().as_str());
        // `crates-io` is the name cargo gives crates.io itself.
        let registry = table.get("registry").is_some() && text("registry") != Some("crates-io");
        let elsewhere = ["workspace", "path", "git", "registry-index"];
        if registry || elsewhere.iter().any(|field| table.get(*field).is_some()) {
            return None;
        }
        package = text("package").unwrap_or(key);
        // Without a version it admits all.
        version = table.get("version")?;
    }
    let text = version.get_ref().as_str()?;
    (crate_key(package) == crate_key(name)).then(|| (text, version.span()))
}

/// The table under `key`, when there is one.
fn under<'a, 'i>(table: &'a DeTable<'i>, key: &str) -> Option<&'a DeTable<'i>> {
    table.get(key).and_then(|value| value.get_ref().as_table())
}

/// The lines of the manifest at `path` that change for `name` to go from `old` to `new`.
pub(super) fn requirements(
    path: &Path,
    content: &str,
    name: &str,
    old: &semver::Version,
    new: &semver::Version,
) -> Result<Vec<RequirementChange>, String> {
    let shown = path.display();
    let lines = Lines::new(content);
    let root = DeTable::parse(content).map_err(|error| format!("{shown}: {}", error.message()))?;
    let root = root.get_ref();
    let targets = under(root, "target").into_iter().flat_map(|t| t.values());
    let targets = targets.filter_map(|target| target.get_ref().as_table());
    let tables = targets.chain(under(root, "workspace")).chain([root]);
    let entries = tables.flat_map(|of| {
        let kinds = [
            "dependencies",
            "dev-dependencies",
            "dev_dependencies",
            "build-dependencies",
            "build_dependencies",
        ];
        let found = kinds.into_iter().filter_map(|kind| under(of, kind));
        found.flat_map(|entries| entries.iter())
    });
    // By line, then by place: what the quotes hold and its new text.
    let mut edits: BTreeMap<u32, BTreeMap<usize, (usize, String)>> = BTreeMap::new();
    for (key, spec) in entries {
        let Some((text, at)) = required(key.get_ref(), spec, name) else {
            continue;
        };
        let wanted = requirement(text).map_err(|_| {
            format!(
                "{shown} requires `{text}`, which does not parse; change that requirement first"
            )
        })?;
        if !wanted.matches(old) || wanted.matches(new) {
            continue;
        }
        let refused = |why| format!("{shown} requires `{text}`, {why}");
        let after = renewed(text, new).map_err(refused)?;
        let line = lines.at(at.start);
        let checked = requirement(&after).is_ok_and(|r| r.matches(new) && !r.matches(old));
        // Only a text written as it reads can be replaced in place.
        if !checked || content.get(at.clone()) != Some(format!("\"{text}\"").as_str()) {
            return Err(format!("{shown}:{line}: taka does not rewrite this text"));
        }
        let of_line = edits.entry(line).or_default();
        of_line.insert(at.start + 1, (at.end - 1, after));
    }
    if edits.is_empty() {
        return Ok(Vec::new());
    }
    let path = slashed(path).ok_or_else(|| format!("{shown}: the path is not UTF-8"))?;
    let changed = edits.into_iter().map(|(line, edits)| {
        let first = *edits.keys().next().unwrap_or(&0);
        let start = content[..first].rfind('\n').map_or(0, |at| at + 1);
        let before = content[start..].lines().next().unwrap_or_default();
        let mut after = before.to_string();
        // From the right, so that the places before stay.
        for (at, (end, text)) in edits.into_iter().rev() {
            after.replace_range(at - start..end - start, &text);
        }
        RequirementChange {
            path: path.clone(),
            line,
            before: before.into(),
            after,
        }
    });
    Ok(changed.collect())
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
    // Any key: `registry`, `directory` or `local-registry` move it as `replace-with` does.
    Ok(source.is_some() || may_override(content))
}

pub(super) fn package_name(content: &str) -> Option<String> {
    let manifest: toml::Table = toml_document(content).ok()?;
    let name = manifest.get("package")?.get("name")?;
    name.as_str().map(String::from)
}

/// Where `package.workspace` says the workspace of a manifest is.
fn workspace_of(content: &str) -> Option<String> {
    let manifest: toml::Table = toml_document(content).ok()?;
    let workspace = manifest.get("package")?.get("workspace")?;
    workspace.as_str().map(String::from)
}

/// What a workspace's `members` and `exclude` say.
pub(super) struct Listed {
    members: GlobSet,
    /// The members written without a pattern, as directories; None for one outside the root.
    ///
    /// shortcut: a member that only a pattern matches and `ignore.paths` hides is not seen.
    /// Check those too once discovery reports what it ignored.
    named: Vec<Option<PathBuf>>,
    excluded: BTreeSet<PathBuf>,
}

impl Listed {
    pub(super) fn read(dir: &Path, workspace: &Value) -> Self {
        let paths = |key: &str| -> Vec<String> {
            let all = workspace.get(key).and_then(Value::as_array);
            let all = all.into_iter().flatten().filter_map(Value::as_str);
            all.map(|p| p.trim_start_matches("./").trim_end_matches('/').into())
                .collect()
        };
        let excluded = paths("exclude");
        let members = paths("members");
        let named = members.iter().filter(|m| !m.contains(['*', '?', '[']));
        Self {
            named: named.map(|m| inside(dir, m)).collect(),
            // A pattern that does not compile is one cargo refuses too.
            members: ignore_set(&members, &mut Vec::new()),
            excluded: excluded.iter().filter_map(|p| inside(dir, p)).collect(),
        }
    }

    /// Whether the workspace at `root` takes the manifest of `dir` in by its path.
    fn has(&self, root: &Path, dir: &Path) -> bool {
        let under = dir.strip_prefix(root);
        under.is_ok_and(|under| self.members.is_match(under)) && !self.excludes(dir)
    }

    /// Whether cargo takes the package of `dir` in by what is listed: a member written without a
    /// pattern is one even under an excluded directory.
    pub(super) fn takes(&self, root: &Path, dir: &Path) -> bool {
        self.has(root, dir) || self.named.iter().flatten().any(|named| named == dir)
    }

    pub(super) fn excludes(&self, dir: &Path) -> bool {
        dir.ancestors().any(|dir| self.excluded.contains(dir))
    }

    /// Whether a member written without a pattern has no manifest among those of `read`.
    fn misses(&self, read: &BTreeSet<PathBuf>) -> bool {
        let mut named = self.named.iter();
        named.any(|dir| match dir {
            Some(dir) => !read.contains(dir) && !self.excludes(dir),
            None => true,
        })
    }
}

/// The names of the packages a lock file has no source for, its workspace, and whether it
/// lists a patch it does not use.
pub(super) fn members(content: &str) -> (BTreeSet<String>, bool) {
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

/// An entry at `at`, before what the manifests of its lock file say of it is known.
fn entry_at(at: &Location) -> LockEntry {
    LockEntry {
        at: at.clone(),
        declared: Ok(Vec::new()),
        manifests: Default::default(),
        rust: None,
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
    // The directories of the manifests that start a workspace, with what each lists.
    let mut roots = BTreeMap::new();
    let mut packages = BTreeSet::new();
    // The directories of all manifests.
    let mut manifest_dirs = BTreeSet::new();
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
            manifest_dirs.insert(dir.clone());
            elsewhere.read(&dir, &file.content, false);
            packages.extend(package_name(&file.content));
            let manifest = toml_document::<toml::Table>(&file.content);
            if let Some(workspace) = manifest.ok().and_then(|mut m| m.remove("workspace")) {
                roots.insert(dir.clone(), Listed::read(&dir, &workspace));
            }
            if file.dependencies.is_err() {
                unread.push(dir.clone());
                replaced.push(dir);
            }
        } else if is_config(&file.path) {
            // Its paths start beside `.cargo`.
            let dir = dir_of(&dir_of(&file.path));
            let before = elsewhere.outside.len();
            elsewhere.read(&dir, &file.content, true);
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
    // For each lock file, its manifests.
    let mut covering: BTreeMap<usize, Vec<PathBuf>> = BTreeMap::new();
    // For each lock file, the packages whose manifest's declarations are bound to it.
    let mut covered: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    // For each lock file and name, every declaration of the manifests it covers, those that are
    // foreign apart: they are another entry's.
    let mut asked: BTreeMap<(usize, String, bool), Result<Vec<Declared>, String>> = BTreeMap::new();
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
        let root = dir.ancestors().find(|above| roots.contains_key(*above));
        let within = |above: &&Path| root.is_none_or(|root| above.starts_with(root));
        let lock = dir.ancestors().take_while(within).find_map(|above| {
            let (lock, (members, _)) = locks.get(above)?;
            // One the lock file does not have yet counts: cargo would add it.
            let listed = roots
                .get(above)
                .is_some_and(|listed| listed.has(above, &dir));
            let covers =
                above == dir || listed || name.as_ref().is_some_and(|n| members.contains(n));
            covers.then_some(*lock)
        });
        if let Some(lock) = lock {
            covered.entry(lock).or_default().extend(name.clone());
            covering.entry(lock).or_default().push(file.path.clone());
        }
        let under_replaced = replaced.iter().any(|r| dir.starts_with(r));
        // A member may be outside the directory of its workspace, whose patches count for it too.
        let pointer = workspace_of(&file.content)
            .map(|at| inside(&dir, &at).filter(|at| manifest_dirs.contains(at)));
        // One that names a manifest taka did not read may patch any name.
        let unknown = pointer
            .as_ref()
            .is_some_and(|at| at.as_ref().is_none_or(|at| unread.contains(at)));
        let above = pointer.flatten();
        let patched = elsewhere.patched.iter();
        let patched = patched.filter(|(d, _)| {
            dir.starts_with(d) || above.as_ref().is_some_and(|at| at.starts_with(d))
        });
        let patched: BTreeSet<String> = patched.map(|(_, name)| crate_key(name)).collect();
        let mut left = Vec::new();
        for mut dep in declared {
            if unknown || patched.contains(&crate_key(&dep.name)) {
                dep.foreign = Some(FOREIGN.into());
            }
            if let (Some(lock), Some(at)) = (lock, &dep.location) {
                let all = asked.entry((lock, crate_key(&dep.name), dep.foreign.is_some()));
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
                            entry.locked = Some(entry_at(at));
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
        let added = bound.and_then(|names| names.difference(members).next());
        // One above or under: it may be the workspace's and patch it.
        let near = |d: &PathBuf| d.starts_with(dir) || dir.starts_with(d);
        // A member that was skipped, as by `ignore.paths`, is not read either.
        let skipped = roots
            .get(dir)
            .is_some_and(|listed| listed.misses(&manifest_dirs));
        let incomplete = if unread.iter().any(near) {
            Some("a manifest could not be read".into())
        } else if !manifest_dirs.contains(dir) {
            // That of a workspace without a package: no name in the lock file tells of it.
            Some(format!("{} was not read", dir.join(MANIFEST).display()))
        } else if let Some(member) = missing {
            Some(format!(
                "the manifest of `{member}` was not read for this lock file"
            ))
        } else if skipped {
            Some("a manifest could not be read".into())
        } else if let Some(added) = added {
            Some(format!("`{added}` is not in the lock file"))
        } else {
            unused.then(|| "the lock file has an unused patch".into())
        };
        // The lock keeps the source crates.io, but cargo reads the packages elsewhere.
        let mirrored = replaced.iter().any(|r| dir.starts_with(r));
        let incomplete =
            incomplete.or_else(|| mirrored.then(|| "a configuration may replace crates.io".into()));
        // Of any package.
        let mut patches = elsewhere.patches.iter().filter(|d| *d != dir);
        let patched = elsewhere.overrides.iter().any(near) || patches.any(near);
        let incomplete =
            incomplete.or_else(|| patched.then(|| "a package is patched or replaced".into()));
        let manifests: Arc<[PathBuf]> = covering.remove(index).unwrap_or_default().into();
        // Sorted, as `files` is.
        let texts = files
            .iter()
            .filter(|file| manifests.binary_search(&file.path).is_ok());
        let texts: Vec<_> = texts
            .map(|file| (file.path.as_path(), file.content.as_str()))
            .collect();
        let rust = graph::members(dir, &texts)
            .ok()
            .and_then(|members| members.rust);
        for dep in files[*index].dependencies.iter_mut().flatten() {
            // A crate no manifest declares still has an entry an update can be written to.
            if dep.transitive
                && dep.foreign.is_none()
                && let Some(at) = &dep.location
            {
                dep.locked = Some(entry_at(at));
            }
            let Some(entry) = &mut dep.locked else {
                continue;
            };
            let key = crate_key(&dep.name);
            entry.manifests = manifests.clone();
            entry.rust = rust.clone();
            let by_name = || {
                let missed = unbound.get(index).is_some_and(|names| names.contains(&key));
                missed.then(|| format!("a declaration of `{}` is bound to no entry", dep.name))
            };
            entry.declared = match incomplete.clone().or_else(by_name) {
                Some(why) => Err(why),
                // What is asked of its name is asked of other entries.
                None if dep.transitive => Ok(Vec::new()),
                None => asked
                    .get(&(*index, key.clone(), dep.foreign.is_some()))
                    .cloned()
                    .unwrap_or_else(|| Ok(Vec::new())),
            };
        }
    }
}
