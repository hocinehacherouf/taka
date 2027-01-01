//! Whether cargo would keep a `Cargo.lock` as it is, by the manifests and the index alone.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use toml::Value;

use super::files::{CRATES_IO, FOREIGN, Listed, MANIFEST, Manifest, Tables, without_commit};
use super::lock::{Entry, Id, Lock, version_of};
use super::{IndexLine, requirement};
use crate::ecosystem::LockChange;
use crate::engine::CANDIDATE_CAP;
use crate::parse::{inside, made_of, toml_document};
use crate::report::ReportError;
use crate::version::range;

/// What a package asks for: a member, or a version the index lists.
pub(super) struct Package {
    dependencies: Vec<Needs>,
    /// Each feature and what it turns on, with those that optional dependencies are.
    features: BTreeMap<String, Vec<String>>,
    links: Option<String>,
    /// None for a member.
    checksum: Option<String>,
}

struct Needs {
    /// What the features call it.
    key: String,
    krate: String,
    /// None for a path or a git package without a version: even a pre-release fits.
    wants: Option<semver::VersionReq>,
    dev: bool,
    optional: bool,
    default: bool,
    features: Vec<String>,
    origin: Origin,
}

/// Where a requirement is taken from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Origin {
    CratesIo,
    /// As the lock file writes it, without the commit: `git+URL?tag=v1`.
    Git(String),
    /// Another registry: the manifest gives a name, the lock file an address.
    Registry,
    Path,
}

impl Origin {
    fn is_of(&self, id: &Id) -> bool {
        let source = id.source.as_deref();
        match self {
            // Cargo writes the sparse source as the other.
            Origin::CratesIo => source == Some(CRATES_IO[0]),
            Origin::Git(url) => source.map(without_commit) == Some(url),
            Origin::Registry => id.elsewhere() && !source.is_some_and(|s| s.starts_with("git+")),
            Origin::Path => source.is_none(),
        }
    }
}

impl Needs {
    fn unmet(&self, by: &Id, why: &str) -> String {
        let wants = self.wants.as_ref().map(|w| format!(" {w}"));
        let (by, krate) = (by.label(), &self.krate);
        format!("{by} needs {krate}{}, {why}", wants.unwrap_or_default())
    }
}

impl Package {
    fn new(
        dependencies: Vec<Needs>,
        mut features: BTreeMap<String, Vec<String>>,
        links: Option<String>,
    ) -> Package {
        // An optional dependency that no `dep:` names is also a feature.
        let values = features.values().flatten();
        let explicit: BTreeSet<String> = values
            .filter_map(|value| value.strip_prefix("dep:").map(String::from))
            .collect();
        for Needs { key, .. } in dependencies.iter().filter(|d| d.optional) {
            if !explicit.contains(key) && !features.contains_key(key) {
                features.insert(key.clone(), vec![format!("dep:{key}")]);
            }
        }
        Package {
            dependencies,
            features,
            links,
            checksum: None,
        }
    }

    /// Whether cargo takes an index line with these features: it skips one that is not valid.
    /// The development dependencies count.
    fn valid(&self) -> Result<(), String> {
        let every: BTreeSet<&str> = self.dependencies.iter().map(|d| d.key.as_str()).collect();
        let optional = self.dependencies.iter().filter(|d| d.optional);
        let optional: BTreeSet<&str> = optional.map(|d| d.key.as_str()).collect();
        if let Some(key) = every.iter().find(|key| !made_of(key, "-_")) {
            return Err(format!("`{key}` is not the name of a dependency"));
        }
        let mut named = BTreeSet::new();
        for (feature, values) in &self.features {
            // Cargo allows more letters than these.
            if !made_of(feature, "-_+.") || feature.starts_with(['-', '+', '.']) {
                return Err(format!("taka does not read the feature name `{feature}`"));
            }
            for value in values {
                let valid = if let Some((key, of)) = value.split_once('/') {
                    let weak = key.strip_suffix('?');
                    let key = weak.unwrap_or(key);
                    named.insert(key);
                    let among = if weak.is_some() { &optional } else { &every };
                    among.contains(key) && !of.contains('/')
                } else if let Some(key) = value.strip_prefix("dep:") {
                    named.insert(key);
                    optional.contains(key)
                } else {
                    // One that names itself is refused only when asked for, but serves nothing.
                    value != feature && self.features.contains_key(value)
                };
                if !valid {
                    return Err(format!("its feature `{feature}` cannot turn on `{value}`"));
                }
            }
        }
        match optional.difference(&named).next() {
            Some(key) => Err(format!("no feature turns on its dependency `{key}`")),
            None => Ok(()),
        }
    }

    /// The first of the features `asked` that it does not have, `default` apart.
    fn lacks<'a>(&self, asked: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
        let mut asked = asked.into_iter();
        asked.find(|name| *name != "default" && !self.features.contains_key(*name))
    }

    /// The dependencies in use when `asked` is, each with the features asked of it by name.
    fn used<'a>(
        &'a self,
        asked: &Asked<'a>,
    ) -> Result<Vec<(&'a Needs, BTreeSet<&'a str>)>, String> {
        let optional = self.dependencies.iter().filter(|d| d.optional);
        let optional: BTreeSet<&str> = optional.map(|d| d.key.as_str()).collect();
        let default = self.features.contains_key("default").then_some("default");
        let mut next: Vec<&str> = asked.iter().filter_map(|name| name.or(default)).collect();
        let mut on = BTreeSet::new();
        let mut used: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        while let Some(feature) = next.pop() {
            if !on.insert(feature) {
                continue;
            }
            let values = self.features.get(feature);
            for value in values.ok_or_else(|| format!("has no feature `{feature}`"))? {
                if let Some((key, feature)) = value.split_once('/') {
                    // `d?/f` does not turn on the feature `d`, but cargo locks the dependency too.
                    let weak = key.strip_suffix('?');
                    let key = weak.unwrap_or(key);
                    if weak.is_none() && optional.contains(key) && self.features.contains_key(key) {
                        next.push(key);
                    }
                    used.entry(key).or_default().insert(feature);
                } else if let Some(key) = value.strip_prefix("dep:") {
                    used.entry(key).or_default();
                } else {
                    next.push(value);
                }
            }
        }
        let dependencies = self.dependencies.iter().filter_map(|dependency| {
            let asked = used.get(dependency.key.as_str());
            if dependency.optional && asked.is_none() {
                return None;
            }
            let own = dependency.features.iter().map(String::as_str);
            Some((
                dependency,
                own.chain(asked.into_iter().flatten().copied()).collect(),
            ))
        });
        Ok(dependencies.collect())
    }
}

pub(super) struct Members {
    pub packages: BTreeMap<(String, semver::Version), Arc<Package>>,
    /// The lowest rust-version a member declares.
    pub rust: Option<semver::Version>,
    /// What `[patch.crates-io]` of the root manifest puts in the place of each name, or why taka
    /// does not read its patches: the members and their Rust are known all the same.
    pub patches: Result<BTreeMap<String, Vec<Origin>>, String>,
}

/// What [`Tables`] and [`Manifest`] leave out of a manifest.
#[derive(Deserialize)]
struct Rest {
    package: Option<About>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    workspace: Option<Workspace>,
    #[serde(default)]
    patch: BTreeMap<String, BTreeMap<String, Value>>,
}

#[derive(Default, Deserialize)]
struct Workspace {
    #[serde(default)]
    package: About,
}

#[derive(Default, Deserialize)]
struct About {
    name: Option<String>,
    version: Option<Value>,
    #[serde(rename = "rust-version")]
    rust: Option<Value>,
    links: Option<String>,
}

#[derive(Default, Deserialize)]
struct Spec {
    version: Option<String>,
    package: Option<String>,
    path: Option<String>,
    git: Option<String>,
    branch: Option<String>,
    tag: Option<String>,
    rev: Option<String>,
    registry: Option<String>,
    #[serde(rename = "registry-index")]
    registry_index: Option<String>,
    #[serde(default)]
    optional: bool,
    #[serde(default)]
    features: Vec<String>,
    #[serde(rename = "default-features", alias = "default_features")]
    default: Option<bool>,
}

impl Spec {
    fn origin(&self) -> Result<Origin, String> {
        if self.path.is_some() {
            return Ok(Origin::Path);
        }
        if let Some(url) = &self.git {
            let kinds = [
                ("branch", &self.branch),
                ("tag", &self.tag),
                ("rev", &self.rev),
            ];
            let mut given = kinds
                .iter()
                .filter_map(|(kind, name)| Some(format!("?{kind}={}", name.as_ref()?)));
            let reference = given.next().unwrap_or_default();
            if given.next().is_some() {
                return Err("it has more than one of `branch`, `tag` and `rev`".into());
            }
            return Ok(Origin::Git(format!("git+{url}{reference}")));
        }
        // `crates-io` is the name cargo gives crates.io itself.
        let named = self.registry.as_ref().is_some_and(|r| r != "crates-io");
        Ok(if named || self.registry_index.is_some() {
            Origin::Registry
        } else {
            Origin::CratesIo
        })
    }
}

fn spec(value: &Value) -> Result<Spec, String> {
    if let Some(version) = value.as_str() {
        return Ok(Spec {
            version: Some(version.into()),
            ..Spec::default()
        });
    }
    let spec = value.clone().try_into();
    spec.map_err(|e: toml::de::Error| e.message().to_string())
}

fn inherits(value: &Value) -> bool {
    value.get("workspace").is_some()
}

/// The dependency `key` of a package, with what it takes from `base`, that of its workspace.
fn needs(key: &str, value: &Value, dev: bool, base: Option<&Spec>) -> Result<Needs, String> {
    let own = spec(value)?;
    // Beside `workspace = true`, cargo ignores these.
    let named = base.unwrap_or(&own);
    let version = named.version.as_ref();
    let origin = named.origin()?;
    let wants = match version {
        None if matches!(origin, Origin::Path | Origin::Git(_)) => None,
        version => Some(requirement(version.map_or("*", String::as_str))?),
    };
    let krate = named.package.as_ref();
    // A package cannot turn off what its workspace leaves on.
    let default = if own.default == Some(true) {
        own.default
    } else {
        named.default
    };
    let shared = base.iter().flat_map(|base| &base.features);
    Ok(Needs {
        key: key.into(),
        krate: krate.map_or(key, String::as_str).into(),
        wants,
        dev,
        optional: own.optional,
        default: default.unwrap_or(true),
        features: shared.chain(&own.features).cloned().collect(),
        origin,
    })
}

/// A `rust-version`: `1` and `1.70` are allowed.
pub(super) fn rust_version(text: &str) -> Result<semver::Version, String> {
    let mut text = text.to_string();
    while text.matches('.').count() < 2 {
        text.push_str(".0");
    }
    version_of(&text)
}

/// `[patch.crates-io]`, by the name of the package.
fn patches(
    tables: BTreeMap<String, BTreeMap<String, Value>>,
) -> Result<BTreeMap<String, Vec<Origin>>, String> {
    let mut patches: BTreeMap<String, Vec<Origin>> = BTreeMap::new();
    for (of, table) in tables {
        if of != "crates-io" {
            return Err(format!("taka does not read `[patch.\"{of}\"]`"));
        }
        for (key, value) in table {
            let of_key = |why: String| format!("the patch of `{key}`: {why}");
            let spec = spec(&value).map_err(of_key)?;
            let origin = spec.origin().map_err(of_key)?;
            if !matches!(origin, Origin::Git(_) | Origin::Path) {
                return Err(of_key("it is neither from git nor from a path".into()));
            }
            let name = spec.package.unwrap_or(key);
            patches.entry(name).or_default().push(origin);
        }
    }
    Ok(patches)
}

/// The packages cargo takes as members of the workspace at `root`, the directory of the lock
/// file, among the manifests it covers.
pub(super) fn members(root: &Path, manifests: &[(&Path, &str)]) -> Result<Members, String> {
    let top = root.join(MANIFEST);
    let first = manifests.iter().find(|(path, _)| *path == top);
    let (_, first) = first.ok_or_else(|| format!("{} was not read", top.display()))?;
    let shared = toml_document::<Manifest>(first)?.workspace;
    let shared = shared.map(|tables| tables.dependencies).unwrap_or_default();
    let shared: BTreeMap<&str, _> = shared
        .iter()
        .map(|(key, value)| (key.get_ref().as_str(), spec(value)))
        .collect();
    let Rest {
        workspace, patch, ..
    } = toml_document(first)?;
    let workspace = workspace.unwrap_or_default();
    let patches = patches(patch);
    let listed = toml_document::<toml::Table>(first)?;
    let listed = listed.get("workspace").map(|w| Listed::read(root, w));

    let dirs = manifests.iter().filter_map(|&(path, content)| {
        let dir = path.parent()?;
        Some((dir.to_path_buf(), (path, content)))
    });
    let mut unread: BTreeMap<PathBuf, _> = dirs.collect();
    let named = |dir: &PathBuf| listed.as_ref().is_some_and(|l| l.takes(root, dir));
    let mut next: Vec<PathBuf> = unread.keys().filter(|dir| named(dir)).cloned().collect();
    next.push(root.into());

    let mut packages = BTreeMap::new();
    let mut names = BTreeSet::new();
    let mut rust: Option<semver::Version> = None;
    // shortcut: at most 4 MiB taken from `[workspace.dependencies]`, which a crafted manifest
    // can take thousands of times. Raise it if a real workspace has more.
    let mut left = 4 * 1024 * 1024_usize;
    while let Some(dir) = next.pop() {
        let Some((path, content)) = unread.remove(&dir) else {
            continue;
        };
        let of = |why: String| format!("{}: {why}", path.display());
        let rest: Rest = toml_document(content).map_err(of)?;
        let Some(about) = rest.package else {
            continue;
        };
        let text = |own: Option<Value>, shared: &Option<Value>| {
            let value = own.map(|own| {
                if inherits(&own) {
                    shared.clone()
                } else {
                    Some(own)
                }
            });
            let text = |value: Option<Value>| {
                let short = value?
                    .as_str()
                    .filter(|text| text.len() <= 256)?
                    .to_string();
                Some(short)
            };
            let not_text = || of("a version is not a text of at most 256 bytes".into());
            value
                .map(|value| text(value).ok_or_else(not_text))
                .transpose()
        };
        let version = text(about.version, &workspace.package.version)?;
        let version = version_of(version.as_deref().unwrap_or("0.0.0")).map_err(of)?;
        if let Some(least) = text(about.rust, &workspace.package.rust)? {
            let least = rust_version(&least).map_err(of)?;
            rust = Some(rust.map_or(least.clone(), |rust| rust.min(least)));
        }

        let own: Tables = toml_document(content).map_err(of)?;
        let targets = toml_document::<Manifest>(content).map_err(of)?.target;
        let mut dependencies = Vec::new();
        for tables in [own].into_iter().chain(targets.into_values()) {
            let of_kind = [
                (tables.dependencies, false),
                (tables.build, false),
                (tables.dev, true),
            ];
            for (table, dev) in of_kind {
                for (key, value) in table {
                    let key = key.get_ref();
                    let of_key = |why: String| of(format!("`{key}`: {why}"));
                    let mut base = None;
                    if inherits(&value) {
                        let undeclared = || of_key("the workspace does not declare it".into());
                        let found = shared.get(key.as_str()).ok_or_else(undeclared)?;
                        let found = found.as_ref().map_err(|why| of_key(why.clone()))?;
                        let texts = found.features.iter();
                        let texts = texts.chain(&found.version).chain(&found.package);
                        let texts = texts.chain(&found.path).chain(&found.git);
                        let texts = texts.chain(&found.branch).chain(&found.tag);
                        let texts = texts.chain(&found.rev);
                        let rest = left.checked_sub(texts.map(|text| text.len() + 1).sum());
                        left = rest.ok_or("the workspace gives its members too much")?;
                        base = Some(found);
                    }
                    let (from, path) = match base {
                        Some(base) => (root, base.path.as_deref()),
                        None => (dir.as_path(), value.get("path").and_then(Value::as_str)),
                    };
                    let taken = path.and_then(|path| inside(from, path));
                    // What a member takes from a path in the workspace is one too.
                    next.extend(taken.filter(|dir| {
                        let listed = listed.as_ref();
                        dir.starts_with(root) && listed.is_some_and(|l| !l.excludes(dir))
                    }));
                    dependencies.push(needs(key, &value, dev, base).map_err(of_key)?);
                }
            }
        }
        let name = about
            .name
            .ok_or_else(|| of("the package has no name".into()))?;
        // Whatever their versions: cargo refuses the workspace.
        if !names.insert(name.clone()) {
            return Err(format!("two manifests are of {name}"));
        }
        let package = Package::new(dependencies, rest.features, about.links);
        packages.insert((name, version), Arc::new(package));
    }
    Ok(Members {
        packages,
        rust,
        patches,
    })
}

/// Without the development dependencies.
pub(super) fn listed(line: &IndexLine) -> Result<Package, String> {
    if line.v.is_some_and(|v| v > 2) {
        return Err("it is in a newer index format".into());
    }
    let all = line.deps.as_ref();
    let all = all.ok_or("the index does not list its dependencies")?;
    let dependencies = all.iter().map(|dep| {
        let krate = dep.package.as_ref().unwrap_or(&dep.name);
        if dep.registry.is_some() {
            return Err(format!("it requires {krate}, {FOREIGN}"));
        }
        let wants = requirement(&dep.req).map_err(|why| format!("it requires {krate} {why}"))?;
        Ok(Needs {
            key: dep.name.clone(),
            krate: krate.clone(),
            wants: Some(wants),
            dev: dep.kind.as_deref() == Some("dev"),
            optional: dep.optional,
            default: dep.default_features.unwrap_or(true),
            features: dep.features.clone(),
            origin: Origin::CratesIo,
        })
    });
    let dependencies = dependencies.collect::<Result<_, _>>()?;
    let mut features = line.features.clone();
    for (name, on) in line.features2.iter().flatten() {
        let all = features.entry(name.clone()).or_default();
        all.extend_from_slice(on);
    }
    let mut package = Package::new(dependencies, features, line.links.clone());
    // shortcut: at most 2,500 features, as each one asked for starts the package again. web-sys
    // has 1,727. Raise it if a real crate has more.
    if package.features.len() > 2500 {
        return Err("it has more than 2,500 features".into());
    }
    package.valid()?;
    package.dependencies.retain(|d| !d.dev);
    package.checksum = Some(line.cksum.clone());
    Ok(package)
}

/// What taka knows of a lock file.
#[derive(Clone)]
pub(super) struct Known {
    /// The members, every entry from crates.io, P at its new version, and what the search brings in.
    pub packages: BTreeMap<Id, Arc<Package>>,
    pub patches: BTreeMap<String, Vec<Origin>>,
}

impl Known {
    /// Not from crates.io, and no manifest says what it needs.
    fn fixed(&self, id: &Id) -> bool {
        !id.listed() && !self.packages.contains_key(id)
    }

    /// The fixed packages of `lock` and all they reach: what they need of it is not known, so it
    /// stays as it is.
    fn cone<'a>(&self, lock: &'a Lock) -> BTreeSet<&'a Id> {
        lock.reach(lock.packages.keys().filter(|id| self.fixed(id)))
    }

    fn links(&self, id: &Id) -> Option<&str> {
        self.packages.get(id)?.links.as_deref()
    }

    fn package(&self, id: &Id) -> Result<&Package, String> {
        let found = self.packages.get(id).map(Arc::as_ref);
        found.ok_or_else(|| format!("nothing says what {} needs", id.label()))
    }

    fn fits(&self, needs: &Needs, id: &Id) -> bool {
        let patched = || {
            let patches = self.patches.get(&id.name).into_iter().flatten();
            needs.origin == Origin::CratesIo && patches.into_iter().any(|patch| patch.is_of(id))
        };
        id.name == needs.krate
            && needs.wants.as_ref().is_none_or(|w| w.matches(&id.version))
            && (needs.origin.is_of(id) || patched())
    }

    /// Those of `among` that fit, in their order, all from one source.
    fn fitting<'a>(
        &self,
        needs: &Needs,
        among: impl IntoIterator<Item = &'a Id>,
    ) -> Result<Vec<&'a Id>, String> {
        let among = among.into_iter();
        let fit: Vec<&Id> = among.filter(|id| self.fits(needs, id)).collect();
        if fit.windows(2).any(|pair| pair[0].source != pair[1].source) {
            return Err(format!(
                "{} is locked from two sources that fit",
                needs.krate
            ));
        }
        Ok(fit)
    }
}

/// The features asked of a package; None for the default ones, which it may not have.
type Asked<'a> = BTreeSet<Option<&'a str>>;

/// What cargo finds of a package from the members.
#[derive(Default)]
pub(super) struct Found<'a> {
    asked: Asked<'a>,
    /// The packages it takes, each with the dependencies it is taken for.
    takes: BTreeMap<&'a Id, Vec<&'a Needs>>,
}

/// A package, a dependency that nothing in its entry fits, and the features asked of it.
type Unmet<'a> = (&'a Id, &'a Needs, BTreeSet<&'a str>);

/// What cargo finds, first in first out from the members, and the first dependency not met. A
/// fixed package is not opened.
fn walk<'a>(
    lock: &'a Lock,
    known: &'a Known,
) -> Result<(BTreeMap<&'a Id, Found<'a>>, Option<Unmet<'a>>), String> {
    let mut found: BTreeMap<&Id, Found> = BTreeMap::new();
    let mut unmet = None;
    // The members, with every feature.
    let own = lock.packages.keys().filter(|id| id.source.is_none());
    for id in own.filter(|id| !known.fixed(id)) {
        let features = known.package(id)?.features.keys();
        let asked = features.map(|name| Some(name.as_str())).collect();
        let takes = BTreeMap::new();
        found.insert(id, Found { asked, takes });
    }
    let mut next: VecDeque<&Id> = found.keys().copied().collect();
    while let Some(id) = next.pop_front() {
        if known.fixed(id) {
            continue;
        }
        let entry = lock.packages.get(id).ok_or("an entry is not locked")?;
        let asked = &found.entry(id).or_default().asked;
        let used = known.package(id)?.used(asked);
        let mut takes: BTreeMap<&Id, Vec<&Needs>> = BTreeMap::new();
        for (needs, features) in used.map_err(|why| format!("{} {why}", id.label()))? {
            // The first is the lowest, which is the one cargo takes.
            let fit = known.fitting(needs, &entry.dependencies)?;
            let Some(&to) = fit.first() else {
                unmet.get_or_insert((id, needs, features));
                continue;
            };
            takes.entry(to).or_default().push(needs);
            let new = !found.contains_key(to);
            let asked = &mut found.entry(to).or_default().asked;
            let before = asked.len();
            asked.extend(features.into_iter().map(Some));
            asked.extend(needs.default.then_some(None));
            if new || asked.len() > before {
                next.push_back(to);
            }
        }
        found.entry(id).or_default().takes = takes;
    }
    Ok((found, unmet))
}

/// What the walk finds, when `lock` is one that cargo would keep as far as taka can tell.
pub(super) fn check<'a>(
    lock: &'a Lock,
    known: &'a Known,
) -> Result<BTreeMap<&'a Id, Found<'a>>, String> {
    let mut own = known.packages.keys().filter(|id| id.source.is_none());
    if let Some(id) = own.find(|id| !lock.packages.contains_key(id)) {
        return Err(format!("{} is not locked", id.label()));
    }
    for (id, entry) in &lock.packages {
        if !known.fixed(id) && entry.checksum != known.package(id)?.checksum {
            let id = id.label();
            return Err(format!("the checksum of {id} is not that of the index"));
        }
    }
    for (name, origins) in &known.patches {
        let locked = |origin: &Origin| {
            let mut ids = lock.packages.keys();
            ids.any(|id| id.name == *name && origin.is_of(id))
        };
        if !origins.iter().all(locked) {
            return Err(format!("no package is locked for the patch of {name}"));
        }
        // A path is locked without its address: two local packages of one name look the same.
        let paths = origins
            .iter()
            .filter(|origin| **origin == Origin::Path)
            .count();
        let local = lock.packages.keys();
        let local = local.filter(|id| id.name == *name && id.source.is_none());
        if paths > 0 && local.count() > paths {
            return Err(format!(
                "{name} is patched by a path, and another local package has its name"
            ));
        }
    }
    let (found, unmet) = walk(lock, known)?;
    if let Some((id, needs, _)) = unmet {
        return Err(needs.unmet(id, "which its entry does not name"));
    }
    let cone = known.cone(lock);
    let takes = |id: &Id, to: &Id| found.get(id).and_then(|of| of.takes.get(to));
    for (id, entry) in &lock.packages {
        if known.fixed(id) || !(found.contains_key(id) || cone.contains(id)) {
            continue;
        }
        let mut other = entry
            .dependencies
            .iter()
            .filter(|to| takes(id, to).is_none());
        // In the cone, a fixed package may ask for the feature that takes it.
        let needs = &known.package(id)?.dependencies;
        let may = |to: &Id| cone.contains(id) && needs.iter().any(|needs| known.fits(needs, to));
        if let Some(other) = other.find(|to| !may(to)) {
            let (id, other) = (id.label(), other.label());
            return Err(format!(
                "the dependencies of {id} are not those locked: it does not use {other}"
            ));
        }
    }
    let mut needless = lock.packages.keys().filter(|id| !found.contains_key(id));
    if let Some(id) = needless.find(|id| !cone.contains(id)) {
        return Err(format!("nothing needs {}", id.label()));
    }

    let (mut links, mut ranges) = (BTreeMap::new(), BTreeMap::new());
    for id in lock.packages.keys() {
        if let Some(library) = known.links(id)
            && let Some(other) = links.insert(library, id)
        {
            let (one, two) = (other.label(), id.label());
            return Err(format!("{one} and {two} both link `{library}`"));
        }
        if let Some(source) = id.source.as_deref().map(without_commit)
            && let Some(other) = ranges.insert((&id.name, range(&id.version), source), id)
        {
            let (one, two) = (other.label(), id.label());
            return Err(format!("{one} and {two} are in one range"));
        }
    }

    // Take away what nothing left takes, but for development: a cycle stays. Of an edge that the
    // walk does not explain, only the lock file tells.
    let taken = |id: &'a Id| {
        let named = lock.packages.get(id).into_iter();
        let named = named.flat_map(|entry| &entry.dependencies);
        named.filter(move |to| takes(id, to).is_none_or(|by| by.iter().any(|d| !d.dev)))
    };
    let mut takers: BTreeMap<&Id, usize> = lock.packages.keys().map(|id| (id, 0)).collect();
    for to in lock.packages.keys().flat_map(taken) {
        *takers.entry(to).or_default() += 1;
    }
    let free = takers.iter().filter(|(_, count)| **count == 0);
    let mut free: Vec<&Id> = free.map(|(id, _)| *id).collect();
    while let Some(id) = free.pop() {
        takers.remove(id);
        for to in taken(id) {
            if let Some(count) = takers.get_mut(to) {
                *count -= 1;
                if *count == 0 {
                    free.push(to);
                }
            }
        }
    }
    if let Some(id) = takers.keys().next() {
        return Err(format!("{} is in a cycle, or needed by one", id.label()));
    }
    Ok(found)
}

/// Whether the fixed packages, and all they reach, are left as they were. Each side is a lock
/// file and what [`check`] finds of it.
fn relative(
    (was, before): (&Lock, &BTreeMap<&Id, Found>),
    (is, after): (&Lock, &BTreeMap<&Id, Found>),
    known: &Known,
) -> Result<(), String> {
    let cone = known.cone(was);
    if cone.is_empty() {
        return Ok(());
    }
    let reached = is.reach(after.keys().copied());
    for id in cone {
        let (label, old, new) = (id.label(), before.get(id), after.get(id));
        if known.fixed(id) {
            if !reached.contains(id) {
                return Err(format!("{label} would go"));
            }
            if old.map(|of| &of.asked) != new.map(|of| &of.asked) {
                return Err(format!("other features are asked of {label}"));
            }
        }
        if was.packages.get(id) != is.packages.get(id) {
            return Err(format!(
                "{label} would change, and a package {FOREIGN} may need it"
            ));
        }
        let mut explained = old.into_iter().flat_map(|of| of.takes.keys());
        let lost = explained.find(|to| !new.is_some_and(|of| of.takes.contains_key(*to)));
        if let Some(to) = lost {
            let to = to.label();
            return Err(format!("nothing shows any more that {label} needs {to}"));
        }
    }
    let linked: BTreeSet<&str> = was
        .packages
        .keys()
        .filter_map(|id| known.links(id))
        .collect();
    for id in is.packages.keys() {
        if let Some(library) = known.links(id).filter(|library| !linked.contains(library)) {
            let id = id.label();
            return Err(format!(
                "{id} links `{library}`, which a package {FOREIGN} may link too"
            ));
        }
    }
    Ok(())
}

/// Why the search gives nothing.
#[derive(Debug)]
pub(super) struct Stop {
    pub why: String,
    /// The source that did not answer.
    pub failed: Option<ReportError>,
}

/// Why the second must not enter, in place of the first if it moves one: `is wait (cooldown)`.
type KeptOut<'a> = dyn Fn(Option<&Id>, &Id) -> Result<Option<String>, Stop> + 'a;

/// What the search asks for beyond the lock file.
pub(super) struct Offers<'a> {
    /// The versions of a crate that cargo could lock, newest first.
    pub versions: &'a dyn Fn(&str) -> Result<Vec<semver::Version>, Stop>,
    /// One of them. `Err`: taka cannot read it, the next one is tried.
    pub package: &'a dyn Fn(&Id) -> Result<Arc<Package>, String>,
    pub kept_out: &'a KeptOut<'a>,
    /// Why the project's Rust is too old for one, if so. Asked first: it takes no request, so such
    /// a version does not count among those judged.
    pub too_new: &'a dyn Fn(&Id) -> Option<String>,
}

/// The most versions that enter a lock file beside the one updated.
///
/// shortcut: 20 is enough for 95% of 3,881 real updates. Raise it if a real project needs more.
const MAX_ENTERING: usize = 20;

/// A version that enters, and the entry it replaces.
struct Enters {
    from: Option<Id>,
    to: Id,
    package: Arc<Package>,
}

struct Search<'a> {
    /// As it was before the update.
    lock: &'a Lock,
    known: &'a Known,
    old: &'a Id,
    /// Whether `old` leaves its range: it may then stay, as it is.
    apart: bool,
    /// [`Known::cone`]: nothing of it changes.
    cone: BTreeSet<&'a Id>,
    offers: &'a Offers<'a>,
    entered: usize,
    /// How many versions were judged for the dependency at hand.
    judged: usize,
}

impl Search<'_> {
    fn stop(&self, why: String) -> Stop {
        Stop { why, failed: None }
    }

    fn versions(&self, name: &str) -> Result<impl Iterator<Item = Id> + use<>, Stop> {
        let (name, versions) = (name.to_string(), (self.offers.versions)(name)?);
        Ok(versions.into_iter().map(move |version| Id {
            name: name.clone(),
            version,
            source: Some(CRATES_IO[0].into()),
        }))
    }

    /// Why `id` must not enter, if so. `beside` others would enter with it.
    fn judge(&mut self, from: Option<&Id>, id: &Id, beside: usize) -> Result<Option<String>, Stop> {
        if self.entered + beside >= MAX_ENTERING {
            return Err(self.stop(format!(
                "more than {MAX_ENTERING} other packages would have to move or be added"
            )));
        }
        if let Some(why) = (self.offers.too_new)(id) {
            return Ok(Some(why));
        }
        self.judged += 1;
        (self.offers.kept_out)(from, id)
    }

    /// The newest version that meets `unmet` and may enter, and those that have to with it.
    fn meet(
        &mut self,
        lock: &Lock,
        found: &BTreeMap<&Id, Found>,
        unmet: &Unmet,
    ) -> Result<Vec<Enters>, Stop> {
        let (by, needs, _) = unmet;
        // The name of what is not on crates.io is not sent there.
        if needs.origin != Origin::CratesIo || self.known.patches.contains_key(&needs.krate) {
            let why = format!("which no package locked fits, and it is patched or {FOREIGN}");
            return Err(self.stop(needs.unmet(by, &why)));
        }
        self.judged = 0;
        let mut newest = None;
        let known = self.known;
        for id in self
            .versions(&needs.krate)?
            .filter(|id| known.fits(needs, id))
        {
            if self.judged == CANDIDATE_CAP {
                break;
            }
            match self.enter(lock, found, unmet, &id)? {
                Ok(enters) => return Ok(enters),
                Err(why) => newest.get_or_insert(format!("{} {why}", id.label())),
            };
        }
        let why = newest.map_or("which no version fits".into(), |why| {
            format!("and none of the versions that fit can enter: {why}")
        });
        Err(self.stop(needs.unmet(by, &why)))
    }

    /// What enters with `new`, or why it cannot. Judged last: only what could enter.
    fn enter(
        &mut self,
        lock: &Lock,
        found: &BTreeMap<&Id, Found>,
        (_, _, asked): &Unmet,
        new: &Id,
    ) -> Result<Result<Vec<Enters>, String>, Stop> {
        let old = self.old;
        if self.apart && new.name == old.name && range(&new.version) == range(&old.version) {
            return Ok(Err(format!(
                "is in the range of the {} this update replaces",
                old.label()
            )));
        }
        // P, or one that this search moved: no longer locked, or it would do.
        if self.lock.packages.contains_key(new) {
            return Ok(Err("is the version this update replaces".into()));
        }
        let in_range = |id: &&Id| id.name == new.name && range(&id.version) == range(&new.version);
        let in_range = || lock.packages.keys().filter(in_range);
        if let Some(other) = in_range().find(|id| !id.listed()) {
            let other = other.label();
            return Ok(Err(format!("is in the range of {other}, {FOREIGN}")));
        }
        let from = in_range().next();
        if let Some(from) = from {
            if self.cone.contains(from) {
                let from = from.label();
                return Ok(Err(format!(
                    "would replace {from}, which a package {FOREIGN} may need"
                )));
            }
            // P, or one that this search moved or added.
            if !self.lock.packages.contains_key(from) {
                return Ok(Err("would move twice".into()));
            }
            if !new.version.cmp_precedence(&from.version).is_gt() {
                return Ok(Err(format!("is older than the {} locked", from.version)));
            }
        }
        // Before it is read and any holder lifted: such versions do not count among the 20, so
        // nothing else bounds them. `judge` still asks for those that lift a holder.
        if let Some(why) = (self.offers.too_new)(new) {
            return Ok(Err(why));
        }
        let package = match (self.offers.package)(new) {
            Ok(package) => package,
            Err(why) => return Ok(Err(format!("cannot be read: {why}"))),
        };
        let before = from.and_then(|from| found.get(from)).into_iter();
        let before = before.flat_map(|of| of.asked.iter().copied().flatten());
        if let Some(feature) = package.lacks(before.chain(asked.iter().copied())) {
            return Ok(Err(format!("has no feature `{feature}`")));
        }
        let mut holders = Vec::new();
        if let Some(from) = from {
            for (&holder, of) in found {
                let mut takes = of.takes.get(from).into_iter().flatten();
                if takes.all(|needs| self.known.fits(needs, new)) {
                    continue;
                }
                let newer = self.lifts(found, holder, new)?;
                if newer.is_empty() {
                    return Ok(Err(format!("is not admitted by {}", holder.label())));
                }
                holders.push((holder, newer));
            }
        }

        if let Some(why) = self.judge(from, new, 0)? {
            return Ok(Err(why));
        }
        let mut enters = vec![Enters {
            from: from.cloned(),
            to: new.clone(),
            package,
        }];
        for (holder, newer) in holders {
            let mut lifted = None;
            for (to, package) in newer {
                if self.judged == CANDIDATE_CAP {
                    break;
                }
                if self.judge(Some(holder), &to, enters.len())?.is_none() {
                    let from = Some(holder.clone());
                    lifted = Some(Enters { from, to, package });
                    break;
                }
            }
            let Some(lifted) = lifted else {
                return Ok(Err(format!("is not admitted by {}", holder.label())));
            };
            enters.push(lifted);
        }
        Ok(Ok(enters))
    }

    /// The versions `holder` could move to, newest first, that admit `new`.
    ///
    /// shortcut: each holder is lifted alone, against what the lock file has of the others, so two
    /// that pin each other do not move. Choose them together if real updates are left out for it.
    fn lifts(
        &self,
        found: &BTreeMap<&Id, Found>,
        holder: &Id,
        new: &Id,
    ) -> Result<Vec<(Id, Arc<Package>)>, Stop> {
        // P that stays, not from crates.io, what a fixed package may need, or what already moved.
        if holder == self.old
            || !holder.listed()
            || self.known.patches.contains_key(&holder.name)
            || self.cone.contains(holder)
            || !self.lock.packages.contains_key(holder)
        {
            return Ok(Vec::new());
        }
        let takers = found.values().filter_map(|of| of.takes.get(holder));
        let takers: Vec<&Needs> = takers.flatten().copied().collect();
        let newer = self.versions(&holder.name)?.filter(|to| {
            range(&to.version) == range(&holder.version)
                && to.version.cmp_precedence(&holder.version).is_gt()
                && takers.iter().all(|needs| self.known.fits(needs, to))
        });
        let readable = newer.filter_map(|to| {
            let package = (self.offers.package)(&to).ok()?;
            Some((to, package))
        });
        let asked = found.get(holder).into_iter().flat_map(|of| &of.asked);
        let asked: Vec<&str> = asked.copied().flatten().collect();
        let admits = readable.filter(|(_, package)| {
            let needs = package.dependencies.iter();
            let mut needs = needs.filter(|d| d.krate == new.name && !d.optional);
            needs.all(|d| self.known.fits(d, new)) && package.lacks(asked.iter().copied()).is_none()
        });
        Ok(admits.collect())
    }
}

/// The first fixed package that reaches `id`, by halves: a crafted lock file can have 2,000.
fn holds<'a>(lock: &'a Lock, known: &Known, id: &'a Id) -> &'a Id {
    let fixed: Vec<&Id> = lock.packages.keys().filter(|id| known.fixed(id)).collect();
    let counts: Vec<usize> = (1..=fixed.len()).collect();
    let reach = |count: usize| lock.reach(fixed.iter().take(count).copied());
    let before = counts.partition_point(|count| !reach(*count).contains(id));
    fixed.get(before).copied().unwrap_or(id)
}

/// Puts `old` back in `after`, with those from crates.io that named it.
fn stay(lock: &Lock, old: &Id, moves: &BTreeMap<Id, Id>, after: &mut Lock) {
    let moved = |id: &Id| moves.get(id).unwrap_or(id).clone();
    for (id, entry) in &lock.packages {
        if id == old {
            let mut entry = entry.clone();
            entry.dependencies = entry.dependencies.iter().map(moved).collect();
            after.packages.insert(old.clone(), entry);
        } else if id.listed()
            && entry.dependencies.contains(old)
            && let Some(entry) = after.packages.get_mut(&moved(id))
        {
            entry.dependencies.insert(old.clone());
        }
    }
}

/// What `old` at `version` changes, with as few other changes as this search finds. `was` has the
/// members as they are, `known` those of the manifests as the update leaves them.
pub(super) fn solve(
    lock: &Lock,
    was: &Known,
    known: &Known,
    old: &Id,
    version: &str,
    checksum: &str,
    offers: &Offers,
) -> Result<LockChange, Stop> {
    let new = version_of(version).map_err(|why| Stop { why, failed: None })?;
    let mut search = Search {
        lock,
        known,
        old,
        apart: range(&new) != range(&old.version),
        cone: known.cone(lock),
        offers,
        entered: 0,
        judged: 0,
    };
    if known.patches.contains_key(&old.name) {
        return Err(search.stop(format!("`{}` is patched", old.name)));
    }
    if search.cone.contains(old) {
        let by = holds(lock, known, old);
        return Err(search.stop(format!(
            "{}, whose requirements taka does not know, may need {}",
            by.label(),
            old.label()
        )));
    }
    let before = check(lock, was).map_err(|why| {
        search.stop(format!(
            "taka does not resolve this lock file as cargo does: {why}"
        ))
    })?;
    let alone = LockChange::default();
    let applied = lock.applied(old, version, Some(checksum), &alone);
    let (mut after, mut moves) = applied.map_err(|why| search.stop(why))?;
    let mut now = known.clone();
    // Each round meets one dependency.
    for _ in 0..400 {
        let (found, unmet) = walk(&after, &now).map_err(|why| search.stop(why))?;
        let Some(unmet) = unmet else {
            // What `walk` found and no more, but for the cone.
            let entries = found.into_iter().map(|(id, of)| {
                let takes: BTreeSet<Id> = of.takes.into_keys().cloned().collect();
                (id.clone(), takes)
            });
            let mut entries: BTreeMap<Id, BTreeSet<Id>> = entries.collect();
            after.packages.retain(|id, entry| {
                if search.cone.contains(id) {
                    return true;
                }
                let takes = entries.remove(id);
                let reached = takes.is_some();
                entry.dependencies = takes.unwrap_or_default();
                reached
            });
            moves.retain(|from, to| from == old || after.packages.contains_key(to));
            let proven = check(&after, &now)
                .and_then(|found| relative((lock, &before), (&after, &found), &now));
            proven.map_err(|why| search.stop(why))?;
            let change = lock.changes(&after, old, &moves);
            let written = lock.updated(old, version, Some(checksum), &change);
            let written = written.map_err(|why| search.stop(why))?;
            // What is written is what was proven.
            if written.packages != after.packages {
                return Err(search.stop("the change does not give the lock file checked".into()));
            }
            return Ok(change);
        };
        let by = unmet.0.clone();
        if search.cone.contains(&by) {
            let why = format!("which a package {FOREIGN} may not ask of it");
            return Err(search.stop(unmet.1.unmet(&by, &why)));
        }
        let stays = search.apart
            && by.listed()
            && unmet.1.origin == Origin::CratesIo
            && now.fits(unmet.1, old)
            && !after.packages.contains_key(old)
            && !unmet.1.wants.as_ref().is_some_and(|w| w.matches(&new));
        if stays {
            stay(lock, old, &moves, &mut after);
            continue;
        }
        let locked = now.fitting(unmet.1, after.packages.keys());
        let locked = locked.map_err(|why| search.stop(why))?;
        let (to, enters) = match locked.last() {
            Some(&to) => (to.clone(), Vec::new()),
            None => {
                let enters = search.meet(&after, &found, &unmet)?;
                let first = &enters[0];
                (first.from.as_ref().unwrap_or(&first.to).clone(), enters)
            }
        };
        search.entered += enters.len();
        // Before the moves, which it follows.
        if let Some(entry) = after.packages.get_mut(&by) {
            entry.dependencies.insert(to);
        }
        for Enters { from, to, package } in enters {
            let was = from.as_ref().and_then(|from| after.packages.remove(from));
            let entry = Entry {
                checksum: package.checksum.clone(),
                dependencies: was.map(|was| was.dependencies).unwrap_or_default(),
            };
            after.packages.insert(to.clone(), entry);
            now.packages.insert(to.clone(), package);
            if let Some(from) = from {
                for entry in after.packages.values_mut() {
                    if entry.dependencies.remove(&from) {
                        entry.dependencies.insert(to.clone());
                    }
                }
                moves.insert(from, to);
            }
        }
    }
    Err(search.stop("no answer after 400 steps".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// A lock file from lines of `name version: dependency, dependency`. Before the name, `*` is
    /// for a member, `/` for another path, `+` for the git repository of that name, `%` for one
    /// called `other`, `~` for another registry.
    fn locked(entries: &str) -> Lock {
        let mut text = "version = 4\n".to_string();
        let mut entries: Vec<_> = entries.lines().collect();
        let marks = ['*', '/', '+', '%', '~'];
        entries.sort_by_key(|line| line.trim_start_matches(marks).split(':').next());
        for line in entries {
            let (id, dependencies) = line.split_once(':').unwrap();
            let (name, version) = id.split_once(' ').unwrap();
            let (mark, name) = name.split_at(usize::from(name.starts_with(marks)));
            text += &format!("\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n");
            let source = match mark {
                "" => CRATES_IO[0].into(),
                "+" => format!("git+https://g.example/{name}#abc"),
                "%" => "git+https://g.example/other#abc".into(),
                "~" => "registry+https://r.example/index".into(),
                _ => String::new(),
            };
            if !source.is_empty() {
                text += &format!("source = \"{source}\"\n");
            }
            if matches!(mark, "" | "~") {
                text += &format!("checksum = \"{PIN}\"\n");
            }
            if !dependencies.is_empty() {
                let list = dependencies
                    .split(',')
                    .map(|d| format!(" \"{}\",\n", d.trim()));
                text += &format!("dependencies = [\n{}]\n", list.collect::<String>());
            }
        }
        Lock::read(&text).unwrap()
    }

    /// Index lines from lines of `name version {fields}`; without `deps`, it has none.
    fn index(lines: &str) -> Vec<(Id, Arc<Package>)> {
        let lines = lines.lines().map(str::trim).filter(|l| !l.is_empty());
        let read = lines.map(|line| {
            let mut parts = line.splitn(3, ' ');
            let (name, version) = (parts.next().unwrap(), parts.next().unwrap());
            let mut line: serde_json::Value =
                serde_json::from_str(parts.next().unwrap_or("{}")).unwrap();
            line["vers"] = version.into();
            line["cksum"] = PIN.into();
            if line.get("deps").is_none() {
                line["deps"] = serde_json::json!([]);
            }
            let id = Id {
                name: name.into(),
                version: version.parse().unwrap(),
                source: Some(CRATES_IO[0].into()),
            };
            let package = listed(&serde_json::from_value(line).unwrap()).unwrap();
            (id, Arc::new(package))
        });
        read.collect()
    }

    fn known(members: &Members, index: &[(Id, Arc<Package>)]) -> Known {
        let own = members.packages.iter().map(|((name, version), package)| {
            let id = Id {
                name: name.clone(),
                version: version.clone(),
                source: None,
            };
            (id, package.clone())
        });
        Known {
            packages: own.chain(index.iter().cloned()).collect(),
            patches: members.patches.clone().unwrap(),
        }
    }

    /// The one member `app`, with these `[dependencies]`.
    fn app(dependencies: &str) -> Members {
        let text = format!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n{dependencies}"
        );
        members(Path::new(""), &[(Path::new("Cargo.toml"), &text)]).unwrap()
    }

    #[test]
    fn the_check_is_what_cargo_keeps() {
        const O: &str = r#""deps":[{"name":"o","req":"^1","optional":true}]"#;
        let d =
            |rest: &str| format!("d 1.0.0 {{{O},{rest}}}\no 1.0.0 {{\"features\":{{\"f\":[]}}}}");
        let (strong, weak) = (
            d(r#""features":{"go":["o/f"]}"#),
            d(r#""features":{"go":["o?/f"]}"#),
        );
        let (by_name, newer) = (d(r#""features":{}"#), d(r#""features2":{"new":["dep:o"]}"#));
        let (go, with_o) = (
            r#"d = { version = "1", features = ["go"] }"#,
            "*app 0.1.0:d\nd 1.0.0:o\no 1.0.0:",
        );
        let without_o = "*app 0.1.0:d\nd 1.0.0:";
        let (one, two) = ("a = \"1\"\nb = \"1\"", "d = \">=1\"");
        let asks = r#"
            a 1.0.0 {"deps":[{"name":"d","req":"^1","features":["x"]}]}
            b 1.0.0 {"deps":[{"name":"d","req":"^1","features":["y"]}]}
            d 1.0.0 {"deps":[{"name":"o","req":"^1","optional":true},{"name":"q","req":"^1","optional":true}],"features":{"x":["dep:o"],"y":["dep:q"]}}
            o 1.0.0
            q 1.0.0"#;
        let codec = r#"
            d 1.0.0 {"deps":[{"name":"t","req":"^1","optional":true}],"features":{"codec":["t"]}}
            d 1.0.1 {"deps":[{"name":"t","req":"^1","optional":true}],"features":{"codec":[]}}
            t 1.0.0"#;
        let codec_app = "d = { version = \"1\", features = [\"codec\"] }\nt = \"1\"";
        let plain = "a 1.0.0\nb 1.0.0\nd 1.0.0\nd 1.1.0\nd 2.0.0";
        let linked =
            |b: &str| format!("a 1.0.0 {{\"links\":\"z\"}}\nb 1.0.0 {{\"links\":\"{b}\"}}");
        let ring = r#"
            a 1.0.0 {"deps":[{"name":"b","req":"^1"}]}
            b 1.0.0 {"deps":[{"name":"a","req":"^1"}]}"#;
        let itself = r#"app = { path = "." }"#;
        let (linked_twice, linked_once) = (linked("z"), linked("y"));
        let by_source = format!("*app 0.1.0:app 0.1.0 ({})\napp 0.1.0:", CRATES_IO[0]);
        let rows: &[(&str, &str, &str, &str)] = &[
            (go, with_o, &strong, ""),
            (go, without_o, &strong, "needs o"),
            (go, with_o, &weak, ""),
            (go, without_o, &weak, "needs o"),
            (
                "d = { version = \"1\", features = [\"o\"] }",
                with_o,
                &by_name,
                "",
            ),
            (
                "d = { version = \"1\", features = [\"o\"] }",
                without_o,
                &by_name,
                "needs o",
            ),
            (
                "d = { version = \"1\", features = [\"new\"] }",
                with_o,
                &newer,
                "",
            ),
            (
                "d = { version = \"1\", features = [\"old\"] }",
                with_o,
                &newer,
                "d 1.0.0 has no feature `old`",
            ),
            (
                one,
                "*app 0.1.0:a,b\na 1.0.0:d\nb 1.0.0:d\nd 1.0.0:o,q\no 1.0.0:\nq 1.0.0:",
                asks,
                "",
            ),
            (
                one,
                "*app 0.1.0:a,b\na 1.0.0:d\nb 1.0.0:d\nd 1.0.0:o\no 1.0.0:",
                asks,
                "needs q",
            ),
            // The lowest that fits is taken.
            (two, "*app 0.1.0:d\nd 1.0.0:", plain, ""),
            (
                two,
                "*app 0.1.0:d 1.0.0,d 2.0.0\nd 1.0.0:\nd 2.0.0:",
                plain,
                "not those locked",
            ),
            // A renamed dependency takes the other.
            (
                "d = \">=1\"\ne = { package = \"d\", version = \"2\" }",
                "*app 0.1.0:d 1.0.0,d 2.0.0\nd 1.0.0:\nd 2.0.0:",
                plain,
                "",
            ),
            (
                "a = \"1\"",
                "*app 0.1.0:a\na 1.0.0:",
                r#"a 1.0.0 {"deps":[{"name":"d","req":"^1","kind":"dev"}]}"#,
                "",
            ),
            // tokio-util 0.7.10 to 0.7.11.
            (codec_app, "*app 0.1.0:d,t\nd 1.0.0:t\nt 1.0.0:", codec, ""),
            (
                codec_app,
                "*app 0.1.0:d,t\nd 1.0.1:t\nt 1.0.0:",
                codec,
                "not those locked",
            ),
            (one, "*app 0.1.0:a,b\na 1.0.0:\nb 1.0.0:", &linked_once, ""),
            (
                one,
                "*app 0.1.0:a,b\na 1.0.0:\nb 1.0.0:",
                &linked_twice,
                "both link `z`",
            ),
            (
                "d = \"=1.0.0\"\ne = { package = \"d\", version = \"=1.1.0\" }",
                "*app 0.1.0:d 1.0.0,d 1.1.0\nd 1.0.0:\nd 1.1.0:",
                plain,
                "in one range",
            ),
            (
                "a = \"1\"",
                "*app 0.1.0:a\na 1.0.0:\nb 1.0.0:",
                plain,
                "nothing needs b 1.0.0",
            ),
            (
                "a = \"1\"",
                "*app 0.1.0:a\na 1.0.0:b\nb 1.0.0:a",
                ring,
                "cycle",
            ),
            (itself, "*app 0.1.0:app", "", "cycle"),
            // A path takes no crate of its name and version.
            (
                "[dev-dependencies]\napp = { path = \".\" }",
                &by_source,
                "app 0.1.0",
                "needs app",
            ),
            (
                "[dev-dependencies]\napp = { path = \".\" }",
                "*app 0.1.0:app",
                "",
                "",
            ),
        ];
        for (dependencies, lock, lines, expected) in rows {
            let (members, index) = (app(dependencies), index(lines));
            let why = check(&locked(lock), &known(&members, &index)).err();
            let why = why.unwrap_or_default();
            let as_expected = why.contains(expected) && why.is_empty() == expected.is_empty();
            assert!(as_expected, "{dependencies}\n{lock}\n{lines}\n{why:?}");
        }
        // Cargo rewrites the sparse source.
        let sparse = locked(with_o).text().replace(CRATES_IO[0], CRATES_IO[1]);
        let (members, mut index) = (app(go), index(&strong));
        for (id, _) in &mut index {
            id.source = Some(CRATES_IO[1].into());
        }
        let why = check(&Lock::read(&sparse).unwrap(), &known(&members, &index)).err();
        assert!(why.unwrap().contains("needs d"));
        // No checksum, another one, and one on a member.
        let text = locked(with_o).text();
        let pin = format!("checksum = \"{PIN}\"\n");
        let index = super::tests::index(&strong);
        for text in [
            text.replacen(&pin, "", 1),
            text.replacen(PIN, &"b".repeat(64), 1),
            text.replacen("0.1.0\"\n", &format!("0.1.0\"\n{pin}"), 1),
        ] {
            let why = check(&Lock::read(&text).unwrap(), &known(&members, &index)).err();
            assert!(why.unwrap().contains("checksum"), "{text}");
        }
        // Cargo skips an index line whose features are not valid. `v` is for development.
        let line = |features: &str| {
            let deps = r#"[{"name":"o","req":"^1","optional":true},{"name":"r","req":"^1"},
                {"name":"v","req":"^1","kind":"dev"}]"#;
            let line =
                format!(r#"{{"vers":"1.0.0","cksum":"","deps":{deps},"features":{features}}}"#);
            listed(&serde_json::from_str(&line).unwrap())
        };
        let valid = r#"{"f":["g","o","r/x","v/x"],"g":["f","o?/x"]}"#;
        assert!(line(valid).is_ok());
        let many: Vec<_> = (0..2501).map(|i| format!(r#""f{i}":[]"#)).collect();
        for features in [
            &format!("{{{}}}", many.join(",")),
            r#"{"f":["f"]}"#,
            r#"{"f":["nope"]}"#,
            r#"{"f":["r"]}"#,
            r#"{"f":["nope/x"]}"#,
            r#"{"f":["dep:nope"]}"#,
            r#"{"f":["dep:r"]}"#,
            r#"{"f":["r?/x"]}"#,
            r#"{"f":["o"],"g":["dep:o"]}"#,
            r#"{"o":[]}"#,
            r#"{"a b":[]}"#,
        ] {
            assert!(line(features).is_err(), "{features}");
        }
    }

    #[test]
    fn members_are_read_as_cargo_reads_them() {
        let read = |files: &[(&str, &str)]| {
            let files: Vec<_> = files
                .iter()
                .map(|(p, text)| (Path::new(*p), *text))
                .collect();
            members(Path::new("repo"), &files)
        };
        let root = r#"
            [workspace]
            members = ["m", "n"]
            [workspace.package]
            version = "1.2.0-dev"
            rust-version = "1.70"
            [workspace.dependencies]
            a = { version = "1", default-features = false, features = ["x"] }
            b = { version = "1", default-features = false }
            n = { path = "n" }"#;
        let m = r#"
            [package]
            name = "m"
            version.workspace = true
            rust-version.workspace = true
            [dependencies]
            # Cargo ignores all but the features here.
            a = { workspace = true, version = "2", package = "z", path = "z", features = ["y"] }
            b = { workspace = true, default-features = true }
            n.workspace = true
            o = { version = "1", optional = true }
            [target.'cfg(unix)'.dev-dependencies]
            t = "1""#;
        let n = "[package]\nname = \"n\"\nversion.workspace = true\nrust-version = \"1.80.1\"";
        let found = read(&[
            ("repo/Cargo.toml", root),
            ("repo/m/Cargo.toml", m),
            ("repo/n/Cargo.toml", n),
        ])
        .unwrap();
        assert_eq!(found.rust, Some(semver::Version::new(1, 70, 0)));
        // `default` is off: `z` is not locked.
        let index = index(
            r#"
            a 1.0.0 {"deps":[{"name":"o","req":"^1","optional":true},{"name":"q","req":"^1","optional":true},{"name":"z","req":"^1","optional":true}],"features":{"default":["z"],"x":["o"],"y":["q"]}}
            b 1.0.0 {"deps":[{"name":"o","req":"^1","optional":true}],"features":{"default":["o"]}}
            o 1.0.0
            q 1.0.0
            t 1.0.0"#,
        );
        let lock = locked(
            "a 1.0.0:o,q\nb 1.0.0:o\n*m 1.2.0-dev:a,b,n,o,t\n*n 1.2.0-dev:\no 1.0.0:\nq 1.0.0:\nt 1.0.0:",
        );
        assert_eq!(check(&lock, &known(&found, &index)).err(), None);

        // Only what cargo says is a member, and not what a path or a patch takes beside it.
        let patch = "[patch.crates-io]\nv = { path = \"vendor/v\" }";
        let root =
            |of: &str| format!("[workspace]\nmembers = [{of}]\nexclude = [\"./e\"]\n{patch}");
        let needs_paths = |name: &str, paths: &[&str]| {
            let needs = paths
                .iter()
                .map(|p| format!("{p} = {{ path = \"../{p}\" }}\n"));
            let needs: String = needs.collect();
            format!("[package]\nname = \"{name}\"\n[dependencies]\n{needs}")
        };
        let (app, e) = (needs_paths("app", &["a", "e"]), needs_paths("e", &["y"]));
        let (a, y, v) = (
            needs_paths("a", &[]),
            needs_paths("y", &[]),
            needs_paths("v", &[]),
        );
        let alone = app.replace("../", "");
        for (root, expected) in [
            (root("\"app\""), vec!["a", "app"]),
            (root("\"app\", \"vendor/v\""), vec!["a", "app", "v"]),
            (alone.replace("\"app\"", "\"top\""), vec!["top"]),
        ] {
            let found = read(&[
                ("repo/Cargo.toml", &root),
                ("repo/a/Cargo.toml", &a),
                ("repo/app/Cargo.toml", &app),
                ("repo/e/Cargo.toml", &e),
                ("repo/vendor/v/Cargo.toml", &v),
                ("repo/y/Cargo.toml", &y),
            ])
            .unwrap();
            let names: Vec<&str> = found.packages.keys().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, expected, "{root}");
        }

        let git: Value = toml::from_str("git = \"https://a.example/a/\"\nbranch = \"b\"").unwrap();
        let (needs, known) = (needs("a", &git, false, None).unwrap(), known(&found, &[]));
        for (branch, fits) in [("b", true), ("c", false)] {
            let id = Id {
                name: "a".into(),
                version: semver::Version::parse("1.0.0-dev").unwrap(),
                source: Some(format!("git+https://a.example/a/?branch={branch}#abc").into()),
            };
            assert_eq!(known.fits(&needs, &id), fits, "{branch}");
        }

        let member = "[package]\nname = \"n\"";
        let newer = format!("{member}\nversion = \"1.0.0\"");
        let two = "a = { git = \"https://a.example/a\", tag = \"1\", rev = \"2\" }";
        let two = format!("{member}\n[dependencies]\n{two}");
        let all = "[workspace]\nmembers = [\"*\"]";
        let by_url = format!("{all}\n[patch.\"https://a.example/a\"]\na = {{ path = \"a\" }}");
        let by_registry = format!("{all}\n[patch.crates-io]\na = {{ registry = \"r\" }}");
        for (root, others, expected) in [
            (
                all,
                vec![("repo/n/Cargo.toml", member), ("repo/o/Cargo.toml", &newer)],
                "two manifests are of n",
            ),
            (all, vec![("repo/n/Cargo.toml", &two)], "more than one of"),
            (&by_url, vec![], "[patch.\"https://a.example/a\"]"),
            (&by_registry, vec![], "neither from git nor from a path"),
        ] {
            let files: Vec<_> = [("repo/Cargo.toml", root)]
                .into_iter()
                .chain(others)
                .collect();
            let why = read(&files).and_then(|found| found.patches).err();
            let why = why.unwrap_or_default();
            assert!(why.contains(expected), "{root}: {why:?}");
        }
    }

    /// `+a 1.0.0 -b 1.0.0 | d 1.0.0>1.1.0 +x 1.0.0 | new e 1.0.0 +d 1.1.0 | gone o 1.0.0`: P's
    /// lists, each entry, what is removed, `kept`; empty parts left out.
    fn shown(change: &LockChange) -> String {
        let lists = |added: &[String], dropped: &[String]| {
            let added = added.iter().map(|to| format!(" +{to}"));
            let dropped = dropped.iter().map(|to| format!(" -{to}"));
            added.chain(dropped).collect::<String>()
        };
        let mut parts = vec![lists(&change.added, &change.dropped)];
        parts.extend(change.entries.iter().map(|one| {
            let (name, version) = (&one.name, &one.version);
            let id = match &one.from {
                Some(from) => format!("{name} {from}>{version}"),
                None => format!("new {name} {version}"),
            };
            id + &lists(&one.added, &one.dropped)
        }));
        parts.extend(change.removed.iter().map(|gone| format!("gone {gone}")));
        parts.extend(change.kept.then(|| "kept".into()));
        parts.retain(|part| !part.is_empty());
        parts.join(" | ").trim_start().into()
    }

    /// `p` from 1.0.0 to the last one listed, when all that is listed is offered, and what was
    /// asked of `kept_out`, which answers `is wait (cooldown)` to those of `kept`. One followed by
    /// ` newer` needs a newer Rust instead. The dependencies
    /// of `app` are those before and after.
    fn solved(
        ([before, after], lock, lines): ([&str; 2], &str, &str),
        kept: &[&str],
    ) -> (Result<LockChange, Stop>, Vec<String>) {
        let (lock, lines) = (locked(lock), index(lines));
        let old = lock.entry("p", "1.0.0").unwrap();
        let new = lines.iter().rfind(|(id, _)| id.name == "p").unwrap();
        // The search has to add what it brings in.
        let asked = |id: &Id| lock.packages.contains_key(id) || *id == new.0;
        let [was, known] = [before, after].map(|dependencies| {
            let mut known = known(&app(dependencies), &lines);
            known.packages.retain(|id, _| asked(id));
            known
        });
        let judged = std::cell::RefCell::new(Vec::new());
        let offers = Offers {
            too_new: &|id| {
                let newer = kept.contains(&format!("{} newer", id.label()).as_str());
                newer.then(|| "needs Rust 1.80".into())
            },
            versions: &|name| {
                let mut locked = lock.packages.keys().filter(|id| id.name == name);
                let asked = locked.all(Id::listed) && !known.patches.contains_key(name);
                assert!(asked, "the index is asked for {name}");
                let offered = lines.iter().map(|(id, _)| id);
                let offered = offered.filter(|id| id.name == name);
                let mut offered: Vec<_> = offered.map(|id| id.version.clone()).collect();
                offered.sort_by(|a, b| b.cmp(a));
                Ok(offered)
            },
            package: &|id| {
                // One that needs a newer Rust is refused without being read or lifted.
                let newer = format!("{} newer", id.label());
                assert!(!kept.contains(&newer.as_str()), "{} is read", id.label());
                let found = lines.iter().find(|(one, _)| one == id);
                Ok(found.unwrap().1.clone())
            },
            kept_out: &|_, id| {
                judged.borrow_mut().push(id.label());
                let kept = kept.contains(&id.label().as_str());
                Ok(kept.then(|| "is wait (cooldown)".into()))
            },
        };
        let found = solve(
            &lock,
            &was,
            &known,
            &old,
            &new.0.version.to_string(),
            PIN,
            &offers,
        );
        (found, judged.into_inner())
    }

    /// `expected` is as [`shown`], or why not.
    fn as_expected(found: Result<LockChange, Stop>, expected: Result<&str, &str>, lines: &str) {
        match (found, expected) {
            (Ok(found), Ok(expected)) => assert_eq!(shown(&found), expected, "{lines}"),
            (Err(Stop { why, .. }), Err(expected)) => {
                assert!(why.contains(expected), "{lines}\n{why}");
            }
            (found, expected) => panic!("{lines}\n{found:?}\n{expected:?}"),
        }
    }

    #[test]
    fn solve_changes_what_it_must() {
        // `p` 1.0.0 is locked and goes to 1.1.0.
        let (needs_d, p, d) = (
            r#"{"deps":[{"name":"d","req":"^1"}]}"#,
            "p = \"1\"",
            "\nd 1.0.0 {\"deps\":[{\"name\":\"o\",\"req\":\"^1\"}]}\no 1.0.0",
        );
        let from_to =
            |old: &str, new: &str, rest: &str| format!("p 1.0.0 {old}\np 1.1.0 {new}{rest}");
        let with_d = "*app 0.1.0:p\nd 1.0.0:o\no 1.0.0:\np 1.0.0:d";
        let wants = |req: &str| format!(r#"{{"deps":[{{"name":"d","req":"{req}"}}]}}"#);
        let ds = "\nd 1.0.0\nd 2.0.0\nd 2.1.0\nd 3.0.0";
        let feature = r#"{"deps":[{"name":"d","req":"^1","features":["f"]}]}"#;
        let d_feature = "\nd 1.0.0 {\"deps\":[{\"name\":\"o\",\"req\":\"^1\",\"optional\":true}],\"features\":{\"f\":[\"o\"]}}\no 1.0.0";
        let o_slash_g = r#"{"deps":[{"name":"o","req":"^1","optional":true},{"name":"z","req":"^1","optional":true}],"features":{"f":["o/g"],"o":["dep:o","k"],"k":["dep:z"]}}"#;
        let (p_d, both) = (
            "p = \"1\"\nd = \"1\"",
            "*app 0.1.0:d,p\nd 1.0.0:\np 1.0.0:d",
        );
        let newer_d = from_to(needs_d, &wants("^1.1"), "\nd 1.0.0\nd 1.1.0\nd 1.2.0");
        let free_d = from_to(needs_d, &wants(">=1.1"), "\nd 1.0.0\nd 1.1.0\nd 2.0.0");
        let with_h = "*app 0.1.0:h,p\nd 1.0.0:\nh 1.0.0:d\np 1.0.0:d";
        let (p_h, h_1) = (
            "p = \"1\"\nh = \"1\"",
            format!("\nh 1.0.0 {}", wants("=1.0.0")),
        );
        let pinned = |rest: &str| {
            from_to(
                needs_d,
                &wants("=1.1.0"),
                &format!("\nd 1.0.0\nd 1.1.0{rest}"),
            )
        };
        let held = pinned(&h_1);
        let lifted = format!("{held}\nh 1.1.0 {}", wants("=1.1.0"));
        let waits = "p 1.1.0 needs d ^1.1, and none of the versions that fit can enter: \
                     d 1.2.0 is wait (cooldown)";
        type Row<'a> = (
            &'a str,
            &'a str,
            String,
            &'a [&'a str],
            // Or why not.
            Result<&'a str, &'a str>,
        );
        let rows: Vec<Row> = vec![
            (p, with_d, from_to(needs_d, needs_d, d), &[], Ok("")),
            (
                p,
                with_d,
                from_to(needs_d, "{}", d),
                &[],
                Ok("-d 1.0.0 | gone d 1.0.0 | gone o 1.0.0"),
            ),
            (
                p_d,
                "*app 0.1.0:d,p\nd 1.0.0:o\no 1.0.0:\np 1.0.0:d",
                from_to(needs_d, "{}", d),
                &[],
                Ok("-d 1.0.0"),
            ),
            (
                "p = \"1\"\nd = \"1\"\ne = { package = \"d\", version = \"2\" }",
                "*app 0.1.0:d 1.0.0,d 2.0.0,p\nd 1.0.0:\nd 2.0.0:\np 1.0.0:",
                from_to("{}", &wants(">=1"), ds),
                &[],
                Ok("+d 2.0.0"),
            ),
            (
                "p = \"1\"\nd = \"1\"\ne = { package = \"d\", version = \"2\" }",
                "*app 0.1.0:d 1.0.0,d 2.0.0,p\nd 1.0.0:\nd 2.0.0:\np 1.0.0:d 1.0.0",
                from_to(needs_d, &wants("^2"), ds),
                &[],
                Ok("+d 2.0.0 -d 1.0.0"),
            ),
            (
                p,
                "*app 0.1.0:p\np 1.0.0:",
                from_to("{}", needs_d, d),
                &[],
                Ok("+d 1.0.0 | new d 1.0.0 +o 1.0.0 | new o 1.0.0"),
            ),
            (
                p,
                with_d,
                from_to(needs_d, &wants("^1.2"), d),
                &[],
                Err("p 1.1.0 needs d ^1.2, which no version fits"),
            ),
            (
                "p = \"1\"\no = \"1\"",
                "*app 0.1.0:o,p\nd 1.0.0:\no 1.0.0:\np 1.0.0:d",
                from_to(needs_d, feature, d_feature),
                &[],
                Ok("d 1.0.0>1.0.0 +o 1.0.0"),
            ),
            (
                p,
                with_d,
                from_to("{}", "{}", d),
                &[],
                Err("taka does not resolve this lock file as cargo does: the dependencies of p"),
            ),
            // `o/g` turns on the feature `o` too, which takes `z`.
            (
                "p = { version = \"1\", features = [\"f\"] }",
                "*app 0.1.0:p\no 1.0.0:\np 1.0.0:o,z\nz 1.0.0:",
                from_to(
                    o_slash_g,
                    o_slash_g,
                    "\no 1.0.0 {\"features\":{\"g\":[]}}\nz 1.0.0",
                ),
                &[],
                Ok(""),
            ),
            // The newest that may enter moves the one locked.
            (p_d, both, newer_d.clone(), &[], Ok("d 1.0.0>1.2.0")),
            (
                p_d,
                both,
                newer_d.clone(),
                &["d 1.2.0"],
                Ok("d 1.0.0>1.1.0"),
            ),
            (p_d, both, newer_d, &["d 1.2.0", "d 1.1.0"], Err(waits)),
            // The newest is in a free range.
            (
                p_d,
                both,
                free_d.clone(),
                &[],
                Ok("+d 2.0.0 -d 1.0.0 | new d 2.0.0"),
            ),
            (p_d, both, free_d, &["d 2.0.0"], Ok("d 1.0.0>1.1.0")),
            // What holds the old version moves too.
            (
                p_h,
                with_h,
                lifted.clone(),
                &[],
                Ok("d 1.0.0>1.1.0 | h 1.0.0>1.1.0"),
            ),
            (
                p_h,
                with_h,
                lifted,
                &["h 1.1.0"],
                Err("d 1.1.0 is not admitted by h 1.0.0"),
            ),
            (
                p_h,
                with_h,
                held,
                &[],
                Err("d 1.1.0 is not admitted by h 1.0.0"),
            ),
            (
                "p = \"1\"\nd = \"=1.0.0\"",
                both,
                pinned(""),
                &[],
                Err("d 1.1.0 is not admitted by app 0.1.0"),
            ),
            (
                p_d,
                "*app 0.1.0:d,p\nd 1.1.0:\np 1.0.0:d",
                from_to(needs_d, &wants("=1.0.0"), "\nd 1.0.0\nd 1.1.0"),
                &[],
                Err("d 1.0.0 is older than the 1.1.0 locked"),
            ),
            (
                p_h,
                with_h,
                from_to(
                    needs_d,
                    &wants("=1.1.0"),
                    &format!("\nd 1.0.0 {{\"features\":{{\"f\":[]}}}}\nd 1.1.0\nh 1.0.0 {feature}"),
                ),
                &[],
                Err("d 1.1.0 has no feature `f`"),
            ),
            // The newest lacks the feature asked of a package that is not locked yet.
            (
                p,
                "*app 0.1.0:p\np 1.0.0:",
                from_to(
                    "{}",
                    r#"{"deps":[{"name":"d","req":">=1","features":["f"]}]}"#,
                    "\nd 1.0.0 {\"features\":{\"f\":[]}}\nd 2.0.0",
                ),
                &[],
                Ok("+d 1.0.0 | new d 1.0.0"),
            ),
            // `h` still needs the version that `p` leaves for another range.
            (
                "p = \">=1\"\nh = \"1\"",
                "*app 0.1.0:h,p\nh 1.0.0:p\np 1.0.0:",
                "p 1.0.0\np 2.0.0\nh 1.0.0 {\"deps\":[{\"name\":\"p\",\"req\":\"^1\"}]}".into(),
                &[],
                Ok("kept"),
            ),
        ];
        for (dependencies, lock, lines, kept, expected) in rows {
            let (found, _) = solved(([dependencies; 2], lock, &lines), kept);
            as_expected(found, expected, &lines);
        }
    }

    #[test]
    fn the_old_version_stays_when_something_needs_it() {
        // `p` goes from 1.0.0 to 2.0.0, and `app` from `p = "1"` to `p = "2"`. Real cargo accepts
        // the lock file of each `Ok`.
        let p = ["p = \"1\"", "p = \"2\""];
        let with = |more: &str| p.map(|p| format!("{p}\n{more}"));
        let with_f = ["1", "2"].map(|v| format!("p = {{ version = \"{v}\", features = [\"f\"] }}"));
        let needs =
            |name: &str, req: &str| format!(r#"{{"deps":[{{"name":"{name}","req":"{req}"}}]}}"#);
        let ps = "p 1.0.0\np 2.0.0";
        let (q, r) = (
            format!("q 1.0.0 {}", needs("p", "^1")),
            format!("r 1.0.0 {}", needs("p", ">=1, <3")),
        );
        let (pinned, e) = (needs("d", "=1.0.0"), needs("d", "=1.1.0"));
        let rows = [
            (
                with("q = \"1\""),
                "*app 0.1.0:p,q\np 1.0.0:\nq 1.0.0:p",
                format!("{ps}\n{q}"),
                Ok("kept"),
            ),
            // `r` admits both, and stays too.
            (
                with("q = \"1\"\nr = \"1\""),
                "*app 0.1.0:p,q,r\np 1.0.0:\nq 1.0.0:p\nr 1.0.0:p",
                format!("{ps}\n{q}\n{r}"),
                Ok("kept"),
            ),
            (
                with("r = \"1\""),
                "*app 0.1.0:p,r\np 1.0.0:\nr 1.0.0:p",
                format!("{ps}\n{r}"),
                Ok(""),
            ),
            (
                with(""),
                "*app 0.1.0:p\np 1.0.0:",
                format!("p 1.0.0\np 2.0.0 {}", needs("p", "^1")),
                Ok("+p 1.0.0 | kept"),
            ),
            // Only `app` asked for what took `o`.
            (
                with_f.each_ref().map(|p| format!("{p}\nq = \"1\"")),
                "*app 0.1.0:p,q\no 1.0.0:\np 1.0.0:o\nq 1.0.0:p",
                format!(
                    "p 1.0.0 {}\np 2.0.0 {}\n{q}\no 1.0.0",
                    r#"{"deps":[{"name":"o","req":"^1","optional":true}],"features":{"f":["dep:o"]}}"#,
                    r#"{"features":{"f":[]}}"#
                ),
                Ok("-o 1.0.0 | p 1.0.0>1.0.0 -o 1.0.0 | gone o 1.0.0 | kept"),
            ),
            // `z`, moved along, newly asks a `p` that admits the new one: nothing needs the old.
            (
                with("r = \"1\"\nz = \"1\""),
                "*app 0.1.0:p,r,z\nd 1.0.0:\np 1.0.0:\nr 1.0.0:p\nz 1.0.0:d",
                format!(
                    "p 1.0.0\np 2.0.0 {}\n{r}\nz 1.0.0 {pinned}\nz 1.1.0 {}\nd 1.0.0\nd 1.1.0",
                    needs("d", "^1.1"),
                    r#"{"deps":[{"name":"d","req":"^1.1"},{"name":"p","req":">=1"}]}"#
                ),
                Ok("+d 1.1.0 | d 1.0.0>1.1.0 | z 1.0.0>1.1.0 +p 2.0.0"),
            ),
            // No other version of its range enters.
            (
                with(""),
                "*app 0.1.0:p\np 1.0.0:",
                format!(
                    "p 1.0.0\np 1.5.0\np 2.0.0 {}\ne 1.0.0 {}",
                    needs("e", "^1"),
                    needs("p", "^1.5")
                ),
                Err("is in the range of the p 1.0.0 this update replaces"),
            ),
            // Nor in its place, for a package it holds.
            (
                with("q = \"1\""),
                "*app 0.1.0:p,q\nd 1.0.0:\np 1.0.0:d\nq 1.0.0:p",
                format!(
                    "p 1.0.0 {pinned}\np 1.5.0 {e}\np 2.0.0 {}\n{q}\ne 1.0.0 {e}\nd 1.0.0\nd 1.1.0",
                    needs("e", "^1")
                ),
                Err("d 1.1.0 is not admitted by p 1.0.0"),
            ),
            (
                with_f,
                "*app 0.1.0:p\np 1.0.0:",
                "p 1.0.0 {\"features\":{\"f\":[]}}\np 2.0.0".into(),
                Err("p 2.0.0 has no feature `f`"),
            ),
            (
                with("h = { git = \"https://g.example/h\" }"),
                "*app 0.1.0:h,p\n+h 1.0.0:p\np 1.0.0:",
                ps.into(),
                Err("may need p 1.0.0"),
            ),
            (
                ["p = \"1\""; 2].map(String::from),
                "*app 0.1.0:p\np 1.0.0:",
                ps.into(),
                Err("app 0.1.0 needs p ^1"),
            ),
        ];
        for (row, (dependencies, lock, lines, expected)) in rows.into_iter().enumerate() {
            let dependencies = dependencies.each_ref().map(String::as_str);
            let (found, judged) = solved((dependencies, lock, &lines), &[]);
            as_expected(found, expected, &lines);
            // It was locked already.
            assert!(row > 1 || judged.is_empty(), "{judged:?}");
        }
    }

    #[test]
    fn what_a_fixed_package_may_need_stays() {
        // `p` goes from 1.0.0 to 1.1.0. Beside each row, what cargo 1.100.1 says of the lock file
        // that the update alone would give.
        let git = |name: &str| format!("{name} = {{ git = \"https://g.example/{name}\" }}");
        let p = "p = \"1\"";
        let patch = format!("[patch.crates-io]\n{}", git("x"));
        let p_x = format!("{p}\n{patch}");
        let p_q_x = format!("{p}\nq = \"1\"\n{patch}");
        let p_b_q_x = format!(
            "{p}\nb = {{ package = \"x\", git = \"https://g.example/other\" }}\nq = \"1\"\n{patch}"
        );
        let p_q_path = format!("{p}\nq = \"1\"\n[patch.crates-io]\nx = {{ path = \"vendor/x\" }}");
        let p_b_q_path = format!(
            "{p}\nb = {{ package = \"x\", path = \"other/x\" }}\nq = \"1\"\n[patch.crates-io]\nx = {{ path = \"vendor/x\" }}"
        );
        let p_path = format!("{p}\nx = {{ path = \"vendor/x\" }}");
        let p_registry = format!("{p}\nx = {{ version = \"1\", registry = \"r\" }}");
        let (p_h, p_l) = (format!("{p}\n{}", git("h")), format!("{p}\n{}", git("l")));
        let (p_c, p_d_h) = (
            format!("{p}\n{}", git("c")),
            format!("{p}\nd = \"1\"\n{}", git("h")),
        );
        let (x, h, h_d) = (
            "*app 0.1.0:p\n+x 1.0.5:\np 1.0.0:x",
            "*app 0.1.0:h,p\n+h 1.0.0:p\np 1.0.0:",
            "*app 0.1.0:h,p\n+h 1.0.0:d\nd 1.0.0:p\np 1.0.0:",
        );
        let q_x = "*app 0.1.0:p,q\n+x 1.0.5:\np 1.0.0:\nq 1.0.0:x";
        let needs = |name: &str, req: &str, more: &str| {
            format!(r#"{{"deps":[{{"name":"{name}","req":"{req}"{more}}}]}}"#)
        };
        let none = || "{}".to_string();
        let needs_x = |req: &str| needs("x", req, "");
        let optional_o = |features: &str| {
            let o = r#"{"name":"o","req":"^1","optional":true}"#;
            format!(r#"{{"deps":[{o}],"features":{features}}}"#)
        };
        let g = r#"{"features":{"g":[]}}"#.to_string();
        let d_g = r#"{"deps":[{"name":"p","req":"^1"}],"features":{"g":["p/g"]}}"#;
        let (q, e) = (
            format!("q 1.0.0 {}", needs_x("^1")),
            format!("e 1.0.0 {}\no 1.0.0", optional_o(r#"{"o":["dep:o"]}"#)),
        );
        let d_o = format!("d 1.0.0 {d_g}\no 1.0.0");
        let d_and_e = r#"{"deps":[{"name":"d","req":"^1.1"},{"name":"e","req":"^1"}]}"#;
        type Row<'a> = (
            &'a str,
            &'a str,
            // What `p` needs at 1.0.0 and at 1.1.0, and the rest of the index.
            [String; 2],
            &'a str,
            Result<&'a str, &'a str>,
        );
        let rows: Vec<Row> = vec![
            // Refused.
            (
                &p_x,
                x,
                [needs_x("^1"), none()],
                "",
                Err("x 1.0.5 would go"),
            ),
            (
                &p_x,
                x,
                [needs_x("^1"), needs("x", "^1", r#","features":["f"]"#)],
                "",
                Err("other features are asked of x 1.0.5"),
            ),
            (
                &p_x,
                x,
                [needs_x("^1"), needs_x("^1.0.7")],
                "x 1.0.9",
                Err("p 1.1.0 needs x ^1.0.7"),
            ),
            // `h` requires `p =1.0.0`.
            (
                &p_h,
                h,
                [none(), none()],
                "",
                Err("h 1.0.0, whose requirements taka does not know, may need p 1.0.0"),
            ),
            // `h` asks `d/g`, which asks `p/g`.
            (
                &p_h,
                h_d,
                [g.clone(), optional_o(r#"{"g":["dep:o"]}"#)],
                &d_o,
                Err("may need p 1.0.0"),
            ),
            (
                &p_l,
                "*app 0.1.0:l,p\n+l 1.0.0:\np 1.0.0:",
                [none(), r#"{"links":"zlib"}"#.into()],
                "",
                Err("p 1.1.0 links `zlib`"),
            ),
            // Accepted if `c` asks `e/o` itself, which the lock file does not tell.
            (
                &p_c,
                "*app 0.1.0:c,p\n+c 1.0.0:e\ne 1.0.0:o\no 1.0.0:\np 1.0.0:e",
                [
                    needs("e", "^1", r#","features":["o"]"#),
                    needs("e", "^1", ""),
                ],
                &e,
                Err("nothing shows any more that e 1.0.0 needs o 1.0.0"),
            ),
            // Accepted.
            (&p_q_x, q_x, [none(), none()], &q, Ok("")),
            (
                &p_registry,
                "*app 0.1.0:p,x\n~x 1.0.5:\np 1.0.0:",
                [none(), none()],
                "",
                Ok(""),
            ),
            (
                &p_path,
                "*app 0.1.0:p,x\n/x 1.0.5:\np 1.0.0:",
                [none(), none()],
                "",
                Ok(""),
            ),
            (
                &p_x,
                x,
                [needs_x("^1"), needs_x("^1.0.1")],
                "x 1.0.9",
                Ok(""),
            ),
            // Accepted: both versions of `p` do the same, which taka does not look at.
            (&p_h, h, [g.clone(), g], "", Err("may need p 1.0.0")),
            // Accepted.
            (&p_q_x, q_x, [none(), needs_x("^1")], &q, Ok("+x 1.0.5")),
            // Refused: the patch is not from where `b` is.
            (
                &p_b_q_x,
                "*app 0.1.0:p,q,x 1.0.9\n+x 1.0.5:\n%x 1.0.9:\np 1.0.0:\nq 1.0.0:x 1.0.5",
                [none(), needs_x("^1.0.7")],
                &q,
                Err("p 1.1.0 needs x ^1.0.7"),
            ),
            (
                &p_q_path,
                "*app 0.1.0:p,q\n/x 1.0.5:\np 1.0.0:x\nq 1.0.0:",
                [needs_x("^1"), none()],
                "q 1.0.0",
                Err("x 1.0.5 would go"),
            ),
            // Refused: the other `x` from a path is not the patch.
            (
                &p_b_q_path,
                "*app 0.1.0:p,q,x 1.0.9\n/x 1.0.5:\n/x 1.0.9:\np 1.0.0:\nq 1.0.0:x 1.0.5",
                [none(), needs_x("^1.0.7")],
                &q,
                Err("x is patched by a path, and another local package has its name"),
            ),
            (
                &p_h,
                "*app 0.1.0:h,p\n+h 1.0.0:\np 1.0.0:",
                [none(), needs("e", "^1", "")],
                r#"e 1.0.0 {"links":"z"}"#,
                Err("e 1.0.0 links `z`"),
            ),
            (
                &p_h,
                "*app 0.1.0:h,p\n+h 1.0.0:d\nd 1.0.0:\np 1.0.0:d",
                [needs("d", "^1", ""), needs("d", "^1.1", "")],
                "d 1.0.0\nd 1.1.0",
                Err("would replace d 1.0.0"),
            ),
            // Accepted.
            (
                &p_d_h,
                "*app 0.1.0:d,h,p\n+h 1.0.0:\nd 1.0.0:\np 1.0.0:d",
                [needs("d", "^1", ""), d_and_e.into()],
                "d 1.0.0\nd 1.1.0\ne 1.0.0",
                Ok("+e 1.0.0 | d 1.0.0>1.1.0 | new e 1.0.0"),
            ),
        ];
        for (dependencies, lock, [old, new], rest, expected) in rows {
            let lines = format!("p 1.0.0 {old}\np 1.1.0 {new}\n{rest}");
            as_expected(
                solved(([dependencies; 2], lock, &lines), &[]).0,
                expected,
                &lines,
            );
        }
    }

    #[test]
    fn solve_stops_at_twenty() {
        let (dependencies, lock) = ("p = \"1\"", "*app 0.1.0:p\np 1.0.0:");
        for count in [20, 21] {
            let needs: Vec<_> = (1..=count)
                .map(|i| format!(r#"{{"name":"e{i}","req":"^1"}}"#))
                .collect();
            let listed: String = (1..=count).map(|i| format!("\ne{i} 1.0.0")).collect();
            let lines = format!(
                "p 1.0.0\np 1.1.0 {{\"deps\":[{}]}}{listed}",
                needs.join(",")
            );
            let (found, judged) = solved(([dependencies; 2], lock, &lines), &[]);
            assert_eq!(judged.len(), 20);
            match found {
                Ok(change) => assert_eq!((change.entries.len(), count), (20, 20)),
                Err(stop) => {
                    assert_eq!(count, 21, "{stop:?}");
                    assert!(stop.why.contains("more than 20"), "{stop:?}");
                }
            }
        }

        // Of the versions that fit one requirement, 20 are judged.
        let fit: Vec<_> = (1..=21).map(|patch| format!("d 1.0.{patch}")).collect();
        let lines = format!(
            "p 1.0.0\np 1.1.0 {{\"deps\":[{{\"name\":\"d\",\"req\":\"^1\"}}]}}\n{}",
            fit.join("\n")
        );
        let kept: Vec<_> = fit.iter().map(String::as_str).collect();
        let (found, judged) = solved(([dependencies; 2], lock, &lines), &kept[1..]);
        assert_eq!(judged.len(), 20);
        let stop = found.unwrap_err();
        assert!(stop.why.contains("d 1.0.21 is wait"), "{stop:?}");

        // Those that need a newer Rust are not judged, and do not use up the 20.
        let newer: Vec<_> = fit.iter().map(|one| format!("{one} newer")).collect();
        let kept: Vec<_> = newer.iter().map(String::as_str).collect();
        let (found, judged) = solved(([dependencies; 2], lock, &lines), &kept[1..]);
        assert_eq!(judged, ["d 1.0.1"]);
        assert!(found.is_ok(), "{found:?}");
        let (found, _) = solved(([dependencies; 2], lock, &lines), &kept);
        let stop = found.unwrap_err();
        assert!(stop.why.contains("d 1.0.21 needs Rust 1.80"), "{stop:?}");

        // A source that does not answer ends the search.
        let lines = index("p 1.0.0\np 1.1.0 {\"deps\":[{\"name\":\"d\",\"req\":\"^1\"}]}");
        let lock = locked(lock);
        let old = lock.entry("p", "1.0.0").unwrap();
        let offers = Offers {
            versions: &|name| {
                Err(Stop {
                    why: "no answer".into(),
                    failed: Some(ReportError {
                        scope: name.into(),
                        message: "503".into(),
                    }),
                })
            },
            package: &|_| unreachable!(),
            kept_out: &|_, _| unreachable!(),
            too_new: &|_| unreachable!(),
        };
        let known = known(&app(dependencies), &lines);
        let stop = solve(&lock, &known, &known, &old, "1.1.0", PIN, &offers).unwrap_err();
        assert_eq!(stop.failed.map(|failed| failed.scope).as_deref(), Some("d"));
        assert_eq!(stop.why, "no answer");
    }
}
