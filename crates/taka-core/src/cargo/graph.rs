//! Whether cargo would keep a `Cargo.lock` as it is, by the manifests and the index alone.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;
use toml::Value;

use super::files::{CRATES_IO, FOREIGN, MANIFEST, Manifest, Tables, from_registry_or_git};
use super::lock::{Id, Lock, range, version_of};
use super::{IndexLine, requirement};
use crate::ecosystem::LockChange;
use crate::parse::{inside, made_of, toml_document};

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
    /// None for a path without a version: even a pre-release fits.
    wants: Option<semver::VersionReq>,
    dev: bool,
    optional: bool,
    default: bool,
    features: Vec<String>,
    path: bool,
}

impl Needs {
    fn fits(&self, id: &Id) -> bool {
        id.name == self.krate
            // Cargo writes the sparse source as the other.
            && id.source.as_deref() == (!self.path).then_some(CRATES_IO[0])
            && self.wants.as_ref().is_none_or(|w| w.matches(&id.version))
    }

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
    pub packages: BTreeMap<(String, semver::Version), Package>,
    /// The lowest rust-version a member declares.
    pub rust: Option<semver::Version>,
}

/// What [`Tables`] and [`Manifest`] leave out of a manifest.
#[derive(Deserialize)]
struct Rest {
    package: Option<About>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    workspace: Option<Workspace>,
}

#[derive(Default, Deserialize)]
struct Workspace {
    #[serde(default)]
    package: About,
    #[serde(default)]
    exclude: Vec<String>,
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
    #[serde(default)]
    optional: bool,
    #[serde(default)]
    features: Vec<String>,
    #[serde(rename = "default-features", alias = "default_features")]
    default: Option<bool>,
}

fn spec(value: &Value) -> Result<Spec, String> {
    if from_registry_or_git(value) {
        return Err(FOREIGN.into());
    }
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
    let path = named.path.is_some();
    let wants = match version {
        None if path => None,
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
        path,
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

/// `root` is the directory of the lock file; the manifests are all those it covers.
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
    let workspace = toml_document::<Rest>(first)?.workspace;
    let alone = workspace.is_none();
    let workspace = workspace.unwrap_or_default();
    let excluded = workspace.exclude.iter();
    let excluded: BTreeSet<_> = excluded.filter_map(|path| inside(root, path)).collect();

    let mut packages = BTreeMap::new();
    let mut names = BTreeSet::new();
    let mut rust: Option<semver::Version> = None;
    // shortcut: at most 4 MiB taken from `[workspace.dependencies]`, which a crafted manifest
    // can take thousands of times. Raise it if a real workspace has more.
    let mut left = 4 * 1024 * 1024_usize;
    for &(path, content) in manifests {
        let of = |why: String| format!("{}: {why}", path.display());
        if path != top && (alone || path.ancestors().any(|dir| excluded.contains(dir))) {
            return Err(of("not a member of the workspace".into()));
        }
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
                        let rest = left.checked_sub(texts.map(|text| text.len() + 1).sum());
                        left = rest.ok_or("the workspace gives its members too much")?;
                        base = Some(found);
                    }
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
        packages.insert((name, version), package);
    }
    Ok(Members { packages, rust })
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
            path: false,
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

/// Every entry of the lock, and P at its new version.
pub(super) type Packages<'a> = BTreeMap<Id, &'a Package>;

/// The features asked of a package; None for the default ones, which it may not have.
type Asked<'a> = BTreeSet<Option<&'a str>>;

/// What cargo finds of a package from the members.
#[derive(Default)]
struct Found<'a> {
    asked: Asked<'a>,
    /// The packages it takes, and whether for more than development.
    takes: BTreeMap<&'a Id, bool>,
}

fn package<'a>(packages: &Packages<'a>, id: &Id) -> Result<&'a Package, String> {
    let found = packages.get(id).copied();
    found.ok_or_else(|| format!("nothing says what {} needs", id.label()))
}

fn walk<'a>(
    lock: &'a Lock,
    packages: &Packages<'a>,
) -> Result<BTreeMap<&'a Id, Found<'a>>, String> {
    let mut found: BTreeMap<&Id, Found> = BTreeMap::new();
    // The members, with every feature.
    for id in lock.packages.keys().filter(|id| id.source.is_none()) {
        let features = package(packages, id)?.features.keys();
        let asked = features.map(|name| Some(name.as_str())).collect();
        let takes = BTreeMap::new();
        found.insert(id, Found { asked, takes });
    }
    let mut next: Vec<&Id> = found.keys().copied().collect();
    while let Some(id) = next.pop() {
        let entry = lock.packages.get(id).ok_or("an entry is not locked")?;
        let asked = &found.entry(id).or_default().asked;
        let used = package(packages, id)?.used(asked);
        for (needs, features) in used.map_err(|why| format!("{} {why}", id.label()))? {
            // The first is the lowest, which is the one cargo takes.
            let to = entry.dependencies.iter().find(|to| needs.fits(to));
            let to = to.ok_or_else(|| needs.unmet(id, "which its entry does not name"))?;
            let takes = &mut found.entry(id).or_default().takes;
            *takes.entry(to).or_default() |= !needs.dev;
            let new = !found.contains_key(to);
            let asked = &mut found.entry(to).or_default().asked;
            let before = asked.len();
            asked.extend(features.into_iter().map(Some));
            asked.extend(needs.default.then_some(None));
            if new || asked.len() > before {
                next.push(to);
            }
        }
    }
    Ok(found)
}

/// [`check`], and what it found.
fn checked<'a>(
    lock: &'a Lock,
    packages: &Packages<'a>,
) -> Result<BTreeMap<&'a Id, Found<'a>>, String> {
    let mut own = packages.keys().filter(|id| id.source.is_none());
    if let Some(id) = own.find(|id| !lock.packages.contains_key(id)) {
        return Err(format!("{} is not locked", id.label()));
    }
    for (id, entry) in &lock.packages {
        if entry.checksum != package(packages, id)?.checksum {
            let id = id.label();
            return Err(format!("the checksum of {id} is not that of the index"));
        }
    }
    let found = walk(lock, packages)?;
    for (id, Found { takes, .. }) in &found {
        let named = lock
            .packages
            .get(id)
            .into_iter()
            .flat_map(|e| &e.dependencies);
        let mut other = named.filter(|to| !takes.contains_key(to));
        if let Some(other) = other.next() {
            let (id, other) = (id.label(), other.label());
            return Err(format!(
                "the dependencies of {id} are not those locked: it does not use {other}"
            ));
        }
    }
    if let Some(id) = lock.packages.keys().find(|id| !found.contains_key(id)) {
        return Err(format!("nothing needs {}", id.label()));
    }

    let (mut links, mut ranges) = (BTreeMap::new(), BTreeMap::new());
    for id in found.keys() {
        if let Some(library) = &package(packages, id)?.links
            && let Some(other) = links.insert(library, id)
        {
            let (one, two) = (other.label(), id.label());
            return Err(format!("{one} and {two} both link `{library}`"));
        }
        if id.source.is_some()
            && let Some(other) = ranges.insert((&id.name, range(&id.version)), id)
        {
            let (one, two) = (other.label(), id.label());
            return Err(format!("{one} and {two} are in one range"));
        }
    }

    // Take away what nothing left takes, but for development: a cycle stays.
    let taken = |of: &Found<'a>| -> Vec<&'a Id> {
        let more = of.takes.iter().filter(|(_, more)| **more);
        more.map(|(to, _)| *to).collect()
    };
    let mut takers: BTreeMap<&Id, usize> = found.keys().map(|id| (*id, 0)).collect();
    for to in found.values().flat_map(taken) {
        *takers.entry(to).or_default() += 1;
    }
    let free = takers.iter().filter(|(_, count)| **count == 0);
    let mut free: Vec<&Id> = free.map(|(id, _)| *id).collect();
    while let Some(id) = free.pop() {
        takers.remove(id);
        for to in found.get(id).into_iter().flat_map(taken) {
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

/// Whether cargo would keep `lock` as it is.
pub(super) fn check(lock: &Lock, packages: &Packages) -> Result<(), String> {
    checked(lock, packages).map(drop)
}

/// What `old` changes at `version`, when nothing else has to.
pub(super) fn change(
    lock: &Lock,
    packages: &Packages,
    old: &Id,
    version: &str,
    checksum: &str,
) -> Result<LockChange, String> {
    let found = checked(lock, packages)
        .map_err(|why| format!("taka does not resolve this lock file as cargo does: {why}"))?;
    let not_locked = || format!("{} is not locked", old.label());
    let asked = &found.get(old).ok_or_else(not_locked)?.asked;
    let entry = lock.packages.get(old).ok_or_else(not_locked)?;
    let new = Id {
        version: version_of(version)?,
        ..old.clone()
    };
    let used = package(packages, &new)?.used(asked);
    let mut takes = BTreeSet::new();
    for (needs, _) in used.map_err(|why| format!("{} {why}", new.label()))? {
        let named = entry.dependencies.iter().find(|to| needs.fits(to));
        let to = named.or_else(|| lock.packages.keys().rfind(|to| needs.fits(to)));
        let to = to.ok_or_else(|| needs.unmet(&new, "which no locked version fits"))?;
        takes.insert(to.clone());
    }
    let labels = |of: &BTreeSet<Id>, but: &BTreeSet<Id>| -> Vec<String> {
        of.difference(but).map(Id::label).collect()
    };
    let added = labels(&takes, &entry.dependencies);
    let dropped = labels(&entry.dependencies, &takes);
    let change = LockChange {
        added,
        dropped,
        ..LockChange::default()
    };
    let (after, moves) = lock.applied(old, version, Some(checksum), &change)?;
    check(&after, packages)?;
    Ok(lock.changes(&after, old, &moves))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// A lock file from lines of `name version: dependency, dependency`. A `*` before the name is
    /// for a member.
    fn locked(entries: &str) -> Lock {
        let mut text = "version = 4\n".to_string();
        let mut entries: Vec<_> = entries.lines().collect();
        entries.sort_by_key(|line| line.trim_start_matches('*').split(':').next());
        for line in entries {
            let (id, dependencies) = line.split_once(':').unwrap();
            let (name, version) = id.split_once(' ').unwrap();
            let member = name.strip_prefix('*');
            let name = member.unwrap_or(name);
            text += &format!("\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n");
            if member.is_none() {
                let source = CRATES_IO[0];
                text += &format!("source = \"{source}\"\nchecksum = \"{PIN}\"\n");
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
    fn index(lines: &str) -> Vec<(Id, Package)> {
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
            (id, listed(&serde_json::from_value(line).unwrap()).unwrap())
        });
        read.collect()
    }

    fn packages<'a>(members: &'a Members, index: &'a [(Id, Package)]) -> Packages<'a> {
        let own = members.packages.iter().map(|((name, version), package)| {
            let id = Id {
                name: name.clone(),
                version: version.clone(),
                source: None,
            };
            (id, package)
        });
        own.chain(index.iter().map(|(id, package)| (id.clone(), package)))
            .collect()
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
            let why = check(&locked(lock), &packages(&members, &index));
            let why = why.err().unwrap_or_default();
            let as_expected = why.contains(expected) && why.is_empty() == expected.is_empty();
            assert!(as_expected, "{dependencies}\n{lock}\n{lines}\n{why:?}");
        }
        // Cargo rewrites the sparse source.
        let sparse = locked(with_o).text().replace(CRATES_IO[0], CRATES_IO[1]);
        let (members, mut index) = (app(go), index(&strong));
        for (id, _) in &mut index {
            id.source = Some(CRATES_IO[1].into());
        }
        let why = check(&Lock::read(&sparse).unwrap(), &packages(&members, &index));
        assert!(why.unwrap_err().contains("needs d"));
        // No checksum, another one, and one on a member.
        let text = locked(with_o).text();
        let pin = format!("checksum = \"{PIN}\"\n");
        let index = super::tests::index(&strong);
        for text in [
            text.replacen(&pin, "", 1),
            text.replacen(PIN, &"b".repeat(64), 1),
            text.replacen("0.1.0\"\n", &format!("0.1.0\"\n{pin}"), 1),
        ] {
            let why = check(&Lock::read(&text).unwrap(), &packages(&members, &index));
            assert!(why.unwrap_err().contains("checksum"), "{text}");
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
        assert_eq!(check(&lock, &packages(&found, &index)), Ok(()));

        let alone = "[package]\nname = \"app\"\n[dependencies]\nn = { path = \"n\" }";
        let excluding = format!("{alone}\n[workspace]\nexclude = [\"./n\"]");
        let member = "[package]\nname = \"n\"";
        let newer = format!("{member}\nversion = \"1.0.0\"");
        let git = "[package]\nname = \"n\"\n[dependencies]\na = { git = \"https://a.example/a\" }";
        for (root, others, expected) in [
            (alone, vec![("repo/n/Cargo.toml", member)], "not a member"),
            (
                &excluding,
                vec![("repo/n/Cargo.toml", member)],
                "not a member",
            ),
            (
                "[workspace]",
                vec![("repo/n/Cargo.toml", member), ("repo/o/Cargo.toml", &newer)],
                "two manifests are of n",
            ),
            ("[workspace]", vec![("repo/n/Cargo.toml", git)], FOREIGN),
        ] {
            let files: Vec<_> = [("repo/Cargo.toml", root)]
                .into_iter()
                .chain(others)
                .collect();
            let why = read(&files).err().unwrap_or_default();
            assert!(why.contains(expected), "{root}: {why:?}");
        }
    }

    #[test]
    fn change_touches_one_entry() {
        let texts = |list: &[&str]| list.iter().map(|t| t.to_string()).collect::<Vec<_>>();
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
        type Lists<'a> = [&'a [&'a str]; 3];
        let rows: Vec<(&str, &str, String, Result<Lists, &str>)> = vec![
            (p, with_d, from_to(needs_d, needs_d, d), Ok([&[], &[], &[]])),
            (
                p,
                with_d,
                from_to(needs_d, "{}", d),
                Ok([&[], &["d 1.0.0"], &["d 1.0.0", "o 1.0.0"]]),
            ),
            (
                "p = \"1\"\nd = \"1\"",
                "*app 0.1.0:d,p\nd 1.0.0:o\no 1.0.0:\np 1.0.0:d",
                from_to(needs_d, "{}", d),
                Ok([&[], &["d 1.0.0"], &[]]),
            ),
            (
                "p = \"1\"\nd = \"1\"\ne = { package = \"d\", version = \"2\" }",
                "*app 0.1.0:d 1.0.0,d 2.0.0,p\nd 1.0.0:\nd 2.0.0:\np 1.0.0:",
                from_to("{}", &wants(">=1"), ds),
                Ok([&["d 2.0.0"], &[], &[]]),
            ),
            (
                "p = \"1\"\nd = \"1\"\ne = { package = \"d\", version = \"2\" }",
                "*app 0.1.0:d 1.0.0,d 2.0.0,p\nd 1.0.0:\nd 2.0.0:\np 1.0.0:d 1.0.0",
                from_to(needs_d, &wants("^2"), ds),
                Ok([&["d 2.0.0"], &["d 1.0.0"], &[]]),
            ),
            (
                p,
                "*app 0.1.0:p\np 1.0.0:",
                from_to("{}", needs_d, d),
                Err("p 1.1.0 needs d ^1, which no locked version fits"),
            ),
            (
                p,
                with_d,
                from_to(needs_d, &wants("^1.2"), d),
                Err("p 1.1.0 needs d ^1.2, which no locked version fits"),
            ),
            (
                "p = \"1\"\no = \"1\"",
                "*app 0.1.0:o,p\nd 1.0.0:\no 1.0.0:\np 1.0.0:d",
                from_to(needs_d, feature, d_feature),
                Err("d 1.0.0 needs o ^1, which its entry does not name"),
            ),
            (
                p,
                with_d,
                from_to("{}", "{}", d),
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
                Ok([&[], &[], &[]]),
            ),
        ];
        for (dependencies, lock, lines, expected) in rows {
            let (members, index) = (app(dependencies), index(&lines));
            let lock = locked(lock);
            let old = lock.entry("p", "1.0.0").unwrap();
            let found = change(&lock, &packages(&members, &index), &old, "1.1.0", PIN);
            match (found, expected) {
                (Ok(found), Ok([added, dropped, removed])) => {
                    let expected = LockChange {
                        added: texts(added),
                        dropped: texts(dropped),
                        removed: texts(removed),
                        ..LockChange::default()
                    };
                    assert_eq!(found, expected, "{lines}");
                }
                (Err(why), Err(expected)) => assert!(why.starts_with(expected), "{lines}\n{why}"),
                (found, expected) => panic!("{lines}\n{found:?}\n{expected:?}"),
            }
        }
    }
}
