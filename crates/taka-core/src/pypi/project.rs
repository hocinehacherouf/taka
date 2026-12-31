//! `pyproject.toml` and `uv.lock`.

use std::cmp::Ordering::{self, Equal, Greater, Less};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use toml::Spanned;

use super::{
    FOREIGN, LOCK, MANIFEST, NO_LOCK, all_foreign, declared, dependency, file_name, normalise,
};
use crate::ecosystem::{ExtractedFile, by_name, lock_not_read};
use crate::model::{Dependency, Location, PinSource};
use crate::parse::{Lines, inside, toml_document};
use crate::version::VersionOrder;

const REGISTRY: &str = "https://pypi.org/simple";

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Manifest {
    project: Project,
    /// A table of it, such as `include-group`, names no package.
    dependency_groups: BTreeMap<String, Vec<Spanned<toml::Value>>>,
    tool: Tool,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Project {
    name: Option<String>,
    dependencies: Vec<Spanned<toml::Value>>,
    optional_dependencies: BTreeMap<String, Vec<Spanned<toml::Value>>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Tool {
    uv: Uv,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Uv {
    index: Option<toml::Value>,
    index_url: Option<toml::Value>,
    extra_index_url: Option<toml::Value>,
    find_links: Option<toml::Value>,
    /// A table, or a list of them with markers.
    sources: BTreeMap<String, toml::Value>,
    /// The index options of `uv pip`, which can be set apart.
    pip: Option<Box<Uv>>,
    workspace: Option<toml::Value>,
}

impl Uv {
    fn names_index(&self) -> bool {
        let options = [
            &self.index,
            &self.index_url,
            &self.extra_index_url,
            &self.find_links,
        ];
        options.iter().any(|option| option.is_some())
            || self.pip.as_ref().is_some_and(|pip| pip.names_index())
    }
}

/// Whether a `uv.toml`, which holds what `[tool.uv]` does, names another index.
pub(super) fn settings(content: &str) -> Result<bool, String> {
    Ok(toml_document::<Uv>(content)?.names_index())
}

/// Whether the `[tool.uv]` of a `pyproject.toml` names another index.
pub(super) fn manifest_settings(content: &str) -> Result<bool, String> {
    Ok(toml_document::<Manifest>(content)?.tool.uv.names_index())
}

/// Whether `[tool.uv.sources]` says where `name`, normalised, comes from.
pub(super) fn sourced(content: &str, name: &str) -> bool {
    toml_document::<Manifest>(content)
        .is_ok_and(|m| m.tool.uv.sources.keys().any(|key| normalise(key) == name))
}

/// Whether the specifier of the requirement `text` admits `version`. What cannot be evaluated,
/// such as a wildcard or `===`, admits none.
fn admits(text: &str, version: &str) -> bool {
    let text = text.split(';').next().unwrap_or_default();
    let Some(at) = text.find(['<', '>', '=', '!', '~']) else {
        return true;
    };
    let clauses = text[at..].trim_end_matches([')', ' ', '\t']).split(',');
    clauses.map(str::trim).all(|clause| {
        let end = clause.find(|c: char| !"<>=!~".contains(c));
        let (operator, wanted) = clause.split_at(end.unwrap_or(clause.len()));
        let wanted = wanted.trim();
        let Some(found) = VersionOrder::Pep440.compare(version, wanted) else {
            return false;
        };
        let is = |one_of: &[Ordering]| one_of.contains(&found);
        match operator {
            "==" => is(&[Equal]),
            "!=" => is(&[Less, Greater]),
            ">=" => is(&[Equal, Greater]),
            "<=" => is(&[Less, Equal]),
            ">" => is(&[Greater]),
            "<" => is(&[Less]),
            "~=" => is(&[Equal, Greater]) && same_series(version, wanted),
            _ => false,
        }
    })
}

/// The second half of `~=`: all of `wanted` but its last number starts `version`.
fn same_series(version: &str, wanted: &str) -> bool {
    let numbers = |v: &str| {
        v.split('.')
            .map(|n| n.parse().ok())
            .collect::<Vec<Option<u64>>>()
    };
    let (version, mut wanted) = (numbers(version), numbers(wanted));
    // shortcut: plain numbers only; a pre or post release here leaves the range unresolved.
    wanted.len() > 1 && wanted.iter().all(Option::is_some) && {
        wanted.pop();
        wanted
            .iter()
            .enumerate()
            .all(|(i, n)| version.get(i).unwrap_or(&Some(0)) == n)
    }
}

/// The declarations, as they are without a lock file.
pub(super) fn manifest(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    let (mut found, other_index) = declarations(path, content, None)?;
    if other_index {
        all_foreign(&mut found);
    }
    Ok(found)
}

/// The declarations, foreign by their own source, and whether another index is named for what
/// no lock file says more of. The `root` of a workspace, in the directory beside it, has index
/// options and sources that hold for its members too.
fn declarations(
    path: &Path,
    content: &str,
    root: Option<(&Path, &Uv)>,
) -> Result<(Vec<Dependency>, bool), String> {
    let manifest: Manifest = toml_document(content)?;
    let uv = &manifest.tool.uv;
    let other_index = uv.names_index() || root.is_some_and(|(_, root)| root.names_index());
    let directory = path.parent().unwrap_or(Path::new(""));
    // By name, with the directory a `path` source starts from. The member's own come last,
    // so that they win.
    let sources: BTreeMap<String, (&Path, &toml::Value)> = root
        .into_iter()
        .chain([(directory, uv)])
        .flat_map(|(from, uv)| {
            let sources = uv.sources.iter();
            sources.map(move |(name, source)| (normalise(name), (from, source)))
        })
        .collect();
    let own_name = manifest.project.name.as_deref().map(normalise);
    let project = &manifest.project;
    let lists = std::iter::once(&project.dependencies)
        .chain(project.optional_dependencies.values())
        .chain(manifest.dependency_groups.values());
    let mut found = Vec::new();
    let lines = Lines::new(content);
    for value in lists.flatten() {
        let Some(text) = value.get_ref().as_str() else {
            continue;
        };
        let location = Location {
            path: path.into(),
            line: lines.at(value.span().start),
        };
        let mut dep = declared(text.trim(), location);
        let mut own = own_name.as_ref() == Some(&dep.name);
        let mut foreign = false;
        if let Some((from, source)) = sources.get(&dep.name) {
            for source in source
                .as_array()
                .map_or(std::slice::from_ref(*source), Vec::as_slice)
            {
                let local = source.get("path").and_then(toml::Value::as_str);
                if source.get("workspace").is_some()
                    || local.is_some_and(|p| inside(from, p).is_some())
                {
                    own = true;
                } else {
                    foreign = true;
                }
            }
        }
        if foreign {
            dep.foreign = Some(FOREIGN.into());
        }
        if foreign || !own {
            found.push(dep);
        }
    }
    Ok((found, other_index))
}

#[derive(Deserialize)]
struct Head {
    version: i64,
}

#[derive(Deserialize)]
struct Lock {
    #[serde(default)]
    package: Vec<Package>,
    /// What a workspace root without a project of its own asks for.
    #[serde(default)]
    manifest: Root,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Root {
    requirements: Vec<Edge>,
    dependency_groups: BTreeMap<String, Vec<Edge>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Package {
    name: Spanned<String>,
    version: Option<String>,
    source: Source,
    #[serde(default)]
    dependencies: Vec<Edge>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, Vec<Edge>>,
    #[serde(default)]
    dev_dependencies: BTreeMap<String, Vec<Edge>>,
    sdist: Option<Artifact>,
    #[serde(default)]
    wheels: Vec<Artifact>,
}

#[derive(Deserialize)]
struct Edge {
    name: String,
    /// Given when the lock file has several versions of the package.
    version: Option<String>,
}

#[derive(Deserialize)]
struct Artifact {
    hash: Option<String>,
}

#[derive(Deserialize)]
struct Source {
    registry: Option<String>,
    editable: Option<String>,
    directory: Option<String>,
    r#virtual: Option<String>,
    path: Option<String>,
}

impl Package {
    /// The directory of a package of the project itself: one with a local source inside the
    /// scanned root. `lock` is the directory of the lock file.
    fn own(&self, lock: &Path) -> Option<PathBuf> {
        let source = &self.source;
        let local = [
            &source.editable,
            &source.r#virtual,
            &source.directory,
            &source.path,
        ];
        local.into_iter().flatten().find_map(|p| inside(lock, p))
    }
}

fn read_lock(content: &str) -> Result<Lock, String> {
    let head: Head = toml_document(content)?;
    if head.version != 1 {
        return Err(format!("version {} is not read", head.version));
    }
    toml_document(content)
}

/// One dependency per locked package that is not the project's own.
pub(super) fn lock(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    let lock = read_lock(content)?;
    let directory = path.parent().unwrap_or(Path::new(""));
    let own = lock.package.iter().filter(|p| p.own(directory).is_some());
    let asked: Vec<&Edge> = own
        .flat_map(|p| {
            let groups = p
                .optional_dependencies
                .values()
                .chain(p.dev_dependencies.values());
            p.dependencies.iter().chain(groups.flatten())
        })
        .chain(&lock.manifest.requirements)
        .chain(lock.manifest.dependency_groups.values().flatten())
        .collect();
    let mut direct: BTreeMap<String, Vec<Option<&str>>> = BTreeMap::new();
    for edge in asked {
        let versions = direct.entry(normalise(&edge.name)).or_default();
        versions.push(edge.version.as_deref());
    }
    let mut found = Vec::new();
    let lines = Lines::new(content);
    for package in lock.package.iter().filter(|p| p.own(directory).is_none()) {
        let location = Location {
            path: path.into(),
            line: lines.at(package.name.span().start),
        };
        let name = package.name.get_ref();
        let version = package.version.as_deref();
        let raw = format!("{name}=={}", version.unwrap_or("?"));
        let mut dep = dependency(name, &raw, Some(location));
        dep.reference.version = package.version.clone();
        let sdist = package.sdist.as_ref().and_then(|a| a.hash.clone());
        dep.reference.pin = sdist.or_else(|| package.wheels.iter().find_map(|a| a.hash.clone()));
        dep.reference.pin_source = dep.reference.pin.as_ref().map(|_| PinSource::Lockfile);
        dep.transitive = !direct
            .get(&dep.name)
            .is_some_and(|versions| versions.iter().any(|v| v.is_none() || *v == version));
        let registry = package.source.registry.as_deref();
        if registry.map(|r| r.trim_end_matches('/')) != Some(REGISTRY) {
            dep.foreign = Some(FOREIGN.into());
        }
        found.push(dep);
    }
    Ok(found)
}

/// The `[tool.uv]` of each workspace root, by directory. A manifest that cannot be read may be
/// one, and name an index.
fn roots(files: &[ExtractedFile]) -> BTreeMap<PathBuf, Uv> {
    let manifests = files.iter().filter(|f| file_name(&f.path) == MANIFEST);
    manifests
        .filter_map(|file| {
            let read = file.dependencies.as_ref().ok();
            let read = read.and_then(|_| toml_document::<Manifest>(&file.content).ok());
            let uv = match read {
                Some(manifest) => manifest.tool.uv,
                None => Uv {
                    index: Some(true.into()),
                    workspace: Some(true.into()),
                    ..Uv::default()
                },
            };
            let directory = file.path.parent()?.to_path_buf();
            uv.workspace.is_some().then_some((directory, uv))
        })
        .collect()
}

/// Each lock file speaks for the manifests of its project: the one beside it and those of
/// its workspace members. A direct dependency moves to its manifest line. A workspace member
/// takes the index options and sources of the nearest workspace root above it, listed as a
/// member or not: too many reviews rather than a name told to PyPI.
pub(super) fn pair(files: &mut [ExtractedFile]) {
    let roots = roots(files);
    // For each lock file that was read: its index, the directories it speaks for and the
    // names of the project's own packages.
    let mut locks = Vec::new();
    // The directories of those that could not be read.
    let mut refused = Vec::new();
    for (index, file) in files.iter().enumerate() {
        if file_name(&file.path) != LOCK {
            continue;
        }
        if file.dependencies.is_err() {
            refused.extend(file.path.parent().map(Path::to_path_buf));
            continue;
        }
        let Ok(lock) = read_lock(&file.content) else {
            continue;
        };
        let directory = file.path.parent().unwrap_or(Path::new(""));
        let mut covered = BTreeSet::from([directory.to_path_buf()]);
        let mut own = BTreeSet::new();
        for package in &lock.package {
            if let Some(member) = package.own(directory) {
                covered.insert(member);
                own.insert(normalise(package.name.get_ref()));
            }
        }
        // Before any entry moves: which are direct is what the lock file says.
        let locked = file.dependencies.as_deref().unwrap_or_default();
        let places = by_name(locked, |name| name.into());
        locks.push((index, covered, own, places));
    }
    for index in 0..files.len() {
        let file = &files[index];
        // What could not be read stays an error.
        if file_name(&file.path) != MANIFEST || file.dependencies.is_err() {
            continue;
        }
        let directory = file.path.parent().unwrap_or(Path::new(""));
        let mut above = directory.ancestors().skip(1);
        let root = above.find_map(|above| Some((above, roots.get(above)?)));
        let Ok((mut left, other_index)) = declarations(&file.path, &file.content, root) else {
            continue;
        };
        // Its own lock file first, then that of its workspace.
        let beside = locks
            .iter()
            .find(|(lock, ..)| files[*lock].path.parent() == Some(directory));
        let covering = || locks.iter().find(|(_, c, ..)| c.contains(directory));
        if let Some((lock, _, own, places)) = beside.or_else(covering) {
            let lock_path = files[*lock].path.clone();
            if let Ok(locked) = &mut files[*lock].dependencies {
                left.retain_mut(|dep| {
                    if dep.foreign.is_none() && own.contains(&dep.name) {
                        return false;
                    }
                    let found: Vec<usize> = match places.get(&dep.name) {
                        Some([direct, _]) if !direct.is_empty() => direct.clone(),
                        // Locked for another package only: the declaration must admit it.
                        Some([_, transitive]) => {
                            let fits = |at: &usize| {
                                let version = locked[*at].reference.version.as_deref();
                                version.is_some_and(|v| admits(&dep.raw, v))
                            };
                            transitive.iter().copied().filter(fits).collect()
                        }
                        None => Vec::new(),
                    };
                    // A public package of the same name does not speak for a foreign one.
                    let foreign = |at: &usize| locked[*at].foreign.is_some();
                    if found.is_empty() || (dep.foreign.is_some() && !found.iter().any(foreign)) {
                        if dep.unresolved_reason.as_deref() == Some(NO_LOCK) {
                            dep.unresolved_reason = Some("not in uv.lock".into());
                        }
                        return true;
                    }
                    for at in found {
                        let entry = &mut locked[at];
                        entry.transitive = false;
                        if entry.location.as_ref().is_some_and(|l| l.path == lock_path) {
                            entry.location = dep.location.clone();
                            entry.raw = dep.raw.clone();
                        }
                    }
                    false
                });
            }
        } else if refused.iter().any(|r| directory.starts_with(r)) {
            lock_not_read(&mut left);
        }
        if other_index {
            all_foreign(&mut left);
        }
        files[index].dependencies = Ok(left);
    }
}
