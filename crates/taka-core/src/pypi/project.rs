//! `pyproject.toml` and `uv.lock`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use toml::Spanned;

use super::{FOREIGN, LOCK, MANIFEST, declared, dependency, file_name, normalise, unresolve};
use crate::ecosystem::ExtractedFile;
use crate::model::{Dependency, Location, PinSource};
use crate::parse::{line_at, toml_document};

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
}

/// The declarations, as they are without a lock file.
pub(super) fn manifest(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    let manifest: Manifest = toml_document(content)?;
    let uv = &manifest.tool.uv;
    let other_index = [
        &uv.index,
        &uv.index_url,
        &uv.extra_index_url,
        &uv.find_links,
    ]
    .iter()
    .any(|option| option.is_some());
    let directory = path.parent().unwrap_or(Path::new(""));
    let sources: BTreeMap<String, &toml::Value> = uv
        .sources
        .iter()
        .map(|(name, source)| (normalise(name), source))
        .collect();
    let own_name = manifest.project.name.as_deref().map(normalise);
    let project = &manifest.project;
    let lists = std::iter::once(&project.dependencies)
        .chain(project.optional_dependencies.values())
        .chain(manifest.dependency_groups.values());
    let mut found = Vec::new();
    for value in lists.flatten() {
        let Some(text) = value.get_ref().as_str() else {
            continue;
        };
        let location = Location {
            path: path.into(),
            line: line_at(content, value.span().start),
        };
        let mut dep = declared(text.trim(), location);
        let mut own = own_name.as_ref() == Some(&dep.name);
        let mut foreign = other_index;
        if let Some(source) = sources.get(&dep.name) {
            for source in source
                .as_array()
                .map_or(std::slice::from_ref(*source), Vec::as_slice)
            {
                let local = source.get("path").and_then(toml::Value::as_str);
                if source.get("workspace").is_some()
                    || local.is_some_and(|p| inside(directory, p).is_some())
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
    Ok(found)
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

/// `relative` from `directory`, when that stays inside the scanned root.
fn inside(directory: &Path, relative: &str) -> Option<PathBuf> {
    let mut at = directory.to_path_buf();
    for part in Path::new(relative).components() {
        match part {
            Component::Normal(name) => at.push(name),
            Component::CurDir => {}
            Component::ParentDir if at.pop() => {}
            _ => return None,
        }
    }
    Some(at)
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
    for package in lock.package.iter().filter(|p| p.own(directory).is_none()) {
        let location = Location {
            path: path.into(),
            line: line_at(content, package.name.span().start),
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

/// Each lock file speaks for the manifests of its project: the one beside it and those of
/// its workspace members. A direct dependency moves to its manifest line.
pub(super) fn pair(files: &mut [ExtractedFile]) {
    // For each lock file that was read: its index, the directories it speaks for and the
    // names of the project's own packages.
    let mut locks = Vec::new();
    for (index, file) in files.iter().enumerate() {
        if file_name(&file.path) != LOCK || file.dependencies.is_err() {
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
        locks.push((index, covered, own));
    }
    for index in 0..files.len() {
        let path = &files[index].path;
        if file_name(path) != MANIFEST {
            continue;
        }
        let directory = path.parent().unwrap_or(Path::new(""));
        // Its own lock file first, then that of its workspace.
        let beside = locks
            .iter()
            .find(|(lock, ..)| files[*lock].path.parent() == Some(directory));
        let covering = || locks.iter().find(|(_, c, _)| c.contains(directory));
        let Some((lock, _, own)) = beside.or_else(covering) else {
            continue;
        };
        // What could not be read stays an error.
        let Ok(declared) = &mut files[index].dependencies else {
            continue;
        };
        let declared = std::mem::take(declared);
        let lock_path = files[*lock].path.clone();
        let Ok(locked) = &mut files[*lock].dependencies else {
            continue;
        };
        let mut unlisted = Vec::new();
        for mut dep in declared {
            let mut listed = own.contains(&dep.name);
            for found in locked.iter_mut().filter(|l| l.name == dep.name) {
                listed = true;
                let here = found.location.as_ref().is_some_and(|l| l.path == lock_path);
                if here && !found.transitive {
                    found.location = dep.location.clone();
                    found.raw = dep.raw.clone();
                }
            }
            if !listed {
                if dep.foreign.is_none() {
                    unresolve(&mut dep, "not in uv.lock");
                }
                unlisted.push(dep);
            }
        }
        files[index].dependencies = Ok(unlisted);
    }
}
