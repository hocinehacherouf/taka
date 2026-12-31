//! JavaScript packages used by npm and pnpm.

mod lock;
mod manifest;
mod pnpm;
mod registry;

use registry::Document;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde::Deserialize;
use serde_json::Value;

use crate::ecosystem::{Ecosystem, ExtractedFile, Net, lock_not_read};
use crate::fetch::{SourceError, host_of};
use crate::model::{
    DateOrigin, Dated, Dependency, EcosystemId, Location, NO_RELEASE_DATE, PinSource, Reference,
    Release, Signal,
};
use crate::parse::{MAX_BYTES, MAX_LOCKFILE_BYTES, yaml_documents};
use crate::version::VersionOrder;

const MANIFEST: &str = "package.json";
const NPMRC: &str = ".npmrc";
const PNPM_LOCK: &str = "pnpm-lock.yaml";
const WORKSPACE: &str = "pnpm-workspace.yaml";
const LOCKFILES: [&str; 3] = ["package-lock.json", "npm-shrinkwrap.json", PNPM_LOCK];
const HOST: &str = "registry.npmjs.org";
/// Why a package is `source-not-assessed`.
const NOT_NPM: &str = "not from registry.npmjs.org";

/// Holds the package documents of one run.
#[derive(Default)]
pub struct Npm {
    documents: Mutex<HashMap<String, Arc<Document>>>,
}

/// What a lock file holds.
#[derive(Default)]
struct Lock {
    dependencies: Vec<Dependency>,
    /// The directories of the project's own manifests, relative to the lock file's.
    importers: Vec<String>,
    /// Those whose registry the lock file does not say.
    unsaid: Vec<usize>,
    /// What those manifests declare and the lock file accounts for: importer, name as declared,
    /// and the index in `dependencies`, none for the project's own code.
    direct: Vec<(String, String, Option<usize>)>,
    /// A bundled package and its parent, parents first: indexes in `dependencies`.
    bundled: Vec<(usize, usize)>,
}

fn file_name(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

fn directory(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new(""))
}

fn read_lock(path: &Path, content: &str) -> Result<Lock, String> {
    match file_name(path) {
        PNPM_LOCK => pnpm::read(path, content),
        _ => lock::read(path, content),
    }
}

/// Whether `relative`, seen from `base` under the scanned root, stays under the root.
fn inside(base: &Path, relative: &str) -> bool {
    let mut depth = 0_usize;
    base.join(relative).components().all(|part| match part {
        Component::CurDir => true,
        Component::Normal(name) => {
            depth += 1;
            name != "~"
        }
        Component::ParentDir => depth.checked_sub(1).map(|d| depth = d).is_some(),
        Component::RootDir | Component::Prefix(_) => false,
    })
}

/// Whether `url` is on the public registry, strictly by host.
fn is_public(url: &str) -> bool {
    let web = url.starts_with("https://") || url.starts_with("http://");
    web && host_of(url).eq_ignore_ascii_case(HOST)
}

/// A dependency whose version, when there is one, is exact.
fn dependency(
    name: &str,
    version: Option<String>,
    pin: Option<String>,
    path: &Path,
    line: u32,
    raw: String,
) -> Dependency {
    Dependency {
        ecosystem: EcosystemId::Npm,
        name: name.into(),
        reference: Reference {
            version,
            pin_source: pin.is_some().then_some(PinSource::Lockfile),
            pin,
            unresolved: false,
        },
        location: Some(Location {
            path: path.to_path_buf(),
            line,
        }),
        raw,
        transitive: false,
        unresolved_reason: None,
        foreign: None,
    }
}

/// The registries a project names: `""` or a scope, and whether it is the public one.
type Registries = BTreeMap<String, bool>;

fn read_npmrc(content: &str, registries: &mut Registries) {
    for line in content.trim_start_matches('\u{feff}').lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let scope = match key.strip_suffix(":registry") {
            Some(scope) if scope.starts_with('@') => scope,
            _ if key == "registry" => "",
            _ => continue,
        };
        let value = value.trim().trim_matches(['"', '\'']);
        registries.insert(scope.into(), is_public(value));
    }
}

/// The `registry` and `registries` of a `pnpm-workspace.yaml`. The latter maps a scope or
/// `default` to a URL, or a URL to the `scopes` it serves, `@` being the default.
fn read_workspace(content: &str, registries: &mut Registries) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Workspace {
        registry: Option<String>,
        registries: Option<BTreeMap<String, Value>>,
    }
    // What any of them routes elsewhere stays elsewhere.
    let mut route = |scope: &str, url: &str| {
        let scope = if matches!(scope, "@" | "default") {
            ""
        } else {
            scope
        };
        *registries.entry(scope.into()).or_insert(true) &= is_public(url);
    };
    let documents = yaml_documents::<Option<Workspace>>(content)?;
    for workspace in documents.into_iter().flatten() {
        if let Some(url) = &workspace.registry {
            route("", url);
        }
        for (key, value) in workspace.registries.into_iter().flatten() {
            match value.as_str() {
                Some(url) => route(&key, url),
                None => {
                    let scopes = value["scopes"].as_array().into_iter().flatten();
                    for scope in scopes.filter_map(Value::as_str) {
                        route(scope, &key);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Marks what comes from another registry, for a dependency whose file does not say where it
/// comes from: the `.npmrc` and `pnpm-workspace.yaml` from the root down to `dir` do.
fn apply_registries<'a>(
    files: &[ExtractedFile],
    dir: &Path,
    dependencies: impl IntoIterator<Item = &'a mut Dependency>,
) {
    let (mut npmrc, mut workspace) = (Registries::new(), Registries::new());
    // The nearest comes last, so that it wins.
    let dirs: Vec<&Path> = dir.ancestors().collect();
    for dir in dirs.into_iter().rev() {
        for name in [NPMRC, WORKSPACE] {
            let path = dir.join(name);
            let Some(file) = files.iter().find(|f| f.path == path) else {
                continue;
            };
            let read = file.dependencies.is_ok()
                && if name == NPMRC {
                    read_npmrc(&file.content, &mut npmrc);
                    true
                } else {
                    read_workspace(&file.content, &mut workspace).is_ok()
                };
            // It may name a private registry: no name is sent.
            if !read {
                workspace.insert(String::new(), false);
            }
        }
    }
    for dep in dependencies {
        let scope = dep.name.split_once('/').map(|(scope, _)| scope);
        let elsewhere = [&npmrc, &workspace].into_iter().any(|registries| {
            let scoped = scope.and_then(|scope| registries.get(scope));
            scoped.or_else(|| registries.get("")) == Some(&false)
        });
        if elsewhere {
            dep.foreign = Some(NOT_NPM.into());
        }
    }
}

/// For a manifest: the directory of its lock file, and the names that file accounts for.
type Accounted = (PathBuf, BTreeSet<String>);

/// Gives the direct dependencies of the lock file at `index` their line in a manifest, and notes
/// in `accounted` what it speaks for in each manifest.
fn pair_lock(
    files: &mut [ExtractedFile],
    index: usize,
    accounted: &mut BTreeMap<usize, Accounted>,
) {
    let path = files[index].path.clone();
    // Read again for what `extract` cannot answer: which manifest declares what.
    let Ok(mut lock) = read_lock(&path, &files[index].content) else {
        return;
    };
    let unsaid = lock.dependencies.iter_mut().enumerate();
    let unsaid = unsaid.filter(|(at, _)| lock.unsaid.binary_search(at).is_ok());
    apply_registries(files, directory(&path), unsaid.map(|(_, dep)| dep));
    for &(child, parent) in &lock.bundled {
        if let Some(why) = lock.dependencies[parent].foreign.clone() {
            lock.dependencies[child].foreign = Some(why);
        }
    }
    let mut moved = vec![false; lock.dependencies.len()];
    for importer in &lock.importers {
        let manifest: PathBuf = directory(&path).join(importer).join(MANIFEST);
        let Some(at_file) = files.iter().position(|f| f.path == manifest) else {
            continue;
        };
        // What could not be read stays an error.
        if files[at_file].dependencies.is_err() {
            continue;
        }
        let Ok(declared) = manifest::declared(&files[at_file].content) else {
            continue;
        };
        let (lock_dir, names) = accounted.entry(at_file).or_default();
        *lock_dir = directory(&path).to_path_buf();
        for (_, name, at) in lock.direct.iter().filter(|(dir, ..)| dir == importer) {
            names.insert(name.clone());
            let found = declared.iter().find(|d| d.name == *name);
            if let (Some(found), Some(at)) = (found, *at)
                && !moved[at]
            {
                moved[at] = true;
                lock.dependencies[at].location = Some(Location {
                    path: manifest.clone(),
                    line: found.line,
                });
            }
        }
    }
    files[index].dependencies = Ok(lock.dependencies);
}

impl Npm {
    /// A document can weigh tens of megabytes and is asked once per date: parsed once.
    fn document(&self, name: &str, net: &Net) -> Result<Arc<Document>, SourceError> {
        let documents = || {
            self.documents
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        if let Some(found) = documents().get(name) {
            return Ok(found.clone());
        }
        // Not held during the request: other packages go on.
        let document = Arc::new(registry::document(name, net)?);
        documents().insert(name.into(), document.clone());
        Ok(document)
    }
}

impl Ecosystem for Npm {
    fn id(&self) -> EcosystemId {
        EcosystemId::Npm
    }

    fn matches(&self, path: &Path) -> bool {
        let name = file_name(path);
        ([MANIFEST, NPMRC, WORKSPACE].contains(&name) || LOCKFILES.contains(&name))
            && !path.components().any(|c| c.as_os_str() == "node_modules")
    }

    fn max_bytes(&self, path: &Path) -> u64 {
        if LOCKFILES.contains(&file_name(path)) {
            MAX_LOCKFILE_BYTES
        } else {
            MAX_BYTES
        }
    }

    fn extract(&self, path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
        match file_name(path) {
            NPMRC => Ok(Vec::new()),
            WORKSPACE => read_workspace(content, &mut Registries::new()).map(|()| Vec::new()),
            MANIFEST => manifest::read(path, content, &BTreeSet::new()),
            _ => Ok(read_lock(path, content)?.dependencies),
        }
    }

    fn pair(&self, files: &mut [ExtractedFile]) {
        let mut accounted = BTreeMap::new();
        // The directories of the lock files that could not be read.
        let mut refused = Vec::new();
        for index in 0..files.len() {
            let file = &files[index];
            if !LOCKFILES.contains(&file_name(&file.path)) {
                continue;
            }
            match file.dependencies {
                Ok(_) => pair_lock(files, index, &mut accounted),
                Err(_) => refused.push(directory(&file.path).to_path_buf()),
            }
        }
        for index in 0..files.len() {
            let file = &files[index];
            if file_name(&file.path) != MANIFEST {
                continue;
            }
            let Ok(mut dependencies) = file.dependencies.clone() else {
                continue;
            };
            let path = file.path.clone();
            // What a lock file does not account for is judged as without one.
            let lock = accounted.get(&index);
            if let Some((_, names)) = lock {
                dependencies = manifest::read(&path, &file.content, names).unwrap_or(dependencies);
            } else if refused.iter().any(|dir| path.starts_with(dir)) {
                lock_not_read(&mut dependencies);
            }
            apply_registries(files, directory(&path), &mut dependencies);
            // A manifest can be outside its lock file's directory.
            if let Some((lock_dir, _)) = lock {
                apply_registries(files, lock_dir, &mut dependencies);
            }
            files[index].dependencies = Ok(dependencies);
        }
    }

    fn parse_arg(&self, arg: &str) -> Option<Dependency> {
        let (name, version) = arg.rsplit_once('@')?;
        if !registry::is_name(name) || !self.version_order().reads(version) {
            return None;
        }
        let version = Some(version.into());
        let mut dep = dependency(name, version, None, Path::new(""), 0, arg.into());
        dep.location = None;
        Some(dep)
    }

    fn version_order(&self) -> VersionOrder {
        VersionOrder::Semver
    }

    fn osv_ecosystem(&self) -> Option<&'static str> {
        Some("npm")
    }

    fn versions(&self, dep: &Dependency, net: &Net) -> Result<Vec<Release>, SourceError> {
        let document = self.document(&dep.name, net)?;
        let releases = document.versions.iter();
        Ok(releases
            .map(|(version, listed)| Release {
                version: version.clone(),
                withdrawn: listed.deprecated(),
                pin: listed.dist.integrity.clone(),
            })
            .collect())
    }

    fn date(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<Dated> {
        let document = match self.document(&dep.name, net) {
            Ok(document) => document,
            Err(error) => return Signal::Unknown(error.to_string()),
        };
        let time = document.time.get(version).and_then(|at| at.as_str());
        match time.and_then(|at| at.parse().ok()) {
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
        // A locked dependency's `raw` starts with its lock file, a declared one's does not.
        let file = dep.raw.split('#').next().unwrap_or_default();
        let lockfile = LOCKFILES.into_iter().find(|name| *name == file);
        let file = lockfile.unwrap_or(MANIFEST);
        Err(format!("taka does not write {file} yet"))
    }
}
