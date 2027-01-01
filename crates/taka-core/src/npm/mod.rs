//! JavaScript packages used by npm and pnpm.

mod lock;
mod manifest;
mod pnpm;
mod registry;

use manifest::Declared;
use registry::Document;

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde::Deserialize;
use serde_json::Value;

use crate::ecosystem::{Ecosystem, ExtractedFile, Net, by_name, lock_not_read};
use crate::fetch::{SourceError, host_of};
use crate::model::{
    DateOrigin, Dated, Dependency, EcosystemId, Location, NO_RELEASE_DATE, PinSource, Reference,
    Release, Signal,
};
use crate::parse::{MAX_BYTES, MAX_LOCKFILE_BYTES, inside, yaml_documents};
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

/// Names as declared, with the index in `Lock::dependencies`: none for the project's own code.
type Direct = Vec<(String, Option<usize>)>;

/// What a lock file holds.
#[derive(Default)]
struct Lock {
    dependencies: Vec<Dependency>,
    /// By directory of the project's own manifests, relative to the lock file's: what they
    /// declare and the lock file accounts for.
    importers: Vec<(String, Direct)>,
    /// Those whose registry the lock file does not say.
    unsaid: Vec<usize>,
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

/// Refuses a directory no project has: each of its levels is searched, for each dependency.
fn check_directory(path: &str) -> Result<(), String> {
    if path.len() > 4096 || path.matches('/').count() > 100 {
        return Err("a directory is longer than 4096 bytes or deeper than 100 levels".into());
    }
    Ok(())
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
        locked: None,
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
    places: &Places,
    dir: &Path,
    dependencies: impl IntoIterator<Item = &'a mut Dependency>,
) {
    let (mut npmrc, mut workspace) = (Registries::new(), Registries::new());
    let mut unread = false;
    // The nearest comes last, so that it wins.
    let dirs: Vec<&Path> = dir.ancestors().collect();
    for dir in dirs.into_iter().rev() {
        for name in [NPMRC, WORKSPACE] {
            let Some(&at) = places.get(&dir.join(name)) else {
                continue;
            };
            let file = &files[at];
            let read = file.dependencies.is_ok()
                && if name == NPMRC {
                    read_npmrc(&file.content, &mut npmrc);
                    true
                } else {
                    read_workspace(&file.content, &mut workspace).is_ok()
                };
            unread |= !read;
        }
    }
    for dep in dependencies {
        let scope = dep.name.split_once('/').map(|(scope, _)| scope);
        let elsewhere = [&npmrc, &workspace].into_iter().any(|registries| {
            let scoped = scope.and_then(|scope| registries.get(scope));
            scoped.or_else(|| registries.get("")) == Some(&false)
        });
        // An unread file may name a private registry for any name: none is sent.
        if unread || elsewhere {
            dep.foreign = Some(NOT_NPM.into());
        }
    }
}

/// The range of an unresolved declaration, when `semver` reads it as npm does.
fn range(dep: &Dependency) -> Option<semver::VersionReq> {
    let spec = dep.raw.strip_prefix(&dep.name)?.strip_prefix('@')?.trim();
    // To npm `1.2` is `1.2.x`, to `semver` it is `^1.2`.
    let partial =
        spec.matches('.').count() == 1 && spec.chars().all(|c| c.is_ascii_digit() || c == '.');
    let tilde = if partial { "~" } else { "" };
    semver::VersionReq::parse(&format!("{tilde}{spec}")).ok()
}

/// Where each path is in the list of files.
type Places = HashMap<PathBuf, usize>;

/// For a manifest: its lock file, and what it declares, less what a lock file accounts for.
type Covered = (PathBuf, Vec<Declared>);

/// Gives the direct dependencies of the lock file at `index` their line in a manifest, and notes
/// in `covered` what it speaks for in each manifest.
fn pair_lock(
    files: &mut [ExtractedFile],
    places: &Places,
    index: usize,
    covered: &mut BTreeMap<usize, Covered>,
) {
    let path = files[index].path.clone();
    // Read again for what `extract` cannot answer: which manifest declares what.
    let Ok(mut lock) = read_lock(&path, &files[index].content) else {
        return;
    };
    let unsaid = lock.dependencies.iter_mut().enumerate();
    let unsaid = unsaid.filter(|(at, _)| lock.unsaid.binary_search(at).is_ok());
    let unsaid = unsaid.map(|(_, dep)| dep);
    apply_registries(files, places, directory(&path), unsaid);
    for &(child, parent) in &lock.bundled {
        if let Some(why) = lock.dependencies[parent].foreign.clone() {
            lock.dependencies[child].foreign = Some(why);
        }
    }
    // One directory can be written in many ways: each manifest is handled once.
    let mut manifests: BTreeMap<usize, HashMap<String, Option<usize>>> = BTreeMap::new();
    for (importer, direct) in lock.importers {
        let manifest = inside(directory(&path), &importer).map(|dir| dir.join(MANIFEST));
        if let Some(&at_file) = manifest.and_then(|manifest| places.get(&manifest)) {
            manifests.entry(at_file).or_default().extend(direct);
        }
    }
    let locked = by_name(&lock.dependencies, |name| name.into());
    let mut moved = vec![false; lock.dependencies.len()];
    for (at_file, direct) in manifests {
        let file = &files[at_file];
        // What could not be read stays an error.
        if file.dependencies.is_err() {
            continue;
        }
        let (by, declared) = match covered.entry(at_file) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => match manifest::declared(&file.path, &file.content) {
                Ok(declared) => entry.insert((PathBuf::new(), declared)),
                Err(_) => continue,
            },
        };
        by.clone_from(&path);
        for Declared {
            name,
            dependency,
            accounted,
        } in declared
        {
            let found = match direct.get(name) {
                // The project's own code.
                Some(None) => {
                    *accounted |= dependency.foreign.is_none();
                    continue;
                }
                Some(Some(at)) => vec![*at],
                // Locked for another package only.
                None => {
                    let transitive = locked
                        .get(&dependency.name)
                        .map(|[_, transitive]| transitive);
                    let exact = &dependency.reference.version;
                    let range = dependency.reference.unresolved.then(|| range(dependency));
                    let fits = |at: &usize| {
                        let locked = &lock.dependencies[*at].reference.version;
                        match &range {
                            // A range that cannot be evaluated takes nothing.
                            Some(range) => range.as_ref().is_some_and(|range| {
                                let locked = locked.as_deref();
                                let locked = locked.and_then(|v| semver::Version::parse(v).ok());
                                locked.is_some_and(|v| range.matches(&v))
                            }),
                            None => exact.is_none() || locked == exact,
                        }
                    };
                    transitive
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(fits)
                        .collect()
                }
            };
            // A public package of the same name does not speak for a foreign declaration.
            let foreign = |at: &usize| lock.dependencies[*at].foreign.is_some();
            if found.is_empty() || (dependency.foreign.is_some() && !found.iter().any(foreign)) {
                continue;
            }
            *accounted = true;
            for at in found {
                if !std::mem::replace(&mut moved[at], true) {
                    lock.dependencies[at].transitive = false;
                    lock.dependencies[at].location = dependency.location.clone();
                }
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
            MANIFEST => {
                let declared = manifest::declared(path, content)?.into_iter();
                Ok(declared.map(|d| d.dependency).collect())
            }
            _ => Ok(read_lock(path, content)?.dependencies),
        }
    }

    fn pair(&self, files: &mut [ExtractedFile]) {
        let paths = files.iter().map(|file| file.path.clone());
        let places: Places = paths.zip(0..).collect();
        let mut covered = BTreeMap::new();
        // The directories of the lock files that could not be read, and of such manifests: one
        // may be the workspace's, and its `overrides` can take a name elsewhere.
        let (mut refused, mut unread) = (Vec::new(), Vec::new());
        for index in 0..files.len() {
            let file = &files[index];
            let is_lock = LOCKFILES.contains(&file_name(&file.path));
            match file.dependencies {
                Ok(_) if is_lock => pair_lock(files, &places, index, &mut covered),
                Err(_) if is_lock => refused.push(directory(&file.path).to_path_buf()),
                Err(_) if file_name(&file.path) == MANIFEST => {
                    unread.push(directory(&file.path).to_path_buf());
                }
                _ => {}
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
            let lock = covered.remove(&index).map(|(lock, declared)| {
                let left = declared.into_iter().filter(|d| !d.accounted);
                dependencies = left.map(|d| d.dependency).collect();
                for dep in dependencies.iter_mut().filter(|d| d.reference.unresolved) {
                    dep.unresolved_reason = Some(format!("not in {}", file_name(&lock)));
                }
                lock
            });
            if lock.is_none() && refused.iter().any(|dir| path.starts_with(dir)) {
                lock_not_read(&mut dependencies);
            }
            apply_registries(files, &places, directory(&path), &mut dependencies);
            // A manifest can be outside its lock file's directory.
            if let Some(lock) = lock {
                apply_registries(files, &places, directory(&lock), &mut dependencies);
            }
            if unread.iter().any(|dir| path.starts_with(dir)) {
                for dep in &mut dependencies {
                    dep.foreign = Some(NOT_NPM.into());
                }
            }
            files[index].dependencies = Ok(dependencies);
        }
    }

    fn settings(&self) -> &'static [&'static str] {
        &[NPMRC, WORKSPACE, MANIFEST]
    }

    fn routed(&self, name: &str, file: &ExtractedFile) -> Option<String> {
        let manifest = file_name(&file.path) == MANIFEST;
        let routed = manifest && manifest::routed(&file.path, &file.content, name);
        routed.then(|| NOT_NPM.into())
    }

    fn declare(&self, dep: &Dependency, _: &[ExtractedFile]) -> Option<(&'static str, String)> {
        let version = dep.reference.version.as_deref()?;
        let manifest = serde_json::json!({ "dependencies": { &dep.name: version } });
        Some((MANIFEST, manifest.to_string()))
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
                unusable: None,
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
