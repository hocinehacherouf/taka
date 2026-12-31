//! JavaScript packages used by npm and pnpm.

mod lock;
mod manifest;
mod pnpm;
mod registry;

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use crate::ecosystem::{Ecosystem, ExtractedFile, Net};
use crate::fetch::{SourceError, host_of};
use crate::model::{
    DateOrigin, Dated, Dependency, EcosystemId, Location, NO_RELEASE_DATE, PinSource, Reference,
    Release, Signal,
};
use crate::parse::{MAX_BYTES, MAX_LOCKFILE_BYTES};
use crate::version::VersionOrder;

const MANIFEST: &str = "package.json";
const NPMRC: &str = ".npmrc";
const PNPM_LOCK: &str = "pnpm-lock.yaml";
const LOCKFILES: [&str; 3] = ["package-lock.json", "npm-shrinkwrap.json", PNPM_LOCK];
const HOST: &str = "registry.npmjs.org";
/// Why a package is `source-not-assessed`.
const NOT_NPM: &str = "not from registry.npmjs.org";

pub struct Npm;

/// What a lock file holds.
#[derive(Default)]
struct Lock {
    dependencies: Vec<Dependency>,
    /// The directories of the project's own manifests, relative to the lock file's.
    importers: Vec<String>,
    /// Those whose registry the lock file does not say.
    unsaid: Vec<usize>,
    /// What those manifests declare: importer, name as declared, index in `dependencies`.
    direct: Vec<(String, String, usize)>,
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

/// The registries the `.npmrc` files name: `""` or a scope, and whether it is the public one.
type Registries = BTreeMap<String, bool>;

fn read_npmrc(content: &str, registries: &mut Registries) {
    for line in content.lines() {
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

/// Marks what comes from another registry, for a dependency whose file does not say where it
/// comes from: the `.npmrc` at the root and then the one in `dir` do.
fn apply_npmrc<'a>(
    files: &[ExtractedFile],
    dir: &Path,
    dependencies: impl IntoIterator<Item = &'a mut Dependency>,
) {
    let mut registries = Registries::new();
    let mut dirs = vec![Path::new(""), dir];
    dirs.dedup();
    for dir in dirs {
        let path = dir.join(NPMRC);
        let Some(file) = files.iter().find(|f| f.path == path) else {
            continue;
        };
        match &file.dependencies {
            Ok(_) => read_npmrc(&file.content, &mut registries),
            // It may name a private registry: no name is sent.
            Err(_) => registries = Registries::from([(String::new(), false)]),
        }
    }
    for dep in dependencies {
        let scope = dep.name.split_once('/').map(|(scope, _)| scope);
        let scoped = scope.and_then(|scope| registries.get(scope));
        if scoped.or_else(|| registries.get("")) == Some(&false) {
            dep.foreign = Some(NOT_NPM.into());
        }
    }
}

/// Gives the direct dependencies of the lock file at `index` their line in a manifest, and
/// empties the manifests it speaks for.
fn pair_lock(files: &mut [ExtractedFile], index: usize) {
    let path = files[index].path.clone();
    // Read again for what `extract` cannot answer: which manifest declares what.
    let Ok(mut lock) = read_lock(&path, &files[index].content) else {
        return;
    };
    let unsaid = lock.dependencies.iter_mut().enumerate();
    let unsaid = unsaid.filter(|(at, _)| lock.unsaid.binary_search(at).is_ok());
    apply_npmrc(files, directory(&path), unsaid.map(|(_, dep)| dep));
    let mut moved = vec![false; lock.dependencies.len()];
    for importer in &lock.importers {
        let manifest: PathBuf = directory(&path).join(importer).join(MANIFEST);
        let Some(file) = files.iter_mut().find(|f| f.path == manifest) else {
            continue;
        };
        // What could not be read stays an error.
        if file.dependencies.is_err() {
            continue;
        }
        let Ok(declared) = manifest::declared(&file.content) else {
            continue;
        };
        for (_, name, at) in lock.direct.iter().filter(|(dir, ..)| dir == importer) {
            let found = declared.iter().find(|d| d.name == *name);
            if let Some(found) = found.filter(|_| !moved[*at]) {
                moved[*at] = true;
                lock.dependencies[*at].location = Some(Location {
                    path: manifest.clone(),
                    line: found.line,
                });
            }
        }
        file.dependencies = Ok(Vec::new());
    }
    files[index].dependencies = Ok(lock.dependencies);
}

impl Ecosystem for Npm {
    fn id(&self) -> EcosystemId {
        EcosystemId::Npm
    }

    fn matches(&self, path: &Path) -> bool {
        let name = file_name(path);
        (name == MANIFEST || name == NPMRC || LOCKFILES.contains(&name))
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
            MANIFEST => manifest::read(path, content),
            _ => Ok(read_lock(path, content)?.dependencies),
        }
    }

    fn pair(&self, files: &mut [ExtractedFile]) {
        for index in 0..files.len() {
            let file = &files[index];
            if LOCKFILES.contains(&file_name(&file.path)) && file.dependencies.is_ok() {
                pair_lock(files, index);
            }
        }
        for index in 0..files.len() {
            let path = files[index].path.clone();
            if file_name(&path) != MANIFEST {
                continue;
            }
            // Emptied when a lock file speaks for it.
            let Ok(mut dependencies) = files[index].dependencies.clone() else {
                continue;
            };
            apply_npmrc(files, directory(&path), &mut dependencies);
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
        let document = registry::document(&dep.name, net)?;
        let releases = document.versions.into_iter();
        Ok(releases
            .map(|(version, listed)| Release {
                version,
                withdrawn: listed.deprecated(),
                pin: listed.dist.integrity,
            })
            .collect())
    }

    fn date(&self, dep: &Dependency, version: &str, net: &Net) -> Signal<Dated> {
        let document = match registry::document(&dep.name, net) {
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
