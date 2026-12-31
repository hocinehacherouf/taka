//! `pnpm-lock.yaml`, versions 6, 9 and 13.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;
use serde_saphyr::Spanned;

use super::{Direct, Lock, NOT_NPM, PNPM_LOCK, check_directory, dependency, directory, is_public};
use crate::model::Dependency;
use crate::parse::{inside, yaml_documents};

/// `{specifier, version}`; from version 13, the specifier alone when the version follows.
type Declared = Spanned<Value>;

/// By catalog, then by name: `{specifier, version}`.
type Catalogs = BTreeMap<String, BTreeMap<String, Value>>;

fn specifier(declared: &Value) -> Option<&str> {
    declared.as_str().or(declared["specifier"].as_str())
}

/// The version a dependency is at, peers left out. `None` when the lock file gives none.
fn resolved(name: &str, declared: &Value, catalogs: &Catalogs) -> Option<String> {
    if let Some(version) = declared["version"].as_str() {
        return Some(without_peers(version).into());
    }
    let specifier = specifier(declared)?;
    if specifier.starts_with("workspace:") {
        return None;
    }
    if let Some(catalog) = specifier.strip_prefix("catalog:") {
        let catalog = if catalog.is_empty() {
            "default"
        } else {
            catalog
        };
        let entry = catalogs.get(catalog)?.get(name)?;
        let version = entry["version"].as_str()?;
        let alias = entry["specifier"].as_str()?.strip_prefix("npm:");
        let alias = alias.and_then(|alias| split(alias).map(|(name, _)| name));
        return Some(match alias {
            Some(alias) => format!("{alias}@{version}"),
            None => version.into(),
        });
    }
    Some(specifier.strip_prefix("npm:").unwrap_or(specifier).into())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Importer {
    #[serde(default)]
    dependencies: BTreeMap<String, Declared>,
    #[serde(default)]
    dev_dependencies: BTreeMap<String, Declared>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, Declared>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    #[serde(default, alias = "projects")]
    importers: BTreeMap<String, Importer>,
    #[serde(default)]
    catalogs: Catalogs,
    // A single project of version 6 lists its own here.
    #[serde(default)]
    dependencies: BTreeMap<String, Declared>,
    #[serde(default)]
    dev_dependencies: BTreeMap<String, Declared>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, Declared>,
    #[serde(default)]
    packages: HashMap<Spanned<String>, Package>,
}

#[derive(Deserialize)]
struct Package {
    #[serde(default)]
    resolution: Resolution,
    // Beside the resolution from version 13.
    integrity: Option<String>,
    name: Option<String>,
    version: Option<String>,
}

#[derive(Deserialize, Default)]
struct Resolution {
    integrity: Option<String>,
    tarball: Option<String>,
    directory: Option<String>,
    repo: Option<String>,
}

/// A key without the peers it was installed with: `a@1.0.0(b@2.0.0)`.
fn without_peers(key: &str) -> &str {
    key.split('(').next().unwrap_or(key)
}

/// The name and the version or location of `name@version`; the first `@` may be the scope's.
fn split(key: &str) -> Option<(&str, &str)> {
    let at = key.get(1..)?.find('@')? + 1;
    Some((&key[..at], &key[at + 1..]))
}

pub(super) fn read(path: &Path, content: &str) -> Result<Lock, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Header {
        lockfile_version: String,
    }
    // The version first: another one may not have the same layout.
    let headers = yaml_documents::<Header>(content)?;
    if headers.is_empty() {
        return Err("empty pnpm-lock.yaml".into());
    }
    let mut old = false;
    for header in headers {
        let version = header.lockfile_version;
        match version.split('.').next() {
            Some("6") => old = true,
            Some("9" | "13") => {}
            _ => return Err(format!("lockfileVersion {version} is not read")),
        }
    }
    let dir = directory(path);
    let mut lock = Lock::default();
    // By key without peers: one dependency however many peers it was installed with.
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut importers: BTreeMap<String, Vec<Importer>> = BTreeMap::new();
    // Keys of the entries that are the project's own code.
    let mut own = HashSet::new();
    let mut catalogs = Catalogs::new();
    // pnpm may write a document for its own tools before the project's.
    for document in yaml_documents::<Document>(content)? {
        let mut packages: Vec<_> = document.packages.into_iter().collect();
        packages.sort_by_key(|(key, _)| key.defined.line());
        for (key, package) in packages {
            let line = u32::try_from(key.defined.line()).unwrap_or(u32::MAX);
            let key = without_peers(&key.value);
            if index.contains_key(key) {
                continue;
            }
            match locked(path, dir, old, key, line, package) {
                Some(dep) => {
                    index.insert(key.into(), lock.dependencies.len());
                    lock.dependencies.push(dep);
                }
                None => {
                    own.insert(key.to_owned());
                }
            }
        }
        catalogs.extend(document.catalogs);
        let root = Importer {
            dependencies: document.dependencies,
            dev_dependencies: document.dev_dependencies,
            optional_dependencies: document.optional_dependencies,
        };
        importers.entry(String::new()).or_default().push(root);
        for (importer, declared) in document.importers {
            let importer = if importer == "." { "" } else { &importer };
            importers.entry(importer.into()).or_default().push(declared);
        }
    }
    for (importer, documents) in importers {
        check_directory(&importer)?;
        let mut direct = Direct::new();
        let declared = documents.iter().flat_map(|d| {
            let sections = [
                &d.dependencies,
                &d.dev_dependencies,
                &d.optional_dependencies,
            ];
            sections.into_iter().flatten()
        });
        let base = dir.join(&importer);
        for (name, declared) in declared {
            let Some(version) = resolved(name, &declared.value, &catalogs) else {
                // Only a workspace member is the project's own: the rest is left to the manifest.
                if specifier(&declared.value).is_some_and(|s| s.starts_with("workspace:")) {
                    direct.push((name.clone(), None));
                }
                continue;
            };
            // An alias names the key; anything else is the version under the declared name.
            let keys = [
                version.clone(),
                format!("{name}@{version}"),
                format!("/{name}@{version}"),
            ];
            let mut at = keys.iter().find_map(|key| index.get(key)).copied();
            let link = version.strip_prefix("link:");
            let outside = link.is_some_and(|target| inside(&base, target).is_none());
            if at.is_none() && outside {
                let line = u32::try_from(declared.defined.line()).unwrap_or(u32::MAX);
                let mut dep = dependency(name, None, None, path, line, PNPM_LOCK.into());
                dep.foreign = Some(NOT_NPM.into());
                at = Some(lock.dependencies.len());
                index.insert(format!("{name}@{version}"), lock.dependencies.len());
                lock.dependencies.push(dep);
            }
            // What has no entry and is not the project's own is not accounted for.
            if at.is_some() || link.is_some() || keys.iter().any(|key| own.contains(key)) {
                direct.push((name.clone(), at));
            }
        }
        lock.importers.push((importer, direct));
    }
    // The lock file does not record registries.
    lock.unsaid = (0..lock.dependencies.len()).collect();
    // A dependency is transitive until a manifest of the project declares it.
    for dep in &mut lock.dependencies {
        dep.transitive = true;
    }
    let direct = lock.importers.iter().flat_map(|(_, direct)| direct);
    for at in direct.filter_map(|&(_, at)| at) {
        lock.dependencies[at].transitive = false;
    }
    Ok(lock)
}

/// The dependency one entry of `packages` is; `None` when it is the project's own code.
fn locked(
    path: &Path,
    dir: &Path,
    old: bool,
    key: &str,
    line: u32,
    package: Package,
) -> Option<Dependency> {
    // Version 6 starts the keys of the default registry with a slash.
    let default = !old || key.starts_with('/');
    let bare = key.strip_prefix('/').unwrap_or(key);
    let (from_key, located) = split(bare).unwrap_or((bare, ""));
    let name = package.name.as_deref().unwrap_or(from_key);
    let resolution = package.resolution;
    let local = resolution.directory.as_deref().or_else(|| {
        let tarball = resolution.tarball.as_deref();
        let file = |text: &str| text.starts_with("file:");
        let file_key = [bare, located].into_iter().find(|text| file(text));
        tarball.filter(|text| file(text)).or(file_key)
    });
    if let Some(local) = local {
        let local = local.strip_prefix("file:").unwrap_or(local);
        if inside(dir, local).is_some() {
            return None;
        }
    }
    let version = semver::Version::parse(located).is_ok();
    let public = default
        && version
        && local.is_none()
        && resolution.repo.is_none()
        && resolution.tarball.as_deref().is_none_or(is_public);
    // What is not a version may be a URL with a password: it stays out of the report.
    let (version, raw) = match version {
        true => (Some(located.into()), format!("{PNPM_LOCK}#{key}")),
        false => {
            let listed = package
                .version
                .filter(|v| semver::Version::parse(v).is_ok());
            (listed, PNPM_LOCK.into())
        }
    };
    let pin = resolution.integrity.or(package.integrity);
    let mut dep = dependency(name, version, pin, path, line, raw);
    dep.foreign = (!public).then(|| NOT_NPM.into());
    Some(dep)
}
