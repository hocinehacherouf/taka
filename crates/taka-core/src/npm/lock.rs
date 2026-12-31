//! `package-lock.json` and `npm-shrinkwrap.json`, versions 2 and 3.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use serde::Deserialize;
use serde::de::IgnoredAny;

use super::{Direct, Lock, NOT_NPM, check_directory, dependency, directory, file_name, is_public};
use crate::parse::{Lines, inside};

const MODULES: &str = "node_modules/";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    name: Option<String>,
    version: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
    #[serde(default)]
    link: bool,
    #[serde(default)]
    in_bundle: bool,
    #[serde(default)]
    dependencies: BTreeMap<String, IgnoredAny>,
    #[serde(default)]
    dev_dependencies: BTreeMap<String, IgnoredAny>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, IgnoredAny>,
}

/// The part of `key` before and after its last `node_modules/`, when it is an installed one.
fn installed(key: &str) -> Option<(&str, &str)> {
    let (parent, name) = key.rsplit_once(MODULES)?;
    Some((parent.trim_end_matches('/'), name))
}

pub(super) fn read(path: &Path, content: &str) -> Result<Lock, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Header {
        lockfile_version: u32,
    }
    #[derive(Deserialize)]
    struct File<'a> {
        #[serde(borrow)]
        packages: BTreeMap<&'a str, Package>,
    }
    let content = content.trim_start_matches('\u{feff}');
    // The version first: another one may not have the same layout.
    let header: Header = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let version = header.lockfile_version;
    if !matches!(version, 2 | 3) {
        return Err(format!("lockfileVersion {version} is not read"));
    }
    let file: File = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let (lines, dir) = (Lines::new(content), directory(path));
    let lockfile = file_name(path);
    let mut lock = Lock::default();
    // By directory, then by name: what its `node_modules` holds, as a place in
    // `lock.dependencies` or none for the project's own code.
    let mut modules: HashMap<&str, HashMap<&str, Option<usize>>> = HashMap::new();
    // By key: the same places, and which of the project's own code is a local archive.
    let mut index = HashMap::new();
    let mut archives = HashSet::new();
    let mut importers = Vec::new();
    for (&key, package) in &file.packages {
        check_directory(key)?;
        let Some((parent, installed_as)) = installed(key) else {
            // The root, a workspace member or a directory the project depends on.
            if inside(dir, key).is_some() {
                importers.push((key, package));
            }
            continue;
        };
        let name = package.name.as_deref().unwrap_or(installed_as);
        let resolved = package.resolved.as_deref();
        let mut unsaid = false;
        let public = if package.link {
            if resolved.is_some_and(|target| inside(dir, target).is_some()) {
                modules
                    .entry(parent)
                    .or_default()
                    .insert(installed_as, None);
                continue;
            }
            false
        } else {
            match resolved {
                Some(url) if is_public(url) => true,
                Some(url) => match url.strip_prefix("file:") {
                    Some(tarball) if inside(dir, tarball).is_some() => {
                        modules
                            .entry(parent)
                            .or_default()
                            .insert(installed_as, None);
                        archives.insert(key);
                        continue;
                    }
                    _ => false,
                },
                // npm often leaves `resolved` out: the `.npmrc` then says, as for pnpm.
                None => {
                    unsaid = true;
                    true
                }
            }
        };
        // A bundled package is no more public than what bundles it.
        let public = public && !(package.in_bundle && archives.contains(parent));
        if package.in_bundle {
            // A local archive's own bundle is as local.
            if archives.contains(parent) {
                archives.insert(key);
            }
            if let Some(&parent) = index.get(parent) {
                lock.bundled.push((lock.dependencies.len(), parent));
            }
        }
        let mut dep = dependency(
            name,
            package.version.clone(),
            package.integrity.clone(),
            path,
            lines.of(key),
            format!("{lockfile}#{key}"),
        );
        dep.transitive = true;
        dep.foreign = (!public).then(|| NOT_NPM.into());
        if unsaid && public {
            lock.unsaid.push(lock.dependencies.len());
        }
        let at = lock.dependencies.len();
        index.insert(key, at);
        let beside = modules.entry(parent).or_default();
        beside.insert(installed_as, Some(at));
        lock.dependencies.push(dep);
    }
    for (importer, package) in importers {
        let declared = [
            &package.dependencies,
            &package.dev_dependencies,
            &package.optional_dependencies,
        ];
        // Found as Node finds it: the nearest `node_modules` upwards.
        let above = std::iter::successors(Some(importer), |from| {
            let up = from.rsplit_once('/').map_or("", |(up, _)| up);
            (!from.is_empty()).then_some(up)
        });
        let above: Vec<_> = above.filter_map(|from| modules.get(from)).collect();
        let mut direct = Direct::new();
        for name in declared.into_iter().flat_map(BTreeMap::keys) {
            let Some(&at) = above.iter().find_map(|modules| modules.get(name.as_str())) else {
                continue;
            };
            if let Some(at) = at {
                lock.dependencies[at].transitive = false;
            }
            direct.push((name.clone(), at));
        }
        lock.importers.push((importer.into(), direct));
    }
    Ok(lock)
}
