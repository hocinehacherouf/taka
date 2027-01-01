//! `Cargo.lock` as a graph of packages, written back as cargo writes it.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::sync::Arc;

use super::files::{CRATES_IO, FOREIGN, dangling, named, parsed, without_commit};
use super::is_crate_name;
use crate::ecosystem::{EntryChange, LockChange};
use crate::version::range;

/// Ordered as cargo orders packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Id {
    pub name: String,
    pub version: semver::Version,
    /// Shared: each dependency that names the package has a copy of its `Id`.
    pub source: Option<Arc<str>>,
}

impl Id {
    /// `name version`, as a [`LockChange`] names a package.
    pub fn label(&self) -> String {
        format!("{} {}", self.name, self.version)
    }

    /// Whether it is locked from crates.io.
    pub fn listed(&self) -> bool {
        let source = self.source.as_deref();
        source.is_some_and(|source| CRATES_IO.contains(&source))
    }

    /// Whether it is locked from git or another registry.
    pub fn elsewhere(&self) -> bool {
        self.source.is_some() && !self.listed()
    }
}

impl Ord for Id {
    fn cmp(&self, other: &Id) -> Ordering {
        (&self.name, &self.version)
            .cmp(&(&other.name, &other.version))
            .then_with(|| {
                let source = self.source.as_deref().map(ranked);
                source.cmp(&other.source.as_deref().map(ranked))
            })
    }
}

impl PartialOrd for Id {
    fn partial_cmp(&self, other: &Id) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A source as cargo orders them: by kind, then as text.
// shortcut: cargo puts a git `?tag=` source before `?rev=`, taka orders them by text, so a lock
// with the same name and version from both is refused. Upgrade when a real project needs it.
fn ranked(source: &str) -> (usize, &str) {
    let kinds = ["registry+", "sparse+", "git+"];
    let kind = kinds.iter().position(|kind| source.starts_with(kind));
    (kind.unwrap_or(kinds.len()), source)
}

/// What `by` names once `moves` are done, where it named `named`. `stays` is the version kept beside
/// its new one: only the project's own packages, which have no source, leave it.
fn followed(by: &Id, named: &Id, moves: &BTreeMap<Id, Id>, stays: Option<&Id>) -> Id {
    let moved = moves
        .get(named)
        .filter(|_| stays != Some(named) || by.source.is_none());
    moved.unwrap_or(named).clone()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub checksum: Option<String>,
    pub dependencies: BTreeSet<Id>,
}

#[derive(Debug, Clone)]
pub(super) struct Lock {
    pub packages: BTreeMap<Id, Entry>,
    /// All up to the `version` line, with it.
    head: String,
    ending: &'static str,
}

pub(super) fn version_of(text: &str) -> Result<semver::Version, String> {
    // Copied for each dependency that names it: a crafted one can be of megabytes.
    if text.len() > 256 {
        return Err("a version is longer than 256 bytes".into());
    }
    semver::Version::parse(text).map_err(|_| format!("`{text}` is not a version"))
}

/// Whether a lock file of that many packages is written.
fn few(packages: usize) -> Result<(), String> {
    // shortcut: at most 2,000 packages. Raise it if a real project locks more.
    if packages > 2000 {
        return Err("taka does not write a lock file of more than 2,000 packages".into());
    }
    Ok(())
}

/// `pin` as a checksum is written. `of` says whose it is.
fn checksum<'a>(pin: Option<&'a str>, of: &str) -> Result<&'a str, String> {
    let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    pin.filter(|pin| pin.len() == 64 && pin.bytes().all(hex))
        .ok_or_else(|| format!("{of} is not 64 lowercase hexadecimal characters"))
}

impl Lock {
    /// Only a lock file that [`Lock::text`] gives back byte for byte: what an update writes then
    /// differs by the update alone.
    pub fn read(content: &str) -> Result<Lock, String> {
        let file = parsed(content)?;
        few(file.package.len())?;
        if let Some(text) = dangling(&file.package) {
            return Err(format!("`{text}` names no package, or more than one"));
        }
        let ids = file.package.iter().map(|p| {
            Ok(Id {
                name: p.name.get_ref().clone(),
                version: version_of(p.version.get_ref())?,
                source: p.source.as_deref().map(Arc::from),
            })
        });
        let ids: Vec<Id> = ids.collect::<Result<_, String>>()?;
        // What each spelling of a `dependencies` list stands for. Those without a source last:
        // a path is written without one, even beside a crate of its name and version.
        let mut spelled = HashMap::new();
        let mut all: Vec<_> = file.package.iter().zip(&ids).collect();
        all.sort_by_key(|(_, id)| id.source.is_none());
        for (package, id) in all {
            let name = package.name.get_ref().as_str();
            let version = Some(package.version.get_ref().as_str());
            let source = package.source.as_deref().map(without_commit);
            spelled.insert((name, None, None), id);
            spelled.insert((name, version, None), id);
            if source.is_some() {
                spelled.insert((name, version, source), id);
            }
        }
        let packages = file.package.iter().zip(&ids).map(|(package, id)| {
            let dependencies = package.dependencies.iter();
            // `dangling` found each of them.
            let dependencies = dependencies
                .filter_map(|text| spelled.get(&named(text.get_ref())).map(|&id| id.clone()))
                .collect();
            let checksum = package.checksum.as_ref().map(|c| c.get_ref().clone());
            let entry = Entry {
                checksum,
                dependencies,
            };
            (id.clone(), entry)
        });

        let not_cargo = || "taka would not write this lock file as cargo did".to_string();
        let start = if content.starts_with("version = ") {
            0
        } else {
            content.find("\nversion = ").ok_or_else(not_cargo)? + 1
        };
        let end = content[start..].find('\n').ok_or_else(not_cargo)? + start + 1;
        let lock = Lock {
            packages: packages.collect(),
            head: content[..end].into(),
            ending: if content.contains("\r\n") {
                "\r\n"
            } else {
                "\n"
            },
        };
        if lock.text() != content {
            return Err(not_cargo());
        }
        Ok(lock)
    }

    pub fn text(&self) -> String {
        let mut names: HashMap<&str, usize> = HashMap::new();
        let mut versions: HashMap<(&str, &semver::Version), usize> = HashMap::new();
        for id in self.packages.keys() {
            *names.entry(&id.name).or_default() += 1;
            *versions.entry((&id.name, &id.version)).or_default() += 1;
        }
        let mut body = String::new();
        // Writing to a `String` cannot fail.
        for (id, entry) in &self.packages {
            let (name, version) = (&id.name, &id.version);
            let _ = write!(
                body,
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n"
            );
            if let Some(source) = &id.source {
                let _ = writeln!(body, "source = \"{source}\"");
            }
            if let Some(checksum) = &entry.checksum {
                let _ = writeln!(body, "checksum = \"{checksum}\"");
            }
            if entry.dependencies.is_empty() {
                continue;
            }
            body.push_str("dependencies = [\n");
            // As short as is unambiguous. The order is that of name, version as text, then source.
            let spelled = entry.dependencies.iter().map(|id| {
                let name = id.name.as_str();
                if names.get(name) == Some(&1) {
                    return (name, None, None);
                }
                let one = versions.get(&(name, &id.version)) == Some(&1);
                let source = id.source.as_deref().filter(|_| !one);
                let source = source.map(|source| ranked(without_commit(source)));
                (name, Some(id.version.to_string()), source)
            });
            let list: BTreeSet<_> = spelled.collect();
            for (name, version, source) in list {
                let _ = write!(body, " \"{name}");
                if let Some(version) = version {
                    let _ = write!(body, " {version}");
                }
                if let Some((_, source)) = source {
                    let _ = write!(body, " ({source})");
                }
                body.push_str("\",\n");
            }
            body.push_str("]\n");
        }
        self.head.clone() + &body.replace('\n', self.ending)
    }

    /// The one entry of that name and version, from crates.io.
    pub fn entry(&self, name: &str, version: &str) -> Result<Id, String> {
        let id = self.only(name, version)?;
        if id.source.as_deref() != Some(CRATES_IO[0]) {
            return Err(FOREIGN.into());
        }
        Ok(id.clone())
    }

    /// The one entry of that name and version, from anywhere.
    fn only(&self, name: &str, version: &str) -> Result<&Id, String> {
        let is_it = |id: &&Id| id.name == name && id.version.to_string() == version;
        let mut found = self.packages.keys().filter(is_it);
        match (found.next(), found.next()) {
            (Some(id), None) => Ok(id),
            _ => Err(format!("`{name} {version}` is not locked exactly once")),
        }
    }

    /// `from` and all they need, by the lock's edges.
    pub fn reach<'a>(&'a self, from: impl IntoIterator<Item = &'a Id>) -> BTreeSet<&'a Id> {
        let mut found: BTreeSet<&Id> = from.into_iter().collect();
        let mut next: Vec<&Id> = found.iter().copied().collect();
        while let Some(id) = next.pop() {
            for dependency in self.packages.get(id).iter().flat_map(|e| &e.dependencies) {
                if found.insert(dependency) {
                    next.push(dependency);
                }
            }
        }
        found
    }

    /// The lock with `old` at `version`, changed as `change` says. `Err` unless `change` is what
    /// [`Lock::changes`] finds between the two.
    pub fn updated(
        &self,
        old: &Id,
        version: &str,
        pin: Option<&str>,
        change: &LockChange,
    ) -> Result<Lock, String> {
        let (new, moves) = self.applied(old, version, pin, change)?;
        if self.changes(&new, old, &moves) != *change {
            return Err("the change is not the one this lock file gives".into());
        }
        Ok(new)
    }

    /// [`Lock::updated`] with what moves, and without comparing: `change.removed` is not read.
    /// With `change.kept`, `old` is there beside the new version.
    pub fn applied(
        &self,
        old: &Id,
        version: &str,
        pin: Option<&str>,
        change: &LockChange,
    ) -> Result<(Lock, BTreeMap<Id, Id>), String> {
        if old.source.as_deref() != Some(CRATES_IO[0]) {
            return Err(FOREIGN.into());
        }
        let name = old.name.as_str();
        let entry = self.packages.get(old).ok_or("the entry is not locked")?;
        if entry.checksum.is_none() {
            return Err("the entry has no checksum".into());
        }
        let new = version_of(version)?;
        if !new.cmp_precedence(&old.version).is_gt() {
            return Err(format!("{version} is not newer than {}", old.version));
        }
        let pin = checksum(pin, "the new checksum")?;
        // The manifests of what comes from elsewhere are not known: what it needs stays as it is.
        let kept = self.reach(self.packages.keys().filter(|id| id.elsewhere()));
        let keep = |id: &Id| match kept.contains(id) {
            true => Err(format!(
                "{} may be needed by a package not from crates.io",
                id.label()
            )),
            false => Ok(()),
        };
        keep(old)?;
        let stays = change.kept.then_some(old);
        let mut others = self
            .packages
            .keys()
            .filter(|&id| id != old && id.name == name && id.listed());
        if let Some(other) = others.find(|other| range(&other.version) == range(&new)) {
            return Err(format!(
                "`{name} {}` is also locked, in the range of {new}",
                other.version
            ));
        }
        let new = Id {
            version: new,
            ..old.clone()
        };

        // Each entry of the change, under the name it has afterwards.
        let mut moves = BTreeMap::from([(old.clone(), new.clone())]);
        let mut pins = vec![(new.clone(), pin)];
        let mut adds = Vec::new();
        let mut lists = vec![(new.clone(), &change.added, &change.dropped)];
        for one in &change.entries {
            let (name, text) = (one.name.as_str(), one.version.as_str());
            if !is_crate_name(name) {
                return Err(format!("`{name}` is not a crate name"));
            }
            let to = version_of(text)?;
            let id = match &one.from {
                Some(from) => {
                    let was = self.entry(name, from)?;
                    keep(&was)?;
                    if stays == Some(&was) && *from != text {
                        return Err(format!(
                            "`{}` stays: it may only change its dependencies",
                            was.label()
                        ));
                    }
                    let id = Id {
                        version: to,
                        ..was.clone()
                    };
                    if *from != text {
                        if !id.version.cmp_precedence(&was.version).is_gt() {
                            return Err(format!("{text} is not newer than {from}"));
                        }
                        if range(&id.version) != range(&was.version) {
                            return Err(format!("{text} is not in the range of {from}"));
                        }
                        pins.push((
                            id.clone(),
                            checksum(one.checksum.as_deref(), &format!("the checksum of {name}"))?,
                        ));
                        moves.insert(was, id.clone());
                    }
                    id
                }
                None => {
                    let locked = |id: &Id| id.name == name && id.version == to;
                    if self.packages.keys().any(locked) {
                        return Err(format!("`{name} {text}` is already locked"));
                    }
                    let id = Id {
                        name: name.into(),
                        version: to,
                        source: Some(CRATES_IO[0].into()),
                    };
                    pins.push((
                        id.clone(),
                        checksum(one.checksum.as_deref(), &format!("the checksum of {name}"))?,
                    ));
                    adds.push(id.clone());
                    id
                }
            };
            lists.push((id, &one.added, &one.dropped));
        }

        // The entries that move, what names them following, then those that are added.
        let mut lock = self.clone();
        let mut moved: Vec<(Id, Entry)> = moves
            .iter()
            .filter_map(|(was, to)| Some((to.clone(), lock.packages.remove(was)?)))
            .collect();
        if let Some(old) = stays {
            moved.push((old.clone(), entry.clone()));
        }
        for (id, entry) in moved {
            if lock.packages.insert(id.clone(), entry).is_some() {
                return Err(format!("`{}` is already locked", id.label()));
            }
        }
        for (by, entry) in &mut lock.packages {
            let named = std::mem::take(&mut entry.dependencies).into_iter();
            entry.dependencies = named.map(|id| followed(by, &id, &moves, stays)).collect();
        }
        for id in &adds {
            let entry = Entry {
                checksum: None,
                dependencies: BTreeSet::new(),
            };
            lock.packages.insert(id.clone(), entry);
        }
        // Before the edges, which a crafted plan can have by the million.
        few(lock.packages.len())?;
        for (id, pin) in pins {
            if let Some(entry) = lock.packages.get_mut(&id) {
                entry.checksum = Some(pin.into());
            }
        }

        // Whatever a manifest takes from a path is named: what has no source and is not is the
        // project itself.
        let needed = self.packages.values().flat_map(|e| &e.dependencies);
        let needed: BTreeSet<&Id> = needed.collect();
        for (id, added, dropped) in lists {
            let of = id.label();
            let not_locked = || format!("`{of}` is not locked");
            let mut dependencies = lock
                .packages
                .get(&id)
                .ok_or_else(not_locked)?
                .dependencies
                .clone();
            for text in dropped {
                let found = dependencies.iter().find(|to| to.label() == *text).cloned();
                let not_one = || format!("`{text}` is not a dependency of {of}");
                dependencies.remove(&found.ok_or_else(not_one)?);
            }
            for text in added {
                let (to, at) = text.split_once(' ').unwrap_or((text, ""));
                let to = lock.only(to, at)?.clone();
                let root = to.source.is_none() && !needed.contains(&to);
                if to == id || root || !dependencies.insert(to) {
                    return Err(format!("`{text}` cannot be added to {of}"));
                }
            }
            if let Some(entry) = lock.packages.get_mut(&id) {
                entry.dependencies = dependencies;
            }
        }

        // Ordered by name, then version: two of a range are neighbours.
        let ids: Vec<&Id> = lock.packages.keys().filter(|id| id.listed()).collect();
        for pair in ids.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            if a.name == b.name && range(&a.version) == range(&b.version) {
                return Err(format!(
                    "`{}` is also locked, in the range of {}",
                    a.label(),
                    b.version
                ));
            }
        }

        let reached = lock.reach(lock.packages.keys().filter(|id| id.source.is_none()));
        let before = self.reach(self.packages.keys().filter(|id| id.source.is_none()));
        let needless = adds.iter().chain(stays).find(|&id| !reached.contains(id));
        let lost = (before.contains(old) && !reached.contains(&new)).then_some(&new);
        if let Some(id) = needless.or(lost) {
            return Err(format!("nothing needs {}", id.label()));
        }
        let gone: BTreeSet<Id> = before
            .into_iter()
            .map(|id| moves.get(id).unwrap_or(id))
            .filter(|&id| !reached.contains(id))
            .cloned()
            .collect();
        gone.iter().try_for_each(keep)?;
        lock.packages.retain(|id, _| !gone.contains(id));
        Ok((lock, moves))
    }

    /// What makes `self` into `new`. `moves` has each entry that moves, `old` included, and where
    /// to.
    pub fn changes(&self, new: &Lock, old: &Id, moves: &BTreeMap<Id, Id>) -> LockChange {
        let moved = |id: &Id| moves.get(id).unwrap_or(id).clone();
        let stays = Some(old).filter(|old| new.packages.contains_key(old));
        let labels = |of: &BTreeSet<Id>, but: &BTreeSet<Id>| {
            let mut labels: Vec<String> = of.difference(but).map(Id::label).collect();
            labels.sort();
            labels
        };
        let mut change = LockChange {
            kept: stays.is_some(),
            ..LockChange::default()
        };
        let mut were = BTreeMap::new();
        for (id, entry) in &self.packages {
            let to = moved(id);
            if new.packages.contains_key(&to) {
                were.insert(to, (id, entry));
            } else {
                change.removed.push(id.label());
            }
        }
        change.removed.sort();
        if let Some(was) = stays.and_then(|old| self.packages.get_key_value(old)) {
            were.insert(was.0.clone(), was);
        }
        let p = moved(old);
        for (id, entry) in &new.packages {
            let was = were.get(id);
            let before = was.map(|(_, entry)| entry.dependencies.iter());
            let before = before.into_iter().flatten();
            let before: BTreeSet<Id> = before
                .map(|named| followed(id, named, moves, stays))
                .collect();
            let added = labels(&entry.dependencies, &before);
            let dropped = labels(&before, &entry.dependencies);
            if *id == p {
                (change.added, change.dropped) = (added, dropped);
                continue;
            }
            let stays = was.is_some_and(|(was, _)| *was == id);
            if stays && added.is_empty() && dropped.is_empty() {
                continue;
            }
            change.entries.push(EntryChange {
                name: id.name.clone(),
                from: was.map(|(was, _)| was.version.to_string()),
                version: id.version.to_string(),
                checksum: entry.checksum.clone().filter(|_| !stays),
                added,
                dropped,
            });
        }
        change
    }
}
