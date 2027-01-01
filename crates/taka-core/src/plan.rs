//! The edits a `plan` report asks for, and writing them.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::collections::btree_map::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::actions::LOCK_PATH;
use crate::cargo;
use crate::config::Config;
use crate::discovery::ignore_set;
use crate::ecosystem::{
    Ecosystem, EntryChange, ExtractedFile, LockChange, Net, RequirementChange, max_bytes,
};
use crate::engine;
use crate::model::{
    Dependency, EcosystemId, Fact, Location, LockEntry, PinSource, Reference, Signal, fact,
};
use crate::parse::{made_of, read_text_up_to, slashed};
use crate::policy::{Action, Verdict};
use crate::report::{DependencyReport, Proposal, Report, ReportError, SCHEMA_VERSION};

pub const PLAN_TTL_HOURS: i64 = 24;
pub const MAX_PLAN_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub expires_at: Timestamp,
    pub files: Vec<PlannedFile>,
    pub edits: Vec<Edit>,
    pub skipped: Vec<Skipped>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedFile {
    /// Relative to the scanned root, with `/`.
    pub path: String,
    /// Of the bytes `plan` read.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Edit {
    pub ecosystem: EcosystemId,
    pub name: String,
    pub path: String,
    pub line: u32,
    pub raw: String,
    /// The version in use as the file says it: a tag, a version comment or the pin.
    pub from: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// The whole line, without its ending.
    pub before: String,
    pub after: String,
    /// Of a lock file update, whose `before` and `after` are the line that names the package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<LockChange>,
    /// The manifest lines that change with the lock file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirements: Vec<RequirementChange>,
    pub verdict: Action,
    pub accepted: bool,
}

impl Edit {
    /// Every file it writes.
    pub fn files(&self) -> BTreeSet<&str> {
        let manifests = self.requirements.iter().map(|one| one.path.as_str());
        manifests.chain([self.path.as_str()]).collect()
    }
}

/// A proposal that is not an edit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Skipped {
    pub name: String,
    pub path: Option<String>,
    pub line: Option<u32>,
    pub reason: String,
}

/// The report of `apply`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Applied {
    pub schema_version: u32,
    /// "apply".
    pub command: String,
    pub generated_at: Timestamp,
    pub applied: Vec<Edit>,
    pub skipped: Vec<Skipped>,
    /// The files written when a failure left the others as they were.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub written: Vec<String>,
    pub errors: Vec<ReportError>,
}

const NOT_READ_BACK: &str = "the new text would not read back as this dependency and version";

/// The text of a file and its SHA-256, or why it could not be read.
type Source = Result<(String, String), String>;

/// `path` is relative to `root`.
fn read_source(root: &Path, path: &Path, ecosystems: &[&dyn Ecosystem]) -> Source {
    let text = read_text_up_to(&root.join(path), max_bytes(ecosystems, path))
        .map_err(|error| format!("cannot read the file: {error}"))?;
    let hash = Sha256::digest(text.as_bytes());
    let sha256 = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok((text, sha256))
}

/// Under `root` or above it: the scanned folder may be a part of a locked repository.
/// A lock that cannot be looked at counts as present.
fn locked(root: &Path) -> bool {
    let Ok(root) = root.canonicalize() else {
        return true;
    };
    root.ancestors().any(|directory| {
        let lock = directory.join(LOCK_PATH).symlink_metadata();
        !matches!(lock, Err(error) if error.kind() == ErrorKind::NotFound)
    })
}

fn must_pin(dep: &Dependency, config: &Config) -> bool {
    // Each pin source is a pin to keep: the file's own, or the lock file's.
    dep.reference.pin_source.is_some() || config.pin.get(&dep.ecosystem) == Some(&true)
}

/// The reference `edit` is about.
fn points_at(edit: &Edit, dep: &Dependency) -> bool {
    dep.ecosystem == edit.ecosystem
        && dep.name == edit.name
        && dep.raw == edit.raw
        && dep.location.as_ref().is_some_and(|at| at.line == edit.line)
        && !dep.reference.unresolved
}

fn extracted(
    ecosystems: &[&dyn Ecosystem],
    path: &str,
    text: &str,
) -> Result<Vec<Dependency>, String> {
    let path = Path::new(path);
    let mut found = Vec::new();
    for ecosystem in ecosystems.iter().filter(|e| e.matches(path)) {
        found.extend(ecosystem.extract(path, text)?);
    }
    Ok(found)
}

/// What the lock file entries among `texts` are paired with, from the files the plan lists alone.
fn paired(ecosystems: &[&dyn Ecosystem], texts: &BTreeMap<&str, String>) -> Vec<LockEntry> {
    let mut entries = Vec::new();
    for ecosystem in ecosystems {
        let read = texts
            .iter()
            .filter(|(path, _)| ecosystem.matches(Path::new(path)));
        let read = read.map(|(path, text)| ExtractedFile {
            path: path.into(),
            content: text.clone(),
            dependencies: ecosystem.extract(Path::new(path), text),
        });
        let mut files: Vec<_> = read.collect();
        ecosystem.pair(&mut files);
        let found = files.into_iter().flat_map(|file| file.dependencies);
        entries.extend(found.flatten().filter_map(|dep| dep.locked));
    }
    entries
}

/// `text` with these lines, each as number, before and after, keeping its ending. `Err` when one
/// is not `before`.
fn with_lines<'a>(
    text: &str,
    lines: impl IntoIterator<Item = (u32, &'a str, &'a str)>,
) -> Result<String, String> {
    let mut all: Vec<String> = text.split_inclusive('\n').map(Into::into).collect();
    for (number, before, after) in lines {
        let line = (number as usize).checked_sub(1);
        let line = line.and_then(|index| all.get_mut(index));
        let line = line.filter(|line| line.lines().next().unwrap_or_default() == before);
        let line = line.ok_or_else(|| format!("line {number} is not `{before}`"))?;
        line.replace_range(..before.len(), after);
    }
    Ok(all.concat())
}

/// `text` with the edited lines, each keeping its own ending. `Err` unless it reads back as
/// the edits say: the right text on a line is not enough to be the reference.
fn rewritten(
    ecosystems: &[&dyn Ecosystem],
    path: &str,
    text: &str,
    edits: &[&Edit],
) -> Result<String, String> {
    let lines = edits
        .iter()
        .map(|edit| (edit.line, &*edit.before, &*edit.after));
    let content = with_lines(text, lines)?;
    let old = extracted(ecosystems, path, text)?;
    let new = extracted(ecosystems, path, &content)?;
    let as_said = |(old, new): (&Dependency, &Dependency)| {
        let Some(edit) = edits.iter().find(|edit| points_at(edit, old)) else {
            return old == new;
        };
        // An edit that leaves its own reference as it was has changed some other text.
        let (was, is) = (&old.reference, &new.reference);
        (&was.version, &was.pin) != (&is.version, &is.pin)
            && new.ecosystem == old.ecosystem
            && new.name == old.name
            && new.location == old.location
            && new.transitive == old.transitive
            && new.foreign == old.foreign
            && !new.reference.unresolved
            && new.reference.version.as_ref() == Some(&edit.version)
            && new.reference.pin == edit.pin
    };
    if old.len() != new.len() || !old.iter().zip(&new).all(as_said) {
        return Err(NOT_READ_BACK.into());
    }
    Ok(content)
}

/// Whether the lock file `new` holds the packages of `old`, less those `edit` removes, with those
/// it moves at their version and pin and those it adds, and the one it updates if that stays.
fn reads_back(
    ecosystems: &[&dyn Ecosystem],
    old: &str,
    new: &str,
    edit: &Edit,
) -> Result<(), String> {
    let removed = edit.lock.iter().flat_map(|change| &change.removed);
    let removed: BTreeSet<&str> = removed.map(String::as_str).collect();
    let mut want = extracted(ecosystems, &edit.path, old)?;
    want.retain(|dep| {
        let version = dep.reference.version.as_deref().unwrap_or_default();
        !removed.contains(format!("{} {version}", dep.name).as_str())
    });
    let entries = || edit.lock.iter().flat_map(|change| &change.entries);
    // The version that stays is still wanted, now that only packages from crates.io name it.
    let is_updated = |dep: &&Dependency| {
        dep.name == edit.name && dep.reference.version.as_ref() == Some(&edit.from)
    };
    let stays = edit.lock.as_ref().is_some_and(|change| change.kept);
    let stays = want.iter().find(|dep| stays && is_updated(dep)).cloned();
    for dep in &mut want {
        let old = dep.reference.version.as_deref();
        let moved = if dep.name == edit.name && old == Some(&edit.from) {
            Some((&edit.version, &edit.pin))
        } else {
            entries()
                .find(|one| {
                    one.name == dep.name && one.from.as_deref() == old && one.checksum.is_some()
                })
                .map(|one| (&one.version, &one.checksum))
        };
        if let Some((version, pin)) = moved {
            dep.raw = version.clone();
            dep.reference.version = Some(version.clone());
            dep.reference.pin = pin.clone();
        }
    }
    want.extend(
        entries()
            .filter(|one| one.from.is_none())
            .map(|one| Dependency {
                ecosystem: edit.ecosystem,
                name: one.name.clone(),
                reference: Reference {
                    version: Some(one.version.clone()),
                    pin: one.checksum.clone(),
                    pin_source: Some(PinSource::Lockfile),
                    unresolved: false,
                },
                location: None,
                raw: one.version.clone(),
                transitive: true,
                unresolved_reason: None,
                foreign: None,
                locked: None,
            }),
    );
    want.extend(stays.map(|dep| Dependency {
        transitive: true,
        ..dep
    }));
    let mut got = extracted(ecosystems, &edit.path, new)?;
    // Lines move, and so may the updated entry among those of its name.
    for all in [&mut want, &mut got] {
        all.iter_mut().for_each(|dep| dep.location = None);
        all.sort_by(|a, b| (&a.name, &a.raw).cmp(&(&b.name, &b.raw)));
    }
    if want != got {
        return Err(NOT_READ_BACK.into());
    }
    Ok(())
}

/// The plan of a finished `plan` report, which gets the sources that failed while it was made.
/// `Err` when a name in `accept` matches no dependency.
pub fn build(
    root: &Path,
    report: &mut Report,
    config: &Config,
    ecosystems: &[&dyn Ecosystem],
    accept: &[String],
    net: &Net,
) -> Result<Plan, String> {
    let known = |name: &&String| {
        report
            .dependencies
            .iter()
            .any(|d| d.dependency.name == **name)
    };
    if let Some(name) = accept.iter().find(|name| !known(name)) {
        return Err(format!("--accept {name}: no dependency has this name"));
    }
    let locked = locked(root);

    let mut sources = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut edits = Vec::new();
    let mut skipped = Vec::new();
    let mut updates = Vec::new();
    for one in &report.dependencies {
        let dep = &one.dependency;
        let path = dep.location.as_ref().and_then(|at| slashed(&at.path));
        let line = dep.location.as_ref().map(|at| at.line);
        let mut skip = |reason: String| {
            skipped.push(Skipped {
                name: dep.name.clone(),
                path: path.clone(),
                line,
                reason,
            })
        };
        let chosen = chosen(one, accept);
        let accepted = matches!(chosen, Some((_, true)));
        // What is held back is left out even when an older version becomes an edit.
        if let Some(held) = &one.held_back
            && !accepted
        {
            let action = held.verdict.action;
            let mut reason = format!("verdict is {}", action.name());
            if action == Action::Review {
                reason += &format!("; pass --accept {} to include it", dep.name);
            }
            skip(reason);
        }
        if let Some(newer) = &one.newer_rust {
            skip(format!("{} {} {}", dep.name, newer.version, newer.reason));
        }
        let Some((proposal, accepted)) = chosen else {
            continue;
        };
        let Some(location) = &dep.location else {
            continue;
        };
        if dep.ecosystem == EcosystemId::GithubActions && locked {
            skip(
                "workflow is locked by actions.lock; run gh actions-lock --relock \
                 after updating by hand"
                    .into(),
            );
            continue;
        }
        // An entry of a lock file is edited there, not on its manifest line.
        let same_line = |d: &&DependencyReport| match &dep.locked {
            Some(entry) => place(&d.dependency) == Some(&entry.at),
            None => d.dependency.location == dep.location,
        };
        if report.dependencies.iter().filter(same_line).count() > 1 {
            skip("another dependency is on the same line".into());
            continue;
        }
        let pin = match &proposal.pin {
            _ if !must_pin(dep, config) => None,
            Signal::Value(pin) => Some(pin.clone()),
            // An ecosystem without digests: its `rewrite` decides.
            Signal::NotApplicable => None,
            _ => {
                skip(format!(
                    "the reference must be pinned and the digest or commit of {} is unknown",
                    proposal.version
                ));
                continue;
            }
        };
        let Some(ecosystem) = ecosystems.iter().find(|e| e.id() == dep.ecosystem) else {
            skip(format!("{} is not available", dep.ecosystem.name()));
            continue;
        };
        if let Some(entry) = &dep.locked {
            updates.push(Update {
                dep,
                at: &entry.at,
                ecosystem: *ecosystem,
                proposal,
                pin,
                accepted,
            });
            continue;
        }
        let Some(path) = path.clone() else {
            skip("the path is not valid UTF-8".into());
            continue;
        };
        let (text, sha256) = match cached(&mut sources, root, &path, ecosystems) {
            Ok(source) => source,
            Err(error) => {
                skip(error.clone());
                continue;
            }
        };
        let index = (location.line as usize).checked_sub(1);
        let Some(before) = index.and_then(|index| text.lines().nth(index)) else {
            skip("the file no longer has this line".into());
            continue;
        };
        let after = match ecosystem.rewrite(dep, before, &proposal.version, pin.as_deref()) {
            Ok(after) => after,
            Err(reason) => {
                skip(reason);
                continue;
            }
        };
        let edit = Edit {
            ecosystem: dep.ecosystem,
            name: dep.name.clone(),
            path,
            line: location.line,
            raw: dep.raw.clone(),
            from: current(dep),
            version: proposal.version.clone(),
            pin,
            before: before.into(),
            after,
            lock: None,
            requirements: Vec::new(),
            verdict: proposal.verdict.action,
            accepted,
        };
        if let Err(reason) = rewritten(ecosystems, &edit.path, text, &[&edit]) {
            skip(reason);
            continue;
        }
        files.insert(edit.path.clone(), sha256.clone());
        edits.push(edit);
    }
    // In the order `apply` takes them: each is judged on what the earlier ones leave. The fixes of
    // transitive packages come last, so that no direct update is lost to one.
    updates.sort_by_key(|update| (update.dep.transitive, update.at));
    let mut run = Run {
        root,
        config,
        ecosystems,
        net,
        sources,
        texts: BTreeMap::new(),
        dependencies: &report.dependencies,
        accept,
        judged: RefCell::default(),
        entering: BTreeMap::new(),
        errors: Vec::new(),
    };
    for update in updates {
        let dep = update.dep;
        match lock_edit(&mut run, &update, &edits) {
            Ok((edit, hashes)) => {
                files.extend(hashes);
                edits.push(edit);
            }
            Err(reason) => skipped.push(Skipped {
                name: dep.name.clone(),
                path: dep.location.as_ref().and_then(|at| slashed(&at.path)),
                line: dep.location.as_ref().map(|at| at.line),
                reason,
            }),
        }
    }
    // Those of a lock file stay in the order they were made.
    let line = |edit: &Edit| edit.lock.is_none().then_some(edit.line);
    edits.sort_by(|a, b| (&a.path, line(a)).cmp(&(&b.path, line(b))));
    report.entering = run.entering.into_values().collect();
    for error in run.errors {
        if !report.errors.contains(&error) {
            report.errors.push(error);
        }
    }
    Ok(Plan {
        expires_at: report.generated_at + SignedDuration::from_hours(PLAN_TTL_HOURS),
        files: files
            .into_iter()
            .map(|(path, sha256)| PlannedFile { path, sha256 })
            .collect(),
        edits,
        skipped,
    })
}

/// A chosen proposal for a dependency that a lock file holds.
struct Update<'a> {
    dep: &'a Dependency,
    /// Where the lock file names it.
    at: &'a Location,
    ecosystem: &'a dyn Ecosystem,
    proposal: &'a Proposal,
    pin: Option<String>,
    accepted: bool,
}

/// An ecosystem, a package and a version.
type Named = (EcosystemId, String, String);

/// What the lock file updates of a plan share.
struct Run<'a> {
    root: &'a Path,
    config: &'a Config,
    ecosystems: &'a [&'a dyn Ecosystem],
    net: &'a Net<'a>,
    sources: BTreeMap<String, Source>,
    /// Each lock file and manifest that the accepted updates change, as they leave it.
    texts: BTreeMap<String, String>,
    /// Those of the report.
    dependencies: &'a [DependencyReport],
    accept: &'a [String],
    judged: RefCell<BTreeMap<Named, Result<DependencyReport, ReportError>>>,
    /// The versions that the accepted updates bring in.
    entering: BTreeMap<Named, DependencyReport>,
    /// The sources that failed.
    errors: Vec<ReportError>,
}

impl Run<'_> {
    /// What `taka check` says of a version, or the first source that failed: then there is no
    /// verdict. Kept for the run, failures included.
    ///
    /// shortcut: one after the other, as the search needs them: up to a minute for 150 crates on a
    /// first run. Ask in parallel if that hurts.
    fn judge(
        &self,
        ecosystem: &dyn Ecosystem,
        name: &str,
        version: &str,
    ) -> Result<DependencyReport, ReportError> {
        let key = (ecosystem.id(), name.into(), version.into());
        if let Some(known) = self.judged.borrow().get(&key) {
            return known.clone();
        }
        let checked = || {
            let dep = ecosystem.parse_arg(&format!("{name}@{version}"))?;
            let report = engine::check(dep, self.config, ecosystem, self.net);
            let failed = report.errors.into_iter().next().map(Err);
            failed.or_else(|| report.dependencies.into_iter().next().map(Ok))
        };
        let judged = checked().unwrap_or_else(|| {
            Err(ReportError {
                scope: name.into(),
                message: format!("{version} cannot be checked"),
            })
        });
        self.judged.borrow_mut().insert(key, judged.clone());
        judged
    }

    /// The verdict on a version that would enter the lock file at `path`, in place of `from`, as
    /// that file was read, if it moves one. What the project declares moves only as its own update
    /// may too, or to the version accepted for it.
    fn judge_entering(
        &self,
        ecosystem: &dyn Ecosystem,
        path: &str,
        name: &str,
        from: Option<&str>,
        version: &str,
    ) -> Result<Verdict, ReportError> {
        let verdict = self.judge(ecosystem, name, version)?.verdict().clone();
        if from.is_none() || verdict.action != Action::Allow {
            return Ok(verdict);
        }
        let declared = self.dependencies.iter().filter(|one| {
            let dep = &one.dependency;
            let at = || place(dep).and_then(|at| slashed(&at.path));
            !dep.transitive
                && dep.name == name
                && dep.reference.version.as_deref() == from
                && at().as_deref() == Some(path)
        });
        for one in declared {
            if chosen(one, self.accept)
                .is_some_and(|(to, accepted)| accepted && to.version == version)
            {
                continue;
            }
            let dep = &one.dependency;
            let own = engine::judge_update(dep, version, self.config, ecosystem, self.net)?;
            if own.action != Action::Allow {
                return Ok(own);
            }
        }
        Ok(verdict)
    }
}

/// Why `dep`, an entry of the lock file at `path`, is not in `left`, what the `earlier` edits
/// leave of it.
fn overtaken(dep: &Dependency, path: &str, earlier: &[Edit], left: &[Dependency]) -> String {
    let was = dep.reference.version.as_deref();
    let mut at = was;
    let changes = earlier.iter().filter(|edit| edit.path == path);
    let entries = changes.flat_map(|edit| edit.lock.iter().flat_map(|change| &change.entries));
    for entry in entries.filter(|entry| entry.name == dep.name) {
        if entry.from.as_deref() == at {
            at = Some(&entry.version);
        }
    }
    let locked = |one: &Dependency| one.name == dep.name && one.reference.version.as_deref() == at;
    match at {
        Some(to) if at != was && left.iter().any(locked) => {
            format!("an earlier update of this lock file moves it to {to}")
        }
        _ => "an earlier update of this lock file removes it".into(),
    }
}

/// The version that `name`, now at `from`, had in the lock file at `path` before the `earlier` edits.
fn version_read<'a>(name: &str, from: &'a str, path: &str, earlier: &'a [Edit]) -> &'a str {
    let mut at = from;
    for edit in earlier.iter().rev().filter(|edit| edit.path == path) {
        if edit.name == name && edit.version == at {
            at = &edit.from;
            continue;
        }
        let mut entries = edit.lock.iter().flat_map(|change| &change.entries);
        let moved = entries.find(|one| one.name == name && one.version == at);
        at = moved.and_then(|one| one.from.as_deref()).unwrap_or(at);
    }
    at
}

fn place(dep: &Dependency) -> Option<&Location> {
    let locked = dep.locked.as_ref().map(|entry| &entry.at);
    locked.or(dep.location.as_ref())
}

fn cached<'a>(
    sources: &'a mut BTreeMap<String, Source>,
    root: &Path,
    path: &str,
    ecosystems: &[&dyn Ecosystem],
) -> &'a Source {
    let read = || read_source(root, Path::new(path), ecosystems);
    sources.entry(path.into()).or_insert_with(read)
}

// shortcut: each update parses the whole lock file a few times, here and in `apply`: with 1,000
// updates in one lock file of 1,000 packages, about 22 s to plan and 8 s to apply. Parse it once
// per file if a real project has that many.
/// The edit of a lock file for `update`, and the hashes of the files it was judged on.
/// `earlier` has the edits accepted so far.
fn lock_edit(
    run: &mut Run,
    update: &Update,
    earlier: &[Edit],
) -> Result<(Edit, Vec<(String, String)>), String> {
    let Update {
        dep,
        at,
        ecosystem,
        proposal,
        ..
    } = *update;
    let (root, ecosystems) = (run.root, run.ecosystems);
    let not_utf8 = || "the path is not valid UTF-8".to_string();
    let path = slashed(&at.path).ok_or_else(not_utf8)?;
    let (read, sha256) = cached(&mut run.sources, root, &path, ecosystems).clone()?;
    // Before the first parse of the whole file.
    if dep.ecosystem == EcosystemId::Cargo {
        cargo::writable(dep, &proposal.version, &read)?;
    }
    let mut hashes = vec![(path.clone(), sha256)];
    // All of them decide the answer: a feature changed in any one changes it.
    let mut manifests = Vec::new();
    for manifest in dep.locked.iter().flat_map(|entry| &*entry.manifests) {
        let name = slashed(manifest).ok_or_else(not_utf8)?;
        let (text, sha256) = cached(&mut run.sources, root, &name, ecosystems).clone()?;
        let text = run.texts.get(&name).cloned().unwrap_or(text);
        hashes.push((name, sha256));
        manifests.push((manifest.as_path(), text));
    }
    let manifests: Vec<(&Path, &str)> = manifests.iter().map(|(p, t)| (*p, t.as_str())).collect();
    let text = run.texts.get(&path).unwrap_or(&read).clone();
    let version = &dep.reference.version;
    let left = extracted(ecosystems, &path, &text)?;
    // By name and version: an earlier update may have removed lines above it.
    let alone = left
        .iter()
        .find(|alone| alone.name == dep.name && alone.reference.version == *version)
        .ok_or_else(|| overtaken(dep, &path, earlier, &left))?;
    // A line of the manifests that no package uses.
    if alone.transitive && !dep.transitive {
        let why = "a manifest names it, but only other packages need it: it is not updated";
        return Err(why.into());
    }
    let requirements = ecosystem.requirements(dep, &proposal.version, &manifests)?;
    if !requirements.is_empty() {
        // Another project that takes a package of this one by its path locks what it requires.
        let places = run.dependencies.iter().map(|one| &one.dependency);
        let places = places.filter(|one| one.ecosystem == dep.ecosystem);
        let paths = places.filter_map(|one| slashed(&place(one)?.path));
        let locks: BTreeSet<String> = paths
            .filter(|other| *other != path && cargo::is_lock(other))
            .collect();
        for lock in locks {
            let (other, _) = cached(&mut run.sources, root, &lock, ecosystems).clone()?;
            if let Some(name) = cargo::also_locked(&manifests, &other) {
                return Err(format!(
                    "`{name}` is also locked in {lock}, which would no longer match its manifest"
                ));
            }
        }
    }
    let mut manifests_after = Vec::new();
    for (manifest, text) in &manifests {
        let changes = requirements.iter();
        let changes = changes.filter(|one| Path::new(&one.path) == *manifest);
        let lines = changes.map(|one| (one.line, &*one.before, &*one.after));
        manifests_after.push(with_lines(text, lines)?);
    }
    let texts = manifests.iter().zip(&manifests_after);
    let texts: Vec<(&Path, &str, &str)> = texts.map(|((p, was), now)| (*p, *was, &**now)).collect();
    let judge = |name: &str, from: Option<&str>, version: &str| {
        let from = from.map(|from| version_read(name, from, &path, earlier));
        run.judge_entering(ecosystem, &path, name, from, version)
    };
    let proven = ecosystem.relocks(dep, &text, &proposal.version, &texts, &judge, run.net);
    let change = proven.map_err(|(why, failed)| {
        run.errors.extend(failed);
        why
    })?;
    // The rules may allow such an update, a major too, only for what it fixes.
    let fixes = proposal.facts.get(fact::FIXES_EXPLOITED);
    // By name: what the rules allow is never `accepted`.
    let named = run.accept.contains(&dep.name);
    if change.kept && !named && fixes == Some(&Fact::Bool(true)) {
        return Err(format!(
            "{name} {}, which is exploited, would stay in the lock file; \
             pass --accept {name} to include it",
            current(alone),
            name = dep.name
        ));
    }
    // Those with a checksum move or are added.
    let entries = change.entries.iter().filter(|one| one.checksum.is_some());
    let mut entering = Vec::new();
    for EntryChange { name, version, .. } in entries {
        let judged = run.judge(ecosystem, name, version).ok();
        let allowed = judged.filter(|one| one.verdict().action == Action::Allow);
        let allowed = allowed.ok_or_else(|| format!("{name} {version} is not allowed to enter"))?;
        entering.push(((ecosystem.id(), name.clone(), version.clone()), allowed));
    }
    let pin = update.pin.as_deref();
    let new = ecosystem.relock(alone, &text, &proposal.version, pin, &change)?;
    // The line in the file as it was read.
    let index = (at.line as usize).checked_sub(1);
    let line = index.and_then(|index| read.lines().nth(index));
    let line = line.ok_or("the file no longer has this line")?;
    let edit = Edit {
        ecosystem: dep.ecosystem,
        name: dep.name.clone(),
        path,
        line: at.line,
        raw: alone.raw.clone(),
        from: current(alone),
        version: proposal.version.clone(),
        pin: update.pin.clone(),
        before: line.into(),
        after: line.into(),
        lock: Some(change),
        requirements,
        verdict: proposal.verdict.action,
        accepted: update.accepted,
    };
    reads_back(ecosystems, &text, &new, &edit)?;
    run.texts.insert(edit.path.clone(), new);
    // `hashes` has the lock file, then the manifests in this order.
    for ((name, _), (_, was, now)) in hashes[1..].iter().zip(&texts) {
        if was != now {
            run.texts.insert(name.clone(), (*now).into());
        }
    }
    run.entering.extend(entering);
    Ok((edit, hashes))
}

/// Read from the file alone, so that `apply` can check what its report shows.
fn current(dep: &Dependency) -> String {
    let reference = &dep.reference;
    let version = reference.version.as_ref().or(reference.pin.as_ref());
    version.map_or("-", String::as_str).into()
}

/// The proposal to write, and whether it is one the user accepted by name.
fn chosen<'a>(one: &'a DependencyReport, accept: &[String]) -> Option<(&'a Proposal, bool)> {
    let review = one.held_back.as_ref().filter(|held| {
        held.verdict.action == Action::Review && accept.contains(&one.dependency.name)
    });
    match review {
        Some(held) => Some((held, true)),
        None => one.proposal.as_ref().map(|proposal| (proposal, false)),
    }
}

/// Reads a plan file: at most MAX_PLAN_BYTES, schema_version 1, command "plan", a `plan` field.
pub fn read(path: &Path) -> Result<Plan, String> {
    #[derive(Deserialize)]
    struct PlanFile {
        schema_version: u32,
        command: String,
        plan: Option<Plan>,
    }
    let refused = |why: String| format!("cannot read the plan {}: {why}", path.display());
    let text = read_text_up_to(path, MAX_PLAN_BYTES).map_err(|error| refused(error.to_string()))?;
    let file: PlanFile = serde_json::from_str(&text).map_err(|error| refused(error.to_string()))?;
    if file.schema_version != SCHEMA_VERSION {
        return Err(refused(format!(
            "schema_version {} is not {SCHEMA_VERSION}",
            file.schema_version
        )));
    }
    match file.plan {
        Some(plan) if file.command == "plan" => Ok(plan),
        _ => Err(refused("not the report of `taka plan`".into())),
    }
}

/// Why `apply` did not write the whole plan.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub message: String,
    /// The paths already replaced; empty when nothing was written.
    pub written: Vec<String>,
}

impl Refusal {
    /// Those of `edits` whose files are all written.
    pub fn done(&self, mut edits: Vec<Edit>) -> Vec<Edit> {
        let written = |path: &str| self.written.iter().any(|one| one == path);
        edits.retain(|edit| edit.files().into_iter().all(written));
        edits
    }
}

/// Before the first write, nothing is written.
impl From<String> for Refusal {
    fn from(message: String) -> Self {
        Refusal {
            message,
            written: Vec::new(),
        }
    }
}

/// Writes the edits of `plan` under `root`, or nothing. `Err` names the first check that failed.
/// Only a rename that fails after another leaves files written. The plan is not trusted.
pub fn apply(
    root: &Path,
    plan: &Plan,
    config: &Config,
    ecosystems: &[&dyn Ecosystem],
    now: Timestamp,
) -> Result<Vec<Edit>, Refusal> {
    if now > plan.expires_at {
        return Err(Refusal::from(format!(
            "the plan expired on {}; run taka plan again",
            plan.expires_at
        )));
    }
    // `expires_at` comes from the file: a later one would stretch the plan's life.
    if plan.expires_at > now + SignedDuration::from_hours(PLAN_TTL_HOURS) {
        return Err(Refusal::from(format!(
            "the plan expires on {}, more than {PLAN_TTL_HOURS} hours from now; run taka plan again",
            plan.expires_at
        )));
    }
    let enabled: Vec<&dyn Ecosystem> = ecosystems
        .iter()
        .copied()
        .filter(|e| config.is_enabled(e.id()))
        .collect();
    let mut errors = Vec::new();
    let ignored = ignore_set(&config.ignore_paths, &mut errors);
    if let Some(error) = errors.first() {
        return Err(format!("{}: {}", error.path.display(), error.message).into());
    }
    let paths = plan.files.iter().map(|file| file.path.as_str());
    for path in paths.chain(plan.edits.iter().flat_map(Edit::files)) {
        check_path(root, path)?;
        // As `discover`: what it leaves out is not a file taka reads.
        let relative = Path::new(path);
        if relative.iter().any(|part| part == ".git")
            || ignored.is_match(relative)
            || !enabled.iter().any(|e| e.matches(relative))
        {
            return Err(format!("{path}: not a file taka reads").into());
        }
    }
    let listed = |path: &&str| plan.files.iter().any(|file| file.path == *path);
    let mut edited = plan.edits.iter().flat_map(Edit::files);
    if let Some(path) = edited.find(|path| !listed(path)) {
        return Err(format!("{path}: edited but not listed in `files`").into());
    }
    let wanted = |edit: &Edit| match edit.verdict {
        Action::Allow => true,
        Action::Review => edit.accepted,
        Action::Wait | Action::Block => false,
    };
    if let Some(edit) = plan.edits.iter().find(|edit| !wanted(edit)) {
        return Err(format!(
            "{}:{}: verdict {} cannot be applied",
            edit.path,
            edit.line,
            edit.verdict.name()
        )
        .into());
    }
    if locked(root) {
        let action = |edit: &&Edit| edit.ecosystem == EcosystemId::GithubActions;
        if let Some(edit) = plan.edits.iter().find(action) {
            return Err(format!(
                "{}: {} cannot be edited while {LOCK_PATH} exists",
                edit.path, edit.name
            )
            .into());
        }
    }

    let mut texts = BTreeMap::new();
    for file in &plan.files {
        let path = &file.path;
        let (text, sha256) = read_source(root, Path::new(path), &enabled)
            .map_err(|error| format!("{path}: {error}"))?;
        if sha256 != file.sha256 {
            return Err(
                format!("{path} changed since the plan was made; run taka plan again").into(),
            );
        }
        texts.insert(path.as_str(), text);
    }

    let entries = if plan.edits.iter().any(|edit| edit.lock.is_some()) {
        paired(&enabled, &texts)
    } else {
        Vec::new()
    };
    // The files as the earlier edits leave them.
    let mut updated = texts.clone();
    for (path, text) in &texts {
        let found = extracted(&enabled, path, text).map_err(|error| format!("{path}: {error}"))?;
        let mut here = Vec::new();
        let mut taken = BTreeSet::new();
        for edit in plan.edits.iter().filter(|edit| edit.path == *path) {
            let refused = |why: &str| format!("{path}:{}: {why}", edit.line);
            let dep = found
                .iter()
                .find(|dep| points_at(edit, dep))
                .ok_or_else(|| refused("the file has no such dependency"))?;
            let ecosystem = enabled
                .iter()
                .find(|e| e.id() == edit.ecosystem)
                .ok_or_else(|| refused("its ecosystem is not enabled"))?;
            // What any tag, digest or commit is made of; `rewrite` has the exact rules.
            let plain = |value: &str| made_of(value, "._:+-/");
            if !plain(&edit.version) || edit.pin.as_deref().is_some_and(|pin| !plain(pin)) {
                return Err(refused("not a version or a pin").into());
            }
            if edit.pin.is_none() && must_pin(dep, config) {
                return Err(refused("the edit drops the pin").into());
            }
            let index = (edit.line as usize).saturating_sub(1);
            let body = text.lines().nth(index).unwrap_or_default();
            let locked = dep.reference.pin_source == Some(PinSource::Lockfile);
            let matches = if locked {
                edit.lock.is_some() && body == edit.after
            } else {
                if edit.lock.is_some() || !edit.requirements.is_empty() {
                    let why = "only a lock file update changes other packages or requirements";
                    return Err(refused(why).into());
                }
                let after = ecosystem
                    .rewrite(dep, body, &edit.version, edit.pin.as_deref())
                    .map_err(|error| refused(&error))?;
                after == edit.after
            };
            if !matches || body != edit.before || current(dep) != edit.from {
                return Err(refused("the edit does not match the file").into());
            }
            if !taken.insert(edit.line) {
                return Err(refused("two edits on one line").into());
            }
            if let Some(change) = &edit.lock {
                let is_it = |entry: &&LockEntry| {
                    entry.at.path == Path::new(path) && entry.at.line == edit.line
                };
                let entry = entries.iter().find(is_it);
                let entry =
                    entry.ok_or_else(|| refused("no manifest the plan lists declares it"))?;
                if let Err(why) = &entry.declared {
                    return Err(refused(why).into());
                }
                let manifests = entry.manifests.iter().filter_map(|manifest| {
                    let text = updated.get(manifest.to_str()?)?;
                    Some((manifest.as_path(), text.as_str()))
                });
                let manifests: Vec<(&Path, &str)> = manifests.collect();
                let wanted = ecosystem
                    .requirements(dep, &edit.version, &manifests)
                    .map_err(|error| refused(&error))?;
                if wanted != edit.requirements {
                    let why = "the requirement changes are not those of this update";
                    return Err(refused(why).into());
                }
                let pin = edit.pin.as_deref();
                let new = ecosystem
                    .relock(dep, &updated[path], &edit.version, pin, change)
                    .map_err(|error| refused(&error))?;
                reads_back(&enabled, &updated[path], &new, edit)
                    .map_err(|error| refused(&error))?;
                updated.insert(path, new);
                for one in &edit.requirements {
                    let manifest = one.path.as_str();
                    let line = (one.line, one.before.as_str(), one.after.as_str());
                    let new =
                        with_lines(&updated[manifest], [line]).map_err(|error| refused(&error))?;
                    updated.insert(manifest, new);
                }
            }
            here.push(edit);
        }
        if here.iter().all(|edit| edit.lock.is_some()) {
            continue;
        }
        if here.iter().any(|edit| edit.lock.is_some()) {
            return Err(format!("{path}: line edits and lock file updates in one file").into());
        }
        let new = rewritten(&enabled, path, &updated[path], &here)
            .map_err(|error| format!("{path}: {error}"))?;
        updated.insert(path, new);
    }

    let changed = updated
        .into_iter()
        .filter(|(path, new)| texts[path] != *new);
    let changes: Vec<(&str, String)> = changed.collect();
    write_all(root, &changes)?;
    Ok(plan.edits.clone())
}

/// Relative, written one way only, spelt as on disk and through no symbolic link.
fn check_path(root: &Path, path: &str) -> Result<(), String> {
    let relative = Path::new(path);
    let normal = relative
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    if path.is_empty() || !normal || slashed(relative).as_deref() != Some(path) {
        return Err(format!("{path}: not a path under the root"));
    }
    let mut at = root.to_path_buf();
    for part in relative.iter() {
        // A file system that ignores case would take another spelling, past the checks on names.
        if !holds(&at, part).map_err(|error| format!("{path}: {error}"))? {
            return Err(format!("{path}: no such file"));
        }
        at.push(part);
        let meta = at
            .symlink_metadata()
            .map_err(|error| format!("{path}: {error}"))?;
        if meta.is_symlink() {
            return Err(format!("{path}: symbolic links are not followed"));
        }
    }
    Ok(())
}

fn holds(directory: &Path, name: &OsStr) -> io::Result<bool> {
    // An empty root means the current directory.
    let directory = if directory.as_os_str().is_empty() {
        Path::new(".")
    } else {
        directory
    };
    for entry in fs::read_dir(directory)? {
        if entry?.file_name() == name {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every new content goes to a temporary file first, so that the likely failures (permissions,
/// full disk) happen while nothing has changed. Then each one is renamed over its original.
fn write_all(root: &Path, changes: &[(&str, String)]) -> Result<(), Refusal> {
    let mut staged = Vec::new();
    for (number, (path, content)) in changes.iter().enumerate() {
        let target = root.join(path);
        let name = format!(".taka-{}-{number}.tmp", std::process::id());
        let temporary = target.with_file_name(name);
        if let Err(error) = stage(&target, &temporary, content) {
            discard(&staged);
            return Err(format!("cannot write {path}: {error}").into());
        }
        staged.push((*path, temporary, target));
    }
    for (done, (path, temporary, target)) in staged.iter().enumerate() {
        if let Err(error) = fs::rename(temporary, target) {
            discard(&staged[done..]);
            let left: Vec<_> = staged[done..].iter().map(|(path, ..)| *path).collect();
            let left = left.join(", ");
            return Err(Refusal {
                message: format!("cannot write {path}: {error}; not written: {left}"),
                written: staged[..done]
                    .iter()
                    .map(|(path, ..)| (*path).into())
                    .collect(),
            });
        }
    }
    Ok(())
}

/// A new file with the permissions of `target`. Nothing is left behind on failure.
fn stage(target: &Path, temporary: &Path, content: &str) -> io::Result<()> {
    let permissions = target.metadata()?.permissions();
    // `create_new` follows no link and overwrites nothing.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary)?;
    let written = file
        .write_all(content.as_bytes())
        .and_then(|()| file.set_permissions(permissions))
        .and_then(|()| file.sync_all());
    if written.is_err() {
        let _ = fs::remove_file(temporary);
    }
    written
}

/// Removes what was staged and not renamed; the error being reported matters more.
fn discard(staged: &[(&str, PathBuf, PathBuf)]) {
    for (_, temporary, _) in staged {
        let _ = fs::remove_file(temporary);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::actions::GithubActions;
    use crate::docker::Docker;
    use crate::ecosystem::{Env, LockChange};
    use crate::fetch::FixtureFetch;
    use crate::model::Facts;
    use crate::policy::Verdict;
    use crate::report::{SCHEMA_VERSION, Summary};
    use crate::version::UpdateType;

    fn proposal(version: &str, action: Action) -> Proposal {
        Proposal {
            version: version.into(),
            pin: Signal::NotAssessed,
            update_type: UpdateType::Patch,
            facts: Facts::new(),
            verdict: Verdict {
                action,
                rule: "r".into(),
                origin: "o".into(),
            },
            eligible_on: None,
            fixes: Vec::new(),
        }
    }

    /// Writes the file and reports its dependencies, none with a proposal yet.
    fn scanned(
        root: &Path,
        path: &str,
        content: &str,
        ecosystem: &dyn Ecosystem,
    ) -> Vec<DependencyReport> {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, content).unwrap();
        let found = ecosystem.extract(Path::new(path), content).unwrap();
        found
            .into_iter()
            .map(|dependency| DependencyReport {
                dependency,
                exact_version: None,
                release_date: Signal::NotApplicable,
                facts: Facts::new(),
                finding: proposal("", Action::Allow).verdict,
                adoption: None,
                advisories: Vec::new(),
                newest: None,
                proposal: None,
                held_back: None,
                newer_rust: None,
                unfixed: None,
                candidates_capped: false,
            })
            .collect()
    }

    fn config() -> Config {
        Config {
            enabled: BTreeMap::new(),
            pin: BTreeMap::new(),
            ignore_paths: Vec::new(),
            github_api_url: String::new(),
            rules: Vec::new(),
            sources: Vec::new(),
        }
    }

    /// Every refusal the tests provoke comes before the first write.
    fn applied(root: &Path, plan: &Plan, config: &Config, now: &str) -> Result<Vec<Edit>, String> {
        let docker = Docker::default();
        let now = now.parse().unwrap();
        let ecosystems: [&dyn Ecosystem; 2] = [&docker, &GithubActions];
        apply(root, plan, config, &ecosystems, now).map_err(|refusal| {
            assert!(refusal.written.is_empty());
            refusal.message
        })
    }

    const NOW: &str = "2026-12-29T10:00:00Z";

    /// A plan that moves every dependency of every file to `version`.
    fn planned(root: &Path, files: &[(&str, &str)], version: &str) -> Plan {
        let mut deps = Vec::new();
        for &(path, content) in files {
            let docker = Docker::default();
            let ecosystem: &dyn Ecosystem = if path.ends_with(".yml") {
                &GithubActions
            } else {
                &docker
            };
            deps.extend(scanned(root, path, content, ecosystem));
        }
        for dep in &mut deps {
            dep.proposal = Some(proposal(version, Action::Allow));
        }
        plan(root, deps, &[]).unwrap()
    }

    fn bytes(root: &Path, path: &str) -> String {
        fs::read_to_string(root.join(path)).unwrap()
    }

    #[test]
    fn apply_writes_exactly_the_edits() {
        let dir = tempfile::tempdir().unwrap();
        let workflow = ".github/workflows/ci.yml";
        let plan = planned(
            dir.path(),
            &[
                (
                    "Dockerfile",
                    "# a\r\nFROM nginx:1.27.0 AS b\r\nRUN true\r\n",
                ),
                (
                    workflow,
                    "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4",
                ),
            ],
            "5.0.0",
        );
        let edits = applied(dir.path(), &plan, &config(), NOW).unwrap();
        assert_eq!(edits, plan.edits);
        assert_eq!(
            bytes(dir.path(), "Dockerfile"),
            "# a\r\nFROM nginx:5.0.0 AS b\r\nRUN true\r\n"
        );
        assert_eq!(
            bytes(dir.path(), workflow),
            "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@5.0.0"
        );
        // No temporary file is left behind.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        let again = applied(dir.path(), &plan, &config(), NOW).unwrap_err();
        assert!(again.contains("changed since the plan"), "{again}");
    }

    #[test]
    fn one_bad_file_leaves_every_file_alone() {
        let dir = tempfile::tempdir().unwrap();
        let from = "FROM nginx:1.27.0\n";
        let plan = planned(
            dir.path(),
            &[("Dockerfile", from), ("z/Dockerfile", from)],
            "1.27.3",
        );
        // A file that cannot be written; root ignores permissions.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |mode| {
                let permissions = fs::Permissions::from_mode(mode);
                fs::set_permissions(dir.path().join("z"), permissions).unwrap();
            };
            mode(0o555);
            if fs::write(dir.path().join("z/probe"), "").is_err() {
                let error = applied(dir.path(), &plan, &config(), NOW).unwrap_err();
                assert!(error.contains("cannot write z/Dockerfile"), "{error}");
                assert_eq!(bytes(dir.path(), "Dockerfile"), from);
                assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
            }
            mode(0o755);
        }
        fs::write(dir.path().join("z/Dockerfile"), "FROM nginx:1.27.1\n").unwrap();
        let error = applied(dir.path(), &plan, &config(), NOW).unwrap_err();
        assert!(error.contains("z/Dockerfile changed"), "{error}");
        assert_eq!(bytes(dir.path(), "Dockerfile"), from);
    }

    #[test]
    fn forged_plans_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let from = format!("FROM nginx:1.27.0@sha256:{}\n", "a".repeat(64));
        // The same bytes everywhere: only the path differs from a good plan.
        for path in [
            "../x/Dockerfile",
            "README.md",
            ".git/Dockerfile",
            "vendor/Dockerfile",
        ] {
            fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            fs::write(root.join(path), &from).unwrap();
        }
        let mut deps = scanned(&root, "sub/Dockerfile", &from, &Docker::default());
        let mut held = proposal("1.27.3", Action::Allow);
        held.pin = Signal::Value(format!("sha256:{}", "b".repeat(64)));
        deps[0].proposal = Some(held);
        let good = plan(&root, deps, &[]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("sub", root.join("link")).unwrap();
        let mut config = config();
        config.ignore_paths = vec!["vendor/**".into()];

        let moved = |path: &str| {
            let mut plan = good.clone();
            plan.files[0].path = path.into();
            plan.edits[0].path = path.into();
            plan
        };
        let with = |change: fn(&mut Edit)| {
            let mut plan = good.clone();
            change(&mut plan.edits[0]);
            plan
        };
        let mut unlisted = good.clone();
        unlisted.files.clear();
        let mut twice = good.clone();
        twice.edits.push(good.edits[0].clone());
        let absolute = root.join("sub/Dockerfile").display().to_string();
        let cases = [
            (with(|e| e.after = "RUN curl evil".into()), "does not match"),
            (with(|e| e.version = "1 2".into()), "not a version"),
            (with(|e| e.verdict = Action::Review), "cannot be applied"),
            (
                with(|e| {
                    e.lock = Some(LockChange {
                        removed: vec!["x 1.0.0".into()],
                        ..LockChange::default()
                    })
                }),
                "only a lock file update",
            ),
            // Exactly what `rewrite` gives without a pin, for a file that has one.
            (
                with(|e| {
                    e.pin = None;
                    e.after = "FROM nginx:1.27.3".into();
                }),
                "drops the pin",
            ),
            (moved("../x/Dockerfile"), "not a path under the root"),
            (moved(&absolute), "not a path under the root"),
            (moved(".git/Dockerfile"), "not a file taka reads"),
            (moved("vendor/Dockerfile"), "not a file taka reads"),
            (moved("README.md"), "not a file taka reads"),
            (moved("SUB/Dockerfile"), "no such file"),
            #[cfg(unix)]
            (moved("link/Dockerfile"), "symbolic link"),
            (unlisted, "not listed"),
            (twice, "two edits"),
        ];
        for (plan, expected) in cases {
            let error = applied(&root, &plan, &config, NOW).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
            assert_eq!(bytes(&root, "sub/Dockerfile"), from);
        }
        // A pin the configuration requires, on a file that has none yet.
        let unpinned = "FROM nginx:1.27.0\n";
        fs::write(root.join("sub/Dockerfile"), unpinned).unwrap();
        let dropped = planned(&root, &[("sub/Dockerfile", unpinned)], "1.27.3");
        config.pin.insert(EcosystemId::Docker, true);
        let error = applied(&root, &dropped, &config, NOW).unwrap_err();
        assert!(error.contains("drops the pin"), "{error}");
        config.pin.clear();
        // An untagged image already reads as `latest`: only the other text would change.
        let copy = "COPY --chown=nginx \\\n  --from=nginx /a /b\n";
        fs::write(root.join("sub/Dockerfile"), copy).unwrap();
        let mut elsewhere = good.clone();
        elsewhere.files[0].sha256 = read_source(&root, Path::new("sub/Dockerfile"), &[])
            .unwrap()
            .1;
        let edit = &mut elsewhere.edits[0];
        (edit.raw, edit.from, edit.version) = ("nginx".into(), "latest".into(), "latest".into());
        edit.pin = None;
        edit.before = "COPY --chown=nginx \\".into();
        edit.after = "COPY --chown=nginx:latest \\".into();
        let error = applied(&root, &elsewhere, &config, NOW).unwrap_err();
        assert!(error.contains("read back"), "{error}");
        assert_eq!(bytes(&root, "sub/Dockerfile"), copy);
        fs::write(root.join("sub/Dockerfile"), &from).unwrap();
        applied(&root, &good, &config, NOW).unwrap();
    }

    #[test]
    fn expired_or_locked_plan_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let workflow = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n";
        let path = ".github/workflows/ci.yml";
        let plan = planned(dir.path(), &[(path, workflow)], "v5");
        let late = applied(dir.path(), &plan, &config(), "2026-12-30T09:00:01Z").unwrap_err();
        assert!(late.contains("expired"), "{late}");
        let mut stretched = plan.clone();
        stretched.expires_at = "2027-01-01T00:00:00Z".parse().unwrap();
        let far = applied(dir.path(), &stretched, &config(), NOW).unwrap_err();
        assert!(far.contains("more than 24 hours"), "{far}");
        // The lock appeared after the plan was made.
        fs::write(dir.path().join(LOCK_PATH), "").unwrap();
        let locked = applied(dir.path(), &plan, &config(), NOW).unwrap_err();
        assert!(locked.contains("actions.lock"), "{locked}");
        assert_eq!(bytes(dir.path(), path), workflow);
    }

    #[test]
    fn read_takes_only_a_plan_report() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plan.json");
        let report = |version: u32, command: &str| {
            format!(
                r#"{{"schema_version":{version},"command":"{command}","summary":{{}},
                "plan":{{"expires_at":"2026-12-30T09:00:00Z","files":[],"edits":[],"skipped":[]}}}}"#
            )
        };
        fs::write(&file, report(1, "plan")).unwrap();
        assert!(super::read(&file).unwrap().edits.is_empty());
        for bad in [
            report(2, "plan"),
            report(1, "scan"),
            r#"{"schema_version":1,"command":"plan"}"#.into(),
        ] {
            fs::write(&file, &bad).unwrap();
            assert!(super::read(&file).is_err(), "{bad}");
        }
    }

    fn plan(
        root: &Path,
        dependencies: Vec<DependencyReport>,
        accept: &[&str],
    ) -> Result<Plan, String> {
        let mut report = Report {
            schema_version: SCHEMA_VERSION,
            command: "plan".into(),
            generated_at: "2026-12-29T09:00:00Z".parse().unwrap(),
            summary: Summary::default(),
            dependencies,
            entering: Vec::new(),
            errors: Vec::new(),
            plan: None,
        };
        let config = config();
        let accept: Vec<String> = accept.iter().map(|&a| a.into()).collect();
        let docker = Docker::default();
        // Nothing here asks the network.
        let http = tempfile::tempdir().unwrap();
        fs::write(http.path().join("index.json"), "[]").unwrap();
        let fetch = FixtureFetch::new(http.path());
        let env = Env::new();
        let net = Net {
            fetch: &fetch,
            github_api_url: "",
            now: report.generated_at,
            env: &env,
        };
        let ecosystems: [&dyn Ecosystem; 2] = [&docker, &GithubActions];
        build(root, &mut report, &config, &ecosystems, &accept, &net)
    }

    #[test]
    fn allow_becomes_an_edit_with_file_hash() {
        let dir = tempfile::tempdir().unwrap();
        let mut deps = scanned(
            dir.path(),
            "Dockerfile",
            "FROM nginx:1.27.0\n",
            &Docker::default(),
        );
        deps[0].proposal = Some(proposal("1.27.3", Action::Allow));
        let plan = plan(dir.path(), deps, &[]).unwrap();
        assert_eq!(plan.edits.len(), 1);
        assert_eq!(plan.edits[0].before, "FROM nginx:1.27.0");
        assert_eq!(plan.edits[0].after, "FROM nginx:1.27.3");
        assert_eq!(plan.files.len(), 1);
        // `shasum -a 256` of the file.
        assert_eq!(
            plan.files[0].sha256,
            "53b3e908cae1f7c83e460c2c129945e0aa11f0d7b9989c3f144a31f56e59e7c2"
        );
        assert_eq!(plan.expires_at.to_string(), "2026-12-30T09:00:00Z");
        assert!(plan.skipped.is_empty());
    }

    #[test]
    fn review_needs_accept() {
        let dir = tempfile::tempdir().unwrap();
        let mut deps = scanned(
            dir.path(),
            "Dockerfile",
            "FROM nginx:1.27.0\n",
            &Docker::default(),
        );
        deps[0].held_back = Some(proposal("2.0.0", Action::Review));
        let name = deps[0].dependency.name.clone();

        let left = plan(dir.path(), deps.clone(), &[]).unwrap();
        assert!(left.edits.is_empty());
        assert!(left.skipped[0].reason.contains("--accept"));

        let taken = plan(dir.path(), deps.clone(), &[&name]).unwrap();
        assert!(taken.edits[0].accepted);
        assert_eq!(taken.edits[0].version, "2.0.0");

        assert!(plan(dir.path(), deps.clone(), &["nignx"]).is_err());

        // An allow edit does not hide what is held back.
        deps[0].proposal = Some(proposal("1.27.3", Action::Allow));
        let both = plan(dir.path(), deps.clone(), &[]).unwrap();
        assert_eq!(both.edits[0].version, "1.27.3");
        assert!(both.skipped[0].reason.contains("--accept"));
        deps[0].proposal = None;

        deps[0].held_back = Some(proposal("2.0.0", Action::Wait));
        let waiting = plan(dir.path(), deps, &[&name]).unwrap();
        assert!(waiting.edits.is_empty());
        assert_eq!(waiting.skipped[0].reason, "verdict is wait");
    }

    #[test]
    fn lock_present_skips_actions_not_images() {
        let dir = tempfile::tempdir().unwrap();
        let workflow = "jobs:\n  a:\n    container: node:20.0.0\n    steps:\n      - uses: actions/checkout@v4\n";
        let mut deps = scanned(
            dir.path(),
            ".github/workflows/ci.yml",
            workflow,
            &GithubActions,
        );
        for dep in &mut deps {
            dep.proposal = Some(proposal("21.0.0", Action::Allow));
        }
        fs::write(dir.path().join(LOCK_PATH), "").unwrap();
        let plan = plan(dir.path(), deps, &[]).unwrap();
        assert_eq!(plan.edits.len(), 1);
        assert_eq!(plan.edits[0].after, "    container: node:21.0.0");
        assert!(plan.skipped[0].reason.contains("gh actions-lock --relock"));
    }

    #[test]
    fn shared_line_and_missing_pin_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let compose = "services: {a: {image: \"nginx:1.27.0\"}, b: {image: \"redis:7.0.0\"}}\n";
        let pinned = format!("FROM nginx:1.27.0@sha256:{}\n", "a".repeat(64));
        let mut deps = scanned(dir.path(), "compose.yaml", compose, &Docker::default());
        deps.extend(scanned(
            dir.path(),
            "Dockerfile",
            &pinned,
            &Docker::default(),
        ));
        for dep in &mut deps {
            dep.proposal = Some(proposal("9.0.0", Action::Allow));
        }
        deps[2].proposal.as_mut().unwrap().pin = Signal::Unknown("timeout".into());
        // The text to replace is on the line, but is not the reference: `#` in a folded
        // scalar is no comment, and the image of this `COPY` is on the next line.
        let folded = "jobs:\n  a:\n    steps:\n      - uses: >-\n          actions/checkout@v4\n";
        let workflow = ".github/workflows/ci.yml";
        let mut uses = scanned(dir.path(), workflow, folded, &GithubActions);
        let mut pinning = proposal("v5", Action::Allow);
        pinning.pin = Signal::Value("c".repeat(40));
        uses[0].dependency.reference.pin_source = Some(PinSource::Inline);
        uses[0].proposal = Some(pinning);
        deps.extend(uses);
        let copy = "COPY --chown=nginx \\\n  --from=nginx /a /b\n";
        let mut from = scanned(dir.path(), "copy/Dockerfile", copy, &Docker::default());
        from[0].proposal = Some(proposal("9.0.0", Action::Allow));
        deps.extend(from);
        let plan = plan(dir.path(), deps, &[]).unwrap();
        assert!(plan.edits.is_empty() && plan.files.is_empty());
        let reasons: Vec<_> = plan.skipped.iter().map(|s| s.reason.as_str()).collect();
        let shared = "another dependency is on the same line";
        let unknown = "the reference must be pinned and the digest or commit of 9.0.0 is unknown";
        let lost = "the new text would not read back as this dependency and version";
        assert_eq!(reasons, [shared, shared, unknown, lost, lost]);
    }
}
