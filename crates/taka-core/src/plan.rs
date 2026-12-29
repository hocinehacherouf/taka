//! The edits a `plan` report asks for.

use std::collections::btree_map::{BTreeMap, Entry};
use std::io::ErrorKind;
use std::path::Path;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::actions::LOCK_PATH;
use crate::config::Config;
use crate::ecosystem::Ecosystem;
use crate::model::{EcosystemId, PinSource, Signal};
use crate::parse::read_text;
use crate::policy::Action;
use crate::report::{DependencyReport, Proposal, Report};
use crate::version::UpdateType;

pub const PLAN_TTL_HOURS: i64 = 24;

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
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// The whole line, without its ending.
    pub before: String,
    pub after: String,
    pub verdict: Action,
    pub accepted: bool,
}

/// A proposal that is not an edit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Skipped {
    pub name: String,
    pub path: Option<String>,
    pub line: Option<u32>,
    pub reason: String,
}

/// The text of a file and its SHA-256, or why it could not be read.
type Source = Result<(String, String), String>;

fn read(path: &Path) -> Source {
    let text = read_text(path).map_err(|error| format!("cannot read the file: {error}"))?;
    let hash = Sha256::digest(text.as_bytes());
    let sha256 = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok((text, sha256))
}

fn slashed(path: &Path) -> Option<String> {
    let parts: Option<Vec<_>> = path.iter().map(|part| part.to_str()).collect();
    parts.map(|parts| parts.join("/"))
}

/// The plan of a finished `plan` report. `Err` when a name in `accept` matches no dependency.
pub fn build(
    root: &Path,
    report: &Report,
    config: &Config,
    ecosystems: &[&dyn Ecosystem],
    accept: &[String],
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
    // A lock that cannot be looked at counts as present.
    let lock = root.join(LOCK_PATH).symlink_metadata();
    let locked = !matches!(lock, Err(error) if error.kind() == ErrorKind::NotFound);

    let mut sources = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut edits = Vec::new();
    let mut skipped = Vec::new();
    for one in &report.dependencies {
        let dep = &one.dependency;
        if dep.reference.unresolved {
            continue;
        }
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
        // What is held back is left out even when an older version becomes an edit.
        if let Some(held) = &one.held_back
            && !matches!(chosen, Some((_, true)))
        {
            let action = held.verdict.action;
            let mut reason = format!("verdict is {}", action.name());
            if action == Action::Review {
                reason += &format!("; pass --accept {} to include it", dep.name);
            }
            skip(reason);
        }
        let Some((proposal, accepted)) = chosen else {
            continue;
        };
        let location = match &dep.location {
            Some(location) if !dep.transitive => location,
            _ => {
                skip("comes from actions.lock only; no file line to edit".into());
                continue;
            }
        };
        if dep.ecosystem == EcosystemId::GithubActions && locked {
            skip(
                "workflow is locked by actions.lock; run gh actions-lock --relock \
                 after updating by hand"
                    .into(),
            );
            continue;
        }
        let same_line = |d: &&DependencyReport| d.dependency.location == dep.location;
        if report.dependencies.iter().filter(same_line).count() > 1 {
            skip("another dependency is on the same line".into());
            continue;
        }
        let Some(path) = path.clone() else {
            skip("the path is not valid UTF-8".into());
            continue;
        };
        let source = match sources.entry(path.clone()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(read(&root.join(&location.path))),
        };
        let (text, sha256) = match source {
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
        let must_pin = dep.reference.pin_source == Some(PinSource::Inline)
            || config.pin.get(&dep.ecosystem) == Some(&true)
            || matches!(proposal.update_type, UpdateType::Pin | UpdateType::Digest);
        let pin = match &proposal.pin {
            _ if !must_pin => None,
            Signal::Value(pin) => Some(pin.clone()),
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
        let after = match ecosystem.rewrite(dep, before, &proposal.version, pin.as_deref()) {
            Ok(after) => after,
            Err(reason) => {
                skip(reason);
                continue;
            }
        };
        if after == before {
            continue;
        }
        files.insert(path.clone(), sha256.clone());
        edits.push(Edit {
            ecosystem: dep.ecosystem,
            name: dep.name.clone(),
            path,
            line: location.line,
            raw: dep.raw.clone(),
            version: proposal.version.clone(),
            pin,
            before: before.into(),
            after,
            verdict: proposal.verdict.action,
            accepted,
        });
    }
    edits.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::actions::GithubActions;
    use crate::docker::Docker;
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
                candidates_capped: false,
            })
            .collect()
    }

    fn plan(
        root: &Path,
        dependencies: Vec<DependencyReport>,
        accept: &[&str],
    ) -> Result<Plan, String> {
        let report = Report {
            schema_version: SCHEMA_VERSION,
            command: "plan".into(),
            generated_at: "2026-12-29T09:00:00Z".parse().unwrap(),
            summary: Summary::default(),
            dependencies,
            errors: Vec::new(),
            plan: None,
        };
        let config = Config {
            enabled: BTreeMap::new(),
            pin: BTreeMap::new(),
            ignore_paths: Vec::new(),
            github_api_url: String::new(),
            rules: Vec::new(),
            sources: Vec::new(),
        };
        let accept: Vec<String> = accept.iter().map(|&a| a.into()).collect();
        let docker = Docker::default();
        build(root, &report, &config, &[&docker, &GithubActions], &accept)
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
        let plan = plan(dir.path(), deps, &[]).unwrap();
        assert!(plan.edits.is_empty() && plan.files.is_empty());
        assert_eq!(plan.skipped.len(), 3);
    }
}
