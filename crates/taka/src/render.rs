//! The report as text for a terminal.
//!
//! Much of it comes from the scanned repository and from remote sources, so every line goes
//! through [`clean`]: an escape sequence must not rewrite what the reader sees.

use std::collections::{BTreeMap, BTreeSet};

use taka_core::engine;
use taka_core::model::{Fact, Signal, fact};
use taka_core::plan::{Applied, Edit, Plan};
use taka_core::policy::{Action, Verdict};
use taka_core::report::{DependencyReport, Proposal, Report};

/// `text` without the characters that move the cursor or reorder what is shown.
pub fn clean(text: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    text.replace(hidden, "\u{fffd}")
}

fn line(out: &mut String, text: &str) {
    out.push_str(&clean(text));
    out.push('\n');
}

/// `<label>  <ACTION>  <rule> (<origin>)`, the action in colour.
fn verdict_line(out: &mut String, label: &str, verdict: &Verdict) {
    let colour = match verdict.action {
        Action::Allow => anstyle::AnsiColor::Green,
        Action::Wait | Action::Review => anstyle::AnsiColor::Yellow,
        Action::Block => anstyle::AnsiColor::Red,
    };
    let style = colour.on_default();
    let action = verdict.action.name().to_uppercase();
    let rule = clean(&format!("{} ({})", verdict.rule, verdict.origin));
    let label = clean(label);
    out.push_str(&format!("{label}  {style}{action}{style:#}  {rule}\n"));
}

fn counts(by_action: &BTreeMap<Action, usize>) -> String {
    let all: Vec<_> = by_action
        .iter()
        .rev()
        .map(|(action, n)| format!("{n} {}", action.name()))
        .collect();
    if all.is_empty() {
        return "none".into();
    }
    all.join(", ")
}

pub fn terminal(report: &Report) -> String {
    let mut out = String::new();
    if report.command != "check" {
        totals(&mut out, report);
    }
    let mut folded: BTreeMap<String, usize> = BTreeMap::new();
    for one in &report.dependencies {
        let offers = one.proposal.is_some()
            || one.held_back.is_some()
            || one.newer_rust.is_some()
            || one.unfixed.is_some();
        if one.dependency.transitive
            && !offers
            && one.finding.action == Action::Allow
            && !one.facts.values().any(|f| matches!(f, Fact::Unknown(_)))
            && let Some(at) = &one.dependency.location
        {
            *folded.entry(at.path.display().to_string()).or_default() += 1;
            continue;
        }
        if !out.is_empty() {
            line(&mut out, "");
        }
        dependency(&mut out, one, report.generated_at);
    }
    if !folded.is_empty() {
        line(&mut out, "");
    }
    for (path, count) in folded {
        let text = format!("{path}: {count} more transitive, verdict allow");
        line(&mut out, &text);
    }
    if !report.entering.is_empty() {
        line(&mut out, "");
        line(&mut out, "Entering with these updates");
    }
    for one in &report.entering {
        line(&mut out, "");
        dependency(&mut out, one, report.generated_at);
    }
    if !report.errors.is_empty() {
        line(&mut out, "");
        line(&mut out, "Errors and unknowns");
        for error in &report.errors {
            line(&mut out, &format!("  {}: {}", error.scope, error.message));
        }
    }
    if report.command == "check" {
        line(&mut out, "");
        line(&mut out, &answer(report));
    }
    if let Some(plan) = &report.plan {
        line(&mut out, "");
        planned(&mut out, plan);
    }
    out
}

fn many(n: usize, noun: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{s}")
}

/// How many files `edits` write.
fn files(edits: &[Edit]) -> usize {
    let all: BTreeSet<&str> = edits.iter().flat_map(Edit::files).collect();
    all.len()
}

/// What `apply` would write, and what the plan leaves out.
fn planned(out: &mut String, plan: &Plan) {
    let edits = many(plan.edits.len(), "edit");
    let files = many(files(&plan.edits), "file");
    let left = plan.skipped.len();
    line(out, &format!("Plan: {edits} in {files}, {left} left out."));
    for edit in &plan.edits {
        edit_line(out, edit);
    }
    for skipped in &plan.skipped {
        let at = match (&skipped.path, skipped.line) {
            (Some(path), Some(line)) => format!("{path}:{line}  "),
            _ => String::new(),
        };
        line(out, &format!("  {at}{}  {}", skipped.name, skipped.reason));
    }
}

fn edit_line(out: &mut String, edit: &Edit) {
    let at = format!("{}:{}", edit.path, edit.line);
    let pinned = if edit.pin.is_some() { " (pinned)" } else { "" };
    let accepted = if edit.accepted { " (accepted)" } else { "" };
    let change = format!("{} {} -> {}", edit.name, edit.from, edit.version);
    line(out, &format!("  {at:<28}  {change}{pinned}{accepted}"));
    for one in &edit.requirements {
        let (before, after) = (one.before.trim(), one.after.trim());
        let at = format!("{}:{}", one.path, one.line);
        line(out, &format!("      {at}: {before} -> {after}"));
    }
    let Some(lock) = &edit.lock else {
        return;
    };
    if lock.kept {
        let stays = "stays in the lock file, other packages need it";
        line(out, &format!("      {stays}: {} {}", edit.name, edit.from));
    }
    let entries = &lock.entries;
    let moves = entries.iter().filter_map(|one| {
        let from = one.from.as_ref().filter(|&from| *from != one.version)?;
        Some(format!("{} {from} -> {}", one.name, one.version))
    });
    let new = entries.iter().filter(|one| one.from.is_none());
    let new = new.map(|one| format!("{} {}", one.name, one.version));
    let rewired = entries.iter().filter_map(|one| {
        let added = one.added.iter().map(|to| format!("+{to}"));
        let all: Vec<String> = added
            .chain(one.dropped.iter().map(|to| format!("-{to}")))
            .collect();
        let kept = one.from.is_some() && !all.is_empty();
        kept.then(|| format!("{} {} ({})", one.name, one.version, all.join(", ")))
    });
    for (what, packages) in [
        ("now depends on", lock.added.clone()),
        ("no longer depends on", lock.dropped.clone()),
        ("also moves", moves.collect()),
        ("added to the lock file", new.collect()),
        ("also changes the dependencies of", rewired.collect()),
        ("removed from the lock file", lock.removed.clone()),
    ] {
        if !packages.is_empty() {
            line(out, &format!("      {what}: {}", packages.join(", ")));
        }
    }
}

/// The report of `apply`, done or refused.
pub fn applied(report: &Applied) -> String {
    let mut out = String::new();
    if !report.errors.is_empty() {
        for error in &report.errors {
            line(&mut out, &format!("error: {}", error.message));
        }
        // Only a failure between two files leaves some written.
        if report.written.is_empty() {
            line(&mut out, "Nothing was written.");
        } else {
            let files = report.written.join(", ");
            line(&mut out, &format!("Written: {files}"));
            line(&mut out, "The directory is partly updated.");
        }
        return out;
    }
    let updates = many(report.applied.len(), "update");
    let files = many(files(&report.applied), "file");
    line(&mut out, &format!("Applied {updates} in {files}."));
    for edit in &report.applied {
        edit_line(&mut out, edit);
    }
    let left = report.skipped.len();
    line(&mut out, &format!("Left out by the plan: {left}."));
    line(&mut out, "Nothing was committed.");
    out
}

/// The last line of `check`. Any error, an answer missing offline included, is never a
/// go-ahead, whatever the rules say. A go-ahead names what it was given without.
fn answer(report: &Report) -> String {
    let verdicts = report.dependencies.iter().map(|d| d.verdict());
    match verdicts.max_by_key(|v| v.action) {
        Some(v) if report.errors.is_empty() => match v.action {
            Action::Allow => {
                let facts = report.dependencies.iter().flat_map(|d| &d.facts);
                let gaps = facts.filter(|(_, f)| **f == Fact::NotAssessed);
                let gaps: Vec<_> = gaps.map(|(key, _)| *key).collect();
                match gaps.as_slice() {
                    [] => "OK to download".into(),
                    gaps => format!("OK to download (not assessed: {})", gaps.join(", ")),
                }
            }
            _ => format!("Do not download: {} ({})", v.rule, v.origin),
        },
        _ => "Do not download: the check is incomplete".into(),
    }
}

fn totals(out: &mut String, report: &Report) {
    let summary = &report.summary;
    line(
        out,
        &format!(
            "{} dependencies, {} unresolved",
            summary.dependencies, summary.unresolved
        ),
    );
    line(out, &format!("Findings:  {}", counts(&summary.findings)));
    if report.command == "plan" {
        line(out, &format!("Proposals: {}", counts(&summary.proposals)));
    }
    let each: Vec<_> = summary
        .libyears
        .iter()
        .map(|(id, years)| format!("{} {years:.2}", id.name()))
        .collect();
    let each = match each.as_slice() {
        [] => String::new(),
        each => format!(" ({})", each.join(", ")),
    };
    line(
        out,
        &format!(
            "Libyears:  {:.2}{each}, {} undated",
            summary.libyears_total, summary.undated
        ),
    );
    if summary.advisories_only > 0 {
        let count = summary.advisories_only;
        line(
            out,
            &format!("Checked against advisories only: {count} transitive"),
        );
    }
    if !summary.not_assessed.is_empty() {
        let listed = summary.not_assessed.join(", ");
        line(out, &format!("Not assessed: {listed}"));
    }
    line(out, &format!("Errors: {}", report.errors.len()));
}

/// What a verdict was given without: never to be read as clean.
fn gaps(out: &mut String, facts: &taka_core::model::Facts) {
    type Test = fn(&Fact) -> bool;
    let kinds: [(&str, Test); 2] = [
        ("unknown", |f| matches!(f, Fact::Unknown(_))),
        ("not assessed", |f| matches!(f, Fact::NotAssessed)),
    ];
    for (label, is) in kinds {
        let keys: Vec<_> = facts
            .iter()
            .filter(|(_, f)| is(f))
            .map(|(k, _)| *k)
            .collect();
        if !keys.is_empty() {
            line(out, &format!("            {label}: {}", keys.join(", ")));
        }
    }
}

fn age_text(age: &Fact) -> Option<String> {
    match age {
        Fact::Age { days, origin } => Some(format!("age {days} days ({} date)", origin.name())),
        Fact::Unknown(reason) => Some(format!("age unknown: {reason}")),
        _ => None,
    }
}

fn dependency(out: &mut String, one: &DependencyReport, now: jiff::Timestamp) {
    let dep = &one.dependency;
    let reference = &dep.reference;
    let version = reference.version.as_ref().or(one.exact_version.as_ref());
    let version = version.or(reference.pin.as_ref());
    let mut head = format!("{}  {}", dep.name, version.map_or("-", String::as_str));
    if let Some(at) = &dep.location {
        head += &format!("  {}:{}", at.path.display(), at.line);
    }
    if dep.transitive {
        head += "  (transitive)";
    }
    line(out, &head);
    verdict_line(out, "  current ", &one.finding);
    if let Some(reason) = dep.foreign.as_ref().or(dep.unresolved_reason.as_ref()) {
        line(out, &format!("            {reason}"));
    }
    for advisory in &one.advisories {
        let exploited = match advisory.exploited {
            Some(true) => "  exploited",
            Some(false) => "",
            None => "  exploitation unknown",
        };
        let fixed = match advisory.fixed_in.as_slice() {
            [] => "no fixed version".into(),
            versions => format!("fixed in {}", versions.join(", ")),
        };
        line(
            out,
            &format!("            {}{exploited}  {fixed}", advisory.id),
        );
    }
    gaps(out, &one.facts);
    if let Some(verdict) = &one.adoption {
        verdict_line(out, "  adoption", verdict);
        if let Some(age) = age_text(&engine::age(&one.release_date, now)) {
            line(out, &format!("            {age}"));
        }
    }
    if let Some(shown) = &one.proposal {
        proposal(out, "proposal", shown);
    }
    if let Some(shown) = &one.held_back {
        proposal(out, "held back", shown);
    }
    if let Some(newer) = &one.newer_rust {
        verdict_line(
            out,
            &format!("  newer Rust  {}", newer.version),
            &newer.verdict,
        );
        line(out, &format!("            {}", newer.reason));
        if !newer.fixes.is_empty() {
            let but = match one.proposal {
                Some(_) => ", which the proposal does not",
                None => "",
            };
            line(
                out,
                &format!("            fixes {}{but}", newer.fixes.join(", ")),
            );
        }
    }
    if let Some(reason) = &one.unfixed {
        line(out, &format!("  no fix      {reason}"));
    }
    if one.candidates_capped {
        line(out, "  not every newer version was judged");
    }
}

fn proposal(out: &mut String, label: &str, shown: &Proposal) {
    let mut kind = shown.update_type.name().to_string();
    if let Some(Fact::Count(known @ 1..)) = shown.facts.get(fact::VULNERABILITIES) {
        kind += &format!(", known vulnerabilities: {known}");
    }
    let label = format!("  {label}  {} ({kind})", shown.version);
    verdict_line(out, &label, &shown.verdict);
    let mut details = Vec::new();
    details.extend(shown.facts.get(fact::AGE).and_then(age_text));
    if let Some(date) = shown.eligible_on {
        details.push(format!("eligible on {date}"));
    }
    if !shown.fixes.is_empty() {
        details.push(format!("fixes {}", shown.fixes.join(", ")));
    }
    if !details.is_empty() {
        line(out, &format!("            {}", details.join("   ")));
    }
    match &shown.pin {
        Signal::Value(pin) => line(out, &format!("            pin {pin}")),
        Signal::Unknown(reason) => line(out, &format!("            pin unknown: {reason}")),
        Signal::NotApplicable | Signal::NotAssessed => {}
    }
    gaps(out, &shown.facts);
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use taka_core::actions::GithubActions;
    use taka_core::ecosystem::{Ecosystem, EntryChange, LockChange, RequirementChange};
    use taka_core::model::{DateOrigin, Dated, Facts, Location};
    use taka_core::plan::Refusal;
    use taka_core::report::{ReportError, SCHEMA_VERSION, Summary};
    use taka_core::version::UpdateType;

    use super::*;

    /// Only what is allowed is folded: a transitive package to look at has its own lines.
    #[test]
    fn allowed_transitive_dependencies_are_counted() {
        let one = |name: &str, action, transitive| {
            let mut dependency = GithubActions.parse_arg(&format!("{name}@v1")).unwrap();
            dependency.transitive = transitive;
            dependency.location = Some(Location {
                path: Path::new("a.lock").into(),
                line: 1,
            });
            DependencyReport {
                dependency,
                exact_version: None,
                release_date: Signal::NotAssessed,
                facts: Facts::new(),
                finding: Verdict {
                    action,
                    rule: "r".into(),
                    origin: "o".into(),
                },
                adoption: None,
                advisories: Vec::new(),
                newest: None,
                proposal: None,
                held_back: None,
                newer_rust: None,
                unfixed: None,
                candidates_capped: false,
            }
        };
        let report = Report {
            schema_version: SCHEMA_VERSION,
            command: "scan".into(),
            generated_at: jiff::Timestamp::UNIX_EPOCH,
            summary: Summary::default(),
            dependencies: vec![
                one("o/direct", Action::Allow, false),
                one("o/fine", Action::Allow, true),
                one("o/fine-too", Action::Allow, true),
                DependencyReport {
                    unfixed: Some("no newer version fixes it".into()),
                    ..one("o/bad", Action::Review, true)
                },
                DependencyReport {
                    unfixed: Some("no newer version fixes it".into()),
                    ..one("o/allowed-bad", Action::Allow, true)
                },
                DependencyReport {
                    proposal: Some(Proposal {
                        version: "v2".into(),
                        pin: Signal::NotApplicable,
                        update_type: UpdateType::Patch,
                        facts: Facts::new(),
                        verdict: one("o/fixed", Action::Allow, true).finding,
                        eligible_on: None,
                        fixes: Vec::new(),
                    }),
                    ..one("o/fixed", Action::Allow, true)
                },
                DependencyReport {
                    facts: Facts::from([(fact::VULNERABILITIES, Fact::Unknown("x".into()))]),
                    ..one("o/unread", Action::Allow, true)
                },
            ],
            entering: Vec::new(),
            errors: Vec::new(),
            plan: None,
        };
        let shown = terminal(&report);
        assert!(
            shown.contains("o/direct") && shown.contains("o/bad") && shown.contains("o/unread"),
            "{shown}"
        );
        assert!(
            shown.contains("o/fixed") && shown.contains("o/allowed-bad"),
            "{shown}"
        );
        let why = "\n  no fix      no newer version fixes it\n";
        assert!(shown.contains(why), "{shown}");
        assert!(!shown.contains("o/fine"), "{shown}");
        assert!(shown.contains("\na.lock: 2 more transitive"), "{shown}");
        assert!(!shown.contains("Entering"), "{shown}");

        // What enters is shown as `check` shows it.
        let mut enters = one("o/enters", Action::Allow, false);
        enters.dependency.location = None;
        enters.adoption = Some(enters.finding.clone());
        enters.release_date = Signal::Value(Dated {
            at: report.generated_at - jiff::SignedDuration::from_hours(30 * 24),
            origin: DateOrigin::Registry,
        });
        let shown = terminal(&Report {
            entering: vec![enters],
            ..report
        });
        let want = "\nEntering with these updates\n\no/enters  v1\n";
        assert!(shown.contains(want), "{shown}");
        let (_, entering) = shown.split_once(want).unwrap();
        let shows = ["adoption", "ALLOW", "age 30 days"];
        assert!(shows.iter().all(|text| entering.contains(text)), "{shown}");
    }

    #[test]
    fn text_from_outside_cannot_drive_the_terminal() {
        let report = Report {
            schema_version: SCHEMA_VERSION,
            command: "scan".into(),
            generated_at: jiff::Timestamp::UNIX_EPOCH,
            summary: Summary::default(),
            dependencies: Vec::new(),
            entering: Vec::new(),
            errors: vec![ReportError {
                scope: "a\u{1b}[2J\u{9b}".into(),
                message: "b\r\nc\u{202e}".into(),
            }],
            plan: None,
        };
        let shown = terminal(&report);
        let want = "  a\u{fffd}[2J\u{fffd}: b\u{fffd}\u{fffd}c\u{fffd}\n";
        assert!(shown.ends_with(want), "{shown:?}");

        // A lock edit says what else it changes, also from text taka did not write.
        let names = |all: &[&str]| all.iter().map(|&one| one.to_string()).collect::<Vec<_>>();
        let entry = |name: &str, from: Option<&str>, version: &str| EntryChange {
            name: name.into(),
            from: from.map(Into::into),
            version: version.into(),
            ..EntryChange::default()
        };
        let edit = Edit {
            ecosystem: GithubActions.id(),
            name: "p".into(),
            path: "Cargo.lock".into(),
            line: 1,
            raw: "1.0.0".into(),
            from: "1.0.0".into(),
            version: "1.1.0".into(),
            pin: None,
            before: String::new(),
            after: String::new(),
            lock: Some(LockChange {
                kept: true,
                added: names(&["a 1.0.0", "b 2.0.0"]),
                dropped: names(&["c\u{1b} 1.0.0"]),
                entries: vec![
                    EntryChange {
                        added: names(&["x 1.0.0"]),
                        ..entry("d\u{1b}", Some("1.0.0"), "1.1.0")
                    },
                    EntryChange {
                        added: names(&["d 1.1.0"]),
                        ..entry("e", None, "1.0.0")
                    },
                    EntryChange {
                        dropped: names(&["y 1.0.0"]),
                        ..entry("q", Some("1.0.0"), "1.0.0")
                    },
                ],
                removed: names(&["d 1.0.0"]),
            }),
            requirements: vec![RequirementChange {
                path: "A/Cargo.toml".into(),
                line: 7,
                before: "  p = \"1\" #\u{1b}".into(),
                after: "  p = \"2\" #\u{1b}".into(),
            }],
            verdict: Action::Allow,
            accepted: false,
        };
        // A manifest that sorts before the lock file is written before it: the edit is not done.
        let refusal = |written: &[&str]| Refusal {
            message: "cannot write".into(),
            written: names(written),
        };
        let done = |written: &[&str]| refusal(written).done(vec![edit.clone()]).len();
        assert_eq!(done(&["A/Cargo.toml", "Cargo.lock"]), 1);
        assert_eq!((done(&["A/Cargo.toml"]), done(&["Cargo.lock"])), (0, 0));
        let shown = applied(&Applied {
            schema_version: SCHEMA_VERSION,
            command: "apply".into(),
            generated_at: jiff::Timestamp::UNIX_EPOCH,
            applied: Vec::new(),
            skipped: Vec::new(),
            written: names(&["A/Cargo.toml"]),
            errors: report.errors.clone(),
        });
        assert!(shown.contains("\nWritten: A/Cargo.toml\n"), "{shown}");
        assert!(!shown.contains("Nothing was written."), "{shown}");
        let plan = Plan {
            expires_at: jiff::Timestamp::UNIX_EPOCH,
            files: Vec::new(),
            edits: vec![edit],
            skipped: Vec::new(),
        };
        let shown = terminal(&Report {
            plan: Some(plan),
            ..report
        });
        let want = "\n      A/Cargo.toml:7: p = \"1\" #\u{fffd} -> p = \"2\" #\u{fffd}\n      \
                    stays in the lock file, other packages need it: p 1.0.0\n      \
                    now depends on: a 1.0.0, b 2.0.0\n      \
                    no longer depends on: c\u{fffd} 1.0.0\n      \
                    also moves: d\u{fffd} 1.0.0 -> 1.1.0\n      \
                    added to the lock file: e 1.0.0\n      \
                    also changes the dependencies of: d\u{fffd} 1.1.0 (+x 1.0.0), \
                    q 1.0.0 (-y 1.0.0)\n      \
                    removed from the lock file: d 1.0.0\n";
        assert!(shown.ends_with(want), "{shown:?}");
    }
}
