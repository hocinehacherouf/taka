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
    for one in &report.dependencies {
        if !out.is_empty() {
            line(&mut out, "");
        }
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

/// What `apply` would write, and what the plan leaves out.
fn planned(out: &mut String, plan: &Plan) {
    let edits = many(plan.edits.len(), "edit");
    let files = many(plan.files.len(), "file");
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
}

/// The report of `apply`, done or refused.
pub fn applied(report: &Applied) -> String {
    let mut out = String::new();
    let files: BTreeSet<&str> = report.applied.iter().map(|e| e.path.as_str()).collect();
    if !report.errors.is_empty() {
        for error in &report.errors {
            line(&mut out, &format!("error: {}", error.message));
        }
        // Only a failure between two files leaves some written.
        if files.is_empty() {
            line(&mut out, "Nothing was written.");
        } else {
            let files = Vec::from_iter(files).join(", ");
            line(&mut out, &format!("Written: {files}"));
            line(&mut out, "The directory is partly updated.");
        }
        return out;
    }
    let updates = many(report.applied.len(), "update");
    let files = many(files.len(), "file");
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
    use taka_core::report::{ReportError, SCHEMA_VERSION, Summary};

    use super::*;

    #[test]
    fn text_from_outside_cannot_drive_the_terminal() {
        let report = Report {
            schema_version: SCHEMA_VERSION,
            command: "scan".into(),
            generated_at: jiff::Timestamp::UNIX_EPOCH,
            summary: Summary::default(),
            dependencies: Vec::new(),
            errors: vec![ReportError {
                scope: "a\u{1b}[2J\u{9b}".into(),
                message: "b\r\nc\u{202e}".into(),
            }],
            plan: None,
        };
        let shown = terminal(&report);
        let want = "  a\u{fffd}[2J\u{fffd}: b\u{fffd}\u{fffd}c\u{fffd}\n";
        assert!(shown.ends_with(want), "{shown:?}");
    }
}
