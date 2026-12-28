//! The report as text for a terminal.
//!
//! Much of it comes from the scanned repository and from remote sources, so every line goes
//! through [`clean`]: an escape sequence must not rewrite what the reader sees.

use std::collections::BTreeMap;

use taka_core::model::{DateOrigin, Fact, Signal, fact};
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

fn word(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Wait => "wait",
        Action::Review => "review",
        Action::Block => "block",
    }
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
    let action = word(verdict.action).to_uppercase();
    let rule = clean(&format!("{} ({})", verdict.rule, verdict.origin));
    let label = clean(label);
    out.push_str(&format!("{label}  {style}{action}{style:#}  {rule}\n"));
}

fn counts(by_action: &BTreeMap<Action, usize>) -> String {
    let all: Vec<_> = by_action
        .iter()
        .rev()
        .map(|(action, n)| format!("{n} {}", word(*action)))
        .collect();
    if all.is_empty() {
        return "none".into();
    }
    all.join(", ")
}

pub fn terminal(report: &Report) -> String {
    let mut out = String::new();
    let summary = &report.summary;
    line(
        &mut out,
        &format!(
            "{} dependencies, {} unresolved",
            summary.dependencies, summary.unresolved
        ),
    );
    line(
        &mut out,
        &format!("Findings:  {}", counts(&summary.findings)),
    );
    if report.command == "plan" {
        line(
            &mut out,
            &format!("Proposals: {}", counts(&summary.proposals)),
        );
    }
    let each: Vec<_> = summary
        .libyears
        .iter()
        .map(|(id, years)| format!("{} {years:.2}", id.name()))
        .collect();
    line(
        &mut out,
        &format!(
            "Libyears:  {:.2} ({}), {} undated",
            summary.libyears_total,
            each.join(", "),
            summary.undated
        ),
    );
    if !summary.not_assessed.is_empty() {
        let listed = summary.not_assessed.join(", ");
        line(&mut out, &format!("Not assessed: {listed}"));
    }
    line(&mut out, &format!("Errors: {}", report.errors.len()));
    for one in &report.dependencies {
        line(&mut out, "");
        dependency(&mut out, one);
    }
    if !report.errors.is_empty() {
        line(&mut out, "");
        line(&mut out, "Errors and unknowns");
        for error in &report.errors {
            line(&mut out, &format!("  {}: {}", error.scope, error.message));
        }
    }
    out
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

fn dependency(out: &mut String, one: &DependencyReport) {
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
    let kind = format!("{:?}", shown.update_type).to_lowercase();
    let label = format!("  {label}  {} ({kind})", shown.version);
    verdict_line(out, &label, &shown.verdict);
    let mut details = Vec::new();
    match shown.facts.get(fact::AGE) {
        Some(Fact::Age { days, origin }) => {
            let origin = match origin {
                DateOrigin::Registry => "registry",
                DateOrigin::Publisher => "publisher",
            };
            details.push(format!("age {days} days ({origin} date)"));
        }
        Some(Fact::Unknown(reason)) => details.push(format!("age unknown: {reason}")),
        _ => {}
    }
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
        };
        let shown = terminal(&report);
        let want = "  a\u{fffd}[2J\u{fffd}: b\u{fffd}\u{fffd}c\u{fffd}\n";
        assert!(shown.ends_with(want), "{shown:?}");
    }
}
