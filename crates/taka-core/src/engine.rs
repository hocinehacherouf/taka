//! Discovery, sources, facts and policy put together into a report.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::SignedDuration;
use jiff::tz::TimeZone;

use crate::actions::github::exact_version_for;
use crate::advisories::Advisory;
use crate::config::Config;
use crate::discovery::discover;
use crate::ecosystem::{Ecosystem, Net};
use crate::fetch::OFFLINE_MISS;
use crate::model::{Dated, Dependency, EcosystemId, Fact, Facts, PinSource, Release, Signal, fact};
use crate::policy::{Action, Scope, Verdict, evaluate, wait_days};
use crate::report::{DependencyReport, Proposal, Report, ReportError, SCHEMA_VERSION, Summary};
use crate::version::{TagVersion, UpdateType, candidates, update_type};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Scan,
    Plan,
}

/// The most candidates judged for one dependency.
pub const CANDIDATE_CAP: usize = 20;
const WORKERS: usize = 8;
const DAYS_PER_YEAR: f64 = 365.25;
const UNMATCHED: &str = "version cannot be matched against advisories";
const NO_KEV: &str = "exploited-vulnerability list unavailable";

/// Panics when a dependency belongs to an ecosystem that is not in `ecosystems`.
pub fn run(
    root: &Path,
    config: &Config,
    ecosystems: &[&dyn Ecosystem],
    net: &Net,
    mode: Mode,
) -> Report {
    let found = discover(root, config, ecosystems);
    let mut errors: Vec<ReportError> = found
        .errors
        .into_iter()
        .map(|e| ReportError {
            scope: e.path.display().to_string(),
            message: e.message,
        })
        .collect();
    let assessed = in_parallel(&found.dependencies, |dep| {
        let ecosystem = ecosystems.iter().find(|e| e.id() == dep.ecosystem);
        let ecosystem = *ecosystem.expect("an ecosystem for every dependency");
        assess(dep, config, ecosystem, net, mode)
    });
    for one in &assessed {
        for message in &one.errors {
            let error = ReportError {
                scope: one.report.dependency.name.clone(),
                message: message.clone(),
            };
            // The same dependency is often used in several places.
            if !errors.contains(&error) {
                errors.push(error);
            }
        }
    }
    Report {
        schema_version: SCHEMA_VERSION,
        command: match mode {
            Mode::Scan => "scan",
            Mode::Plan => "plan",
        }
        .into(),
        generated_at: net.now,
        summary: summarise(&assessed),
        dependencies: assessed.into_iter().map(|a| a.report).collect(),
        errors,
    }
}

/// The report on one named dependency,, for `taka check`: comes with that command.
pub fn check(_: Dependency, _: &Config, _: &dyn Ecosystem, _: &Net) -> Report {
    unimplemented!()
}

/// Whether something went wrong, other than an answer missing from the cache offline.
pub fn failed(report: &Report) -> bool {
    report.errors.iter().any(|e| e.message != OFFLINE_MISS)
}

/// `work` on every item, by a few threads; the results keep the order of the items.
fn in_parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                return done;
            };
            done.push((index, work(item)));
        }
    };
    let mut done: Vec<(usize, R)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS).map(|_| scope.spawn(worker)).collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("a worker does not panic"))
            .collect()
    });
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

struct Assessed {
    report: DependencyReport,
    /// How far behind the newest version, when both are dated.
    libyears: Option<f64>,
    /// What the sources failed to answer.
    errors: BTreeSet<String>,
}

fn assess(
    dep: &Dependency,
    config: &Config,
    ecosystem: &dyn Ecosystem,
    net: &Net,
    mode: Mode,
) -> Assessed {
    let reference = &dep.reference;
    if reference.unresolved {
        return unresolved(dep);
    }
    let mut errors = BTreeSet::new();
    let (versions, listing_error) = match ecosystem.versions(dep, net) {
        Ok(versions) => (versions, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    let pin = reference.pin.as_deref();
    let exact = exact_version(dep, reference.version.as_deref(), pin, &versions);
    let mut facts = ecosystem.current_facts(dep, &versions, net);
    let advisories = ecosystem.advisories(dep, &versions, net);
    errors.extend(listing_error.clone());
    errors.extend(facts.values().filter_map(|f| match f {
        Fact::Unknown(reason) => Some(reason.clone()),
        _ => None,
    }));
    if let Signal::Unknown(reason) = &advisories {
        errors.insert(reason.clone());
    }

    let gap = match (&exact, &listing_error) {
        (Some(_), _) => None,
        (None, Some(error)) => Some(error.as_str()),
        (None, None) => pin.is_none().then_some(UNMATCHED),
    };
    let affecting = affecting(&advisories, exact.as_deref(), pin, gap);
    facts.extend(advisory_facts(&affecting));

    let current = reference.version.clone().or_else(|| exact.clone());
    let undated = || Signal::Unknown(listing_error.clone().unwrap_or("version not known".into()));
    let release_date = match &current {
        Some(version) => ecosystem.date(dep, version, net),
        None => undated(),
    };
    let newer = match &current {
        Some(version) => candidates(version, &versions),
        None => Vec::new(),
    };
    let (newest, newest_date) = match newer.first() {
        Some(release) => {
            let date = ecosystem.date(dep, &release.version, net);
            (Some(release.version.clone()), date)
        }
        None if listing_error.is_none() => (current.clone(), release_date.clone()),
        // Not known to be the newest.
        None => (None, undated()),
    };
    let libyears = match (&release_date, &newest_date) {
        (Signal::Value(from), Signal::Value(to)) => {
            let days = to.at.duration_since(from.at).as_secs_f64() / 86_400.0;
            Some((days / DAYS_PER_YEAR).max(0.0))
        }
        _ => None,
    };

    let judged = mode == Mode::Plan && !dep.transitive;
    let (proposal, held_back) = match &current {
        Some(current) if judged => Judge {
            dep,
            current,
            config,
            ecosystem,
            net,
            versions: &versions,
            advisories: &advisories,
            affecting: &affecting,
        }
        .propose(&newer, &newest_date, &release_date),
        _ => (None, None),
    };
    let report = DependencyReport {
        dependency: dep.clone(),
        exact_version: exact,
        release_date,
        finding: evaluate(&config.rules, Scope::Current, dep, &facts),
        facts,
        adoption: None,
        advisories: match &affecting {
            Signal::Value(found) => found.iter().map(|&a| a.into()).collect(),
            _ => Vec::new(),
        },
        newest,
        proposal,
        held_back,
        candidates_capped: judged && newer.len() > CANDIDATE_CAP,
    };
    Assessed {
        report,
        libyears,
        errors,
    }
}

fn unresolved(dep: &Dependency) -> Assessed {
    let report = DependencyReport {
        dependency: dep.clone(),
        exact_version: None,
        release_date: Signal::NotApplicable,
        facts: Facts::new(),
        finding: Verdict {
            action: Action::Review,
            rule: "unresolved-reference".into(),
            origin: "taka".into(),
        },
        adoption: None,
        advisories: Vec::new(),
        newest: None,
        proposal: None,
        held_back: None,
        candidates_capped: false,
    };
    Assessed {
        report,
        libyears: None,
        errors: BTreeSet::new(),
    }
}

/// For an image, its tag: a registry does not say which release a tag stands for.
fn exact_version(
    dep: &Dependency,
    version: Option<&str>,
    pin: Option<&str>,
    versions: &[Release],
) -> Option<String> {
    match dep.ecosystem {
        EcosystemId::Docker => version.map(String::from),
        EcosystemId::GithubActions => exact_version_for(version, pin, versions),
    }
}

type Affecting<'a> = Signal<Vec<&'a Advisory>>;

/// The advisories that affect a version. `gap` says why the version could not be fully
/// matched: finding nothing then proves nothing.
fn affecting<'a>(
    advisories: &'a Signal<Vec<Advisory>>,
    exact: Option<&str>,
    commit: Option<&str>,
    gap: Option<&str>,
) -> Affecting<'a> {
    let all = match advisories {
        Signal::Value(all) => all,
        Signal::NotApplicable => return Signal::NotApplicable,
        Signal::Unknown(reason) => return Signal::Unknown(reason.clone()),
        Signal::NotAssessed => return Signal::NotAssessed,
    };
    let found: Vec<_> = all.iter().filter(|a| a.affects(exact, commit)).collect();
    match gap {
        Some(reason) if found.is_empty() && !all.is_empty() => Signal::Unknown(reason.into()),
        _ => Signal::Value(found),
    }
}

/// The advisories in `a` that are not in `b`.
fn only_in<'a>(a: &Affecting<'a>, b: &Affecting<'a>) -> Affecting<'a> {
    match (a, b) {
        (Signal::Value(a), Signal::Value(b)) => {
            Signal::Value(a.iter().filter(|x| !b.contains(x)).copied().collect())
        }
        (Signal::Value(_), other) | (other, _) => other.clone(),
    }
}

/// `test` on the value, or the state that stands in for it.
fn fact_of<T>(signal: &Signal<T>, test: impl Fn(&T) -> Fact) -> Fact {
    match signal {
        Signal::Value(value) => test(value),
        Signal::NotApplicable => Fact::NotApplicable,
        Signal::Unknown(reason) => Fact::Unknown(reason.clone()),
        Signal::NotAssessed => Fact::NotAssessed,
    }
}

fn any_exploited(advisories: &[&Advisory]) -> Fact {
    if advisories.iter().any(|a| a.exploited == Some(true)) {
        Fact::Bool(true)
    } else if advisories.iter().any(|a| a.exploited.is_none()) {
        Fact::Unknown(NO_KEV.into())
    } else {
        Fact::Bool(false)
    }
}

/// vulnerabilities, malicious and exploited.
fn advisory_facts(affecting: &Affecting) -> [(&'static str, Fact); 3] {
    [
        (
            fact::VULNERABILITIES,
            fact_of(affecting, |found| Fact::Count(found.len())),
        ),
        (
            fact::MALICIOUS,
            fact_of(affecting, |found| {
                Fact::Bool(found.iter().any(|a| a.malicious()))
            }),
        ),
        (
            fact::EXPLOITED,
            fact_of(affecting, |found| any_exploited(found)),
        ),
    ]
}

/// A date in the future is no proof of age: zero days.
fn age(date: &Signal<Dated>, now: jiff::Timestamp) -> Fact {
    fact_of(date, |dated| Fact::Age {
        days: u32::try_from(now.duration_since(dated.at).as_hours() / 24).unwrap_or(0),
        origin: dated.origin,
    })
}

/// Judges the candidates of one dependency.
struct Judge<'a> {
    dep: &'a Dependency,
    /// The version the dependency is at.
    current: &'a str,
    config: &'a Config,
    ecosystem: &'a dyn Ecosystem,
    net: &'a Net<'a>,
    versions: &'a [Release],
    advisories: &'a Signal<Vec<Advisory>>,
    /// Those that affect the current reference.
    affecting: &'a Affecting<'a>,
}

impl Judge<'_> {
    /// The proposal, and the newest candidate when that is another.
    fn propose(
        &self,
        newer: &[&Release],
        newest_date: &Signal<Dated>,
        current_date: &Signal<Dated>,
    ) -> (Option<Proposal>, Option<Proposal>) {
        let mut held_back = None;
        for (index, release) in newer.iter().take(CANDIDATE_CAP).enumerate() {
            let date = match index {
                0 => newest_date.clone(),
                _ => self.ecosystem.date(self.dep, &release.version, self.net),
            };
            let mut proposal = self.judge(release, self.update_type(&release.version), &date);
            let allowed = proposal.verdict.action == Action::Allow;
            // Asked only for what is shown: it may cost a request.
            if index == 0 || allowed {
                proposal.pin = self.pin(release);
            }
            if allowed {
                return (Some(proposal), held_back);
            }
            held_back.get_or_insert(proposal);
        }
        match self.same_version(current_date) {
            Some(extra) if extra.verdict.action == Action::Allow => (Some(extra), held_back),
            extra => (None, held_back.or(extra)),
        }
    }

    /// The current version under its new digest, or pinned for the first time.
    fn same_version(&self, date: &Signal<Dated>) -> Option<Proposal> {
        let reference = &self.dep.reference;
        let kind = match &reference.pin {
            None if self.pinning() => UpdateType::Pin,
            // For an action, a tag that no longer matches its pin is the `moved_tag` fact.
            Some(_)
                if self.dep.ecosystem == EcosystemId::Docker
                    && reference.pin_source == Some(PinSource::Inline)
                    && reference.version.is_some() =>
            {
                UpdateType::Digest
            }
            _ => return None,
        };
        let pin = self.ecosystem.pin_of(self.dep, self.current, self.net);
        let Signal::Value(now) = &pin else {
            return None;
        };
        if reference.pin.as_ref() == Some(now) {
            return None;
        }
        let release = Release {
            version: self.current.into(),
            pin: Some(now.clone()),
        };
        Some(Proposal {
            pin,
            ..self.judge(&release, kind, date)
        })
    }

    /// Leaves the pin out.
    fn judge(&self, release: &Release, kind: UpdateType, date: &Signal<Dated>) -> Proposal {
        let (version, commit) = (release.version.as_str(), release.pin.as_deref());
        let exact = exact_version(self.dep, Some(version), commit, self.versions);
        let gap = exact.is_none().then_some(UNMATCHED);
        let affecting = affecting(self.advisories, exact.as_deref(), commit, gap);
        let introduced = only_in(&affecting, self.affecting);
        let fixed = only_in(self.affecting, &affecting);
        let mut facts = Facts::from([
            (fact::AGE, age(date, self.net.now)),
            (fact::UPDATE_TYPE, Fact::Kind(kind)),
            (
                fact::INTRODUCES_VULNERABILITY,
                fact_of(&introduced, |found| Fact::Bool(!found.is_empty())),
            ),
            (
                fact::FIXES_EXPLOITED,
                fact_of(&fixed, |found| any_exploited(found)),
            ),
        ]);
        facts.extend(advisory_facts(&affecting));
        facts.remove(fact::EXPLOITED);
        let verdict = evaluate(&self.config.rules, Scope::Candidate, self.dep, &facts);
        Proposal {
            version: version.into(),
            pin: Signal::NotApplicable,
            update_type: kind,
            eligible_on: self.eligible_on(&verdict, date),
            facts,
            verdict,
            fixes: match fixed {
                Signal::Value(found) => found.iter().map(|a| a.id.clone()).collect(),
                _ => Vec::new(),
            },
        }
    }

    /// Candidates always parse: a tag that does not is never one.
    fn update_type(&self, version: &str) -> UpdateType {
        let parse = |tag| TagVersion::parse(tag).expect("a candidate is a version");
        update_type(&parse(self.current), &parse(version))
    }

    fn pinning(&self) -> bool {
        self.config.pin.get(&self.dep.ecosystem) == Some(&true)
    }

    fn pin(&self, release: &Release) -> Signal<String> {
        if !self.pinning() && self.dep.reference.pin_source != Some(PinSource::Inline) {
            return Signal::NotApplicable;
        }
        match &release.pin {
            Some(pin) => Signal::Value(pin.clone()),
            None => (self.ecosystem).pin_of(self.dep, &release.version, self.net),
        }
    }

    fn eligible_on(&self, verdict: &Verdict, date: &Signal<Dated>) -> Option<jiff::civil::Date> {
        let Signal::Value(date) = date else {
            return None;
        };
        let days = wait_days(&self.config.rules, verdict)?;
        let at = date
            .at
            .checked_add(SignedDuration::from_hours(24 * i64::from(days)));
        Some(TimeZone::UTC.to_datetime(at.ok()?).date())
    }
}

fn summarise(assessed: &[Assessed]) -> Summary {
    let mut summary = Summary {
        dependencies: assessed.len(),
        ..Summary::default()
    };
    let mut not_assessed = BTreeSet::new();
    for Assessed {
        report, libyears, ..
    } in assessed
    {
        let id = report.dependency.ecosystem;
        summary.unresolved += usize::from(report.dependency.reference.unresolved);
        *summary.findings.entry(report.finding.action).or_default() += 1;
        for shown in [&report.proposal, &report.held_back].into_iter().flatten() {
            *summary.proposals.entry(shown.verdict.action).or_default() += 1;
        }
        let gaps = report
            .facts
            .iter()
            .filter(|(_, f)| **f == Fact::NotAssessed);
        not_assessed.extend(gaps.map(|(key, _)| format!("{}: {key}", id.name())));
        match libyears {
            Some(years) => {
                *summary.libyears.entry(id).or_default() += years;
                summary.libyears_total += years;
            }
            None => summary.undated += 1,
        }
    }
    summary.not_assessed = not_assessed.into_iter().collect();
    for sum in summary.libyears.values_mut() {
        *sum = two_decimals(*sum);
    }
    summary.libyears_total = two_decimals(summary.libyears_total);
    summary
}

fn two_decimals(years: f64) -> f64 {
    (years * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What could not be matched or read is never clean.
    #[test]
    fn gaps_are_unknown() {
        let advisory = |version: &str, exploited| Advisory {
            id: version.into(),
            versions: vec![version.into()],
            commits: vec![format!("commit-{version}")],
            exploited,
            ..Advisory::default()
        };
        let all = Signal::Value(vec![
            advisory("1.0.0", Some(true)),
            advisory("1.0.0", None),
            advisory("2.0.0", None),
            advisory("3.0.0", Some(false)),
        ]);
        let unknown = |reason: &str| Fact::Unknown(reason.into());
        let none = Signal::Value(Vec::new());
        for (advisories, exact, commit, gap, count, exploited) in [
            (
                &all,
                Some("1.0.0"),
                None,
                None,
                Fact::Count(2),
                Fact::Bool(true),
            ),
            (
                &all,
                Some("2.0.0"),
                None,
                None,
                Fact::Count(1),
                unknown(NO_KEV),
            ),
            (
                &all,
                Some("3.0.0"),
                None,
                None,
                Fact::Count(1),
                Fact::Bool(false),
            ),
            (
                &all,
                None,
                None,
                Some("gap"),
                unknown("gap"),
                unknown("gap"),
            ),
            // A match stands, whatever else could not be matched.
            (
                &all,
                None,
                Some("commit-3.0.0"),
                Some("gap"),
                Fact::Count(1),
                Fact::Bool(false),
            ),
            (
                &none,
                None,
                None,
                Some("gap"),
                Fact::Count(0),
                Fact::Bool(false),
            ),
        ] {
            let facts = Facts::from(advisory_facts(&affecting(advisories, exact, commit, gap)));
            assert_eq!(facts[fact::VULNERABILITIES], count, "{exact:?} {commit:?}");
            assert_eq!(facts[fact::EXPLOITED], exploited, "{exact:?} {commit:?}");
        }
    }
}
