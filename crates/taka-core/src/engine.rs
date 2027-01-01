//! Discovery, sources, facts and policy put together into a report.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{self, AtomicUsize};

use jiff::SignedDuration;
use jiff::tz::TimeZone;

use crate::advisories::{Advisory, Known, Package, for_locked, kev};
use crate::config::Config;
use crate::discovery::discover;
use crate::ecosystem::{Ecosystem, ExtractedFile, Net};
use crate::fetch::OFFLINE_MISS;
use crate::model::{
    Dated, Dependency, Fact, Facts, NO_RELEASE_DATE, PinSource, Release, Signal, fact,
};
use crate::parse::read_text_up_to;
use crate::policy::{Action, Scope, Verdict, evaluate, wait_days};
use crate::report::{
    DependencyReport, NewerRust, Proposal, Report, ReportError, SCHEMA_VERSION, Summary,
};
use crate::version::UpdateType;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Scan,
    Plan,
}

/// The most candidates judged for one dependency, newest first. When the declarations admit
/// none of those, as many of the older ones that they admit are judged too.
pub const CANDIDATE_CAP: usize = 20;
const WORKERS: usize = 8;
const DAYS_PER_YEAR: f64 = 365.25;
const UNMATCHED: &str = "version cannot be matched against advisories";
const NO_KEV: &str = "exploited-vulnerability list unavailable";
const UNLISTED: &str = "the registry does not list this version";

/// Leaves out the dependencies of an ecosystem that is disabled or not in `ecosystems`: a
/// workflow can name an image.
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
    let covered: Vec<_> = found
        .dependencies
        .iter()
        .filter(|dep| config.is_enabled(dep.ecosystem))
        .filter_map(|dep| Some((dep, *ecosystems.iter().find(|e| e.id() == dep.ecosystem)?)))
        .collect();
    let packages: BTreeSet<Package> = covered
        .iter()
        .filter_map(|(dep, ecosystem)| locked(dep, *ecosystem))
        .collect();
    let known = for_locked(&packages, net);
    // Once for the many packages that share it.
    let gaps: BTreeSet<&String> = known.values().filter_map(|k| k.error.as_ref()).collect();
    errors.extend(gaps.into_iter().map(|message| ReportError {
        scope: "OSV".into(),
        message: message.clone(),
    }));
    let assessed = in_parallel(&covered, |(dep, ecosystem)| match locked(dep, *ecosystem) {
        Some(package) => {
            let known = &known[&package];
            let found = assess_locked(dep, config, *ecosystem, net, known);
            if mode == Mode::Plan && dep.locked.is_some() && !known.advisories.is_empty() {
                fix(dep, config, *ecosystem, net, found)
            } else {
                found
            }
        }
        None if osv_alone(dep, *ecosystem) => {
            let unread = Known {
                error: Some(UNMATCHED.into()),
                ..Known::default()
            };
            Assessed {
                advisories_only: false,
                ..assess_locked(dep, config, *ecosystem, net, &unread)
            }
        }
        None => assess(dep, config, *ecosystem, net, mode),
    });
    let command = match mode {
        Mode::Scan => "scan",
        Mode::Plan => "plan",
    };
    assemble(command, assessed, errors, net)
}

fn assemble(
    command: &str,
    assessed: Vec<Assessed>,
    mut errors: Vec<ReportError>,
    net: &Net,
) -> Report {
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
    if assessed.iter().any(|a| a.kev_missing) {
        // Asked again for the reason, which an advisory does not carry.
        let reason = kev(net).err().map(|error| error.to_string());
        errors.push(ReportError {
            scope: "CISA KEV".into(),
            message: reason.unwrap_or(NO_KEV.into()),
        });
    }
    Report {
        schema_version: SCHEMA_VERSION,
        command: command.into(),
        generated_at: net.now,
        summary: summarise(&assessed),
        dependencies: assessed.into_iter().map(|a| a.report).collect(),
        entering: Vec::new(),
        errors,
        plan: None,
    }
}

/// Why the settings at `root` make `dep` foreign, as a scan of a project that declares it
/// would say. `None` without such settings.
pub fn foreign_by_settings(
    dep: &Dependency,
    ecosystem: &dyn Ecosystem,
    root: &Path,
) -> Option<String> {
    let extracted = |path: &Path, content: Result<String, String>| ExtractedFile {
        path: path.to_path_buf(),
        dependencies: content
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|text| ecosystem.extract(path, text)),
        content: content.unwrap_or_default(),
    };
    let mut files = Vec::new();
    let mut pending: Vec<PathBuf> = ecosystem.settings().iter().map(PathBuf::from).collect();
    let mut seen: BTreeSet<PathBuf> = pending.iter().cloned().collect();
    while let Some(path) = pending.pop() {
        let path = path.as_path();
        // A scan does not go through a linked directory: such a file stays not read.
        let linked = |above: &Path| !above.as_os_str().is_empty() && root.join(above).is_symlink();
        let content = match read_text_up_to(&root.join(path), ecosystem.max_bytes(path)) {
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            _ if path.ancestors().skip(1).any(linked) => Err("symlinks are not followed".into()),
            read => read.map_err(|error| error.to_string()),
        };
        let file = extracted(path, content);
        for next in ecosystem.includes(path, &file.content) {
            // A scan also reads the settings beside and above an included file.
            let above = next.ancestors().skip(1);
            let beside =
                above.flat_map(|above| ecosystem.settings().iter().map(|name| above.join(name)));
            for next in beside.chain([next.clone()]) {
                if ecosystem.matches(&next) && seen.insert(next.clone()) {
                    pending.push(next);
                }
            }
        }
        files.push(file);
    }
    if files.is_empty() {
        return None;
    }
    let (name, content) = ecosystem.declare(dep, &files)?;
    // Below the root, so that what holds there holds for it, and in a directory no file can
    // be in, so that it is never taken for the project's own manifest.
    let path = Path::new("\0check").join(name);
    files.push(extracted(&path, Ok(content)));
    ecosystem.pair(&mut files);
    let (declared, settings): (Vec<_>, Vec<_>) = files.iter().partition(|file| file.path == path);
    let routed = settings.iter();
    if let Some(why) = routed
        .filter_map(|file| ecosystem.routed(&dep.name, file))
        .next()
    {
        return Some(why);
    }
    let declared = declared.first();
    match declared.and_then(|file| file.dependencies.as_deref().ok()) {
        Some([declared]) => declared.foreign.clone(),
        // Not read back: the name is not sent.
        _ => Some("settings could not be applied".into()),
    }
}

/// Whether to download one named dependency: its current state, as `run` judges it, and
/// whether to adopt it, by the candidate rules.
pub fn check(dep: Dependency, config: &Config, ecosystem: &dyn Ecosystem, net: &Net) -> Report {
    let mut one = assess(&dep, config, ecosystem, net, Mode::Scan);
    let report = &mut one.report;
    if let (Some(tag), Some(pin)) = (&dep.reference.version, &dep.reference.pin) {
        // The pin is what gets downloaded: the date of the tag must be its own.
        let mismatch = match noted(ecosystem.pin_of(&dep, tag, net), &mut one.errors) {
            Signal::Value(current) if current == *pin => None,
            Signal::Unknown(reason) => Some(reason),
            _ => Some("the tag does not point to this digest".into()),
        };
        if let Some(reason) = mismatch {
            report.release_date = Signal::Unknown(reason);
            one.libyears = None;
        }
    }
    // What was not assessed keeps its verdict. `assess` may have found that out by itself.
    if fixed_rule(&report.dependency).is_none() {
        // There is no file to pin it in.
        report.facts.insert(fact::PINNED, Fact::NotApplicable);
        report.finding = evaluate(&config.rules, Scope::Current, &dep, &report.facts);
        // The facts about an update are left out: nothing is being updated.
        let mut facts = Facts::from([(fact::AGE, age(&report.release_date, net.now))]);
        for key in [
            fact::VULNERABILITIES,
            fact::MALICIOUS,
            fact::EXPLOITED,
            fact::WITHDRAWN,
        ] {
            facts.extend(report.facts.get(key).map(|f| (key, f.clone())));
        }
        report.adoption = Some(evaluate(&config.rules, Scope::Candidate, &dep, &facts));
    }
    assemble("check", vec![one], Vec::new(), net)
}

/// The verdict on the update of `dep` to `version`, as `run` judges its candidates, or the first
/// source that failed.
pub fn judge_update(
    dep: &Dependency,
    version: &str,
    config: &Config,
    ecosystem: &dyn Ecosystem,
    net: &Net,
) -> Result<Verdict, ReportError> {
    if let Some(rule) = fixed_rule(dep) {
        return Ok(not_assessed(dep, rule).report.finding);
    }
    let failed = |message: String| ReportError {
        scope: dep.name.clone(),
        message,
    };
    let versions = ecosystem.versions(dep, net);
    let versions = versions.map_err(|error| failed(error.to_string()))?;
    let release = versions.iter().find(|release| release.version == version);
    let release = release.ok_or_else(|| failed(UNLISTED.into()))?;
    let mut errors = BTreeSet::new();
    let advisories = noted(ecosystem.advisories(dep, net), &mut errors);
    let date = noted(ecosystem.date(dep, version, net), &mut errors);
    let (current, pin) = (&dep.reference.version, dep.reference.pin.as_deref());
    let exact = ecosystem.exact_version(current.as_deref(), pin, &versions);
    let judge = Judge {
        dep,
        current: current.as_deref().unwrap_or_default(),
        config,
        ecosystem,
        net,
        versions: &versions,
        advisories: &advisories,
        affecting: &affecting(&advisories, exact.as_deref(), pin, UNMATCHED),
        errors: &mut errors,
    };
    let verdict = judge.judge(release, judge.kind(release), &date).verdict;
    errors
        .pop_first()
        .map_or(Ok(verdict), |why| Err(failed(why)))
}

/// Whether something went wrong, other than an answer missing from the cache offline.
pub fn failed(report: &Report) -> bool {
    report.errors.iter().any(|e| e.message != OFFLINE_MISS)
}

/// `work` on every item, by a few threads; the results keep the order of the items.
pub(crate) fn in_parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, atomic::Ordering::Relaxed);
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
    /// Whether an advisory came without knowing if it is exploited.
    kev_missing: bool,
    /// Whether no source but the advisories was asked.
    advisories_only: bool,
}

/// `signal`, its reason added to `errors` when a source failed to answer.
fn noted<T>(signal: Signal<T>, errors: &mut BTreeSet<String>) -> Signal<T> {
    if let Signal::Unknown(reason) = &signal
        && reason != NO_RELEASE_DATE
    {
        errors.insert(reason.clone());
    }
    signal
}

fn assess(
    dep: &Dependency,
    config: &Config,
    ecosystem: &dyn Ecosystem,
    net: &Net,
    mode: Mode,
) -> Assessed {
    let reference = &dep.reference;
    if let Some(rule) = fixed_rule(dep) {
        return not_assessed(dep, rule);
    }
    let mut errors = BTreeSet::new();
    let (versions, listing_error) = match ecosystem.versions(dep, net) {
        Ok(versions) => (versions, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    // Before anything else is asked about a name that may be another package's.
    if let Some(why) = ecosystem.not_listed_as(dep, &versions) {
        let mut dep = dep.clone();
        dep.foreign = Some(why);
        return not_assessed(&dep, "source-not-assessed");
    }
    let pin = reference.pin.as_deref();
    let exact = ecosystem.exact_version(reference.version.as_deref(), pin, &versions);
    let mut facts = ecosystem.current_facts(dep, &versions, net);
    let advisories = noted(ecosystem.advisories(dep, net), &mut errors);
    errors.extend(listing_error.clone());
    errors.extend(facts.values().filter_map(|f| match f {
        Fact::Unknown(reason) => Some(reason.clone()),
        _ => None,
    }));
    let kev_missing = exploitation_unknown(&advisories);

    let gap = listing_error.as_deref().unwrap_or(UNMATCHED);
    let affecting = affecting(&advisories, exact.as_deref(), pin, gap);
    facts.extend(advisory_facts(&advisories, &affecting));

    let current = reference.version.clone().or_else(|| exact.clone());
    let gap = listing_error.as_deref().unwrap_or(UNLISTED);
    let withdrawn = withdrawn(ecosystem, current.as_deref(), &versions, gap);
    facts.insert(fact::WITHDRAWN, withdrawn);
    let undated = || Signal::Unknown(listing_error.clone().unwrap_or("version not known".into()));
    let release_date = match &current {
        Some(version) => noted(ecosystem.date(dep, version, net), &mut errors),
        None => undated(),
    };
    let mut newer = match &current {
        Some(version) => ecosystem.version_order().candidates(version, &versions),
        None => Vec::new(),
    };
    newer.retain(|release| !release.withdrawn);
    let (newest, newest_date) = match newer.first() {
        Some(release) => {
            let date = ecosystem.date(dep, &release.version, net);
            (Some(release.version.clone()), noted(date, &mut errors))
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
    let usable: Vec<&Release> = (newer.iter().copied())
        .filter(|release| release.unusable.is_none())
        .collect();
    let first_date = match usable.first() {
        Some(first) if judged && newer.first().is_some_and(|r| r.unusable.is_some()) => {
            noted(ecosystem.date(dep, &first.version, net), &mut errors)
        }
        _ => newest_date.clone(),
    };
    let (proposal, held_back, newer_rust) = match &current {
        Some(current) if judged => {
            let mut judge = Judge {
                dep,
                current,
                config,
                ecosystem,
                net,
                versions: &versions,
                advisories: &advisories,
                affecting: &affecting,
                errors: &mut errors,
            };
            let (proposal, held_back) = judge.propose(&usable, &first_date, &release_date);
            // The newest left out for its Rust, if newer than what is proposed.
            let proposed = proposal.as_ref().map(|one| one.version.as_str());
            let above = (newer.iter()).take_while(|r| Some(r.version.as_str()) != proposed);
            let too_new = above.filter_map(|r| Some((*r, r.unusable.clone()?))).next();
            let newer_rust = too_new
                .map(|(release, reason)| judge.newer_rust(release, reason, proposal.as_ref()));
            (proposal, held_back, newer_rust)
        }
        _ => (None, None, None),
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
        newer_rust,
        unfixed: None,
        candidates_capped: judged && usable.len() > CANDIDATE_CAP,
    };
    Assessed {
        report,
        libyears,
        errors,
        kev_missing,
        advisories_only: false,
    }
}

/// Whether the version in use was withdrawn. One that is not listed may have been removed:
/// `gap` is then the reason.
fn withdrawn(
    ecosystem: &dyn Ecosystem,
    version: Option<&str>,
    versions: &[Release],
    gap: &str,
) -> Fact {
    if ecosystem.osv_ecosystem().is_none() {
        return Fact::NotApplicable;
    }
    let same = |r: &&Release| {
        let order = version.and_then(|v| ecosystem.version_order().compare(&r.version, v));
        order == Some(Ordering::Equal)
    };
    let exact = versions
        .iter()
        .find(|r| Some(r.version.as_str()) == version);
    match exact.or_else(|| versions.iter().find(same)) {
        Some(release) => Fact::Bool(release.withdrawn),
        None => Fact::Unknown(gap.into()),
    }
}

/// Whether OSV is all a dependency is judged from: a registry document for each transitive
/// package would be too much to ask.
fn osv_alone(dep: &Dependency, ecosystem: &dyn Ecosystem) -> bool {
    dep.transitive && fixed_rule(dep).is_none() && ecosystem.osv_ecosystem().is_some()
}

/// The package to look up in the OSV batch. `None` too when its version cannot be read: OSV
/// finding nothing would prove nothing.
fn locked(dep: &Dependency, ecosystem: &dyn Ecosystem) -> Option<Package> {
    if !osv_alone(dep, ecosystem) {
        return None;
    }
    let order = ecosystem.version_order();
    Some(Package {
        ecosystem: ecosystem.osv_ecosystem()?,
        order,
        name: dep.name.clone(),
        version: dep.reference.version.clone().filter(|v| order.reads(v))?,
    })
}

fn assess_locked(
    dep: &Dependency,
    config: &Config,
    ecosystem: &dyn Ecosystem,
    net: &Net,
    known: &Known,
) -> Assessed {
    // OSV matched the version itself.
    let affecting = Signal::Value(known.advisories.iter().collect());
    let mut facts = Facts::from(advisory_facts(&Signal::Value(Vec::new()), &affecting));
    if let Some(reason) = &known.error {
        for fact in facts.values_mut() {
            // What was found stands; what was not proves nothing.
            if !matches!(fact, Fact::Bool(true) | Fact::Count(1..)) {
                *fact = Fact::Unknown(reason.clone());
            }
        }
    }
    facts.extend(ecosystem.current_facts(dep, &[], net));
    facts.extend([
        (fact::AGE, Fact::NotAssessed),
        (fact::WITHDRAWN, Fact::NotAssessed),
    ]);
    let kev_missing =
        known.error.is_none() && known.advisories.iter().any(|a| a.exploited.is_none());
    Assessed {
        report: DependencyReport {
            // No report says what an update of a transitive entry would need.
            dependency: Dependency {
                locked: None,
                ..dep.clone()
            },
            exact_version: dep.reference.version.clone(),
            release_date: Signal::NotAssessed,
            finding: evaluate(&config.rules, Scope::Current, dep, &facts),
            facts,
            advisories: known.advisories.iter().map(Into::into).collect(),
            ..not_assessed(dep, "").report
        },
        libyears: None,
        errors: BTreeSet::new(),
        kev_missing,
        advisories_only: true,
    }
}

/// Adds to `found`, a vulnerable transitive package, the update that fixes it, or why there is none.
/// What `found` says of the version in use stays.
fn fix(
    dep: &Dependency,
    config: &Config,
    ecosystem: &dyn Ecosystem,
    net: &Net,
    mut found: Assessed,
) -> Assessed {
    let report = &mut found.report;
    let versions = match ecosystem.versions(dep, net) {
        Ok(versions) => versions,
        Err(error) => {
            report.unfixed = Some(error.to_string());
            found.errors.insert(error.to_string());
            return found;
        }
    };
    // Before OSV is asked about a name that may be another package's.
    if let Some(why) = ecosystem.not_listed_as(dep, &versions) {
        report.unfixed = Some(why);
        return found;
    }
    let advisories = noted(ecosystem.advisories(dep, net), &mut found.errors);
    found.kev_missing |= exploitation_unknown(&advisories);
    let (current, pin) = (&dep.reference.version, dep.reference.pin.as_deref());
    let exact = ecosystem.exact_version(current.as_deref(), pin, &versions);
    let current = current.as_deref().unwrap_or_default();
    let affecting = affecting(&advisories, exact.as_deref(), pin, UNMATCHED);
    let in_use = match &affecting {
        Signal::Value(all) => all.len(),
        Signal::Unknown(reason) => {
            report.unfixed = Some(reason.clone());
            return found;
        }
        Signal::NotApplicable | Signal::NotAssessed => {
            report.unfixed = Some(UNMATCHED.into());
            return found;
        }
    };
    let mut judge = Judge {
        dep,
        current,
        config,
        ecosystem,
        net,
        versions: &versions,
        advisories: &advisories,
        affecting: &affecting,
        errors: &mut found.errors,
    };
    // Each with the number of advisories it leaves: the fewest first, then the lowest version.
    let order = ecosystem.version_order();
    let newer = order.candidates(current, &versions);
    let newer = newer.into_iter().rev().filter(|one| !one.withdrawn);
    let fewer = newer.filter_map(|release| match judge.affecting_of(release) {
        Signal::Value(left) if left.len() < in_use => Some((left.len(), release)),
        _ => None,
    });
    let mut better: Vec<(usize, &Release)> = fewer.collect();
    better.sort_by_key(|(left, _)| *left);
    let in_range = better.iter().copied();
    let in_range = in_range.filter(|(_, release)| order.in_range(current, &release.version));
    let (usable, too_new): (Vec<_>, Vec<_>) =
        in_range.partition(|(_, release)| release.unusable.is_none());

    let releases: Vec<&Release> = usable.iter().map(|(_, release)| *release).collect();
    let (proposal, held_back) = judge.first_allowed(&releases);
    let proposed = proposal.as_ref().map(|one| one.version.as_str());
    let proposed = (usable.iter()).find(|(_, release)| Some(release.version.as_str()) == proposed);
    let left = proposed.map(|(left, _)| *left);
    // What is held back is the first one.
    let held_back = held_back.filter(|_| usable.first().map(|(best, _)| *best) != left);
    let too_new = too_new.first();
    let too_new = too_new.filter(|(best, _)| left.is_none_or(|left| *best < left));
    let newer_rust = too_new.and_then(|(_, release)| {
        let reason = release.unusable.clone()?;
        Some(judge.newer_rust(release, reason, proposal.as_ref()))
    });

    if proposal.is_some() || held_back.is_some() {
        report.dependency.locked = dep.locked.clone();
    } else if newer_rust.is_none() {
        report.unfixed = Some(match better.first() {
            Some((left, release)) => {
                let does = match left {
                    0 => "fixes it",
                    _ => "leaves fewer advisories",
                };
                format!(
                    "{} {does}, in another range: a package that needs {} must change",
                    release.version, dep.name
                )
            }
            None => "no newer version that can be proposed is known to fix it".into(),
        });
    }
    report.candidates_capped = proposal.is_none() && usable.len() > CANDIDATE_CAP;
    report.proposal = proposal;
    report.held_back = held_back;
    report.newer_rust = newer_rust;
    found
}

/// The rule behind the verdict of a dependency that no source is asked about.
fn fixed_rule(dep: &Dependency) -> Option<&'static str> {
    if dep.foreign.is_some() {
        return Some("source-not-assessed");
    }
    dep.reference.unresolved.then_some("unresolved-reference")
}

fn not_assessed(dep: &Dependency, rule: &str) -> Assessed {
    let report = DependencyReport {
        dependency: dep.clone(),
        exact_version: None,
        release_date: Signal::NotApplicable,
        facts: Facts::new(),
        finding: Verdict {
            action: Action::Review,
            rule: rule.into(),
            origin: "taka".into(),
        },
        adoption: None,
        advisories: Vec::new(),
        newest: None,
        proposal: None,
        held_back: None,
        newer_rust: None,
        unfixed: None,
        candidates_capped: false,
    };
    Assessed {
        report,
        libyears: None,
        errors: BTreeSet::new(),
        kev_missing: false,
        advisories_only: false,
    }
}

type Affecting<'a> = Signal<Vec<&'a Advisory>>;

/// Such an advisory cannot be compared with a version.
fn names_no_version(advisory: &Advisory) -> bool {
    advisory.ranges.is_empty() && advisory.versions.is_empty()
}

/// The advisories that affect a version. Without an exact version, or with an advisory that
/// names no version, finding nothing proves nothing: `gap` is then the reason.
fn affecting<'a>(
    advisories: &'a Signal<Vec<Advisory>>,
    exact: Option<&str>,
    commit: Option<&str>,
    gap: &str,
) -> Affecting<'a> {
    let all = match advisories {
        Signal::Value(all) => all,
        Signal::NotApplicable => return Signal::NotApplicable,
        Signal::Unknown(reason) => return Signal::Unknown(reason.clone()),
        Signal::NotAssessed => return Signal::NotAssessed,
    };
    let found: Vec<_> = all.iter().filter(|a| a.affects(exact, commit)).collect();
    let unmatched = |a: &Advisory| exact.is_none() || names_no_version(a);
    if found.is_empty() && all.iter().any(unmatched) {
        return Signal::Unknown(gap.into());
    }
    Signal::Value(found)
}

/// The advisories in `a` that are not in `b`.
fn only_in<'a>(a: &Affecting<'a>, b: &Affecting<'a>) -> Affecting<'a> {
    match (a, b) {
        (Signal::Value(found), _) if found.is_empty() => a.clone(),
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

/// Whether an advisory came without knowing if it is exploited.
fn exploitation_unknown(advisories: &Signal<Vec<Advisory>>) -> bool {
    matches!(advisories, Signal::Value(all) if all.iter().any(|a| a.exploited.is_none()))
}

/// vulnerabilities, malicious and exploited.
fn advisory_facts(all: &Signal<Vec<Advisory>>, affecting: &Affecting) -> [(&'static str, Fact); 3] {
    // An advisory that could not be compared may be the one that would say yes.
    let open = matches!((all, affecting), (Signal::Value(all), Signal::Value(found))
        if all.iter().any(|a| names_no_version(a) && !found.contains(&a)));
    let sure = |fact| match fact {
        Fact::Bool(false) if open => Fact::Unknown(UNMATCHED.into()),
        fact => fact,
    };
    [
        (
            fact::VULNERABILITIES,
            fact_of(affecting, |found| Fact::Count(found.len())),
        ),
        (
            fact::MALICIOUS,
            sure(fact_of(affecting, |found| {
                Fact::Bool(found.iter().any(|a| a.malicious()))
            })),
        ),
        (
            fact::EXPLOITED,
            sure(fact_of(affecting, |found| any_exploited(found))),
        ),
    ]
}

/// A date in the future is no proof of age: zero days.
pub fn age(date: &Signal<Dated>, now: jiff::Timestamp) -> Fact {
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
    errors: &'a mut BTreeSet<String>,
}

impl<'a> Judge<'a> {
    /// The proposal, and the newest candidate when that is another. An allowed version that the
    /// declarations admit is preferred to a newer one they do not.
    fn propose(
        &mut self,
        newer: &[&Release],
        first_date: &Signal<Dated>,
        current_date: &Signal<Dated>,
    ) -> (Option<Proposal>, Option<Proposal>) {
        let mut held_back = None;
        // The newest allowed candidate, when the declarations do not admit it.
        let mut outside = None;
        let (ecosystem, dep) = (self.ecosystem, self.dep);
        let admitted = |release: &&&Release| ecosystem.admits(dep, &release.version);
        let (first, older) = newer.split_at(newer.len().min(CANDIDATE_CAP));
        // Only when the declarations admit none of the first ones.
        let past = (!first.iter().any(|release| admitted(&release)))
            .then(|| older.iter().filter(admitted).take(CANDIDATE_CAP));
        let judged = first.iter().chain(past.into_iter().flatten());
        for (index, release) in judged.enumerate() {
            let date = match index {
                0 => first_date.clone(),
                _ => {
                    let date = (self.ecosystem).date(self.dep, &release.version, self.net);
                    noted(date, self.errors)
                }
            };
            let mut proposal = self.judge(release, self.kind(release), &date);
            let allowed = proposal.verdict.action == Action::Allow;
            // Asked only for what is shown: it may cost a request.
            if index == 0 || allowed {
                proposal.pin = self.pin(release);
            }
            if allowed && self.ecosystem.admits(self.dep, &release.version) {
                return (Some(proposal), held_back);
            }
            if allowed {
                outside.get_or_insert(proposal);
            } else if outside.is_none() {
                held_back.get_or_insert(proposal);
            }
        }
        if outside.is_some() {
            return (outside, held_back);
        }
        match self.same_version(current_date) {
            Some(extra) if extra.verdict.action == Action::Allow => (Some(extra), held_back),
            // Pinning a version that must not be used is no way forward.
            Some(extra)
                if extra.update_type == UpdateType::Pin
                    && extra.verdict.action == Action::Block =>
            {
                (None, held_back)
            }
            extra => (None, held_back.or(extra)),
        }
    }

    /// The first allowed version of `better`, and the first of all when that is another.
    fn first_allowed(&mut self, better: &[&Release]) -> (Option<Proposal>, Option<Proposal>) {
        let mut first = None;
        for release in better.iter().take(CANDIDATE_CAP) {
            let date = self.ecosystem.date(self.dep, &release.version, self.net);
            let date = noted(date, self.errors);
            let mut proposal = self.judge(release, self.kind(release), &date);
            proposal.pin = self.pin(release);
            if proposal.verdict.action == Action::Allow {
                return (Some(proposal), first);
            }
            first.get_or_insert(proposal);
        }
        (None, first)
    }

    /// `release`, left out of the candidates for `reason`, beside `proposal`.
    fn newer_rust(
        &mut self,
        release: &Release,
        reason: String,
        proposal: Option<&Proposal>,
    ) -> NewerRust {
        let date = self.ecosystem.date(self.dep, &release.version, self.net);
        let date = noted(date, self.errors);
        let mut left_out = self.judge(release, self.kind(release), &date);
        if let Some(proposal) = proposal {
            left_out.fixes.retain(|id| !proposal.fixes.contains(id));
        }
        NewerRust {
            version: left_out.version,
            reason,
            verdict: left_out.verdict,
            fixes: left_out.fixes,
        }
    }

    /// The current version under its new digest, or pinned for the first time.
    fn same_version(&mut self, date: &Signal<Dated>) -> Option<Proposal> {
        let reference = &self.dep.reference;
        let kind = match &reference.pin {
            None if self.pinning() => UpdateType::Pin,
            None => return None,
            Some(_) => UpdateType::Digest,
        };
        if !(self.ecosystem).repins(self.dep, self.current, self.versions) {
            return None;
        }
        let pin = self.pin_of(self.current);
        let Signal::Value(now) = &pin else {
            return None;
        };
        if reference.pin.as_ref() == Some(now) {
            return None;
        }
        let release = Release {
            version: self.current.into(),
            pin: Some(now.clone()),
            withdrawn: false,
            unusable: None,
        };
        Some(Proposal {
            pin,
            ..self.judge(&release, kind, date)
        })
    }

    fn kind(&self, release: &Release) -> UpdateType {
        let order = self.ecosystem.version_order();
        order.update_type(self.current, &release.version)
    }

    /// The advisories that `release` still has.
    fn affecting_of(&self, release: &Release) -> Affecting<'a> {
        let (version, commit) = (release.version.as_str(), release.pin.as_deref());
        let exact = (self.ecosystem).exact_version(Some(version), commit, self.versions);
        affecting(self.advisories, exact.as_deref(), commit, UNMATCHED)
    }

    /// Leaves the pin out.
    fn judge(&self, release: &Release, kind: UpdateType, date: &Signal<Dated>) -> Proposal {
        let affecting = self.affecting_of(release);
        let introduced = only_in(&affecting, self.affecting);
        let fixed = only_in(self.affecting, &affecting);
        let mut facts = Facts::from([
            (fact::AGE, age(date, self.net.now)),
            (fact::UPDATE_TYPE, Fact::Kind(kind)),
            (
                fact::WITHDRAWN,
                match self.ecosystem.osv_ecosystem() {
                    Some(_) => Fact::Bool(release.withdrawn),
                    None => Fact::NotApplicable,
                },
            ),
            (
                fact::INTRODUCES_VULNERABILITY,
                fact_of(&introduced, |found| Fact::Bool(!found.is_empty())),
            ),
            (
                fact::FIXES_EXPLOITED,
                fact_of(&fixed, |found| any_exploited(found)),
            ),
        ]);
        facts.extend(advisory_facts(self.advisories, &affecting));
        let verdict = evaluate(&self.config.rules, Scope::Candidate, self.dep, &facts);
        Proposal {
            version: release.version.clone(),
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

    fn pinning(&self) -> bool {
        self.config.pin.get(&self.dep.ecosystem) == Some(&true)
    }

    fn pin_of(&mut self, version: &str) -> Signal<String> {
        let pin = self.ecosystem.pin_of(self.dep, version, self.net);
        noted(pin, self.errors)
    }

    fn pin(&mut self, release: &Release) -> Signal<String> {
        let pinned = self.dep.reference.pin_source == Some(PinSource::Inline)
            // An update of a lock file entry is written with its checksum.
            || self.dep.locked.is_some();
        if !self.pinning() && !pinned {
            return Signal::NotApplicable;
        }
        match &release.pin {
            Some(pin) => Signal::Value(pin.clone()),
            None => self.pin_of(&release.version),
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
        report,
        libyears,
        advisories_only,
        ..
    } in assessed
    {
        summary.advisories_only += usize::from(*advisories_only);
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
        // Only commits: no version can be compared with it.
        let commits = Signal::Value(vec![Advisory {
            versions: Vec::new(),
            ..advisory("1.0.0", Some(true))
        }]);
        // One that matches does not answer for one that cannot be compared.
        let mixed = |exploited| {
            Signal::Value(vec![
                advisory("1.0.0", exploited),
                Advisory {
                    versions: Vec::new(),
                    ..advisory("2.0.0", Some(true))
                },
            ])
        };
        let (kept, open) = (mixed(Some(true)), mixed(Some(false)));
        for (advisories, exact, commit, count, exploited) in [
            (&kept, Some("1.0.0"), None, Fact::Count(1), Fact::Bool(true)),
            (
                &open,
                Some("1.0.0"),
                None,
                Fact::Count(1),
                unknown(UNMATCHED),
            ),
            (&all, Some("1.0.0"), None, Fact::Count(2), Fact::Bool(true)),
            (&all, Some("2.0.0"), None, Fact::Count(1), unknown(NO_KEV)),
            (&all, Some("3.0.0"), None, Fact::Count(1), Fact::Bool(false)),
            (&all, None, None, unknown("gap"), unknown("gap")),
            // Pinned to a commit that no version names.
            (&all, None, Some("other"), unknown("gap"), unknown("gap")),
            (
                &all,
                None,
                Some("commit-3.0.0"),
                Fact::Count(1),
                Fact::Bool(false),
            ),
            (&none, None, None, Fact::Count(0), Fact::Bool(false)),
            (
                &commits,
                Some("1.0.0"),
                None,
                unknown("gap"),
                unknown("gap"),
            ),
        ] {
            let found = affecting(advisories, exact, commit, "gap");
            let facts = Facts::from(advisory_facts(advisories, &found));
            assert_eq!(facts[fact::VULNERABILITIES], count, "{exact:?} {commit:?}");
            assert_eq!(facts[fact::EXPLOITED], exploited, "{exact:?} {commit:?}");
        }
    }
}
