//! Vulnerability and end-of-life data: OSV, CISA KEV, FIRST EPSS and endoflife.date.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use jiff::tz::TimeZone;
use serde_json::{Value, json};

use crate::cargo::crate_key;
use crate::ecosystem::Net;
use crate::engine::in_parallel;
use crate::fetch::{Method, Request, SourceError, get_json, send_json};
use crate::parse::made_of;
use crate::pypi;
use crate::version::{TagVersion, VersionOrder};

const OSV_URL: &str = "https://api.osv.dev/v1/query";
const OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const OSV_RECORD_URL: &str = "https://api.osv.dev/v1/vulns";
/// The most queries OSV takes in one batch.
const OSV_BATCH: usize = 1000;
const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const OSV_TTL: Duration = Duration::from_secs(6 * 3600);
const DAY: Duration = Duration::from_secs(24 * 3600);
const MAX_PAGES: usize = 20;
const EPSS_BATCH: usize = 100;

/// One affected interval. No `introduced` means from the start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Range {
    pub introduced: Option<String>,
    pub fixed: Option<String>,
    pub last_affected: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Advisory {
    /// How `ranges` and `versions` compare with a version.
    pub order: VersionOrder,
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub ranges: Vec<Range>,
    pub versions: Vec<String>,
    /// Commits known to be affected.
    pub commits: Vec<String>,
    /// `None` when the CISA KEV catalogue could not be read.
    pub exploited: Option<bool>,
    pub epss: Option<f64>,
}

/// Part by part, the shorter padded with zeros.
fn compare(a: &[u64], b: &[u64]) -> Ordering {
    let part = |v: &[u64], i| v.get(i).copied().unwrap_or(0);
    let len = a.len().max(b.len());
    (0..len)
        .map(|i| part(a, i).cmp(&part(b, i)))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

impl Range {
    /// A bound that is not a version does not narrow the range.
    fn contains(&self, version: &str, order: VersionOrder) -> bool {
        if order == VersionOrder::Tag {
            return TagVersion::parse(version).is_some_and(|v| self.contains_tag(&v));
        }
        let to = |bound: &Option<String>| order.compare(version, bound.as_deref()?);
        // OSV writes `0` for "from the start", which is before any pre-release of 0.
        let introduced = self.introduced.clone().filter(|v| v != "0");
        to(&introduced).is_none_or(Ordering::is_ge)
            && to(&self.fixed).is_none_or(Ordering::is_lt)
            && to(&self.last_affected).is_none_or(Ordering::is_le)
    }

    fn contains_tag(&self, version: &TagVersion) -> bool {
        let parse = |bound: &Option<String>| TagVersion::parse(bound.as_deref()?);
        let to = |bound: &TagVersion| compare(&version.parts, &bound.parts);
        // `2.0.0-rc1` comes before a fix in `2.0.0`.
        let unfixed = |fixed: &TagVersion| {
            let before = !version.suffix.is_empty() && version.suffix != fixed.suffix;
            to(fixed).is_lt() || (to(fixed).is_eq() && before)
        };
        parse(&self.introduced).is_none_or(|v| to(&v).is_ge())
            && parse(&self.fixed).is_none_or(|v| unfixed(&v))
            && parse(&self.last_affected).is_none_or(|v| to(&v).is_le())
    }
}

impl Advisory {
    pub fn malicious(&self) -> bool {
        self.id.starts_with("MAL-")
    }

    pub fn affects(&self, exact_version: Option<&str>, commit: Option<&str>) -> bool {
        if commit.is_some_and(|c| self.commits.iter().any(|a| a.eq_ignore_ascii_case(c))) {
            return true;
        }
        let Some(version) = exact_version else {
            return false;
        };
        let version = self.order.without_build(version);
        let bare = |v: &str| v.strip_prefix('v').unwrap_or(v).to_string();
        let same = |v: &String| match self.order {
            VersionOrder::Tag => bare(v) == bare(version),
            order => order.compare(v, version) == Some(Ordering::Equal),
        };
        self.versions.iter().any(same)
            || self.ranges.iter().any(|r| r.contains(version, self.order))
    }

    pub fn fixed_in(&self) -> Vec<String> {
        let fixed: BTreeSet<_> = self.ranges.iter().filter_map(|r| r.fixed.clone()).collect();
        fixed.into_iter().collect()
    }
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn strings(value: &Value) -> impl Iterator<Item = String> {
    items(value).filter_map(|v| v.as_str().map(String::from))
}

/// An OSV record, keeping what it says about `repo`. `None` without an id.
fn parse_record(record: &Value, repo: &str) -> Option<Advisory> {
    parse_affected(record, VersionOrder::Tag, |package| {
        let name = package["name"].as_str();
        name.is_some_and(|n| n.eq_ignore_ascii_case(repo))
    })
}

/// The same for a package. A record can name one of another ecosystem that has its name.
fn parse_package(
    record: &Value,
    ecosystem: &str,
    name: &str,
    order: VersionOrder,
) -> Option<Advisory> {
    let same = |found: &str| match order {
        VersionOrder::Pep440 => pypi::normalise(found) == pypi::normalise(name),
        _ if ecosystem == "crates.io" => crate_key(found) == crate_key(name),
        _ => found == name,
    };
    parse_affected(record, order, |package| {
        package["ecosystem"] == ecosystem && package["name"].as_str().is_some_and(same)
    })
}

fn parse_affected(
    record: &Value,
    order: VersionOrder,
    is_ours: impl Fn(&Value) -> bool,
) -> Option<Advisory> {
    let mut advisory = Advisory {
        order,
        id: record["id"].as_str()?.into(),
        aliases: strings(&record["aliases"]).collect(),
        summary: record["summary"].as_str().unwrap_or_default().into(),
        ..Advisory::default()
    };
    let ours = items(&record["affected"]).filter(|a| is_ours(&a["package"]));
    for affected in ours {
        advisory.versions.extend(strings(&affected["versions"]));
        for range in items(&affected["ranges"]) {
            let events = items(&range["events"]);
            if range["type"] == "GIT" {
                // Not `fixed` or `limit`: those commits are not affected.
                let affected = events.flat_map(|e| [&e["introduced"], &e["last_affected"]]);
                let commits = affected.filter_map(Value::as_str).filter(|c| *c != "0");
                advisory.commits.extend(commits.map(String::from));
                continue;
            }
            let mut open: Option<Range> = None;
            for event in events {
                let text = |key: &str| event[key].as_str().map(String::from);
                if let Some(introduced) = text("introduced") {
                    let next = Range {
                        introduced: Some(introduced),
                        ..Range::default()
                    };
                    advisory.ranges.extend(open.replace(next));
                } else {
                    let (fixed, last_affected) = (text("fixed"), text("last_affected"));
                    if fixed.is_some() || last_affected.is_some() {
                        advisory.ranges.push(Range {
                            fixed,
                            last_affected,
                            ..open.take().unwrap_or_default()
                        });
                    }
                }
            }
            advisory.ranges.extend(open);
        }
    }
    Some(advisory)
}

/// The query endpoints leave these out, a record read by id does not.
fn withdrawn(record: &Value) -> bool {
    record["withdrawn"].is_string()
}

/// The records of one answer and its next page token. Another shape is not a clean answer.
fn osv_page(answer: &Value) -> Result<(&[Value], Option<&str>), SourceError> {
    let malformed = || SourceError::Unexpected("OSV: malformed answer".into());
    let answer = answer.as_object().ok_or_else(malformed)?;
    let records = match answer.get("vulns") {
        Some(records) => records.as_array().ok_or_else(malformed)?.as_slice(),
        None => &[],
    };
    let token = match answer.get("next_page_token") {
        Some(token) => Some(token.as_str().ok_or_else(malformed)?),
        None => None,
    };
    Ok((records, token.filter(|t| !t.is_empty())))
}

/// Every record OSV returns for `query`, all pages.
fn osv_query(
    mut query: Value,
    parse: impl Fn(&Value) -> Option<Advisory>,
    net: &Net,
) -> Result<Vec<Advisory>, SourceError> {
    let mut found = Vec::new();
    for _ in 0..MAX_PAGES {
        let answer = osv_post(OSV_URL, &query, net)?;
        let (records, token) = osv_page(&answer)?;
        for record in records.iter().filter(|r| !withdrawn(r)) {
            found.push(parse(record).ok_or_else(no_id)?);
        }
        match token {
            Some(token) => query["page_token"] = token.into(),
            None => return Ok(found),
        }
    }
    // A cut list could hide an advisory: no answer rather than a clean one.
    Err(too_many_pages())
}

fn osv_post(url: &str, query: &Value, net: &Net) -> Result<Value, SourceError> {
    let request = Request {
        method: Method::Post,
        url: url.into(),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: Some(query.to_string().into_bytes()),
        ttl: OSV_TTL,
    };
    send_json(net.fetch, &request)
}

fn no_id() -> SourceError {
    SourceError::Unexpected("OSV: record without an id".into())
}

fn too_many_pages() -> SourceError {
    SourceError::Unexpected(format!("OSV: more than {MAX_PAGES} pages"))
}

/// Every advisory of a package, whatever the version, with its exploitation. `ecosystem` and
/// `name` are spelled as OSV spells them.
pub fn for_package(
    ecosystem: &str,
    name: &str,
    order: VersionOrder,
    net: &Net,
) -> Result<Vec<Advisory>, SourceError> {
    let query = json!({"package": {"ecosystem": ecosystem, "name": name}});
    let parse = |record: &Value| parse_package(record, ecosystem, name, order);
    let mut found = osv_query(query, parse, net)?;
    mark_exploitation(found.iter_mut().collect(), net);
    Ok(found)
}

/// One version of a package, as OSV names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Package {
    pub ecosystem: &'static str,
    pub order: VersionOrder,
    pub name: String,
    pub version: String,
}

/// What OSV says of one version of a package.
#[derive(Debug, Clone, Default)]
pub struct Known {
    /// Those that affect it. One whose record could not be read has only its id.
    pub advisories: Vec<Advisory>,
    /// Why there may be more to know.
    pub error: Option<String>,
}

/// The advisories of many packages, each at one version, in few requests.
pub fn for_locked<'a>(packages: &'a BTreeSet<Package>, net: &Net) -> BTreeMap<&'a Package, Known> {
    let (ids, mut errors) = osv_batch(packages, net);
    let distinct: BTreeSet<&String> = ids.values().flatten().collect();
    let distinct = Vec::from_iter(distinct);
    let records = in_parallel(&distinct, |id| osv_record(id, net));
    let records: BTreeMap<_, _> = distinct.into_iter().zip(records).collect();

    let mut found: BTreeMap<&Package, Known> = BTreeMap::new();
    for package in packages {
        let known = found.entry(package).or_default();
        known.error = errors.remove(package);
        for id in ids.get(package).into_iter().flatten() {
            let Package {
                ecosystem,
                order,
                name,
                ..
            } = package;
            let parsed = records[id].as_ref().map_err(ToString::to_string);
            if parsed.as_ref().is_ok_and(|record| withdrawn(record)) {
                continue;
            }
            let parsed = parsed.and_then(|record| {
                let advisory = parse_package(record, ecosystem, name, *order);
                advisory.ok_or_else(|| no_id().to_string())
            });
            known.advisories.push(parsed.unwrap_or_else(|error| {
                known.error = Some(error);
                Advisory {
                    id: id.clone(),
                    ..Advisory::default()
                }
            }));
        }
    }
    let all = found.values_mut().flat_map(|known| &mut known.advisories);
    let read = all.filter(|a| records[&a.id].is_ok());
    mark_exploitation(read.collect(), net);
    found
}

type Batch<'a> = (
    BTreeMap<&'a Package, BTreeSet<String>>,
    BTreeMap<&'a Package, String>,
);

/// The advisory ids of each package, and why those of some could not all be read.
fn osv_batch<'a>(packages: &'a BTreeSet<Package>, net: &Net) -> Batch<'a> {
    let (mut ids, mut errors): Batch = Default::default();
    // With the token of the page to ask for, after the first one.
    let mut pending: Vec<(&Package, Option<String>)> = packages.iter().map(|p| (p, None)).collect();
    for _ in 0..MAX_PAGES {
        let mut next = Vec::new();
        for batch in pending.chunks(OSV_BATCH) {
            let results = match osv_batch_page(batch, net) {
                Ok(results) => results,
                Err(error) => {
                    errors.extend(batch.iter().map(|(p, _)| (*p, error.to_string())));
                    continue;
                }
            };
            for ((package, _), result) in batch.iter().zip(results) {
                let (records, token) = match osv_page(&result) {
                    Ok(page) => page,
                    Err(error) => {
                        errors.insert(*package, error.to_string());
                        continue;
                    }
                };
                for record in records {
                    match record["id"].as_str() {
                        Some(id) => {
                            ids.entry(*package).or_default().insert(id.into());
                        }
                        None => {
                            errors.insert(*package, no_id().to_string());
                        }
                    }
                }
                if let Some(token) = token {
                    next.push((*package, Some(token.into())));
                }
            }
        }
        pending = next;
    }
    errors.extend(
        pending
            .iter()
            .map(|(p, _)| (*p, too_many_pages().to_string())),
    );
    (ids, errors)
}

/// One answer per query, in their order.
fn osv_batch_page(
    batch: &[(&Package, Option<String>)],
    net: &Net,
) -> Result<Vec<Value>, SourceError> {
    let query = |(package, token): &(&Package, Option<String>)| {
        let mut query = json!({
            "package": {"ecosystem": package.ecosystem, "name": package.name},
            // OSV misses what a record lists by version when a local build follows.
            "version": package.order.without_build(&package.version),
        });
        if let Some(token) = token {
            query["page_token"] = token.as_str().into();
        }
        query
    };
    let queries: Vec<Value> = batch.iter().map(query).collect();
    let mut answer = osv_post(OSV_BATCH_URL, &json!({ "queries": queries }), net)?;
    match answer.get_mut("results").map(Value::take) {
        Some(Value::Array(results)) if results.len() == batch.len() => Ok(results),
        // An answer that cannot be told whose it is would hide an advisory.
        _ => Err(SourceError::Unexpected(
            "OSV: not one answer per query".into(),
        )),
    }
}

fn osv_record(id: &str, net: &Net) -> Result<Value, SourceError> {
    // The id comes from a source and goes into a URL.
    if !made_of(id, "-_:") {
        return Err(SourceError::Unexpected("OSV: unusable record id".into()));
    }
    let url = format!("{OSV_RECORD_URL}/{id}");
    let record = get_json(net.fetch, &url, vec![], OSV_TTL)?;
    if record["id"] != id {
        let text = format!("OSV: another record instead of {id}");
        return Err(SourceError::Unexpected(text));
    }
    Ok(record)
}

/// Says which advisories are exploited, and how likely it is. Best effort: without KEV or
/// EPSS the advisories still stand.
pub fn mark_exploitation(found: Vec<&mut Advisory>, net: &Net) {
    if found.is_empty() {
        return;
    }
    let aliases = found.iter().flat_map(|a| &a.aliases);
    let cves: BTreeSet<String> = aliases
        .filter(|alias| alias.starts_with("CVE-"))
        .cloned()
        .collect();
    let exploited = kev(net)
        .inspect_err(|error| log::warn!("known exploited vulnerabilities not checked: {error}"))
        .ok();
    let scores = epss(&Vec::from_iter(cves), net).unwrap_or_else(|error| {
        log::warn!("exploitation probabilities not read: {error}");
        BTreeMap::new()
    });
    for advisory in found {
        advisory.exploited = exploited
            .as_ref()
            .map(|kev| advisory.aliases.iter().any(|a| kev.contains(a)));
        let scored = advisory.aliases.iter().filter_map(|a| scores.get(a));
        advisory.epss = scored.copied().reduce(f64::max);
    }
}

/// The advisories of an action repository, and those of `commit`. OSV names are
/// case-sensitive: `repo` must be spelled as GitHub spells it.
pub fn osv_for_action(
    repo: &str,
    commit: Option<&str>,
    net: &Net,
) -> Result<Vec<Advisory>, SourceError> {
    let package = json!({"package": {"ecosystem": "GitHub Actions", "name": repo}});
    let parse = |record: &Value| parse_record(record, repo);
    let mut found: BTreeMap<String, Advisory> = osv_query(package, parse, net)?
        .into_iter()
        .map(|a| (a.id.clone(), a))
        .collect();
    if let Some(commit) = commit {
        for advisory in osv_query(json!({"commit": commit}), parse, net)? {
            let advisory = found.entry(advisory.id.clone()).or_insert(advisory);
            // OSV matched this commit, whether or not the record lists it.
            if !advisory.affects(None, Some(commit)) {
                advisory.commits.push(commit.into());
            }
        }
    }
    Ok(found.into_values().collect())
}

/// The CVEs known to be exploited in the wild.
pub fn kev(net: &Net) -> Result<BTreeSet<String>, SourceError> {
    let catalog = get_json(net.fetch, KEV_URL, vec![], DAY)?;
    let entries = catalog["vulnerabilities"]
        .as_array()
        .ok_or_else(|| SourceError::Unexpected("KEV: no vulnerability list".into()))?;
    Ok(entries
        .iter()
        .filter_map(|v| v["cveID"].as_str().map(String::from))
        .collect())
}

/// The probability of exploitation of each CVE that has a score.
pub fn epss(cves: &[String], net: &Net) -> Result<BTreeMap<String, f64>, SourceError> {
    // The ids come from a source and go into a URL.
    let cves: Vec<&str> = cves
        .iter()
        .map(String::as_str)
        .filter(|c| made_of(c, "-"))
        .collect();
    let mut scores = BTreeMap::new();
    for batch in cves.chunks(EPSS_BATCH) {
        let url = format!("https://api.first.org/data/v1/epss?cve={}", batch.join(","));
        let answer = get_json(net.fetch, &url, vec![], DAY)?;
        let data = answer["data"]
            .as_array()
            .ok_or_else(|| SourceError::Unexpected("EPSS: no data".into()))?;
        scores.extend(data.iter().filter_map(|row| {
            let score = row["epss"].as_str()?.parse().ok()?;
            Some((row["cve"].as_str()?.to_string(), score))
        }));
    }
    Ok(scores)
}

/// Whether the release line of `cycle_parts` is past its end of life; `None` when
/// endoflife.date lists no such line.
pub fn eol_cycle(
    product: &str,
    cycle_parts: &[u64],
    net: &Net,
) -> Result<Option<bool>, SourceError> {
    let url = format!("https://endoflife.date/api/{product}.json");
    let answer = get_json(net.fetch, &url, vec![], DAY)?;
    let unexpected = || SourceError::Unexpected(format!("endoflife.date: unusable {product} data"));
    let cycles = answer.as_array().ok_or_else(unexpected)?;
    // Compared as numbers: `24.04` is the parts 24 and 4.
    let named = |parts: &[u64]| {
        cycles.iter().find(|c| {
            let cycle = c["cycle"].as_str().and_then(TagVersion::parse);
            cycle.is_some_and(|v| v.parts == parts)
        })
    };
    let leading = [2, 1].into_iter().filter_map(|n| cycle_parts.get(..n));
    let Some(cycle) = leading.into_iter().find_map(named) else {
        return Ok(None);
    };
    match &cycle["eol"] {
        Value::Bool(ended) => Ok(Some(*ended)),
        date => {
            let date: jiff::civil::Date = date
                .as_str()
                .and_then(|d| d.parse().ok())
                .ok_or_else(unexpected)?;
            Ok(Some(date <= TimeZone::UTC.to_datetime(net.now).date()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;

    use super::*;
    use crate::actions::GithubActions;
    use crate::docker::Docker;
    use crate::ecosystem::{Ecosystem, Env};
    use crate::fetch::{Fetch, FixtureFetch};
    use crate::model::{Fact, Signal, fact};

    const COMMIT: &str = "0e58ed8671d6b60d0890c21b07f8835ace038e67";

    fn fixture_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/http/advisories")
    }

    fn net<'a>(fetch: &'a dyn Fetch, env: &'a Env) -> Net<'a> {
        Net {
            fetch,
            github_api_url: "https://api.github.com",
            now: "2026-12-28T00:00:00Z".parse().unwrap(),
            env,
        }
    }

    fn assess(uses: &str, fetch: &FixtureFetch) -> Signal<Vec<Advisory>> {
        let dep = GithubActions.parse_arg(uses).unwrap();
        GithubActions.advisories(&dep, &net(fetch, &Env::new()))
    }

    #[test]
    fn affects_table() {
        let range = |introduced: &str, fixed: Option<&str>, last: Option<&str>| Range {
            introduced: Some(introduced.into()),
            fixed: fixed.map(Into::into),
            last_affected: last.map(Into::into),
        };
        let fixed = Advisory {
            ranges: vec![range("0", Some("46.0.1"), None)],
            ..Advisory::default()
        };
        let last = Advisory {
            ranges: vec![range("1.0.0", None, Some("1.2.0"))],
            ..Advisory::default()
        };
        let listed = Advisory {
            versions: vec!["1".into()],
            commits: vec![COMMIT.into()],
            ..Advisory::default()
        };
        for (advisory, version, commit, want) in [
            (&fixed, Some("v45.0.0"), None, true),
            (&fixed, Some("46.0.0"), None, true),
            (&fixed, Some("v46.0.1"), None, false),
            (&fixed, Some("47.0.0"), None, false),
            // Released before the fix it is named after.
            (&fixed, Some("v46.0.1-rc1"), None, true),
            (&last, Some("0.9.0"), None, false),
            (&last, Some("1.2"), None, true),
            (&last, Some("1.2.1"), None, false),
            (&listed, Some("v1"), None, true),
            (&listed, None, Some(COMMIT), true),
            (&fixed, None, None, false),
        ] {
            assert_eq!(
                advisory.affects(version, commit),
                want,
                "{version:?} {commit:?}"
            );
        }
    }

    #[test]
    fn package_ranges_follow_the_ecosystem_order() {
        use VersionOrder::{Pep440, Semver};
        let record = json!({"id": "X", "affected": [
            {"package": {"ecosystem": "npm", "name": "a.b"}, "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.10.0"}]},
            ]},
            {"package": {"ecosystem": "PyPI", "name": "A_b"}, "versions": ["3.0"], "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.0"}]},
            ]},
            {"package": {"ecosystem": "crates.io", "name": "a_b"}, "versions": ["1.0.0"]},
        ]});
        for (ecosystem, name, order, version, want) in [
            ("npm", "a.b", Semver, "1.9.0", true),
            ("npm", "a.b", Semver, "1.10.0-rc.1", true),
            ("npm", "a.b", Semver, "1.10.0", false),
            ("npm", "a.b", Semver, "1.0.0-rc.1", false),
            // Affected in the other ecosystem only.
            ("npm", "a.b", Semver, "3.0.0", false),
            // crates.io takes `a_b` for the crate `a-b`.
            ("crates.io", "a-b", Semver, "1.0.0", true),
            ("PyPI", "a.b", Pep440, "0.dev1", true),
            ("PyPI", "a.b", Pep440, "1.0.0+cpu", true),
            ("PyPI", "a.b", Pep440, "1.0.post1", false),
            ("PyPI", "a.b", Pep440, "3.0.0", true),
        ] {
            let advisory = parse_package(&record, ecosystem, name, order).unwrap();
            assert_eq!(advisory.affects(Some(version), None), want, "{version}");
        }
    }

    /// What a page or a record leaves unanswered is an error of that package, and no other.
    #[test]
    fn batch_gaps_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let batch = |contains: &str, results: Value| {
            json!({"method": "POST", "url": OSV_BATCH_URL, "body_contains": contains,
                "status": 200, "body": json!({"results": results}).to_string()})
        };
        let index = json!([
            batch("page_token", json!([{"vulns": [{"id": "MAL-1"}]}])),
            // Asked for without its local build, as the direct path matches it.
            batch("\"2.0.0\"", json!([{"vulns": [{"id": "MAL-2"}]}])),
            batch("queries", json!([{"next_page_token": "more"}, {}, {"vulns": [{"id": "../x"}]}])),
            {"method": "GET", "url": format!("{OSV_RECORD_URL}/MAL-1"), "error": "timeout"},
            {"method": "GET", "url": format!("{OSV_RECORD_URL}/MAL-2"), "status": 200,
                "body": "{\"id\": \"GHSA-2\"}"},
        ]);
        std::fs::write(dir.path().join("index.json"), index.to_string()).unwrap();
        let package = |name: &str| Package {
            ecosystem: "npm",
            order: VersionOrder::Semver,
            name: name.into(),
            version: "1.0.0".into(),
        };
        let packages = BTreeSet::from(["a", "b", "c"].map(package));
        let (fetch, env) = (FixtureFetch::new(dir.path()), Env::new());
        let found = for_locked(&packages, &net(&fetch, &env));
        // Still known as malicious, from its id.
        let paged = &found[&package("a")];
        assert!(paged.advisories[0].malicious());
        assert!(paged.error.as_ref().unwrap().contains("timed out"));
        let clean = &found[&package("b")];
        assert!(clean.advisories.is_empty() && clean.error.is_none());
        assert!(found[&package("c")].error.is_some());

        // A record under another id is not the one asked for.
        let local = BTreeSet::from([Package {
            version: "2.0.0+cpu".into(),
            ..package("d")
        }]);
        let found = for_locked(&local, &net(&fetch, &env));
        let known = found.values().next().unwrap();
        assert_eq!(known.advisories[0].id, "MAL-2");
        assert!(known.error.is_some());
    }

    /// A cached answer can still name a record OSV has withdrawn since.
    #[test]
    fn withdrawn_records_are_not_advisories() {
        // Only a date withdraws a record: any other value leaves the advisory standing.
        for (value, kept) in [(json!("2026-01-01T00:00:00Z"), 0), (json!(false), 1)] {
            let dir = tempfile::tempdir().unwrap();
            let record = json!({"id": "MAL-1", "withdrawn": value});
            let index = json!([
                {"method": "POST", "url": OSV_BATCH_URL, "status": 200,
                    "body": json!({"results": [{"vulns": [{"id": "MAL-1"}]}]}).to_string()},
                {"method": "GET", "url": format!("{OSV_RECORD_URL}/MAL-1"), "status": 200,
                    "body": record.to_string()},
                {"method": "POST", "url": OSV_URL, "status": 200,
                    "body": json!({"vulns": [record]}).to_string()},
            ]);
            std::fs::write(dir.path().join("index.json"), index.to_string()).unwrap();
            let (fetch, env) = (FixtureFetch::new(dir.path()), Env::new());
            let net = net(&fetch, &env);
            let packages = BTreeSet::from([Package {
                ecosystem: "npm",
                order: VersionOrder::Semver,
                name: "a".into(),
                version: "1.0.0".into(),
            }]);
            let found = for_locked(&packages, &net);
            let known = found.values().next().unwrap();
            assert_eq!((known.advisories.len(), &known.error), (kept, &None));
            let direct = for_package("npm", "a", VersionOrder::Semver, &net).unwrap();
            assert_eq!(direct.len(), kept, "{direct:?}");
        }
    }

    #[test]
    fn malformed_osv_answers_are_errors() {
        let package = Package {
            ecosystem: "npm",
            order: VersionOrder::Semver,
            name: "a".into(),
            version: "1.0.0".into(),
        };
        let packages = BTreeSet::from([package]);
        for answer in [
            json!([]),
            json!("no"),
            json!([{}]),
            json!({"vulns": {}}),
            json!({"next_page_token": 1}),
        ] {
            let dir = tempfile::tempdir().unwrap();
            // As the answer to one query, and as one result of a batch or the whole of it.
            let batch = match &answer {
                Value::Object(_) => json!({"results": [answer]}),
                _ => answer.clone(),
            };
            let index = json!([
                {"method": "POST", "url": OSV_URL, "status": 200, "body": answer.to_string()},
                {"method": "POST", "url": OSV_BATCH_URL, "status": 200, "body": batch.to_string()},
            ]);
            std::fs::write(dir.path().join("index.json"), index.to_string()).unwrap();
            let (fetch, env) = (FixtureFetch::new(dir.path()), Env::new());
            let net = net(&fetch, &env);
            let found = for_locked(&packages, &net);
            assert!(found.values().next().unwrap().error.is_some(), "{answer}");
            let direct = for_package("npm", "a", VersionOrder::Semver, &net);
            assert!(direct.is_err(), "{answer}");
        }
        // A result that is not an object, in a batch of the right length.
        let dir = tempfile::tempdir().unwrap();
        let index = json!([{"method": "POST", "url": OSV_BATCH_URL, "status": 200,
            "body": "{\"results\": [[]]}"}]);
        std::fs::write(dir.path().join("index.json"), index.to_string()).unwrap();
        let (fetch, env) = (FixtureFetch::new(dir.path()), Env::new());
        let found = for_locked(&packages, &net(&fetch, &env));
        assert!(found.values().next().unwrap().error.is_some());
    }

    #[test]
    fn osv_fixture_parses() {
        let (fetch, env) = (FixtureFetch::new(&fixture_dir()), Env::new());
        let repo = "tj-actions/changed-files";
        let found = osv_for_action(repo, Some(COMMIT), &net(&fetch, &env)).unwrap();
        // The package and the commit query answer the same record: merged.
        let [advisory] = &found[..] else {
            panic!("{found:?}");
        };
        assert_eq!(advisory.id, "GHSA-mrrh-fwg8-r2c3");
        assert_eq!(advisory.aliases, ["CVE-2025-30066"]);
        assert_eq!(advisory.fixed_in(), ["46.0.1"]);
        assert_eq!(advisory.commits, [COMMIT]);
        assert!(!advisory.malicious());

        let text = std::fs::read(fixture_dir().join("osv-reviewdog.json")).unwrap();
        let record = serde_json::from_slice(&text).unwrap();
        let advisory = parse_record(&record, "Reviewdog/Action-Setup").unwrap();
        assert!(advisory.affects(Some("v1"), None));

        // The commit that fixes is not an affected one.
        let record = json!({"id": "X", "affected": [{
            "package": {"name": "a/b"},
            "ranges": [{"type": "GIT", "events": [{"introduced": "aaa"}, {"fixed": "bbb"}]}],
        }]});
        assert_eq!(parse_record(&record, "a/b").unwrap().commits, ["aaa"]);
    }

    /// OSV names are case-sensitive, `uses:` is not: the query takes GitHub's spelling.
    #[test]
    fn kev_marks_exploited() {
        let fetch = FixtureFetch::new(&fixture_dir());
        let Signal::Value(found) = assess("TJ-Actions/Changed-Files@v45", &fetch) else {
            panic!("no advisories");
        };
        assert_eq!(found[0].exploited, Some(true));
        assert_eq!(found[0].epss, Some(0.77568));
        let names: Vec<_> = fetch
            .requests()
            .iter()
            .filter_map(|r| r.body.clone())
            .map(|b| serde_json::from_slice::<Value>(&b).unwrap()["package"]["name"].clone())
            .collect();
        assert!(
            names.contains(&json!("tj-actions/changed-files")),
            "{names:?}"
        );

        // Without the KEV catalogue, exploitation is unknown, never "no".
        let text = std::fs::read(fixture_dir().join("index.json")).unwrap();
        let mut index: Vec<Value> = serde_json::from_slice(&text).unwrap();
        for entry in &mut index {
            if entry["url"] == KEV_URL {
                *entry = json!({"method": "GET", "url": KEV_URL, "error": "timeout"});
            } else if let Some(file) = entry["body_file"].as_str() {
                entry["body_file"] = json!(fixture_dir().join(file));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.json"), json!(index).to_string()).unwrap();
        let fetch = FixtureFetch::new(dir.path());
        let Signal::Value(found) = assess("TJ-Actions/Changed-Files@v45", &fetch) else {
            panic!("no advisories");
        };
        assert_eq!(found[0].exploited, None);
    }

    #[test]
    fn endless_pagination_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let index = r#"[{"method": "POST", "url": "https://api.osv.dev/v1/query", "status": 200,
            "body": "{\"next_page_token\": \"more\"}"}]"#;
        std::fs::write(dir.path().join("index.json"), index).unwrap();
        let (fetch, env) = (FixtureFetch::new(dir.path()), Env::new());
        let got = osv_for_action("a/b", None, &net(&fetch, &env));
        assert!(matches!(got, Err(SourceError::Unexpected(_))), "{got:?}");
        let second = fetch.requests()[1].body.clone().unwrap();
        let second: Value = serde_json::from_slice(&second).unwrap();
        assert_eq!(second["page_token"], "more");
    }

    #[test]
    fn osv_failure_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let index = r#"[
            {"method": "GET", "url": "https://api.github.com/repos/a/b", "status": 200,
             "body": "{\"full_name\": \"a/b\"}"},
            {"method": "POST", "url": "https://api.osv.dev/v1/query", "error": "timeout"}
        ]"#;
        std::fs::write(dir.path().join("index.json"), index).unwrap();
        let got = assess("a/b@v1", &FixtureFetch::new(dir.path()));
        assert!(
            matches!(&got, Signal::Unknown(t) if t.contains("unreachable")),
            "{got:?}"
        );
    }

    #[test]
    fn eol_table() {
        let (fetch, env) = (FixtureFetch::new(&fixture_dir()), Env::new());
        let eol = |image: &str| {
            let docker = Docker::default();
            let dep = docker.parse_arg(image).unwrap();
            docker.current_facts(&dep, &[], &net(&fetch, &env))[fact::EOL].clone()
        };
        assert_eq!(eol("nginx:1.20-alpine"), Fact::Bool(true));
        assert_eq!(eol("nginx:1.30.1"), Fact::Bool(false));
        for (image, want) in [
            ("docker.io/acme/app:1", Fact::NotApplicable),
            ("ghcr.io/library/nginx:1.20", Fact::NotApplicable),
            // A known product, but which release line? A gap, to be shown.
            ("nginx:latest", Fact::NotAssessed),
            ("nginx:0.1", Fact::NotAssessed),
        ] {
            assert_eq!(eol(image), want, "{image}");
        }
        // No fixture: the source cannot answer.
        assert!(matches!(eol("redis:7"), Fact::Unknown(_)));
    }
}
