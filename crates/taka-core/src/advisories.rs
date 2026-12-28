//! Vulnerability and end-of-life data: OSV, CISA KEV, FIRST EPSS and endoflife.date.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use jiff::tz::TimeZone;
use serde_json::{Value, json};

use crate::ecosystem::Net;
use crate::fetch::{Method, Request, SourceError, get_json, send_json};
use crate::parse::made_of;
use crate::version::TagVersion;

const OSV_URL: &str = "https://api.osv.dev/v1/query";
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
    fn contains(&self, version: &TagVersion) -> bool {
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
        let bare = |v: &str| v.strip_prefix('v').unwrap_or(v).to_string();
        self.versions.iter().any(|v| bare(v) == bare(version))
            || TagVersion::parse(version)
                .is_some_and(|v| self.ranges.iter().any(|r| r.contains(&v)))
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
    let mut advisory = Advisory {
        id: record["id"].as_str()?.into(),
        aliases: strings(&record["aliases"]).collect(),
        summary: record["summary"].as_str().unwrap_or_default().into(),
        ..Advisory::default()
    };
    let ours = items(&record["affected"]).filter(|a| {
        let name = a["package"]["name"].as_str();
        name.is_some_and(|n| n.eq_ignore_ascii_case(repo))
    });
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

/// Every record OSV returns for `query`, all pages.
fn osv_query(mut query: Value, repo: &str, net: &Net) -> Result<Vec<Advisory>, SourceError> {
    let mut found = Vec::new();
    for _ in 0..MAX_PAGES {
        let request = Request {
            method: Method::Post,
            url: OSV_URL.into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: Some(query.to_string().into_bytes()),
            ttl: OSV_TTL,
        };
        let answer = send_json(net.fetch, &request)?;
        for record in items(&answer["vulns"]) {
            let advisory = parse_record(record, repo)
                .ok_or_else(|| SourceError::Unexpected("OSV: record without an id".into()))?;
            found.push(advisory);
        }
        match answer["next_page_token"].as_str() {
            Some(token) if !token.is_empty() => query["page_token"] = token.into(),
            _ => return Ok(found),
        }
    }
    // A cut list could hide an advisory: no answer rather than a clean one.
    Err(SourceError::Unexpected(format!(
        "OSV: more than {MAX_PAGES} pages"
    )))
}

/// The advisories of an action repository, and those of `commit`. OSV names are
/// case-sensitive: `repo` must be spelled as GitHub spells it.
pub fn osv_for_action(
    repo: &str,
    commit: Option<&str>,
    net: &Net,
) -> Result<Vec<Advisory>, SourceError> {
    let package = json!({"package": {"ecosystem": "GitHub Actions", "name": repo}});
    let mut found: BTreeMap<String, Advisory> = osv_query(package, repo, net)?
        .into_iter()
        .map(|a| (a.id.clone(), a))
        .collect();
    if let Some(commit) = commit {
        for advisory in osv_query(json!({"commit": commit}), repo, net)? {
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
