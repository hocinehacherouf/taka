//! The engine over recorded answers: discovery, sources, policy and report together.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use taka_core::actions::GithubActions;
use taka_core::config;
use taka_core::docker::Docker;
use taka_core::ecosystem::{Ecosystem, Env, Net};
use taka_core::engine::{self, CANDIDATE_CAP, Mode, failed};
use taka_core::fetch::{CachedFetch, Fetch, FixtureFetch, OFFLINE_MISS};
use taka_core::model::{Fact, Signal, fact};
use taka_core::policy::{Action, Verdict};
use taka_core::report::{DependencyReport, Report};
use taka_core::version::UpdateType;

const NGINX: &str = "docker.io/library/nginx";
const NGINX_TAGS: &str = "https://registry-1.docker.io/v2/library/nginx/tags/list?n=1000";
const SETUP_NODE_V4: &str = "49933ea5288caeca8642d1e84afbd3f7d6820020";

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn run(root: &Path, fetch: &dyn Fetch, mode: Mode) -> Report {
    let config = config::load(root, None).unwrap();
    let net = Net {
        fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-28T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let docker = Docker::default();
    engine::run(root, &config, &[&docker, &GithubActions], &net, mode)
}

fn mixed(mode: Mode) -> Report {
    let fetch = FixtureFetch::new(&fixtures("http/mixed"));
    run(&fixtures("repos/mixed"), &fetch, mode)
}

/// The mixed answers, with `first` taking precedence.
fn mixed_with(first: &[Value]) -> FixtureFetch {
    let dir = fixtures("http/mixed");
    let text = fs::read(dir.join("index.json")).unwrap();
    let mut index: Vec<Value> = serde_json::from_slice(&text).unwrap();
    for entry in &mut index {
        if let Some(file) = entry["body_file"].as_str() {
            entry["body_file"] = json!(dir.join(file));
        }
    }
    index.splice(0..0, first.iter().cloned());
    // The index is read once, by `new`.
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("index.json"), json!(index).to_string()).unwrap();
    FixtureFetch::new(temp.path())
}

fn find<'a>(report: &'a Report, name: &str) -> &'a DependencyReport {
    let found = report
        .dependencies
        .iter()
        .find(|d| d.dependency.name == name);
    found.unwrap_or_else(|| panic!("{name} is not in the report"))
}

fn ruling(verdict: &Verdict) -> (Action, &str) {
    (verdict.action, &verdict.rule)
}

#[test]
fn plan_snapshot() {
    insta::assert_json_snapshot!(mixed(Mode::Plan));
}

#[test]
fn scan_has_no_proposals() {
    let report = mixed(Mode::Scan);
    assert_eq!(report.dependencies.len(), 5);
    for dep in &report.dependencies {
        assert!(dep.proposal.is_none() && dep.held_back.is_none());
        assert!(!dep.finding.rule.is_empty());
    }
    assert_eq!(find(&report, NGINX).newest.as_deref(), Some("1.28"));
}

#[test]
fn cooldown_holds_newest_and_proposes_older() {
    let report = mixed(Mode::Plan);
    let nginx = find(&report, NGINX);
    let proposal = nginx.proposal.as_ref().unwrap();
    assert_eq!(proposal.version, "1.27");
    assert_eq!(
        ruling(&proposal.verdict),
        (Action::Allow, "default-candidate")
    );
    let held_back = nginx.held_back.as_ref().unwrap();
    assert_eq!(held_back.version, "1.28");
    assert_eq!(ruling(&held_back.verdict), (Action::Wait, "cooldown"));
    assert_eq!(held_back.eligible_on, "2027-01-02".parse().ok());
}

#[test]
fn exploited_fix_is_allowed_despite_age() {
    let report = mixed(Mode::Plan);
    let action = find(&report, "tj-actions/changed-files");
    assert_eq!(
        ruling(&action.finding),
        (Action::Block, "exploited-current")
    );
    let proposal = action.proposal.as_ref().unwrap();
    assert_eq!(proposal.version, "v46.0.1");
    assert_eq!(ruling(&proposal.verdict), (Action::Allow, "exploited-fix"));
    assert_eq!(proposal.fixes, ["GHSA-mrrh-fwg8-r2c3"]);
    assert!(matches!(proposal.pin, Signal::Value(_)));

    // Without the KEV catalogue the run fails, and says so once.
    let kev = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    let fetch = mixed_with(&[json!({"method": "GET", "url": kev, "error": "timeout"})]);
    let report = run(&fixtures("repos/mixed"), &fetch, Mode::Plan);
    let scopes: Vec<_> = report.errors.iter().map(|e| e.scope.as_str()).collect();
    assert_eq!(scopes, ["CISA KEV"]);
    assert!(failed(&report));
}

#[test]
fn major_goes_to_review_and_pin_is_proposed() {
    let report = mixed(Mode::Plan);
    let action = find(&report, "actions/setup-node");
    let held_back = action.held_back.as_ref().unwrap();
    assert_eq!(held_back.version, "v5");
    assert_eq!(ruling(&held_back.verdict), (Action::Review, "major-update"));
    let proposal = action.proposal.as_ref().unwrap();
    assert_eq!(proposal.update_type, UpdateType::Pin);
    assert_eq!(proposal.pin, Signal::Value(SETUP_NODE_V4.into()));
}

#[test]
fn docker_vulnerabilities_are_not_assessed() {
    let report = mixed(Mode::Scan);
    assert_eq!(
        find(&report, NGINX).facts[fact::VULNERABILITIES],
        Fact::NotAssessed
    );
    let listed = &report.summary.not_assessed;
    assert!(listed.contains(&"docker: vulnerabilities".to_string()));
}

#[test]
fn unresolved_is_listed_not_judged() {
    let report = mixed(Mode::Plan);
    let base = find(&report, "${BASE}");
    assert_eq!(
        ruling(&base.finding),
        (Action::Review, "unresolved-reference")
    );
    assert!(base.facts.is_empty());
    assert_eq!(report.summary.unresolved, 1);
}

#[test]
fn run_survives_source_failure() {
    let eol = "https://endoflife.date/api/nginx.json";
    let fetch = mixed_with(&[
        json!({"method": "GET", "url": NGINX_TAGS, "error": "timeout"}),
        json!({"method": "GET", "url": eol, "error": "timeout"}),
    ]);
    let report = run(&fixtures("repos/mixed"), &fetch, Mode::Plan);
    let nginx = find(&report, NGINX);
    assert!(matches!(nginx.facts[fact::EOL], Fact::Unknown(_)));
    // Without the tag list, the current version is not known to be the newest.
    assert_eq!(nginx.newest, None);
    assert!(report.errors.iter().all(|e| e.scope == NGINX));
    assert_eq!(report.errors.len(), 2);
    assert!(failed(&report));

    let actions = |report: &Report| {
        let mut all = serde_json::to_value(&report.dependencies).unwrap();
        let all = all.as_array_mut().unwrap();
        all.retain(|d| d["dependency"]["ecosystem"] == "github-actions");
        all.clone()
    };
    assert_eq!(actions(&report).len(), 3);
    assert_eq!(actions(&report), actions(&mixed(Mode::Plan)));
}

#[test]
fn failed_digest_and_date_lookups_are_errors() {
    let repo = tempfile::tempdir().unwrap();
    let from = format!("FROM nginx:1.28@sha256:{}\n", "a".repeat(64));
    fs::write(repo.path().join("Dockerfile"), from).unwrap();
    let digest = "https://registry-1.docker.io/v2/library/nginx/manifests/1.28";
    let date = "https://hub.docker.com/v2/namespaces/library/repositories/nginx/tags/1.28";
    let fetch = mixed_with(&[
        json!({"method": "HEAD", "url": digest, "error": "timeout"}),
        json!({"method": "GET", "url": date, "error": "timeout"}),
    ]);
    let report = run(repo.path(), &fetch, Mode::Plan);
    let errors: Vec<_> = report
        .errors
        .iter()
        .map(|e| (e.scope.as_str(), e.message.as_str()))
        .collect();
    let want = [
        (NGINX, "hub.docker.com unreachable: timed out"),
        (NGINX, "registry-1.docker.io unreachable: timed out"),
    ];
    assert_eq!(errors, want);
    assert!(failed(&report));
}

#[test]
fn candidate_cap() {
    let tags: Vec<String> = (26..=326).map(|minor| format!("1.{minor}")).collect();
    let body = json!({ "tags": tags }).to_string();
    let fetch =
        mixed_with(&[json!({"method": "GET", "url": NGINX_TAGS, "status": 200, "body": body})]);
    let report = run(&fixtures("repos/mixed"), &fetch, Mode::Plan);
    assert!(find(&report, NGINX).candidates_capped);
    let requests = fetch.requests();
    let dates = requests
        .iter()
        .filter(|r| r.url.starts_with("https://hub.docker.com/"))
        .filter(|r| !r.url.ends_with("/1.26"));
    assert_eq!(dates.count(), CANDIDATE_CAP);
}

#[test]
fn offline_misses_do_not_fail() {
    let cache = tempfile::tempdir().unwrap();
    let inner = FixtureFetch::new(&fixtures("http/mixed"));
    let fetch = CachedFetch::new(inner, cache.path().into(), true);
    let report = run(&fixtures("repos/mixed"), &fetch, Mode::Plan);
    let checkout = find(&report, "actions/checkout");
    assert_eq!(
        checkout.facts[fact::VULNERABILITIES],
        Fact::Unknown(OFFLINE_MISS.into())
    );
    assert!(!report.errors.is_empty());
    assert!(!failed(&report));
}

#[test]
fn libyear_sums() {
    let summary = mixed(Mode::Scan).summary;
    let libyears = serde_json::to_value(&summary.libyears).unwrap();
    assert_eq!(libyears["docker"], 0.98);
    // The unresolved reference has no date.
    assert_eq!(summary.undated, 1);
}

/// A pinned tag that was rebuilt gets a digest candidate; what only the lock file names
/// gets nothing.
#[test]
fn digest_is_a_candidate_and_transitive_is_left_alone() {
    let repo = tempfile::tempdir().unwrap();
    let workflows = repo.path().join(".github/workflows");
    fs::create_dir_all(&workflows).unwrap();
    let from = format!("FROM nginx:1.28@sha256:{}\n", "a".repeat(64));
    fs::write(repo.path().join("Dockerfile"), from).unwrap();
    let lock = format!(
        "version: 'v0.0.3'\ndependencies:\n  actions/setup-node@v4:\n    commit: sha1-{SETUP_NODE_V4}\n"
    );
    fs::write(workflows.join("actions.lock"), lock).unwrap();
    let report = run(repo.path(), &mixed_with(&[]), Mode::Plan);

    let held_back = find(&report, NGINX).held_back.as_ref().unwrap();
    assert_eq!(held_back.update_type, UpdateType::Digest);
    assert_eq!(
        held_back.pin,
        Signal::Value(format!("sha256:{}", "b".repeat(64)))
    );
    assert_eq!(ruling(&held_back.verdict), (Action::Wait, "cooldown"));

    let action = find(&report, "actions/setup-node");
    assert!(action.dependency.transitive);
    assert_eq!(action.newest.as_deref(), Some("v5"));
    assert!(action.proposal.is_none() && action.held_back.is_none());

    // With docker disabled, the image a workflow names is left out too.
    fs::write(
        repo.path().join(".taka.yaml"),
        "ecosystems: { docker: { enabled: false } }\n",
    )
    .unwrap();
    let steps = "jobs: { a: { steps: [{ uses: 'docker://nginx:1.28' }] } }\n";
    fs::write(workflows.join("ci.yml"), steps).unwrap();
    let report = run(repo.path(), &mixed_with(&[]), Mode::Plan);
    let names: Vec<_> = report
        .dependencies
        .iter()
        .map(|d| d.dependency.name.as_str())
        .collect();
    assert_eq!(names, ["actions/setup-node"]);
}

/// `taka check` on an action, under the default configuration.
fn check(arg: &str, fetch: &dyn Fetch) -> DependencyReport {
    let config = config::load(&fixtures("repos/mixed"), None).unwrap();
    let net = Net {
        fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-28T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let dep = GithubActions.parse_arg(arg).unwrap();
    let mut report = engine::check(dep, &config, &GithubActions, &net);
    assert_eq!(report.command, "check");
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.dependencies.len(), 1);
    report.dependencies.remove(0)
}

fn rulings(one: &DependencyReport) -> [(Action, &str); 2] {
    [ruling(&one.finding), ruling(one.adoption.as_ref().unwrap())]
}

#[test]
fn check_blocks_known_exploited_action() {
    let one = check("tj-actions/changed-files@v45.0.0", &mixed_with(&[]));
    assert_eq!(ruling(&one.finding), (Action::Block, "exploited-current"));
}

#[test]
fn check_waits_on_a_fresh_version() {
    let one = check("tj-actions/changed-files@v46.0.1", &mixed_with(&[]));
    let want = [
        (Action::Allow, "default-current"),
        (Action::Wait, "cooldown"),
    ];
    assert_eq!(rulings(&one), want);
}

#[test]
fn check_allows_an_old_clean_version() {
    // Unpinned, but there is no file to pin in.
    let one = check("actions/checkout@v4.2.2", &mixed_with(&[]));
    let want = [
        (Action::Allow, "default-current"),
        (Action::Allow, "default-candidate"),
    ];
    assert_eq!(rulings(&one), want);
}

#[test]
fn check_flags_a_malicious_record() {
    let api = "https://api.github.com/repos/some/action";
    let answer = |url: String, body: Value| json!({"method": "GET", "url": url, "status": 200, "body": body.to_string()});
    let record = json!({"vulns": [{"id": "MAL-2026-1", "affected": [{
        "package": {"ecosystem": "GitHub Actions", "name": "some/action"},
        "versions": ["1.0.0"],
    }]}]});
    let fetch = mixed_with(&[
        answer(
            api.into(),
            json!({"full_name": "some/action", "archived": false}),
        ),
        answer(
            format!("{api}/tags?per_page=100"),
            json!([{"name": "v1.0.0", "commit": {"sha": "d".repeat(40)}}]),
        ),
        answer(
            format!("{api}/releases/tags/v1.0.0"),
            json!({"published_at": "2026-01-01T00:00:00Z"}),
        ),
        json!({"method": "POST", "url": "https://api.osv.dev/v1/query",
            "body_contains": "some/action", "status": 200, "body": record.to_string()}),
    ]);
    let one = check("some/action@v1.0.0", &fetch);
    let want = [
        (Action::Block, "malicious-current"),
        (Action::Block, "malicious-candidate"),
    ];
    assert_eq!(rulings(&one), want);
}
