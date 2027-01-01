//! The engine over recorded answers: discovery, sources, policy and report together.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use taka_core::actions::GithubActions;
use taka_core::cargo::Cargo;
use taka_core::config;
use taka_core::docker::Docker;
use taka_core::ecosystem::{Ecosystem, Env, Net};
use taka_core::engine::{self, CANDIDATE_CAP, Mode, failed};
use taka_core::fetch::{CachedFetch, Fetch, FixtureFetch, OFFLINE_MISS, SourceError, get_json};
use taka_core::model::{
    DateOrigin, Dated, Dependency, EcosystemId, Fact, Location, Reference, Release, Signal, fact,
};
use taka_core::npm::Npm;
use taka_core::plan;
use taka_core::policy::{Action, Verdict};
use taka_core::pypi::Pypi;
use taka_core::report::{DependencyReport, Report};
use taka_core::version::{UpdateType, VersionOrder};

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
    answers_with("http/mixed", first)
}

fn answers_with(recorded: &str, first: &[Value]) -> FixtureFetch {
    let dir = fixtures(recorded);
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

/// A package ecosystem over `stub.lock`, which has a `<kind> <name> <version>` a line. Its
/// registry answers `{"<version>": <withdrawn>}`.
struct Stub;

impl Ecosystem for Stub {
    fn id(&self) -> EcosystemId {
        EcosystemId::Npm
    }

    fn matches(&self, path: &Path) -> bool {
        path == Path::new("stub.lock")
    }

    fn extract(&self, path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
        let dependency = |(line, text): (u32, &str)| {
            let [kind, name, version] = text.split(' ').collect::<Vec<_>>()[..] else {
                return Err(format!("not a package: {text}"));
            };
            Ok(Dependency {
                ecosystem: self.id(),
                name: name.into(),
                reference: Reference {
                    version: (version != "-").then(|| version.into()),
                    pin: None,
                    pin_source: None,
                    unresolved: false,
                },
                location: Some(Location {
                    path: path.into(),
                    line,
                }),
                raw: text.into(),
                transitive: kind == "transitive",
                unresolved_reason: None,
                foreign: (kind == "foreign").then(|| "not from the stub registry".into()),
                locked: None,
            })
        };
        (1..).zip(content.lines()).map(dependency).collect()
    }

    fn parse_arg(&self, _: &str) -> Option<Dependency> {
        None
    }

    fn version_order(&self) -> VersionOrder {
        VersionOrder::Semver
    }

    fn osv_ecosystem(&self) -> Option<&'static str> {
        Some("npm")
    }

    fn versions(&self, dep: &Dependency, net: &Net) -> Result<Vec<Release>, SourceError> {
        let url = format!("https://registry.example/{}", dep.name);
        let listed = get_json(net.fetch, &url, vec![], std::time::Duration::ZERO)?;
        let listed = listed.as_object().unwrap().iter();
        Ok(listed
            .map(|(version, withdrawn)| Release {
                version: version.clone(),
                pin: None,
                withdrawn: withdrawn == true,
                unusable: None,
            })
            .collect())
    }

    fn date(&self, _: &Dependency, _: &str, _: &Net) -> Signal<Dated> {
        Signal::Value(Dated {
            at: "2026-01-01T00:00:00Z".parse().unwrap(),
            origin: DateOrigin::Registry,
        })
    }

    fn rewrite(&self, _: &Dependency, _: &str, _: &str, _: Option<&str>) -> Result<String, String> {
        Err("taka does not write stub.lock yet".into())
    }
}

/// A `plan` of a directory that holds only this `stub.lock`, and the reasons of what the plan
/// leaves out.
fn run_stub(lock: &str, fetch: &dyn Fetch) -> (Report, Vec<String>) {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("stub.lock"), lock).unwrap();
    let config = config::load(repo.path(), None).unwrap();
    let net = Net {
        fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-28T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let mut report = engine::run(repo.path(), &config, &[&Stub], &net, Mode::Plan);
    let plan = plan::build(repo.path(), &mut report, &config, &[&Stub], &[], &net).unwrap();
    (report, plan.skipped.into_iter().map(|s| s.reason).collect())
}

fn registry(name: &str, versions: Value) -> [Value; 2] {
    [
        json!({"method": "GET", "url": format!("https://registry.example/{name}"),
            "status": 200, "body": versions.to_string()}),
        json!({"method": "POST", "url": "https://api.osv.dev/v1/query",
            "body_contains": name, "status": 200, "body": "{}"}),
    ]
}

#[test]
fn transitive_packages_are_judged_from_osv_alone() {
    let clean: Vec<String> = (0..999).map(|n| format!("a{n}")).collect();
    let mut lock = String::from("direct left-pad 1.0.0\n");
    // Neither in the order of the queries nor in that of the answers.
    lock += "transitive minimist 1.2.5\ntransitive chalk 5.6.1\n";
    for name in &clean {
        lock += &format!("transitive {name} 1.0.0\n");
    }
    // The packages are asked for by name: `chalk` ends the first batch.
    let hit = fs::read(fixtures("http/osv/batch-first.json")).unwrap();
    let mut results = vec![json!({}); 999];
    results.push(serde_json::from_slice(&hit).unwrap());
    let batch = "https://api.osv.dev/v1/querybatch";
    let mut first = registry("left-pad", json!({"1.0.0": false})).to_vec();
    first.push(
        json!({"method": "POST", "url": batch, "body_contains": "\"chalk\"",
        "status": 200, "body": json!({"results": results}).to_string()}),
    );
    let fetch = answers_with("http/osv", &first);
    let (report, _) = run_stub(&lock, &fetch);

    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.summary.advisories_only, 1001);
    let chalk = find(&report, "chalk");
    assert_eq!(ruling(&chalk.finding), (Action::Block, "malicious-current"));
    let minimist = find(&report, "minimist");
    let want = (Action::Review, "vulnerable-current");
    assert_eq!(ruling(&minimist.finding), want);
    assert_eq!(minimist.advisories[0].fixed_in, ["0.2.4", "1.2.6"]);
    assert_eq!(minimist.advisories[0].exploited, Some(false));
    for key in [fact::AGE, fact::WITHDRAWN] {
        assert_eq!(minimist.facts[key], Fact::NotAssessed, "{key}");
    }
    assert_eq!(minimist.facts[fact::PINNED], Fact::Bool(false));
    for name in &clean {
        assert_eq!(find(&report, name).finding.action, Action::Allow, "{name}");
    }

    let requests = fetch.requests();
    let count = |start: &str| requests.iter().filter(|r| r.url.starts_with(start)).count();
    assert_eq!(count(batch), 2);
    assert_eq!(count("https://api.osv.dev/v1/vulns/"), 2);
    assert_eq!(count("https://registry.example/"), 1);
}

#[test]
fn a_package_from_elsewhere_is_reviewed_and_named_to_no_source() {
    let fetch = answers_with("http/osv", &[]);
    let (report, _) = run_stub("foreign secret 1.0.0\n", &fetch);
    let secret = find(&report, "secret");
    let want = (Action::Review, "source-not-assessed");
    assert_eq!(ruling(&secret.finding), want);
    assert!(secret.facts.is_empty());
    assert!(fetch.requests().is_empty());
}

/// `check` names a package to no source when the root's files route it elsewhere.
#[test]
fn check_follows_the_settings_of_the_root() {
    let root = tempfile::tempdir().unwrap();
    for (path, content) in [
        (".npmrc", "@acme:registry=https://npm.acme.example/\n"),
        (
            "requirements.txt",
            "acme-line @ git+https://example.com/l\n",
        ),
        (
            "Cargo.toml",
            "[dependencies]\nacme-git = { git = \"https://example.com/g\" }\nacme-path = { path = \"crates/a\" }\n[patch.crates-io]\nacme_internal = { git = \"https://example.com/a\" }\nacme-patch = { path = \"vendor/p\" }\n",
        ),
        (
            "pyproject.toml",
            "[tool.uv.sources]\nPrivate_Thing = { git = \"https://example.com/p\" }\nsibling = { workspace = true }\n",
        ),
    ] {
        fs::write(root.path().join(path), content).unwrap();
    }
    fs::write(
        root.path().join("package.json"),
        r#"{"dependencies": {"gitted": "github:acme/gitted", "aliased": "npm:other@1.0.0",
            "own": "workspace:*", "listed": "^1.0.0"}}"#,
    )
    .unwrap();
    let config = config::load(root.path(), None).unwrap();
    let npm = Npm::default();
    let cases: [(&dyn Ecosystem, &str, bool); 15] = [
        (&npm, "gitted@1.0.0", true),
        (&npm, "aliased@1.0.0", true),
        (&npm, "own@1.0.0", true),
        (&npm, "listed@1.0.0", false),
        (&npm, "@acme/secret@1.0.0", true),
        (&npm, "left-pad@1.0.0", false),
        (&Cargo::default(), "acme_internal@1.0.0", true),
        (&Cargo::default(), "acme_git@1.0.0", true),
        (&Cargo::default(), "acme_path@1.0.0", true),
        (&Cargo::default(), "acme-patch@1.0.0", true),
        (&Cargo::default(), "serde@1.0.0", false),
        (&Pypi, "private-thing==1.0.0", true),
        (&Pypi, "sibling==1.0.0", true),
        (&Pypi, "acme-line==1.0.0", true),
        (&Pypi, "requests==2.32.0", false),
    ];
    for (ecosystem, arg, foreign) in cases {
        let fetch = answers_with("http/osv", &[]);
        let net = Net {
            fetch: &fetch,
            github_api_url: &config.github_api_url,
            now: "2026-12-28T00:00:00Z".parse().unwrap(),
            env: &Env::new(),
        };
        let mut dep = ecosystem.parse_arg(arg).unwrap();
        dep.foreign = engine::foreign_by_settings(&dep, ecosystem, root.path());
        let report = engine::check(dep, &config, ecosystem, &net);
        let rule = &report.dependencies[0].finding.rule;
        assert_eq!(rule == "source-not-assessed", foreign, "{arg}");
        assert_eq!(fetch.requests().is_empty(), foreign, "{arg}");
    }
}

/// A scan does not go through a linked directory, so `check` cannot say what it holds.
#[test]
fn check_does_not_trust_a_linked_settings_directory() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("elsewhere")).unwrap();
    fs::write(
        root.path().join("elsewhere/config.toml"),
        "[source.crates-io]\nreplace-with = \"m\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("elsewhere", root.path().join(".cargo")).unwrap();
    let dep = Cargo::default().parse_arg("acme@1.0.0").unwrap();
    assert!(engine::foreign_by_settings(&dep, &Cargo::default(), root.path()).is_some());
}

/// pip takes the options of the files a `requirements.txt` includes for all it installs.
#[test]
fn check_follows_the_requirements_of_the_root() {
    let requests = Pypi.parse_arg("requests==2.32.0").unwrap();
    for (base, foreign) in [("-i https://example.com/simple\n", true), ("a==1\n", false)] {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("requirements.txt"),
            "-r requirements-base.txt\n",
        )
        .unwrap();
        fs::write(root.path().join("requirements-base.txt"), base).unwrap();
        let found = engine::foreign_by_settings(&requests, &Pypi, root.path());
        assert_eq!(found.is_some(), foreign, "{base}");
    }

    // An included file is read with the settings beside and above it, as a scan reads it.
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("api/deep")).unwrap();
    for (path, content) in [
        ("requirements.txt", "-r api/deep/requirements.txt\n"),
        ("api/deep/requirements.txt", "requests==2.32.0\n"),
        (
            "api/pyproject.toml",
            "[[tool.uv.index]]\nurl = \"https://example.com\"\n",
        ),
    ] {
        fs::write(root.path().join(path), content).unwrap();
    }
    assert!(engine::foreign_by_settings(&requests, &Pypi, root.path()).is_some());
}

/// OSV answers nothing for such a version, which must not read as clean.
#[test]
fn a_transitive_package_without_a_readable_version_is_unknown() {
    let fetch = answers_with("http/osv", &[]);
    let (report, _) = run_stub("transitive none -\ntransitive odd 1.x\n", &fetch);
    for name in ["none", "odd"] {
        let one = find(&report, name);
        let want = (Action::Review, "unknown-vulnerabilities");
        assert_eq!(ruling(&one.finding), want, "{name}");
        for key in [fact::VULNERABILITIES, fact::MALICIOUS, fact::EXPLOITED] {
            assert!(matches!(one.facts[key], Fact::Unknown(_)), "{name} {key}");
        }
    }
    assert_eq!(report.summary.advisories_only, 0);
    assert!(fetch.requests().is_empty());
}

#[test]
fn withdrawn_versions_are_reviewed_and_never_proposed() {
    let versions = json!({"1.0.0": true, "1.1.0": false, "1.2.0": true, "1.3.0-rc.1": false});
    let fetch = answers_with("http/osv", &registry("left-pad", versions));
    let (report, skipped) = run_stub("direct left-pad 1.0.0\n", &fetch);
    let one = find(&report, "left-pad");
    assert_eq!(ruling(&one.finding), (Action::Review, "withdrawn"));
    assert_eq!(one.newest.as_deref(), Some("1.1.0"));
    let proposal = one.proposal.as_ref().unwrap();
    assert_eq!(proposal.version, "1.1.0");
    assert_eq!(proposal.facts[fact::WITHDRAWN], Fact::Bool(false));
    assert!(one.held_back.is_none());
    assert_eq!(skipped, ["taka does not write stub.lock yet"]);

    let config = config::load(&fixtures("config/empty"), None).unwrap();
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-28T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let checked = engine::check(one.dependency.clone(), &config, &Stub, &net);
    let want = [
        (Action::Review, "withdrawn"),
        (Action::Review, "withdrawn-candidate"),
    ];
    assert_eq!(rulings(&checked.dependencies[0]), want);

    // A version the registry no longer lists may have been removed for a reason.
    let (report, _) = run_stub("direct left-pad 0.9.0\n", &fetch);
    let finding = &find(&report, "left-pad").finding;
    assert_eq!(ruling(finding), (Action::Review, "unknown-withdrawn"));
}
