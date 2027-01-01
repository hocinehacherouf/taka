//! The binary, over the recorded answers of `taka-core`: no network, no real cache.
// A release build has no test hooks: it would go to the network.
#![cfg(debug_assertions)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{Value, json};

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../taka-core/tests/fixtures")
        .join(name)
}

fn mixed() -> String {
    fixtures("repos/mixed").display().to_string()
}

/// `taka` with an empty environment but the test hooks and a temporary home.
// The ban on spawning is for the tool itself, not for its tests.
#[allow(clippy::disallowed_methods)]
fn taka(args: &[&str], http: &Path, env: &[(&str, &str)]) -> Output {
    let home = tempfile::tempdir().unwrap();
    std::process::Command::new(env!("CARGO_BIN_EXE_taka"))
        .args(args)
        .env_clear()
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path())
        .env("TAKA_TEST_FIXTURES", http)
        .env("TAKA_TEST_NOW", "2026-12-28T00:00:00Z")
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

fn run(args: &[&str]) -> Output {
    taka(args, &fixtures("http/mixed"), &[])
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("not killed")
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("UTF-8")
}

/// A temporary directory holding one file.
fn repo(name: &str, content: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(name), content).unwrap();
    dir
}

fn path(dir: &tempfile::TempDir) -> &str {
    dir.path().to_str().unwrap()
}

#[test]
fn version_flag_prints_name_and_version() {
    let output = run(&["--version"]);
    assert_eq!(code(&output), 0);
    assert_eq!(text(&output.stdout).trim(), "taka 0.1.0");
}

#[test]
fn plan_json_is_valid_and_versioned() {
    let output = run(&["plan", &mixed(), "--format", "json"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["command"], "plan");
    assert_eq!(code(&output), 0);
}

#[test]
fn exit_codes() {
    let allowed = repo("Dockerfile", "FROM nginx:1.26\n");
    let timeout = repo(
        "index.json",
        r#"[{"method":"GET","url":"https://registry-1.docker.io/v2/library/nginx/tags/list?n=1000","error":"timeout"}]"#,
    );
    // Its one newer version needs a newer Rust than the project declares.
    let index = ["1.0.0", "1.0.2"].map(|version| {
        let rust = (version == "1.0.2").then_some("1.80");
        json!({"name": "p", "vers": version, "cksum": "b".repeat(64), "deps": [],
            "pubtime": "2026-12-01T00:00:00Z", "rust_version": rust})
        .to_string()
    });
    let crate_p = json!([
        {"method": "GET", "url": "https://index.crates.io/1/p", "status": 200,
            "body": index.join("\n")},
        {"method": "POST", "url": "https://api.osv.dev/v1/query", "status": 200, "body": "{}"},
    ]);
    let old_rust = repo("index.json", &crate_p.to_string());
    let app = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nrust-version = \"1.70\"\n\n\
               [dependencies]\np = \"1\"\n";
    fs::write(old_rust.path().join("Cargo.toml"), app).unwrap();
    let lock = format!(
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"p\",\n]\n\n[[package]]\nname = \"p\"\nversion = \"1.0.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
        "b".repeat(64)
    );
    fs::write(old_rust.path().join("Cargo.lock"), lock).unwrap();
    let mixed = mixed();
    let http = fixtures("http/mixed");
    let cases: [(&[&str], &Path, i32); 5] = [
        (&["plan", &mixed, "--exit-code"], &http, 3),
        (&["plan", path(&allowed), "--exit-code"], &http, 2),
        (&["scan", &mixed], &http, 0),
        (&["scan", path(&allowed)], timeout.path(), 1),
        // A mistyped flag must not read as "updates available".
        (&["plan", "--exit-cod"], &http, 1),
    ];
    for (args, http, want) in cases {
        let output = taka(args, http, &[]);
        assert_eq!(code(&output), want, "{args:?}: {}", text(&output.stderr));
    }
    let output = taka(
        &["plan", path(&old_rust), "--exit-code"],
        old_rust.path(),
        &[],
    );
    let stdout = text(&output.stdout);
    assert_eq!(code(&output), 2, "{stdout}{}", text(&output.stderr));
    let shown = "  newer Rust  1.0.2  ALLOW  default-candidate (balanced)\n            \
                 needs Rust 1.80, more than the 1.70 a manifest declares\n";
    assert!(stdout.contains(shown), "{stdout}");
}

#[test]
fn check_exit_codes_and_last_line() {
    // The end-of-life source fails, and no rule reads that gap: still not a go-ahead.
    let eol_down = repo(
        "index.json",
        r#"[
        {"method":"GET","url":"https://registry-1.docker.io/v2/library/nginx/tags/list?n=1000","status":200,"body":"{\"tags\":[\"1.27\"]}"},
        {"method":"GET","url":"https://hub.docker.com/v2/namespaces/library/repositories/nginx/tags/1.27","status":200,"body":"{\"tag_last_pushed\":\"2026-11-18T00:00:00Z\"}"},
        {"method":"GET","url":"https://endoflife.date/api/nginx.json","error":"timeout"}]"#,
    );
    let http = fixtures("http/mixed");
    let digest = |c: &str| format!("nginx:1.27@sha256:{}", c.repeat(64));
    let (own_digest, other_digest) = (digest("c"), digest("f"));
    let cases: [(&[&str], &Path, i32, &str); 9] = [
        (
            &["github-actions", "tj-actions/changed-files@v45.0.0"],
            &http,
            3,
            "Do not download: exploited-current (balanced)",
        ),
        (
            &["github-actions", "tj-actions/changed-files@v46.0.1"],
            &http,
            3,
            "Do not download: cooldown (balanced)",
        ),
        (
            &["github-actions", "actions/checkout@v4.2.2"],
            &http,
            0,
            "OK to download",
        ),
        (
            &["docker", "nginx:1.27"],
            eol_down.path(),
            1,
            "Do not download: the check is incomplete",
        ),
        (
            &["docker", &own_digest],
            &http,
            0,
            "OK to download (not assessed: eol, exploited, malicious, vulnerabilities)",
        ),
        // Docker pulls the digest, whose age the tag beside it does not tell.
        (
            &["docker", &other_digest],
            &http,
            3,
            "Do not download: age-unknown (balanced)",
        ),
        (&["docker", "${X}"], &http, 1, ""),
        // Offline with nothing cached: a missing answer fails no `scan`, but is no go-ahead.
        (
            &["docker", "nginx:1.27", "--offline"],
            &http,
            1,
            "Do not download: the check is incomplete",
        ),
        // An image named as an action is not an action.
        (&["github-actions", "docker://nginx:1.27"], &http, 1, ""),
    ];
    for (args, http, want, last) in cases {
        let output = taka(&[&["check"], args].concat(), http, &[]);
        let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
        assert_eq!(code(&output), want, "{args:?}: {stdout}{stderr}");
        assert_eq!(stdout.lines().last().unwrap_or_default(), last, "{stdout}");
        if last.is_empty() {
            assert!(stderr.contains("expected"), "{stderr}");
        }
    }
}

#[test]
fn terminal_report_shows_rule_and_origin() {
    let output = run(&["plan", &mixed()]);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("exploited-current (balanced)"), "{stdout}");
    assert!(stdout.contains("Not assessed"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'), "{stdout}");
}

/// A version that is still exploited is never proposed, be it newer or the current one.
#[test]
fn plan_never_proposes_an_exploited_version() {
    let http = fixtures("http");
    let index = fs::read_to_string(http.join("mixed/index.json")).unwrap();
    let index = index.replace("\"../", &format!("\"{}/", http.display()));
    let held_back = "  held back  v45.0.1 (patch, known vulnerabilities: 1)  \
                     BLOCK  exploited-candidate (balanced)";
    // In place of the fix: another affected version, then no newer version at all.
    for (instead, want) in [("v45.0.1", Some(held_back)), ("none", None)] {
        let answers = repo("index.json", &index.replace("v46.0.1", instead));
        let output = taka(&["plan", &mixed()], answers.path(), &[]);
        let stdout = text(&output.stdout);
        let (_, action) = stdout.split_once("tj-actions/changed-files  ").unwrap();
        let action = action.split("\n\n").next().unwrap();
        let shown = |label| action.lines().find(|l| l.starts_with(label));
        assert_eq!(shown("  proposal"), None, "{action}");
        assert_eq!(shown("  held back"), want, "{action}");
    }
}

#[test]
fn config_validate_reports_file_and_line() {
    let dir = repo(".taka.yaml", "nope: 1\n");
    let output = run(&["config", "validate", path(&dir)]);
    assert_eq!(code(&output), 1);
    let stderr = text(&output.stderr);
    assert!(stderr.starts_with(".taka.yaml:1:"), "{stderr}");
}

#[test]
fn config_show_names_origins() {
    let output = run(&["config", "show", &mixed()]);
    assert!(text(&output.stdout).contains("# from: balanced"));
    // What is shown is a configuration that loads as it is.
    let dir = repo(".taka.yaml", text(&output.stdout));
    let again = run(&["config", "validate", path(&dir)]);
    assert_eq!(code(&again), 0, "{}", text(&again.stderr));
}

#[test]
fn committed_schema_is_current() {
    let output = run(&["config", "schema"]);
    let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/config.schema.json");
    assert_eq!(text(&output.stdout), fs::read_to_string(committed).unwrap());
}

#[test]
fn log_file_has_no_token() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let output = taka(
        &["plan", &mixed(), "-vv", "--log-file", log.to_str().unwrap()],
        &fixtures("http/mixed"),
        &[("GITHUB_TOKEN", "s3cr3t-token")],
    );
    let logged = fs::read_to_string(&log).unwrap();
    assert!(logged.contains("https://api.github.com/"), "{logged}");
    for text in [&logged, text(&output.stdout), text(&output.stderr)] {
        assert!(!text.contains("s3cr3t-token"), "{text}");
    }
}

/// Every file under `dir`, with its content.
fn files(dir: &Path, found: &mut BTreeMap<PathBuf, Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else {
            found.insert(path.clone(), fs::read(path).unwrap());
        }
    }
}

fn copy(from: &Path, to: &Path) {
    let mut found = BTreeMap::new();
    files(from, &mut found);
    for (path, content) in found {
        let target = to.join(path.strip_prefix(from).unwrap());
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target, content).unwrap();
    }
}

#[test]
fn plan_changes_no_file() {
    let dir = tempfile::tempdir().unwrap();
    copy(&fixtures("repos/mixed"), dir.path());
    let before = tree(dir.path());
    assert_eq!(code(&run(&["plan", path(&dir)])), 0);
    assert_eq!(tree(dir.path()), before);
}

fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    files(dir, &mut found);
    found
}

/// A copy of `mixed` and, outside it, the plan of its updates.
fn planned() -> (tempfile::TempDir, tempfile::TempDir, String, Output) {
    let dir = tempfile::tempdir().unwrap();
    copy(&fixtures("repos/mixed"), dir.path());
    let out = tempfile::tempdir().unwrap();
    let plan = format!("{}/plan.json", path(&out));
    let args = ["plan", path(&dir), "--out", &plan, "--format", "json"];
    let output = run(&args);
    assert_eq!(code(&output), 0, "{}", text(&output.stderr));
    (dir, out, plan, output)
}

#[test]
fn plan_out_then_apply_updates_the_files() {
    let (dir, _out, plan, output) = planned();
    let nginx = "\n  Dockerfile:1                  docker.io/library/nginx 1.26 -> 1.27\n";
    let shown = run(&["plan", path(&dir)]);
    assert!(
        text(&shown.stdout).contains(nginx),
        "{}",
        text(&shown.stdout)
    );
    assert_eq!(fs::read(&plan).unwrap(), output.stdout);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let edits = report["plan"]["edits"].as_array().unwrap();
    let before = tree(dir.path());

    let applied = run(&["apply", &plan, path(&dir)]);
    let stdout = text(&applied.stdout);
    assert_eq!(code(&applied), 0, "{stdout}{}", text(&applied.stderr));
    assert!(stdout.starts_with("Applied "), "{stdout}");
    assert!(stdout.contains(nginx), "{stdout}");

    let after = tree(dir.path());
    let changed: Vec<_> = after
        .keys()
        .filter(|k| before.get(*k) != after.get(*k))
        .collect();
    let listed = report["plan"]["files"].as_array().unwrap();
    let listed: Vec<_> = listed
        .iter()
        .map(|file| dir.path().join(file["path"].as_str().unwrap()))
        .collect();
    assert!(!edits.is_empty());
    assert_eq!(changed, listed.iter().collect::<Vec<_>>());
    for edit in edits {
        let content = &after[&dir.path().join(edit["path"].as_str().unwrap())];
        let line = edit["line"].as_u64().unwrap() as usize - 1;
        assert_eq!(text(content).lines().nth(line), edit["after"].as_str());
    }
}

#[test]
fn apply_refuses_a_stale_plan() {
    let (dir, _out, plan, output) = planned();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let stale = dir
        .path()
        .join(report["plan"]["files"][0]["path"].as_str().unwrap());
    fs::write(&stale, fs::read_to_string(&stale).unwrap() + "\n").unwrap();
    let before = tree(dir.path());

    let refused = run(&["apply", &plan, path(&dir)]);
    let stdout = text(&refused.stdout);
    assert_eq!(code(&refused), 1, "{stdout}");
    assert!(
        stdout.contains("changed since the plan was made"),
        "{stdout}"
    );
    assert!(stdout.contains("Nothing was written."), "{stdout}");

    let refused = run(&["apply", &plan, path(&dir), "--format", "json"]);
    let applied: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(code(&refused), 1);
    assert_eq!(applied["errors"][0]["scope"], "plan");
    assert_eq!(applied["applied"], Value::Array(Vec::new()));
    assert_eq!(tree(dir.path()), before);
}

#[test]
fn package_managers_are_scanned_and_checked() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["cargo-workspace", "npm-locked", "uv-app"] {
        copy(&fixtures("repos").join(name), &dir.path().join(name));
    }
    let output = run(&["scan", path(&dir), "--offline", "--format", "json"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let found = report["dependencies"].as_array().unwrap();
    for ecosystem in ["cargo", "npm", "pypi"] {
        assert!(
            found
                .iter()
                .any(|d| d["dependency"]["ecosystem"] == ecosystem),
            "{ecosystem}: {report}"
        );
    }
    let refused = run(&["check", "cargo", "serde"]);
    assert_eq!(code(&refused), 1);
    let stderr = text(&refused.stderr);
    assert!(stderr.contains("expected a crate"), "{stderr}");
}
