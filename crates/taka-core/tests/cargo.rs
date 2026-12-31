//! Cargo manifests and lock files.

use std::fs;
use std::path::{Path, PathBuf};

use taka_core::cargo::Cargo;
use taka_core::config;
use taka_core::discovery::discover;
use taka_core::ecosystem::{Ecosystem, Env, Net};
use taka_core::engine::{self, Mode};
use taka_core::fetch::FixtureFetch;
use taka_core::model::{Dependency, Signal};
use taka_core::policy::Action;
use taka_core::report::DependencyReport;

const IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// name, version or `?` when unresolved, then what else is notable.
fn shown(dep: &Dependency) -> String {
    let version = dep.reference.version.as_deref().unwrap_or("?");
    let line = dep.location.as_ref().map_or(0, |l| l.line);
    let mut text = format!("{line}: {} {version}", dep.name);
    if dep.foreign.is_some() {
        text += " foreign";
    }
    if dep.transitive {
        text += " transitive";
    }
    text
}

#[test]
fn lockfile_table() {
    let package = |name: &str, source: &str| {
        format!("[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n{source}\n")
    };
    for version in [3, 4] {
        let lock = [
            format!("version = {version}\n"),
            // A workspace member is not a dependency; what it names is direct.
            package("app", "dependencies = [\"a 1.0.0\", \"g\"]"),
            package("a", &format!("source = \"{IO}\"\nchecksum = \"c0\"")),
            package("b", "source = \"sparse+https://index.crates.io/\""),
            package("g", "source = \"git+https://example.com/g#abc\""),
            package("m", "source = \"registry+https://mirror.example/index\""),
        ]
        .concat();
        let found = Cargo.extract(Path::new("Cargo.lock"), &lock).unwrap();
        let all: Vec<_> = found.iter().map(shown).collect();
        let want = [
            "7: a 1.0.0",
            "12: b 1.0.0 transitive",
            "16: g 1.0.0 foreign",
            "20: m 1.0.0 foreign transitive",
        ];
        assert_eq!(all, want);
        assert_eq!(found[0].reference.pin.as_deref(), Some("c0"));
    }
    for unread in [
        "version = 5\n",
        "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n",
    ] {
        let error = Cargo.extract(Path::new("Cargo.lock"), unread);
        assert!(error.unwrap_err().ends_with("is not read"), "{unread}");
    }
}

#[test]
fn manifest_table() {
    let manifest = r#"[dependencies]
exact = "=1.2.3"
range = "1.2"
renamed = { package = "real", version = "1" }
local = { path = "../local", version = "1" }
outside = { path = "../../elsewhere" }
inherited = { workspace = true }
git = { git = "https://example.com/g" }
private = { version = "=1.0.0", registry = "corp" }

[dev-dependencies]
dev = "1"

[build-dependencies.build]
version = "=2.0.0"

[target.'cfg(unix)'.dependencies]
unix = "1"

[workspace.dependencies]
shared = "=3.0.0"
"#;
    let found = Cargo
        .extract(Path::new("app/Cargo.toml"), manifest)
        .unwrap();
    let mut all: Vec<_> = found.iter().map(shown).collect();
    all.sort();
    let mut want = [
        "2: exact 1.2.3",
        "3: range ?",
        "4: real ?",
        "6: outside ? foreign",
        "8: git ? foreign",
        "9: private 1.0.0 foreign",
        "12: dev ?",
        "14: build 2.0.0",
        "18: unix ?",
        "21: shared 3.0.0",
    ];
    want.sort();
    assert_eq!(all, want);
}

#[test]
fn manifests_and_lock_files_are_paired() {
    let repo = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &str| {
        let path = repo.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let member =
        |name: &str, deps: &str| format!("[package]\nname = \"{name}\"\n[dependencies]\n{deps}");
    // Patched to paths outside the root: one declared, one only locked, and what that one
    // takes from a path no manifest here names.
    write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"a\", \"b\"]\n[patch.crates-io]\n\
         acme-path = { path = \"../acme-path\" }\nacme-deep = { path = \"../acme-deep\" }\n",
    );
    write(
        "a/Cargo.toml",
        &member("a", "two = \"1\"\nadded = \"1\"\nacme-path = \"=1.0.0\"\n"),
    );
    // Patched or replaced by git, without a lock file.
    let git = "{ git = \"https://corp.example/acme\" }";
    write(
        "lone/Cargo.toml",
        &format!(
            "{}[patch.crates-io]\nalias = {{ package = \"acme-internal\", git = \"https://corp.example/a\" }}\n\
             [replace]\n\"acme-old:1.0.0\" = {git}\n",
            member(
                "lone",
                "acme-internal = \"=1.0.0\"\nacme-old = \"=1.0.0\"\n"
            ),
        ),
    );
    write(
        "cfg/.cargo/config.toml",
        &format!("[patch.crates-io]\nacme-config = {git}\n"),
    );
    write(
        "cfg/Cargo.toml",
        &member("cfg", "acme-config = \"=1.0.0\"\n"),
    );
    write("b/Cargo.toml", &member("b", "two = \"2\"\n"));
    let two =
        |v: &str| format!("[[package]]\nname = \"two\"\nversion = \"{v}\"\nsource = \"{IO}\"\n");
    let lock = format!(
        "version = 4\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\"two 1.0.0\", \"acme-path\"]\n\
         [[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\"two 2.0.0\"]\n{}{}",
        two("1.0.0"),
        two("2.0.0"),
    ) + "[[package]]\nname = \"acme-path\"\nversion = \"1.0.0\"\ndependencies = [\"acme-deep\"]\n\
         [[package]]\nname = \"acme-deep\"\nversion = \"0.1.0\"\ndependencies = [\"acme-far\"]\n\
         [[package]]\nname = \"acme-far\"\nversion = \"0.1.0\"\n";
    write("Cargo.lock", &lock);
    // Not a member: the lock file above says nothing about it.
    write(
        "tools/Cargo.toml",
        &member("tool", "exact = \"=1.0.0\"\nrange = \"1\"\n"),
    );
    // Its own workspace, under the name of a member above: that lock file says nothing about it.
    write(
        "nested/Cargo.toml",
        &format!("[workspace]\n{}", member("a", "two = \"1\"\n")),
    );
    // A replaced crates.io: no name under it may be sent there.
    write(
        "corp/.cargo/config.toml",
        "[source.crates-io]\nreplace-with = \"mirror\"\n",
    );
    write("corp/Cargo.toml", &member("corp", "secret = \"=1.0.0\"\n"));

    // A configuration above a lock file patches what that file locks.
    write(
        "up/.cargo/config.toml",
        "[patch.crates-io]\nacme-up = { path = \"../../acme-up\" }\n",
    );
    // `moved` asks for more than the lock file has.
    write(
        "up/app/Cargo.toml",
        &member("app", "foo = \"1\"\nmoved = \"0.4\"\n"),
    );
    write(
        "up/app/Cargo.lock",
        &format!(
            "version = 4\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"foo\", \"moved\"]\n\
             [[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"{IO}\"\ndependencies = [\"acme-up\"]\n\
             [[package]]\nname = \"acme-up\"\nversion = \"0.1.0\"\n\
             [[package]]\nname = \"moved\"\nversion = \"0.3.0\"\nsource = \"{IO}\"\n"
        ),
    );

    // A `paths` override builds a local checkout under the registry's identity.
    write("over/.cargo/config.toml", "paths = [\"../../acme-over\"]\n");
    // Settings taka does not see in full, by inclusion or unreadable, may override too.
    for (dir, settings) in [("inc", "include = [\"more.toml\"]\n"), ("bad", "=\n")] {
        write(&format!("{dir}/.cargo/config.toml"), settings);
        write(&format!("{dir}/Cargo.toml"), &member(dir, ""));
        write(
            &format!("{dir}/Cargo.lock"),
            &format!(
                "version = 4\n[[package]]\nname = \"{dir}\"\nversion = \"0.1.0\"\n\
                 [[package]]\nname = \"acme-{dir}\"\nversion = \"1.0.0\"\nsource = \"{IO}\"\n"
            ),
        );
    }
    write("over/Cargo.toml", &member("over", "bar = \"1\"\n"));
    write(
        "over/Cargo.lock",
        &format!(
            "version = 4\n[[package]]\nname = \"over\"\nversion = \"0.1.0\"\ndependencies = [\"bar\"]\n\
             [[package]]\nname = \"bar\"\nversion = \"1.0.0\"\nsource = \"{IO}\"\n"
        ),
    );

    let config = config::load(repo.path(), None).unwrap();
    let found = discover(repo.path(), &config, &[&Cargo]);
    // Only the unreadable configuration.
    assert_eq!(found.errors.len(), 1, "{:?}", found.errors);
    let all: Vec<_> = found
        .dependencies
        .iter()
        .map(|d| {
            let path = d.location.as_ref().unwrap().path.display();
            format!("{path}:{}", shown(d))
        })
        .collect();
    let want = [
        "Cargo.lock:23: acme-deep 0.1.0 foreign transitive",
        "Cargo.lock:27: acme-far 0.1.0 foreign transitive",
        "a/Cargo.toml:4: two 1.0.0",
        "a/Cargo.toml:5: added ?",
        "a/Cargo.toml:6: acme-path 1.0.0 foreign",
        "b/Cargo.toml:4: two 2.0.0",
        "bad/Cargo.lock:6: acme-bad 1.0.0 foreign transitive",
        "cfg/Cargo.toml:4: acme-config 1.0.0 foreign",
        "corp/Cargo.toml:4: secret 1.0.0 foreign",
        "inc/Cargo.lock:6: acme-inc 1.0.0 foreign transitive",
        "lone/Cargo.toml:4: acme-internal 1.0.0 foreign",
        "lone/Cargo.toml:5: acme-old 1.0.0 foreign",
        "nested/Cargo.toml:5: two ?",
        "over/Cargo.toml:4: bar 1.0.0 foreign",
        "tools/Cargo.toml:4: exact 1.0.0",
        "tools/Cargo.toml:5: range ?",
        "up/app/Cargo.lock:12: acme-up 0.1.0 foreign transitive",
        "up/app/Cargo.lock:15: moved 0.3.0",
        "up/app/Cargo.toml:4: foo 1.0.0",
        "up/app/Cargo.toml:5: moved ?",
    ];
    assert_eq!(all, want);

    // The answers are another project's: only what is asked matters.
    let fetch = FixtureFetch::new(&fixtures("http/cargo"));
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    engine::run(repo.path(), &config, &[&Cargo], &net, Mode::Plan);
    assert_not_sent(&fetch, "acme");
    assert_not_sent(&fetch, "secret");
}

fn assert_not_sent(fetch: &FixtureFetch, name: &str) {
    let sent = fetch.requests();
    assert!(!sent.is_empty());
    assert!(sent.iter().all(|r| {
        let body = String::from_utf8_lossy(r.body.as_deref().unwrap_or_default());
        !r.url.contains(name) && !body.contains(name)
    }));
}

#[test]
fn workspace_scan() {
    let fetch = FixtureFetch::new(&fixtures("http/cargo"));
    let root = fixtures("repos/cargo-workspace");
    let config = config::load(&root, None).unwrap();
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let report = engine::run(&root, &config, &[&Cargo], &net, Mode::Plan);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let find = |name: &str| -> &DependencyReport {
        let found = report
            .dependencies
            .iter()
            .find(|d| d.dependency.name == name);
        found.unwrap_or_else(|| panic!("{name} is not in the report"))
    };
    assert_eq!(report.dependencies.len(), 3);

    let time = find("time");
    assert_eq!(shown(&time.dependency), "6: time 0.3.47");
    assert_eq!(time.finding.action, Action::Allow, "{:?}", time.finding);
    assert!(matches!(time.release_date, Signal::Value(_)));
    // 0.3.50 is yanked.
    assert_eq!(time.newest.as_deref(), Some("0.3.49"));
    assert_eq!(time.proposal.as_ref().unwrap().version, "0.3.49");

    let smallvec = find("smallvec");
    assert!(smallvec.dependency.transitive);
    assert!(
        smallvec
            .advisories
            .iter()
            .any(|a| a.id == "RUSTSEC-2021-0003")
    );
    assert_ne!(smallvec.finding.action, Action::Allow);

    let git = find("secret-tool");
    assert_eq!(git.finding.rule, "source-not-assessed");
    assert_not_sent(&fetch, "secret-tool");
}

#[test]
fn nothing_is_looked_up_under_a_refused_lockfile() {
    let fetch = FixtureFetch::new(&fixtures("http/cargo"));
    for lock in ["version = 5\n", "not toml"] {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("sub")).unwrap();
        fs::write(root.path().join("Cargo.lock"), lock).unwrap();
        for path in ["Cargo.toml", "sub/Cargo.toml"] {
            fs::write(
                root.path().join(path),
                "[dependencies]\ntime = \"=0.3.47\"\n",
            )
            .unwrap();
        }
        let config = config::load(root.path(), None).unwrap();
        let env = Env::new();
        let net = Net {
            fetch: &fetch,
            github_api_url: &config.github_api_url,
            now: "2026-12-31T00:00:00Z".parse().unwrap(),
            env: &env,
        };
        let report = engine::run(root.path(), &config, &[&Cargo], &net, Mode::Plan);
        assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
        assert_eq!(report.dependencies.len(), 2);
        for one in &report.dependencies {
            let dep = &one.dependency;
            assert!(dep.reference.unresolved && dep.reference.version.is_none());
            assert_eq!(dep.unresolved_reason.as_deref(), Some("lockfile not read"));
        }
        assert!(fetch.requests().is_empty());
    }
}
