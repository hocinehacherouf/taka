//! Cargo manifests and lock files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use taka_core::cargo::Cargo;
use taka_core::config;
use taka_core::discovery::discover;
use taka_core::ecosystem::{
    Ecosystem, EntryChange, Env, LockChange, MayEnter, Net, RequirementChange,
};
use taka_core::engine::{self, Mode};
use taka_core::fetch::FixtureFetch;
use taka_core::model::{Declared, Dependency, EcosystemId, Fact, Facts, LockEntry, Signal, fact};
use taka_core::plan::{self, Plan, PlannedFile};
use taka_core::policy::{Action, Verdict};
use taka_core::report::{DependencyReport, Proposal, Report, ReportError, SCHEMA_VERSION, Summary};
use taka_core::version::UpdateType;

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
        let found = Cargo::default()
            .extract(Path::new("Cargo.lock"), &lock)
            .unwrap();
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
        let error = Cargo::default().extract(Path::new("Cargo.lock"), unread);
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
    let found = Cargo::default()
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
    let found = discover(repo.path(), &config, &[&Cargo::default()]);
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
    engine::run(repo.path(), &config, &[&Cargo::default()], &net, Mode::Plan);
    assert_not_sent(&fetch, "acme");
    assert_not_sent(&fetch, "secret");
}

/// The dependency `name` at `version`, as the lock file alone reads.
fn locked(lock: &str, name: &str, version: &str) -> Dependency {
    let found = Cargo::default()
        .extract(Path::new("Cargo.lock"), lock)
        .unwrap();
    let mut found = found.into_iter();
    let dep = |d: &Dependency| d.name == name && d.reference.version.as_deref() == Some(version);
    found.find(dep).unwrap()
}

/// An entry that moves or enters in a golden case, with the checksum cargo wrote.
fn golden_entry(case: &str, name: &str, from: Option<&str>, version: &str) -> EntryChange {
    let after = fs::read_to_string(fixtures("relock").join(case).join("after.lock")).unwrap();
    EntryChange {
        name: name.into(),
        from: from.map(Into::into),
        version: version.into(),
        checksum: locked(&after, name, version).reference.pin,
        ..EntryChange::default()
    }
}

/// What `relocks` finds for a golden case whose update adds or drops edges.
fn golden_change(case: &str) -> LockChange {
    let names = |all: &[&str]| all.iter().map(|&one| one.to_string()).collect();
    match case {
        "dropped-edge" => LockChange {
            dropped: names(&["tracing 0.1.45"]),
            removed: names(&["tracing 0.1.45", "tracing-core 0.1.37"]),
            ..LockChange::default()
        },
        "added-edge" => LockChange {
            added: names(&["rustversion 1.0.23"]),
            ..LockChange::default()
        },
        "moved-and-added" => LockChange {
            added: names(&["serde_core 1.0.228"]),
            dropped: names(&["serde_derive 1.0.228"]),
            entries: vec![
                EntryChange {
                    added: names(&["serde_derive 1.0.228"]),
                    ..golden_entry(case, "serde_core", None, "1.0.228")
                },
                golden_entry(case, "serde_derive", Some("1.0.219"), "1.0.228"),
            ],
            ..LockChange::default()
        },
        "added-package" => LockChange {
            added: names(&["rustversion 1.0.23"]),
            entries: vec![golden_entry(case, "rustversion", None, "1.0.23")],
            ..LockChange::default()
        },
        "requirement-kept" => LockChange {
            kept: true,
            ..LockChange::default()
        },
        _ => LockChange::default(),
    }
}

#[test]
fn relock_writes_what_cargo_writes() {
    for case in [
        "plain",
        "two-versions",
        "changed-requirement",
        "dropped-edge",
        "added-edge",
        "moved-and-added",
        "added-package",
        // Git packages and a `[patch]`, with `itoa` locked from crates.io and from git. Made by
        // cargo 1.100.1: `generate-lockfile`, `update -p proc-macro2 --precise 1.0.113`,
        // `update -p quote --precise 1.0.33` (before), `update -p quote@1.0.33 --precise 1.0.34`
        // (after), then `update --workspace --locked` and `metadata --locked`.
        "patched",
        // A manifest changed with the lock file, made by cargo 1.100.1: `generate-lockfile`
        // (before), the manifests of `after/`, `update --workspace`, then the precise update
        // (after): `update -p bitflags@2 --precise 2.9.1`, where `redox_syscall` keeps 1.3.2,
        // or `update -p itoa --precise 1.0.15`. Then `update --workspace --locked` and
        // `metadata --locked`.
        "requirement-kept",
        "requirement-inherited",
        // A crate no manifest names, made by cargo 1.100.1 from `tokio-util = "=0.7.11"` with
        // `codec`: `generate-lockfile`, `update -p bytes --precise 1.11.0` (before),
        // `update -p bytes@1.11.0 --precise 1.11.1` (after), then `update --workspace --locked`
        // and `metadata --locked`.
        "transitive",
    ] {
        let dir = fixtures("relock").join(case);
        let read = |path: &str| fs::read_to_string(dir.join(path)).unwrap();
        let (lock, after) = (read("before/Cargo.lock"), read("after.lock"));
        let update = read("case.txt");
        let [name, a, b] = update.split_whitespace().collect::<Vec<_>>()[..] else {
            panic!("{case}: case.txt is not `P A B`");
        };
        let checksum = locked(&after, name, b).reference.pin;
        let change = golden_change(case);
        let dep = locked(&lock, name, a);
        let new = Cargo::default().relock(&dep, &lock, b, checksum.as_deref(), &change);
        assert_eq!(new.unwrap(), after, "{case}");
    }
}

/// Cargo's spelling of a lock file, from its packages: each block after one blank line.
fn lock_file(packages: &[String]) -> String {
    format!("version = 4\n{}", packages.concat())
}

#[test]
fn relock_refuses() {
    let plain = fs::read_to_string(fixtures("relock/plain/before/Cargo.lock")).unwrap();
    let pin = "f".repeat(64);
    let package = |version: &str| {
        format!(
            "\n[[package]]\nname = \"p\"\nversion = \"{version}\"\nsource = \"{IO}\"\n\
             checksum = \"{pin}\"\n"
        )
    };
    // `p` locked at each of `versions`, in that order, and the root naming them as `named`.
    let two = |versions: [&str; 2], named: &str| {
        let app = format!(
            "\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n{named}]\n"
        );
        lock_file(&[app, package(versions[0]), package(versions[1])])
    };
    let relock = |lock: &str, name: &str, a: &str, b: &str, pin: Option<&str>| {
        Cargo::default().relock(&locked(lock, name, a), lock, b, pin, &LockChange::default())
    };
    let itoa = |lock: &str, b: &str| relock(lock, "itoa", "1.0.14", b, Some(&pin));
    let refused = |result: Result<String, String>, why: &str| {
        let error = result.expect_err(why);
        assert!(error.contains(why), "{error}, not {why}");
    };

    let mirror = plain.replace(IO, "registry+https://mirror.example/index");
    refused(itoa(&mirror, "1.0.15"), "not from crates.io");
    for not_newer in ["1.0.13", "1.0.14"] {
        refused(itoa(&plain, not_newer), "is not newer than");
    }
    for bad in [None, Some("F".repeat(64)), Some("f".repeat(63))] {
        let result = relock(&plain, "itoa", "1.0.14", "1.0.15", bad.as_deref());
        refused(result, "checksum");
    }

    // Another `p` in the range of the new version: itself, or one a major, minor or patch
    // away that cargo takes for the same.
    for [a, other, b] in [
        ["1.0.0", "1.0.1", "1.0.1"],
        ["1.0.0", "2.1.0", "2.0.0"],
        ["0.1.0", "0.2.1", "0.2.0"],
    ] {
        let lock = two([a, other], &format!(" \"p {a}\",\n \"p {other}\",\n"));
        refused(relock(&lock, "p", a, b, Some(&pin)), "is also locked");
    }
    // Entries are ordered as versions, the names in a list as text.
    let lock = two(["2.0.0", "9.0.0"], " \"p 2.0.0\",\n \"p 9.0.0\",\n");
    let moved = two(["2.0.0", "10.0.0"], " \"p 10.0.0\",\n \"p 2.0.0\",\n");
    assert_eq!(relock(&lock, "p", "9.0.0", "10.0.0", Some(&pin)), Ok(moved));

    let checksum = "checksum = \"d75a";
    let other_spellings = [
        ("version = \"1.0.14\"", "version = '1.0.14'"),
        (checksum, "checksum=\"d75a"),
        (" \"itoa\",\n", " \"itoa 1.0.14\", \n"),
    ]
    .map(|(cargo, other)| {
        assert!(plain.contains(cargo), "{cargo}");
        plain.replace(cargo, other)
    });
    let metadata = format!("{plain}\n[metadata]\n");
    let unended = plain.trim_end().to_string();
    for lock in other_spellings.into_iter().chain([metadata, unended]) {
        refused(itoa(&lock, "1.0.15"), "as cargo did");
    }

    // What `q`, from git, needs stays as it is: taka does not have its manifest.
    let app = |p: &str| block("app", "0.1.0", "", &[p, "q"]);
    let q = |needs: &str| {
        let source = "git+https://example.com/q#abc";
        format!("\n[[package]]\nname = \"q\"\nversion = \"1.0.0\"\nsource = \"{source}\"\n{needs}")
    };
    let needed = "dependencies = [\n \"p\",\n]\n";
    let lock = lock_file(&[app("p"), package("1.0.0"), q(needed)]);
    let why = "may be needed by a package not from crates.io";
    refused(relock(&lock, "p", "1.0.0", "1.0.1", Some(&pin)), why);
    let lock = lock_file(&[app("p"), package("1.0.0"), q("")]);
    let moved = lock.replace(
        "version = \"1.0.0\"\nsource = \"reg",
        "version = \"1.0.1\"\nsource = \"reg",
    );
    assert_eq!(relock(&lock, "p", "1.0.0", "1.0.1", Some(&pin)), Ok(moved));
    // Nor may it go: here `p` alone takes it, and the change drops that.
    let lock = lock_file(&[
        block("app", "0.1.0", "", &["p"]),
        package("1.0.0") + "dependencies = [\n \"q\",\n]\n",
        q(""),
    ]);
    let dropped = LockChange {
        dropped: vec!["q 1.0.0".into()],
        removed: vec!["q 1.0.0".into()],
        ..LockChange::default()
    };
    let dep = locked(&lock, "p", "1.0.0");
    let result = Cargo::default().relock(&dep, &lock, "1.0.1", Some(&pin), &dropped);
    refused(result, why);
    // Nor move, even by a plan that says so of an entry that is not `p`.
    let r = block("r", "1.0.0", "a", &[]);
    let needed = "dependencies = [\n \"r\",\n]\n";
    let lock = lock_file(&[
        block("app", "0.1.0", "", &["p", "q"]),
        package("1.0.0"),
        q(needed),
        r,
    ]);
    let forged = LockChange {
        entries: vec![EntryChange {
            name: "r".into(),
            from: Some("1.0.0".into()),
            version: "1.0.1".into(),
            checksum: Some(pin.clone()),
            ..EntryChange::default()
        }],
        ..LockChange::default()
    };
    let dep = locked(&lock, "p", "1.0.0");
    let result = Cargo::default().relock(&dep, &lock, "1.0.1", Some(&pin), &forged);
    refused(result, why);

    // Endings are kept.
    let lock = plain.replace('\n', "\r\n");
    let new = itoa(&lock, "1.0.15").unwrap();
    assert_eq!(new.matches("\r\n").count(), lock.matches('\n').count());
    assert_eq!(new.matches('\n').count(), lock.matches('\n').count());
    assert!(new.contains("version = \"1.0.15\"\r\n"));
}

/// A lock file entry: `app` is the project's own, each other one is from crates.io.
fn block(name: &str, version: &str, checksum: &str, dependencies: &[&str]) -> String {
    let mut block = format!("\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n");
    if name != "app" {
        block += &format!(
            "source = \"{IO}\"\nchecksum = \"{}\"\n",
            checksum.repeat(64)
        );
    }
    if !dependencies.is_empty() {
        let list: String = dependencies
            .iter()
            .map(|d| format!(" \"{d}\",\n"))
            .collect();
        block += &format!("dependencies = [\n{list}]\n");
    }
    block
}

/// `p` 1.1.0 names `e`, no longer `d` 1.0.0, which alone needed `x`.
#[test]
fn relock_follows_the_edges() {
    let package = block;
    let app = package("app", "0.1.0", "", &["p", "q"]);
    let e = package("e", "1.0.0", "a", &[]);
    let lock = lock_file(&[
        app.clone(),
        package("d", "1.0.0", "a", &["x"]),
        package("d", "2.0.0", "a", &[]),
        e.clone(),
        package("p", "1.0.0", "a", &["d 1.0.0"]),
        package("q", "1.0.0", "a", &["d 2.0.0", "e"]),
        package("x", "1.0.0", "a", &[]),
    ]);
    let after = lock_file(&[
        app,
        package("d", "2.0.0", "a", &[]),
        e,
        package("p", "1.1.0", "b", &["e"]),
        package("q", "1.0.0", "a", &["d", "e"]),
    ]);
    let names = |all: &[&str]| all.iter().map(|&one| one.to_string()).collect::<Vec<_>>();
    let change = LockChange {
        added: names(&["e 1.0.0"]),
        dropped: names(&["d 1.0.0"]),
        removed: names(&["d 1.0.0", "x 1.0.0"]),
        ..LockChange::default()
    };
    let dep = locked(&lock, "p", "1.0.0");
    let pin = "b".repeat(64);
    let relock =
        |change: &LockChange| Cargo::default().relock(&dep, &lock, "1.1.0", Some(&pin), change);
    assert_eq!(relock(&change), Ok(after));

    let wrong: [fn(&mut LockChange); 5] = [
        |c| drop(c.removed.pop()),
        |c| c.removed.insert(1, "e 1.0.0".into()),
        |c| c.added.push("gone 1.0.0".into()),
        |c| c.added.insert(0, "app 0.1.0".into()),
        |c| c.dropped.push("e 1.0.0".into()),
    ];
    for tamper in wrong {
        let mut forged = change.clone();
        tamper(&mut forged);
        assert!(relock(&forged).is_err(), "{forged:?}");
    }
}

/// `p` goes to 1.1.0, `d` with it, `e` comes in and `q` lets `y` go.
#[test]
fn relock_changes_other_entries() {
    let app = block("app", "0.1.0", "", &["p", "q"]);
    let q = |deps: &[&str]| block("q", "1.0.0", "a", deps);
    let x = block("x", "1.0.0", "a", &[]);
    let lock = lock_file(&[
        app.clone(),
        block("d", "1.0.0", "a", &[]),
        block("p", "1.0.0", "a", &["d"]),
        q(&["d", "y"]),
        x.clone(),
        block("y", "1.0.0", "a", &["x"]),
    ]);
    let after = lock_file(&[
        app,
        block("d", "1.1.0", "e", &["x"]),
        block("e", "1.0.0", "e", &["d"]),
        block("p", "1.1.0", "b", &["d", "e"]),
        q(&["d"]),
        x,
    ]);

    let names = |all: &[&str]| all.iter().map(|&one| one.to_string()).collect::<Vec<_>>();
    fn entry(name: &str, from: Option<&str>, version: &str) -> EntryChange {
        EntryChange {
            name: name.into(),
            from: from.map(Into::into),
            version: version.into(),
            checksum: (from != Some(version)).then(|| "e".repeat(64)),
            ..EntryChange::default()
        }
    }
    let change = LockChange {
        added: names(&["e 1.0.0"]),
        entries: vec![
            EntryChange {
                added: names(&["x 1.0.0"]),
                ..entry("d", Some("1.0.0"), "1.1.0")
            },
            EntryChange {
                added: names(&["d 1.1.0"]),
                ..entry("e", None, "1.0.0")
            },
            EntryChange {
                dropped: names(&["y 1.0.0"]),
                ..entry("q", Some("1.0.0"), "1.0.0")
            },
        ],
        removed: names(&["y 1.0.0"]),
        ..LockChange::default()
    };
    let dep = locked(&lock, "p", "1.0.0");
    let pin = "b".repeat(64);
    let relock =
        |change: &LockChange| Cargo::default().relock(&dep, &lock, "1.1.0", Some(&pin), change);
    assert_eq!(relock(&change), Ok(after));

    type Case = (&'static str, fn(&mut LockChange));
    let cases: [Case; 13] = [
        ("more than 2,000 packages", |c| {
            let more = (0..2000).map(|i| entry(&format!("n{i}"), None, "1.0.0"));
            c.entries.extend(more);
        }),
        ("not a crate name", |c| {
            c.entries[1].name = "e\"\n[[package]]".into()
        }),
        ("64 lowercase hexadecimal", |c| {
            c.entries[1].checksum = Some("E".repeat(64))
        }),
        ("64 lowercase hexadecimal", |c| c.entries[0].checksum = None),
        ("is not newer than", |c| {
            c.entries[0].version = "0.9.0".into()
        }),
        ("is not in the range of", |c| {
            c.entries[0].version = "2.0.0".into()
        }),
        ("is not locked exactly once", |c| {
            c.entries[0].from = Some("1.0.1".into())
        }),
        ("not from crates.io", |c| {
            c.entries[2] = EntryChange {
                dropped: vec!["q 1.0.0".into()],
                ..entry("app", Some("0.1.0"), "0.1.0")
            }
        }),
        ("in the range of", |c| {
            c.entries.push(entry("d", None, "1.2.0"))
        }),
        ("is not a dependency of", |c| {
            c.entries[2].dropped = vec!["x 1.0.0".into()]
        }),
        ("nothing needs", |c| c.added.clear()),
        ("the change is not the one", |c| c.removed.clear()),
        ("the change is not the one", |c| {
            c.entries.push(entry("x", Some("1.0.0"), "1.0.0"))
        }),
    ];
    for (why, tamper) in cases {
        let mut forged = change.clone();
        tamper(&mut forged);
        let error = relock(&forged).expect_err(why);
        assert!(error.contains(why), "{error}, not {why}");
    }
}

/// `p` goes to 2.0.0 and stays at 1.0.0 for `q`; neither needs `o` any more.
#[test]
fn relock_keeps_the_old_version() {
    let app = |p: &str| block("app", "0.1.0", "", &[p, "q"]);
    let q = |p: &str| block("q", "1.0.0", "a", &[p]);
    let p = |version: &str, deps: &[&str]| block("p", version, "a", deps);
    let o = block("o", "1.0.0", "a", &[]);
    let lock = lock_file(&[app("p"), o, p("1.0.0", &["o"]), q("p")]);
    let after = lock_file(&[
        app("p 2.0.0"),
        p("1.0.0", &[]),
        block("p", "2.0.0", "b", &[]),
        q("p 1.0.0"),
    ]);
    let names = |all: &[&str]| all.iter().map(|&one| one.to_string()).collect::<Vec<_>>();
    let change = LockChange {
        kept: true,
        dropped: names(&["o 1.0.0"]),
        removed: names(&["o 1.0.0"]),
        entries: vec![EntryChange {
            name: "p".into(),
            from: Some("1.0.0".into()),
            version: "1.0.0".into(),
            dropped: names(&["o 1.0.0"]),
            ..EntryChange::default()
        }],
        ..LockChange::default()
    };
    let pin = "b".repeat(64);
    let relock = |lock: &str, version: &str, change: &LockChange| {
        let dep = locked(lock, "p", "1.0.0");
        Cargo::default().relock(&dep, lock, version, Some(&pin), change)
    };
    assert_eq!(relock(&lock, "2.0.0", &change), Ok(after));

    let refused = |result: Result<String, String>, why: &str| {
        let error = result.expect_err(why);
        assert!(error.contains(why), "{error}, not {why}");
    };
    // Without `kept`, the entry it lists is gone.
    let mut forged = change.clone();
    forged.kept = false;
    refused(relock(&lock, "2.0.0", &forged), "`p 1.0.0` is not locked");
    let mut forged = change.clone();
    forged.entries[0].version = "1.0.1".into();
    forged.entries[0].checksum = Some(pin.clone());
    refused(
        relock(&lock, "2.0.0", &forged),
        "may only change its dependencies",
    );
    let kept = LockChange {
        kept: true,
        ..LockChange::default()
    };
    refused(relock(&lock, "1.1.0", &kept), "in the range of");
    let alone = lock_file(&[
        block("app", "0.1.0", "", &["p"]),
        block("p", "1.0.0", "a", &[]),
    ]);
    refused(relock(&alone, "2.0.0", &kept), "nothing needs p 1.0.0");
}

/// What `relocks` says about `dep`, to `version`, with the answers of `fetch`.
fn relocks(
    dep: &Dependency,
    lock: &str,
    version: &str,
    manifests: &[(&Path, &str, &str)],
    fetch: &FixtureFetch,
    judge: &MayEnter,
) -> Result<LockChange, (String, Option<ReportError>)> {
    let env = Env::new();
    let net = Net {
        fetch,
        github_api_url: "",
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &env,
    };
    Cargo::default().relocks(dep, lock, version, manifests, judge, &net)
}

fn allowed() -> Verdict {
    Verdict {
        action: Action::Allow,
        rule: "r".into(),
        origin: "o".into(),
    }
}

#[test]
fn relocks_accepts_the_golden_cases() {
    let two_versions = [
        "it/oa/itoa",
        "me/mc/memchr",
        "pr/oc/proc-macro2",
        "qu/ot/quote",
        "se/rd/serde",
        "se/rd/serde_core",
        "se/rd/serde_derive",
        "se/rd/serde_json",
        "3/s/syn",
        "un/ic/unicode-ident",
        "zm/ij/zmij",
    ];
    let dropped_edge = [
        "by/te/bytes",
        "fu/tu/futures-core",
        "fu/tu/futures-sink",
        "pi/n-/pin-project-lite",
        "to/ki/tokio",
        "to/ki/tokio-util",
        "tr/ac/tracing",
        "tr/ac/tracing-core",
    ];
    for (case, asked) in [
        ("plain", &["it/oa/itoa"][..]),
        ("two-versions", &two_versions),
        (
            "changed-requirement",
            &["pr/oc/proc-macro2", "qu/ot/quote", "un/ic/unicode-ident"],
        ),
        ("dropped-edge", &dropped_edge),
        ("added-edge", &["in/do/indoc", "ru/st/rustversion"]),
        (
            "moved-and-added",
            &[
                "pr/oc/proc-macro2",
                "qu/ot/quote",
                "se/rd/serde",
                "se/rd/serde_core",
                "se/rd/serde_derive",
                "3/s/syn",
                "un/ic/unicode-ident",
            ],
        ),
        ("added-package", &["in/do/indoc", "ru/st/rustversion"]),
        // `unicode-ident` and one of the two `itoa` are from git.
        (
            "patched",
            &["it/oa/itoa", "pr/oc/proc-macro2", "qu/ot/quote"],
        ),
        (
            "requirement-kept",
            &["bi/tf/bitflags", "re/do/redox_syscall"],
        ),
        ("requirement-inherited", &["it/oa/itoa"]),
        (
            "transitive",
            &[
                "by/te/bytes",
                "fu/tu/futures-core",
                "fu/tu/futures-sink",
                "pi/n-/pin-project-lite",
                "to/ki/tokio",
                "to/ki/tokio-util",
            ],
        ),
    ] {
        let dir = fixtures("relock").join(case);
        let update = fs::read_to_string(dir.join("case.txt")).unwrap();
        let [name, a, b] = update.split_whitespace().collect::<Vec<_>>()[..] else {
            panic!("{case}: case.txt is not `P A B`");
        };
        let before = dir.join("before");
        let lock = fs::read_to_string(before.join("Cargo.lock")).unwrap();
        let config = config::load(&before, None).unwrap();
        let found = discover(&before, &config, &[&Cargo::default()]).dependencies;
        let is_p = |d: &&Dependency| {
            d.name == name && d.reference.version.as_deref() == Some(a) && d.locked.is_some()
        };
        let dep = found.iter().find(is_p).unwrap();
        let fetch = FixtureFetch::new(&fixtures("http/cargo"));
        let manifests: Vec<_> = dep.locked.as_ref().unwrap().manifests.iter().collect();
        let texts = manifests.into_iter().map(|path| {
            let old = fs::read_to_string(before.join(path)).unwrap();
            let new = fs::read_to_string(dir.join("after").join(path));
            (path, new.unwrap_or_else(|_| old.clone()), old)
        });
        let texts: Vec<_> = texts.collect();
        let manifests = texts
            .iter()
            .map(|(path, new, old)| (path.as_path(), &**old, &**new));
        let manifests: Vec<_> = manifests.collect();
        assert_eq!(
            relocks(dep, &lock, b, &manifests, &fetch, &|_, _, _| Ok(allowed())),
            Ok(golden_change(case)),
            "{case}"
        );
        // In no order; a crate the search looks at is read again.
        let sent: BTreeSet<_> = fetch.requests().into_iter().map(|r| r.url).collect();
        let asked: BTreeSet<_> = asked
            .iter()
            .map(|path| format!("https://index.crates.io/{path}"))
            .collect();
        assert_eq!(sent, asked, "{case}");
    }
}

/// `p` 1.0.0 to 1.0.1: the lock file, what declares `p`, and the index of `p`, of `e`, which
/// depends on it, and of `d`, which it depends on. Every check passes.
struct World {
    lock: String,
    declared: Result<Vec<&'static str>, &'static str>,
    /// The index lines of `p` 1.0.0 and 1.0.1.
    p: Vec<Value>,
    /// Whether the scan found `p` to be built from elsewhere.
    foreign: bool,
    /// Instead of what `p` lists.
    answer: Option<Value>,
}

fn index_line(name: &str, version: &str, deps: Value) -> Value {
    json!({"name": name, "vers": version, "cksum": "c".repeat(64), "yanked": false, "deps": deps})
}

fn world() -> World {
    let package = |name: &str, source: &str, deps: &str| {
        format!("[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n{source}{deps}\n")
    };
    let on = |names: &str| format!("dependencies = [\n{names}]\n");
    let io = format!("source = \"{IO}\"\nchecksum = \"{}\"\n", "c".repeat(64));
    let lock = [
        "version = 4\n\n".into(),
        package("app", "", &on(" \"b\",\n \"e\",\n \"p\",\n")),
        package("b", "", ""),
        package("d", &io, ""),
        package("e", &io, &on(" \"p\",\n")),
        package("p", &io, &on(" \"d\",\n")),
    ]
    .join("\n");
    // Cargo ends a file with one line ending.
    let lock = lock.trim_end().replace("\n\n\n", "\n\n") + "\n";
    let deps = json!([{"name": "d", "req": "^1", "kind": "normal"}]);
    World {
        lock,
        declared: Ok(vec!["1"]),
        p: ["1.0.0", "1.0.1"]
            .map(|v| index_line("p", v, deps.clone()))
            .into(),
        foreign: false,
        answer: None,
    }
}

#[test]
fn relocks_refuses() {
    type Case = (&'static str, fn(&mut World));
    // What the reason names, or nothing when the update is still accepted.
    let cases: [Case; 15] = [
        ("", |_| {}),
        // Another entry's declaration: it admits neither version.
        ("", |w| w.declared = Ok(vec!["1", "^2"])),
        ("", |w| w.p[1]["rust_version"] = json!("1.70")),
        (
            "p 1.0.1 needs Rust 1.80, more than the 1.70 a manifest declares",
            |w| w.p[1]["rust_version"] = json!("1.80"),
        ),
        ("unread manifest", |w| w.declared = Err("unread manifest")),
        ("not from crates.io", |w| w.foreign = true),
        // The index asks for the `d` of crates.io.
        ("p 1.0.0 needs d ^1", |w| {
            let git = "source = \"git+https://example.com/d#abc\"";
            let io = format!("name = \"d\"\nversion = \"1.0.0\"\nsource = \"{IO}\"");
            let git = format!("name = \"d\"\nversion = \"1.0.0\"\n{git}");
            assert!(w.lock.contains(&io));
            w.lock = w.lock.replace(&io, &git);
        }),
        // Cargo locks a member at the version of its manifest.
        ("b 1.0.0 is a member, and is not locked", |w| {
            let b = "name = \"b\"\nversion = ";
            w.lock = w
                .lock
                .replace(&format!("{b}\"1.0.0"), &format!("{b}\"0.9.0"));
        }),
        ("p 1.0.1 is not in the index", |w| drop(w.p.pop())),
        ("p 1.0.0 is not in the index", |w| drop(w.p.remove(0))),
        ("p 1.0.1 is yanked", |w| w.p[1]["yanked"] = json!(true)),
        // Cargo skips a line of a newer index format than it knows.
        ("p 1.0.1: it is in a newer index format", |w| {
            w.p[1]["v"] = json!(3)
        }),
        // An answer that says nothing of dependencies does not say there are none.
        ("does not list its dependencies", |w| {
            for line in &mut w.p {
                line.as_object_mut().unwrap().remove("deps");
            }
        }),
        ("index.crates.io", |w| {
            w.answer = Some(json!({"status": 200, "body": "not json"}))
        }),
        // A crate that would enter.
        ("n: index.crates.io unreachable", |w| {
            w.p[1]["deps"] = json!([{"name": "n", "req": "^1", "kind": "normal"}])
        }),
    ];
    let timeout: Case = ("timed out", |w| {
        w.answer = Some(json!({"error": "timeout"}))
    });
    let app = "[package]\nname = \"app\"\nversion = \"1.0.0\"\nrust-version = \"1.70\"\n\
               [dependencies]\nb = { path = \"b\" }\ne = \"1\"\np = \"1\"\n[workspace]\n";
    let b = "[package]\nname = \"b\"\nversion = \"1.0.0\"\n";
    for (why, change) in cases.into_iter().chain([timeout]) {
        let mut w = world();
        change(&mut w);
        let mut dep = locked(&w.lock, "p", "1.0.0");
        let at = dep.location.clone().unwrap();
        let declared = w.declared.map(|all| {
            let declared = |requirement: &str| Declared {
                path: "Cargo.toml".into(),
                requirement: requirement.into(),
            };
            all.into_iter().map(declared).collect()
        });
        dep.locked = Some(LockEntry {
            at,
            declared: declared.map_err(Into::into),
            manifests: Default::default(),
            rust: None,
        });
        if w.foreign {
            dep.foreign = Some("not from crates.io".into());
        }
        let body = |lines: &[Value]| {
            let body: String = lines.iter().map(|line| format!("{line}\n")).collect();
            json!({"status": 200, "body": body})
        };
        let p = w.answer.unwrap_or_else(|| body(&w.p));
        let e = json!([{"name": "p", "req": "^1", "kind": "normal"}]);
        let mut answers = [
            body(&[index_line("d", "1.0.0", json!([]))]),
            body(&[index_line("e", "1.0.0", e)]),
            p,
        ];
        for (answer, name) in answers.iter_mut().zip(["d", "e", "p"]) {
            answer["method"] = json!("GET");
            answer["url"] = json!(format!("https://index.crates.io/1/{name}"));
        }
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("index.json"), json!(answers).to_string()).unwrap();
        let fetch = FixtureFetch::new(dir.path());
        let manifests = [
            (Path::new("Cargo.toml"), app, app),
            (Path::new("b/Cargo.toml"), b, b),
        ];
        let judge =
            |name: &str, _: Option<&str>, version: &str| panic!("{name} {version} would enter");
        let result = relocks(&dep, &w.lock, "1.0.1", &manifests, &fetch, &judge);
        if why == "not from crates.io" {
            assert!(fetch.requests().is_empty());
        }
        if why == "p 1.0.0 needs d ^1" {
            assert_not_sent(&fetch, "1/d");
        }
        if why.is_empty() {
            assert_eq!(result, Ok(LockChange::default()));
        } else {
            let (error, source) = result.expect_err(why);
            let outage = match why {
                "index.crates.io" | "timed out" => Some("p"),
                "n: index.crates.io unreachable" => Some("n"),
                _ => None,
            };
            let source = source.map(|e| e.scope);
            assert_eq!(source.as_deref(), outage, "{error}");
            assert!(error.contains(why), "{error}, not {why}");
            let command = "; run cargo update -p p@1.0.0 --precise 1.0.1";
            // It is not known what cargo would lock when a source fails.
            let no_command = why.contains(" needs ") || outage.is_some();
            assert_eq!(!error.ends_with(command), no_command, "{error}");
        }
    }
}

#[test]
fn a_lock_file_with_a_dangling_dependency_is_an_error() {
    let package = |name: &str, version: &str, rest: &str| {
        format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n{rest}\n")
    };
    let io = format!("source = \"{IO}\"");
    // In format 3 a branch keeps its parentheses.
    let git = "git+https://example.com/g?branch=fix(x)";
    let lock = [
        "version = 3\n".into(),
        package(
            "app",
            "0.1.0",
            &format!("dependencies = [\"g 1.0.0 ({git})\"]"),
        ),
        package("g", "1.0.0", &format!("source = \"{git}#abc\"")),
        package("g", "1.0.0", &io),
    ]
    .concat();
    let found = Cargo::default().extract(Path::new("Cargo.lock"), &lock);
    assert!(found.is_ok(), "{found:?}");
    for (named, read) in [
        ("p 1.0.0", true),
        ("p 2.0.0", true),
        ("gone", false),
        ("p 3.0.0", false),
        ("p", false),
        ("p 1.0.0 (registry+https://mirror.example/index)", false),
        // A member beside the crate of its name and version is written without a source.
        ("app 0.1.0", true),
    ] {
        let lock = [
            "version = 4\n".into(),
            package("app", "0.1.0", &format!("dependencies = [\"{named}\"]")),
            package("app", "0.1.0", &io),
            package("p", "1.0.0", &io),
            package("p", "2.0.0", &io),
        ]
        .concat();
        let found = Cargo::default().extract(Path::new("Cargo.lock"), &lock);
        assert_eq!(found.is_ok(), read, "{named}: {found:?}");
    }
}

#[test]
fn a_paired_entry_keeps_every_declaration() {
    let member =
        |name: &str, deps: &str| format!("[package]\nname = \"{name}\"\n[dependencies]\n{deps}");
    let package = |name: &str, rest: &str| {
        format!("[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n{rest}\n")
    };
    let io = format!("source = \"{IO}\"");
    let lock = [
        "version = 4\n".into(),
        package("a", "dependencies = [\"two\"]"),
        package("b", "dependencies = [\"two\"]"),
        package("deep", &io),
        package("two", &format!("{io}\ndependencies = [\"deep\"]")),
    ]
    .concat();
    let workspace = "[workspace]\nmembers = [\"a\", \"b\"]\n";
    // Of another package than the one asked about.
    let crates_io = "[patch.crates-io]\nx = { path = \"x\" }\n";
    let patched_other = format!("{workspace}{crates_io}");
    let replaced = format!("{workspace}[replace]\n\"x:1.0.0\" = {{ path = \"x\" }}\n");
    let patched_url =
        format!("{workspace}[patch.\"https://example.com/x\"]\nx = {{ path = \"x\" }}\n");
    let patched_member = member("a", &format!("two = \"1.0\"\n{crates_io}"));
    let ghost = format!("{lock}{}", package("ghost", ""));
    let unused = format!("{lock}[[patch.unused]]\nname = \"x\"\nversion = \"1.0.0\"\n");
    // Another registry than crates.io as far as taka knows: it binds to no entry.
    let aliased = member(
        "b",
        "two = { version = \"=1.0.0\", registry = \"alias\" }\n",
    );
    // `registry = "crates-io"` is crates.io, also beside a crate of the same name from git.
    let git = "git+https://example.com/two#abc";
    let two_git = "two = \"1.0\"\ng = { package = \"two\", git = \"https://example.com/two\" }\n";
    let two_git = member("a", two_git);
    let named = member(
        "b",
        "two = { version = \"=1.0.0\", registry = \"crates-io\" }\n",
    );
    let both = [
        "version = 4\n".into(),
        package(
            "a",
            &format!("dependencies = [\"two 1.0.0 ({git})\", \"two 1.0.0 ({IO})\"]"),
        ),
        package("b", &format!("dependencies = [\"two 1.0.0 ({IO})\"]")),
        package("deep", &io),
        package("two", &format!("{io}\ndependencies = [\"deep\"]")),
        package("two", &format!("source = \"{git}\"")),
    ]
    .concat();
    let many: String = (0..100)
        .map(|n| format!("x{n} = {{ package = \"two\", version = \"1\" }}\n"))
        .collect();
    let many = member("b", &many);
    let long = member("b", &format!("two = \">=1.0{}\"\n", " ".repeat(256)));
    // An outside `helper`, and a manifest of that name which is another package.
    let leaving = member("a", "two = \"1.0\"\nhelper = { path = \"../../helper\" }\n");
    let namesake = member("helper", "");
    let helped = format!("{lock}{}", package("helper", ""));
    let other = member(
        "b",
        "two = \"=1.0.0\"\nt2 = { package = \"two\", version = \">=1.0.1, <3\" }\n",
    );
    let two_versions = format!(
        "{}[[package]]\nname = \"two\"\nversion = \"2.0.0\"\n{io}\n",
        lock.replace("[\"two\"]", "[\"two 1.0.0\", \"two 2.0.0\"]")
    );
    // Members the lock file does not have yet: cargo would add them.
    let rooted = format!("{workspace}[package]\nname = \"root\"\n");
    let globbed = "[workspace]\nmembers = [\"a\", \"b\", \"crates/*\"]\n";
    let excluding = format!("{globbed}exclude = [\"crates/c\"]\n");
    let new = member("c", "");
    let pinned = member("c", "two = \"=1.0.0\"\n");
    // Listed by name, but `ignore.paths` hides it and the lock file does not have it yet.
    let listing = "[workspace]\nmembers = [\"a\", \"b\", \"c\"]\n";
    let hidden = "ignore:\n  paths: [\"c/**\"]\n";
    let left_out = "[workspace]\nmembers = [\"./a\", \"b/\", \"c\"]\nexclude = [\"c\"]\n";
    // The files that differ from a sound workspace, then what is declared, or why that is not
    // known.
    type Asked<'a> = Result<&'a [(&'a str, &'a str)], &'a str>;
    type Case<'a> = (&'a [(&'a str, &'a str)], Asked<'a>);
    let cases: [Case; 23] = [
        (&[], Ok(&[("a", "1.0"), ("b", ">=1.0")])),
        (
            &[
                ("a/Cargo.toml", &two_git),
                ("b/Cargo.toml", &named),
                ("Cargo.lock", &both),
            ],
            Ok(&[("a", "1.0"), ("b", "=1.0.0")]),
        ),
        (&[("c/Cargo.toml", "=")], Err("could not be read")),
        (&[("Cargo.lock", &ghost)], Err("`ghost`")),
        (
            &[("Cargo.toml", &patched_other)],
            Ok(&[("a", "1.0"), ("b", ">=1.0")]),
        ),
        (&[("Cargo.toml", &replaced)], Err("patched or replaced")),
        (&[("Cargo.toml", &patched_url)], Err("patched or replaced")),
        (
            &[(".cargo/config.toml", crates_io)],
            Err("patched or replaced"),
        ),
        (
            &[("a/Cargo.toml", &patched_member)],
            Err("patched or replaced"),
        ),
        // Cargo then takes the locked packages from there, not from the index taka asks.
        (
            &[(
                ".cargo/config.toml",
                "[source.crates-io]\nreplace-with = \"m\"\n",
            )],
            Err("replace crates.io"),
        ),
        (&[("Cargo.lock", &unused)], Err("unused patch")),
        // One that another locked version of the name answers is listed too.
        (
            &[("b/Cargo.toml", &other), ("Cargo.lock", &two_versions)],
            Ok(&[("a", "1.0"), ("b", ">=1.0.1, <3"), ("b", "=1.0.0")]),
        ),
        // Its own lock file takes `b`'s declarations away from the workspace's.
        (&[("b/Cargo.lock", &lock)], Err("`b`")),
        (&[("b/Cargo.toml", &aliased)], Err("bound to no entry")),
        (&[("b/Cargo.toml", &many)], Err("too many declarations")),
        // Each entry of the name gets a copy of it.
        (&[("b/Cargo.toml", &long)], Err("longer than 256 bytes")),
        (
            &[
                ("a/Cargo.toml", &leaving),
                ("tools/helper/Cargo.toml", &namesake),
                ("Cargo.lock", &helped),
            ],
            Err("`helper` was not read"),
        ),
        (&[("Cargo.toml", &rooted)], Err("`root` is not in the lock")),
        (
            &[("Cargo.toml", globbed), ("crates/c/Cargo.toml", &new)],
            Err("`c` is not in the lock"),
        ),
        (
            &[("Cargo.toml", globbed), ("crates/c/Cargo.toml", &pinned)],
            Err("`c` is not in the lock"),
        ),
        (
            &[("Cargo.toml", &excluding), ("crates/c/Cargo.toml", &new)],
            Ok(&[("a", "1.0"), ("b", ">=1.0")]),
        ),
        (
            &[
                (".taka.yaml", hidden),
                ("Cargo.toml", listing),
                ("c/Cargo.toml", &new),
            ],
            Err("could not be read"),
        ),
        (
            &[("Cargo.toml", left_out)],
            Ok(&[("a", "1.0"), ("b", ">=1.0")]),
        ),
    ];
    for (changed, want) in cases {
        let is_sound = changed.is_empty();
        let is_unread = changed
            .first()
            .is_some_and(|&(path, _)| path == "c/Cargo.toml");
        let repo = tempfile::tempdir().unwrap();
        let sound = [
            ("Cargo.toml", workspace.to_string()),
            ("a/Cargo.toml", member("a", "two = \"1.0\"\n")),
            ("b/Cargo.toml", member("b", "two = \">=1.0\"\n")),
            ("Cargo.lock", lock.clone()),
        ];
        let changed = changed.iter().map(|&(path, text)| (path, text.to_string()));
        for (path, text) in sound.into_iter().chain(changed) {
            let path = repo.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        let config = config::load(repo.path(), None).unwrap();
        let found = discover(repo.path(), &config, &[&Cargo::default()]).dependencies;
        let named = |name: &str| found.iter().find(|d| d.name == name).unwrap();
        let entry = named("two").locked.as_ref().unwrap();
        // No manifest names `deep`: its entry has no declaration, or the same reason as `two`.
        let deep = named("deep").locked.as_ref().unwrap();
        if is_sound {
            let manifests = ["Cargo.toml", "a/Cargo.toml", "b/Cargo.toml"].map(PathBuf::from);
            assert_eq!(*entry.manifests, manifests);
            assert_eq!(*deep.manifests, manifests);
            assert_eq!(Some(&deep.at), named("deep").location.as_ref());
            assert_eq!(deep.declared, Ok(Vec::new()));
        }
        if is_unread {
            assert_eq!(deep.declared, entry.declared);
        }
        assert_eq!(
            (entry.at.path.as_path(), entry.at.line),
            (Path::new("Cargo.lock"), 15)
        );
        match want {
            Err(why) => {
                let reason = entry.declared.as_ref().unwrap_err();
                assert!(reason.contains(why), "{reason}, not {why}");
            }
            Ok(asked) => {
                let declared = entry.declared.as_ref().unwrap().iter();
                let declared = declared.map(|d| (d.path.to_str().unwrap(), d.requirement.as_str()));
                let asked = asked
                    .iter()
                    .map(|&(of, text)| (format!("{of}/Cargo.toml"), text));
                let asked: Vec<_> = asked.collect();
                let declared: Vec<_> = declared.map(|(p, t)| (p.to_string(), t)).collect();
                assert_eq!(declared, asked);
            }
        }
    }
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
    let report = engine::run(&root, &config, &[&Cargo::default()], &net, Mode::Plan);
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
    let fix = smallvec.proposal.as_ref().unwrap();
    assert_eq!(fix.version, "1.6.1");
    assert_eq!(fix.fixes, ["GHSA-43w2-9j62-hq99", "RUSTSEC-2021-0003"]);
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
        let report = engine::run(root.path(), &config, &[&Cargo::default()], &net, Mode::Plan);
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

/// The plan of `root`, on the day the fixtures were recorded.
fn planned(
    root: &Path,
    fetch: &FixtureFetch,
    report: Option<&mut Report>,
    accept: &[&str],
) -> Plan {
    let config = config::load(root, None).unwrap();
    let env = Env::new();
    let net = Net {
        fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &env,
    };
    let mut own = None;
    let report = report.unwrap_or_else(|| {
        own.insert(engine::run(
            root,
            &config,
            &[&Cargo::default()],
            &net,
            Mode::Plan,
        ))
    });
    let accept: Vec<String> = accept.iter().map(|name| name.to_string()).collect();
    plan::build(root, report, &config, &[&Cargo::default()], &accept, &net).unwrap()
}

fn written(root: &Path, plan: &Plan) -> Result<Vec<plan::Edit>, String> {
    let config = config::load(root, None).unwrap();
    let now = "2026-12-31T01:00:00Z".parse().unwrap();
    plan::apply(root, plan, &config, &[&Cargo::default()], now).map_err(|refusal| {
        assert!(refusal.written.is_empty());
        refusal.message
    })
}

/// The recorded answers, after OSV's for some packages of the golden cases: nothing known.
fn clean_answers() -> FixtureFetch {
    clean_answers_and(json!([]))
}

fn clean_answers_and(more: Value) -> FixtureFetch {
    let dir = fixtures("http/cargo");
    let text = fs::read(dir.join("index.json")).unwrap();
    let mut index: Vec<Value> = serde_json::from_slice(&text).unwrap();
    for entry in &mut index {
        if let Some(file) = entry["body_file"].as_str() {
            entry["body_file"] = json!(dir.join(file));
        }
    }
    for name in [
        "itoa",
        "serde_json",
        "quote",
        "indoc",
        "rustversion",
        "bitflags",
        "redox_syscall",
    ] {
        index.push(
            json!({"method": "POST", "url": "https://api.osv.dev/v1/query",
            "body_contains": format!("\"{name}\""), "status": 200, "body": "{}"}),
        );
    }
    index.extend(more.as_array().unwrap().clone());
    // The index is read once, by `new`.
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("index.json"), json!(index).to_string()).unwrap();
    FixtureFetch::new(temp.path())
}

/// The golden case where dependents spell the version, and the plan for it.
fn golden() -> (tempfile::TempDir, Plan) {
    let repo = tempfile::tempdir().unwrap();
    for name in ["Cargo.toml", "Cargo.lock"] {
        let from = fixtures("relock/two-versions/before").join(name);
        fs::copy(from, repo.path().join(name)).unwrap();
    }
    let plan = planned(repo.path(), &clean_answers(), None, &[]);
    // As `apply` gets it: from a file.
    let plan = serde_json::from_str(&serde_json::to_string(&plan).unwrap()).unwrap();
    (repo, plan)
}

fn read(root: &Path, name: &str) -> String {
    fs::read_to_string(root.join(name)).unwrap()
}

/// The golden case where an older version than the newest enters, its plan and the report.
fn added_older() -> (tempfile::TempDir, Plan, Report) {
    let repo = tempfile::tempdir().unwrap();
    for name in ["Cargo.toml", "Cargo.lock", ".taka.yaml"] {
        let from = fixtures("relock/added-older/before").join(name);
        fs::copy(from, repo.path().join(name)).unwrap();
    }
    let config = config::load(repo.path(), None).unwrap();
    let fetch = clean_answers();
    let env = Env::new();
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &env,
    };
    let cargo = Cargo::default();
    let mut report = engine::run(repo.path(), &config, &[&cargo], &net, Mode::Plan);
    let plan = planned(repo.path(), &fetch, Some(&mut report), &[]);
    (repo, plan, report)
}

#[test]
fn plan_and_apply_write_the_lock_file() {
    let (repo, plan) = golden();
    let manifest = read(repo.path(), "Cargo.toml");
    let files: Vec<_> = plan.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(files, ["Cargo.lock", "Cargo.toml"], "{:?}", plan.skipped);

    assert_eq!(written(repo.path(), &plan).unwrap().len(), 1);
    let after = read(&fixtures("relock/two-versions"), "after.lock");
    assert_eq!(read(repo.path(), "Cargo.lock"), after);
    assert_eq!(read(repo.path(), "Cargo.toml"), manifest);

    // rustversion 1.0.23 is too young: 1.0.22 enters in its place.
    let (older, plan, report) = added_older();
    assert_eq!(plan.edits.len(), 1, "{:?}", plan.skipped);
    let entering: Vec<_> = report
        .entering
        .iter()
        .map(|one| {
            let dep = &one.dependency;
            (dep.name.as_str(), dep.reference.version.as_deref().unwrap())
        })
        .collect();
    assert_eq!(entering, [("rustversion", "1.0.22")]);
    written(older.path(), &plan).unwrap();
    let after = read(&fixtures("relock/added-older"), "after.lock");
    assert_eq!(read(older.path(), "Cargo.lock"), after);

    // One too large to parse again for each update is read and judged, not written.
    let before = read(&fixtures("relock/two-versions/before"), "Cargo.lock");
    let padding = "x".repeat(4 * 1024 * 1024);
    let large = format!("{before}\n[metadata]\npadding = \"{padding}\"\n");
    fs::write(repo.path().join("Cargo.lock"), large).unwrap();
    let plan = planned(repo.path(), &clean_answers(), None, &[]);
    assert!(plan.edits.is_empty());
    let why = "larger than 4 MiB; run cargo update -p itoa@1.0.14 --precise 1.0.15";
    let skipped = &plan.skipped;
    assert!(
        skipped.iter().any(|s| s.reason.ends_with(why)),
        "{skipped:?}"
    );
}

#[test]
fn apply_refuses_a_lock_edit_it_would_not_compute() {
    let (repo, good) = golden();
    let lock = read(repo.path(), "Cargo.lock");
    let manifest = read(repo.path(), "Cargo.toml");
    type Case = (&'static str, fn(&mut plan::Edit));
    let cases: [Case; 5] = [
        ("does not match", |e| e.lock = None),
        ("the change is not the one", |e| {
            e.lock.as_mut().unwrap().removed = vec!["memchr 2.8.4".into()]
        }),
        ("is not a dependency of", |e| {
            e.lock.as_mut().unwrap().dropped = vec!["memchr 2.8.4".into()]
        }),
        ("is not newer", |e| e.version = "1.0.13".into()),
        ("is not newer", |e| {
            e.version = "1.0.14".into();
            e.pin = Some("0".repeat(64));
        }),
    ];
    for (why, tamper) in cases {
        let mut plan = good.clone();
        tamper(&mut plan.edits[0]);
        let error = written(repo.path(), &plan).unwrap_err();
        assert!(error.contains(why), "{error}, not {why}");
        assert_eq!(read(repo.path(), "Cargo.lock"), lock);
    }
    // A requirement changed since the plan.
    fs::write(repo.path().join("Cargo.toml"), manifest + "# edited\n").unwrap();
    let error = written(repo.path(), &good).unwrap_err();
    assert!(error.contains("Cargo.toml changed"), "{error}");
    assert_eq!(read(repo.path(), "Cargo.lock"), lock);
}

#[test]
fn apply_checks_a_plan_that_adds_a_package_against_the_lock_file_alone() {
    let (repo, good, _) = added_older();
    let lock = read(repo.path(), "Cargo.lock");
    type Case = (&'static str, fn(&mut LockChange));
    let cases: [Case; 2] = [
        ("is not locked exactly once", |c| c.entries.clear()),
        ("is not locked exactly once", |c| {
            c.entries[0].name = "itoa".into()
        }),
    ];
    for (why, tamper) in cases {
        let mut plan = good.clone();
        tamper(plan.edits[0].lock.as_mut().unwrap());
        let error = written(repo.path(), &plan).unwrap_err();
        assert!(error.contains(why), "{error}, not {why}");
        assert_eq!(read(repo.path(), "Cargo.lock"), lock);
    }

    // `apply` has no index: a version edited in the plan is written with the checksum the plan
    // carries, here 1.0.22's for 1.0.23. Cargo refuses it when it downloads the package.
    let mut plan = good;
    let change = plan.edits[0].lock.as_mut().unwrap();
    change.added = vec!["rustversion 1.0.23".into()];
    change.entries[0].version = "1.0.23".into();
    written(repo.path(), &plan).unwrap();
    let after = read(&fixtures("relock/added-older"), "after.lock");
    let forged = after.replace("version = \"1.0.22\"", "version = \"1.0.23\"");
    assert_eq!(read(repo.path(), "Cargo.lock"), forged);
}

/// The manifests and lock file of a golden case in each of `folders`, and the plan, written by hand, of
/// its update in the first.
fn golden_requirement(case: &str, folders: &[&str]) -> (tempfile::TempDir, Plan) {
    type Line = (&'static str, u32, &'static str, &'static str);
    let (files, lines): (&[&str], &[Line]) = match case {
        "requirement-kept" => (
            &["Cargo.lock", "Cargo.toml"],
            &[("Cargo.toml", 7, r#"bitflags = "1""#, r#"bitflags = "2""#)],
        ),
        "transitive" => (&["Cargo.lock", "Cargo.toml"], &[]),
        _ => (
            &[
                "Cargo.lock",
                "Cargo.toml",
                "a/Cargo.toml",
                "b/Cargo.toml",
                "c/Cargo.toml",
            ],
            &[
                (
                    "Cargo.toml",
                    6,
                    r#"itoa = { version = "0.4", default-features = false }"#,
                    r#"itoa = { version = "1.0", default-features = false }"#,
                ),
                (
                    "c/Cargo.toml",
                    7,
                    r#"version = "^0.4.8""#,
                    r#"version = "^1.0.15""#,
                ),
            ],
        ),
    };
    let golden = fixtures("relock").join(case);
    let at = |folder: &str, file: &str| Path::new(folder).join(file).to_str().unwrap().to_string();
    let repo = tempfile::tempdir().unwrap();
    let mut listed = Vec::new();
    for folder in folders {
        for file in files {
            let path = at(folder, file);
            let text = read(&golden, &format!("before/{file}"));
            let hash = Sha256::digest(text.as_bytes());
            let target = repo.path().join(&path);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(target, text).unwrap();
            let sha256 = hash.iter().map(|byte| format!("{byte:02x}")).collect();
            listed.push(PlannedFile { path, sha256 });
        }
    }
    let update = read(&golden, "case.txt");
    let [name, from, version] = update.split_whitespace().collect::<Vec<_>>()[..] else {
        panic!("{case}: case.txt is not `P A B`");
    };
    let entry = locked(&read(&golden, "before/Cargo.lock"), name, from);
    let line = format!("name = \"{name}\"");
    let requirements = lines
        .iter()
        .map(|&(path, line, before, after)| RequirementChange {
            path: at(folders[0], path),
            line,
            before: before.into(),
            after: after.into(),
        });
    let edit = plan::Edit {
        ecosystem: EcosystemId::Cargo,
        name: name.into(),
        path: at(folders[0], "Cargo.lock"),
        line: entry.location.unwrap().line,
        raw: from.into(),
        from: from.into(),
        version: version.into(),
        pin: locked(&read(&golden, "after.lock"), name, version)
            .reference
            .pin,
        before: line.clone(),
        after: line,
        lock: Some(golden_change(case)),
        requirements: requirements.collect(),
        verdict: Action::Review,
        accepted: true,
    };
    let plan = Plan {
        expires_at: "2027-01-01T00:00:00Z".parse().unwrap(),
        files: listed,
        edits: vec![edit],
        skipped: Vec::new(),
    };
    (repo, plan)
}

#[test]
fn apply_writes_the_requirement_with_the_lock() {
    // `two/` is a project of its own that declares and locks the same.
    for (case, folders) in [
        ("requirement-kept", &[""][..]),
        ("requirement-inherited", &[""]),
        ("requirement-inherited", &["one", "two"]),
    ] {
        let (repo, plan) = golden_requirement(case, folders);
        assert_gives_golden(case, repo.path(), &plan);
    }
}

fn assert_gives_golden(case: &str, root: &Path, plan: &Plan) {
    written(root, plan).unwrap();
    let golden = fixtures("relock").join(case);
    for PlannedFile { path, .. } in &plan.files {
        let file = path.trim_start_matches("one/").trim_start_matches("two/");
        let after = match file {
            "Cargo.lock" => "after.lock".into(),
            _ => format!("after/{file}"),
        };
        let changed = !path.starts_with("two/") && golden.join(&after).exists();
        let want = if changed {
            after
        } else {
            format!("before/{file}")
        };
        assert_eq!(read(root, path), read(&golden, &want), "{case}: {path}");
    }
}

#[test]
fn plan_writes_the_requirement() {
    for (case, name) in [
        ("requirement-kept", "bitflags"),
        ("requirement-inherited", "itoa"),
    ] {
        let (repo, by_hand) = golden_requirement(case, &[""]);
        let plan = planned(repo.path(), &clean_answers(), None, &[]);
        assert!(plan.edits.is_empty(), "{:?}", plan.edits);
        let skipped = plan.skipped.iter().map(|s| (&*s.name, &*s.reason));
        let why = format!("verdict is review; pass --accept {name} to include it");
        assert_eq!(skipped.collect::<Vec<_>>(), [(name, &*why)]);

        let plan = planned(repo.path(), &clean_answers(), None, &[name]);
        let plan: Plan = serde_json::from_str(&serde_json::to_string(&plan).unwrap()).unwrap();
        assert_eq!(plan, by_hand, "{case}");
        assert_gives_golden(case, repo.path(), &plan);
    }
}

#[test]
fn apply_refuses_requirements_it_would_not_compute() {
    fn unlist(plan: &mut Plan, path: &str) {
        plan.files.retain(|file| file.path != path);
        plan.edits[0].requirements.retain(|one| one.path != path);
    }
    fn reword(plan: &mut Plan, from: &str, to: &str) {
        let after = &mut plan.edits[0].requirements[0].after;
        *after = after.replace(from, to);
    }
    let (repo, good) = golden_requirement("requirement-inherited", &[""]);
    let texts = || -> Vec<String> {
        let files = good.files.iter();
        files.map(|file| read(repo.path(), &file.path)).collect()
    };
    let before = texts();
    type Case = (&'static str, fn(&mut Plan));
    let cases: [Case; 8] = [
        ("not those of this update", |p| reword(p, "1.0", "1")),
        ("not those of this update", |p| reword(p, "false", "true")),
        ("not those of this update", |p| {
            p.edits[0].requirements.pop();
        }),
        // The lock file alone, then the manifests alone.
        ("not those of this update", |p| {
            p.edits[0].requirements.clear()
        }),
        ("does not match", |p| p.edits[0].lock = None),
        ("not those of this update", |p| {
            p.edits[0].version = "2.0.0".into()
        }),
        ("the manifest of `c` was not read", |p| {
            unlist(p, "c/Cargo.toml")
        }),
        (": Cargo.toml was not read", |p| unlist(p, "Cargo.toml")),
    ];
    for (number, (why, tamper)) in cases.into_iter().enumerate() {
        let mut plan = good.clone();
        tamper(&mut plan);
        let error = written(repo.path(), &plan).expect_err(&format!("case {number}: {why}"));
        assert!(error.contains(why), "case {number}: {error}, not {why}");
        assert_eq!(texts(), before, "case {number}");
    }
}

#[test]
fn apply_writes_a_transitive_package_in_its_range() {
    const LINE: &str = r#"tokio-util = { version = "=0.7.11", features = ["codec"] }"#;
    let (repo, good) = golden_requirement("transitive", &[""]);
    let lock = read(repo.path(), "Cargo.lock");
    type Case = (&'static str, fn(&mut Plan));
    let cases: [Case; 5] = [
        ("is not in the range of 1.11.0", |p| {
            p.edits[0].version = "2.0.0".into()
        }),
        ("is not in the range of 1.11.0", |p| {
            p.edits[0].version = "1.12.0-rc.1".into()
        }),
        // Beside the new one.
        ("in the range of", |p| {
            p.edits[0].lock.as_mut().unwrap().kept = true
        }),
        ("not those of this update", |p| {
            p.edits[0].requirements = vec![RequirementChange {
                path: "Cargo.toml".into(),
                line: 7,
                before: LINE.into(),
                after: LINE.replace("0.7.11", "0.7.12"),
            }]
        }),
        ("Cargo.toml was not read", |p| {
            p.files.retain(|f| f.path == "Cargo.lock")
        }),
    ];
    for (why, tamper) in cases {
        let mut plan = good.clone();
        tamper(&mut plan);
        let error = written(repo.path(), &plan).expect_err(why);
        assert!(error.contains(why), "{error}, not {why}");
        assert!(!error.contains("run cargo"), "{error}");
        assert_eq!(read(repo.path(), "Cargo.lock"), lock, "{why}");
    }
    // From a pre-release to that of another version.
    let text = lock.replace("\"1.11.0\"", "\"1.11.0-alpha.1\"");
    fs::write(repo.path().join("Cargo.lock"), &text).unwrap();
    let mut plan = good.clone();
    let hash = Sha256::digest(text.as_bytes());
    plan.files[0].sha256 = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    let edit = &mut plan.edits[0];
    (edit.raw, edit.from) = ("1.11.0-alpha.1".into(), "1.11.0-alpha.1".into());
    edit.version = "1.12.0-beta.1".into();
    let error = written(repo.path(), &plan).unwrap_err();
    assert!(
        error.contains("is not in the range of 1.11.0-alpha.1"),
        "{error}"
    );

    fs::write(repo.path().join("Cargo.lock"), lock).unwrap();
    assert_gives_golden("transitive", repo.path(), &good);
}

#[test]
fn plan_fixes_a_transitive_package() {
    let (repo, _) = golden_requirement("transitive", &[""]);
    let plan = planned(repo.path(), &clean_answers(), None, &[]);
    assert_eq!(plan.edits.len(), 1, "{:?}", plan.skipped);
    assert_gives_golden("transitive", repo.path(), &plan);
}

/// A repository of the package `app`, which declares `declared`, with the lock file of `locked`: each
/// package at 1.0.0 and what it names.
fn hand_made(declared: &[&str], locked: &[(&str, &[&str])]) -> tempfile::TempDir {
    let list = |names: &[&str]| -> String {
        let lines: String = names.iter().map(|n| format!(" \"{n}\",\n")).collect();
        match names {
            [] => lines,
            _ => format!("dependencies = [\n{lines}]\n"),
        }
    };
    let mut packages = vec![format!(
        "\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n{}",
        list(declared)
    )];
    for (name, deps) in locked {
        packages.push(format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\nsource = \"{IO}\"\n\
             checksum = \"{}\"\n{}",
            "b".repeat(64),
            list(deps)
        ));
    }
    packages.sort();
    let mut manifest =
        String::from("[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n");
    for name in declared {
        manifest += &format!("{name} = \"1\"\n");
    }
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("Cargo.toml"), manifest).unwrap();
    fs::write(repo.path().join("Cargo.lock"), lock_file(&packages)).unwrap();
    repo
}

#[test]
fn versions_that_need_a_newer_rust_are_marked() {
    let said = [
        ("1.0.0", None),
        ("1.0.1", Some("1.70")),
        ("1.0.2", Some("1.70.1")),
        ("1.0.3", Some("1.80")),
        ("1.0.4", Some("nope")),
    ];
    let lines = said.map(|(version, rust)| ("p", version, json!({"rust_version": rust})));
    let fetch = hand_index(&lines, &[]);
    let env = Env::new();
    let net = Net {
        fetch: &fetch,
        github_api_url: "",
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &env,
    };
    let marked = |dep: &Dependency| -> Vec<(String, String)> {
        let versions = Cargo::default().versions(dep, &net).unwrap().into_iter();
        versions
            .filter_map(|r| Some((r.version, r.unusable?)))
            .collect()
    };
    let newer: &[&str] = &["1.0.2", "1.0.3", "1.0.4"];
    // One that the graph check does not read.
    let patch = "[patch.\"https://example.com/x\"]\nq = { git = \"https://example.com/y\" }\n";
    for (a, b, patch, want) in [
        ("1.80", "1.70", "", newer), // the lowest counts
        ("", "1.70", "", newer),
        ("workspace", "1.90", "", newer),
        ("workspace", "1.90", patch, newer),
        ("", "", "", &[]),
    ] {
        let repo = tempfile::tempdir().unwrap();
        let write = |path: &str, text: &str| {
            let path = repo.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        let member = |name: &str, rust: &str, deps: &str| {
            let rust = match rust {
                "" => String::new(),
                "workspace" => "rust-version.workspace = true\n".into(),
                rust => format!("rust-version = \"{rust}\"\n"),
            };
            format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n{rust}[dependencies]\n{deps}"
            )
        };
        let root =
            "[workspace]\nmembers = [\"a\", \"b\"]\n[workspace.package]\nrust-version = \"1.70\"\n";
        write("Cargo.toml", &format!("{root}{patch}"));
        write("a/Cargo.toml", &member("a", a, "p = \"1\"\n"));
        write("b/Cargo.toml", &member("b", b, ""));
        let own = |name: &str, rest: &str| {
            format!("\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n{rest}")
        };
        let p = format!(
            "\n[[package]]\nname = \"p\"\nversion = \"1.0.0\"\nsource = \"{IO}\"\nchecksum = \"{}\"\n",
            "b".repeat(64)
        );
        let packages = [own("a", "dependencies = [\n \"p\",\n]\n"), own("b", ""), p];
        write("Cargo.lock", &lock_file(&packages));

        let config = config::load(repo.path(), None).unwrap();
        let found = discover(repo.path(), &config, &[&Cargo::default()]).dependencies;
        let dep = found.iter().find(|d| d.name == "p").unwrap();
        let marked = marked(dep);
        let versions: Vec<_> = marked.iter().map(|(version, _)| version.as_str()).collect();
        assert_eq!(versions, want, "{a} {b} {patch}");
        if a == "1.80" {
            let why = "needs Rust 1.80, more than the 1.70 a manifest declares";
            assert_eq!(marked[1].1, why);
        }
    }
    // As `check` has it: no lock file, so no Rust is known.
    assert_eq!(marked(&Cargo::default().parse_arg("p@1.0.0").unwrap()), []);
}

/// `p` 1.0.0 in a project that declares Rust 1.70; "1.80" is what a version needs.
#[test]
fn the_newest_version_the_rust_version_allows_is_proposed() {
    const RUST: &str = "rust-version = \"1.70\"\n";
    struct Case {
        name: &'static str,
        rust: &'static str,
        /// After 1.0.0.
        versions: Vec<(String, Value)>,
        vulnerable: bool,
        accept: &'static [&'static str],
        proposal: Option<&'static str>,
        held_back: Option<(&'static str, Action)>,
        newer_rust: Option<&'static str>,
        edits: &'static [&'static str],
    }
    let fits = |version: &str| (version.to_string(), json!([]));
    let of = |version: &str, day: &str| {
        let at = format!("2026-12-{day}T00:00:00Z");
        (version.to_string(), json!({"pubtime": at}))
    };
    let newer = |version: &str| (version.to_string(), json!({"rust_version": "1.80"}));
    let later = || {
        let fields = json!({"rust_version": "1.80", "pubtime": "2026-12-10T00:00:00Z"});
        vec![fits("1.0.1"), ("1.0.2".to_string(), fields)]
    };
    let case = |name, versions| Case {
        name,
        rust: RUST,
        versions,
        vulnerable: false,
        accept: &[],
        proposal: None,
        held_back: None,
        newer_rust: Some("1.0.2"),
        edits: &[],
    };
    let past_the_cap = (0..25).map(|patch| newer(&format!("1.1.{patch}")));
    let cases = [
        Case {
            proposal: Some("1.0.1"),
            edits: &["1.0.1"],
            ..case("the newest does not fit", later())
        },
        Case {
            vulnerable: true,
            proposal: Some("1.0.1"),
            edits: &["1.0.1"],
            ..case("only it fixes RUSTSEC-1", later())
        },
        Case {
            proposal: Some("1.0.1"),
            newer_rust: Some("1.1.24"),
            edits: &["1.0.1"],
            ..case(
                "past the cap",
                [fits("1.0.1")].into_iter().chain(past_the_cap).collect(),
            )
        },
        Case {
            accept: &["p"],
            held_back: Some(("1.0.1", Action::Wait)),
            ..case(
                "a fitting one in cooldown",
                vec![of("1.0.1", "29"), newer("1.0.2")],
            )
        },
        Case {
            accept: &["p"],
            held_back: Some(("2.0.0", Action::Review)),
            newer_rust: Some("3.0.0"),
            edits: &["2.0.0"],
            ..case("a fitting major", vec![fits("2.0.0"), newer("3.0.0")])
        },
        // Not the newest of all, which fits but is a major.
        Case {
            vulnerable: true,
            proposal: Some("1.0.1"),
            held_back: Some(("2.0.0", Action::Review)),
            edits: &["1.0.1"],
            ..case(
                "one between that does not fit",
                vec![fits("1.0.1"), newer("1.0.2"), fits("2.0.0")],
            )
        },
        Case {
            accept: &["p"],
            ..case("nothing fits", vec![newer("1.0.2")])
        },
        Case {
            rust: "",
            proposal: Some("1.0.2"),
            newer_rust: None,
            edits: &["1.0.2"],
            ..case("no rust-version", vec![fits("1.0.1"), newer("1.0.2")])
        },
    ];
    for case in cases {
        let name = case.name;
        let repo = hand_made(&["p"], &[("p", &[])]);
        let manifest = read(repo.path(), "Cargo.toml");
        let manifest = manifest.replace("\n[dep", &format!("{}\n[dep", case.rust));
        fs::write(repo.path().join("Cargo.toml"), manifest).unwrap();
        let first = flaws(
            "p",
            "1.0.0",
            &[
                ("RUSTSEC-1", &["1.0.0", "1.0.1"]),
                ("RUSTSEC-2", &["1.0.0"]),
            ],
        );
        let mut lines = vec![("p", "1.0.0", json!([]))];
        let after = case.versions.iter();
        lines.extend(after.map(|(version, rest)| ("p", version.as_str(), rest.clone())));
        let fetch = hand_index(&lines, if case.vulnerable { &first } else { &[] });
        let config = config::load(repo.path(), None).unwrap();
        let env = Env::new();
        let net = Net {
            fetch: &fetch,
            github_api_url: "",
            now: "2026-12-31T00:00:00Z".parse().unwrap(),
            env: &env,
        };
        let cargo = Cargo::default();
        let mut report = engine::run(repo.path(), &config, &[&cargo], &net, Mode::Plan);
        let plan = planned(repo.path(), &fetch, Some(&mut report), case.accept);

        let [p] = &report.dependencies[..] else {
            panic!("{name}: {:?}", report.dependencies);
        };
        let proposal = p.proposal.as_ref();
        assert_eq!(
            proposal.map(|one| one.version.as_str()),
            case.proposal,
            "{name}"
        );
        let held_back = p.held_back.as_ref();
        let held_back = held_back.map(|one| (one.version.as_str(), one.verdict.action));
        assert_eq!(held_back, case.held_back, "{name}");
        let newer_rust = p.newer_rust.as_ref();
        assert_eq!(
            newer_rust.map(|one| one.version.as_str()),
            case.newer_rust,
            "{name}"
        );
        let newest = case.versions.last().map(|(version, _)| version);
        assert_eq!(p.newest.as_ref(), newest, "{name}");
        assert!(!p.candidates_capped, "{name}");
        let edits: Vec<_> = plan.edits.iter().map(|e| e.version.as_str()).collect();
        assert_eq!(edits, case.edits, "{name}: {:?}", plan.skipped);
        if let Some(version) = case.newer_rust {
            let why =
                format!("p {version} needs Rust 1.80, more than the 1.70 a manifest declares");
            let reasons: Vec<_> = plan.skipped.iter().map(|s| &s.reason).collect();
            assert!(reasons.contains(&&why), "{name}: {reasons:?}");
        }
        match name {
            "the newest does not fit" => assert_eq!(report.summary.libyears_total, 0.02),
            "only it fixes RUSTSEC-1" => {
                assert_eq!(p.finding.rule, "vulnerable-current");
                assert_eq!(proposal.unwrap().fixes, ["RUSTSEC-2"]);
                assert_eq!(newer_rust.unwrap().fixes, ["RUSTSEC-1"]);
            }
            _ => {}
        }
        if ["the newest does not fit", "a fitting major"].contains(&name) {
            written(repo.path(), &plan).unwrap();
            locked(&read(repo.path(), "Cargo.lock"), "p", case.edits[0]);
            let major = read(repo.path(), "Cargo.toml").contains("p = \"2\"\n");
            assert_eq!(major, name == "a fitting major");
        }
    }
}

/// `p`, which only `a` needs, in a project that declares Rust 1.70.
#[test]
fn a_vulnerable_transitive_package_gets_its_lowest_fix() {
    const BOTH: &[&str] = &["R1", "R2"];
    #[derive(Clone, Copy)]
    struct Case {
        name: &'static str,
        locked: &'static str,
        /// Of the version locked.
        flaws: &'static [&'static str],
        checksum: &'static str,
        proposal: Option<(&'static str, &'static [&'static str])>,
        held_back: Option<(&'static str, Action)>,
        newer_rust: Option<(&'static str, &'static [&'static str])>,
        unfixed: Option<&'static str>,
    }
    let case = |name| Case {
        name,
        locked: "1.0.0",
        flaws: BOTH,
        checksum: "b",
        proposal: None,
        held_back: None,
        newer_rust: None,
        unfixed: None,
    };
    type After = Vec<(String, &'static [&'static str], Value)>;
    let fine = json!({});
    let young = json!({"pubtime": "2026-12-29T00:00:00Z"});
    let after = |all: &[(&str, &'static [&'static str], &Value)]| -> After {
        let all = all.iter();
        all.map(|(version, flaws, rest)| (version.to_string(), *flaws, (*rest).clone()))
            .collect()
    };
    let past_the_cap = (2..=30).map(|patch| (format!("1.0.{patch}"), &[][..], fine.clone()));
    let cases = [
        (
            Case {
                proposal: Some(("1.0.2", BOTH)),
                ..case("lowest of the cleanest, past the cap")
            },
            after(&[("1.0.1", &["R2"], &fine)])
                .into_iter()
                .chain(past_the_cap)
                .collect(),
        ),
        (
            Case {
                proposal: Some(("1.0.1", &["R1"])),
                held_back: Some(("1.0.2", Action::Wait)),
                ..case("the best is too young")
            },
            after(&[("1.0.1", &["R2"], &fine), ("1.0.2", &[], &young)]),
        ),
        (
            Case {
                proposal: Some(("1.0.2", BOTH)),
                ..case("a younger one fixes as much")
            },
            after(&[("1.0.1", &[], &young), ("1.0.2", &[], &fine)]),
        ),
        (
            Case {
                proposal: Some(("1.0.1", &["R1"])),
                newer_rust: Some(("1.0.2", &["R2"])),
                ..case("the best needs a newer Rust")
            },
            after(&[
                ("1.0.1", &["R2"], &fine),
                ("1.0.2", &[], &json!({"rust_version": "1.80"})),
            ]),
        ),
        // No requirement on the pre-release locked admits that of another version.
        (
            Case {
                locked: "1.0.0-alpha.1",
                proposal: Some(("1.1.0", BOTH)),
                ..case("a pre-release of another version")
            },
            after(&[("1.1.0-beta.1", &[], &fine), ("1.1.0", &[], &fine)]),
        ),
        (
            Case {
                unfixed: Some("2.0.0 fixes it, in another range"),
                ..case("only another range")
            },
            after(&[
                ("1.0.1", &[], &json!({"yanked": true})),
                ("2.0.0", &[], &fine),
            ]),
        ),
        (
            Case {
                unfixed: Some("2.0.0 leaves fewer advisories, in another range"),
                ..case("only another range, and not all")
            },
            after(&[("2.0.0", &["R2"], &fine)]),
        ),
        (
            Case {
                unfixed: Some("no newer version that can be proposed is known to fix it"),
                ..case("no fix")
            },
            after(&[("1.0.1", BOTH, &fine)]),
        ),
        (
            Case {
                checksum: "c",
                unfixed: Some("not that of crates.io"),
                ..case("another checksum")
            },
            after(&[("1.0.1", &[], &fine)]),
        ),
        (
            Case {
                flaws: &[],
                ..case("no advisory")
            },
            after(&[("1.0.1", &[], &fine)]),
        ),
    ];
    for (case, after) in cases {
        let name = case.name;
        let repo = hand_made(&["a"], &[("a", &["p"]), ("p", &[])]);
        let manifest = read(repo.path(), "Cargo.toml");
        let manifest = manifest.replace("\n[dep", "rust-version = \"1.70\"\n\n[dep");
        fs::write(repo.path().join("Cargo.toml"), manifest).unwrap();
        // `p` is the last entry.
        let lock = read(repo.path(), "Cargo.lock");
        let (before, p) = lock.split_once("name = \"p\"").unwrap();
        let p = p.replace("1.0.0", case.locked);
        fs::write(
            repo.path().join("Cargo.lock"),
            format!("{before}name = \"p\"{p}"),
        )
        .unwrap();
        let req = format!("^{}", case.locked);
        let on_p = json!([{"name": "p", "req": req, "kind": "normal"}]);
        let first = json!({"cksum": case.checksum.repeat(64)});
        let mut lines = vec![("a", "1.0.0", on_p), ("p", case.locked, first)];
        lines.extend(
            after
                .iter()
                .map(|(v, _, rest)| ("p", v.as_str(), rest.clone())),
        );
        let with = |flaw: &str| -> Vec<&str> {
            let first = [(case.locked, case.flaws)];
            let all = first.into_iter().chain(
                after
                    .iter()
                    .map(|(version, flaws, _)| (version.as_str(), *flaws)),
            );
            let with = all.filter(|(_, flaws)| flaws.contains(&flaw));
            with.map(|(version, _)| version).collect()
        };
        let known = flaws(
            "p",
            case.locked,
            &[("R1", &with("R1")), ("R2", &with("R2"))],
        );
        let fetch = hand_index(&lines, &known);
        let config = config::load(repo.path(), None).unwrap();
        let env = Env::new();
        let net = Net {
            fetch: &fetch,
            github_api_url: "",
            now: "2026-12-31T00:00:00Z".parse().unwrap(),
            env: &env,
        };
        let run = |mode| engine::run(repo.path(), &config, &[&Cargo::default()], &net, mode);
        let scan = run(Mode::Scan);
        let mut report = run(Mode::Plan);
        let asked = fetch.requests();
        let plan = planned(repo.path(), &fetch, Some(&mut report), &[]);
        let find = |report: &Report| {
            let mut all = report.dependencies.iter();
            all.find(|one| one.dependency.name == "p").unwrap().clone()
        };
        let (p, was) = (find(&report), find(&scan));

        let proposal = p.proposal.as_ref();
        let wanted = case.proposal.map(|(version, _)| version);
        assert_eq!(proposal.map(|one| &*one.version), wanted, "{name}: {p:?}");
        if let (Some(proposal), Some((_, fixes))) = (proposal, case.proposal) {
            assert_eq!(proposal.fixes, fixes, "{name}");
        }
        let held_back = p.held_back.as_ref();
        let held_back = held_back.map(|one| (&*one.version, one.verdict.action));
        assert_eq!(held_back, case.held_back, "{name}");
        let newer_rust = p.newer_rust.as_ref();
        let wanted_newer = case.newer_rust.map(|(version, _)| version);
        assert_eq!(newer_rust.map(|one| &*one.version), wanted_newer, "{name}");
        if let (Some(newer), Some((_, fixes))) = (newer_rust, case.newer_rust) {
            assert_eq!(newer.fixes, fixes, "{name}");
        }
        let unfixed = p.unfixed.as_deref();
        assert_eq!(unfixed.is_some(), case.unfixed.is_some(), "{name}");
        let why = case.unfixed.unwrap_or_default();
        assert!(
            unfixed.unwrap_or_default().contains(why),
            "{name}: {unfixed:?}"
        );
        assert!(!p.candidates_capped, "{name}");
        assert!(report.errors.is_empty(), "{name}: {:?}", report.errors);

        let edits = plan.edits.iter().map(|e| (&*e.name, &*e.version));
        let wanted = wanted.map(|version| ("p", version));
        assert_eq!(
            edits.collect::<Vec<_>>(),
            Vec::from_iter(wanted),
            "{name}: {:?}",
            plan.skipped
        );
        // The version in use is judged as `scan` judges it.
        assert_eq!(p.finding, was.finding, "{name}");
        assert_eq!(p.facts, was.facts, "{name}");
        assert_eq!(p.advisories, was.advisories, "{name}");
        assert_eq!(p.newest, was.newest, "{name}");
        assert_eq!(report.summary.libyears, scan.summary.libyears, "{name}");
        assert_eq!(report.summary.undated, scan.summary.undated, "{name}");
        assert_eq!(report.summary.advisories_only, 1, "{name}");
        let shown = proposal.is_some() || held_back.is_some();
        assert_eq!(p.dependency.locked.is_some(), shown, "{name}");

        let asked_for = |url: &str, text: &str| {
            asked.iter().any(|r| {
                let body = String::from_utf8_lossy(r.body.as_deref().unwrap_or_default());
                r.url.ends_with(url) && body.contains(text)
            })
        };
        let quiet = case.checksum == "c" || case.flaws.is_empty();
        assert_eq!(asked_for("/v1/query", "\"p\""), !quiet, "{name}");
        assert_eq!(asked_for("/1/p", ""), !case.flaws.is_empty(), "{name}");
    }
}

#[test]
fn fixes_come_after_the_direct_updates() {
    let on = |name: &str, req: &str| json!([{"name": name, "req": req, "kind": "normal"}]);
    // `b` comes first in the lock file, and the update of `c` moves it.
    let repo = hand_made(&["c"], &[("b", &[]), ("c", &["b"])]);
    let lines = [
        ("b", "1.0.0", json!([])),
        ("b", "1.0.1", json!([])),
        ("c", "1.0.0", on("b", "^1")),
        ("c", "1.0.1", on("b", "^1.0.1")),
    ];
    let fetch = hand_index(&lines, &flaws("b", "1.0.0", &[("R1", &["1.0.0"])]));
    let plan = planned(repo.path(), &fetch, None, &[]);
    let edits: Vec<_> = plan.edits.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(edits, ["c"], "{:?}", plan.skipped);
    let skipped = plan.skipped.iter().map(|s| (&*s.name, &*s.reason));
    let why = "an earlier update of this lock file moves it to 1.0.1";
    assert_eq!(skipped.collect::<Vec<_>>(), [("b", why)]);

    // The `p` of another range, which the project declares, stays.
    let repo = hand_made(&["a", "p"], &[]);
    let manifest = read(repo.path(), "Cargo.toml").replace("p = \"1\"", "p = \"2\"");
    fs::write(repo.path().join("Cargo.toml"), manifest).unwrap();
    let lock = lock_file(&[
        block("a", "1.0.0", "b", &["p 1.0.0"]),
        block("app", "0.1.0", "", &["a", "p 2.0.0"]),
        block("p", "1.0.0", "b", &[]),
        block("p", "2.0.0", "b", &[]),
    ]);
    fs::write(repo.path().join("Cargo.lock"), lock).unwrap();
    let lines = [
        ("a", "1.0.0", on("p", "^1")),
        ("p", "1.0.0", json!([])),
        ("p", "1.0.1", json!([])),
        ("p", "2.0.0", json!([])),
    ];
    let fetch = hand_index(&lines, &flaws("p", "1.0.0", &[("R1", &["1.0.0"])]));
    let plan = planned(repo.path(), &fetch, None, &[]);
    let edits = plan.edits.iter().map(|e| (&*e.from, &*e.version));
    let edits: Vec<_> = edits.collect();
    assert_eq!(edits, [("1.0.0", "1.0.1")], "{:?}", plan.skipped);
    written(repo.path(), &plan).unwrap();
    let lock = read(repo.path(), "Cargo.lock");
    for version in ["1.0.1", "2.0.0"] {
        locked(&lock, "p", version);
    }
}

/// The index file of each one-letter crate in `lines`, one line per version with what it depends on
/// or, as an object, the fields that differ. OSV knows nothing of them. `first` answers before.
fn hand_index(lines: &[(&str, &str, Value)], first: &[Value]) -> FixtureFetch {
    let mut files: BTreeMap<&str, String> = BTreeMap::new();
    for (name, version, rest) in lines {
        let mut line = json!({"name": name, "vers": version, "cksum": "b".repeat(64), "deps": [],
            "pubtime": "2026-12-01T00:00:00Z"});
        match rest {
            Value::Object(fields) => line.as_object_mut().unwrap().extend(fields.clone()),
            deps => line["deps"] = deps.clone(),
        }
        *files.entry(name).or_default() += &format!("{line}\n");
    }
    let mut answers = first.to_vec();
    for (name, body) in files {
        answers.push(
            json!({"method": "GET", "url": format!("https://index.crates.io/1/{name}"),
            "status": 200, "body": body}),
        );
        answers.push(osv(name, 200, "{}"));
    }
    let http = tempfile::tempdir().unwrap();
    fs::write(http.path().join("index.json"), json!(answers).to_string()).unwrap();
    FixtureFetch::new(http.path())
}

fn osv(name: &str, status: u16, body: &str) -> Value {
    json!({"method": "POST", "url": "https://api.osv.dev/v1/query",
        "body_contains": format!("\"{name}\""), "status": status, "body": body})
}

/// What is known of `name`: each advisory with the versions it affects, none exploited. OSV's batch
/// has one answer, for `name` at `locked`.
fn flaws(name: &str, locked: &str, all: &[(&str, &[&str])]) -> Vec<Value> {
    const KEV: &str = "https://www.cisa.gov/sites/default/files/feeds/\
                       known_exploited_vulnerabilities.json";
    let record = |(id, versions): &(&str, &[&str])| {
        json!({"id": id, "affected": [{
            "package": {"ecosystem": "crates.io", "name": name}, "versions": versions}]})
    };
    let records: Vec<Value> = all.iter().map(record).collect();
    let affected = all
        .iter()
        .filter(|(_, versions)| versions.contains(&locked));
    let ids: Vec<Value> = affected.map(|(id, _)| json!({"id": id})).collect();
    let get = |url: String, body: Value| json!({"method": "GET", "url": url, "status": 200, "body": body.to_string()});
    let mut answers = vec![
        osv(name, 200, &json!({"vulns": records}).to_string()),
        json!({"method": "POST", "url": "https://api.osv.dev/v1/querybatch", "status": 200,
            "body": json!({"results": [{"vulns": ids}]}).to_string()}),
        get(KEV.into(), json!({"vulnerabilities": []})),
    ];
    let of_id = |(id, _): &(&str, &[&str])| format!("https://api.osv.dev/v1/vulns/{id}");
    let by_id = all.iter().map(of_id).zip(records);
    answers.extend(by_id.map(|(url, record)| get(url, record)));
    answers
}

/// A report that proposes `version` for every direct dependency of `root`.
fn all_proposed(root: &Path, version: &str) -> Report {
    let config = config::load(root, None).unwrap();
    let found = discover(root, &config, &[&Cargo::default()]).dependencies;
    let verdict = allowed();
    let direct = found.into_iter().filter(|d| !d.transitive);
    let dependencies = direct.map(|dependency| DependencyReport {
        dependency,
        exact_version: None,
        release_date: Signal::NotApplicable,
        facts: Facts::new(),
        finding: verdict.clone(),
        adoption: None,
        advisories: Vec::new(),
        newest: None,
        proposal: Some(Proposal {
            version: version.into(),
            pin: Signal::Value("b".repeat(64)),
            update_type: UpdateType::Patch,
            facts: Facts::new(),
            verdict: verdict.clone(),
            eligible_on: None,
            fixes: Vec::new(),
        }),
        held_back: None,
        newer_rust: None,
        unfixed: None,
        candidates_capped: false,
    });
    Report {
        schema_version: SCHEMA_VERSION,
        command: "plan".into(),
        generated_at: "2026-12-31T00:00:00Z".parse().unwrap(),
        summary: Summary::default(),
        dependencies: dependencies.collect(),
        entering: Vec::new(),
        errors: Vec::new(),
        plan: None,
    }
}

/// `p`, `q` and `r` 1.0.0 to 1.0.1, each safe alone; `q` 1.0.1 asks for the old `p`.
#[test]
fn a_second_update_sees_the_first() {
    let repo = hand_made(&["p", "q", "r"], &[("p", &[]), ("q", &["p"]), ("r", &[])]);
    let on_p = |req: &str| json!([{"name": "p", "req": req, "kind": "normal"}]);
    let lines = [
        ("p", "1.0.0", json!([])),
        ("p", "1.0.1", json!([])),
        ("q", "1.0.0", on_p("^1")),
        ("q", "1.0.1", on_p("=1.0.0")),
        ("r", "1.0.0", json!([])),
        ("r", "1.0.1", json!([])),
    ];
    let planned_with = |first: &[Value]| {
        let mut report = all_proposed(repo.path(), "1.0.1");
        let plan = planned(
            repo.path(),
            &hand_index(&lines, first),
            Some(&mut report),
            &[],
        );
        (plan, report.errors)
    };

    let (plan, errors) = planned_with(&[]);
    let names: Vec<_> = plan.edits.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["p", "r"], "{:?}", plan.skipped);
    assert!(errors.is_empty(), "{errors:?}");
    let [skipped] = &plan.skipped[..] else {
        panic!("{:?}", plan.skipped);
    };
    let why = "q 1.0.1 needs p =1.0.0, and none of the versions that fit can enter: \
               p 1.0.0 is older than the 1.0.1 locked";
    assert_eq!((&*skipped.name, &*skipped.reason), ("q", why));

    // One index file that does not answer: nothing in that lock is proven. A refusal is only a
    // skip; a source that fails is also an error, once, as in `scan`.
    let down = json!({"method": "GET", "url": "https://index.crates.io/1/r", "status": 503});
    let (plan, errors) = planned_with(&[down]);
    assert!(plan.edits.is_empty(), "{:?}", plan.edits);
    let errors = errors.iter().map(|e| (&*e.scope, &*e.message));
    let failed = ("r", "index.crates.io: unexpected status 503");
    assert_eq!(errors.collect::<Vec<_>>(), [failed]);
}

/// `q` keeps the old `p` until its own update, which finds the line as that of `p` left it.
#[test]
fn two_breaking_updates_share_a_line() {
    let made = |p: &str| {
        let repo = hand_made(&["p", "q"], &[("p", &[]), ("q", &["p"])]);
        let manifest = format!(
            "dependencies = {{ p = \"{p}\", q = \"1\" }}\n\n\
             [package]\nname = \"app\"\nversion = \"0.1.0\"\n"
        );
        fs::write(repo.path().join("Cargo.toml"), manifest).unwrap();
        repo
    };
    let on_p = |req: &str| json!([{"name": "p", "req": req, "kind": "normal"}]);
    let lines = [
        ("p", "1.0.0", json!([])),
        ("p", "2.0.0", json!([])),
        ("q", "1.0.0", on_p("^1")),
        ("q", "2.0.0", on_p("^2")),
    ];
    let repo = made("1");
    let mut report = all_proposed(repo.path(), "2.0.0");
    let plan = planned(
        repo.path(),
        &hand_index(&lines, &[]),
        Some(&mut report),
        &[],
    );
    let edits = plan.edits.iter();
    let edits = edits.map(|e| (e.name.as_str(), e.lock.as_ref().unwrap().kept));
    let edits: Vec<_> = edits.collect();
    assert_eq!(edits, [("p", true), ("q", false)], "{:?}", plan.skipped);
    assert_eq!(
        plan.edits[1].requirements[0].before,
        plan.edits[0].requirements[0].after
    );
    assert_eq!(plan.edits[1].lock.as_ref().unwrap().removed, ["p 1.0.0"]);
    written(repo.path(), &plan).unwrap();
    let manifest = read(repo.path(), "Cargo.toml");
    assert!(
        manifest.starts_with("dependencies = { p = \"2\", q = \"2\" }"),
        "{manifest}"
    );

    // `q` has no 2.0.0: an exploited `p` 1.0.0 stays only if the user names the update, which
    // `balanced` allows, so that nothing holds it back.
    for (requirement, accept, why) in [
        (
            "1",
            &[][..],
            Some(
                "p 1.0.0, which is exploited, would stay in the lock file; \
                 pass --accept p to include it",
            ),
        ),
        ("1", &["p"], None),
        ("=1.0.0", &["p"], Some("on purpose")),
    ] {
        let repo = made(requirement);
        let mut report = all_proposed(repo.path(), "2.0.0");
        report.dependencies.retain(|one| one.dependency.name == "p");
        let [p] = &mut report.dependencies[..] else {
            panic!("{:?}", report.dependencies);
        };
        let proposal = p.proposal.as_mut().unwrap();
        let fixes = (fact::FIXES_EXPLOITED, Fact::Bool(true));
        proposal.facts.extend([fixes]);
        let fetch = hand_index(&lines[..3], &[]);
        let plan = planned(repo.path(), &fetch, Some(&mut report), accept);
        match why {
            None => {
                assert_eq!(plan.edits.len(), 1, "{:?}", plan.skipped);
                written(repo.path(), &plan).unwrap();
                assert!(read(repo.path(), "Cargo.toml").contains("p = \"2\""));
            }
            Some(why) => {
                assert!(plan.edits.is_empty(), "{:?}", plan.edits);
                let reason = &plan.skipped[0].reason;
                assert!(reason.contains(why), "{reason}");
                assert!(!reason.contains("run cargo"), "{reason}");
            }
        }
    }
}

/// `fuzz` is a project of its own that takes `app` by its path, and locks what `app` needs.
#[test]
fn a_requirement_that_another_lock_file_follows_is_left() {
    let repo = hand_made(&["p"], &[("p", &[])]);
    let fuzz = repo.path().join("fuzz");
    fs::create_dir(&fuzz).unwrap();
    let manifest = "[package]\nname = \"fuzz\"\nversion = \"0.1.0\"\n\n\
                    [dependencies]\napp = { path = \"..\" }\n\n[workspace]\n";
    fs::write(fuzz.join("Cargo.toml"), manifest).unwrap();
    let lock = lock_file(&[
        block("app", "0.1.0", "", &["p"]),
        block("fuzz", "0.1.0", "", &["app"]),
        block("p", "1.0.0", "b", &[]),
    ]);
    fs::write(fuzz.join("Cargo.lock"), lock).unwrap();
    let lines = ["1.0.0", "1.0.1", "2.0.0"].map(|version| ("p", version, json!([])));
    let why = "`app` is also locked in fuzz/Cargo.lock, which would no longer match its manifest";
    for (version, left) in [("2.0.0", Some(why)), ("1.0.1", None)] {
        let mut report = all_proposed(repo.path(), version);
        let fetch = hand_index(&lines, &[]);
        let plan = planned(repo.path(), &fetch, Some(&mut report), &[]);
        assert_eq!(plan.edits.is_empty(), left.is_some(), "{:?}", plan.edits);
        let mut skipped = plan.skipped.iter();
        let of_app = skipped.find(|one| one.path.as_deref() == Some("Cargo.toml"));
        assert_eq!(of_app.map(|one| &*one.reason), left);
    }
}

/// From git, another registry or a `[patch]`, one of them to a path inside the project.
#[test]
fn no_name_from_elsewhere_is_sent() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    let manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n\
        acme-git = { git = \"https://corp.example/acme-git\" }\nacme-path = \"=1.0.5\"\n\
        acme-reg = { version = \"1\", registry = \"corp\" }\np = \"1\"\nq = \"1\"\n\n\
        [patch.crates-io]\nacme-deep = { git = \"https://corp.example/acme-deep\" }\n\
        acme-path = { path = \"vendor/acme-path\" }\n";
    fs::write(root.join("Cargo.toml"), manifest).unwrap();
    fs::create_dir_all(root.join("vendor/acme-path")).unwrap();
    fs::write(
        root.join("vendor/acme-path/Cargo.toml"),
        "[package]\nname = \"acme-path\"\nversion = \"1.0.5\"\n",
    )
    .unwrap();
    let from = |name: &str, version: &str, source: &str| {
        format!("\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n{source}")
    };
    let git = |name: &str| {
        let commit = "a".repeat(40);
        let source = format!("source = \"git+https://corp.example/{name}#{commit}\"\n");
        from(name, "1.0.0", &source)
    };
    let corp = format!(
        "source = \"registry+https://corp.example/index\"\nchecksum = \"{}\"\n",
        "b".repeat(64)
    );
    let uses =
        "dependencies = [\n \"acme-git\",\n \"acme-path\",\n \"acme-reg\",\n \"p\",\n \"q\",\n]\n";
    let p = |version: &str, checksum: &str| block("p", version, checksum, &[]);
    let before = lock_file(&[
        git("acme-deep"),
        git("acme-git"),
        from("acme-path", "1.0.5", ""),
        from("acme-reg", "1.0.0", &corp),
        from("app", "0.1.0", uses),
        p("1.0.0", "b"),
        block("q", "1.0.0", "b", &["acme-deep"]),
    ]);
    fs::write(root.join("Cargo.lock"), &before).unwrap();
    let on_deep = json!([{"name": "acme-deep", "req": "^1", "kind": "normal"}]);
    let lines = [
        ("p", "1.0.0", json!([])),
        ("p", "1.0.1", json!([])),
        ("q", "1.0.0", on_deep),
    ];
    let fetch = hand_index(&lines, &[]);
    let config = config::load(root, None).unwrap();
    let env = Env::new();
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &env,
    };
    let cargo = Cargo::default();
    let mut report = engine::run(root, &config, &[&cargo], &net, Mode::Plan);
    let plan = planned(root, &fetch, Some(&mut report), &[]);
    written(root, &plan).unwrap();

    assert_not_sent(&fetch, "acme");
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    // Not because nothing was tried.
    let names: Vec<_> = plan.edits.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["p"], "{:?}", plan.skipped);
    assert_eq!(
        read(root, "Cargo.lock"),
        before.replace(&p("1.0.0", "b"), &p("1.0.1", "b"))
    );

    // A member outside the directory of the manifest that patches for it.
    let ws = "[workspace]\nmembers = [\"../b\"]\n\n[patch.crates-io]\n\
        acme-away = { path = \"../vendor/acme-away\" }\n";
    let b = "[package]\nname = \"b\"\nworkspace = \"../ws\"\n\n[dependencies]\n\
        acme-away = \"=1.0.5\"\n";
    for (dir, manifest) in [("ws", ws), ("b", b)] {
        fs::create_dir(root.join(dir)).unwrap();
        fs::write(root.join(dir).join("Cargo.toml"), manifest).unwrap();
    }

    engine::run(root, &config, &[&cargo], &net, Mode::Plan);
    assert_not_sent(&fetch, "acme");
}

/// The lock file has another package of that name than the one crates.io lists.
#[test]
fn another_checksum_than_crates_io_is_reviewed() {
    let repo = hand_made(&["p", "q"], &[("p", &[]), ("q", &[])]);
    let other = json!({"cksum": "c".repeat(64)});
    let lines = [
        ("p", "1.0.0", other),
        ("p", "1.0.1", json!([])),
        ("q", "1.0.0", json!([])),
        ("q", "1.0.1", json!([])),
    ];
    let fetch = hand_index(&lines, &[]);
    let config = config::load(repo.path(), None).unwrap();
    let env = Env::new();
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &env,
    };
    let cargo = Cargo::default();
    let mut report = engine::run(repo.path(), &config, &[&cargo], &net, Mode::Plan);
    let plan = plan::build(repo.path(), &mut report, &config, &[&cargo], &[], &net).unwrap();
    let of = |name: &str| {
        let mut all = report.dependencies.iter();
        all.find(|d| d.dependency.name == name).unwrap()
    };
    let (p, q) = (of("p"), of("q"));

    assert_eq!(
        (p.finding.action, p.finding.rule.as_str()),
        (Action::Review, "source-not-assessed")
    );
    assert_eq!(
        p.dependency.foreign.as_deref(),
        Some("the checksum in Cargo.lock is not that of crates.io")
    );
    assert!(p.proposal.is_none() && p.held_back.is_none());
    // The same from `check`, which finds it out by itself.
    let found = Dependency {
        foreign: None,
        ..p.dependency.clone()
    };
    let checked = engine::check(found, &config, &cargo, &net);
    assert_eq!(checked.dependencies[0].verdict(), &p.finding);
    // OSV was told `q` only.
    let sent = fetch.requests();
    let osv = sent.iter().filter(|r| r.url.contains("osv.dev"));
    let mut bodies = osv.map(|r| String::from_utf8_lossy(r.body.as_deref().unwrap()));
    assert!(!bodies.any(|body| body.contains("\"p\"")));
    // `q` has a proposal, which is left out: the lock file is not what the index lists.
    assert!(q.proposal.is_some() && plan.edits.is_empty());
    let why = "the checksum of p 1.0.0 is not that of the index";
    assert!(
        plan.skipped.iter().any(|s| s.reason.contains(why)),
        "{:?}",
        plan.skipped
    );
}

/// `p` and `q` 1.0.1 need `d` ^1.0.1; 1.0.0 is locked, and 1.0.4 is yanked. With the default policy.
#[test]
fn what_enters_is_judged() {
    struct World {
        lines: Vec<(&'static str, &'static str, Value)>,
        /// Instead of what a crate's index file or OSV answers.
        first: Vec<Value>,
        rust: &'static str,
        rules: &'static str,
        declared: &'static [&'static str],
    }
    // The versions that enter, or why `p` is left out.
    type Want = Result<&'static [&'static str], &'static str>;
    type Case = (&'static str, Want, fn(&mut World));
    const YOUNG: &str = "d 1.0.2 is wait (cooldown)";
    let cases: [Case; 7] = [
        ("sound", Ok(&["d 1.0.1"]), |_| {}),
        ("d 1.0.1 has an advisory in OSV", Err(YOUNG), |w| {
            let known = json!({"vulns": [{"id": "RUSTSEC-1", "affected": [{
                "package": {"ecosystem": "crates.io", "name": "d"}, "versions": ["1.0.1"]}]}]});
            let kev = "https://www.cisa.gov/sites/default/files/feeds/\
                       known_exploited_vulnerabilities.json";
            w.first = vec![
                osv("d", 200, &known.to_string()),
                json!({"method": "GET", "url": kev, "status": 200,
                    "body": json!({"vulnerabilities": []}).to_string()}),
            ];
        }),
        (
            "d 1.0.1 needs Rust 1.80, app declares 1.70",
            Err(YOUNG),
            |w| {
                w.rust = "rust-version = \"1.70\"\n";
                w.lines[1].2 = json!({"rust_version": "1.80"});
            },
        ),
        (
            "a rule blocks the name d",
            Err("d 1.0.2 is block (no-d)"),
            |w| w.rules = "  - { name: no-d, match: { name: d }, action: block }\n",
        ),
        ("OSV answers 503 for d", Err("503"), |w| {
            w.first = vec![osv("d", 503, "")];
        }),
        (
            "d 1.0.3, 30 days old, is in index format 3",
            Ok(&["d 1.0.1"]),
            |w| w.lines.push(("d", "1.0.3", json!({"v": 3}))),
        ),
        // The update of `d` to 1.0.1 comes first: the other ones would move it on.
        (
            "d goes to 1.0.1, and its minor updates are reviewed",
            Err("d 1.1.0 is review (d-by-hand)"),
            |w| {
                w.declared = &["d", "p", "q"];
                w.rules = "  - { name: d-by-hand, match: { name: d, update_type: minor }, \
                           action: review }\n";
                w.lines[2] = ("d", "1.1.0", json!([]));
                for at in [5, 7] {
                    w.lines[at].2 = json!([{"name": "d", "req": "^1.1", "kind": "normal"}]);
                }
            },
        ),
    ];
    let on_d = |req: &str| json!([{"name": "d", "req": req, "kind": "normal"}]);
    for (case, want, change) in cases {
        let mut w = World {
            lines: vec![
                ("d", "1.0.0", json!([])),
                ("d", "1.0.1", json!([])),
                ("d", "1.0.2", json!({"pubtime": "2026-12-29T00:00:00Z"})),
                ("d", "1.0.4", json!({"yanked": true})),
                ("p", "1.0.0", on_d("^1")),
                ("p", "1.0.1", on_d("^1.0.1")),
                ("q", "1.0.0", on_d("^1")),
                ("q", "1.0.1", on_d("^1.0.1")),
            ],
            first: Vec::new(),
            rust: "",
            rules: "",
            declared: &["p", "q"],
        };
        change(&mut w);
        let repo = hand_made(w.declared, &[("d", &[]), ("p", &["d"]), ("q", &["d"])]);
        let manifest = read(repo.path(), "Cargo.toml");
        let manifest = manifest.replace("\n[dep", &format!("{}\n[dep", w.rust));
        fs::write(repo.path().join("Cargo.toml"), manifest).unwrap();
        if !w.rules.is_empty() {
            let policy = format!("extends: [balanced]\nrules:\n{}", w.rules);
            fs::write(repo.path().join(".taka.yaml"), policy).unwrap();
        }
        let fetch = hand_index(&w.lines, &w.first);
        let plan_of = || {
            let mut report = all_proposed(repo.path(), "1.0.1");
            let plan = planned(repo.path(), &fetch, Some(&mut report), &[]);
            (plan, report)
        };
        let (plan, report) = plan_of();
        let reasons: Vec<_> = plan.skipped.iter().map(|s| s.reason.as_str()).collect();
        let entering = report.entering.iter().map(|one| {
            let version = one.dependency.reference.version.as_deref().unwrap();
            assert_eq!(one.verdict().action, Action::Allow, "{case}");
            let age = engine::age(&one.release_date, report.generated_at);
            assert!(matches!(age, Fact::Age { days: 30, .. }), "{case}: {age:?}");
            format!("{} {version}", one.dependency.name)
        });
        let entering: Vec<_> = entering.collect();
        let outage = want == Err("503");
        match want {
            Ok(versions) => {
                assert_eq!(entering, versions, "{case}: {reasons:?}");
                assert_eq!(plan.edits.len(), 2, "{case}: {reasons:?}");
                assert_eq!(plan_of(), (plan.clone(), report), "{case}");
                written(repo.path(), &plan).unwrap();
                assert_eq!(
                    locked(&read(repo.path(), "Cargo.lock"), "d", "1.0.1").name,
                    "d"
                );
            }
            Err(why) => {
                let mut edits = plan.edits.iter().map(|edit| edit.name.as_str());
                assert!(
                    edits.all(|name| name == "d") && entering.is_empty(),
                    "{case}"
                );
                let refused = |reason: &&str| reason.contains(why);
                assert!(reasons.iter().any(refused), "{case}: {reasons:?}");
                let proposes = |reason: &&str| reason.contains("run cargo");
                assert!(!reasons.iter().any(proposes), "{case}: {reasons:?}");
                let errors = report.errors.iter().map(|e| e.scope.as_str());
                let failed: &[&str] = if outage { &["d"] } else { &[] };
                assert_eq!(errors.collect::<Vec<_>>(), failed, "{case}");
                if outage {
                    let sent = fetch.requests();
                    let osv = sent.iter().filter(|r| r.url.contains("osv.dev"));
                    assert_eq!(osv.count(), 1, "{case}");
                }
            }
        }
    }
}

/// The update of `a`, first in the lock file, moves `d`, another direct dependency, to 1.0.1 or
/// 1.1.0: only as the policy lets `d` itself go there.
#[test]
fn a_direct_dependency_moves_as_its_own_update_may() {
    // What the rules say of patches and of minors, what is accepted, what `a` needs, and the edits
    // and what enters with them.
    type Row = (
        &'static str,
        &'static str,
        &'static [&'static str],
        &'static str,
        &'static [&'static str],
    );
    let rows: [Row; 4] = [
        (
            "allow",
            "review",
            &[],
            "^1.0.1",
            &["a 1.0.1", "with d 1.0.1"],
        ),
        ("block", "allow", &[], "~1.0.1", &["d 1.1.0"]),
        ("block", "review", &["d"], "~1.0.1", &["d 1.1.0"]),
        (
            "block",
            "review",
            &["d"],
            "^1.0.1",
            &["a 1.0.1", "with d 1.1.0"],
        ),
    ];
    for row @ (patch, minor, accept, needs, want) in rows {
        let repo = hand_made(&["a", "d"], &[("a", &["d"]), ("d", &[])]);
        let rules = format!(
            "extends: [balanced]\nrules:\n  \
             - {{ name: patch, match: {{ name: d, update_type: patch }}, action: {patch} }}\n  \
             - {{ name: minor, match: {{ name: d, update_type: minor }}, action: {minor} }}\n"
        );
        fs::write(repo.path().join(".taka.yaml"), rules).unwrap();
        let on_d = |req: &str| json!([{"name": "d", "req": req, "kind": "normal"}]);
        let lines = [
            ("a", "1.0.0", on_d("^1")),
            ("a", "1.0.1", on_d(needs)),
            ("d", "1.0.0", json!([])),
            ("d", "1.0.1", json!([])),
            ("d", "1.1.0", json!([])),
        ];
        let fetch = hand_index(&lines, &[]);
        let config = config::load(repo.path(), None).unwrap();
        let env = Env::new();
        let net = Net {
            fetch: &fetch,
            github_api_url: &config.github_api_url,
            now: "2026-12-31T00:00:00Z".parse().unwrap(),
            env: &env,
        };
        let cargo = Cargo::default();
        let accept: Vec<String> = accept.iter().map(|name| name.to_string()).collect();
        let mut report = engine::run(repo.path(), &config, &[&cargo], &net, Mode::Plan);
        let plan = plan::build(repo.path(), &mut report, &config, &[&cargo], &accept, &net);
        let plan = plan.unwrap();
        let edits = plan
            .edits
            .iter()
            .map(|e| format!("{} {}", e.name, e.version));
        let entering = report.entering.iter().map(|one| &one.dependency);
        let entering = entering.map(|d| format!("with {}", d.raw.replace('@', " ")));
        let got: Vec<_> = edits.chain(entering).collect();
        assert_eq!(got, want, "{row:?}: {:?}", plan.skipped);
    }
}

/// `two` declares `d`, whose patches are reviewed: that says nothing of the `d` that `one` only
/// has through `p`.
#[test]
fn a_refusal_stays_with_its_lock_file() {
    let repo = tempfile::tempdir().unwrap();
    let one = hand_made(&["p"], &[("d", &[]), ("p", &["d"])]);
    let two = hand_made(&["d"], &[("d", &[])]);
    for (dir, made) in [("one", &one), ("two", &two)] {
        fs::create_dir(repo.path().join(dir)).unwrap();
        for file in ["Cargo.toml", "Cargo.lock"] {
            fs::copy(made.path().join(file), repo.path().join(dir).join(file)).unwrap();
        }
    }
    let rules = "extends: [balanced]\nrules:\n  \
                 - { name: patch, match: { name: d, update_type: patch }, action: review }\n";
    fs::write(repo.path().join(".taka.yaml"), rules).unwrap();
    let on_d = |req: &str| json!([{"name": "d", "req": req, "kind": "normal"}]);
    let lines = [
        ("d", "1.0.0", json!([])),
        ("d", "1.0.1", json!([])),
        ("p", "1.0.0", on_d("^1")),
        ("p", "1.0.1", on_d("^1.0.1")),
    ];
    let plan = planned(repo.path(), &hand_index(&lines, &[]), None, &[]);
    let edits = plan.edits.iter().map(|e| (&*e.path, &*e.name));
    let edits: Vec<_> = edits.collect();
    assert_eq!(edits, [("one/Cargo.lock", "p")], "{:?}", plan.skipped);
}

/// `a` 1.0.1 needs `b` ^1.0.1: its update does that of `b` too.
#[test]
fn an_update_an_earlier_one_did_is_left_out() {
    let repo = hand_made(&["a", "b"], &[("a", &["b"]), ("b", &[])]);
    let on_b = |req: &str| json!([{"name": "b", "req": req, "kind": "normal"}]);
    let lines = [
        ("a", "1.0.0", on_b("^1")),
        ("a", "1.0.1", on_b("^1.0.1")),
        ("b", "1.0.0", json!([])),
        ("b", "1.0.1", json!([])),
    ];
    let mut report = all_proposed(repo.path(), "1.0.1");
    let plan = planned(
        repo.path(),
        &hand_index(&lines, &[]),
        Some(&mut report),
        &[],
    );
    let edits: Vec<_> = plan.edits.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(edits, ["a"], "{:?}", plan.skipped);
    let skipped = plan.skipped.iter().map(|s| (&*s.name, &*s.reason));
    let why = "an earlier update of this lock file moves it to 1.0.1";
    assert_eq!(skipped.collect::<Vec<_>>(), [("b", why)]);
}

/// `p` 1.0.1 no longer needs `b`, which stands above both entries: the second edit finds its own
/// after the lines moved.
#[test]
fn apply_writes_an_update_after_one_that_removes_entries() {
    let repo = hand_made(&["p", "r"], &[("b", &[]), ("p", &["b"]), ("r", &[])]);
    let lines = [
        ("b", "1.0.0", json!([])),
        (
            "p",
            "1.0.0",
            json!([{"name": "b", "req": "^1", "kind": "normal"}]),
        ),
        ("p", "1.0.1", json!([])),
        ("r", "1.0.0", json!([])),
        ("r", "1.0.1", json!([])),
    ];
    let mut report = all_proposed(repo.path(), "1.0.1");
    let plan = planned(
        repo.path(),
        &hand_index(&lines, &[]),
        Some(&mut report),
        &[],
    );
    let removed: Vec<_> = plan
        .edits
        .iter()
        .map(|e| (e.name.as_str(), e.lock.clone().unwrap().removed))
        .collect();
    let want = [("p", vec!["b 1.0.0".to_string()]), ("r", Vec::new())];
    assert_eq!(removed, want, "{:?}", plan.skipped);

    assert_eq!(written(repo.path(), &plan).unwrap().len(), 2);
    let lock = read(repo.path(), "Cargo.lock");
    assert!(!lock.contains("name = \"b\""), "{lock}");
    assert_eq!(lock.matches("version = \"1.0.1\"").count(), 2, "{lock}");
}

/// `rand_core = "0.6"`: 0.10 is another range, so a major update that the presets send to review,
/// and the requirement does not admit it either.
#[test]
fn the_newest_version_the_requirement_admits_is_proposed() {
    let repo = tempfile::tempdir().unwrap();
    let manifest =
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\np = \"0.6\"\n";
    let lock = format!(
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"p\",\n]\n\n[[package]]\nname = \"p\"\nversion = \"0.6.3\"\n\
         source = \"{IO}\"\nchecksum = \"{}\"\n",
        "b".repeat(64)
    );
    fs::write(repo.path().join("Cargo.toml"), manifest).unwrap();
    fs::write(repo.path().join("Cargo.lock"), &lock).unwrap();
    // More out-of-range versions than are judged for one dependency stand before 0.6.4.
    let newer = (1..=45).map(|patch| format!("0.10.{patch}"));
    let versions = ["0.6.3".to_string(), "0.6.4".to_string()];
    let lines: Vec<_> = versions
        .into_iter()
        .chain(newer)
        .map(|v| {
            json!({"name": "p", "vers": v, "cksum": "b".repeat(64), "deps": [],
                   "pubtime": "2026-01-01T00:00:00Z"})
            .to_string()
        })
        .collect();
    let http = tempfile::tempdir().unwrap();
    let index = json!([
        {"method": "GET", "url": "https://index.crates.io/1/p", "status": 200,
         "body": lines.join("\n")},
        {"method": "POST", "url": "https://api.osv.dev/v1/query", "status": 200, "body": "{}"},
    ]);
    fs::write(http.path().join("index.json"), index.to_string()).unwrap();

    let plan = planned(repo.path(), &FixtureFetch::new(http.path()), None, &[]);
    let versions: Vec<_> = plan.edits.iter().map(|e| e.version.as_str()).collect();
    assert_eq!(versions, ["0.6.4"], "{:?}", plan.skipped);
    let skipped: Vec<_> = plan.skipped.iter().map(|s| s.reason.as_str()).collect();
    assert_eq!(
        skipped,
        ["verdict is review; pass --accept p to include it"]
    );
    assert_eq!(written(repo.path(), &plan).unwrap().len(), 1);
    assert!(read(repo.path(), "Cargo.lock").contains("version = \"0.6.4\""));
}

/// `itoa` is locked for `shim` alone, but an unused `[workspace.dependencies]` line pairs
/// it: `apply` would write it, but nothing says that it needs an update.
#[test]
fn a_transitive_entry_paired_with_a_manifest_line_is_left_out() {
    let repo = tempfile::tempdir().unwrap();
    let manifest = "[package]\nname = \"golden\"\nversion = \"0.1.0\"\n\n\
                    [dependencies]\nquote = \"1\"\nshim = \"1\"\n\n\
                    [workspace.dependencies]\nitoa = \"1\"\n";
    let package = |name: &str, version: &str, checksum: &str, deps: &str| {
        format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{IO}\"\n\
             checksum = \"{checksum}\"\n{deps}"
        )
    };
    let other = "a".repeat(64);
    let quoted = read(&fixtures("relock/changed-requirement/before"), "Cargo.lock");
    let itoa = package(
        "itoa",
        "1.0.14",
        "d75a2a4b1b190afb6f5425f10f6a8f959d2ea0b9c2b1d79553551850539e4674",
        "",
    );
    let shim = package("shim", "1.0.0", &other, "dependencies = [\n \"itoa\",\n]\n");
    // Where cargo's order puts them.
    let before = |name: &str| format!("\n[[package]]\nname = \"{name}\"");
    let lock = quoted
        .replace(" \"quote\",\n", " \"quote\",\n \"shim\",\n")
        .replace(&before("proc-macro2"), &(itoa + &before("proc-macro2")))
        .replace(&before("unicode-ident"), &(shim + &before("unicode-ident")));
    fs::write(repo.path().join("Cargo.toml"), manifest).unwrap();
    fs::write(repo.path().join("Cargo.lock"), &lock).unwrap();

    let line = json!({"name": "shim", "vers": "1.0.0", "cksum": other,
        "deps": [{"name": "itoa", "req": "^1", "kind": "normal"}],
        "pubtime": "2026-01-01T00:00:00Z"});
    let fetch = clean_answers_and(json!([
        {"method": "GET", "url": "https://index.crates.io/sh/im/shim", "status": 200,
         "body": line.to_string()},
        {"method": "POST", "url": "https://api.osv.dev/v1/query", "body_contains": "\"shim\"",
         "status": 200, "body": "{}"},
    ]));
    let plan = planned(repo.path(), &fetch, None, &[]);
    let names: Vec<_> = plan.edits.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["quote"], "{:?}", plan.skipped);
    let skipped: Vec<_> = plan
        .skipped
        .iter()
        .map(|s| (s.name.as_str(), s.reason.as_str()))
        .collect();
    let why = "a manifest names it, but only other packages need it: it is not updated";
    assert_eq!(skipped, [("itoa", why)]);
    assert_eq!(written(repo.path(), &plan).unwrap().len(), 1);
}

#[test]
fn a_requirement_is_rewritten() {
    let ask = |manifest: &str, old: &str, new: &str| {
        let lock = lock_file(&[block("p", old, "c", &[])]);
        let manifests = [(Path::new("app/Cargo.toml"), manifest)];
        Cargo::default().requirements(&locked(&lock, "p", old), new, &manifests)
    };
    // The requirement, the version in use, the new one, the new text; None for nothing to change.
    let renewed = [
        ("1", "1.2.3", "2.3.1", "2"),
        ("1.2", "1.2.3", "2.3.1", "2.3"),
        ("1.2.3", "1.2.3", "2.3.1+b", "2.3.1"),
        ("^1.2.3", "1.2.3", "2.3.1", "^2.3.1"),
        (" ^ 1.2 ", "1.2.3", "2.3.1", " ^ 2.3 "),
        ("0.8", "0.8.1", "0.10.5", "0.10"),
        ("0.0.5", "0.0.5", "0.0.7", "0.0.7"),
        ("0", "0.9.0", "1.4.2", "1"),
        ("1.0.0-rc.1", "1.0.0-rc.1", "2.3.1", "2.3.1"),
        ("1.2", "1.2.3", "2.0.0-rc.1", "2.0.0-rc.1"),
    ];
    let renewed = renewed.map(|(text, old, new, after)| (text, old, new, Ok(Some(after))));
    let refused = ["=1.2.3", "~1.2", ">=1, <2", "<2", "1.*", "^1.*"]
        .map(|text| (text, "1.2.3", "2.3.1", Err("on purpose")));
    let others = [
        ("one", "1.2.3", "2.3.1", Err("does not parse")),
        // It admits both, or not the old one.
        (">=1", "1.2.3", "2.3.1", Ok(None)),
        ("2", "1.2.3", "2.3.1", Ok(None)),
    ];
    for (text, old, new, want) in renewed.into_iter().chain(refused).chain(others) {
        let found = ask(&format!("[dependencies]\np = \"{text}\"\n"), old, new);
        match want {
            Ok(after) => {
                let after = after.map(|after| format!("p = \"{after}\""));
                let found: Vec<_> = found.unwrap().into_iter().map(|c| c.after).collect();
                assert_eq!(found, Vec::from_iter(after), "{text}");
            }
            Err(why) => assert!(found.unwrap_err().contains(why), "{text}"),
        }
    }

    let manifest = r#"# "1" is the old requirement
[dependencies]
p = "1" # not this "1"
renamed = { package = "p", version = "1", features = ["a"] }
split = { package = "p",
    version = "1" }
p2 = { package = "p", version = "2" }
local = { package = "p", path = "p", version = "1" }
git = { package = "p", git = "https://example.com/p", version = "1" }
corp = { package = "p", registry = "corp", version = "1" }
io = { package = "p", registry = "crates-io", version = "1" }
inherited = { workspace = true }
q = "1"

[dev-dependencies]
p.version = "1"

[build_dependencies.p]
optional = false
default-features = false
version = "1"

[target.'cfg(unix)'.dev-dependencies]
p = "1"

[workspace]
dependencies = { p = "1", p1 = { package = "p", version = "1" } }
"#;
    let want = r#"# "1" is the old requirement
[dependencies]
p = "2" # not this "1"
renamed = { package = "p", version = "2", features = ["a"] }
split = { package = "p",
    version = "2" }
p2 = { package = "p", version = "2" }
local = { package = "p", path = "p", version = "1" }
git = { package = "p", git = "https://example.com/p", version = "1" }
corp = { package = "p", registry = "corp", version = "1" }
io = { package = "p", registry = "crates-io", version = "2" }
inherited = { workspace = true }
q = "1"

[dev-dependencies]
p.version = "2"

[build_dependencies.p]
optional = false
default-features = false
version = "2"

[target.'cfg(unix)'.dev-dependencies]
p = "2"

[workspace]
dependencies = { p = "2", p1 = { package = "p", version = "2" } }
"#;
    let mut lines: Vec<String> = manifest.lines().map(Into::into).collect();
    let changes = ask(manifest, "1.2.3", "2.3.1").unwrap();
    assert!(changes.is_sorted_by(|a, b| a.line < b.line), "{changes:?}");
    for change in changes {
        let line = &mut lines[change.line as usize - 1];
        assert_eq!(
            (&change.path[..], &change.before),
            ("app/Cargo.toml", &*line)
        );
        *line = change.after;
    }
    assert_eq!(lines.join("\n") + "\n", want);

    for text in ["'1'", r#""\u0031""#, r#""""1""""#] {
        let found = ask(&format!("[dependencies]\np = {text}\n"), "1.2.3", "2.3.1");
        let why = "app/Cargo.toml:2: taka does not rewrite this text";
        assert_eq!(found.unwrap_err(), why, "{text}");
    }
}
