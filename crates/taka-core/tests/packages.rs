//! What Cargo, npm, pnpm, pip and uv projects must all answer alike.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use taka_core::cargo::Cargo;
use taka_core::config;
use taka_core::ecosystem::{Ecosystem, Env, Net};
use taka_core::engine::{self, Mode};
use taka_core::fetch::FixtureFetch;
use taka_core::npm::Npm;
use taka_core::pypi::Pypi;
use taka_core::report::Report;

/// In place of a content: a symbolic link, which taka does not read.
const LINK: &str = "a link";

type Row<'a> = (&'a dyn Ecosystem, &'a [(&'a str, &'a str)]);

/// The report on a repository of these files, and what was asked of the network.
fn scanned(ecosystem: &dyn Ecosystem, files: &[(&str, &str)]) -> (Report, Vec<String>) {
    let root = tempfile::tempdir().unwrap();
    for (path, content) in files {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        if *content == LINK {
            symlink("elsewhere", path).unwrap();
        } else {
            fs::write(path, content).unwrap();
        }
    }
    let config = config::load(root.path(), None).unwrap();
    let http = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/http/cargo");
    let fetch = FixtureFetch::new(&http);
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let report = engine::run(root.path(), &config, &[ecosystem], &net, Mode::Plan);
    let sent = fetch.requests().into_iter().map(|r| {
        let body = String::from_utf8_lossy(r.body.as_deref().unwrap_or_default()).into_owned();
        format!("{} {body}", r.url)
    });
    (report, sent.collect())
}

/// A file that could say where packages come from, and that taka did not read or understand,
/// counts as saying elsewhere.
#[test]
fn a_private_name_stays_home_when_settings_cannot_be_read() {
    let crates = "[package]\nname = \"m\"\n[dependencies]\nacme-secret = \"=1.0.0\"\n";
    let node = r#"{"dependencies": {"acme-secret": "1.0.0"}}"#;
    let python = "[project]\ndependencies = [\"acme-secret==1.0.0\"]\n";
    let index = "[[index]]\nurl = \"https://corp.example/simple\"\n";
    let npm = Npm::default();
    let rows: &[Row] = &[
        (
            &Cargo::default(),
            &[(".cargo/config.toml", LINK), ("m/Cargo.toml", crates)],
        ),
        (
            &Cargo::default(),
            &[(".cargo/config.toml", "a = "), ("m/Cargo.toml", crates)],
        ),
        (
            &Cargo::default(),
            &[
                (".cargo/config.toml", "include = [\"corp.toml\"]"),
                ("m/Cargo.toml", crates),
            ],
        ),
        (
            &Cargo::default(),
            &[
                ("Cargo.toml", "[patch.crates-io\n"),
                ("m/Cargo.toml", crates),
            ],
        ),
        // Redefined: cargo goes there without a `replace-with`.
        (
            &Cargo::default(),
            &[
                (
                    ".cargo/config.toml",
                    "[source.crates-io]\nregistry = \"sparse+https://mirror.example/index/\"\n",
                ),
                ("m/Cargo.toml", crates),
            ],
        ),
        (&npm, &[(".npmrc", LINK), ("m/package.json", node)]),
        (
            &npm,
            &[
                ("pnpm-workspace.yaml", "registries: ["),
                ("m/package.json", node),
            ],
        ),
        (&npm, &[("package.json", "{"), ("m/package.json", node)]),
        (
            &Pypi,
            &[
                (
                    "requirements.txt",
                    "-c constraints.txt\nacme-secret==1.0.0\n",
                ),
                ("constraints.txt", LINK),
            ],
        ),
        // Missing, outside the root, or under a name taka does not read.
        (
            &Pypi,
            &[(
                "requirements.txt",
                "-r requirements-gone.txt\nacme-secret==1.0.0\n",
            )],
        ),
        (
            &Pypi,
            &[(
                "requirements.txt",
                "-r ../requirements.txt\nacme-secret==1.0.0\n",
            )],
        ),
        (
            &Pypi,
            &[
                ("requirements.txt", "-r base.in\nacme-secret==1.0.0\n"),
                ("base.in", ""),
            ],
        ),
        (
            &Pypi,
            &[
                (
                    "pyproject.toml",
                    "[project]\nname = 3\n[tool.uv.workspace]\n",
                ),
                ("m/pyproject.toml", python),
            ],
        ),
        (&Pypi, &[("uv.toml", index), ("m/pyproject.toml", python)]),
        (
            &Pypi,
            &[
                ("uv.toml", LINK),
                ("m/requirements.txt", "acme-secret==1.0.0\n"),
            ],
        ),
        (
            &Pypi,
            &[
                (
                    "pip.conf",
                    "[install]\nextra_index_url = https://corp.example\n",
                ),
                ("m/requirements.txt", "acme-secret==1.0.0\n"),
            ],
        ),
    ];
    for (ecosystem, files) in rows {
        let (report, sent) = scanned(*ecosystem, files);
        let found: Vec<_> = report
            .dependencies
            .iter()
            .map(|d| (d.dependency.name.as_str(), d.finding.rule.as_str()))
            .collect();
        assert_eq!(found, [("acme-secret", "source-not-assessed")], "{files:?}");
        assert!(
            sent.iter().all(|r| !r.contains("acme")),
            "{files:?}: {sent:?}"
        );
    }
}

/// A declaration the lock file lacks is judged at its exact version, else unresolved; one
/// locked only for another package is direct; a foreign one is not hidden behind a public
/// package of its name.
#[test]
fn a_lock_file_that_is_behind_its_manifest() {
    let crates = "[package]\nname = \"app\"\n[dependencies]\nexact = \"=1.0.0\"\ngone = \"1\"\ndeep = \"1\"\n\
                  fork = { git = \"https://example.com/fork\" }\nother = \"=2.0.0\"\n";
    let io = "source = \"registry+https://github.com/rust-lang/crates.io-index\"";
    let crates_lock = format!(
        "version = 4\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"fork\"]\n\
         [[package]]\nname = \"fork\"\nversion = \"1.0.0\"\n{io}\n\
         [[package]]\nname = \"deep\"\nversion = \"1.0.0\"\n{io}\n\
         [[package]]\nname = \"other\"\nversion = \"1.0.0\"\n{io}\n"
    );
    let node = "{\"dependencies\": {\n\n\n\"exact\": \"1.0.0\",\n\"gone\": \"^1\",\n\"deep\": \"^1\",\n\
                \"fork\": \"git+https://example.com/fork\",\n\"other\": \"2.0.0\"}}";
    let npm_lock = r#"{"lockfileVersion": 3, "packages": {
"": {"dependencies": {"fork": "^1"}},
"node_modules/deep": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/deep/-/deep-1.0.0.tgz"},
"node_modules/fork": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/fork/-/fork-1.0.0.tgz"},
"node_modules/other": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/other/-/other-1.0.0.tgz"}}}"#;
    let pnpm_lock = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      fork:\n        \
                     specifier: ^1\n        version: 1.0.0\npackages:\n  deep@1.0.0: {}\n  fork@1.0.0: {}\n  other@1.0.0: {}\n";
    let python = "[project]\ndependencies = [\n\n\"exact==1.0.0\",\n\"gone>=1\",\n\"deep>=1\",\n\"fork\",\n\"other==2.0.0\"]\n\
                  [tool.uv.sources]\nfork = { git = \"https://example.com/fork\" }\n";
    let pypi = "source = { registry = \"https://pypi.org/simple\" }";
    let uv_lock = format!(
        "version = 1\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\ndependencies = [{{ name = \"fork\" }}]\n\
         [[package]]\nname = \"fork\"\nversion = \"1.0.0\"\n{pypi}\n\
         [[package]]\nname = \"deep\"\nversion = \"1.0.0\"\n{pypi}\n\
         [[package]]\nname = \"other\"\nversion = \"1.0.0\"\n{pypi}\n"
    );
    let npm = Npm::default();
    let rows: [(&dyn Ecosystem, _, _, _, &str); 4] = [
        (
            &Cargo::default(),
            "Cargo.toml",
            crates,
            "Cargo.lock",
            &crates_lock,
        ),
        (&npm, "package.json", node, "package-lock.json", npm_lock),
        (&npm, "package.json", node, "pnpm-lock.yaml", pnpm_lock),
        (&Pypi, "pyproject.toml", python, "uv.lock", &uv_lock),
    ];
    for (ecosystem, manifest, declared, lock, locked) in rows {
        let (report, _) = scanned(ecosystem, &[(manifest, declared), (lock, locked)]);
        let mut found: Vec<String> = report
            .dependencies
            .iter()
            .map(|d| {
                let dep = &d.dependency;
                let at = dep.location.as_ref().unwrap();
                let line = if at.path == Path::new(manifest) {
                    at.line
                } else {
                    0
                };
                let version = dep.reference.version.as_deref().unwrap_or("-");
                let reason = dep.foreign.as_deref().or(dep.unresolved_reason.as_deref());
                let transitive = if dep.transitive { "transitive" } else { "" };
                let reason = reason.map_or("", |r| r.split(" from ").next().unwrap_or(r));
                format!("{line} {} {version} {transitive}{reason}", dep.name)
            })
            .collect();
        found.sort();
        let gone = format!("5 gone - not in {lock}");
        let want = [
            "0 fork 1.0.0 ",
            "0 other 1.0.0 transitive",
            "4 exact 1.0.0 ",
            &gone,
            "6 deep 1.0.0 ",
            "7 fork - not",
            "8 other 2.0.0 ",
        ];
        assert_eq!(found, want, "{lock}");
    }
}
