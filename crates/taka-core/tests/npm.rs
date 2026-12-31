//! npm and pnpm: what is read from their files, and the engine over recorded answers.

use std::fs;
use std::path::{Path, PathBuf};

use taka_core::config;
use taka_core::discovery::{Discovered, discover};
use taka_core::ecosystem::{Ecosystem, Env, Net};
use taka_core::engine::{self, Mode};
use taka_core::fetch::{Fetch, FetchError, FixtureFetch, Request, Response};
use taka_core::model::{Dependency, Fact, fact};
use taka_core::npm::Npm;
use taka_core::plan;
use taka_core::policy::Action;
use taka_core::report::{DependencyReport, Report};

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// What discovery finds in a repository of these files.
fn read(files: &[(&str, &str)]) -> Discovered {
    let root = tempfile::tempdir().unwrap();
    for (path, content) in files {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    let config = config::load(root.path(), None).unwrap();
    discover(root.path(), &config, &[&Npm::default()])
}

/// `path:line name version`, then `transitive`, `foreign` or `unresolved` when it is.
fn line(dep: &Dependency) -> String {
    let at = dep.location.as_ref().unwrap();
    let version = dep.reference.version.as_deref().unwrap_or("-");
    let mut text = format!("{}:{} {} {version}", at.path.display(), at.line, dep.name);
    for (is, word) in [
        (dep.transitive, " transitive"),
        (dep.foreign.is_some(), " foreign"),
        (dep.reference.unresolved, " unresolved"),
    ] {
        if is {
            text += word;
        }
    }
    text
}

fn lines(files: &[(&str, &str)]) -> Vec<String> {
    let found = read(files);
    assert!(found.errors.is_empty(), "{:?}", found.errors);
    found.dependencies.iter().map(line).collect()
}

#[test]
fn package_lock_packages() {
    let lock = r#"{
  "lockfileVersion": 2,
  "packages": {
    "": {"dependencies": {"a": "1", "alias": "npm:real@1", "linked": "*"}, "devDependencies": {"@s/dev": "1"}},
    "node_modules/@s/dev": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@s/dev/-/dev-1.0.0.tgz"},
    "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
    "node_modules/a/node_modules/b": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/b/-/b-2.0.0.tgz"},
    "node_modules/a/node_modules/c": {"version": "3.0.0", "inBundle": true},
    "node_modules/alias": {"name": "real", "version": "1.0.0", "resolved": "https://registry.npmjs.org/real/-/real-1.0.0.tgz"},
    "node_modules/b": {"version": "1.0.0", "resolved": "https://registry.yarnpkg.com/b/-/b-1.0.0.tgz"},
    "node_modules/git": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/git.git#abc"},
    "node_modules/linked": {"resolved": "packages/linked", "link": true},
    "node_modules/out": {"resolved": "../out", "link": true},
    "node_modules/tar-in": {"version": "1.0.0", "resolved": "file:vendor/in.tgz"},
    "node_modules/tar-out": {"version": "1.0.0", "resolved": "file:../out.tgz"},
    "node_modules/unsaid": {"version": "1.0.0"},
    "packages/linked": {"name": "linked", "version": "1.0.0", "dependencies": {"b": "2"}},
    "packages/linked/node_modules/b": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/b/-/b-2.0.0.tgz"}
  },
  "dependencies": {"a": {"version": "1.0.0"}}
}"#;
    // The workspace member's manifest speaks for what it declares.
    let member = "{\n  \"dependencies\": {\n    \"b\": \"2\"\n  }\n}\n";
    let found = lines(&[
        ("package-lock.json", lock),
        ("packages/linked/package.json", member),
    ]);
    assert_eq!(
        found,
        [
            "package-lock.json:5 @s/dev 1.0.0",
            "package-lock.json:6 a 1.0.0",
            "package-lock.json:7 b 2.0.0 transitive",
            "package-lock.json:8 c 3.0.0 transitive",
            "package-lock.json:9 real 1.0.0",
            "package-lock.json:10 b 1.0.0 transitive foreign",
            "package-lock.json:11 git 1.0.0 transitive foreign",
            "package-lock.json:13 out - transitive foreign",
            "package-lock.json:15 tar-out 1.0.0 transitive foreign",
            "package-lock.json:16 unsaid 1.0.0 transitive",
            "packages/linked/package.json:3 b 2.0.0",
        ]
    );
}

#[test]
fn pnpm_lock_keys() {
    let v9 = r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '@s/peer':
        specifier: 1
        version: 1.0.0(react@18.0.0)
      alias:
        specifier: npm:real@1
        version: real@1.0.0
      out:
        specifier: link:../out
        version: link:../out
  packages/member:
    devDependencies:
      root:
        specifier: workspace:*
        version: link:../..
packages:
  '@s/peer@1.0.0':
    resolution: {integrity: sha512-a}
  real@1.0.0:
    resolution: {integrity: sha512-b}
  local@file:vendor/local:
    resolution: {directory: vendor/local, type: directory}
  away@file:../away:
    resolution: {directory: ../away, type: directory}
  mirrored@1.0.0:
    resolution: {integrity: sha512-c, tarball: https://npm.acme.example/mirrored.tgz}
  listed@1.0.0:
    resolution: {integrity: sha512-d, tarball: https://registry.npmjs.org/listed/-/listed-1.0.0.tgz}
  git@https://codeload.github.com/o/git/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/o/git/tar.gz/abc}
    version: 1.0.0
"#;
    assert_eq!(
        lines(&[("pnpm-lock.yaml", v9)]),
        [
            "pnpm-lock.yaml:12 out - foreign",
            "pnpm-lock.yaml:20 @s/peer 1.0.0",
            "pnpm-lock.yaml:22 real 1.0.0",
            "pnpm-lock.yaml:26 away - transitive foreign",
            "pnpm-lock.yaml:28 mirrored 1.0.0 transitive foreign",
            "pnpm-lock.yaml:30 listed 1.0.0 transitive",
            "pnpm-lock.yaml:32 git 1.0.0 transitive foreign",
        ]
    );
    // A single project of version 6 has no `importers`.
    let v6 = r#"lockfileVersion: '6.0'
dependencies:
  '@s/peer':
    specifier: 1
    version: 1.0.0(react@18.0.0)
packages:
  /@s/peer@1.0.0(react@18.0.0):
    resolution: {integrity: sha512-a}
  /@s/peer@1.0.0(react@17.0.0):
    resolution: {integrity: sha512-a}
  /react@18.0.0:
    resolution: {integrity: sha512-b}
  npm.acme.example/private@1.0.0:
    resolution: {integrity: sha512-c}
"#;
    assert_eq!(
        lines(&[("pnpm-lock.yaml", v6)]),
        [
            "pnpm-lock.yaml:7 @s/peer 1.0.0",
            "pnpm-lock.yaml:11 react 18.0.0 transitive",
            "pnpm-lock.yaml:13 npm.acme.example/private 1.0.0 transitive foreign",
        ]
    );
}

/// pnpm 13 names `projects`, writes a dependency whose version follows as its specifier alone,
/// and puts the checksum beside the resolution.
#[test]
fn pnpm_13_projects() {
    let lock = r#"---
lockfileVersion: '9.0'
importers:
  .: {}
---
{
  "lockfileVersion": "13.0",
  "catalogs": {"default": {"cat": {"specifier": "^1", "version": "1.0.0"}}},
  "projects": {
    ".": {
      "dependencies": {
        "exact": "1.0.0",
        "alias": "npm:real@1.0.0",
        "cat": "catalog:",
        "member": "workspace:*",
        "out": "link:../out",
        "range": {"specifier": "^1", "version": "1.0.0"},
      },
    },
  },
  "packages": {
    "cat@1.0.0": {"integrity": "sha512-c"},
    "exact@1.0.0": {"integrity": "sha512-a"},
    "range@1.0.0": {"integrity": "sha512-d"},
    "real@1.0.0": {"integrity": "sha512-b"},
    "tar@1.0.0": {"integrity": "sha512-e", "resolution": {"tarball": "https://npm.acme.example/tar.tgz"}},
  },
}
"#;
    let found = read(&[("pnpm-lock.yaml", lock)]);
    assert!(found.errors.is_empty(), "{:?}", found.errors);
    assert!(found.dependencies[1].reference.pin.is_some());
    assert_eq!(
        found.dependencies.iter().map(line).collect::<Vec<_>>(),
        [
            "pnpm-lock.yaml:16 out - foreign",
            "pnpm-lock.yaml:22 cat 1.0.0",
            "pnpm-lock.yaml:23 exact 1.0.0",
            "pnpm-lock.yaml:24 range 1.0.0",
            "pnpm-lock.yaml:25 real 1.0.0",
            "pnpm-lock.yaml:26 tar 1.0.0 transitive foreign",
        ]
    );
}

#[test]
fn unread_lockfile_versions_are_errors() {
    let manifest = r#"{"dependencies": {"a": "1.0.0"}}"#;
    let found = read(&[
        ("package-lock.json", r#"{"lockfileVersion": 1}"#),
        ("pnpm-lock.yaml", "lockfileVersion: 5.4\n"),
        ("package.json", manifest),
        ("packages/member/package.json", manifest),
    ]);
    // Nothing is looked up for what those lock files cover.
    assert_eq!(found.dependencies.len(), 2);
    for dep in &found.dependencies {
        assert!(dep.reference.unresolved && dep.reference.version.is_none());
        assert_eq!(dep.unresolved_reason.as_deref(), Some("lockfile not read"));
    }
    let errors: Vec<&str> = found.errors.iter().map(|e| e.message.as_str()).collect();
    assert_eq!(
        errors,
        [
            "lockfileVersion 1 is not read",
            "lockfileVersion 5.4 is not read"
        ]
    );
}

/// Each level of a directory is searched for each dependency: a crafted one would take hours.
#[test]
fn an_absurdly_deep_directory_is_an_error() {
    let deep = "a/".repeat(101);
    let npm = format!(r#"{{"lockfileVersion": 3, "packages": {{"{deep}a": {{}}}}}}"#);
    let pnpm = format!("lockfileVersion: '9.0'\nimporters:\n  {deep}a: {{}}\n");
    for (name, lock) in [("package-lock.json", npm), ("pnpm-lock.yaml", pnpm)] {
        let error = Npm::default().extract(Path::new(name), &lock);
        assert!(error.unwrap_err().contains("deeper than"), "{name}");
    }
}

/// What a lock file does not account for is judged as without one; the project's own code, which
/// it links, is accounted for and never asked by name.
#[test]
fn declarations_a_lockfile_lacks_are_judged() {
    let lock = r#"{"lockfileVersion": 3, "packages": {
  "": {"dependencies": {"member": "*"}},
  "node_modules/member": {"resolved": "packages/member", "link": true},
  "packages/member": {"version": "1.0.0"}
}}"#;
    let manifest = r#"{"dependencies": {
  "member": "*",
  "left-pad": "1.3.0",
  "@acme/added": "1.0.0"
}}"#;
    let pnpm = r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      member:
        specifier: workspace:*
        version: link:packages/member
      gone:
        specifier: ^1
        version: 1.0.0
      inside:
        specifier: file:vendor
        version: file:vendor
      cat:
        specifier: 'catalog:'
      bare: {}
packages:
  inside@file:vendor:
    resolution: {directory: vendor, type: directory}
"#;
    let second = r#"{"dependencies": {
  "member": "workspace:*",
  "gone": "^1",
  "inside": "*",
  "cat": "catalog:",
  "bare": "1.0.0"
}}"#;
    assert_eq!(
        lines(&[
            ("package-lock.json", lock),
            ("package.json", manifest),
            (".npmrc", "@acme:registry=https://npm.acme.example/\n"),
            ("p/pnpm-lock.yaml", pnpm),
            ("p/package.json", second),
        ]),
        [
            "p/package.json:3 gone - unresolved",
            "p/package.json:5 cat - unresolved",
            "p/package.json:6 bare 1.0.0",
            "package.json:3 left-pad 1.3.0",
            "package.json:4 @acme/added 1.0.0 foreign",
        ]
    );
}

/// A package locked for another one speaks for a declaration only when its range takes it.
#[test]
fn a_transitive_package_outside_the_range_does_not_answer() {
    let lock = r#"{"lockfileVersion": 3, "packages": {
  "": {},
  "node_modules/a": {"version": "1.0.0"},
  "node_modules/b": {"version": "1.3.0"},
  "node_modules/c": {"version": "1.0.0"}
}}"#;
    let manifest = r#"{"dependencies": {
  "a": "^2.0.0",
  "b": "1.2",
  "c": " ^1.0.0 "
}}"#;
    assert_eq!(
        lines(&[("package-lock.json", lock), ("package.json", manifest)]),
        [
            "package-lock.json:3 a 1.0.0 transitive",
            "package-lock.json:4 b 1.3.0 transitive",
            "package.json:2 a - unresolved",
            "package.json:3 b - unresolved",
            "package.json:4 c 1.0.0",
        ]
    );
}

/// The settings beside a lock file hold for the manifests below it, locked yet or not.
#[test]
fn settings_beside_a_lockfile_reach_the_manifests_below() {
    for (name, content) in [
        (".npmrc", "@acme:registry=https://npm.acme.example/\n"),
        (
            "pnpm-workspace.yaml",
            "registries:\n  '@acme': https://npm.acme.example/\n",
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let member = root.path().join("frontend/packages/a");
        fs::create_dir_all(&member).unwrap();
        let lock = "lockfileVersion: '9.0'\nimporters:\n  packages/a: {}\n";
        fs::write(root.path().join("frontend/pnpm-lock.yaml"), lock).unwrap();
        fs::write(root.path().join("frontend").join(name), content).unwrap();
        let manifest = r#"{"dependencies": {"@acme/added": "1.0.0"}}"#;
        fs::write(member.join("package.json"), manifest).unwrap();
        let fetch = FixtureFetch::new(&fixtures("http/npm"));
        let config = config::load(root.path(), None).unwrap();
        let env = Env::new();
        let net = Net {
            fetch: &fetch,
            github_api_url: &config.github_api_url,
            now: "2026-12-31T00:00:00Z".parse().unwrap(),
            env: &env,
        };
        let report = engine::run(root.path(), &config, &[&Npm::default()], &net, Mode::Plan);
        let added = find(&report, "@acme/added");
        assert_eq!(added.finding.rule, "source-not-assessed", "{name}");
        assert!(fetch.requests().is_empty(), "{name}");
    }
}

/// Even a scope that another file sends to npm may be private there.
#[test]
fn unread_settings_keep_every_name_home() {
    let found = read(&[
        (
            "pnpm-workspace.yaml",
            "registries:\n  '@acme': https://registry.npmjs.org/\n",
        ),
        ("app/pnpm-workspace.yaml", "["),
        (
            "app/package.json",
            r#"{"dependencies": {"@acme/private": "1.0.0"}}"#,
        ),
    ]);
    assert_eq!(
        found.dependencies.iter().map(line).collect::<Vec<_>>(),
        ["app/package.json:1 @acme/private 1.0.0 foreign"]
    );
}

/// A bundled package is no more public than what bundles it.
#[test]
fn bundled_packages_follow_their_parent() {
    let lock = r#"{"lockfileVersion": 3, "packages": {
  "node_modules/tar": {"version": "1.0.0", "resolved": "file:vendor/tar.tgz"},
  "node_modules/tar/node_modules/a": {"version": "1.0.0", "inBundle": true},
  "node_modules/@acme/b": {"version": "1.0.0"},
  "node_modules/@acme/b/node_modules/c": {"version": "1.0.0", "inBundle": true},
  "node_modules/@acme/b/node_modules/c/node_modules/d": {"version": "1.0.0", "inBundle": true, "resolved": "https://registry.npmjs.org/d/-/d-1.0.0.tgz"}
}}"#;
    let npmrc = "\u{feff}@acme:registry=https://npm.acme.example/\n";
    assert_eq!(
        lines(&[("package-lock.json", lock), (".npmrc", npmrc)]),
        [
            "package-lock.json:3 a 1.0.0 transitive foreign",
            "package-lock.json:4 @acme/b 1.0.0 transitive foreign",
            "package-lock.json:5 c 1.0.0 transitive foreign",
            "package-lock.json:6 d 1.0.0 transitive foreign",
        ]
    );
}

#[test]
fn pnpm_workspace_registries() {
    let manifest = r#"{"dependencies": {"a": "1.0.0", "@s/b": "1.0.0"}}"#;
    let read = |workspace: &str| {
        lines(&[
            ("pnpm-workspace.yaml", workspace),
            ("package.json", manifest),
        ])
    };
    let scoped = [
        "package.json:1 @s/b 1.0.0 foreign",
        "package.json:1 a 1.0.0",
    ];
    let default = [
        "package.json:1 @s/b 1.0.0",
        "package.json:1 a 1.0.0 foreign",
    ];
    assert_eq!(
        read("registries:\n  '@s': https://npm.acme.example/\n"),
        scoped
    );
    assert_eq!(
        read("registries:\n  https://npm.acme.example/:\n    scopes: ['@s']\n"),
        scoped
    );
    assert_eq!(
        read(
            "registry: https://npm.acme.example/\nregistries:\n  '@s': https://registry.npmjs.org/\n"
        ),
        default
    );
    assert_eq!(
        read(
            "registries:\n  default: https://npm.acme.example/\n  '@s': https://registry.npmjs.org/\n"
        ),
        default
    );
    assert_eq!(
        read("packages: ['a']\n# only\n"),
        ["package.json:1 @s/b 1.0.0", "package.json:1 a 1.0.0"]
    );
}

#[test]
fn another_default_registry_sends_no_pnpm_name() {
    let root = tempfile::tempdir().unwrap();
    let repo = fixtures("repos/pnpm-locked");
    for name in ["package.json", "pnpm-lock.yaml"] {
        fs::copy(repo.join(name), root.path().join(name)).unwrap();
    }
    let npmrc = "registry=https://npm.acme.example/\n";
    fs::write(root.path().join(".npmrc"), npmrc).unwrap();
    let fetch = FixtureFetch::new(&fixtures("http/npm"));
    let config = config::load(root.path(), None).unwrap();
    let env = Env::new();
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &env,
    };
    let report = engine::run(root.path(), &config, &[&Npm::default()], &net, Mode::Plan);
    assert_eq!(report.dependencies.len(), 4);
    for dep in &report.dependencies {
        assert_eq!(dep.finding.rule, "source-not-assessed");
    }
    assert!(fetch.requests().is_empty());
}

/// One full document, larger than what other sources may answer.
struct Large;

impl Fetch for Large {
    fn send(&self, _: &Request) -> Result<Response, FetchError> {
        let readme = "a".repeat(33 * 1024 * 1024);
        let body = format!(r#"{{"versions": {{"1.0.0": {{}}}}, "readme": "{readme}"}}"#);
        Ok(Response {
            status: 200,
            headers: Vec::new(),
            body: body.into_bytes(),
        })
    }
}

#[test]
fn a_very_large_package_document_is_read() {
    let env = Env::new();
    let net = Net {
        fetch: &Large,
        github_api_url: "https://api.github.com",
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &env,
    };
    let dep = Npm::default().parse_arg("vite@1.0.0").unwrap();
    assert_eq!(Npm::default().versions(&dep, &net).unwrap().len(), 1);
}

/// Without a lockfile, and with the registry the project's `.npmrc` names.
#[test]
fn manifest_specs_and_npmrc() {
    let manifest = r#"{
  "dependencies": {
    "exact": "1.2.3",
    "range": "^1.2.3",
    "tag": "latest",
    "alias": "npm:@s/real@2.0.0",
    "git": "git+https://token@example.com/o/r.git",
    "short": "o/r#v1",
    "out": "file:../out",
    "in": "link:./in",
    "member": "workspace:*",
    "@acme/private": "1.0.0"
  },
  "peerDependencies": {"peer": "1.0.0"}
}"#;
    let npmrc = "; scopes\n@acme:registry = \"https://npm.acme.example/\"\n";
    assert_eq!(
        lines(&[("package.json", manifest), (".npmrc", npmrc)]),
        [
            "package.json:3 exact 1.2.3",
            "package.json:4 range - unresolved",
            "package.json:5 tag - unresolved",
            "package.json:6 @s/real 2.0.0",
            "package.json:7 git - foreign",
            "package.json:8 short - foreign",
            "package.json:9 out - foreign",
            "package.json:12 @acme/private 1.0.0 foreign",
        ]
    );
    // A lock file's `resolved` wins; only what it leaves out is the `.npmrc`'s to say.
    let lock = r#"{"lockfileVersion": 3, "packages": {
  "node_modules/@acme/unsaid": {"version": "1.0.0"},
  "node_modules/@acme/unsaid/node_modules/in": {"version": "1.0.0", "inBundle": true},
  "node_modules/@acme/said": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@acme/said/-/said-1.0.0.tgz"}
}}"#;
    assert_eq!(
        lines(&[("package-lock.json", lock), (".npmrc", npmrc)]),
        [
            "package-lock.json:2 @acme/unsaid 1.0.0 transitive foreign",
            "package-lock.json:3 in 1.0.0 transitive foreign",
            "package-lock.json:4 @acme/said 1.0.0 transitive",
        ]
    );
    // Another default registry takes every package but a scope sent back to npm.
    let manifest = r#"{"dependencies": {"a": "1.0.0", "@s/b": "1.0.0"}}"#;
    let found = lines(&[
        (".npmrc", "registry=https://npm.acme.example/\n"),
        ("app/.npmrc", "@s:registry=https://registry.npmjs.org/\n"),
        ("app/package.json", manifest),
    ]);
    assert_eq!(
        found,
        [
            "app/package.json:1 @s/b 1.0.0",
            "app/package.json:1 a 1.0.0 foreign"
        ]
    );
}

#[test]
fn a_very_large_pnpm_lock_is_read() {
    let mut lock = String::from("lockfileVersion: '9.0'\npackages:\n");
    let mut snapshots = String::from("snapshots:\n");
    for n in 0..8000 {
        lock += &format!(
            "  p{n}@1.0.0:\n    resolution: {{integrity: sha512-{n:088}}}\n    engines: {{node: '>=8'}}\n"
        );
        snapshots += &format!(
            "  p{n}@1.0.0:\n    dependencies:\n      a: 1.0.0\n      b: 1.0.0\n      c: 1.0.0\n      d: 1.0.0\n"
        );
    }
    lock += &snapshots;
    let found = Npm::default()
        .extract(Path::new("pnpm-lock.yaml"), &lock)
        .unwrap();
    assert_eq!(found.len(), 8000);
}

#[test]
fn check_takes_a_name_and_a_version() {
    for (arg, name) in [("chalk@5.6.1", "chalk"), ("@s/a@1.0.0", "@s/a")] {
        assert_eq!(Npm::default().parse_arg(arg).unwrap().name, name);
    }
    for arg in ["chalk", "@s/a", "chalk@^5", "../x@1.0.0"] {
        assert_eq!(Npm::default().parse_arg(arg), None, "{arg}");
    }
}

fn find<'a>(report: &'a Report, name: &str) -> &'a DependencyReport {
    let found = report
        .dependencies
        .iter()
        .find(|d| d.dependency.name == name);
    found.unwrap_or_else(|| panic!("{name} is not in the report"))
}

/// Plans a repository, and checks what both lockfiles must give. The lockfile's name is what
/// `apply` would have to write.
fn planned(repo: &str, lockfile: &str, foreign: &[&str]) {
    let root = fixtures(repo);
    let fetch = FixtureFetch::new(&fixtures("http/npm"));
    let config = config::load(&root, None).unwrap();
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-31T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let mut report = engine::run(&root, &config, &[&Npm::default()], &net, Mode::Plan);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.dependencies.len(), 2 + foreign.len());

    let direct = find(&report, "mkdirp");
    assert_eq!(line(&direct.dependency), "package.json:4 mkdirp 0.5.1");
    assert_eq!(direct.facts[fact::PINNED], Fact::Bool(true));
    assert_eq!(direct.facts[fact::WITHDRAWN], Fact::Bool(true));
    assert_eq!(direct.finding.action, Action::Review);
    assert_eq!(direct.proposal.as_ref().unwrap().version, "0.5.6");

    let transitive = find(&report, "chalk");
    assert!(transitive.dependency.transitive);
    assert_eq!(transitive.facts[fact::MALICIOUS], Fact::Bool(true));
    assert_eq!(transitive.finding.action, Action::Block);
    assert_eq!(transitive.advisories[0].id, "MAL-2025-46969");

    let requests = fetch.requests();
    // Versions and dates come from one document, parsed once a run.
    let documents = requests.iter().filter(|r| r.url.ends_with("/mkdirp"));
    assert_eq!(documents.count(), 1);
    for name in foreign {
        let dep = find(&report, name);
        assert_eq!(dep.finding.rule, "source-not-assessed");
        for request in &requests {
            let body = String::from_utf8_lossy(request.body.as_deref().unwrap_or_default());
            assert!(!request.url.contains(name), "{}", request.url);
            assert!(!body.contains(name), "{body}");
        }
    }

    let plan = plan::build(&root, &mut report, &config, &[&Npm::default()], &[], &net).unwrap();
    assert!(plan.edits.is_empty());
    let reason = format!("taka does not write {lockfile} yet");
    assert!(
        plan.skipped.iter().any(|s| s.reason == reason),
        "{:?}",
        plan.skipped
    );
}

#[test]
fn npm_project() {
    planned("repos/npm-locked", "package-lock.json", &["@acme/secret"]);
}

#[test]
fn pnpm_project() {
    planned(
        "repos/pnpm-locked",
        "pnpm-lock.yaml",
        &["@acme/secret", "patched"],
    );
}
