//! pip and uv: the files read, and two projects over recorded answers.

use std::path::{Path, PathBuf};

use taka_core::config;
use taka_core::discovery::discover;
use taka_core::ecosystem::{Ecosystem, Env, Net};
use taka_core::engine::{self, Mode};
use taka_core::fetch::FixtureFetch;
use taka_core::model::{Dependency, Fact, PinSource, fact};
use taka_core::plan;
use taka_core::policy::Action;
use taka_core::pypi::Pypi;
use taka_core::report::{DependencyReport, Report};

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// One line per dependency: name, version, then what else is said of it.
fn said(path: &str, content: &str) -> Vec<String> {
    let found = Pypi.extract(Path::new(path), content).unwrap();
    found.iter().map(line).collect()
}

fn line(dep: &Dependency) -> String {
    let version = dep.reference.version.as_deref().unwrap_or("-");
    let at = dep.location.as_ref().unwrap().line;
    let mut line = format!("{at} {} {version}", dep.name);
    for (flag, said) in [
        (dep.reference.pin.is_some(), "pinned"),
        (dep.reference.unresolved, "unresolved"),
        (dep.foreign.is_some(), "foreign"),
        (dep.transitive, "transitive"),
    ] {
        if flag {
            line = format!("{line} {said}");
        }
    }
    line
}

#[test]
fn requirement_lines() {
    let content = r#"# a comment
-r base.txt
-c constraints.txt
-e ./local
./wheels/a.whl
--no-binary :all:
Typing_Extensions[x, y] == 4.1.0 ; python_version < "3.9"  # why
hashed==1.0 \
    --hash=sha256:aa \
    --hash=sha256:bb
    # via
    #   httpx
    #   requests
direct==2.0
    # via
    #   -r requirements.in
    #   requests
own==3.0 # via my-app (pyproject.toml)
inline==4.0 # via requests
loose>=1.0
wild==1.*
bare
url-dep @ https://token:secret@example.com/url-dep.tar.gz
git+https://token@example.com/o/repo.git@v1#egg=from_git
-e git+https://token@example.com
git+git@example.com:org/private.git
above==5.0
./vendor/x.whl
    # via foo
under==6.0 # via requests
-e ./pkg
    # via -r requirements.in
"#;
    let want = [
        "7 typing-extensions 4.1.0",
        "8 hashed 1.0 pinned transitive",
        "14 direct 2.0",
        "18 own 3.0",
        "19 inline 4.0 transitive",
        "20 loose - unresolved",
        "21 wild - unresolved",
        "22 bare - unresolved",
        "23 url-dep - foreign",
        "24 from-git - foreign",
        "25 example-com - foreign",
        "26 private-git - foreign",
        "27 above 5.0",
        "30 under 6.0 transitive",
    ];
    assert_eq!(said("requirements.txt", content), want);
    let deps = Pypi
        .extract(Path::new("requirements.txt"), content)
        .unwrap();
    assert!(!format!("{deps:?}").contains("token"));
    assert_eq!(deps[1].reference.pin_source, Some(PinSource::Inline));

    // A comment line ends a continuation, so the option after it holds.
    let content = "a==1.0 \\\n# note \\\n--index-url https://example.com/simple\n";
    assert_eq!(said("requirements.txt", content), ["1 a 1.0 foreign"]);

    // Another index anywhere in the file: no name of it is told to PyPI.
    for option in [
        "--index-url https://example.com/simple",
        "--extra-index-url=https://example.com/simple",
        "--find-links ./wheels",
        "-ihttps://example.com/simple",
        "--prefer-binary --extra-index-url https://example.com/simple",
        "--no-index --find-links=./wheels",
        "--pre --pypi-url=https://example.com/simple",
        "--prefer-binary -i https://example.com/simple",
        "--pre -f ./wheels",
    ] {
        let content = format!("a==1.0\n{option}\n");
        assert_eq!(said("requirements.txt", &content), ["1 a 1.0 foreign"]);
    }
}

#[test]
fn files_read() {
    for (path, read) in [
        ("requirements.txt", true),
        ("app/requirements-dev.txt", true),
        ("requirements/base.txt", true),
        ("requirements/sub/base.txt", false),
        ("constraints.txt", true),
        ("app/constraints-dev.txt", true),
        ("notes.txt", false),
        ("pyproject.toml", true),
        ("app/uv.lock", true),
        ("app/uv.toml", true),
        ("pip.conf", true),
    ] {
        assert_eq!(Pypi.matches(Path::new(path)), read, "{path}");
    }
}

#[test]
fn uv_lock_sources() {
    let package = |name: &str, source: &str| {
        format!("[[package]]\nname = \"{name}\"\nversion = \"1\"\nsource = {{ {source} }}\n")
    };
    let mut lock = String::from("version = 1\n");
    for (name, source) in [
        ("public", r#"registry = "https://pypi.org/simple""#),
        ("mirror", r#"registry = "https://example.com/simple""#),
        ("git", r#"git = "https://example.com/r""#),
        ("url", r#"url = "https://example.com/a.tar.gz""#),
        ("outside", r#"directory = "../../elsewhere""#),
        ("member", r#"editable = "packages/member""#),
        ("root", r#"virtual = ".""#),
        ("sibling", r#"path = "../sibling""#),
    ] {
        lock += &package(name, source);
    }
    let want = [
        "3 public 1 transitive",
        "7 mirror 1 foreign transitive",
        "11 git 1 foreign transitive",
        "15 url 1 foreign transitive",
        "19 outside 1 foreign transitive",
    ];
    // `sibling` is beside `app`, so still inside the root.
    assert_eq!(said("app/uv.lock", &lock), want);
    let error = Pypi.extract(Path::new("uv.lock"), "version = 2\n");
    assert_eq!(error.unwrap_err(), "version 2 is not read");
}

#[test]
fn pyproject_without_a_lockfile() {
    let content = r#"[project]
name = "My.App"
dependencies = ["Exact==1.0", "loose>=1", "fork", "sibling", "my-app[x]", "git+https://token@example.com/o/bare"]
[project.optional-dependencies]
x = ["extra===2.0"]
[dependency-groups]
dev = ["grouped==3.0", { include-group = "other" }]
[tool.uv.sources]
fork = [{ git = "https://example.com/fork" }]
sibling = { workspace = true }
"#;
    let want = [
        "3 exact 1.0",
        "3 loose - unresolved",
        "3 fork - unresolved foreign",
        "3 bare - foreign",
        "5 extra 2.0",
        "7 grouped 3.0",
    ];
    assert_eq!(said("pyproject.toml", content), want);
    let deps = Pypi.extract(Path::new("pyproject.toml"), content).unwrap();
    assert!(!format!("{deps:?}").contains("token"));
    for index in [
        "[[tool.uv.index]]\nurl = \"https://example.com\"",
        "[tool.uv]\nindex-url = \"https://example.com\"",
    ] {
        let content = format!("[project]\ndependencies = [\"a==1\"]\n{index}\n");
        assert_eq!(said("pyproject.toml", &content), ["2 a 1 foreign"]);
    }
}

fn plan_of(repo: &str) -> (Report, FixtureFetch, Vec<String>) {
    let root = fixtures("repos").join(repo);
    let config = config::load(&root, None).unwrap();
    let fetch = FixtureFetch::new(&fixtures("http/pypi"));
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-28T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let mut report = engine::run(&root, &config, &[&Pypi], &net, Mode::Plan);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let plan = plan::build(&root, &mut report, &config, &[&Pypi], &[], &net).unwrap();
    let skipped = plan.skipped.into_iter().map(|s| s.reason).collect();
    (report, fetch, skipped)
}

fn find<'a>(report: &'a Report, name: &str) -> &'a DependencyReport {
    let found = report
        .dependencies
        .iter()
        .find(|d| d.dependency.name == name);
    found.unwrap_or_else(|| panic!("{name} is not in the report"))
}

fn at(one: &DependencyReport) -> (String, u32) {
    let location = one.dependency.location.as_ref().unwrap();
    (location.path.display().to_string(), location.line)
}

/// The direct package gets the newest version that is not yanked, the transitive one its
/// advisory.
fn judged(report: &Report) {
    let requests = find(report, "requests");
    assert_eq!(requests.finding.rule, "vulnerable-current");
    assert_eq!(requests.facts[fact::PINNED], Fact::Bool(true));
    assert_eq!(requests.newest.as_deref(), Some("2.32.3"));
    let proposal = requests.proposal.as_ref().unwrap();
    assert_eq!(proposal.version, "2.32.3");
    assert_eq!(proposal.verdict.action, Action::Allow);
    assert_eq!(proposal.fixes, ["GHSA-9wx4-h78v-vm56"]);
    let idna = find(report, "idna");
    assert!(idna.dependency.transitive);
    assert_eq!(idna.finding.rule, "vulnerable-current");
    assert_eq!(idna.advisories[0].id, "GHSA-jjg7-2v4v-x38h");
}

#[test]
fn uv_project() {
    let (report, fetch, skipped) = plan_of("uv-app");
    assert_eq!(report.dependencies.len(), 3);
    judged(&report);
    assert_eq!(at(find(&report, "requests")), ("pyproject.toml".into(), 5));
    assert_eq!(at(find(&report, "idna")), ("uv.lock".into(), 5));
    let private = find(&report, "private-thing");
    assert_eq!(private.finding.rule, "source-not-assessed");
    for request in fetch.requests() {
        let body = String::from_utf8_lossy(request.body.as_deref().unwrap_or_default());
        assert!(!request.url.contains("private") && !body.contains("private"));
    }
    assert_eq!(skipped, ["taka does not write uv.lock yet"]);
}

#[test]
fn pip_compiled_requirements() {
    let (report, _, skipped) = plan_of("pip-compiled");
    assert_eq!(report.dependencies.len(), 2);
    judged(&report);
    assert_eq!(skipped, ["taka does not write requirements.txt yet"]);
}

/// A repository of these files.
fn repository(files: &[(&str, &str)]) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for (path, content) in files {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    root
}

/// One line per dependency of the repository, after its files spoke for each other.
fn discovered(files: &[(&str, &str)]) -> Vec<String> {
    let root = repository(files);
    let config = config::load(root.path(), None).unwrap();
    let found = discover(root.path(), &config, &[&Pypi]);
    assert!(found.errors.is_empty(), "{:?}", found.errors);
    let file = |d: &Dependency| d.location.as_ref().unwrap().path.display().to_string();
    let lines = found.dependencies.iter();
    lines.map(|d| format!("{}:{}", file(d), line(d))).collect()
}

/// An index or a source set in one file holds for the files installed with it.
#[test]
fn another_index_holds_across_files() {
    let files = [
        // Includes and is included.
        (
            "a/requirements.txt",
            "--index-url https://example.com\n-r requirements/base.txt\nsecret-a==1\n",
        ),
        (
            "a/requirements/base.txt",
            "secret-b==1\n-c ../requirements-pins.txt\n",
        ),
        ("a/requirements-pins.txt", "secret-c==1\n"),
        (
            "b/requirements.txt",
            "--requirement=requirements-base.txt\nsecret-d==1\n",
        ),
        ("b/requirements-base.txt", "-f ./wheels\nsecret-e==1\n"),
        // Quoted paths, as pip reads them.
        (
            "c/requirements.txt",
            "-i https://example.com\n-r \"requirements-q.txt\"\n--constraint='requirements-s.txt'\n-r \"requirements two.txt\"\n",
        ),
        ("c/requirements-q.txt", "secret-h==1\n"),
        ("c/requirements-s.txt", "secret-i==1\n"),
        ("c/requirements two.txt", "secret-n==1\n"),
        // A constraints file is read for its options alone.
        ("d/requirements.txt", "-c constraints.txt\nsecret-j==1\n"),
        (
            "d/constraints.txt",
            "--index-url https://example.com\nsecret-k==1\n",
        ),
        // `uv pip` reads the `pyproject.toml` it is run beside; one that cannot be read may too.
        (
            "p/pyproject.toml",
            "[tool.uv.pip]\nextra-index-url = [\"https://example.com\"]\n",
        ),
        ("p/sub/requirements.txt", "secret-l==1\n"),
        // An included file outside the manifest's directory is installed with the rest.
        (
            "r/pyproject.toml",
            "[tool.uv.pip]\nindex-url = \"https://example.com\"\n",
        ),
        ("r/requirements.txt", "-r ../requirements-r.txt\n"),
        ("requirements-r.txt", "secret-o==1\n"),
        ("q/pyproject.toml", "not toml"),
        ("q/requirements.txt", "secret-m==1\n"),
        // A uv workspace without a lock file.
        (
            "w/pyproject.toml",
            "[tool.uv.workspace]\nmembers = [\"m\"]\n[tool.uv.sources]\nsecret-f = { git = \"https://example.com/f\" }\n",
        ),
        (
            "w/m/pyproject.toml",
            "[project]\ndependencies = [\"secret-f\"]\n",
        ),
        (
            "x/pyproject.toml",
            "[tool.uv.workspace]\nmembers = [\"m\"]\n[tool.uv.pip]\nextra-index-url = [\"https://example.com\"]\n",
        ),
        (
            "x/m/pyproject.toml",
            "[project]\ndependencies = [\"secret-g==1\"]\n",
        ),
    ];
    let root = repository(&files);
    let config = config::load(root.path(), None).unwrap();
    let fetch = FixtureFetch::new(&fixtures("http/pypi"));
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-28T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let report = engine::run(root.path(), &config, &[&Pypi], &net, Mode::Plan);
    assert_eq!(report.dependencies.len(), 14);
    for one in &report.dependencies {
        assert_eq!(
            one.finding.rule, "source-not-assessed",
            "{}",
            one.dependency.name
        );
    }
    assert!(fetch.requests().is_empty());

    // An index does not reach a file that is only installed beside it.
    let files = [
        ("requirements.txt", "-r requirements-common.txt\na==1\n"),
        (
            "requirements-private.txt",
            "-r requirements-common.txt\n-i https://example.com\n",
        ),
        ("requirements-common.txt", "b==1\n"),
    ];
    let want = [
        "requirements-common.txt:1 b 1 foreign",
        "requirements.txt:2 a 1",
    ];
    assert_eq!(discovered(&files), want);

    // What a lock file says holds against the settings beside it.
    let files = [
        (
            "pyproject.toml",
            "[[tool.uv.index]]\nurl = \"https://example.com\"\nexplicit = true\n",
        ),
        (
            "uv.lock",
            "version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.32.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        ),
    ];
    assert_eq!(discovered(&files), ["uv.lock:3 requests 2.32.0 transitive"]);
}

/// A declaration leaves the report only when the lock file speaks for it.
#[test]
fn a_lock_file_speaks_for_what_it_lists() {
    let lock = r#"version = 1
[[package]]
name = "a"
version = "1"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "member"
version = "0"
source = { editable = "m" }
dependencies = [{ name = "a" }]
"#;
    let files = [
        ("uv.lock", lock),
        ("pyproject.toml", "[project]\ndependencies = [\"added\"]\n"),
        ("m/pyproject.toml", "[project]\ndependencies = [\"a>=1\"]\n"),
    ];
    let want = [
        "m/pyproject.toml:2 a 1",
        "pyproject.toml:2 added - unresolved",
    ];
    assert_eq!(discovered(&files), want);
}

/// A version locked for another package is the declared one only when the range admits it.
#[test]
fn a_locked_version_must_fit_the_declaration() {
    let mut lock = String::from("version = 1\n");
    for name in ["low", "fits", "wild"] {
        lock += &format!(
            "[[package]]\nname = \"{name}\"\nversion = \"1.4\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n"
        );
    }
    let manifest = "[project]\ndependencies = [\"low>=2\", \"fits[x] (~=1.2, !=1.3) ; os_name == 'posix'\", \"wild==1.*\"]\n";
    let want = [
        "pyproject.toml:2 fits 1.4",
        "pyproject.toml:2 low - unresolved",
        "pyproject.toml:2 wild - unresolved",
        "uv.lock:3 low 1.4 transitive",
        "uv.lock:11 wild 1.4 transitive",
    ];
    assert_eq!(
        discovered(&[("uv.lock", &lock), ("pyproject.toml", manifest)]),
        want
    );
}

/// The registry's yanked flag reaches the verdict.
#[test]
fn a_yanked_version_in_use_is_reviewed() {
    let config = config::load(&fixtures("config/empty"), None).unwrap();
    let fetch = FixtureFetch::new(&fixtures("http/pypi"));
    let net = Net {
        fetch: &fetch,
        github_api_url: &config.github_api_url,
        now: "2026-12-28T00:00:00Z".parse().unwrap(),
        env: &Env::new(),
    };
    let dep = Pypi.parse_arg("requests==2.32.0").unwrap();
    let report = engine::check(dep, &config, &Pypi, &net);
    let one = &report.dependencies[0];
    assert_eq!(one.facts[fact::WITHDRAWN], Fact::Bool(true));
    assert_eq!(one.finding.rule, "withdrawn");
}

#[test]
fn check_argument() {
    for arg in ["Requests==2.32.0", "requests@2.32.0"] {
        let dep = Pypi.parse_arg(arg).unwrap();
        assert_eq!(dep.name, "requests");
        assert_eq!(dep.reference.version.as_deref(), Some("2.32.0"));
    }
    for arg in ["requests", "requests>=2", "requests==", "a/b==1.0"] {
        assert!(Pypi.parse_arg(arg).is_none(), "{arg}");
    }
}

#[test]
fn nothing_is_looked_up_under_a_refused_lockfile() {
    let fetch = FixtureFetch::new(&fixtures("http/pypi"));
    for lock in ["version = 2\n", "not toml"] {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("sub")).unwrap();
        std::fs::write(root.path().join("uv.lock"), lock).unwrap();
        for path in ["pyproject.toml", "sub/pyproject.toml"] {
            std::fs::write(
                root.path().join(path),
                "[project]\ndependencies = [\"requests==2.32.0\"]\n",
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
        let report = engine::run(root.path(), &config, &[&Pypi], &net, Mode::Plan);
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
