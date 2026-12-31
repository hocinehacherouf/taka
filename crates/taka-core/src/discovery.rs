//! Walks a repository and hands each file to the ecosystems.

use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;

use crate::actions::{LOCK_PATH, lockfile};
use crate::config::Config;
use crate::ecosystem::{Ecosystem, ExtractedFile, max_bytes};
use crate::model::{Dependency, EcosystemId};
use crate::parse::read_text_up_to;

/// Something that could not be read, so its dependencies are unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileError {
    pub path: PathBuf,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct Discovered {
    pub dependencies: Vec<Dependency>,
    pub errors: Vec<FileError>,
}

/// Symlinks are never followed. Only `ignore.paths` and `.git` exclude files.
pub fn discover(root: &Path, config: &Config, ecosystems: &[&dyn Ecosystem]) -> Discovered {
    let mut found = Discovered::default();
    let ignored = ignore_set(&config.ignore_paths, &mut found.errors);
    let enabled: Vec<_> = ecosystems
        .iter()
        .copied()
        .filter(|e| config.is_enabled(e.id()))
        .collect();
    let walk = WalkBuilder::new(root)
        // No ignore file applies: one could hide a file that git tracks.
        .standard_filters(false)
        .follow_links(false)
        .filter_entry(|entry| entry.file_name() != ".git")
        .build();
    let mut lock = None;
    // The files of each ecosystem in `enabled`.
    let mut read: Vec<Vec<ExtractedFile>> = enabled.iter().map(|_| Vec::new()).collect();
    for entry in walk {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                found.errors.push(FileError {
                    path: PathBuf::new(),
                    message: error.to_string(),
                });
                continue;
            }
        };
        let Some(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path().strip_prefix(root).unwrap_or(entry.path());
        if kind.is_dir() || ignored.is_match(path) {
            continue;
        }
        let readers = enabled.iter().zip(&mut read);
        let matching: Vec<_> = readers.filter(|(e, _)| e.matches(path)).collect();
        if matching.is_empty() {
            continue;
        }
        let max = max_bytes(&enabled, path);
        let content = read_text_up_to(entry.path(), max).map_err(|e| e.to_string());
        if path == Path::new(LOCK_PATH)
            && matching
                .iter()
                .any(|(e, _)| e.id() == EcosystemId::GithubActions)
        {
            lock = content.as_ref().ok().cloned();
        }
        for (ecosystem, files) in matching {
            let dependencies = content
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|text| ecosystem.extract(path, text));
            files.push(ExtractedFile {
                path: path.to_path_buf(),
                content: content.clone().unwrap_or_default(),
                dependencies,
            });
        }
    }
    for (ecosystem, mut files) in enabled.iter().zip(read) {
        ecosystem.pair(&mut files);
        for file in files {
            match file.dependencies {
                Ok(dependencies) => found.dependencies.extend(dependencies),
                Err(message) => found.errors.push(FileError {
                    path: file.path,
                    message,
                }),
            }
        }
    }
    // After the walk: the lock speaks for every workflow of the repository.
    if let Some(text) = lock {
        let path = Path::new(LOCK_PATH);
        match lockfile::parse_lock(&text) {
            Ok(lock) => lockfile::apply_lock(&mut found.dependencies, &lock, path),
            Err(message) => found.errors.push(FileError {
                path: path.to_path_buf(),
                message,
            }),
        }
    }
    found
        .dependencies
        // By name too: the order of the walk differs from one file system to the next.
        .sort_by(|a, b| (&a.location, &a.name).cmp(&(&b.location, &b.name)));
    found.errors.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

/// A pattern that does not compile is reported, never dropped in silence.
pub(crate) fn ignore_set(patterns: &[String], errors: &mut Vec<FileError>) -> GlobSet {
    let mut set = GlobSetBuilder::new();
    let mut report = |pattern: &str, error: globset::Error| {
        errors.push(FileError {
            path: PathBuf::from(pattern),
            message: format!("invalid pattern in `ignore.paths`: {error}"),
        });
    };
    for pattern in patterns {
        // `*` stays within one directory, so a pattern never hides more than it says.
        match GlobBuilder::new(pattern).literal_separator(true).build() {
            Ok(glob) => {
                set.add(glob);
            }
            Err(error) => report(pattern, error),
        }
    }
    set.build().unwrap_or_else(|error| {
        report("ignore.paths", error);
        GlobSet::empty()
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::config;
    use crate::docker::Docker;
    use crate::ecosystem::Net;
    use crate::fetch::SourceError;
    use crate::model::{Dated, EcosystemId, Release, Signal};
    use crate::parse::{MAX_BYTES, MAX_LOCKFILE_BYTES};

    fn fixture(case: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/repos")
            .join(case)
    }

    fn run(root: &Path, config: &Config) -> Discovered {
        discover(root, config, &[&Docker::default()])
    }

    fn paths(found: &Discovered) -> Vec<String> {
        let mut paths: Vec<String> = found
            .dependencies
            .iter()
            .map(|d| d.location.as_ref().unwrap().path.display().to_string())
            .collect();
        paths.dedup();
        paths
    }

    #[test]
    fn discovery_respects_ignore_and_disabled() {
        let root = fixture("docker-basic");
        let mut config = config::load(&root, None).unwrap();
        let all = run(&root, &config);
        // The fixture's `.gitignore` lists `vendor/`: no such file hides anything.
        assert_eq!(
            paths(&all),
            ["Dockerfile", "compose.yaml", "vendor/Dockerfile"]
        );
        assert!(all.errors.is_empty(), "{:?}", all.errors);

        config.ignore_paths = vec!["vendor/**".into()];
        assert_eq!(paths(&run(&root, &config)), ["Dockerfile", "compose.yaml"]);

        config.enabled.insert(EcosystemId::Docker, false);
        assert!(run(&root, &config).dependencies.is_empty());
    }

    /// Reads `stub.lock`, however large for a manifest, and drops what it says is locked.
    struct Paired;

    impl Ecosystem for Paired {
        fn id(&self) -> EcosystemId {
            EcosystemId::Cargo
        }
        fn matches(&self, path: &Path) -> bool {
            path == Path::new("stub.lock") || path == Path::new("stub.toml")
        }
        fn max_bytes(&self, path: &Path) -> u64 {
            match path.extension() {
                Some(e) if e == "lock" => MAX_LOCKFILE_BYTES,
                _ => MAX_BYTES,
            }
        }
        fn extract(&self, path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
            Docker::default().extract(path, content)
        }
        fn pair(&self, files: &mut [ExtractedFile]) {
            let locked = files.iter().any(|f| f.path == Path::new("stub.lock"));
            let manifests = files.iter_mut().filter(|f| f.path.ends_with("stub.toml"));
            // What could not be read stays an error.
            for file in manifests.filter(|f| locked && f.dependencies.is_ok()) {
                file.dependencies = Ok(Vec::new());
            }
        }
        fn parse_arg(&self, _: &str) -> Option<Dependency> {
            None
        }
        fn versions(&self, _: &Dependency, _: &Net) -> Result<Vec<Release>, SourceError> {
            Ok(Vec::new())
        }
        fn date(&self, _: &Dependency, _: &str, _: &Net) -> Signal<Dated> {
            Signal::NotAssessed
        }
        fn rewrite(
            &self,
            _: &Dependency,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> Result<String, String> {
            Err(String::new())
        }
    }

    #[test]
    fn a_large_lock_file_is_read_and_speaks_for_its_manifest() {
        let root = tempfile::tempdir().unwrap();
        let large = format!("FROM alpine:3\n{}", "#".repeat(MAX_BYTES as usize));
        fs::write(root.path().join("stub.lock"), &large).unwrap();
        fs::write(root.path().join("stub.toml"), "FROM alpine:2\n").unwrap();
        let config = config::load(root.path(), None).unwrap();
        let found = discover(root.path(), &config, &[&Paired]);
        assert_eq!(paths(&found), ["stub.lock"]);
        assert!(found.errors.is_empty(), "{:?}", found.errors);

        fs::write(root.path().join("stub.toml"), large).unwrap();
        let found = discover(root.path(), &config, &[&Paired]);
        assert_eq!(found.errors[0].path, Path::new("stub.toml"));
    }

    #[test]
    fn invalid_ignore_pattern_is_reported() {
        let root = fixture("docker-basic");
        let mut config = config::load(&root, None).unwrap();
        config.ignore_paths = vec!["a[".into()];
        let found = run(&root, &config);
        assert_eq!(found.errors.len(), 1);
        assert_eq!(found.errors[0].path, Path::new("a["));
        assert!(found.errors[0].message.contains("a["));
        assert!(!found.dependencies.is_empty());
    }

    #[test]
    fn discovery_reports_bad_files() {
        let root = std::env::temp_dir().join(format!("taka-discovery-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(".github")).unwrap();
        for name in ["compose.yaml", "Dockerfile"] {
            fs::copy(fixture("bad-files").join(name), root.join(name)).unwrap();
        }
        fs::write(root.join("big.Dockerfile"), "#".repeat(1024 * 1024 + 1)).unwrap();
        symlink(".", root.join("loop")).unwrap();
        // Hidden directories are walked, .git is not.
        fs::write(root.join(".github/Dockerfile"), "FROM alpine:3").unwrap();
        fs::create_dir(root.join(".git")).unwrap();
        fs::write(root.join(".git/Dockerfile"), "FROM alpine:3").unwrap();

        let config = config::load(&root, None).unwrap();
        let found = run(&root, &config);
        symlink(".github/Dockerfile", root.join("link.Dockerfile")).unwrap();
        let linked = run(&root, &config);
        fs::remove_dir_all(&root).unwrap();

        assert_eq!(paths(&found), [".github/Dockerfile"]);
        let errors: Vec<(&Path, &str)> = found
            .errors
            .iter()
            .map(|e| (e.path.as_path(), e.message.as_str()))
            .collect();
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert_eq!(errors[0], (Path::new("Dockerfile"), "not valid UTF-8"));
        assert_eq!(
            errors[1],
            (Path::new("big.Dockerfile"), "file larger than 1 MiB")
        );
        assert_eq!(errors[2].0, Path::new("compose.yaml"));
        assert!(errors[2].1.starts_with("line "), "{}", errors[2].1);
        let link = linked
            .errors
            .iter()
            .find(|e| e.path == Path::new("link.Dockerfile"));
        assert_eq!(link.unwrap().message, "symlinks are not followed");
    }
}
