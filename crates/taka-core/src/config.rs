//! Loads `.taka.yaml` and merges it with its presets.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use schemars::JsonSchema;
use serde::Deserialize;

use crate::model::EcosystemId;
use crate::policy::{self, Rule, SourcedRule};

const FILE: &str = ".taka.yaml";
const DEFAULT_PRESET: &str = "balanced";
const GITHUB_API_URL: &str = "https://api.github.com";
const MAX_BYTES: u64 = 1024 * 1024;
/// Bounds the recursion over presets.
const MAX_DEPTH: usize = 16;

/// One configuration or preset file.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigFile {
    /// Preset names or paths starting with `./`. Defaults to `[balanced]` in the repository file.
    pub extends: Option<Vec<String>>,
    pub ecosystems: BTreeMap<EcosystemId, EcosystemConfig>,
    pub pin: BTreeMap<EcosystemId, bool>,
    pub ignore: Ignore,
    pub github: Github,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct EcosystemConfig {
    pub enabled: bool,
}

impl Default for EcosystemConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Ignore {
    pub paths: Vec<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Github {
    /// Defaults to `https://api.github.com`.
    pub api_url: Option<String>,
}

/// The merged configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub enabled: BTreeMap<EcosystemId, bool>,
    pub pin: BTreeMap<EcosystemId, bool>,
    pub ignore_paths: Vec<String>,
    pub github_api_url: String,
    pub rules: Vec<SourcedRule>,
    /// Every file and preset that was read, in merge order.
    pub sources: Vec<String>,
}

impl Config {
    pub fn is_enabled(&self, id: EcosystemId) -> bool {
        self.enabled.get(&id) != Some(&false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io {
        file: String,
        message: String,
    },
    Parse {
        file: String,
        line: u32,
        message: String,
    },
    Invalid {
        file: String,
        message: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { file, message } | Self::Invalid { file, message } => {
                write!(f, "{file}: {message}")
            }
            Self::Parse {
                file,
                line,
                message,
            } => write!(f, "{file}:{line}: {message}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Reads `explicit`, or else `root/.taka.yaml`, and every preset it extends.
pub fn load(root: &Path, explicit: Option<&Path>) -> Result<Config, ConfigError> {
    let root = root
        .canonicalize()
        .map_err(|e| io_error(&root.display().to_string(), &e))?;
    let (name, path) = match explicit {
        Some(path) => (path.display().to_string(), resolve_explicit(path)?),
        None => (FILE.to_string(), root.join(FILE)),
    };
    let mut loader = Loader::new(root);
    match path.symlink_metadata() {
        Err(e) if explicit.is_none() && e.kind() == io::ErrorKind::NotFound => {
            loader.preset(&name, None, DEFAULT_PRESET)?;
        }
        _ => {
            let text = read(&name, &path)?;
            let mut file = parse(&name, &text)?;
            file.extends
                .get_or_insert_with(|| vec![DEFAULT_PRESET.to_string()]);
            loader.stack.push(path.clone());
            loader.merge(&name, path.parent(), file)?;
        }
    }
    Ok(loader.config)
}

/// The JSON Schema of a configuration file.
pub fn schema() -> serde_json::Value {
    schemars::schema_for!(ConfigFile).to_value()
}

/// The user chose this path, so only the file itself must not be a symlink.
fn resolve_explicit(path: &Path) -> Result<PathBuf, ConfigError> {
    let name = path.display().to_string();
    let file_name = path
        .file_name()
        .ok_or_else(|| invalid(&name, "not a file"))?;
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let dir = dir.canonicalize().map_err(|e| io_error(&name, &e))?;
    Ok(dir.join(file_name))
}

fn read(name: &str, path: &Path) -> Result<String, ConfigError> {
    let meta = path.symlink_metadata().map_err(|e| io_error(name, &e))?;
    if meta.is_symlink() {
        return Err(invalid(name, "symlinks are not followed"));
    }
    // A FIFO or a device would block or never end.
    if !meta.is_file() {
        return Err(invalid(name, "not a regular file"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| io_error(name, &e))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(invalid(name, "file is larger than 1 MiB"));
    }
    String::from_utf8(bytes).map_err(|_| invalid(name, "file is not UTF-8"))
}

fn parse(name: &str, text: &str) -> Result<ConfigFile, ConfigError> {
    let options = serde_saphyr::options! { with_snippet: false };
    serde_saphyr::from_str_with_options::<Option<ConfigFile>>(text, options)
        .map(Option::unwrap_or_default)
        .map_err(|error| ConfigError::Parse {
            file: name.to_string(),
            line: error
                .location()
                .map_or(0, |at| u32::try_from(at.line()).unwrap_or(u32::MAX)),
            message: error.to_string(),
        })
}

fn io_error(file: &str, error: &io::Error) -> ConfigError {
    ConfigError::Io {
        file: file.to_string(),
        message: error.to_string(),
    }
}

fn invalid(file: &str, message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        file: file.to_string(),
        message: message.into(),
    }
}

/// Visits files depth first, so the first one to set a value wins.
struct Loader {
    root: PathBuf,
    /// The files being read, to detect cycles.
    stack: Vec<PathBuf>,
    /// Presets already merged: a second copy of their rules could never match.
    done: BTreeSet<PathBuf>,
    api_url_set: bool,
    enabled_set: BTreeSet<EcosystemId>,
    pin_set: BTreeSet<EcosystemId>,
    config: Config,
}

impl Loader {
    fn new(root: PathBuf) -> Self {
        let all = [EcosystemId::Docker, EcosystemId::GithubActions];
        Loader {
            root,
            stack: Vec::new(),
            done: BTreeSet::new(),
            api_url_set: false,
            enabled_set: BTreeSet::new(),
            pin_set: BTreeSet::new(),
            config: Config {
                enabled: all.map(|id| (id, true)).into(),
                pin: all.map(|id| (id, false)).into(),
                ignore_paths: Vec::new(),
                github_api_url: GITHUB_API_URL.to_string(),
                rules: Vec::new(),
                sources: Vec::new(),
            },
        }
    }

    /// `entry` is one item of the `extends` list of `from`, a file in `dir`.
    fn preset(&mut self, from: &str, dir: Option<&Path>, entry: &str) -> Result<(), ConfigError> {
        let builtin = match entry {
            "balanced" => Some(include_str!("../presets/balanced.yaml")),
            "strict" => Some(include_str!("../presets/strict.yaml")),
            _ => None,
        };
        // A built-in name, or else the absolute path of the preset.
        let key = match (builtin, dir) {
            (Some(_), _) => PathBuf::from(entry),
            (None, Some(dir)) if entry.starts_with("./") => self.inside_root(from, dir, entry)?,
            _ => {
                return Err(invalid(
                    from,
                    format!("`{entry}`: remote presets are not supported yet"),
                ));
            }
        };
        if self.stack.contains(&key) {
            return Err(invalid(from, format!("`{entry}`: cycle in `extends`")));
        }
        if !self.done.insert(key.clone()) {
            return Ok(());
        }
        if self.stack.len() >= MAX_DEPTH {
            return Err(invalid(from, "presets are nested too deeply"));
        }
        let (text, dir) = match builtin {
            Some(text) => (text.to_string(), None),
            None => (read(entry, &key)?, key.parent().map(Path::to_path_buf)),
        };
        let file = parse(entry, &text)?;
        self.stack.push(key);
        self.merge(entry, dir.as_deref(), file)?;
        self.stack.pop();
        Ok(())
    }

    /// Resolves `entry` without following any symlink below the root.
    fn inside_root(&self, from: &str, dir: &Path, entry: &str) -> Result<PathBuf, ConfigError> {
        let mut path = PathBuf::new();
        for part in dir.join(entry).components() {
            match part {
                Component::CurDir => {}
                Component::ParentDir => {
                    path.pop();
                }
                part => path.push(part),
            }
        }
        let below = path
            .strip_prefix(&self.root)
            .map_err(|_| invalid(from, format!("`{entry}` is outside the scanned directory")))?;
        let mut walked = self.root.clone();
        for part in below.components() {
            walked.push(part);
            if walked.is_symlink() {
                return Err(invalid(
                    from,
                    format!("`{entry}`: symlinks are not followed"),
                ));
            }
        }
        Ok(path)
    }

    fn merge(
        &mut self,
        name: &str,
        dir: Option<&Path>,
        file: ConfigFile,
    ) -> Result<(), ConfigError> {
        self.config.sources.push(name.to_string());
        let mut names = BTreeSet::new();
        for rule in file.rules {
            policy::validate(&rule).map_err(|message| invalid(name, message))?;
            if !names.insert(rule.name.clone()) {
                return Err(invalid(
                    name,
                    format!("two rules are named `{}`", rule.name),
                ));
            }
            self.config.rules.push(SourcedRule {
                rule,
                origin: name.to_string(),
            });
        }
        for (id, ecosystem) in file.ecosystems {
            if self.enabled_set.insert(id) {
                self.config.enabled.insert(id, ecosystem.enabled);
            }
        }
        for (id, pin) in file.pin {
            if self.pin_set.insert(id) {
                self.config.pin.insert(id, pin);
            }
        }
        if let Some(url) = file.github.api_url {
            if !url.starts_with("https://") {
                return Err(invalid(name, "`github.api_url` must start with https://"));
            }
            if !self.api_url_set {
                self.api_url_set = true;
                self.config.github_api_url = url;
            }
        }
        self.config.ignore_paths.extend(file.ignore.paths);
        for entry in file.extends.unwrap_or_default() {
            self.preset(name, dir, &entry)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::model::{Dependency, Fact, Facts, Reference, fact};
    use crate::policy::{Action, Scope, evaluate};

    fn fixture(case: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config")
            .join(case)
    }

    fn names(config: &Config) -> Vec<&str> {
        config.rules.iter().map(|r| r.rule.name.as_str()).collect()
    }

    fn invalid(case: &str) -> String {
        match load(&fixture(case), None) {
            Err(ConfigError::Invalid { message, .. }) => message,
            other => panic!("{case}: {other:?}"),
        }
    }

    fn preset(name: &str) -> Config {
        let mut loader = Loader::new(fixture("empty"));
        loader.preset("test", None, name).unwrap();
        loader.config
    }

    #[test]
    fn no_file_means_balanced() {
        for case in ["empty", "comments"] {
            let c = load(&fixture(case), None).unwrap();
            assert_eq!(c.rules[0].rule.name, "malicious-candidate");
            assert_eq!(c.rules[0].origin, "balanced");
            assert!(c.pin[&EcosystemId::GithubActions]);
            assert!(!c.pin[&EcosystemId::Docker]);
            assert!(c.enabled[&EcosystemId::Docker] && c.enabled[&EcosystemId::GithubActions]);
            assert_eq!(c.github_api_url, "https://api.github.com");
        }
        assert_eq!(load(&fixture("empty"), None).unwrap().sources, ["balanced"]);
    }

    #[test]
    fn empty_extends_means_none() {
        let c = load(&fixture("none"), None).unwrap();
        assert!(c.rules.is_empty());
        assert!(!c.pin[&EcosystemId::GithubActions]);
        assert_eq!(c.sources, [".taka.yaml"]);
    }

    #[test]
    fn own_rules_come_first_then_presets_in_order() {
        let c = load(&fixture("order"), None).unwrap();
        assert_eq!(names(&c)[..3], ["mine", "from-a", "malicious-candidate"]);
        let origins: Vec<&str> = c.rules[..3].iter().map(|r| r.origin.as_str()).collect();
        assert_eq!(origins, [".taka.yaml", "./a.yaml", "strict"]);
        assert_eq!(c.sources, [".taka.yaml", "./a.yaml", "strict"]);
        assert_eq!(c.rules.len(), 2 + preset("strict").rules.len());
    }

    #[test]
    fn nested_presets_are_depth_first_and_read_once() {
        let c = load(&fixture("nested"), None).unwrap();
        assert_eq!(c.sources, [".taka.yaml", "./policies/a.yaml", "./b.yaml"]);
        assert_eq!(names(&c), ["from-b"]);
        assert!(!c.enabled[&EcosystemId::Docker]);
        assert!(!c.enabled[&EcosystemId::GithubActions]);
        assert_eq!(c.github_api_url, "https://a.example");
        assert_eq!(c.ignore_paths, ["vendor/**", "a/**", "b/**"]);
    }

    #[test]
    fn explicit_file_replaces_the_default_one() {
        let file = fixture("order").join("a.yaml");
        let c = load(&fixture("order"), Some(&file)).unwrap();
        assert_eq!(c.rules[0].origin, file.display().to_string());
        assert_eq!(names(&c)[..2], ["from-a", "malicious-candidate"]);
        let missing = fixture("empty").join("nope.yaml");
        assert!(matches!(
            load(&fixture("empty"), Some(&missing)),
            Err(ConfigError::Io { .. })
        ));
    }

    #[test]
    fn file_value_wins_for_pin() {
        let c = load(&fixture("pin"), None).unwrap();
        assert!(!c.pin[&EcosystemId::Docker]);
        assert!(c.pin[&EcosystemId::GithubActions]);
    }

    #[test]
    fn unknown_key_is_an_error_with_line() {
        for (case, name, line) in [("typo", ".taka.yaml", 1), ("typo-preset", "./a.yaml", 2)] {
            match load(&fixture(case), None) {
                Err(ConfigError::Parse {
                    file, line: got, ..
                }) => {
                    assert_eq!((file.as_str(), got), (name, line));
                }
                other => panic!("{case}: {other:?}"),
            }
        }
    }

    #[test]
    fn remote_preset_is_refused() {
        assert!(invalid("remote").contains("remote presets are not supported yet"));
    }

    #[test]
    fn preset_outside_root_is_refused() {
        assert!(invalid("outside").contains("outside"));
    }

    #[test]
    fn symlinks_are_refused() {
        assert!(invalid("symlink").contains("symlink"));
        assert!(invalid("symlinked-dir").contains("symlink"));
    }

    #[test]
    fn oversized_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("taka-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(FILE), "#".repeat(MAX_BYTES as usize + 1)).unwrap();
        let result = load(&dir, None);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            matches!(result, Err(ConfigError::Invalid { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn cycle_is_refused() {
        assert!(invalid("cycle").contains("cycle"));
    }

    #[test]
    fn bad_rule_is_refused() {
        assert!(invalid("bad-rule").contains("`typo`"));
        assert!(invalid("bad-preset-rule").contains("`typo`"));
        assert!(invalid("duplicate").contains("`twice`"));
        assert!(invalid("http").contains("https"));
    }

    #[test]
    fn presets_have_a_catch_all_per_scope() {
        for name in ["balanced", "strict"] {
            let rules = preset(name).rules;
            for scope in [Scope::Candidate, Scope::Current] {
                let last = &rules.iter().rfind(|r| r.rule.on == scope).unwrap().rule;
                assert!(last.when.is_empty(), "{name}");
                assert_eq!(last.r#match, Default::default(), "{name}");
            }
        }
    }

    /// What could not be checked on the version in use is never clean.
    #[test]
    fn presets_review_an_unchecked_current_version() {
        let dep = Dependency {
            ecosystem: EcosystemId::GithubActions,
            name: "actions/checkout".into(),
            reference: Reference {
                version: Some("v4".into()),
                pin: None,
                pin_source: None,
                unresolved: false,
            },
            location: None,
            raw: "actions/checkout@v4".into(),
            transitive: false,
        };
        for name in ["balanced", "strict"] {
            for key in [fact::VULNERABILITIES, fact::EXPLOITED, fact::MOVED_TAG] {
                let facts = Facts::from([
                    (fact::PINNED, Fact::Bool(true)),
                    (key, Fact::Unknown("no answer".into())),
                ]);
                let verdict = evaluate(&preset(name).rules, Scope::Current, &dep, &facts);
                assert_eq!(verdict.action, Action::Review, "{name} {key}");
            }
        }
    }

    #[test]
    fn strict_differs_from_balanced_only_as_specified() {
        let balanced = preset("balanced");
        let mut strict = preset("strict");
        assert!(strict.pin.values().all(|pin| *pin));

        let at = |c: &Config, name: &str| names(c).iter().position(|n| *n == name).unwrap();
        let publisher = at(&strict, "publisher-date");
        assert_eq!(publisher + 1, at(&strict, "cooldown"));
        let publisher = strict.rules.remove(publisher).rule;
        assert_eq!(publisher.when["age.origin"], "publisher");
        assert_eq!(publisher.action, Action::Review);

        let mut expected: Vec<_> = balanced.rules.into_iter().map(|r| r.rule).collect();
        for rule in &mut expected {
            match rule.name.as_str() {
                "exploited-fix" => rule.action = Action::Review,
                "cooldown" => {
                    rule.when.insert("age".into(), "< 14d".into());
                }
                "unpinned-action" => {
                    rule.name = "unpinned".into();
                    rule.r#match = Default::default();
                }
                _ => {}
            }
        }
        let strict: Vec<_> = strict.rules.into_iter().map(|r| r.rule).collect();
        assert_eq!(strict, expected);
    }

    #[test]
    fn schema_lists_the_keys() {
        let schema = schema();
        for key in ["extends", "ecosystems", "pin", "ignore", "github", "rules"] {
            assert!(schema["properties"][key].is_object(), "{key}");
        }
        assert!(schema.get("required").is_none());
    }
}
