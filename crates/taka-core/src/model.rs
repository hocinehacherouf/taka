//! The data every part of taka exchanges.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize, Serializer};

use crate::version::UpdateType;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum EcosystemId {
    Docker,
    GithubActions,
    Cargo,
    Npm,
    Pypi,
}

impl EcosystemId {
    /// As written in the configuration and the report.
    pub fn name(self) -> &'static str {
        match self {
            EcosystemId::Docker => "docker",
            EcosystemId::GithubActions => "github-actions",
            EcosystemId::Cargo => "cargo",
            EcosystemId::Npm => "npm",
            EcosystemId::Pypi => "pypi",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Location {
    /// Relative to the scanned root.
    pub path: PathBuf,
    /// 1-based.
    pub line: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PinSource {
    Inline,
    Lockfile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reference {
    pub version: Option<String>,
    pub pin: Option<String>,
    pub pin_source: Option<PinSource>,
    pub unresolved: bool,
}

/// One manifest requirement a lock file entry answers to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Declared {
    /// Relative to the scanned root.
    pub path: PathBuf,
    pub requirement: String,
}

/// The lock file entry behind a dependency that was given a manifest line, and that of a Cargo
/// crate from crates.io that no manifest declares, which keeps its place in the lock file. The
/// report leaves the latter out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LockEntry {
    /// Where the lock file names it.
    pub at: Location,
    /// Every declaration bound to the entry, or why they cannot all be known.
    #[serde(serialize_with = "declarations")]
    pub declared: Result<Vec<Declared>, String>,
    /// Every manifest the lock file covers, the root one included, sorted.
    #[serde(skip)]
    pub manifests: Arc<[PathBuf]>,
    /// The lowest Rust declared by the members of the workspace that were read. One not read may
    /// declare less, and then nothing is written.
    #[serde(skip)]
    pub rust: Option<semver::Version>,
}

fn declarations<S: Serializer>(
    declared: &Result<Vec<Declared>, String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match declared {
        Ok(all) => all.serialize(serializer),
        Err(reason) => BTreeMap::from([("unknown", reason)]).serialize(serializer),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dependency {
    pub ecosystem: EcosystemId,
    pub name: String,
    pub reference: Reference,
    pub location: Option<Location>,
    pub raw: String,
    pub transitive: bool,
    /// Why the reference is unresolved, when the ecosystem can say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved_reason: Option<String>,
    /// Set when the package does not come from the ecosystem's own registry: why, such as
    /// `not from crates.io`. It is then reviewed as it is, and no source is told its name, but for a
    /// checksum that is not that of crates.io: crates.io was told the name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foreign: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<LockEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DateOrigin {
    Registry,
    Publisher,
}

impl DateOrigin {
    /// As written in the configuration and the report.
    pub fn name(self) -> &'static str {
        match self {
            DateOrigin::Registry => "registry",
            DateOrigin::Publisher => "publisher",
        }
    }
}

/// Why a date is unknown when every source answered and none has one.
pub const NO_RELEASE_DATE: &str = "no release date available";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Dated {
    pub at: jiff::Timestamp,
    pub origin: DateOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Release {
    pub version: String,
    pub pin: Option<String>,
    /// Yanked or deprecated: never proposed.
    pub withdrawn: bool,
    /// Why the project cannot use it, such as the Rust it needs: never proposed.
    pub unusable: Option<String>,
}

/// An answer from a source. `Unknown` and `NotAssessed` never mean clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal<T> {
    Value(T),
    NotApplicable,
    Unknown(String),
    NotAssessed,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum SignalWire<'a, T> {
    Value { value: &'a T },
    NotApplicable,
    Unknown { reason: &'a str },
    NotAssessed,
}

impl<T: Serialize> Serialize for Signal<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Signal::Value(value) => SignalWire::Value { value },
            Signal::NotApplicable => SignalWire::NotApplicable,
            Signal::Unknown(reason) => SignalWire::Unknown { reason },
            Signal::NotAssessed => SignalWire::NotAssessed,
        }
        .serialize(serializer)
    }
}

/// A signal reduced to what a policy rule can test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact {
    Bool(bool),
    Age { days: u32, origin: DateOrigin },
    Count(usize),
    Kind(UpdateType),
    Unknown(String),
    NotApplicable,
    NotAssessed,
}

#[derive(Serialize)]
#[serde(untagged)]
enum FactValue {
    Bool(bool),
    Age { days: u32, origin: DateOrigin },
    Count(usize),
    Kind(UpdateType),
}

/// Same wire shape as [`Signal`].
impl Serialize for Fact {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Fact::Bool(b) => Signal::Value(FactValue::Bool(b)),
            Fact::Age { days, origin } => Signal::Value(FactValue::Age { days, origin }),
            Fact::Count(n) => Signal::Value(FactValue::Count(n)),
            Fact::Kind(kind) => Signal::Value(FactValue::Kind(kind)),
            Fact::Unknown(ref reason) => Signal::Unknown(reason.clone()),
            Fact::NotApplicable => Signal::NotApplicable,
            Fact::NotAssessed => Signal::NotAssessed,
        }
        .serialize(serializer)
    }
}

pub type Facts = BTreeMap<&'static str, Fact>;

/// The only fact keys that exist.
pub mod fact {
    pub const AGE: &str = "age";
    pub const VULNERABILITIES: &str = "vulnerabilities";
    pub const INTRODUCES_VULNERABILITY: &str = "introduces_vulnerability";
    pub const FIXES_EXPLOITED: &str = "fixes.exploited";
    pub const MALICIOUS: &str = "malicious";
    pub const UPDATE_TYPE: &str = "update_type";
    pub const PINNED: &str = "pinned";
    pub const MOVED_TAG: &str = "moved_tag";
    pub const EXPLOITED: &str = "exploited";
    pub const EOL: &str = "eol";
    pub const ARCHIVED: &str = "archived";
    pub const WITHDRAWN: &str = "withdrawn";
    pub const ALL: &[&str] = &[
        AGE,
        VULNERABILITIES,
        INTRODUCES_VULNERABILITY,
        FIXES_EXPLOITED,
        MALICIOUS,
        UPDATE_TYPE,
        PINNED,
        MOVED_TAG,
        EXPLOITED,
        EOL,
        ARCHIVED,
        WITHDRAWN,
    ];
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::policy::Action;

    #[test]
    fn fact_serialisation() {
        let to = |f: Fact| serde_json::to_value(f).unwrap();
        assert_eq!(
            to(Fact::Unknown("x".into())),
            json!({"state":"unknown","reason":"x"})
        );
        assert_eq!(
            to(Fact::Age {
                days: 2,
                origin: DateOrigin::Registry
            }),
            json!({"state":"value","value":{"days":2,"origin":"registry"}})
        );
        assert_eq!(to(Fact::NotApplicable), json!({"state":"not_applicable"}));
        assert_eq!(to(Fact::NotAssessed), json!({"state":"not_assessed"}));
    }

    #[test]
    fn configuration_names() {
        use EcosystemId::{Cargo, Docker, GithubActions, Npm, Pypi};
        let all = [Docker, GithubActions, Cargo, Npm, Pypi];
        let names = serde_json::to_value(all).unwrap();
        assert_eq!(
            names,
            json!(["docker", "github-actions", "cargo", "npm", "pypi"])
        );
        let named = all.map(EcosystemId::name);
        assert_eq!(names, json!(named));
        let kind: UpdateType = serde_json::from_value(json!("minor")).unwrap();
        assert_eq!(kind, UpdateType::Minor);
        for action in [Action::Allow, Action::Wait, Action::Review, Action::Block] {
            assert_eq!(serde_json::to_value(action).unwrap(), action.name());
        }
        for kind in [
            UpdateType::Major,
            UpdateType::Minor,
            UpdateType::Patch,
            UpdateType::Digest,
            UpdateType::Pin,
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.name());
        }
        for origin in [DateOrigin::Registry, DateOrigin::Publisher] {
            assert_eq!(serde_json::to_value(origin).unwrap(), origin.name());
        }
    }
}
