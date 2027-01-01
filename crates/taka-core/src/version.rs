//! Versions: parsing and comparison.

use std::cmp::Ordering;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::Release;
use crate::pep440;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum UpdateType {
    Major,
    Minor,
    Patch,
    Digest,
    Pin,
}

impl UpdateType {
    /// As written in the configuration and the report.
    pub fn name(self) -> &'static str {
        match self {
            UpdateType::Major => "major",
            UpdateType::Minor => "minor",
            UpdateType::Patch => "patch",
            UpdateType::Digest => "digest",
            UpdateType::Pin => "pin",
        }
    }
}

/// A tag read as `[v]N[.N]*suffix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TagVersion {
    pub prefix: String,
    pub parts: Vec<u64>,
    pub suffix: String,
}

impl TagVersion {
    pub fn parse(tag: &str) -> Option<TagVersion> {
        let (prefix, mut rest) = match tag.strip_prefix('v') {
            Some(rest) => ("v", rest),
            None => ("", tag),
        };
        let mut parts = Vec::new();
        loop {
            let end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            // Fails on an empty leading number and on u64 overflow.
            parts.push(rest[..end].parse().ok()?);
            rest = &rest[end..];
            match rest.strip_prefix('.') {
                Some(next) if next.starts_with(|c: char| c.is_ascii_digit()) => rest = next,
                _ => break,
            }
        }
        Some(TagVersion {
            prefix: prefix.into(),
            parts,
            suffix: rest.into(),
        })
    }

    /// Three or more parts name one release; fewer is a floating tag.
    pub fn is_exact(&self) -> bool {
        self.parts.len() >= 3
    }
}

/// Same number of parts and same suffix; the `v` prefix is ignored.
pub fn same_format(a: &TagVersion, b: &TagVersion) -> bool {
    a.parts.len() == b.parts.len() && a.suffix == b.suffix
}

pub fn newer(a: &TagVersion, than: &TagVersion) -> bool {
    a.parts > than.parts
}

/// Named after the first part that differs.
pub fn update_type(from: &TagVersion, to: &TagVersion) -> UpdateType {
    first_difference(&from.parts, &to.parts)
}

/// A missing part counts as zero.
fn first_difference(from: &[u64], to: &[u64]) -> UpdateType {
    let part = |v: &[u64], i| v.get(i).copied().unwrap_or(0);
    match (0..2).find(|&i| part(from, i) != part(to, i)) {
        Some(0) => UpdateType::Major,
        Some(_) => UpdateType::Minor,
        None => UpdateType::Patch,
    }
}

/// How the versions of an ecosystem compare.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum VersionOrder {
    /// Tags, compared with those of the same format only.
    #[default]
    Tag,
    /// Semantic Versioning 2.0.
    Semver,
    /// PEP 440, for Python.
    Pep440,
}

impl VersionOrder {
    /// Whether `version` is one. Any text can be a tag.
    pub fn reads(self, version: &str) -> bool {
        self == VersionOrder::Tag || self.compare(version, version).is_some()
    }

    /// `None` when `a` or `b` is not a version.
    pub fn compare(self, a: &str, b: &str) -> Option<Ordering> {
        Some(match self {
            VersionOrder::Tag => TagVersion::parse(a)?
                .parts
                .cmp(&TagVersion::parse(b)?.parts),
            VersionOrder::Semver => semver(a)?.cmp_precedence(&semver(b)?),
            VersionOrder::Pep440 => pep440::Version::parse(a)?.cmp(&pep440::Version::parse(b)?),
        })
    }

    /// A build of a version, such as `2.0+cpu`, has the flaws of that version.
    pub(crate) fn without_build(self, version: &str) -> &str {
        match self {
            VersionOrder::Tag => version,
            _ => version.split('+').next().unwrap_or(version),
        }
    }

    fn is_prerelease(self, version: &str) -> bool {
        match self {
            VersionOrder::Tag => false,
            VersionOrder::Semver => semver(version).is_some_and(|v| !v.pre.is_empty()),
            VersionOrder::Pep440 => {
                pep440::Version::parse(version).is_some_and(|v| v.is_prerelease())
            }
        }
    }

    /// The releases that can replace `current`, newest first. A pre-release only replaces
    /// another one.
    pub fn candidates<'a>(self, current: &str, all: &'a [Release]) -> Vec<&'a Release> {
        if self == VersionOrder::Tag {
            return candidates(current, all);
        }
        let prerelease = self.is_prerelease(current);
        let mut found: Vec<&Release> = all
            .iter()
            .filter(|r| self.compare(&r.version, current) == Some(Ordering::Greater))
            .filter(|r| prerelease || !self.is_prerelease(&r.version))
            .collect();
        found.sort_by(|a, b| {
            let order = self.compare(&b.version, &a.version);
            order.expect("a candidate is a version")
        });
        found
    }

    /// Whether `to` can take the place of `from` for what already admits `from`.
    pub(crate) fn in_range(self, from: &str, to: &str) -> bool {
        match (self, semver(from), semver(to)) {
            (VersionOrder::Semver, Some(from), Some(to)) => same_range(&from, &to),
            _ => self.update_type(from, to) != UpdateType::Major,
        }
    }

    /// Between two versions that `compare` reads.
    pub fn update_type(self, from: &str, to: &str) -> UpdateType {
        // Beside the parts, what makes an update major whatever they say.
        let parts = |version: &str| {
            let parts = match self {
                VersionOrder::Tag => TagVersion::parse(version).map(|v| ((0, 0, 0), v.parts)),
                VersionOrder::Semver => {
                    semver(version).map(|v| (range(&v), vec![v.major, v.minor, v.patch]))
                }
                VersionOrder::Pep440 => {
                    pep440::Version::parse(version).map(|v| ((v.epoch, 0, 0), v.release))
                }
            };
            parts.expect("a candidate is a version")
        };
        let ((from_range, from), (to_range, to)) = (parts(from), parts(to));
        if from_range != to_range {
            return UpdateType::Major;
        }
        first_difference(&from, &to)
    }
}

/// Cargo locks one version of a crate per range: a major, or under 0 a minor or a patch. npm's `^` is the same.
pub(crate) fn range(version: &semver::Version) -> (u64, u64, u64) {
    match (version.major, version.minor) {
        (0, 0) => (0, 0, version.patch),
        (0, minor) => (0, minor, 0),
        (major, _) => (major, 0, 0),
    }
}

/// Whether `new` is in the range of `old`. A requirement such as `^1.0.0-alpha.1` admits the
/// pre-releases of 1.0.0 alone.
pub(crate) fn same_range(old: &semver::Version, new: &semver::Version) -> bool {
    let release = |v: &semver::Version| (v.major, v.minor, v.patch);
    let admitted = new.pre.is_empty() || (!old.pre.is_empty() && release(old) == release(new));
    range(old) == range(new) && admitted
}

fn semver(version: &str) -> Option<semver::Version> {
    semver::Version::parse(version).ok()
}

/// A first part such as 20240807 is a snapshot date, not a major version.
fn date_like(v: &TagVersion) -> bool {
    matches!(v.parts.first(), Some(10_000_000..=99_999_999))
}

/// The releases that can replace `current`, newest first.
pub fn candidates<'a>(current: &str, all: &'a [Release]) -> Vec<&'a Release> {
    let Some(current) = TagVersion::parse(current) else {
        return Vec::new();
    };
    let mut found: Vec<(TagVersion, &Release)> = all
        .iter()
        .filter_map(|r| Some((TagVersion::parse(&r.version)?, r)))
        .filter(|(v, _)| {
            same_format(v, &current) && date_like(v) == date_like(&current) && newer(v, &current)
        })
        .collect();
    found.sort_by(|(a, _), (b, _)| b.parts.cmp(&a.parts));
    found.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_table() {
        let p = |s| TagVersion::parse(s).map(|v| (v.prefix, v.parts, v.suffix));
        assert_eq!(p("v4.1.0"), Some(("v".into(), vec![4, 1, 0], "".into())));
        assert_eq!(
            p("1.27-alpine"),
            Some(("".into(), vec![1, 27], "-alpine".into()))
        );
        assert_eq!(
            p("1.27.0-alpine3.19"),
            Some(("".into(), vec![1, 27, 0], "-alpine3.19".into()))
        );
        assert_eq!(p("20240101"), Some(("".into(), vec![20240101], "".into())));
        assert_eq!(p("latest"), None);
        assert_eq!(p("stable"), None);
        assert_eq!(p("99999999999999999999999"), None);
    }

    #[test]
    fn successor_table() {
        let rel = |v: &str| Release {
            version: v.into(),
            pin: None,
            withdrawn: false,
            unusable: None,
        };
        let all: Vec<Release> = [
            "1.26-alpine",
            "1.27-alpine",
            "1.28-alpine",
            "1.28",
            "1.28.1-alpine",
            "1.29-rc1",
            "1.28-alpine3.19",
            "2.0-alpine",
            "latest",
        ]
        .map(rel)
        .into();
        let got: Vec<&str> = candidates("1.27-alpine", &all)
            .iter()
            .map(|r| r.version.as_str())
            .collect();
        assert_eq!(got, ["2.0-alpine", "1.28-alpine"]);
        assert!(candidates("latest", &all).is_empty());
        let tags: Vec<Release> = ["v3", "v4", "v5", "v4.2.0"].map(rel).into();
        assert_eq!(
            candidates("v4", &tags)
                .iter()
                .map(|r| r.version.as_str())
                .collect::<Vec<_>>(),
            ["v5"]
        );

        let got = |current: &str, tags: &[&str]| -> Vec<String> {
            let all: Vec<Release> = tags.iter().map(|t| rel(t)).collect();
            candidates(current, &all)
                .iter()
                .map(|r| r.version.clone())
                .collect()
        };
        assert_eq!(got("3", &["4", "20240807"]), ["4"]);
        assert_eq!(got("20240101", &["20240807", "4"]), ["20240807"]);
        assert_eq!(got("1.9", &["1.10"]), ["1.10"]);
        assert_eq!(got("v1.2.3", &["1.3.0"]), ["1.3.0"]);
    }

    #[test]
    fn version_orders() {
        use Ordering::{Equal, Greater, Less};
        use VersionOrder::{Pep440, Semver};
        for (order, a, b, want) in [
            (Semver, "1.0.0-rc.1", "1.0.0", Some(Less)),
            (Semver, "1.0.0+a", "1.0.0+b", Some(Equal)),
            (Semver, "1.10.0", "1.9.0", Some(Greater)),
            (Semver, "1.0", "1.0.0", None),
            (Pep440, "1.0.dev1", "1.0a1", Some(Less)),
            (Pep440, "1.0a1.dev2", "1.0a1", Some(Less)),
            (Pep440, "1.0a1", "1.0rc1", Some(Less)),
            (Pep440, "1.0rc1", "1.0", Some(Less)),
            (Pep440, "1.0", "1.0.post1", Some(Less)),
            (Pep440, "1.0.post1.dev1", "1.0.post1", Some(Less)),
            (Pep440, "1.0", "1.0+local.1", Some(Less)),
            (Pep440, "1.10", "1.9", Some(Greater)),
            (Pep440, "1!0.5", "2.0", Some(Greater)),
            (Pep440, "1.0", "1.0.0", Some(Equal)),
            (Pep440, "v1.0", "1.0", Some(Equal)),
            (Pep440, "1.0-1", "1.0.post1", Some(Equal)),
            (Pep440, "1.0-Preview_2", "1.0rc2", Some(Equal)),
            (Pep440, "1.0a.dev1", "1.0a0.dev1", Some(Equal)),
            (Pep440, "1.0dev_", "1.0.dev0", Some(Equal)),
            (Pep440, "1.0-final", "1.0", None),
            (Pep440, "1.*", "1.0", None),
            (Pep440, "", "1.0", None),
        ] {
            assert_eq!(order.compare(a, b), want, "{a} {b}");
        }

        // A pre-release is a candidate only for a pre-release.
        let got = |order: VersionOrder, current: &str, all: &[&str]| {
            let release = |v: &&str| Release {
                version: v.to_string(),
                pin: None,
                withdrawn: false,
                unusable: None,
            };
            let all: Vec<Release> = all.iter().map(release).collect();
            let found = order.candidates(current, &all);
            Vec::from_iter(found.iter().map(|r| r.version.clone()))
        };
        let all = ["1.9.0", "2.0.0-rc.1", "1.10.0", "1.0.0"];
        assert_eq!(got(Semver, "1.0.0", &all), ["1.10.0", "1.9.0"]);
        assert_eq!(got(Semver, "2.0.0-beta", &all), ["2.0.0-rc.1"]);
        let all = ["1.1", "2.0.dev1", "2.0b1", "1.1.post1"];
        assert_eq!(got(Pep440, "1.0", &all), ["1.1.post1", "1.1"]);

        assert_eq!(Pep440.update_type("1.0", "1.0.1"), UpdateType::Patch);
        assert_eq!(Pep440.update_type("1", "1.2"), UpdateType::Minor);
        assert_eq!(Pep440.update_type("1.0", "1!1.0"), UpdateType::Major);
        for (from, to, want) in [
            ("0.12.1", "0.13.0", UpdateType::Major),
            ("0.0.5", "0.0.7", UpdateType::Major),
            ("0.12.1", "0.12.4", UpdateType::Patch),
            ("1.2.0", "1.3.0", UpdateType::Minor),
            ("1.0.0-rc.1", "1.0.0", UpdateType::Patch),
        ] {
            assert_eq!(Semver.update_type(from, to), want, "{from} {to}");
        }
        assert_eq!(Pep440.update_type("0.1", "0.2"), UpdateType::Minor);
        assert_eq!(
            VersionOrder::Tag.update_type("v0.1.0", "v0.2.0"),
            UpdateType::Minor
        );
    }

    #[test]
    fn update_type_table() {
        let t = |a, b| {
            update_type(
                &TagVersion::parse(a).unwrap(),
                &TagVersion::parse(b).unwrap(),
            )
        };
        assert_eq!(t("1.2.3", "2.0.0"), UpdateType::Major);
        assert_eq!(t("1.2.3", "1.3.0"), UpdateType::Minor);
        assert_eq!(t("1.2.3", "1.2.4"), UpdateType::Patch);
        assert_eq!(t("v4", "v5"), UpdateType::Major);
    }
}
