//! Version tags: parsing and comparison.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::Release;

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
    match from.parts.iter().zip(&to.parts).position(|(a, b)| a != b) {
        Some(0) => UpdateType::Major,
        Some(1) => UpdateType::Minor,
        _ => UpdateType::Patch,
    }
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

    #[test]
    fn exactness() {
        assert!(TagVersion::parse("v4.1.0").unwrap().is_exact());
        assert!(!TagVersion::parse("1.27").unwrap().is_exact());
    }
}
