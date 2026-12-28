//! Finds the `uses:` references of a workflow or an action.

use std::fmt;
use std::path::Path;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_saphyr::Spanned;

use crate::docker::files::yaml_documents;
use crate::docker::image_ref::{image_dependency, made_of};
use crate::model::{Dependency, EcosystemId, Location, PinSource, Reference};

/// `None` for a local action. Anything else that is not `owner/repo[/path]@ref`
/// gives an unresolved dependency: the parts end up in API URLs.
pub fn action_dependency(
    uses: &str,
    line_text: &str,
    location: Option<Location>,
) -> Option<Dependency> {
    if uses.starts_with("./") {
        return None;
    }
    if let Some(image) = uses.strip_prefix("docker://") {
        return Some(image_dependency(image, location));
    }
    let dots = |p: &str| p == "." || p == "..";
    let part = |p: &str| made_of(p, "._-") && !dots(p);
    let parsed = uses.split_once('@').and_then(|(action, git_ref)| {
        let mut parts = action.split('/');
        let (owner, repo) = (parts.next()?, parts.next()?);
        let valid =
            part(owner) && part(repo) && made_of(git_ref, "._-/+") && !git_ref.split('/').any(dots);
        valid.then(|| (format!("{owner}/{repo}"), git_ref))
    });
    let unresolved = parsed.is_none();
    let (name, version, pin) = match parsed {
        Some((name, sha)) if is_commit(sha) => (
            name,
            comment_version(uses, line_text),
            Some(sha.to_string()),
        ),
        Some((name, git_ref)) => (name, Some(git_ref.to_string()), None),
        None => (uses.to_string(), None, None),
    };
    Some(Dependency {
        ecosystem: EcosystemId::GithubActions,
        name,
        reference: Reference {
            version,
            pin_source: pin.is_some().then_some(PinSource::Inline),
            pin,
            unresolved,
        },
        location,
        raw: uses.to_string(),
        transitive: false,
    })
}

pub(crate) fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The `v…` of a comment that directly follows the reference on its line.
fn comment_version(uses: &str, line_text: &str) -> Option<String> {
    let (_, rest) = line_text.split_once(uses)?;
    let comment = rest
        .trim_start_matches(['"', '\'', '}', ' ', '\t'])
        .strip_prefix('#')?;
    let word = comment.split_whitespace().next()?;
    let number = word.strip_prefix('v')?;
    number
        .starts_with(|c: char| c.is_ascii_digit())
        .then(|| word.to_string())
}

/// Every string under a `uses` key, at any depth.
pub fn extract_workflow(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    let lines: Vec<&str> = content.lines().collect();
    let mut found: Vec<Dependency> = yaml_documents::<Node>(content)?
        .into_iter()
        .flat_map(Node::into_uses)
        .filter_map(|(uses, line)| {
            let text = (line as usize).checked_sub(1).and_then(|n| lines.get(n));
            let location = Location {
                path: path.to_path_buf(),
                line,
            };
            action_dependency(&uses, text.copied().unwrap_or(""), Some(location))
        })
        .collect();
    found.sort_by(|a, b| a.location.cmp(&b.location));
    // Steps that share an anchor are one place in the file.
    found.dedup();
    Ok(found)
}

/// A YAML value reduced to what is looked for: its text, or the `uses` below it.
enum Node {
    Text(String),
    Other(Vec<(String, u32)>),
}

impl Node {
    fn into_uses(self) -> Vec<(String, u32)> {
        match self {
            Node::Text(_) => Vec::new(),
            Node::Other(uses) => uses,
        }
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NodeVisitor)
    }
}

struct NodeVisitor;

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = Node;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any YAML value")
    }

    fn visit_str<E>(self, text: &str) -> Result<Node, E> {
        Ok(Node::Text(text.to_string()))
    }

    fn visit_bool<E>(self, _: bool) -> Result<Node, E> {
        Ok(Node::Other(Vec::new()))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Node, E> {
        Ok(Node::Other(Vec::new()))
    }

    fn visit_u64<E>(self, _: u64) -> Result<Node, E> {
        Ok(Node::Other(Vec::new()))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Node, E> {
        Ok(Node::Other(Vec::new()))
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Other(Vec::new()))
    }

    fn visit_bytes<E>(self, _: &[u8]) -> Result<Node, E> {
        Ok(Node::Other(Vec::new()))
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        Node::deserialize(deserializer)
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        Node::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut uses = Vec::new();
        while let Some(item) = seq.next_element::<Node>()? {
            uses.extend(item.into_uses());
        }
        Ok(Node::Other(uses))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut uses = Vec::new();
        while let Some(key) = map.next_key::<Node>()? {
            if matches!(&key, Node::Text(k) if k == "uses") {
                let value = map.next_value::<Spanned<Node>>()?;
                // Where the text is written, which for an alias is the anchor.
                let line = u32::try_from(value.defined.line()).unwrap_or(u32::MAX);
                match value.value {
                    Node::Text(text) => uses.push((text, line)),
                    Node::Other(below) => uses.extend(below),
                }
            } else {
                uses.extend(map.next_value::<Node>()?.into_uses());
            }
        }
        Ok(Node::Other(uses))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const SHA: &str = "11bd71901bbe5b1630ceea73d27597364c9af683";

    #[test]
    fn workflow_fixture() {
        let text =
            include_str!("../../tests/fixtures/repos/actions-basic/.github/workflows/ci.yml");
        let deps = extract_workflow(Path::new("ci.yml"), text).unwrap();
        let rows: Vec<_> = deps
            .iter()
            .map(|d| {
                let line = d.location.as_ref().unwrap().line;
                let version = d.reference.version.as_deref();
                (d.ecosystem, d.name.as_str(), version, line)
            })
            .collect();
        let (actions, docker) = (EcosystemId::GithubActions, EcosystemId::Docker);
        assert_eq!(
            rows,
            [
                (actions, "actions/checkout", Some("v4.2.2"), 6),
                (actions, "actions/setup-node", Some("v4"), 7),
                (actions, "tj-actions/changed-files", Some("v45.0.0"), 8),
                (actions, "some/action", Some("main"), 9),
                (docker, "docker.io/library/alpine", Some("3.19"), 11),
                (actions, "${{ matrix.action }}", None, 12),
                (actions, "octo-org/shared", Some("v1.2.0"), 14),
            ]
        );
        assert_eq!(deps[0].reference.pin.as_deref(), Some(SHA));
        assert_eq!(deps[0].reference.pin_source, Some(PinSource::Inline));
        assert_eq!(deps[1].reference.pin, None);
        assert!(deps[5].reference.unresolved);
    }

    #[test]
    fn sha_without_comment_has_no_version() {
        for line in ["", "  # pinned", "  with: v1 # v2"] {
            let uses = format!("a/b@{SHA}");
            let text = format!("- uses: {uses}{line}");
            let dep = action_dependency(&uses, &text, None).unwrap();
            assert_eq!(dep.reference.version, None, "{line}");
            assert_eq!(dep.reference.pin.as_deref(), Some(SHA));
        }
    }

    #[test]
    fn references_that_could_not_go_in_a_url_are_unresolved() {
        for uses in [
            "a/b",
            "a@v1",
            "../b@v1",
            "a/..@v1",
            "a/b@",
            "a/b@../x",
            "a/b@v1?x=1",
            "a/b@v1#x",
            "a/b@%2e%2e",
        ] {
            let dep = action_dependency(uses, "", None).unwrap();
            assert!(dep.reference.unresolved, "{uses}");
        }
    }
}
