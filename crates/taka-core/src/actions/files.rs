//! Finds the `uses:` references and the images of a workflow or an action.

use std::fmt;
use std::path::Path;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_saphyr::Spanned;

use crate::docker::image_ref::image_dependency;
use crate::ecosystem::around;
use crate::model::{Dependency, EcosystemId, Location, PinSource, Reference};
use crate::parse::{made_of, yaml_documents};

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
        unresolved_reason: None,
        foreign: None,
        locked: None,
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

/// `line` with the reference `raw` moved to `version`, or to the commit `pin` of that
/// version, named in the comment that `comment_version` reads.
pub(crate) fn rewrite_action(
    raw: &str,
    line: &str,
    version: &str,
    pin: Option<&str>,
) -> Result<String, String> {
    if !made_of(version, "._-/+") || pin.is_some_and(|p| !is_commit(p)) {
        return Err("not a version or a commit".into());
    }
    let (before, after) = around(line, raw)?;
    let (action, _) = raw.split_once('@').ok_or("the reference has no `@`")?;
    let Some(pin) = pin else {
        return Ok(format!("{before}{action}@{version}{after}"));
    };
    let number = version.strip_prefix('v').unwrap_or_default();
    if !number.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(format!(
            "`{version}` cannot be written as a version comment"
        ));
    }
    let after = match comment_version(raw, line) {
        // Its first occurrence: only quotes, braces and `#` come before the comment.
        Some(old) => after.replacen(&old, version, 1),
        None => {
            // A comment goes after the closing quote and braces, and hides what follows.
            let tail = after.trim_start_matches(['"', '\'', '}', ' ', '\t']);
            if !tail.is_empty() && !tail.starts_with('#') {
                return Err("no place for a version comment after the reference".into());
            }
            let closing = after[..after.len() - tail.len()].trim_end();
            let rest = &after[closing.len()..];
            format!("{closing} # {version}{rest}")
        }
    };
    Ok(format!("{before}{action}@{pin}{after}"))
}

/// The `uses` and images of a workflow or an action.
pub fn extract_workflow(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    let lines: Vec<&str> = content.lines().collect();
    let at = |line| {
        Some(Location {
            path: path.to_path_buf(),
            line,
        })
    };
    let mut found = Vec::new();
    for document in yaml_documents::<Node>(content)? {
        let mut uses = Vec::new();
        document.uses(&mut uses);
        found.extend(uses.into_iter().filter_map(|(uses, line)| {
            let text = (line as usize).checked_sub(1).and_then(|n| lines.get(n));
            action_dependency(uses, text.copied().unwrap_or(""), at(line))
        }));
        found.extend(
            job_images(&document)
                .into_iter()
                // An empty image starts no container.
                .filter(|(image, _)| !image.trim().is_empty())
                .map(|(image, line)| image_dependency(image, at(line))),
        );
        // Any other value of an action's `runs.image` is a file of the repository.
        let runs = document.get("runs").and_then(|(runs, _)| runs.get("image"));
        if let Some((Node::Text(image), line)) = runs
            && let Some(image) = image.strip_prefix("docker://")
        {
            found.push(image_dependency(image, at(line)));
        }
    }
    found.sort_by(|a, b| a.location.cmp(&b.location));
    // Steps that share an anchor are one place in the file.
    found.dedup();
    Ok(found)
}

/// The `container` and `services` of every job.
fn job_images(document: &Node) -> Vec<(&str, u32)> {
    let mut images = Vec::new();
    let jobs = document.get("jobs").map(|(jobs, _)| jobs.entries());
    for (_, job, _) in jobs.unwrap_or_default() {
        images.extend(job.get("container").and_then(image_of));
        match job.get("services") {
            // An expression that gives all the services: not knowing them is reported.
            Some((Node::Text(all), line)) => images.push((all.as_str(), line)),
            Some((services, _)) => {
                let each = services.entries().iter();
                images.extend(each.filter_map(|(_, service, line)| image_of((service, *line))));
            }
            None => {}
        }
    }
    images
}

/// A container or a service: the image itself, or a mapping with `image`.
fn image_of((node, line): (&Node, u32)) -> Option<(&str, u32)> {
    match node {
        Node::Text(image) => Some((image, line)),
        _ => match node.get("image")? {
            (Node::Text(image), line) => Some((image, line)),
            _ => None,
        },
    }
}

/// A YAML value reduced to what is looked at: texts, and where each entry is written.
enum Node {
    Text(String),
    Seq(Vec<Node>),
    Map(Vec<(String, Node, u32)>),
    Other,
}

impl Node {
    fn entries(&self) -> &[(String, Node, u32)] {
        match self {
            Node::Map(entries) => entries,
            _ => &[],
        }
    }

    fn get(&self, key: &str) -> Option<(&Node, u32)> {
        let found = self.entries().iter().find(|(k, ..)| k == key);
        found.map(|(_, value, line)| (value, *line))
    }

    /// Every string under a `uses` key, at any depth.
    fn uses<'a>(&'a self, found: &mut Vec<(&'a str, u32)>) {
        match self {
            Node::Seq(items) => items.iter().for_each(|item| item.uses(found)),
            Node::Map(entries) => {
                for (key, value, line) in entries {
                    match value {
                        Node::Text(text) if key == "uses" => found.push((text, *line)),
                        _ => value.uses(found),
                    }
                }
            }
            Node::Text(_) | Node::Other => {}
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
        Ok(Node::Other)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_bytes<E>(self, _: &[u8]) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        Node::deserialize(deserializer)
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        Node::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(Node::Seq(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut entries = Vec::new();
        while let Some(key) = map.next_key::<Node>()? {
            let value = map.next_value::<Spanned<Node>>()?;
            // Where the text is written, which for an alias is the anchor.
            let line = u32::try_from(value.defined.line()).unwrap_or(u32::MAX);
            // A key that is not text names nothing looked for, but its value is still read.
            let key = match key {
                Node::Text(key) => key,
                _ => String::new(),
            };
            entries.push((key, value.value, line));
        }
        Ok(Node::Map(entries))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::actions::GithubActions;
    use crate::ecosystem::Ecosystem;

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
    fn images_of_containers_services_and_action_metadata() {
        macro_rules! fixture {
            ($path:literal) => {
                (
                    $path,
                    include_str!(concat!("../../tests/fixtures/repos/actions-images/", $path)),
                )
            };
        }
        let rows: Vec<_> = [
            fixture!(".github/workflows/ci.yml"),
            fixture!("action.yml"),
            fixture!("composite/action.yaml"),
            fixture!("local/action.yml"),
        ]
        .into_iter()
        .flat_map(|(path, text)| extract_workflow(Path::new(path), text).unwrap())
        .map(|d| {
            let at = d.location.unwrap();
            let path = at.path.display().to_string();
            let unresolved = d.reference.unresolved;
            (
                path,
                at.line,
                d.ecosystem,
                d.name,
                d.reference.version,
                unresolved,
            )
        })
        .collect();
        let (actions, docker) = (EcosystemId::GithubActions, EcosystemId::Docker);
        let ci = ".github/workflows/ci.yml";
        let want = [
            (ci, 5, docker, "docker.io/library/node", Some("20"), false),
            (
                ci,
                8,
                docker,
                "docker.io/library/postgres",
                Some("16.2"),
                false,
            ),
            (ci, 12, docker, "ghcr.io/astral-sh/uv", Some("0.4.0"), false),
            (ci, 15, docker, "${{ matrix.image }}", None, true),
            (
                ci,
                16,
                docker,
                "${{ fromJSON(needs.setup.outputs.services) }}",
                None,
                true,
            ),
            (
                "action.yml",
                4,
                docker,
                "docker.io/library/alpine",
                Some("3.19"),
                false,
            ),
            (
                "composite/action.yaml",
                5,
                actions,
                "actions/checkout",
                Some("v4"),
                false,
            ),
        ]
        .map(|(path, line, ecosystem, name, version, unresolved)| {
            let version = version.map(str::to_string);
            (
                path.to_string(),
                line,
                ecosystem,
                name.to_string(),
                version,
                unresolved,
            )
        });
        assert_eq!(rows, want);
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

    #[test]
    fn rewrite_table() {
        let new = "b".repeat(40);
        let pin = Some(new.as_str());
        let tag = "actions/checkout@v4".to_string();
        let sha = format!("actions/checkout@{SHA}");
        let sub = "acme/a/sub@v1".to_string();
        let step = |reference: &str| format!("      - uses: {reference}");
        let bumped = format!("actions/checkout@{new}");
        let cases = [
            (
                step(&tag),
                &tag,
                "v5",
                None,
                Some(step("actions/checkout@v5")),
            ),
            (
                step(&format!("{sha} # v4.2.1")),
                &sha,
                "v4.2.2",
                pin,
                Some(step(&format!("{bumped} # v4.2.2"))),
            ),
            (
                step(&format!("{sha} # v4.2.1 keep this")),
                &sha,
                "v4.2.2",
                pin,
                Some(step(&format!("{bumped} # v4.2.2 keep this"))),
            ),
            (
                step(&tag),
                &tag,
                "v4.2.2",
                pin,
                Some(step(&format!("{bumped} # v4.2.2"))),
            ),
            (
                step(&format!("\"{tag}\"")),
                &tag,
                "v4.2.2",
                pin,
                Some(step(&format!("\"{bumped}\" # v4.2.2"))),
            ),
            (
                step(&format!("{tag} # keep")),
                &tag,
                "v4.2.2",
                pin,
                Some(step(&format!("{bumped} # v4.2.2 # keep"))),
            ),
            (
                format!("- {{uses: {tag}}}"),
                &tag,
                "v4.2.2",
                pin,
                Some(format!("- {{uses: {bumped}}} # v4.2.2")),
            ),
            // A comment here would hide the rest of the mapping.
            (
                format!("- {{uses: {tag}, id: a}}"),
                &tag,
                "v4.2.2",
                pin,
                None,
            ),
            (step(&sub), &sub, "v2", None, Some(step("acme/a/sub@v2"))),
            (step(&tag), &tag, "4.2.2", pin, None),
            (step(&tag), &tag, "v5\n      - run: x", None, None),
        ];
        for (line, raw, version, pin, want) in cases {
            let dep = action_dependency(raw, &line, None).unwrap();
            let got = GithubActions.rewrite(&dep, &line, version, pin);
            assert_eq!(got.ok(), want, "{line}");
        }
    }
}
