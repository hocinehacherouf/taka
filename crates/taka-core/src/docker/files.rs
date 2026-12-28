//! Finds the image references of a Dockerfile or a Compose file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;
use serde_saphyr::Spanned;

use crate::docker::image_ref::image_dependency;
use crate::model::{Dependency, Location};

fn dependency(raw: &str, path: &Path, line: u32) -> Dependency {
    let location = Location {
        path: path.to_path_buf(),
        line,
    };
    image_dependency(raw, Some(location))
}

/// The terminator a word such as `<<EOF` or `<<-"EOF"` announces. A stray quote,
/// as in `echo "use <<EOF"`, means the marker is only text.
fn heredoc_end(word: &str) -> Option<&str> {
    let end = word.strip_prefix("<<")?;
    let end = end.strip_prefix('-').unwrap_or(end);
    let end = ['"', '\'']
        .iter()
        .find_map(|&q| end.strip_prefix(q)?.strip_suffix(q))
        .unwrap_or(end);
    let name = end.starts_with(|c: char| c.is_ascii_alphabetic())
        && end.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    name.then_some(end)
}

/// The instructions with their first line, continuations joined, comments and
/// heredoc bodies left out.
fn instructions(content: &str) -> Vec<(u32, String)> {
    let lines: Vec<&str> = content.trim_start_matches('\u{feff}').lines().collect();
    // Where each line's text occurs, so that looking for a terminator stays cheap.
    let mut ends: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (n, line) in lines.iter().enumerate() {
        ends.entry(line.trim()).or_default().push(n);
    }
    let mut all = Vec::new();
    let mut text = String::new();
    let mut first = 0;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim_end();
        i += 1;
        if line.trim_start().starts_with('#') || line.is_empty() {
            continue;
        }
        if text.is_empty() {
            first = u32::try_from(i).unwrap_or(u32::MAX);
        }
        if let Some(start) = line.strip_suffix('\\') {
            text.push_str(start);
            continue;
        }
        text.push_str(line);
        let mut words = text.split_whitespace();
        let heredocs = words.next().is_some_and(|keyword| {
            ["run", "copy", "add"]
                .iter()
                .any(|k| keyword.eq_ignore_ascii_case(k))
        });
        for word in words.filter(|_| heredocs) {
            // Without its terminator this is not a heredoc, and nothing is skipped.
            if let Some(end) = heredoc_end(word)
                && let Some(found) = ends.get(end)
                && let Some(&n) = found.get(found.partition_point(|&n| n < i))
            {
                i = n + 1;
            }
        }
        all.push((first, std::mem::take(&mut text)));
    }
    if !text.is_empty() {
        all.push((first, text));
    }
    all
}

/// The images of `FROM` and `COPY --from=`, without `scratch` and earlier stages.
pub fn extract_dockerfile(path: &Path, content: &str) -> Vec<Dependency> {
    let mut stages = BTreeSet::new();
    let mut found = Vec::new();
    for (line, text) in instructions(content) {
        let mut words = text.split_whitespace();
        let Some(keyword) = words.next() else {
            continue;
        };
        let external = |image: &str, stages: &BTreeSet<String>| {
            image != "scratch" && !stages.contains(&image.to_ascii_lowercase())
        };
        if keyword.eq_ignore_ascii_case("from") {
            let mut words = words.skip_while(|w| w.starts_with("--"));
            let Some(image) = words.next() else {
                continue;
            };
            if external(image, &stages) {
                found.push(dependency(image, path, line));
            }
            if words.next().is_some_and(|w| w.eq_ignore_ascii_case("as"))
                && let Some(name) = words.next()
            {
                stages.insert(name.to_ascii_lowercase());
            }
        } else if keyword.eq_ignore_ascii_case("copy") {
            let from = words
                .take_while(|w| w.starts_with("--"))
                .find_map(|w| w.strip_prefix("--from="));
            if let Some(image) = from
                && !image.chars().all(|c| c.is_ascii_digit())
                && external(image, &stages)
            {
                found.push(dependency(image, path, line));
            }
        }
    }
    found
}

#[derive(Deserialize)]
struct Compose {
    #[serde(default)]
    services: Option<BTreeMap<String, Option<Service>>>,
}

#[derive(Deserialize)]
struct Service {
    #[serde(default)]
    image: Option<Spanned<String>>,
}

/// Read with `serde-saphyr`, which bounds alias expansion and nesting: the file
/// is not trusted.
pub(crate) fn yaml_documents<T: serde::de::DeserializeOwned>(
    content: &str,
) -> Result<Vec<T>, String> {
    let options = serde_saphyr::options! { with_snippet: false };
    serde_saphyr::from_multiple_with_options(content, options).map_err(|error| {
        match error.location() {
            Some(at) => format!("line {}: {error}", at.line()),
            None => error.to_string(),
        }
    })
}

/// Every `services.<name>.image`.
pub fn extract_compose(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    let mut found: Vec<Dependency> = yaml_documents::<Compose>(content)?
        .into_iter()
        .filter_map(|d| d.services)
        .flat_map(BTreeMap::into_values)
        .filter_map(|service| service?.image)
        .map(|image| {
            // Where the text is written, which for an alias is the anchor.
            let line = u32::try_from(image.defined.line()).unwrap_or(u32::MAX);
            dependency(&image.value, path, line)
        })
        .collect();
    found.sort_by(|a, b| a.location.cmp(&b.location));
    // Services that share an anchor are one place in the file.
    found.dedup();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::model::PinSource;

    /// (name, version, line, unresolved)
    fn rows(deps: &[Dependency]) -> Vec<(&str, Option<&str>, u32, bool)> {
        deps.iter()
            .map(|d| {
                let line = d.location.as_ref().unwrap().line;
                let version = d.reference.version.as_deref();
                (d.name.as_str(), version, line, d.reference.unresolved)
            })
            .collect()
    }

    #[test]
    fn dockerfile_fixture() {
        let text = include_str!("../../tests/fixtures/repos/docker-basic/Dockerfile");
        let deps = extract_dockerfile(Path::new("Dockerfile"), text);
        assert_eq!(
            rows(&deps),
            [
                ("docker.io/library/golang", Some("1.22-alpine"), 2, false),
                ("${BASE}", None, 3, true),
                ("ghcr.io/astral-sh/uv", Some("0.4.0"), 6, false),
                ("docker.io/library/nginx", Some("1.27"), 7, false),
            ]
        );
        let digest = format!("sha256:{}1", "0".repeat(63));
        assert_eq!(deps[3].reference.pin, Some(digest));
        assert_eq!(deps[3].reference.pin_source, Some(PinSource::Inline));
    }

    #[test]
    fn dockerfile_syntax() {
        let text = "from \\\n  # comment\n  nginx:1 as Web\nFROM web\nCOPY --from=0 a b\n\
                    RUN <<EOF\nFROM users\nEOF\ncopy --link --from=redis:7 a b\n\
                    RUN echo \"<<EOF\"\nFROM alpine:3\n";
        let deps = extract_dockerfile(Path::new("Dockerfile"), text);
        assert_eq!(
            rows(&deps),
            [
                ("docker.io/library/nginx", Some("1"), 1, false),
                ("docker.io/library/redis", Some("7"), 9, false),
                ("docker.io/library/alpine", Some("3"), 11, false),
            ]
        );
    }

    #[test]
    fn compose_fixture() {
        let text = include_str!("../../tests/fixtures/repos/docker-basic/compose.yaml");
        let deps = extract_compose(Path::new("compose.yaml"), text).unwrap();
        assert_eq!(
            rows(&deps),
            [
                ("docker.io/library/postgres", Some("16.2"), 3, false),
                ("docker.io/library/redis", Some("latest"), 5, false),
                ("${APP_IMAGE}", None, 7, true),
            ]
        );
    }

    #[test]
    fn compose_anchor_is_located_where_the_image_is_written() {
        let text = "x-a: &a\n  image: redis:7\nservices:\n  one: *a\n  two:\n    <<: *a\n  three: {}\n  four:\n";
        let deps = extract_compose(Path::new("compose.yaml"), text).unwrap();
        assert_eq!(
            rows(&deps),
            [("docker.io/library/redis", Some("7"), 2, false)]
        );
        assert!(
            extract_compose(Path::new("compose.yaml"), "")
                .unwrap()
                .is_empty()
        );
    }
}
