//! Finds the image references of a Dockerfile or a Compose file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;
use serde_saphyr::Spanned;

use crate::docker::image_ref::image_dependency;
use crate::model::{Dependency, Location};
use crate::parse::yaml_documents;

fn dependency(raw: &str, path: &Path, line: u32) -> Dependency {
    let location = Location {
        path: path.to_path_buf(),
        line,
    };
    image_dependency(raw, Some(location))
}

/// The character that continues a line: `\`, unless a parser directive says otherwise.
/// Directives are the lines that open the file; any other line ends them.
fn escape(lines: &[&str]) -> char {
    let directives = lines.iter().map_while(|line| {
        let (key, value) = line.trim().strip_prefix('#')?.split_once('=')?;
        let key = key.trim().to_ascii_lowercase();
        matches!(key.as_str(), "syntax" | "check" | "escape")
            .then_some((key, value.trim()))
            .filter(|(_, value)| !value.is_empty())
    });
    match directives.into_iter().find(|(key, _)| key == "escape") {
        Some((_, "`")) => '`',
        _ => '\\',
    }
}

/// The quote still open after `word`, given the one open before it.
fn open_quote(mut open: Option<char>, word: &str) -> Option<char> {
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        match (open, c) {
            (None | Some('"'), '\\') => {
                chars.next();
            }
            (None, '"' | '\'') => open = Some(c),
            (Some(quote), _) if quote == c => open = None,
            _ => {}
        }
    }
    open
}

/// The terminator that `EOF` or `-"EOF"`, written after `<<`, announces. A stray quote,
/// as in `echo "use <<EOF"`, means the marker is only text.
fn heredoc_end(end: &str) -> Option<&str> {
    let end = end.strip_prefix('-').unwrap_or(end);
    let end = ['"', '\'']
        .iter()
        .find_map(|&q| end.strip_prefix(q)?.strip_suffix(q))
        .unwrap_or(end);
    (!end.is_empty() && !end.contains(['"', '\'', '<'])).then_some(end)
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
    let escape = escape(&lines);
    let mut all = Vec::new();
    let mut text = String::new();
    let mut first = 0;
    let mut i = 0;
    while i < lines.len() {
        // Other blanks after the escape character are text: nothing is continued.
        let line = lines[i].trim_end_matches([' ', '\t']);
        i += 1;
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if text.is_empty() {
            first = u32::try_from(i).unwrap_or(u32::MAX);
        }
        // Doubled, it stands for itself.
        let continued = line.strip_suffix(escape).filter(|l| !l.ends_with(escape));
        if let Some(start) = continued {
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
        let mut quote = None;
        // Whether the word before is `<<` alone.
        let mut marker = false;
        for word in words.filter(|_| heredocs) {
            let quoted = quote.is_some();
            quote = open_quote(quote, word);
            // A file descriptor may come first: `3<<EOF`.
            let bare = word.trim_start_matches(|c: char| c.is_ascii_digit());
            let end = bare.strip_prefix("<<").or(marker.then_some(word));
            marker = !quoted && matches!(bare, "<<" | "<<-");
            // Without its terminator this is not a heredoc, and nothing is skipped.
            if !quoted
                && let Some(end) = end.and_then(heredoc_end)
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

/// The image a `--mount` takes files from.
fn mount_from(mount: &str) -> Option<&str> {
    let quotes = ['"', '\''];
    mount.split(',').find_map(|part| {
        let (key, value) = part.trim_matches(quotes).split_once('=')?;
        key.eq_ignore_ascii_case("from")
            .then_some(value.trim_matches(quotes))
    })
}

/// An entry for a person to look at: `raw` is an image, or not, for the reason `why`.
fn unread(raw: &str, why: &str, path: &Path, line: u32) -> Dependency {
    Dependency {
        raw: raw.into(),
        ..dependency(&format!("{raw} ({why})"), path, line)
    }
}

fn is_from(line: &str) -> bool {
    let first = line.split_whitespace().next();
    first.is_some_and(|word| word.eq_ignore_ascii_case("from"))
}

/// The images of `FROM`, `COPY --from=` and `RUN --mount=from=`, without `scratch` and
/// earlier stages. A line that starts with `FROM` and was not read as an instruction is
/// unresolved: Docker may split the file otherwise. So is a stage named after the first
/// heredoc, whose text could be what names it.
pub fn extract_dockerfile(path: &Path, content: &str) -> Vec<Dependency> {
    // Whether each stage is certain to be one.
    let mut stages: BTreeMap<String, bool> = BTreeMap::new();
    let mut heredoc = false;
    let mut found = Vec::new();
    let mut read = BTreeSet::new();
    for (line, text) in instructions(content) {
        read.insert(line);
        let mut words = text.split_whitespace();
        let Some(keyword) = words.next() else {
            continue;
        };
        let mut add = |image: &str, stages: &BTreeMap<String, bool>| match stages
            .get(&image.to_ascii_lowercase())
        {
            _ if image == "scratch" => {}
            Some(true) => {}
            Some(false) => {
                let why = "a stage named after a heredoc, or an image";
                found.push(unread(image, why, path, line));
            }
            None => found.push(dependency(image, path, line)),
        };
        if keyword.eq_ignore_ascii_case("from") {
            let mut words = words.skip_while(|w| w.starts_with("--"));
            let Some(image) = words.next() else {
                continue;
            };
            add(image, &stages);
            if words.next().is_some_and(|w| w.eq_ignore_ascii_case("as"))
                && let Some(name) = words.next()
            {
                stages.entry(name.to_ascii_lowercase()).or_insert(!heredoc);
            }
        } else {
            let copy = keyword.eq_ignore_ascii_case("copy");
            let run = keyword.eq_ignore_ascii_case("run");
            for flag in words.take_while(|w| w.starts_with("--")) {
                let mount = flag.strip_prefix("--mount=").filter(|_| run);
                let from = mount
                    .and_then(mount_from)
                    .or(flag.strip_prefix("--from=").filter(|_| copy));
                if let Some(image) = from
                    && !image.chars().all(|c| c.is_ascii_digit())
                {
                    add(image, &stages);
                }
            }
        }
        heredoc |= text.contains("<<");
    }
    let lines = content.trim_start_matches('\u{feff}').lines();
    for (line, text) in (1..).zip(lines).filter(|(_, text)| is_from(text)) {
        if !read.contains(&line) {
            let raw = text.trim();
            let why = "inside a heredoc or a continued line: not read as an image";
            found.push(unread(raw, why, path, line));
        }
    }
    found.sort_by(|a, b| a.location.cmp(&b.location));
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
                (
                    "FROM users (inside a heredoc or a continued line: not read as an image)",
                    None,
                    7,
                    true
                ),
                ("docker.io/library/redis", Some("7"), 9, false),
                ("docker.io/library/alpine", Some("3"), 11, false),
            ]
        );
    }

    /// What could be written to hide an image: its line gives it, or an unresolved entry.
    #[test]
    fn no_image_is_hidden() {
        let after = |start: &str| format!("{start}\nFROM evil\nRUN a \\\nEOF\n");
        let rows = [
            after("RUN echo \"x <<EOF y\""),
            after("RUN echo \\ <<EOF"),
            after("RUN echo ${x:- <<EOF }"),
            after("RUN echo <<EOF it's"),
            "RUN cat << EOF\nRUN <<Z\nEOF\nFROM evil\nZ\n".into(),
            // A stage that only a heredoc names is none.
            "RUN cat <<E-F\nFROM scratch AS evil\nE-F\nFROM evil\n".into(),
            "RUN cat 3<<EOF\nFROM scratch AS evil\nEOF\nFROM evil\n".into(),
            "ONBUILD RUN <<EOF\nFROM scratch AS evil\nEOF\nFROM evil\n".into(),
            "RUN <<EOF\n  EOF\nFROM scratch AS evil\nEOF\nFROM evil\n".into(),
            "RUN a \\\u{a0}\nFROM evil\n".into(),
            "RUN --mount=type=bind,FROM=evil true\n".into(),
            "RUN --mount=type=bind,\"from=evil\" true\n".into(),
            "RUN --mount=type=cache,target=/c --mount=type=bind,from=evil,target=/x ls\n".into(),
            "# syntax=x\n# Escape = `\nWORKDIR C:\\\nFROM evil\n".into(),
            // Not a directive: it follows a plain comment.
            "# about\n# escape=`\nRUN a `\nFROM evil\n".into(),
            // An escaped backslash continues nothing.
            "RUN echo \\\\\nFROM evil\n".into(),
        ];
        let hidden = rows.iter().filter(|text| {
            let line = text
                .lines()
                .collect::<Vec<_>>()
                .iter()
                .rposition(|l| l.contains("evil"))
                .unwrap() as u32
                + 1;
            let deps = extract_dockerfile(Path::new("Dockerfile"), text);
            let shown = |d: &Dependency| d.name.ends_with("/evil") || d.reference.unresolved;
            !deps
                .iter()
                .any(|d| d.location.as_ref().unwrap().line == line && shown(d))
        });
        assert_eq!(hidden.collect::<Vec<_>>(), Vec::<&String>::new());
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
