//! `requirements*.txt`, written by hand or compiled by `pip-compile` or `uv pip compile`.

use std::path::Path;

use super::{FOREIGN, declared, is_name};
use crate::model::{Dependency, Location, PinSource};

pub(super) fn extract(path: &Path, content: &str) -> Vec<Dependency> {
    let mut found: Vec<Dependency> = Vec::new();
    let mut other_index = false;
    // While the lines of a `# via` comment are read: whether one names a file or the project.
    let mut via: Option<bool> = None;
    // pip reads past a byte order mark.
    let mut lines = (1..).zip(content.trim_start_matches('\u{feff}').lines());
    while let Some((number, first)) = lines.next() {
        let mut text = first.to_string();
        while !text.trim_start().starts_with('#') && text.ends_with('\\') {
            text.pop();
            match lines.next() {
                Some((_, next)) => text.push_str(next),
                None => break,
            }
        }
        let (code, comment) = split_comment(&text);
        let code = code.trim();
        let mut entries = "";
        if let Some(rest) = via_start(comment) {
            via = Some(false);
            entries = rest;
        } else if code.is_empty() && comment.starts_with("  ") && via.is_some() {
            entries = comment;
        } else {
            via = None;
        }
        if !code.is_empty() {
            let location = Location {
                path: path.into(),
                line: number,
            };
            match line(code, location) {
                Line::Dependency(dep) => found.push(*dep),
                Line::OtherIndex => other_index = true,
                Line::Skipped => {}
            }
        }
        if let (Some(direct), Some(dep)) = (&mut via, found.last_mut()) {
            for entry in entries.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                // Only a package is named by its name alone.
                *direct |= !is_name(entry.split('[').next().unwrap_or(entry));
                dep.transitive = !*direct;
            }
        }
    }
    if other_index {
        for dep in &mut found {
            dep.foreign = Some(FOREIGN.into());
        }
    }
    found
}

/// What is before and after the `#` that starts a comment.
fn split_comment(text: &str) -> (&str, &str) {
    let starts = |&(at, _): &(usize, &str)| at == 0 || text[..at].ends_with(char::is_whitespace);
    match text.match_indices('#').find(starts) {
        Some((at, _)) => (&text[..at], &text[at + 1..]),
        None => (text, ""),
    }
}

/// What follows `via` when the comment starts with it.
fn via_start(comment: &str) -> Option<&str> {
    let rest = comment.trim().strip_prefix("via")?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then_some(rest)
}

enum Line {
    Dependency(Box<Dependency>),
    /// An option that makes pip look somewhere else than PyPI.
    OtherIndex,
    Skipped,
}

fn line(mut code: &str, location: Location) -> Line {
    if code.starts_with('-') {
        let option = code.split([' ', '\t', '=']).next().unwrap_or(code);
        let long = ["--index-url", "--extra-index-url", "--find-links"];
        // A short option can carry its value without a space.
        if long.contains(&option) || code.starts_with("-i") || code.starts_with("-f") {
            return Line::OtherIndex;
        }
        let editable = code.strip_prefix("--editable").or(code.strip_prefix("-e"));
        match editable {
            Some(rest) => code = rest.trim_start_matches([' ', '\t', '=']),
            None => return Line::Skipped,
        }
    }
    let requirement = code.split(" --").next().unwrap_or(code);
    let requirement = requirement
        .split("\t--")
        .next()
        .unwrap_or(requirement)
        .trim();
    // A marker can hold a slash.
    let before_marker = requirement.split(';').next().unwrap_or(requirement);
    let Some(first) = before_marker.split_whitespace().next() else {
        return Line::Skipped;
    };
    let named_url = super::requirement(requirement).is_some_and(|r| r.url);
    let vcs = ["git+", "hg+", "svn+", "bzr+"];
    let url = first.contains("://") || vcs.iter().any(|v| first.starts_with(v));
    if url && !named_url {
        if first.starts_with("file:") {
            return Line::Skipped;
        }
        return Line::Dependency(Box::new(declared(requirement, location)));
    }
    let path = first.starts_with(['.', '/', '~'])
        || first.contains(['/', '\\'])
        || [".whl", ".tar.gz", ".zip"]
            .iter()
            .any(|e| first.ends_with(e));
    if path && !named_url {
        return Line::Skipped;
    }
    let mut dep = declared(requirement, location);
    // `--hash=x` or `--hash x`.
    let mut words = code.split([' ', '\t', '=']).filter(|word| !word.is_empty());
    let hash = words
        .find(|word| *word == "--hash")
        .and_then(|_| words.next());
    if let Some(hash) = hash {
        dep.reference.pin = Some(hash.into());
        dep.reference.pin_source = Some(PinSource::Inline);
    }
    Line::Dependency(Box::new(dep))
}
