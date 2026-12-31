//! `requirements*.txt`, written by hand or compiled by `pip-compile` or `uv pip compile`.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use super::{all_foreign, declared, file_name, is_name, is_vcs};
use crate::ecosystem::ExtractedFile;
use crate::model::{Dependency, Location, PinSource};
use crate::parse::inside;

pub(super) fn extract(path: &Path, content: &str) -> Vec<Dependency> {
    let mut found: Vec<Dependency> = Vec::new();
    let mut other_index = false;
    // While the lines of a `# via` comment are read: whether one names a file or the project.
    let mut via: Option<bool> = None;
    // The dependency a `# via` comment would speak of.
    let mut current: Option<usize> = None;
    for (number, text) in logical_lines(content) {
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
            other_index |= names_index(code);
            current = line(code, location).map(|dep| {
                found.push(dep);
                found.len() - 1
            });
        }
        if let (Some(direct), Some(dep)) = (&mut via, current.map(|at| &mut found[at])) {
            for entry in entries.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                // Only a package is named by its name alone.
                *direct |= !is_name(entry.split('[').next().unwrap_or(entry));
                dep.transitive = !*direct;
            }
        }
    }
    if other_index {
        all_foreign(&mut found);
    }
    found
}

/// The files under the scanned root that the file at `path` installs with `-r` and `-c`.
pub(super) fn included(path: &Path, content: &str) -> Vec<PathBuf> {
    let directory = path.parent().unwrap_or(Path::new(""));
    let (_, included) = options(content);
    included
        .iter()
        .filter_map(|p| inside(directory, p))
        .collect()
}

/// pip takes the index options of a file for everything it installs, the files it includes
/// too: all of them are then read from that index. A file that was not read may name one.
/// `held` says whether the settings of its directory name one for what a file installs.
pub(super) fn inherit(files: &mut [ExtractedFile], held: impl Fn(&Path) -> bool) {
    let paths = files.iter().map(|file| file.path.as_path());
    let places: HashMap<&Path, usize> = paths.zip(0..).collect();
    let read: Vec<(bool, Vec<usize>)> = files
        .iter()
        .map(|file| {
            if !file_name(&file.path).ends_with(".txt") {
                return (false, Vec::new());
            }
            let (mut other_index, included) = options(&file.content);
            other_index |= file.dependencies.is_err();
            let directory = file.path.parent().unwrap_or(Path::new(""));
            let mut found = Vec::new();
            for path in &included {
                let path = inside(directory, path);
                match path.and_then(|path| places.get(path.as_path())) {
                    Some(&at) => found.push(at),
                    None => other_index = true,
                }
            }
            (other_index, found)
        })
        .collect();
    for start in 0..files.len() {
        // The file and all it installs.
        let mut installed = BTreeSet::from([start]);
        let mut pending = vec![start];
        while let Some(at) = pending.pop() {
            pending.extend(read[at].1.iter().filter(|&&next| installed.insert(next)));
        }
        // The settings are for what pip and `uv pip` install: a lock file says its own.
        let path = &files[start].path;
        let held = file_name(path).ends_with(".txt") && held(path);
        if held || installed.iter().any(|&at| read[at].0) {
            for &at in &installed {
                all_foreign(files[at].dependencies.as_deref_mut().unwrap_or_default());
            }
        }
    }
}

/// The lines of the file, those a backslash continues joined, under the number of the first.
fn logical_lines(content: &str) -> impl Iterator<Item = (u32, String)> {
    // pip reads past a byte order mark.
    let mut lines = (1..).zip(content.trim_start_matches('\u{feff}').lines());
    std::iter::from_fn(move || {
        let (number, first) = lines.next()?;
        let comment = |line: &str| line.trim_start().starts_with('#');
        let mut text = first.to_string();
        let mut last = first;
        // As pip joins them: a comment line ends a continuation, after a space of its own.
        while !comment(last) && last.ends_with('\\') {
            text.pop();
            let Some((_, next)) = lines.next() else { break };
            if comment(next) {
                text.push(' ');
            }
            text.push_str(next);
            last = next;
        }
        Some((number, text))
    })
}

/// The words of a line, comment left out, split as pip does with a POSIX shell's quoting.
fn words(code: &str) -> impl Iterator<Item = String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut chars = code.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quote.is_none() => word.extend(chars.next()),
            '\\' if quote == Some('"') => {
                word.push(chars.next_if(|&c| c == '"' || c == '\\').unwrap_or(c));
            }
            '"' | '\'' if quote.is_none() => quote = Some(c),
            _ if quote == Some(c) => quote = None,
            ' ' | '\t' if quote.is_none() => words.push(std::mem::take(&mut word)),
            _ => word.push(c),
        }
    }
    words.push(word);
    words.into_iter().filter(|word| !word.is_empty())
}

/// Whether an option of the line makes pip look somewhere else than PyPI.
fn names_index(code: &str) -> bool {
    let long = [
        "--index-url",
        "--extra-index-url",
        "--pypi-url",
        "--find-links",
    ];
    words(code).any(|word| {
        let option = word.split('=').next().unwrap_or(&word);
        // A short option can carry its value without a space.
        long.contains(&option) || word.starts_with("-i") || word.starts_with("-f")
    })
}

/// Whether the file names another index, and the files it installs with `-r` and `-c`.
fn options(content: &str) -> (bool, Vec<String>) {
    let mut other_index = false;
    let mut included = Vec::new();
    for (_, text) in logical_lines(content) {
        let code = split_comment(&text).0;
        other_index |= names_index(code);
        let mut words = words(code);
        while let Some(word) = words.next() {
            let long = ["--requirement", "--constraint"];
            let value = match word.split_once('=') {
                Some((option, value)) if long.contains(&option) => Some(value.into()),
                _ if long.contains(&word.as_str()) || word == "-r" || word == "-c" => words.next(),
                _ => (word.strip_prefix("-r").or(word.strip_prefix("-c"))).map(String::from),
            };
            included.extend(value);
        }
    }
    (other_index, included)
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

/// The dependency of a line. `None` for an option or a line that is skipped.
fn line(mut code: &str, location: Location) -> Option<Dependency> {
    if code.starts_with('-') {
        let editable = code.strip_prefix("--editable").or(code.strip_prefix("-e"));
        code = editable?.trim_start_matches([' ', '\t', '=']);
    }
    let requirement = code.split(" --").next().unwrap_or(code);
    let requirement = requirement
        .split("\t--")
        .next()
        .unwrap_or(requirement)
        .trim();
    // A marker can hold a slash.
    let before_marker = requirement.split(';').next().unwrap_or(requirement);
    let first = before_marker.split_whitespace().next()?;
    let named_url = super::requirement(requirement).is_some_and(|r| r.url);
    let url = first.contains("://") || is_vcs(first);
    if url && !named_url {
        if first.starts_with("file:") {
            return None;
        }
        return Some(declared(requirement, location));
    }
    let path = first.starts_with(['.', '/', '~'])
        || first.contains(['/', '\\'])
        || [".whl", ".tar.gz", ".zip"]
            .iter()
            .any(|e| first.ends_with(e));
    if path && !named_url {
        return None;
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
    Some(dep)
}
