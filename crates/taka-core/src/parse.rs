//! Reading files and text nobody vouches for, whatever the ecosystem.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

pub(crate) const MAX_BYTES: u64 = 1024 * 1024;
/// For the lock file of a package manager.
pub(crate) const MAX_LOCKFILE_BYTES: u64 = 32 * 1024 * 1024;

/// A text file of at most 1 MiB. What is refused is an `InvalidData` error.
pub(crate) fn read_text(path: &Path) -> io::Result<String> {
    read_text_up_to(path, MAX_BYTES)
}

/// `read_text` with another cap.
pub(crate) fn read_text_up_to(path: &Path, max: u64) -> io::Result<String> {
    let refused = |text: &str| Err(io::Error::new(io::ErrorKind::InvalidData, text));
    let meta = path.symlink_metadata()?;
    if meta.is_symlink() {
        return refused("symlinks are not followed");
    }
    // A FIFO or a device would block or never end.
    if !meta.is_file() {
        return refused("not a regular file");
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return refused(&format!("file larger than {} MiB", max >> 20));
    }
    String::from_utf8(bytes).or_else(|_| refused("not valid UTF-8"))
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

/// The `toml` crate bounds nesting. `toml::Spanned` gives the place of a value, as a byte
/// range that [`Lines`] turns into a line.
pub(crate) fn toml_document<T: serde::de::DeserializeOwned>(content: &str) -> Result<T, String> {
    toml::from_str(content).map_err(|error| match error.span() {
        Some(at) => format!(
            "line {}: {}",
            Lines::new(content).at(at.start),
            error.message()
        ),
        None => error.message().into(),
    })
}

/// Where each line of a text ends, to place many entries without reading it again for each.
pub(crate) struct Lines<'a>(&'a str, Vec<usize>);

impl<'a> Lines<'a> {
    pub fn new(content: &'a str) -> Self {
        let ends = content.match_indices('\n').map(|(at, _)| at);
        Lines(content, ends.collect())
    }

    /// The 1-based line of the byte at `offset`.
    pub fn at(&self, offset: usize) -> u32 {
        let line = 1 + self.1.partition_point(|end| *end < offset);
        u32::try_from(line).unwrap_or(u32::MAX)
    }

    /// The 1-based line of `part`, which is borrowed from the content.
    pub fn of(&self, part: &str) -> u32 {
        self.at(part.as_ptr() as usize - self.0.as_ptr() as usize)
    }
}

/// `relative` from the directory `base` of the scanned root, when that stays under the root.
/// `~` is a home directory for npm.
pub(crate) fn inside(base: &Path, relative: &str) -> Option<PathBuf> {
    let mut at = PathBuf::new();
    for part in base.join(relative).components() {
        match part {
            Component::Normal(name) if name != "~" => at.push(name),
            Component::CurDir => {}
            Component::ParentDir if at.pop() => {}
            _ => return None,
        }
    }
    Some(at)
}

/// `path` written with `/`; None when it is not UTF-8.
pub(crate) fn slashed(path: &Path) -> Option<String> {
    let parts: Option<Vec<_>> = path.iter().map(|part| part.to_str()).collect();
    parts.map(|parts| parts.join("/"))
}

/// Whether `s` is not empty and holds only ASCII letters, digits and `extra`.
pub(crate) fn made_of(s: &str, extra: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_errors_name_the_line() {
        type Table = std::collections::BTreeMap<String, String>;
        let error = toml_document::<Table>("a = 'b'\nc = 1\n").unwrap_err();
        assert!(error.starts_with("line 2: "), "{error}");
    }
}
