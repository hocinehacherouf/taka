//! Reading files and text nobody vouches for, whatever the ecosystem.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

pub(crate) const MAX_BYTES: u64 = 1024 * 1024;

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

/// Whether `s` is not empty and holds only ASCII letters, digits and `extra`.
pub(crate) fn made_of(s: &str, extra: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}
