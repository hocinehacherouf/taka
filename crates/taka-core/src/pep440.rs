//! Python versions, as PEP 440 defines and orders them.

/// The fields are in the order they are compared in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Version {
    pub epoch: u64,
    /// Without trailing zeros: `1.0` is `1.0.0`.
    pub release: Vec<u64>,
    pre: Pre,
    post: Option<u64>,
    dev: Dev,
    local: Vec<Local>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Pre {
    /// `1.0.dev1` comes before `1.0a1`.
    OnlyDev,
    Alpha(u64),
    Beta(u64),
    Candidate(u64),
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Dev {
    Dev(u64),
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Local {
    Text(String),
    Number(u64),
}

const SEPARATORS: [char; 3] = ['-', '_', '.'];

fn digits(text: &str) -> (&str, &str) {
    let end = text.find(|c: char| !c.is_ascii_digit());
    text.split_at(end.unwrap_or(text.len()))
}

/// Which of `names` `text` starts with, the number after it (zero when there is none) and
/// the rest. A separator can precede both.
fn labelled<'a>(text: &'a str, names: &[&str]) -> Option<(usize, u64, &'a str)> {
    let bare = text.strip_prefix(SEPARATORS).unwrap_or(text);
    let mut all = names.iter().enumerate();
    let (index, after) = all.find_map(|(i, name)| Some((i, bare.strip_prefix(name)?)))?;
    let after = after.strip_prefix(SEPARATORS).unwrap_or(after);
    match digits(after) {
        ("", _) => Some((index, 0, after)),
        (number, rest) => Some((index, number.parse().ok()?, rest)),
    }
}

impl Version {
    /// Accepts the spellings PEP 440 normalises, such as `v1.0` and `1.0-1`.
    pub fn parse(text: &str) -> Option<Version> {
        let text = text.trim().to_ascii_lowercase();
        let text = text.strip_prefix('v').unwrap_or(&text);
        let (epoch, text) = match text.split_once('!') {
            Some((epoch, rest)) if digits(epoch).1.is_empty() => (epoch.parse().ok()?, rest),
            Some(_) => return None,
            None => (0, text),
        };
        let (text, local) = match text.split_once('+') {
            Some((text, local)) => (text, parse_local(local)?),
            None => (text, Vec::new()),
        };

        let (first, mut rest) = digits(text);
        let mut release: Vec<u64> = vec![first.parse().ok()?];
        while let Some((part, after)) = rest.strip_prefix('.').map(digits)
            && !part.is_empty()
        {
            release.push(part.parse().ok()?);
            rest = after;
        }
        while release.last() == Some(&0) {
            release.pop();
        }

        let mut pre = Pre::None;
        let names = ["alpha", "a", "beta", "b", "preview", "pre", "rc", "c"];
        if let Some((index, number, after)) = labelled(rest, &names) {
            pre = match index {
                0 | 1 => Pre::Alpha(number),
                2 | 3 => Pre::Beta(number),
                _ => Pre::Candidate(number),
            };
            rest = after;
        }
        let mut post = None;
        let implicit = rest.strip_prefix('-').map(digits);
        if let Some((number, after)) = implicit.filter(|(number, _)| !number.is_empty()) {
            post = Some(number.parse().ok()?);
            rest = after;
        } else if let Some((_, number, after)) = labelled(rest, &["post", "rev", "r"]) {
            post = Some(number);
            rest = after;
        }
        let mut dev = Dev::None;
        if let Some((_, number, after)) = labelled(rest, &["dev"]) {
            dev = Dev::Dev(number);
            rest = after;
            if pre == Pre::None && post.is_none() {
                pre = Pre::OnlyDev;
            }
        }
        rest.is_empty().then_some(Version {
            epoch,
            release,
            pre,
            post,
            dev,
            local,
        })
    }

    pub fn is_prerelease(&self) -> bool {
        self.pre != Pre::None || self.dev != Dev::None
    }
}

fn parse_local(text: &str) -> Option<Vec<Local>> {
    let segment = |s: &str| {
        let valid = !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric());
        valid.then(|| {
            s.parse()
                .map_or_else(|_| Local::Text(s.into()), Local::Number)
        })
    };
    text.split(SEPARATORS).map(segment).collect()
}
