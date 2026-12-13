//! Path handling.
//!
//! * Compute side (labd): the caller's arguments are made absolute against its cwd and lexically
//!   normalised (no symlink resolution; `..` is rejected), then validated against the DARI path
//!   rule `^/[A-Za-z0-9._/@+ -]+$`, no `//`, ≤ 4096 bytes.
//! * Storage side (executor): `rel_paths` relative to the export root are split into components
//!   that are each checked again before anything is opened.

use std::fmt;

pub const MAX_PATH: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    Empty,
    DotDot,
    InvalidChars,
    TooLong,
    NotAbsolute,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathError::Empty => "empty path",
            PathError::DotDot => "'..' is not allowed in paths",
            PathError::InvalidChars => {
                "path contains unsupported characters (allowed: A-Z a-z 0-9 . _ / @ + - space)"
            }
            PathError::TooLong => "path too long",
            PathError::NotAbsolute => "path is not absolute",
        })
    }
}

fn valid_component_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '+' | ' ' | '-')
}

/// The DARI wire rule for absolute paths: `^/[A-Za-z0-9._/@+ -]+$`, no `..` component, no `//`,
/// ≤ 4096 bytes. `/` alone is not a valid target.
pub fn valid_dari_path(p: &str) -> bool {
    p.len() > 1
        && p.len() <= MAX_PATH
        && p.starts_with('/')
        && !p.contains("//")
        && p.chars().all(|c| c == '/' || valid_component_char(c))
        && !p.split('/').any(|c| c == "..")
}

/// Make `arg` absolute against `cwd` and normalise it lexically: empty and `.` components are
/// dropped, `..` is refused (it would need symlink resolution to be meaningful).
pub fn absolutize(arg: &str, cwd: &str) -> Result<String, PathError> {
    if arg.is_empty() {
        return Err(PathError::Empty);
    }
    let joined = if arg.starts_with('/') {
        arg.to_string()
    } else {
        if !cwd.starts_with('/') {
            return Err(PathError::NotAbsolute);
        }
        format!("{cwd}/{arg}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for c in joined.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(PathError::DotDot),
            c => parts.push(c),
        }
    }
    let out = format!("/{}", parts.join("/"));
    if out.len() > MAX_PATH {
        return Err(PathError::TooLong);
    }
    if out == "/" {
        return Err(PathError::InvalidChars);
    }
    if !valid_dari_path(&out) {
        return Err(PathError::InvalidChars);
    }
    Ok(out)
}

/// Split a `rel_path` from DARI (`"."` = the export root itself, otherwise `a/b/c` without a
/// leading `/`, `..`, `.` or empty components) into its components.
pub fn rel_components(rel: &str) -> Result<Vec<&str>, PathError> {
    if rel == "." {
        return Ok(Vec::new());
    }
    if rel.is_empty() {
        return Err(PathError::Empty);
    }
    if rel.len() > MAX_PATH {
        return Err(PathError::TooLong);
    }
    let mut out = Vec::new();
    for c in rel.split('/') {
        match c {
            "" | "." => return Err(PathError::InvalidChars),
            ".." => return Err(PathError::DotDot),
            c if c.chars().all(valid_component_char) => out.push(c),
            _ => return Err(PathError::InvalidChars),
        }
    }
    Ok(out)
}

/// Export roots / home roots: `^/[A-Za-z0-9._/-]+$`, no `..`, not `/`, no `//`.
pub fn valid_root(p: &str) -> bool {
    p.len() > 1
        && p.len() <= MAX_PATH
        && p.starts_with('/')
        && !p.ends_with('/')
        && !p.contains("//")
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
        && !p.split('/').any(|c| c == ".." || c == ".")
}

pub fn valid_username(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 31
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

pub fn valid_groupname(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 31
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolutize_relative_and_absolute() {
        assert_eq!(
            absolutize("data/x", "/home/alice").unwrap(),
            "/home/alice/data/x"
        );
        assert_eq!(
            absolutize("./data//x/.", "/home/alice").unwrap(),
            "/home/alice/data/x"
        );
        assert_eq!(
            absolutize("/shared/lab a/f+1@x", "/tmp").unwrap(),
            "/shared/lab a/f+1@x"
        );
        assert_eq!(absolutize(".", "/shared/proj").unwrap(), "/shared/proj");
        assert_eq!(absolutize("//shared///p/", "/").unwrap(), "/shared/p");
    }

    #[test]
    fn absolutize_refusals() {
        assert_eq!(absolutize("../x", "/home/alice"), Err(PathError::DotDot));
        assert_eq!(absolutize("/a/b/../c", "/"), Err(PathError::DotDot));
        assert_eq!(absolutize("", "/"), Err(PathError::Empty));
        assert_eq!(absolutize("x", "relative"), Err(PathError::NotAbsolute));
        assert_eq!(absolutize("a;b", "/x"), Err(PathError::InvalidChars));
        assert_eq!(absolutize("a\nb", "/x"), Err(PathError::InvalidChars));
        assert_eq!(absolutize("ä", "/x"), Err(PathError::InvalidChars));
        assert_eq!(absolutize("/", "/x"), Err(PathError::InvalidChars));
        assert_eq!(absolutize(".", "/"), Err(PathError::InvalidChars));
        let long = "a".repeat(5000);
        assert_eq!(absolutize(&long, "/x"), Err(PathError::TooLong));
    }

    #[test]
    fn dari_path_rule() {
        assert!(valid_dari_path("/home/alice/a b"));
        assert!(!valid_dari_path("/home//alice"));
        assert!(!valid_dari_path("/home/../etc"));
        assert!(!valid_dari_path("home/alice"));
        assert!(!valid_dari_path("/"));
        assert!(valid_dari_path("/a/..b/c.."));
    }

    #[test]
    fn rel_component_rules() {
        assert_eq!(rel_components(".").unwrap(), Vec::<&str>::new());
        assert_eq!(rel_components("a/b c/d").unwrap(), vec!["a", "b c", "d"]);
        assert!(rel_components("").is_err());
        assert!(rel_components("/a").is_err());
        assert!(rel_components("a//b").is_err());
        assert!(rel_components("a/./b").is_err());
        assert_eq!(rel_components("a/../b"), Err(PathError::DotDot));
        assert!(rel_components("a/b/").is_err());
        assert!(rel_components("a/\u{0}").is_err());
    }

    #[test]
    fn roots_and_names() {
        assert!(valid_root("/dari-home"));
        assert!(valid_root("/dari-home/alice"));
        assert!(!valid_root("/"));
        assert!(!valid_root("/a/../b"));
        assert!(!valid_root("/a/"));
        assert!(!valid_root("/a b"));
        assert!(valid_username("alice1"));
        assert!(!valid_username("Alice"));
        assert!(!valid_username("1alice"));
        assert!(valid_groupname("lab-a_1"));
        assert!(!valid_groupname("lab.a"));
    }
}
