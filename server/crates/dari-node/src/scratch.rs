//! `dari-node scratch-purge` (compute, daily timer): delete scratch entries not accessed and not
//! modified for N days: `find <dir> -xdev -mindepth 1 ( -atime +N -a -mtime +N ) -delete`, run
//! via execve (no shell). Settings come from `/etc/dari/scratch` (`<dir> <days>`, written by
//! node-sync); N = 0 disables the purge.

use std::process::Stdio;

use anyhow::{Context, bail};

use crate::config::SCRATCH_FILE;
use crate::paths::valid_root;

const FORBIDDEN: &[&str] = &[
    "/home",
    "/etc",
    "/usr",
    "/var/lib/dari",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/root",
];

/// Scratch directories: absolute, safe characters, not `/` and not in a system area.
pub fn valid_scratch_dir(d: &str) -> bool {
    valid_root(d)
        && !FORBIDDEN
            .iter()
            .any(|f| d == *f || d.starts_with(&format!("{f}/")))
}

pub fn parse_settings(text: &str) -> Option<(String, u32)> {
    let mut it = text.split_whitespace();
    let dir = it.next()?.to_string();
    let days: u32 = it.next()?.parse().ok()?;
    if it.next().is_some() || !valid_scratch_dir(&dir) || days > 3650 {
        return None;
    }
    Some((dir, days))
}

pub fn find_args(dir: &str, days: u32) -> Vec<String> {
    let n = format!("+{days}");
    [
        dir,
        "-xdev",
        "-mindepth",
        "1",
        "(",
        "-atime",
        &n,
        "-a",
        "-mtime",
        &n,
        ")",
        "-delete",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

pub fn run() -> anyhow::Result<()> {
    let text = match std::fs::read_to_string(SCRATCH_FILE) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).context(SCRATCH_FILE),
    };
    let Some((dir, days)) = parse_settings(&text) else {
        bail!("invalid settings in {SCRATCH_FILE}")
    };
    if days == 0 {
        return Ok(());
    }
    let meta =
        std::fs::symlink_metadata(&dir).with_context(|| format!("scratch directory {dir}"))?;
    if !meta.is_dir() {
        bail!("{dir} is not a directory");
    }
    let status = std::process::Command::new("/usr/bin/find")
        .args(find_args(&dir, days))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .status()
        .context("running find")?;
    // non-empty directories cannot be deleted: find reports them, which is expected
    tracing::info!("scratch purge of {dir} (older than {days} days) finished: {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings() {
        assert_eq!(parse_settings("/scratch 7\n"), Some(("/scratch".into(), 7)));
        assert_eq!(
            parse_settings("/data/scratch 0"),
            Some(("/data/scratch".into(), 0))
        );
        assert_eq!(parse_settings("/ 7"), None);
        assert_eq!(parse_settings("/home/x 7"), None);
        assert_eq!(parse_settings("/var/lib/dari 7"), None);
        assert_eq!(parse_settings("/scratch 4000"), None);
        assert_eq!(parse_settings("/scratch -1"), None);
        assert_eq!(parse_settings("/scratch 7 x"), None);
        assert!(valid_scratch_dir("/homework"));
        assert_eq!(
            find_args("/scratch", 30).join(" "),
            "/scratch -xdev -mindepth 1 ( -atime +30 -a -mtime +30 ) -delete"
        );
    }
}
