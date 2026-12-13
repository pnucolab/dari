//! `dari-node sudo-forward` (compute, timer every minute): best-effort audit of sudo use.
//! Reads `journalctl -o json _COMM=sudo` after the saved cursor and posts
//! `POST /api/node/audit {entries: [{username, command, at}]}` (≤ 200 per call); DARI keeps the
//! lines of known owner-lab admins only.

use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::config::{self, Role};
use crate::http::Api;
use crate::paths::valid_username;

pub const CURSOR_FILE: &str = "/var/lib/dari/sudo-forward.cursor";
const BATCH: usize = 200;
const MAX_LINES: usize = 5000;
const MAX_COMMAND: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub username: String,
    pub command: String,
    pub at: String,
}

fn valid_cursor(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 512
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"=;_-".contains(&b))
}

/// `alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update`
pub fn parse_sudo_message(msg: &str) -> Option<(String, String)> {
    let (user, rest) = msg.split_once(" : ")?;
    let user = user.trim();
    if !valid_username(user) {
        return None;
    }
    let (_, command) = rest.split_once("COMMAND=")?;
    let denied = [
        "NOT in sudoers",
        "incorrect password",
        "command not allowed",
        "a password is required",
    ]
    .iter()
    .any(|m| rest.contains(m));
    let mut command = if denied {
        format!("[denied] {}", command.trim())
    } else {
        command.trim().to_string()
    };
    if command.chars().count() > MAX_COMMAND {
        command = command.chars().take(MAX_COMMAND).collect();
    }
    Some((user.to_string(), command))
}

fn field_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        // journald exports non-UTF-8 fields as byte arrays
        Value::Array(a) => {
            let bytes: Vec<u8> = a
                .iter()
                .filter_map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            Some(String::from_utf8_lossy(&bytes).into_owned())
        }
        _ => None,
    }
}

/// One `journalctl -o json` line -> (cursor, audit entry if it is a sudo command line).
pub fn parse_journal_line(line: &str) -> Option<(String, Option<AuditEntry>)> {
    let v: Value = serde_json::from_str(line).ok()?;
    let cursor = v.get("__CURSOR").and_then(field_str)?;
    let msg = v.get("MESSAGE").and_then(field_str).unwrap_or_default();
    let entry = parse_sudo_message(&msg).map(|(username, command)| {
        let at = v
            .get("_SOURCE_REALTIME_TIMESTAMP")
            .or_else(|| v.get("__REALTIME_TIMESTAMP"))
            .and_then(field_str)
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(chrono::DateTime::from_timestamp_micros)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        AuditEntry {
            username,
            command,
            at,
        }
    });
    Some((cursor, entry))
}

fn save_cursor(c: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all("/var/lib/dari")?;
    let tmp = format!("{CURSOR_FILE}.tmp");
    std::fs::write(&tmp, c)?;
    std::fs::rename(&tmp, CURSOR_FILE)?;
    Ok(())
}

async fn post(api: &Api, entries: &[AuditEntry]) -> anyhow::Result<()> {
    let body = json!({"entries": entries.iter().map(|e| json!({"username": e.username, "command": e.command, "at": e.at})).collect::<Vec<_>>()});
    let r = api.post("/node/audit", &body).await?;
    if !r.ok() {
        bail!("POST /node/audit: HTTP {} {}", r.status, r.error_code());
    }
    Ok(())
}

pub async fn run() -> anyhow::Result<()> {
    let cfg = config::load(Role::Compute)?;
    let api = Api::new(&cfg, Duration::from_secs(30))?;
    let cursor = std::fs::read_to_string(CURSOR_FILE)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|c| valid_cursor(c));
    let mut cmd = tokio::process::Command::new("/usr/bin/journalctl");
    cmd.args(["-o", "json", "--no-pager", "-q"]);
    match &cursor {
        Some(c) => cmd.arg(format!("--after-cursor={c}")),
        None => cmd.arg("--since=-5min"),
    };
    cmd.arg("_COMM=sudo")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().context("running journalctl")?;
    let stdout = child.stdout.take().context("journalctl stdout")?;
    let mut lines = BufReader::new(stdout).lines();
    let mut batch: Vec<AuditEntry> = Vec::new();
    let mut last: Option<String> = None;
    let mut sent = 0usize;
    let mut n = 0usize;
    while let Some(line) = lines.next_line().await? {
        n += 1;
        if let Some((c, entry)) = parse_journal_line(&line) {
            if let Some(e) = entry {
                batch.push(e);
            }
            last = Some(c);
        }
        if batch.len() >= BATCH {
            post(&api, &batch).await?;
            sent += batch.len();
            batch.clear();
            if let Some(c) = &last {
                save_cursor(c)?;
            }
        }
        if n >= MAX_LINES {
            break;
        }
    }
    let _ = child.kill().await;
    if !batch.is_empty() {
        post(&api, &batch).await?;
        sent += batch.len();
    }
    if let Some(c) = &last
        && valid_cursor(c)
    {
        save_cursor(c)?;
    }
    if sent > 0 {
        tracing::info!("forwarded {sent} sudo audit line(s)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_messages() {
        assert_eq!(
            parse_sudo_message(
                "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"
            ),
            Some(("alice".into(), "/usr/bin/apt update".into()))
        );
        assert_eq!(
            parse_sudo_message(
                "bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"
            ),
            Some(("bob".into(), "[denied] /bin/sh".into()))
        );
        assert_eq!(
            parse_sudo_message("pam_unix(sudo:session): session opened for user root"),
            None
        );
        assert_eq!(parse_sudo_message("Root : COMMAND=/x"), None);
        let long = format!("alice : USER=root ; COMMAND={}", "x".repeat(5000));
        assert_eq!(parse_sudo_message(&long).unwrap().1.len(), MAX_COMMAND);
    }

    #[test]
    fn journal_lines() {
        let l = r#"{"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1765584000000000","MESSAGE":"alice : USER=root ; COMMAND=/usr/bin/id"}"#;
        let (c, e) = parse_journal_line(l).unwrap();
        assert_eq!(c, "s=abc;i=1");
        let e = e.unwrap();
        assert_eq!(e.username, "alice");
        assert_eq!(e.at, "2025-12-13T00:00:00Z");
        let bytes = r#"{"__CURSOR":"s=x","MESSAGE":[97,32,58,32,67,79,77,77,65,78,68,61,47,120]}"#;
        assert_eq!(parse_journal_line(bytes).unwrap().1.unwrap().command, "/x");
        assert!(parse_journal_line("not json").is_none());
        assert!(valid_cursor("s=0a1b;i=2f;b=c;m=1;t=2;x=3"));
        assert!(!valid_cursor("a b"));
    }
}
