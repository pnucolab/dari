//! VPN access events → DB access log (service "VPN").
//!
//! The vpn container appends one line per event to `<VPN_EVENTS_DIR>/events` (as nobody):
//! `<epoch> <connect|disconnect|auth_fail> <name|-> <real_ip|-> <vpn_ip|-> <udp|tcp|->`.
//! The agent renames that file (writers always open by path, so new events go to a fresh file),
//! ingests the renamed file in one transaction and deletes it. Every field is re-validated.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sqlx::PgPool;

use crate::api::common;
use crate::validate::is_valid_username;

const MAX_FILE: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub at: i64,
    pub kind: Kind,
    pub name: Option<String>,
    pub real_ip: Option<IpAddr>,
    pub vpn_ip: Option<Ipv4Addr>,
    pub proto: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Connect,
    Disconnect,
    AuthFail,
}

pub fn parse_line(line: &str) -> Option<Event> {
    if line.len() > 512 {
        return None;
    }
    let f: Vec<&str> = line.split_ascii_whitespace().collect();
    let [at, kind, name, real_ip, vpn_ip, proto] = f.as_slice() else { return None };
    let at: i64 = at.parse().ok()?;
    let kind = match *kind {
        "connect" => Kind::Connect,
        "disconnect" => Kind::Disconnect,
        "auth_fail" => Kind::AuthFail,
        _ => return None,
    };
    let dash = |s: &str| s != "-";
    let name = Some(*name).filter(|n| dash(n)).filter(|n| is_valid_username(n)).map(str::to_string);
    let real_ip = Some(*real_ip).filter(|s| dash(s)).and_then(|s| s.parse::<IpAddr>().ok());
    let vpn_ip = Some(*vpn_ip).filter(|s| dash(s)).and_then(|s| s.parse::<Ipv4Addr>().ok());
    let proto = match *proto {
        "udp" => Some("udp"),
        "tcp" => Some("tcp"),
        _ => None,
    };
    Some(Event { at, kind, name, real_ip, vpn_ip, proto })
}

impl Event {
    pub fn content(&self) -> String {
        let proto = self.proto.unwrap_or("?");
        match self.kind {
            Kind::Connect => match self.vpn_ip {
                Some(v) => format!("VPN connected ({proto}, tunnel address {v})."),
                None => format!("VPN connected ({proto})."),
            },
            Kind::Disconnect => format!("VPN disconnected ({proto})."),
            Kind::AuthFail => format!("VPN login failed ({proto})."),
        }
    }
}

async fn insert(pool: &PgPool, events: &[Event]) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    for e in events {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO logs (user_id, service, content, actor, ip, failure, created_at)
             VALUES ((SELECT u.id FROM users u LEFT JOIN linux_accounts l ON l.user_id = u.id
                      WHERE $1::text IS NOT NULL AND {} = $1 LIMIT 1),
                     'VPN', $2, COALESCE($1, '-'), $3, $4,
                     CASE WHEN $5 BETWEEN 1577836800 AND extract(epoch FROM now()) + 86400 THEN to_timestamp($5) ELSE now() END)",
            common::VPN_NAME_SQL
        )))
        .bind(e.name.as_deref())
        .bind(e.content())
        .bind(e.real_ip)
        .bind(e.kind == Kind::AuthFail)
        .bind(e.at as f64)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

fn pending(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("events.") && name.ends_with(".ingest") && entry.file_type()?.is_file() {
            out.push(entry.path());
        }
    }
    out.sort();
    Ok(out)
}

/// One round: rotate `events`, ingest every rotated file. Returns the number of events stored.
pub async fn ingest_once(pool: &PgPool, dir: &Path) -> anyhow::Result<usize> {
    let live = dir.join("events");
    if live.exists() {
        let stamp = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
        std::fs::rename(&live, dir.join(format!("events.{stamp:020}.ingest")))?;
    }
    let mut n = 0;
    for file in pending(dir)? {
        let meta = std::fs::symlink_metadata(&file)?;
        if !meta.is_file() || meta.len() > MAX_FILE {
            tracing::warn!("VPN events: skipping {} (not a regular file or too large)", file.display());
            std::fs::remove_file(&file)?;
            continue;
        }
        let text = String::from_utf8_lossy(&std::fs::read(&file)?).into_owned();
        let events: Vec<Event> = text.lines().filter_map(parse_line).collect();
        insert(pool, &events).await?;
        std::fs::remove_file(&file)?;
        n += events.len();
    }
    Ok(n)
}

pub async fn ingest_loop(pool: PgPool, dir: PathBuf) {
    if !dir.is_dir() {
        tracing::info!("VPN events spool {} not present: VPN access events are not recorded", dir.display());
    }
    loop {
        if dir.is_dir() {
            match ingest_once(&pool, &dir).await {
                Ok(0) => {}
                Ok(n) => tracing::debug!("VPN events: {n} stored"),
                Err(e) => tracing::warn!("VPN events: {e:#}"),
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let e = parse_line("1797130552 connect alice 172.26.0.4 10.8.13.255 tcp").unwrap();
        assert_eq!(e.kind, Kind::Connect);
        assert_eq!(e.name.as_deref(), Some("alice"));
        assert_eq!(e.real_ip, Some("172.26.0.4".parse().unwrap()));
        assert_eq!(e.content(), "VPN connected (tcp, tunnel address 10.8.13.255).");
        let e = parse_line("1797130549 auth_fail - 2001:db8::1 - udp").unwrap();
        assert_eq!(e.kind, Kind::AuthFail);
        assert_eq!(e.name, None);
        assert_eq!(e.content(), "VPN login failed (udp).");
        let e = parse_line("1797130549 disconnect Bad;Name x - -").unwrap();
        assert_eq!((e.name, e.real_ip, e.proto), (None, None, None));
        for bad in ["", "1 connect alice", "x connect a - - udp", "1 hack a - - udp", "1 connect a - - udp extra"] {
            assert!(parse_line(bad).is_none(), "{bad}");
        }
    }
}
