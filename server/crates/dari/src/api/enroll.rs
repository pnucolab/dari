//! Automatic server enrollment: the admin lists address ranges from which servers may enroll
//! themselves (`enroll_ranges`, with the server type and groups they get); a node in such a range
//! calls `POST /api/node/enroll {hostname, key_hash}` while installing. The API key is generated on
//! the node, only its SHA-256 reaches DARI. The address is the one the trusted proxies report.
//!
//! A server that already exists at that address is re-keyed only if it was enrolled this way;
//! servers registered by an admin are never taken over.

use std::net::IpAddr;

use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::FromRow;

use crate::error::{ApiError, ApiResult, success};
use crate::jobs;
use crate::state::Shared;
use crate::validate::is_valid_hostname;
use crate::web::admin::Admin;
use crate::web::params::{Params, lenient};
use crate::web::ratelimit::Limits;
use crate::web::session::ClientIp;

/// `10.0.0.0/24`, `10.0.0.5-10.0.0.20` or a single address -> (first, last), same family.
pub fn parse_range(s: &str) -> Option<(IpAddr, IpAddr)> {
    let s = s.trim();
    if let Some((a, b)) = s.split_once('-') {
        let (a, b): (IpAddr, IpAddr) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        return (a.is_ipv4() == b.is_ipv4() && a <= b).then_some((canon(a), canon(b)));
    }
    if s.contains('/') {
        let n: IpNet = s.parse().ok()?;
        return Some((n.network(), n.broadcast()));
    }
    let a: IpAddr = s.parse().ok()?;
    Some((canon(a), canon(a)))
}

fn canon(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn host(ip: IpAddr) -> IpNet {
    IpNet::from(ip)
}

/// `sha256` of the API key, hex
fn parse_key_hash(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..32).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

// ---------------------------------------------------------------------------------------------
// Admin: GET/POST/DELETE /api/enroll-ranges

#[derive(Serialize, FromRow)]
pub struct RangeOut {
    pk: i64,
    spec: String,
    server_type: String,
    lab_group: Option<String>,
    allowed_groups: Vec<String>,
    created_at: DateTime<Utc>,
    enrolled: i64,
}

pub async fn list(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<RangeOut>>> {
    let rows: Vec<RangeOut> = sqlx::query_as(
        "SELECT r.id AS pk, r.spec, r.server_type, g.name AS lab_group,
                COALESCE((SELECT array_agg(x.name ORDER BY x.name) FROM linux_groups x WHERE x.id = ANY(r.allowed_groups)), '{}') AS allowed_groups,
                r.created_at,
                (SELECT count(*) FROM servers s WHERE s.enrolled AND family(s.ip) = family(r.first_ip)
                    AND host(s.ip)::inet BETWEEN r.first_ip AND r.last_ip) AS enrolled
         FROM enroll_ranges r LEFT JOIN linux_groups g ON g.id = r.lab_group_id ORDER BY r.first_ip",
    )
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct RangeP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    range: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    server_type: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    allowed_groups: Option<Vec<String>>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    lab_group: Option<String>,
}

pub async fn save(State(st): State<Shared>, Admin(me): Admin, Params(p): Params<RangeP>) -> ApiResult<Json<Value>> {
    let spec = p.range.unwrap_or_default().trim().to_string();
    let (first, last) = parse_range(&spec).ok_or_else(|| ApiError::bad("invalid_range"))?;
    let server_type = p.server_type.unwrap_or_else(|| "compute".into());
    if !matches!(server_type.as_str(), "compute" | "desktop") {
        return Err(ApiError::bad("invalid_server_type"));
    }
    let mut tx = st.pool.begin().await?;
    let mut groups = Vec::new();
    for name in p.allowed_groups.unwrap_or_default() {
        let id: i64 = sqlx::query_scalar("SELECT id FROM linux_groups WHERE name = $1")
            .bind(name.trim())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| ApiError::bad("unknown_group"))?;
        if !groups.contains(&id) {
            groups.push(id);
        }
    }
    let lab: Option<i64> = match p.lab_group.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(name) => {
            let id: i64 = sqlx::query_scalar("SELECT id FROM linux_groups WHERE name = $1")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| ApiError::bad("unknown_group"))?;
            if !groups.contains(&id) {
                return Err(ApiError::bad("lab_not_allowed_group"));
            }
            Some(id)
        }
    };
    // ranges must not overlap (each address maps to one set of defaults)
    let overlap: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM enroll_ranges WHERE family(first_ip) = family($1::inet)
           AND first_ip <= $2::inet AND last_ip >= $1::inet AND ($3::bigint IS NULL OR id <> $3))",
    )
    .bind(host(first))
    .bind(host(last))
    .bind(p.pk)
    .fetch_one(&mut *tx)
    .await?;
    if overlap {
        return Err(ApiError::conflict("range_overlap"));
    }
    match p.pk {
        None => {
            sqlx::query(
                "INSERT INTO enroll_ranges (spec, first_ip, last_ip, server_type, allowed_groups, lab_group_id, created_by)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&spec)
            .bind(host(first))
            .bind(host(last))
            .bind(&server_type)
            .bind(&groups)
            .bind(lab)
            .bind(&me.username)
            .execute(&mut *tx)
            .await?;
        }
        Some(pk) => {
            let n = sqlx::query(
                "UPDATE enroll_ranges SET spec = $2, first_ip = $3, last_ip = $4, server_type = $5, allowed_groups = $6,
                     lab_group_id = $7 WHERE id = $1",
            )
            .bind(pk)
            .bind(&spec)
            .bind(host(first))
            .bind(host(last))
            .bind(&server_type)
            .bind(&groups)
            .bind(lab)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n == 0 {
                return Err(ApiError::not_found());
            }
        }
    }
    tx.commit().await?;
    tracing::info!("enrollment range {spec} ({server_type}) saved by admin {}", me.username);
    Ok(success())
}

#[derive(Deserialize)]
pub struct PkP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
}

pub async fn delete(State(st): State<Shared>, Admin(me): Admin, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("invalid_params"))?;
    let spec: Option<String> = sqlx::query_scalar("DELETE FROM enroll_ranges WHERE id = $1 RETURNING spec")
        .bind(pk)
        .fetch_optional(&st.pool)
        .await?;
    let spec = spec.ok_or_else(ApiError::not_found)?;
    tracing::info!("enrollment range {spec} deleted by admin {}", me.username);
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// Node: POST /api/node/enroll {hostname, key_hash}

#[derive(Deserialize)]
pub struct EnrollP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    hostname: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    key_hash: Option<String>,
}

#[derive(FromRow)]
struct RangeRow {
    spec: String,
    server_type: String,
    allowed_groups: Vec<i64>,
    lab_group_id: Option<i64>,
}

pub async fn enroll(State(st): State<Shared>, ClientIp(ip): ClientIp, Params(p): Params<EnrollP>) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.register_ip, &ip)?;
    let ip = canon(ip);
    let hostname = p.hostname.unwrap_or_default().trim().to_ascii_lowercase();
    if !is_valid_hostname(&hostname) {
        return Err(ApiError::bad("invalid_domainname"));
    }
    let hash = parse_key_hash(p.key_hash.as_deref().unwrap_or_default()).ok_or_else(|| ApiError::bad("invalid_key_hash"))?;
    let mut tx = st.pool.begin().await?;
    let range: Option<RangeRow> = sqlx::query_as(
        "SELECT spec, server_type, allowed_groups, lab_group_id FROM enroll_ranges
         WHERE family(first_ip) = family($1::inet) AND $1::inet BETWEEN first_ip AND last_ip
         ORDER BY last_ip - first_ip LIMIT 1",
    )
    .bind(host(ip))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(range) = range else {
        tracing::warn!("enrollment refused: {ip} ({hostname}) is in no enrollment range");
        return Err(ApiError::status(axum::http::StatusCode::FORBIDDEN, "enroll_not_allowed"));
    };
    let existing: Option<(i64, bool)> = sqlx::query_as("SELECT id, enrolled FROM servers WHERE ip = $1 FOR UPDATE")
        .bind(host(ip))
        .fetch_optional(&mut *tx)
        .await?;
    let (id, again) = match existing {
        Some((_, false)) => {
            tracing::warn!("enrollment refused: {ip} ({hostname}) is a server registered by an admin");
            return Err(ApiError::conflict("already_registered"));
        }
        Some((id, true)) => {
            // reinstall: new key, the server keeps its settings
            sqlx::query("UPDATE servers SET api_key_hash = $2, domainname = $3, client_cert_expires = NULL WHERE id = $1")
                .bind(id)
                .bind(&hash)
                .bind(&hostname)
                .execute(&mut *tx)
                .await?;
            (id, true)
        }
        None => {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO servers (domainname, ip, server_type, visible, api_key_hash, lab_group_id, enrolled)
                 VALUES ($1, $2, $3, true, $4, $5, true) RETURNING id",
            )
            .bind(&hostname)
            .bind(host(ip))
            .bind(&range.server_type)
            .bind(&hash)
            .bind(range.lab_group_id)
            .fetch_one(&mut *tx)
            .await?;
            sqlx::query("INSERT INTO server_allowed_groups (server_id, group_id) SELECT $1, unnest($2::bigint[])")
                .bind(id)
                .bind(&range.allowed_groups)
                .execute(&mut *tx)
                .await?;
            (id, false)
        }
    };
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;
    tx.commit().await?;
    tracing::warn!(
        "server {hostname} ({ip}) {} through enrollment range {} as node-{id}",
        if again { "re-enrolled" } else { "enrolled" },
        range.spec
    );
    Ok(Json(json!({ "success": true, "id": id, "server_type": range.server_type, "reenrolled": again })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(parse_range("192.0.2.0/24"), Some((ip("192.0.2.0"), ip("192.0.2.255"))));
        assert_eq!(parse_range("192.0.2.41 - 192.0.2.50"), Some((ip("192.0.2.41"), ip("192.0.2.50"))));
        assert_eq!(parse_range("198.51.100.98"), Some((ip("198.51.100.98"), ip("198.51.100.98"))));
        assert_eq!(parse_range("198.51.100.0/22"), Some((ip("198.51.100.0"), ip("198.51.103.255"))));
        for bad in ["", "10.1.1.9-10.1.1.1", "10.1.1.1-::1", "10.0.0.0/33", "x", "10.0.0.1-"] {
            assert_eq!(parse_range(bad), None, "{bad}");
        }
    }

    #[test]
    fn key_hashes() {
        assert!(parse_key_hash(&"ab".repeat(32)).is_some());
        assert!(parse_key_hash(&"ab".repeat(31)).is_none());
        assert!(parse_key_hash(&"zz".repeat(32)).is_none());
    }
}
