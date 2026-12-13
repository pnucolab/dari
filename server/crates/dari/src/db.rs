//! Pool, migrations and small shared queries.

use std::time::Duration;

use anyhow::Context;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgExecutor, PgPool};

use crate::config::Config;

pub async fn connect(cfg: &Config, max: u32) -> anyhow::Result<PgPool> {
    let opts = cfg.db_options();
    let mut last_err = None;
    // The DB may still be starting (compose); retry for ~60 s.
    for _ in 0..30 {
        match PgPoolOptions::new()
            .max_connections(max)
            .min_connections(0)
            .acquire_timeout(Duration::from_secs(10))
            .idle_timeout(Duration::from_secs(300))
            .connect_with(opts.clone())
            .await
        {
            Ok(pool) => return Ok(pool),
            Err(e) => {
                tracing::warn!("database not reachable yet: {e}");
                last_err = Some(e);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    Err(last_err.map(anyhow::Error::from).unwrap_or_else(|| anyhow::anyhow!("db connect failed")))
        .context("connecting to PostgreSQL")
}

/// Own migrations (1000+) first, then the OIDC crate's (2000+); both ignore each other's versions.
pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    let mut own = sqlx::migrate!("./migrations");
    own.set_ignore_missing(true);
    own.run(pool).await.context("running dari migrations")?;
    let mut oidc = dari_oidc::migrator();
    oidc.set_ignore_missing(true);
    oidc.run(pool).await.context("running dari-oidc migrations")?;
    Ok(())
}

pub async fn get_setting<'e>(ex: impl PgExecutor<'e>, key: &str) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT value FROM settings WHERE key = $1").bind(key).fetch_optional(ex).await
}

pub async fn set_setting<'e>(ex: impl PgExecutor<'e>, key: &str, value: &str) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
        .bind(key)
        .bind(value)
        .execute(ex)
        .await
        .map(|_| ())
}

/// Content containing "failed" counts as a failure in the access log review.
fn is_failure(content: &str) -> bool {
    content.to_ascii_lowercase().contains("failed")
}

pub async fn add_log<'e>(ex: impl PgExecutor<'e>, user_id: i64, service: &str, content: &str) -> sqlx::Result<()> {
    add_log_ip(ex, user_id, service, content, None).await
}

/// Access log line of a portal user (actor = the username at the time), optionally with the client IP.
pub async fn add_log_ip<'e>(
    ex: impl PgExecutor<'e>,
    user_id: i64,
    service: &str,
    content: &str,
    ip: Option<std::net::IpAddr>,
) -> sqlx::Result<()> {
    let content: String = content.chars().take(255).collect();
    sqlx::query(
        "INSERT INTO logs (user_id, service, content, ip, failure, actor)
         VALUES ($1, $2, $3, $4, $5, COALESCE((SELECT username FROM users WHERE id = $1), ''))",
    )
    .bind(user_id)
    .bind(service)
    .bind(&content)
    .bind(ip)
    .bind(is_failure(&content))
    .execute(ex)
    .await
    .map(|_| ())
}

/// Audit service of the admin panel (admin accounts).
pub const ADMIN: &str = "Admin";

/// "Admin" audit line: admin account name (or the attempted name), client IP.
pub async fn admin_log<'e>(
    ex: impl PgExecutor<'e>,
    actor: &str,
    ip: Option<std::net::IpAddr>,
    content: &str,
    failure: bool,
) -> sqlx::Result<()> {
    let actor: String = crate::validate::single_line(actor).chars().take(64).collect();
    let content: String = crate::validate::single_line(content).chars().take(1024).collect();
    sqlx::query("INSERT INTO logs (user_id, service, content, actor, ip, failure) VALUES (NULL, $1, $2, $3, $4, $5)")
        .bind(ADMIN)
        .bind(content)
        .bind(actor)
        .bind(ip)
        .bind(failure)
        .execute(ex)
        .await
        .map(|_| ())
}

/// Never purge access logs younger than this (security review: at least 6 months).
pub const MIN_LOG_RETENTION_DAYS: i64 = 190;
pub const DEFAULT_LOG_RETENTION_DAYS: i64 = 400;

pub async fn log_retention_days<'e>(ex: impl PgExecutor<'e>) -> sqlx::Result<i64> {
    let v = get_setting(ex, "log_retention_days").await?;
    Ok(v.and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(DEFAULT_LOG_RETENTION_DAYS)
        .max(MIN_LOG_RETENTION_DAYS))
}

/// Delete access log lines older than the retention (≥ 190 days). Returns the number deleted.
pub async fn purge_logs(pool: &PgPool) -> sqlx::Result<u64> {
    let days = log_retention_days(pool).await?.max(MIN_LOG_RETENTION_DAYS);
    sqlx::query("DELETE FROM logs WHERE created_at < now() - make_interval(days => $1)")
        .bind(i32::try_from(days).unwrap_or(i32::MAX))
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
}

/// Audit service of lab admin actions (nfssudo, owner-lab sudo, package requests).
pub const LABADMIN: &str = "LabAdmin";

/// A "LabAdmin" audit line about the given labs (`linux_groups` ids), at most 1024 characters.
pub async fn add_lab_log<'e>(
    ex: impl PgExecutor<'e>,
    user_id: impl Into<Option<i64>>,
    lab_ids: &[i64],
    content: &str,
    at: Option<chrono::DateTime<chrono::Utc>>,
) -> sqlx::Result<()> {
    let content: String = crate::validate::single_line(content).chars().take(1024).collect();
    sqlx::query(
        "INSERT INTO logs (user_id, service, content, lab_ids, created_at, actor)
         VALUES ($1, $2, $3, $4, COALESCE($5, now()), COALESCE((SELECT username FROM users WHERE id = $1), ''))",
    )
        .bind(user_id.into())
        .bind(LABADMIN)
        .bind(content)
        .bind(lab_ids)
        .bind(at)
        .execute(ex)
        .await
        .map(|_| ())
}

/// Next free uid (>= 70000).
pub async fn next_uid<'e>(ex: impl PgExecutor<'e>) -> sqlx::Result<i32> {
    let max: Option<i32> = sqlx::query_scalar("SELECT max(uid) FROM linux_accounts").fetch_one(ex).await?;
    Ok(max.unwrap_or(69999).max(69999) + 1)
}

/// Admin accounts (0 = not initialized: `/api/init` on the admin listener).
pub async fn admin_count<'e>(ex: impl PgExecutor<'e>) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM admin_accounts").fetch_one(ex).await
}

/// Names of all groups a Linux user belongs to (primary + secondary).
pub async fn user_group_ids<'e>(ex: impl PgExecutor<'e>, user_id: i64) -> sqlx::Result<Vec<(i64, String)>> {
    sqlx::query_as(
        "SELECT g.id, g.name FROM linux_groups g
         WHERE g.id = (SELECT group_id FROM linux_accounts WHERE user_id = $1)
            OR g.id IN (SELECT m.group_id FROM linux_group_members m
                        JOIN linux_accounts l ON l.username = m.username WHERE l.user_id = $1)
         ORDER BY g.gid",
    )
    .bind(user_id)
    .fetch_all(ex)
    .await
}
