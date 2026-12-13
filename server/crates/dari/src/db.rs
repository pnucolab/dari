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

pub async fn add_log<'e>(ex: impl PgExecutor<'e>, user_id: i64, service: &str, content: &str) -> sqlx::Result<()> {
    let content: String = content.chars().take(255).collect();
    sqlx::query("INSERT INTO logs (user_id, service, content) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(service)
        .bind(content)
        .execute(ex)
        .await
        .map(|_| ())
}

/// Audit service of lab admin actions (nfssudo, owner-lab sudo, package requests).
pub const LABADMIN: &str = "LabAdmin";

/// A "LabAdmin" audit line about the given labs (`linux_groups` ids), at most 1024 characters.
pub async fn add_lab_log<'e>(
    ex: impl PgExecutor<'e>,
    user_id: i64,
    lab_ids: &[i64],
    content: &str,
    at: Option<chrono::DateTime<chrono::Utc>>,
) -> sqlx::Result<()> {
    let content: String = crate::validate::single_line(content).chars().take(1024).collect();
    sqlx::query("INSERT INTO logs (user_id, service, content, lab_ids, created_at) VALUES ($1, $2, $3, $4, COALESCE($5, now()))")
        .bind(user_id)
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

pub async fn user_count<'e>(ex: impl PgExecutor<'e>) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM users").fetch_one(ex).await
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
