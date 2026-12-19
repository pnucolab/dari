//! Postgres job queue: `FOR UPDATE SKIP LOCKED`, `LISTEN/NOTIFY dari_jobs`, retries with backoff.

use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::postgres::PgListener;
use sqlx::{FromRow, PgExecutor, PgPool};

pub const SERVE: &str = "serve";
pub const AGENT: &str = "agent";

// serve queue
pub const MAIL_SEND: &str = "mail.send";
pub const LDAP_ACL: &str = "ldap.acl";
pub const LDAP_LOCK_INACTIVE: &str = "ldap.lock_inactive";
pub const SCIM_SYNC: &str = "scim.sync";
// agent queue
pub const HOME_PROVISION: &str = "home.provision";
pub const HOME_RENAME: &str = "home.rename";
pub const HOME_ARCHIVE_REMOVE: &str = "home.archive_remove";
pub const HOME_TRANSFER: &str = "home.transfer";
pub const VPN_WRITE_SECRET: &str = "vpn.write_secret";
pub const VPN_REVOKE: &str = "vpn.revoke";
pub const VPN_POLICY_SYNC: &str = "vpn.policy_sync";
pub const LIFECYCLE_DAILY: &str = "lifecycle.daily";
pub const USER_REMOVE: &str = "user.remove";
pub const TOTP_IMPORT: &str = "totp.import";

const CHANNEL: &str = "dari_jobs";

#[derive(Debug, FromRow)]
pub struct Job {
    pub id: i64,
    pub kind: String,
    pub payload: Value,
    pub attempts: i32,
    pub max_attempts: i32,
}

/// Enqueue a job (inside the caller's transaction, if any: NOTIFY is delivered at commit).
pub async fn enqueue<'e>(ex: impl PgExecutor<'e>, queue: &str, kind: &str, payload: Value) -> sqlx::Result<()> {
    sqlx::query(
        "WITH j AS (INSERT INTO jobs (queue, kind, payload) VALUES ($1, $2, $3) RETURNING id)
         SELECT pg_notify('dari_jobs', $1) FROM j",
    )
    .bind(queue)
    .bind(kind)
    .bind(payload)
    .execute(ex)
    .await
    .map(|_| ())
}

/// Enqueue unless a pending job with the same `unique_key` exists (coalescing, e.g. ACL regeneration).
pub async fn enqueue_unique<'e>(
    ex: impl PgExecutor<'e>,
    queue: &str,
    kind: &str,
    unique_key: &str,
    payload: Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "WITH j AS (INSERT INTO jobs (queue, kind, payload, unique_key) VALUES ($1, $2, $3, $4)
                    ON CONFLICT (unique_key) WHERE done_at IS NULL AND unique_key IS NOT NULL DO NOTHING
                    RETURNING id)
         SELECT pg_notify('dari_jobs', $1) FROM j",
    )
    .bind(queue)
    .bind(kind)
    .bind(payload)
    .bind(unique_key)
    .execute(ex)
    .await
    .map(|_| ())
}

/// Enqueue only if no job with this key was *ever* created (e.g. `lifecycle.daily:2026-12-12`).
pub async fn enqueue_once<'e>(
    ex: impl PgExecutor<'e>,
    queue: &str,
    kind: &str,
    unique_key: &str,
    payload: Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "WITH j AS (INSERT INTO jobs (queue, kind, payload, unique_key)
                    SELECT $1, $2, $3, $4 WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE unique_key = $4)
                    ON CONFLICT (unique_key) WHERE done_at IS NULL AND unique_key IS NOT NULL DO NOTHING
                    RETURNING id)
         SELECT pg_notify('dari_jobs', $1) FROM j",
    )
    .bind(queue)
    .bind(kind)
    .bind(payload)
    .bind(unique_key)
    .execute(ex)
    .await
    .map(|_| ())
}

/// Coalesced ACL regeneration (serve).
pub async fn regen_acl<'e>(ex: impl PgExecutor<'e>) -> sqlx::Result<()> {
    enqueue_unique(ex, SERVE, LDAP_ACL, LDAP_ACL, Value::Null).await
}

/// Push changed display names to the SCIM application. Not coalesced: a change committed while a
/// sync is running needs a run of its own.
pub async fn scim_sync<'e>(ex: impl PgExecutor<'e>) -> sqlx::Result<()> {
    enqueue(ex, SERVE, SCIM_SYNC, Value::Null).await
}

/// Coalesced VPN policy file rewrite (agent).
pub async fn policy_sync<'e>(ex: impl PgExecutor<'e>) -> sqlx::Result<()> {
    enqueue_unique(ex, AGENT, VPN_POLICY_SYNC, VPN_POLICY_SYNC, Value::Null).await
}

async fn claim(pool: &PgPool, queue: &str) -> sqlx::Result<Option<Job>> {
    sqlx::query_as(
        "UPDATE jobs SET attempts = attempts + 1, locked_until = now() + interval '15 minutes'
         WHERE id = (SELECT id FROM jobs
                     WHERE queue = $1 AND done_at IS NULL AND run_at <= now()
                       AND attempts < max_attempts
                       AND (locked_until IS NULL OR locked_until < now())
                     ORDER BY run_at, id
                     FOR UPDATE SKIP LOCKED LIMIT 1)
         RETURNING id, kind, payload, attempts, max_attempts",
    )
    .bind(queue)
    .fetch_optional(pool)
    .await
}

fn backoff(attempts: i32) -> Duration {
    let exp = attempts.clamp(1, 10) as u32 - 1;
    Duration::from_secs((10u64 << exp).min(3600))
}

async fn finish(pool: &PgPool, job: &Job, result: anyhow::Result<()>) -> sqlx::Result<()> {
    match result {
        Ok(()) => {
            sqlx::query("UPDATE jobs SET done_at = now(), locked_until = NULL, last_error = NULL WHERE id = $1")
                .bind(job.id)
                .execute(pool)
                .await?;
        }
        Err(e) => {
            let msg: String = format!("{e:#}").chars().take(1000).collect();
            let run_at: DateTime<Utc> = Utc::now() + backoff(job.attempts);
            if job.attempts >= job.max_attempts {
                tracing::error!(job = job.id, kind = %job.kind, "job failed permanently: {msg}");
            } else {
                tracing::warn!(job = job.id, kind = %job.kind, attempt = job.attempts, "job failed, will retry: {msg}");
            }
            sqlx::query("UPDATE jobs SET last_error = $2, run_at = $3, locked_until = NULL WHERE id = $1")
                .bind(job.id)
                .bind(msg)
                .bind(run_at)
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}

/// Process jobs of `queue` sequentially, forever.
pub async fn run_worker<F, Fut>(pool: PgPool, queue: &'static str, handler: F)
where
    F: Fn(Job) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send,
{
    let mut listener: Option<PgListener> = None;
    loop {
        if listener.is_none() {
            match PgListener::connect_with(&pool).await {
                Ok(mut l) => match l.listen(CHANNEL).await {
                    Ok(()) => listener = Some(l),
                    Err(e) => tracing::warn!("LISTEN failed: {e}"),
                },
                Err(e) => tracing::warn!("job listener connect failed: {e}"),
            }
        }

        // Drain everything that is due.
        loop {
            match claim(&pool, queue).await {
                Ok(Some(job)) => {
                    tracing::debug!(job = job.id, kind = %job.kind, "running job");
                    let kind = job.kind.clone();
                    let id = job.id;
                    let res = match tokio::time::timeout(Duration::from_secs(14 * 60), handler(Job {
                        id: job.id,
                        kind: job.kind.clone(),
                        payload: job.payload.clone(),
                        attempts: job.attempts,
                        max_attempts: job.max_attempts,
                    }))
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(anyhow::anyhow!("job timed out")),
                    };
                    if res.is_ok() {
                        tracing::info!(job = id, kind = %kind, "job done");
                    }
                    if let Err(e) = finish(&pool, &job, res).await {
                        tracing::error!("cannot record job result: {e}");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!("claiming job failed: {e}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    break;
                }
            }
        }

        // Wait for a notification, or poll every 30 s (retries, scheduled jobs).
        match listener.as_mut() {
            Some(l) => match tokio::time::timeout(Duration::from_secs(30), l.recv()).await {
                Ok(Ok(_)) | Err(_) => {}
                Ok(Err(e)) => {
                    tracing::warn!("job listener error: {e}");
                    listener = None;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            },
            None => tokio::time::sleep(Duration::from_secs(10)).await,
        }
    }
}

/// Delete old finished jobs.
pub async fn cleanup(pool: &PgPool) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM jobs WHERE done_at IS NOT NULL AND done_at < now() - interval '30 days'")
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(1), Duration::from_secs(10));
        assert_eq!(backoff(2), Duration::from_secs(20));
        assert_eq!(backoff(10), Duration::from_secs(3600));
        assert_eq!(backoff(99), Duration::from_secs(3600));
    }
}
