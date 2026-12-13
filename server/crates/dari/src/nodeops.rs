//! Node ops queue (plan Phase 3 §6): work executed by `dari-node ops` on compute / storage nodes
//! (`nfs.*`, `home.*` on the dari-home storage node, `apt.*`). Rows in `node_ops`; an insert (or a
//! re-queue) notifies `dari_node_ops` with the server id, which wakes the long-polling node.

use std::time::Duration;

use serde_json::{Value, json};
use sqlx::postgres::PgListener;
use sqlx::{PgConnection, PgPool};
use tokio::sync::broadcast;

use crate::jobs;
use crate::topology;

pub const CHANNEL: &str = "dari_node_ops";
/// Max size of the `output` text kept from a node result.
pub const MAX_OUTPUT: usize = 16 * 1024;
pub const MAX_ERRORS: usize = 50;

/// Home directory operations: executed by the dari-home storage node when one is configured,
/// otherwise by the local DARI agent on `HOME_ROOT`.
#[derive(Clone, Debug)]
pub enum HomeOp {
    Provision { user_id: i64 },
    Rename { old: String, new: String },
    ArchiveRemove { username: String },
    Transfer { from: String, to: String, uid: i32, gid: i32 },
}

impl HomeOp {
    fn kind(&self) -> &'static str {
        match self {
            HomeOp::Provision { .. } => jobs::HOME_PROVISION,
            HomeOp::Rename { .. } => jobs::HOME_RENAME,
            HomeOp::ArchiveRemove { .. } => jobs::HOME_ARCHIVE_REMOVE,
            HomeOp::Transfer { .. } => jobs::HOME_TRANSFER,
        }
    }

    /// Payload of the agent job (resolved by the agent when it runs).
    fn agent_payload(&self) -> Value {
        match self {
            HomeOp::Provision { user_id } => json!({ "user_id": user_id }),
            HomeOp::Rename { old, new } => json!({ "old": old, "new": new }),
            HomeOp::ArchiveRemove { username } => json!({ "username": username }),
            HomeOp::Transfer { from, to, uid, gid } => json!({ "from": from, "to": to, "uid": uid, "gid": gid }),
        }
    }
}

/// Insert a node op (NOTIFY via trigger at commit).
pub async fn insert(
    conn: &mut PgConnection,
    server_id: i64,
    kind: &str,
    payload: &Value,
    requested_by: Option<i64>,
    origin_server_id: Option<i64>,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "INSERT INTO node_ops (server_id, kind, payload, requested_by, origin_server_id) VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(server_id)
    .bind(kind)
    .bind(payload)
    .bind(requested_by)
    .bind(origin_server_id)
    .fetch_one(conn)
    .await
}

/// Enqueue a home operation (inside the caller's transaction): a node op for the dari-home storage
/// server (payload resolved now, so it is self-contained), or an agent job when none is configured.
pub async fn enqueue_home(conn: &mut PgConnection, op: HomeOp) -> sqlx::Result<()> {
    let (home_server, home_root) = topology::home_setting(&mut *conn).await?;
    let server = match home_server {
        Some(id) => sqlx::query_scalar::<_, i64>("SELECT id FROM servers WHERE id = $1 AND server_type = 'storage'")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?,
        None => None,
    };
    let Some(server_id) = server else {
        return match &op {
            HomeOp::Provision { user_id } => {
                jobs::enqueue_unique(&mut *conn, jobs::AGENT, op.kind(), &format!("home.provision:{user_id}"), op.agent_payload())
                    .await
            }
            _ => jobs::enqueue(&mut *conn, jobs::AGENT, op.kind(), op.agent_payload()).await,
        };
    };
    let payload = match &op {
        HomeOp::Provision { user_id } => {
            let Some(acct) = crate::api::common::account(&mut *conn, *user_id).await? else {
                tracing::info!("home.provision: user {user_id} has no Linux account");
                return Ok(());
            };
            let Some(gid) = acct.gid else {
                tracing::warn!("home.provision: {} has no primary group", acct.username);
                return Ok(());
            };
            json!({ "user_id": user_id, "username": acct.username, "uid": acct.uid, "gid": gid, "home_root": home_root })
        }
        HomeOp::Rename { old, new } => json!({ "old": old, "new": new, "home_root": home_root }),
        HomeOp::ArchiveRemove { username } => json!({ "username": username, "home_root": home_root }),
        HomeOp::Transfer { from, to, uid, gid } => {
            json!({ "from": from, "to": to, "uid": uid, "gid": gid, "home_root": home_root })
        }
    };
    // coalesce identical pending ops (e.g. provision on every login until it ran)
    sqlx::query(
        "INSERT INTO node_ops (server_id, kind, payload)
         SELECT $1, $2, $3 WHERE NOT EXISTS (
             SELECT 1 FROM node_ops WHERE server_id = $1 AND kind = $2 AND payload = $3 AND status = 'queued')",
    )
    .bind(server_id)
    .bind(op.kind())
    .bind(&payload)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[derive(Debug, sqlx::FromRow)]
pub struct Claimed {
    pub id: i64,
    pub kind: String,
    pub payload: Value,
}

pub async fn claim(pool: &PgPool, server_id: i64) -> sqlx::Result<Option<Claimed>> {
    sqlx::query_as(
        "UPDATE node_ops SET status = 'running', started_at = now(), attempts = attempts + 1
         WHERE id = (SELECT id FROM node_ops WHERE server_id = $1 AND status = 'queued'
                     ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1)
         RETURNING id, kind, payload",
    )
    .bind(server_id)
    .fetch_optional(pool)
    .await
}

fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Bound a node's result: `{changed, skipped, errors (≤ 50), output (≤ 16 KiB)}`.
pub fn sanitize_result(v: &Value) -> Value {
    let num = |k: &str| v.get(k).and_then(Value::as_i64).unwrap_or(0).max(0);
    let errors: Vec<Value> = v
        .get("errors")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_ERRORS)
                .map(|e| {
                    json!({
                        "path": clip(e.get("path").and_then(Value::as_str).unwrap_or_default(), 4096),
                        "error": clip(e.get("error").and_then(Value::as_str).unwrap_or_default(), 512),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = json!({ "changed": num("changed"), "skipped": num("skipped"), "errors": errors });
    if let Some(n) = v.get("error_count").and_then(Value::as_i64) {
        out["error_count"] = json!(n.max(0));
    }
    if let Some(o) = v.get("output").and_then(Value::as_str) {
        out["output"] = Value::String(clip(o, MAX_OUTPUT));
    }
    out
}

/// Side effects of a finished op (inside the caller's transaction).
pub async fn after_finish(conn: &mut PgConnection, op_id: i64, kind: &str, payload: &Value, ok: bool, result: &Value) -> sqlx::Result<()> {
    match kind {
        jobs::HOME_PROVISION if ok => {
            if let (Some(user_id), Some(name)) = (payload["user_id"].as_i64(), payload["username"].as_str()) {
                sqlx::query("UPDATE linux_accounts SET provisioned_at = now() WHERE user_id = $1 AND username = $2")
                    .bind(user_id)
                    .bind(name)
                    .execute(&mut *conn)
                    .await?;
            }
        }
        "apt.install" | "apt.remove" => {
            crate::api::lab::package_op_finished(conn, op_id, ok, result).await?;
        }
        _ => {}
    }
    if !ok {
        tracing::warn!(op = op_id, kind, "node op failed: {}", clip(&result.to_string(), 500));
    }
    Ok(())
}

/// Record a node's result for one of its running ops. `false`: no such running op of this server.
pub async fn finish(pool: &PgPool, server_id: i64, id: i64, ok: bool, result: &Value) -> sqlx::Result<bool> {
    let result = sanitize_result(result);
    let mut tx = pool.begin().await?;
    let row: Option<(String, Value)> = sqlx::query_as(
        "UPDATE node_ops SET status = CASE WHEN $3 THEN 'done' ELSE 'failed' END, result = $4, finished_at = now()
         WHERE id = $1 AND server_id = $2 AND status = 'running' RETURNING kind, payload",
    )
    .bind(id)
    .bind(server_id)
    .bind(ok)
    .bind(&result)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((kind, payload)) = row else { return Ok(false) };
    after_finish(&mut tx, id, &kind, &payload, ok, &result).await?;
    tx.commit().await?;
    Ok(true)
}

/// Ops left `running` for more than 15 minutes are re-queued once, then failed.
pub async fn requeue_stale(pool: &PgPool) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    let stale: Vec<(i64, String, Value, String, Value)> = sqlx::query_as(
        "UPDATE node_ops SET
             status = CASE WHEN attempts < 2 THEN 'queued' ELSE 'failed' END,
             started_at = CASE WHEN attempts < 2 THEN NULL ELSE started_at END,
             finished_at = CASE WHEN attempts < 2 THEN NULL ELSE now() END,
             result = CASE WHEN attempts < 2 THEN result
                      ELSE '{\"changed\":0,\"skipped\":0,\"errors\":[{\"path\":\"\",\"error\":\"timeout\"}]}'::jsonb END
         WHERE status = 'running' AND started_at < now() - interval '15 minutes'
         RETURNING id, kind, payload, status, COALESCE(result, 'null'::jsonb)",
    )
    .fetch_all(&mut *tx)
    .await?;
    for (id, kind, payload, status, result) in stale {
        if status == "failed" {
            after_finish(&mut tx, id, &kind, &payload, false, &result).await?;
        } else {
            tracing::warn!(op = id, kind, "node op stuck in running; re-queued");
        }
    }
    sqlx::query("DELETE FROM node_ops WHERE finished_at < now() - interval '30 days'").execute(&mut *tx).await?;
    sqlx::query("DELETE FROM nfssudo_sessions WHERE expires_at < now()").execute(&mut *tx).await?;
    tx.commit().await
}

/// Forward `NOTIFY dari_node_ops '<server id>'` to the in-process waiters of `/api/node/ops/next`.
pub async fn listen(pool: PgPool, tx: broadcast::Sender<i64>) {
    loop {
        let mut listener = match PgListener::connect_with(&pool).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("node ops listener connect failed: {e}");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(CHANNEL).await {
            tracing::warn!("LISTEN {CHANNEL} failed: {e}");
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        // wake everyone once after (re)connecting: notifications may have been missed
        let _ = tx.send(0);
        loop {
            match listener.recv().await {
                Ok(n) => {
                    if let Ok(id) = n.payload().trim().parse::<i64>() {
                        let _ = tx.send(id);
                    }
                }
                Err(e) => {
                    tracing::warn!("node ops listener error: {e}");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    break;
                }
            }
        }
    }
}

/// Periodic maintenance of the queue (serve).
pub async fn maintenance(pool: PgPool) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        if let Err(e) = requeue_stale(&pool).await {
            tracing::warn!("node ops maintenance failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_are_bounded() {
        let errors: Vec<Value> = (0..80).map(|i| json!({ "path": format!("p{i}"), "error": "EPERM", "x": 1 })).collect();
        let r = sanitize_result(&json!({ "changed": 3, "skipped": -1, "errors": errors, "output": "é".repeat(20000), "junk": 1 }));
        assert_eq!(r["changed"], 3);
        assert_eq!(r["skipped"], 0);
        assert_eq!(r["errors"].as_array().unwrap().len(), MAX_ERRORS);
        assert_eq!(r["errors"][0], json!({ "path": "p0", "error": "EPERM" }));
        assert!(r["output"].as_str().unwrap().len() <= MAX_OUTPUT);
        assert!(r.get("junk").is_none());
        let r = sanitize_result(&Value::Null);
        assert_eq!(r, json!({ "changed": 0, "skipped": 0, "errors": [] }));
    }
}
