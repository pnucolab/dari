//! Mail alerts for the nodes: a compute or storage server that stopped reporting (desktops may be
//! switched off), a dedicated GPU that disappeared, and a GPU over the temperature limit. Each alert
//! is mailed once when raised and once when cleared, to the system admins and the admins of the
//! server's owner lab.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::FromRow;

use crate::error::{ApiError, ApiResult, success};
use crate::web::params::{Params, lenient};
use crate::state::Shared;
use crate::web::session::Admin;
use crate::{db, mail};

const OFFLINE_KEY: &str = "alert_offline_minutes";
const GPU_TEMP_KEY: &str = "alert_gpu_temp";
const DEFAULT_OFFLINE: i64 = 10;
const DEFAULT_GPU_TEMP: i64 = 85;
/// a hot GPU clears this many degrees under the limit
const HYSTERESIS: f64 = 5.0;

async fn setting(pool: &sqlx::PgPool, key: &str, default: i64) -> i64 {
    match db::get_setting(pool, key).await {
        Ok(Some(v)) => v.trim().parse().unwrap_or(default),
        _ => default,
    }
}

pub async fn get_settings(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Value>> {
    Ok(Json(json!({
        "offline_minutes": setting(&st.pool, OFFLINE_KEY, DEFAULT_OFFLINE).await,
        "gpu_temp": setting(&st.pool, GPU_TEMP_KEY, DEFAULT_GPU_TEMP).await,
    })))
}

#[derive(Deserialize)]
pub struct SettingsP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    offline_minutes: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    gpu_temp: Option<i64>,
}

/// 0 turns an alert off.
pub async fn set_settings(State(st): State<Shared>, _a: Admin, Params(p): Params<SettingsP>) -> ApiResult<Json<Value>> {
    let (Some(offline_minutes), Some(gpu_temp)) = (p.offline_minutes, p.gpu_temp) else {
        return Err(ApiError::bad("missing_value"));
    };
    let p = Checked { offline_minutes, gpu_temp };
    if !(0..=10080).contains(&p.offline_minutes) || (1..3).contains(&p.offline_minutes) {
        return Err(ApiError::bad("invalid_offline_minutes"));
    }
    if !(0..=120).contains(&p.gpu_temp) || (1..40).contains(&p.gpu_temp) {
        return Err(ApiError::bad("invalid_gpu_temp"));
    }
    db::set_setting(&st.pool, OFFLINE_KEY, &p.offline_minutes.to_string()).await?;
    db::set_setting(&st.pool, GPU_TEMP_KEY, &p.gpu_temp.to_string()).await?;
    Ok(success())
}

struct Checked {
    offline_minutes: i64,
    gpu_temp: i64,
}

#[derive(FromRow)]
struct Row {
    id: i64,
    domainname: String,
    server_type: String,
    lab_group_id: Option<i64>,
    last_seen: Option<DateTime<Utc>>,
    stats: Option<Value>,
    alerts: Value,
    gpu_seen: Option<i32>,
}

/// Alert key -> details, for the state of one server now. `prev`: the alerts raised so far.
fn evaluate(r: &Row, now: DateTime<Utc>, offline_min: i64, gpu_temp: i64, prev: &BTreeMap<String, Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let offline = offline_min > 0
        && matches!(r.server_type.as_str(), "compute" | "storage")
        && r.last_seen.is_some_and(|t| now - t > chrono::Duration::minutes(offline_min));
    if offline {
        out.insert("offline".into(), String::new());
    }
    let Some(stats) = r.stats.as_ref() else {
        // no fresh report: GPU alerts stay as they were
        for k in prev.keys().filter(|k| k.starts_with("gpu")) {
            out.insert(k.clone(), String::new());
        }
        return out;
    };
    let gpus: Vec<&Value> =
        stats["gpus"].as_array().into_iter().flatten().filter(|g| g["integrated"] != Value::Bool(true)).collect();
    if let Some(seen) = r.gpu_seen.filter(|s| *s > 0)
        && (gpus.len() as i32) < seen
    {
        out.insert("gpu_missing".into(), format!("{}/{}", gpus.len(), seen));
    }
    if gpu_temp > 0 {
        let was_hot = prev.contains_key("gpu_hot");
        let limit = gpu_temp as f64 - if was_hot { HYSTERESIS } else { 0.0 };
        let hot: Vec<String> = gpus
            .iter()
            .filter_map(|g| {
                let t = g["temp"].as_f64()?;
                (t >= limit).then(|| format!("{} {t:.0}°C", g["name"].as_str().unwrap_or("GPU")))
            })
            .collect();
        if !hot.is_empty() {
            out.insert("gpu_hot".into(), hot.join(", "));
        }
    }
    out
}

fn text(key: &str, server: &str, detail: &str, raised: bool, gpu_temp: i64) -> (String, String) {
    let (what, fixed) = match key {
        "offline" => ("응답 없음 (No response from the server)".to_string(), "다시 응답함 (Reporting again)".to_string()),
        "gpu_missing" => (format!("GPU 인식 안 됨 (GPUs missing) {detail}"), "GPU 다시 인식됨 (GPUs back)".to_string()),
        _ => (format!("GPU 온도 {gpu_temp}°C 이상 (GPU temperature over {gpu_temp}°C): {detail}"), "GPU 온도 정상 (GPU temperature normal)".to_string()),
    };
    let state = if raised { what } else { fixed };
    (format!("{server}: {state}"), format!("{server}\n\n{state}\n"))
}

async fn recipients(conn: &mut sqlx::PgConnection, lab: Option<i64>) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT DISTINCT u.email FROM users u
         WHERE u.is_active AND u.email <> '' AND (
             u.id IN (SELECT l.user_id FROM admin_accounts a JOIN linux_accounts l ON l.username = a.ldap_user
                      WHERE a.role = 'admin' AND NOT a.disabled)
             OR u.id IN (SELECT ga.user_id FROM group_admins ga WHERE ga.group_id = $1))
         ORDER BY u.email",
    )
    .bind(lab)
    .fetch_all(conn)
    .await
}

async fn round(st: &Shared) -> anyhow::Result<()> {
    let offline_min = setting(&st.pool, OFFLINE_KEY, DEFAULT_OFFLINE).await;
    let gpu_temp = setting(&st.pool, GPU_TEMP_KEY, DEFAULT_GPU_TEMP).await;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, domainname, server_type, lab_group_id, last_seen,
                CASE WHEN stats_at > now() - interval '3 minutes' THEN stats END AS stats, alerts, gpu_seen
         FROM servers ORDER BY id",
    )
    .fetch_all(&st.pool)
    .await?;
    let now = Utc::now();
    for r in rows {
        let prev: BTreeMap<String, Value> = serde_json::from_value(r.alerts.clone()).unwrap_or_default();
        let cur = evaluate(&r, now, offline_min, gpu_temp, &prev);
        let raised: Vec<&String> = cur.keys().filter(|k| !prev.contains_key(*k)).collect();
        let cleared: Vec<&String> = prev.keys().filter(|k| !cur.contains_key(*k)).collect();
        if raised.is_empty() && cleared.is_empty() {
            continue;
        }
        let mut tx = st.pool.begin().await?;
        let to = recipients(&mut tx, r.lab_group_id).await?;
        let mut mails = Vec::new();
        for k in &raised {
            mails.push(text(k, &r.domainname, &cur[*k], true, gpu_temp));
        }
        for k in &cleared {
            mails.push(text(k, &r.domainname, "", false, gpu_temp));
        }
        for (subject, body) in &mails {
            for a in &to {
                mail::enqueue(&mut *tx, &st.keys, a, subject, body).await?;
            }
        }
        let next: BTreeMap<&String, Value> =
            cur.keys().map(|k| (k, prev.get(k).cloned().unwrap_or_else(|| json!(now.to_rfc3339())))).collect();
        sqlx::query("UPDATE servers SET alerts = $2 WHERE id = $1").bind(r.id).bind(json!(next)).execute(&mut *tx).await?;
        tx.commit().await?;
        tracing::info!(server = r.domainname, ?raised, ?cleared, "node alerts");
    }
    Ok(())
}

pub async fn run(st: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        if let Err(e) = round(&st).await {
            tracing::warn!("node alerts failed: {e:#}");
        }
    }
}
