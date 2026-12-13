//! brand / allowed-email-domains / defaults / smtp / smtp test / emailsend

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{common, sites};
use crate::db;
use crate::error::{ApiError, ApiResult, success};
use crate::mail::{self, SMTP_KEYS};
use crate::state::Shared;
use crate::validate::{is_valid_color, is_valid_email, is_valid_groupname, is_valid_shell, single_line};
use crate::web::params::Params;
use crate::web::session::{Admin, Superuser};

/// Top bar: two colors and the share (%) of the first one.
const BAR_DEFAULTS: [(&str, &str); 3] = [("bar_color1", "#00b600"), ("bar_color2", "#0047b4"), ("bar_ratio", "66.3")];

async fn settings_map(st: &Shared) -> sqlx::Result<BTreeMap<String, String>> {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM settings").fetch_all(&st.pool).await?;
    Ok(rows.into_iter().collect())
}

pub async fn brand(State(st): State<Shared>) -> ApiResult<Json<Value>> {
    let s = settings_map(&st).await?;
    let mut out = Map::new();
    out.insert("sitename".into(), s.get("sitename").map_or(Value::Null, |v| json!(v)));
    out.insert(
        "sitename_en".into(),
        s.get("sitename_en").filter(|v| !v.is_empty()).map_or(Value::Null, |v| json!(v)),
    );
    out.insert("logo".into(), s.get("logo").map_or(Value::Null, |v| json!(v)));
    out.insert("initialized".into(), json!(is_initialized(&st.pool).await?));
    for (k, d) in BAR_DEFAULTS {
        out.insert(k.into(), json!(s.get(k).filter(|v| !v.is_empty()).map_or(d, |v| v.as_str())));
    }
    Ok(Json(Value::Object(out)))
}

pub async fn allowed_email_domains(State(st): State<Shared>) -> ApiResult<Json<Value>> {
    let v = db::get_setting(&st.pool, "allowed_email_domains").await?.unwrap_or_default();
    Ok(Json(json!({ "allowed_email_domains": v })))
}

/// Keys never returned by `GET /api/defaults`.
/// `otp_issuer` / `otp_host` of a settings form: missing = unchanged; an empty service name means
/// the default, an empty host name means none.
pub fn otp_names_of(m: &Map<String, Value>) -> ApiResult<[Option<(&'static str, String)>; 2]> {
    let issuer = m.contains_key("otp_issuer").then(|| str_of(m, "otp_issuer"));
    let host = m.contains_key("otp_host").then(|| str_of(m, "otp_host").to_ascii_lowercase());
    if issuer.as_deref().is_some_and(|v| !v.is_empty() && !crate::totp::is_valid_issuer(v)) {
        return Err(ApiError::bad("invalid_otp_issuer"));
    }
    if host.as_deref().is_some_and(|v| !crate::totp::is_valid_host(v)) {
        return Err(ApiError::bad("invalid_otp_host"));
    }
    Ok([issuer.map(|v| ("otp_issuer", v)), host.map(|v| ("otp_host", v))])
}

/// Set up (`/init` done): an admin account exists and the system settings are saved. Until then
/// the public site answers 503 `not_initialized`.
pub async fn is_initialized(pool: &sqlx::PgPool) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM admin_accounts)
            AND EXISTS (SELECT 1 FROM settings WHERE key = 'sitename' AND value <> '')",
    )
    .fetch_one(pool)
    .await
}

fn hidden(key: &str) -> bool {
    key.starts_with("smtp_password")
}

pub async fn get_defaults(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Value>> {
    let s = settings_map(&st).await?;
    let mut m: Map<String, Value> = s.into_iter().filter(|(k, _)| !hidden(k)).map(|(k, v)| (k, Value::String(v))).collect();
    m.entry("log_retention_days").or_insert_with(|| Value::String(db::DEFAULT_LOG_RETENTION_DAYS.to_string()));
    Ok(Json(Value::Object(m)))
}

fn str_of(m: &Map<String, Value>, k: &str) -> String {
    match m.get(k) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub async fn set_defaults(State(st): State<Shared>, _a: Superuser, Params(m): Params<Map<String, Value>>) -> ApiResult<Json<Value>> {
    let sitename = str_of(&m, "sitename");
    let gid = str_of(&m, "gid");
    let shell = str_of(&m, "shell");
    if sitename.is_empty() || gid.is_empty() || shell.is_empty() {
        return Err(ApiError::bad("missing_settings"));
    }
    if !is_valid_groupname(&gid) {
        return Err(ApiError::bad("invalid_group"));
    }
    if !is_valid_shell(&shell) {
        return Err(ApiError::bad("invalid_shell"));
    }
    let logo = str_of(&m, "logo");
    if !common::is_valid_logo(&logo) {
        return Err(ApiError::bad("invalid_logo"));
    }
    let otp = otp_names_of(&m)?;
    let mut bar: Vec<(&str, String)> = Vec::new();
    for (k, d) in BAR_DEFAULTS {
        let v = str_of(&m, k);
        bar.push((k, if v.is_empty() { d.to_string() } else { v }));
    }
    if !bar.iter().filter(|(k, _)| k.starts_with("bar_color")).all(|(_, v)| is_valid_color(v)) {
        return Err(ApiError::bad("invalid_color"));
    }
    let ratio: f64 = bar.iter().find(|(k, _)| *k == "bar_ratio").and_then(|(_, v)| v.parse().ok()).unwrap_or(-1.0);
    if !(0.0..=100.0).contains(&ratio) {
        return Err(ApiError::bad("invalid_ratio"));
    }
    for (k, v) in bar.iter_mut() {
        if *k == "bar_ratio" {
            // like Python's "{:g}"
            let mut s = format!("{ratio}");
            if s.ends_with(".0") {
                s.truncate(s.len() - 2);
            }
            *v = s;
        }
    }
    // optional WireGuard MTU for nodes: missing = unchanged, ""/null = default (unset)
    let wg_mtu: Option<Option<u16>> = match m.get("wg_mtu") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(_) => {
            let v = str_of(&m, "wg_mtu");
            if v.is_empty() {
                Some(None)
            } else {
                Some(Some(crate::validate::parse_wg_mtu(&v).ok_or_else(|| ApiError::bad("invalid_wg_mtu"))?))
            }
        }
    };
    // Phase 4 (site satellites): missing = unchanged, "" / null = clear
    let central_nfs_ip: Option<Option<std::net::IpAddr>> = match m.get(sites::SETTING_CENTRAL_NFS_IP) {
        None => None,
        Some(_) => match str_of(&m, sites::SETTING_CENTRAL_NFS_IP).as_str() {
            "" => Some(None),
            v => {
                let ip = crate::validate::parse_ip(v).ok_or_else(|| ApiError::bad("invalid_central_nfs_ip"))?;
                // the DARI host must have an address in one of the site networks
                let mut conn = st.pool.acquire().await?;
                if sites::site_of(&sites::load_sites(&mut conn).await?, ip).is_none() {
                    return Err(ApiError::bad("invalid_central_nfs_ip"));
                }
                Some(Some(ip))
            }
        },
    };
    let forward_ports: Option<Vec<u16>> = match m.get(sites::SETTING_FORWARD_PORTS) {
        None => None,
        Some(_) => Some(
            sites::parse_forward_ports(&str_of(&m, sites::SETTING_FORWARD_PORTS))
                .ok_or_else(|| ApiError::bad("invalid_forward_ports"))?,
        ),
    };
    // access log retention: missing = unchanged, "" = default; at least 190 days (security review)
    let retention: Option<Option<i64>> = match m.get("log_retention_days") {
        None => None,
        Some(_) => match str_of(&m, "log_retention_days").as_str() {
            "" => Some(None),
            v => {
                let d: i64 = v.parse().map_err(|_| ApiError::bad("invalid_log_retention_days"))?;
                if !(db::MIN_LOG_RETENTION_DAYS..=3650).contains(&d) {
                    return Err(ApiError::bad("invalid_log_retention_days"));
                }
                Some(Some(d))
            }
        },
    };
    let group_exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM linux_groups WHERE name = $1)")
        .bind(&gid)
        .fetch_one(&st.pool)
        .await?;
    if !group_exists {
        return Err(ApiError::bad("unknown_group"));
    }

    let mut tx = st.pool.begin().await?;
    if !logo.is_empty() {
        db::set_setting(&mut *tx, "logo", &logo).await?;
    } else {
        sqlx::query("INSERT INTO settings (key, value) VALUES ('logo', '') ON CONFLICT DO NOTHING").execute(&mut *tx).await?;
    }
    db::set_setting(&mut *tx, "sitename", &sitename).await?;
    db::set_setting(&mut *tx, "sitename_en", &str_of(&m, "sitename_en")).await?;
    for (k, v) in otp.iter().flatten() {
        db::set_setting(&mut *tx, k, v).await?;
    }
    for (k, v) in &bar {
        db::set_setting(&mut *tx, k, v).await?;
    }
    db::set_setting(&mut *tx, "gid", &gid).await?;
    db::set_setting(&mut *tx, "shell", &shell).await?;
    db::set_setting(&mut *tx, "allowed_email_domains", &str_of(&m, "allowed_email_domains")).await?;
    match wg_mtu {
        None => {}
        Some(None) => {
            sqlx::query("DELETE FROM settings WHERE key = 'wg_mtu'").execute(&mut *tx).await?;
        }
        Some(Some(mtu)) => db::set_setting(&mut *tx, "wg_mtu", &mtu.to_string()).await?,
    }
    match central_nfs_ip {
        None => {}
        Some(None) => {
            sqlx::query("DELETE FROM settings WHERE key = $1").bind(sites::SETTING_CENTRAL_NFS_IP).execute(&mut *tx).await?;
        }
        Some(Some(ip)) => db::set_setting(&mut *tx, sites::SETTING_CENTRAL_NFS_IP, &ip.to_string()).await?,
    }
    match retention {
        None => {}
        Some(None) => {
            sqlx::query("DELETE FROM settings WHERE key = 'log_retention_days'").execute(&mut *tx).await?;
        }
        Some(Some(d)) => db::set_setting(&mut *tx, "log_retention_days", &d.to_string()).await?,
    }
    if let Some(ports) = forward_ports {
        db::set_setting(&mut *tx, sites::SETTING_FORWARD_PORTS, &sites::format_ports(&ports)).await?;
    }
    // the central host's routes to the other sites (VPN) depend on central_nfs_ip
    crate::jobs::policy_sync(&mut *tx).await?;
    tx.commit().await?;
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// SMTP

/// Merge submitted fields; an empty password keeps the saved one unless `smtp_password_clear`.
fn smtp_from_request(data: &Map<String, Value>, cfg: &mut mail::SmtpCfg) -> Result<(), &'static str> {
    for key in SMTP_KEYS {
        if key == "smtp_password" {
            match data.get("smtp_password") {
                Some(Value::String(pw)) if !pw.is_empty() => cfg.set(key, pw.clone()),
                _ => {
                    if data.get("smtp_password_clear").is_some_and(|v| v.as_bool() == Some(true) || v == "true") {
                        cfg.set(key, String::new());
                    }
                }
            }
        } else if let Some(v) = data.get(key) {
            let s = match v {
                Value::String(s) => s.trim().to_string(),
                Value::Number(n) => n.to_string(),
                Value::Null => String::new(),
                _ => return Err("invalid_params"),
            };
            cfg.set(key, single_line(&s));
        }
    }
    cfg.validate()
}

pub async fn smtp_get(State(st): State<Shared>, _a: Superuser) -> ApiResult<Json<Value>> {
    let cfg = mail::load_smtp(&st.pool, &st.cfg, &st.keys).await?;
    let mut v = serde_json::to_value(&cfg).map_err(ApiError::internal)?;
    if let Value::Object(m) = &mut v {
        m.insert("smtp_password_set".into(), json!(!cfg.smtp_password.is_empty()));
    }
    Ok(Json(v))
}

pub async fn smtp_set(State(st): State<Shared>, _a: Superuser, Params(m): Params<Map<String, Value>>) -> ApiResult<Json<Value>> {
    let mut cfg = mail::load_smtp(&st.pool, &st.cfg, &st.keys).await?;
    smtp_from_request(&m, &mut cfg).map_err(ApiError::bad)?;
    let mut tx = st.pool.begin().await?;
    for key in SMTP_KEYS {
        let value = if key == "smtp_password" {
            mail::encrypt_smtp_password(&st.keys, cfg.get(key))?
        } else {
            cfg.get(key).to_string()
        };
        db::set_setting(&mut *tx, key, &value).await?;
    }
    tx.commit().await?;
    Ok(success())
}

pub async fn smtp_test(State(st): State<Shared>, _a: Superuser, Params(m): Params<Map<String, Value>>) -> ApiResult<Json<Value>> {
    let mut cfg = mail::load_smtp(&st.pool, &st.cfg, &st.keys).await?;
    smtp_from_request(&m, &mut cfg).map_err(ApiError::bad)?;
    let to = match m.get("to") {
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
        // admin accounts have no e-mail address: the recipient is required
        _ => String::new(),
    };
    if to.is_empty() {
        return Err(ApiError::bad("no_recipient"));
    }
    if !is_valid_email(&to) {
        return Err(ApiError::bad("invalid_email"));
    }
    if let Err(e) = mail::send(&cfg, &to, "SMTP test", "This is a test email from the DARI admin page.").await {
        tracing::warn!("SMTP test to {to} failed: {e:#}");
        let detail: String = format!("{e:#}").chars().take(300).collect();
        return Err(ApiError::extra(StatusCode::BAD_GATEWAY, "send_failed", json!({ "detail": detail })));
    }
    Ok(Json(json!({ "success": true, "to": to })))
}

#[derive(Deserialize)]
pub struct EmailSendP {
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

pub async fn emailsend(State(st): State<Shared>, _a: Admin, Params(p): Params<EmailSendP>) -> ApiResult<Json<Value>> {
    let subject = single_line(p.subject.as_deref().unwrap_or_default().trim());
    let body = p.body.unwrap_or_default();
    if subject.is_empty() || body.is_empty() {
        return Err(ApiError::bad("missing_fields"));
    }
    let recipients: Vec<String> = sqlx::query_scalar("SELECT email FROM users WHERE is_active AND email <> '' ORDER BY id")
        .fetch_all(&st.pool)
        .await?;
    let mut tx = st.pool.begin().await?;
    for to in &recipients {
        mail::enqueue(&mut *tx, &st.keys, to, &subject, &body).await?;
    }
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "recipients": recipients.len() })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smtp_merge() {
        let mut cfg = mail::SmtpCfg {
            smtp_port: "465".into(),
            smtp_security: "ssl".into(),
            smtp_password: "old".into(),
            ..Default::default()
        };
        let m: Map<String, Value> = serde_json::from_str(r#"{"smtp_host":" mail.x.org ","smtp_port":587,"smtp_security":"starttls"}"#).unwrap();
        smtp_from_request(&m, &mut cfg).unwrap();
        assert_eq!(cfg.smtp_host, "mail.x.org");
        assert_eq!(cfg.smtp_port, "587");
        assert_eq!(cfg.smtp_password, "old");
        let m: Map<String, Value> = serde_json::from_str(r#"{"smtp_password_clear":true}"#).unwrap();
        smtp_from_request(&m, &mut cfg).unwrap();
        assert_eq!(cfg.smtp_password, "");
        let m: Map<String, Value> = serde_json::from_str(r#"{"smtp_port":"0"}"#).unwrap();
        assert_eq!(smtp_from_request(&m, &mut cfg), Err("invalid_port"));
        let mut cfg2 = cfg.clone();
        let m: Map<String, Value> = serde_json::from_str(r#"{"smtp_port":"25","smtp_security":"tls"}"#).unwrap();
        assert_eq!(smtp_from_request(&m, &mut cfg2), Err("invalid_security"));
    }
}
