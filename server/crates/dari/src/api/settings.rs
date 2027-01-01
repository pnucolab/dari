//! brand / allowed-email-domains / defaults / smtp / smtp test / emailsend

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{common, sites};
use crate::db;
use crate::icons;
use crate::error::{ApiError, ApiResult, success};
use crate::mail::{self, SMTP_KEYS};
use crate::state::Shared;
use crate::validate::{is_valid_color, is_valid_email, is_valid_groupname, is_valid_shell, single_line};
use crate::web::params::Params;
use crate::web::session::{Admin, Superuser};

/// Top bar: 1..=BAR_MAX segments `#rrggbb:width`, comma separated (setting `bar`); the widths are
/// relative and shown as shares of their sum.
pub const BAR_DEFAULT: &str = "#00b600:66.3,#0047b4:33.7";
pub const BAR_MAX: usize = 8;
/// Settings of the old two-color bar, replaced by `bar` at the next save.
const BAR_LEGACY: [&str; 3] = ["bar_color1", "bar_color2", "bar_ratio"];

pub fn parse_bar(s: &str) -> Option<Vec<(String, f64)>> {
    let segs: Vec<&str> = s.split(',').map(str::trim).filter(|x| !x.is_empty()).collect();
    if segs.is_empty() || segs.len() > BAR_MAX {
        return None;
    }
    segs.into_iter()
        .map(|seg| {
            let (c, w) = seg.split_once(':')?;
            let c = c.trim().to_ascii_lowercase();
            let w: f64 = w.trim().parse().ok()?;
            (is_valid_color(&c) && w.is_finite() && w > 0.0 && w <= 1000.0).then_some((c, w))
        })
        .collect()
}

fn fmt_num(x: f64) -> String {
    let mut s = format!("{}", (x * 100.0).round() / 100.0);
    if s.ends_with(".0") {
        s.truncate(s.len() - 2);
    }
    s
}

pub fn bar_string(bar: &[(String, f64)]) -> String {
    bar.iter().map(|(c, w)| format!("{c}:{}", fmt_num(*w))).collect::<Vec<_>>().join(",")
}

/// Theme colors (settings `theme_primary` / `theme_secondary`, `#rrggbb`; empty = default): the
/// SPA derives its primary (buttons, links, focus, info) and secondary palettes from them.
pub const THEME_DEFAULTS: [(&str, &str); 2] = [("theme_primary", "#1d4ed8"), ("theme_secondary", "#15803d")];

/// Theme colors of a settings form: missing = unchanged, "" = default.
pub fn theme_of(m: &Map<String, Value>) -> ApiResult<[Option<(&'static str, String)>; 2]> {
    let mut out = [None, None];
    for (i, (k, _)) in THEME_DEFAULTS.iter().enumerate() {
        if m.contains_key(*k) {
            let v = str_of(m, k).to_ascii_lowercase();
            if !v.is_empty() && !is_valid_color(&v) {
                return Err(ApiError::bad("invalid_color"));
            }
            out[i] = Some((*k, v));
        }
    }
    Ok(out)
}

/// The configured bar: setting `bar`, else the old two-color settings, else the default.
fn bar_of(s: &BTreeMap<String, String>) -> Vec<(String, f64)> {
    if let Some(b) = s.get("bar").and_then(|v| parse_bar(v)) {
        return b;
    }
    let color = |k: &str| s.get(k).map(|v| v.to_ascii_lowercase()).filter(|v| is_valid_color(v));
    let ratio = s.get("bar_ratio").and_then(|v| v.parse::<f64>().ok()).filter(|r| (0.0..=100.0).contains(r));
    if let (Some(c1), Some(c2), Some(r)) = (color("bar_color1"), color("bar_color2"), ratio) {
        let b: Vec<(String, f64)> = [(c1, r), (c2, 100.0 - r)].into_iter().filter(|(_, w)| *w > 0.0).collect();
        if !b.is_empty() {
            return b;
        }
    }
    parse_bar(BAR_DEFAULT).expect("default bar")
}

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
    out.insert("password_min".into(), json!(crate::validate::min_password_len()));
    out.insert("identity_plugin".into(), json!(st.identity.is_some()));
    out.insert("registration_open".into(), json!(s.get("registration_open").is_none_or(|v| v != "false")));
    // version of the converted icons (`/api/favicon.ico?v=...`), null = none
    out.insert("favicon".into(), icons::current(&st).await?.map_or(Value::Null, |i| json!(i.version)));
    for (k, d) in THEME_DEFAULTS {
        out.insert(k.into(), json!(s.get(k).filter(|v| is_valid_color(v)).map_or(d, |v| v.as_str())));
    }
    // segments with their share (%) of the bar
    let bar = bar_of(&s);
    let total: f64 = bar.iter().map(|(_, w)| w).sum();
    out.insert(
        "bar".into(),
        bar.iter().map(|(c, w)| json!({ "color": c, "width": (w / total * 10000.0).round() / 100.0 })).collect(),
    );
    Ok(Json(Value::Object(out)))
}

/// Self-registration (`/api/register`, `/api/register/lookup`); setting `registration_open`,
/// absent = open.
pub async fn registration_open(pool: &sqlx::PgPool) -> sqlx::Result<bool> {
    Ok(db::get_setting(pool, "registration_open").await?.is_none_or(|v| v != "false"))
}

/// `registration_open` of a settings form: missing = unchanged.
fn registration_open_of(m: &Map<String, Value>) -> ApiResult<Option<bool>> {
    match m.get("registration_open") {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(Value::String(s)) if s == "true" => Ok(Some(true)),
        Some(Value::String(s)) if s == "false" => Ok(Some(false)),
        Some(_) => Err(ApiError::bad("invalid_params")),
    }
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
    let bar = bar_string(&bar_of(&s));
    let mut m: Map<String, Value> = s
        .into_iter()
        .filter(|(k, _)| !hidden(k) && !BAR_LEGACY.contains(&k.as_str()))
        .map(|(k, v)| (k, Value::String(v)))
        .collect();
    m.insert("bar".into(), Value::String(bar));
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
    let registration_open = registration_open_of(&m)?;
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
    if !common::is_valid_logo(&logo) || (!logo.is_empty() && !icons::convertible(logo.clone()).await) {
        return Err(ApiError::bad("invalid_logo"));
    }
    // favicon: missing = unchanged, "" = none (converted from the logo)
    let favicon: Option<String> = m.contains_key("favicon").then(|| str_of(&m, "favicon"));
    if let Some(f) = favicon.as_ref().filter(|f| !f.is_empty())
        && !(common::is_valid_favicon(f) && icons::convertible(f.clone()).await)
    {
        return Err(ApiError::bad("invalid_favicon"));
    }
    let otp = otp_names_of(&m)?;
    let theme = theme_of(&m)?;
    // top bar: missing = unchanged
    let bar: Option<String> = match m.get("bar") {
        None => None,
        Some(_) => Some(bar_string(&parse_bar(&str_of(&m, "bar")).ok_or_else(|| ApiError::bad("invalid_bar"))?)),
    };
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
    match favicon.as_deref() {
        None => {}
        Some("") => {
            sqlx::query("DELETE FROM settings WHERE key = 'favicon'").execute(&mut *tx).await?;
        }
        Some(f) => db::set_setting(&mut *tx, "favicon", f).await?,
    }
    db::set_setting(&mut *tx, "sitename", &sitename).await?;
    db::set_setting(&mut *tx, "sitename_en", &str_of(&m, "sitename_en")).await?;
    let named: Vec<(&str, String)> = otp.into_iter().chain(theme).flatten().collect();
    for (k, v) in &named {
        db::set_setting(&mut *tx, k, v).await?;
    }
    if let Some(bar) = &bar {
        db::set_setting(&mut *tx, "bar", bar).await?;
        sqlx::query("DELETE FROM settings WHERE key = ANY($1)").bind(&BAR_LEGACY[..]).execute(&mut *tx).await?;
    }
    db::set_setting(&mut *tx, "gid", &gid).await?;
    db::set_setting(&mut *tx, "shell", &shell).await?;
    db::set_setting(&mut *tx, "allowed_email_domains", &str_of(&m, "allowed_email_domains")).await?;
    if let Some(open) = registration_open {
        db::set_setting(&mut *tx, "registration_open", if open { "true" } else { "false" }).await?;
    }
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
    icons::invalidate(&st);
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
    /// only the members of these groups (names; group admins: their groups, default all of them)
    #[serde(default, deserialize_with = "crate::web::params::lenient::opt_csv")]
    groups: Option<Vec<String>>,
    /// subject prefix: absent / "default" = the configured one, "none", or "group:<name>" = "[name]"
    #[serde(default)]
    prefix: Option<String>,
}

pub async fn emailsend(State(st): State<Shared>, viewer: crate::web::admin::Viewer, Params(p): Params<EmailSendP>) -> ApiResult<Json<Value>> {
    let subject = single_line(p.subject.as_deref().unwrap_or_default().trim());
    let body = p.body.unwrap_or_default();
    if subject.is_empty() || body.is_empty() {
        return Err(ApiError::bad("missing_fields"));
    }
    let names = p.groups.unwrap_or_default();
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM linux_groups WHERE name = ANY($1)").bind(&names).fetch_all(&st.pool).await?;
    if ids.len() != names.len() {
        return Err(ApiError::bad("unknown_group"));
    }
    let scope: Option<Vec<i64>> = match &viewer {
        crate::web::admin::Viewer::Admin => (!ids.is_empty()).then_some(ids),
        crate::web::admin::Viewer::User(s) => {
            let mine: Vec<i64> = if s.user.is_groupadmin {
                sqlx::query_scalar("SELECT group_id FROM group_admins WHERE user_id = $1").bind(s.user.id).fetch_all(&st.pool).await?
            } else {
                vec![]
            };
            if mine.is_empty() || ids.iter().any(|g| !mine.contains(g)) {
                return Err(ApiError::forbidden());
            }
            Some(if ids.is_empty() { mine } else { ids })
        }
    };
    let prefix: Option<String> = match p.prefix.as_deref().map(str::trim) {
        None | Some("") | Some("default") => None,
        Some("none") => Some(String::new()),
        Some(other) => {
            let name = other.strip_prefix("group:").ok_or_else(|| ApiError::bad("invalid_prefix"))?;
            let id: Option<i64> = sqlx::query_scalar("SELECT id FROM linux_groups WHERE name = $1").bind(name).fetch_optional(&st.pool).await?;
            let id = id.ok_or_else(|| ApiError::bad("unknown_group"))?;
            // a group admin: one of their groups
            if let crate::web::admin::Viewer::User(s) = &viewer {
                let mine: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM group_admins WHERE user_id = $1 AND group_id = $2)")
                    .bind(s.user.id)
                    .bind(id)
                    .fetch_one(&st.pool)
                    .await?;
                if !mine {
                    return Err(ApiError::forbidden());
                }
            }
            Some(format!("[{name}]"))
        }
    };
    // members: primary group or supplementary membership
    let recipients: Vec<String> = sqlx::query_scalar(
        "SELECT u.email FROM users u
         WHERE u.is_active AND u.email <> ''
           AND ($1::bigint[] IS NULL OR EXISTS (
                 SELECT 1 FROM linux_accounts l WHERE l.user_id = u.id
                   AND (l.group_id = ANY($1)
                        OR EXISTS (SELECT 1 FROM linux_group_members m WHERE m.username = l.username AND m.group_id = ANY($1)))))
         ORDER BY u.id",
    )
    .bind(scope)
    .fetch_all(&st.pool)
    .await?;
    let mut tx = st.pool.begin().await?;
    for to in &recipients {
        mail::enqueue_with_prefix(&mut *tx, &st.keys, to, &subject, &body, prefix.as_deref()).await?;
    }
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "recipients": recipients.len() })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar() {
        let b = parse_bar(" #00B600:66.3, #0047b4:33.7 ,#ffffff:5").unwrap();
        assert_eq!(bar_string(&b), "#00b600:66.3,#0047b4:33.7,#ffffff:5");
        assert_eq!(parse_bar("#00b600:1").unwrap().len(), 1);
        for bad in ["", "#00b600", "#00b600:0", "#00b600:-1", "#00b60:1", "red:1", "#00b600:NaN", "#00b600:1001"] {
            assert!(parse_bar(bad).is_none(), "{bad}");
        }
        assert!(parse_bar(&vec!["#000000:1"; BAR_MAX + 1].join(",")).is_none());
        let mut s = BTreeMap::new();
        assert_eq!(bar_string(&bar_of(&s)), BAR_DEFAULT);
        s.insert("bar_color1".into(), "#111111".into());
        s.insert("bar_color2".into(), "#222222".into());
        s.insert("bar_ratio".into(), "100".into());
        assert_eq!(bar_string(&bar_of(&s)), "#111111:100");
        s.insert("bar".into(), "#333333:2,#444444:1".into());
        assert_eq!(bar_string(&bar_of(&s)), "#333333:2,#444444:1");
    }

    #[test]
    fn theme() {
        let mut m = Map::new();
        assert_eq!(theme_of(&m).unwrap(), [None, None]);
        m.insert("theme_primary".into(), json!("#AABBCC"));
        m.insert("theme_secondary".into(), json!(""));
        assert_eq!(theme_of(&m).unwrap(), [Some(("theme_primary", "#aabbcc".into())), Some(("theme_secondary", String::new()))]);
        m.insert("theme_secondary".into(), json!("green"));
        assert!(theme_of(&m).is_err());
    }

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
