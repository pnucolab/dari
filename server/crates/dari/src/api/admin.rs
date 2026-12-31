//! Admin listener only: admin-account login (password + mandatory TOTP), TOTP enrollment, logout,
//! `me`, admin account management and the access log review (`접속기록`).
//!
//! Admin accounts (`admin_accounts`) are not portal users: no LDAP entry, Linux account, VPN or SSO.

use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, FixedOffset, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::FromRow;

use crate::crypto;
use crate::db;
use crate::jobs;
use crate::error::{ApiError, ApiResult, success};
use crate::state::Shared;
use crate::totp;
use super::common;
use crate::validate::check_password_policy;
use crate::web::admin::{self as adm, AdminCtx, Superuser};
use crate::web::params::{Params, lenient};
use crate::web::ratelimit::Limits;
use crate::web::session::{self, Admin, AnyAdmin, ClientIp};

pub const AAD_ADMIN_TOTP: &[u8] = b"dari:admin-totp";
/// Failed logins (password or TOTP) before the account is locked for `LOCK_MINUTES`.
pub const MAX_FAILURES: i32 = 5;
pub const LOCK_MINUTES: i32 = 15;
const ENROLL_MINUTES: i32 = 10;

pub fn is_valid_admin_username(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn invalid_credentials() -> ApiError {
    ApiError::status(StatusCode::UNAUTHORIZED, "invalid_credentials")
}

fn invalid_code() -> ApiError {
    ApiError::status(StatusCode::UNAUTHORIZED, "invalid_code")
}

/// Name for the audit line of a login attempt: the account name if it is a valid one.
fn attempted(username: &str) -> &str {
    if is_valid_admin_username(username) { username } else { "-" }
}

async fn audit(st: &Shared, actor: &str, ip: IpAddr, content: &str, failure: bool) {
    if failure {
        tracing::warn!(service = "Admin", admin = actor, %ip, "{content}");
    } else {
        tracing::info!(service = "Admin", admin = actor, %ip, "{content}");
    }
    if let Err(e) = db::admin_log(&st.pool, actor, Some(ip), content, failure).await {
        tracing::error!("cannot write admin audit log: {e}");
    }
}

/// Count a failed password / TOTP check; the 5th one locks the account for 15 minutes.
async fn register_failure(st: &Shared, id: i64) -> sqlx::Result<bool> {
    let locked: bool = sqlx::query_scalar(
        "UPDATE admin_accounts SET
             failed_logins = CASE WHEN failed_logins + 1 >= $2 THEN 0 ELSE failed_logins + 1 END,
             locked_until = CASE WHEN failed_logins + 1 >= $2 THEN now() + make_interval(mins => $3) ELSE locked_until END
         WHERE id = $1 RETURNING locked_until IS NOT NULL AND locked_until > now()",
    )
    .bind(id)
    .bind(MAX_FAILURES)
    .bind(LOCK_MINUTES)
    .fetch_one(&st.pool)
    .await?;
    Ok(locked)
}

fn open_secret(st: &Shared, enc: &[u8]) -> ApiResult<String> {
    String::from_utf8(crypto::open(&st.keys.secretbox, AAD_ADMIN_TOTP, enc)?)
        .map_err(|_| ApiError::internal(anyhow::anyhow!("bad admin totp secret")))
}

/// The DARI user an admin account is linked to (`ldap_user`) and that user's sealed VPN TOTP secret
/// (`AAD_TOTP`): a linked account signs in with the user's LDAP password and VPN OTP, it has no
/// secrets of its own.
async fn linked_user(pool: &sqlx::PgPool, ldap_user: &str) -> sqlx::Result<Option<(i64, Option<Vec<u8>>)>> {
    sqlx::query_as(
        "SELECT l.user_id, v.totp_secret_enc FROM linux_accounts l LEFT JOIN vpn v ON v.user_id = l.user_id
         WHERE l.username = $1",
    )
    .bind(ldap_user)
    .fetch_optional(pool)
    .await
}

fn open_user_secret(st: &Shared, enc: &[u8]) -> ApiResult<String> {
    String::from_utf8(crypto::open(&st.keys.secretbox, super::vpn::AAD_TOTP, enc)?)
        .map_err(|_| ApiError::internal(anyhow::anyhow!("bad totp secret")))
}

fn now_unix() -> u64 {
    u64::try_from(Utc::now().timestamp()).unwrap_or_default()
}

fn with_cookie(body: Value, cookie: axum::http::HeaderValue) -> Response {
    let mut resp = Json(body).into_response();
    resp.headers_mut().append(SET_COOKIE, cookie);
    resp
}

// ---------------------------------------------------------------------------------------------
// POST /api/admin/login

#[derive(Deserialize)]
pub struct LoginP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    password: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    otp: Option<String>,
}

#[derive(FromRow)]
struct AccountRow {
    id: i64,
    username: String,
    password_hash: String,
    must_change_password: bool,
    totp_secret_enc: Option<Vec<u8>>,
    totp_last_step: Option<i64>,
    lock_left: Option<i64>,
    disabled: bool,
    ldap_user: Option<String>,
    role: String,
}

const ACCOUNT_SQL: &str = "SELECT id, username, password_hash, must_change_password, totp_secret_enc, totp_last_step, ldap_user, role,
        CASE WHEN locked_until > now() THEN ceil(extract(epoch FROM locked_until - now()))::bigint END AS lock_left,
        disabled
     FROM admin_accounts";

/// A group / lab admin without an admin account signs in with their LDAP password: the account
/// (role `group`, linked to their Linux user) is created on the first successful password check.
async fn provision_group_admin(st: &Shared, username: &str, password: &str) -> ApiResult<Option<AccountRow>> {
    if !crate::validate::is_valid_username(username) || !is_valid_admin_username(username) {
        return Ok(None);
    }
    if adm::group_scope_user(&st.pool, username).await?.is_none() || !st.ldap.check_password(username, password).await? {
        return Ok(None);
    }
    let name: String = sqlx::query_scalar(
        "SELECT COALESCE(NULLIF(u.name, ''), l.username) FROM linux_accounts l JOIN users u ON u.id = l.user_id
         WHERE l.username = $1",
    )
    .bind(username)
    .fetch_one(&st.pool)
    .await?;
    sqlx::query(
        "INSERT INTO admin_accounts (username, name, password_hash, must_change_password, is_superuser, created_by, ldap_user, role)
         VALUES ($1, $2, $3, false, false, 'group admin', $1, 'group') ON CONFLICT (username) DO NOTHING",
    )
    .bind(username)
    .bind(name.chars().take(64).collect::<String>())
    .bind(crypto::hash_password(&temp_password())?)
    .execute(&st.pool)
    .await?;
    let row = sqlx::query_as(sqlx::AssertSqlSafe(format!("{ACCOUNT_SQL} WHERE username = $1")))
        .bind(username)
        .fetch_optional(&st.pool)
        .await?;
    Ok(row)
}

/// An admin account (not a group admin) outside the designated terminals.
fn terminal_required() -> ApiError {
    ApiError::status(StatusCode::FORBIDDEN, "terminal_required")
}

pub async fn login(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    group_net: Option<axum::Extension<adm::GroupNet>>,
    headers: HeaderMap,
    Params(p): Params<LoginP>,
) -> ApiResult<Response> {
    Limits::check(&st.limits.admin_login_ip, &ip)?;
    let username = p.username.unwrap_or_default().trim().to_string();
    let password = p.password.unwrap_or_default();
    if username.is_empty() || username.len() > 64 || password.is_empty() || password.len() > 1024 {
        return Err(invalid_credentials());
    }
    let row: Option<AccountRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!("{ACCOUNT_SQL} WHERE username = $1")))
        .bind(&username)
        .fetch_optional(&st.pool)
        .await?;
    let row = match row {
        Some(r) => Some(r),
        None => provision_group_admin(&st, &username, &password).await?,
    };
    let Some(a) = row else {
        crypto::dummy_verify(&password);
        audit(&st, attempted(&username), ip, "Admin login failed (unknown account).", true).await;
        return Err(invalid_credentials());
    };
    if let Some(left) = a.lock_left {
        audit(&st, &a.username, ip, "Admin login refused (account locked).", true).await;
        return Err(ApiError::extra(StatusCode::FORBIDDEN, "account_locked", json!({ "retry_after": left.max(1) })));
    }
    // linked to a directory account: its LDAP password (bind as that user; its ppolicy lock applies)
    let password_ok = match a.ldap_user.as_deref() {
        Some(user) => {
            crypto::dummy_verify(&password);
            st.ldap.check_password(user, &password).await?
        }
        None => crypto::verify_password_hash(&password, &a.password_hash).0,
    };
    if !password_ok {
        let locked = register_failure(&st, a.id).await?;
        let note = if locked { " Account locked for 15 minutes." } else { "" };
        audit(&st, &a.username, ip, &format!("Admin login failed (invalid password).{note}"), true).await;
        return Err(invalid_credentials());
    }
    if a.disabled {
        audit(&st, &a.username, ip, "Admin login failed (account disabled).", true).await;
        return Err(invalid_credentials());
    }
    if group_net.is_some() && a.role != adm::ROLE_GROUP {
        audit(&st, &a.username, ip, "Admin login refused (not a designated terminal).", true).await;
        return Err(terminal_required());
    }
    if a.role == adm::ROLE_GROUP {
        let still = match a.ldap_user.as_deref() {
            Some(u) => adm::group_scope_user(&st.pool, u).await?.is_some(),
            None => false,
        };
        if !still {
            audit(&st, &a.username, ip, "Admin login failed (no longer a group or lab admin).", true).await;
            return Err(invalid_credentials());
        }
    }
    // linked: the user's VPN OTP (same authenticator entry); else the account's own TOTP
    let linked = match a.ldap_user.as_deref() {
        Some(user) => linked_user(&st.pool, user).await?,
        None => None,
    };
    let enc = match &linked {
        Some((_, enc)) => enc.clone(),
        None => a.totp_secret_enc.clone(),
    };
    let Some(enc) = enc else {
        // Mandatory TOTP: enroll now (the password was just verified); for a linked account this
        // enrolls the user's VPN OTP.
        let token = crypto::random_token();
        let secret = totp::generate_secret();
        let mut tx = st.pool.begin().await?;
        sqlx::query("DELETE FROM admin_mfa_enroll WHERE admin_id = $1").bind(a.id).execute(&mut *tx).await?;
        sqlx::query(
            "INSERT INTO admin_mfa_enroll (id_hash, admin_id, secret_enc, expires_at)
             VALUES ($1, $2, $3, now() + make_interval(mins => $4))",
        )
        .bind(crypto::token_hash(&token))
        .bind(a.id)
        .bind(crypto::seal(&st.keys.secretbox, AAD_ADMIN_TOTP, secret.as_bytes())?)
        .bind(ENROLL_MINUTES)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        audit(&st, &a.username, ip, "Admin login: password ok, TOTP enrollment required.", false).await;
        return Err(ApiError::extra(
            StatusCode::FORBIDDEN,
            "mfa_enrollment_required",
            json!({ "enroll_token": token, "password_change_required": a.must_change_password }),
        ));
    };
    let otp = p.otp.unwrap_or_default();
    if otp.trim().is_empty() {
        return Err(ApiError::status(StatusCode::FORBIDDEN, "mfa_required"));
    }
    let secret = match &linked {
        Some(_) => open_user_secret(&st, &enc)?,
        None => open_secret(&st, &enc)?,
    };
    let step = totp::verify(&secret, &otp, now_unix()).map(|s| i64::try_from(s).unwrap_or(i64::MAX));
    // a linked account's replay guard is the user's (shared with the portal's MFA check)
    let fresh = step.filter(|s| linked.is_some() || a.totp_last_step.is_none_or(|last| *s > last));
    let Some(step) = fresh else {
        let locked = register_failure(&st, a.id).await?;
        let note = if locked { " Account locked for 15 minutes." } else { "" };
        audit(&st, &a.username, ip, &format!("Admin login failed (invalid TOTP code).{note}"), true).await;
        return Err(invalid_code());
    };

    let mut tx = st.pool.begin().await?;
    // reject a (concurrent) reuse of the same step
    let updated = match &linked {
        Some((user_id, _)) => sqlx::query(
            "UPDATE vpn SET totp_last_step = $2 WHERE user_id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
        )
        .bind(user_id)
        .bind(step)
        .execute(&mut *tx)
        .await?
        .rows_affected(),
        None => sqlx::query(
            "UPDATE admin_accounts SET totp_last_step = $2 WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
        )
        .bind(a.id)
        .bind(step)
        .execute(&mut *tx)
        .await?
        .rows_affected(),
    };
    if updated == 0 {
        let locked = register_failure(&st, a.id).await?;
        let note = if locked { " Account locked for 15 minutes." } else { "" };
        audit(&st, &a.username, ip, &format!("Admin login failed (TOTP code already used).{note}"), true).await;
        return Err(invalid_code());
    }
    sqlx::query("UPDATE admin_accounts SET failed_logins = 0, locked_until = NULL, last_login_at = now() WHERE id = $1")
        .bind(a.id)
        .execute(&mut *tx)
        .await?;
    if let Some(old) = adm::token(&headers) {
        sqlx::query("DELETE FROM admin_sessions WHERE id_hash = $1").bind(crypto::token_hash(&old)).execute(&mut *tx).await?;
    }
    let token = adm::create(&mut *tx, a.id, ip, &session::user_agent(&headers)).await?;
    tx.commit().await?;
    audit(&st, &a.username, ip, "Admin login successful.", false).await;
    Ok(with_cookie(json!({ "success": true }), adm::cookie(&token)))
}

// ---------------------------------------------------------------------------------------------
// GET/POST /api/admin/mfa-enroll

#[derive(Deserialize)]
pub struct EnrollP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    enroll_token: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    otp: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    new_password: Option<String>,
}

#[derive(FromRow)]
struct EnrollRow {
    admin_id: i64,
    username: String,
    /// the linked DARI user, whose VPN OTP is enrolled
    linked_user: Option<i64>,
    secret_enc: Vec<u8>,
    must_change_password: bool,
    enrolled: bool,
    disabled: bool,
    role: String,
}

async fn enrollment(st: &Shared, token: &str) -> ApiResult<EnrollRow> {
    if token.is_empty() || token.len() > 64 {
        return Err(ApiError::bad("invalid_token"));
    }
    let row: Option<EnrollRow> = sqlx::query_as(
        "SELECT e.admin_id, a.username, l.user_id AS linked_user, e.secret_enc, a.must_change_password,
                CASE WHEN l.user_id IS NOT NULL
                     THEN EXISTS (SELECT 1 FROM vpn v WHERE v.user_id = l.user_id AND v.totp_secret_enc IS NOT NULL)
                     ELSE a.totp_secret_enc IS NOT NULL END AS enrolled,
                a.disabled, a.role
         FROM admin_mfa_enroll e JOIN admin_accounts a ON a.id = e.admin_id
         LEFT JOIN linux_accounts l ON l.username = a.ldap_user
         WHERE e.id_hash = $1 AND e.expires_at > now()",
    )
    .bind(crypto::token_hash(token))
    .fetch_optional(&st.pool)
    .await?;
    let row = row.ok_or_else(|| ApiError::bad("invalid_token"))?;
    if row.disabled {
        return Err(ApiError::bad("invalid_token"));
    }
    if row.enrolled {
        return Err(ApiError::conflict("already_enrolled"));
    }
    Ok(row)
}

pub async fn mfa_enroll_get(State(st): State<Shared>, ClientIp(ip): ClientIp, Params(p): Params<EnrollP>) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.admin_login_ip, &ip)?;
    let e = enrollment(&st, p.enroll_token.as_deref().unwrap_or_default().trim()).await?;
    let secret = open_secret(&st, &e.secret_enc)?;
    let names = totp::OtpNames::load(&st.pool).await?;
    // linked: the label of the user's VPN entry (one authenticator entry for both)
    let account = match e.linked_user {
        Some(uid) => common::vpn_name(&st.pool, uid).await?.unwrap_or_else(|| e.username.clone()),
        None => format!("admin-{}", e.username),
    };
    let uri = totp::otpauth_uri(&names, &account, &secret);
    let qr = totp::qr_svg_data_url(&uri)?;
    Ok(Json(json!({
        "secret": secret,
        "otpauth_uri": uri,
        "qr": qr,
        "password_change_required": e.must_change_password,
    })))
}

pub async fn mfa_enroll_post(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    group_net: Option<axum::Extension<adm::GroupNet>>,
    headers: HeaderMap,
    Params(p): Params<EnrollP>,
) -> ApiResult<Response> {
    Limits::check(&st.limits.admin_login_ip, &ip)?;
    let token = p.enroll_token.as_deref().unwrap_or_default().trim().to_string();
    let e = enrollment(&st, &token).await?;
    if group_net.is_some() && e.role != adm::ROLE_GROUP {
        return Err(terminal_required());
    }
    let new_hash = if e.must_change_password {
        let pw = p.new_password.unwrap_or_default();
        if pw.is_empty() {
            return Err(ApiError::bad("password_change_required"));
        }
        check_password_policy(&pw, &e.username).map_err(ApiError::bad)?;
        Some(crypto::hash_password(&pw)?)
    } else {
        None
    };
    let secret = open_secret(&st, &e.secret_enc)?;
    let Some(step) = totp::verify(&secret, p.otp.as_deref().unwrap_or_default(), now_unix()) else {
        let locked = register_failure(&st, e.admin_id).await?;
        let note = if locked { " Account locked for 15 minutes." } else { "" };
        audit(&st, &e.username, ip, &format!("Admin TOTP enrollment failed (invalid code).{note}"), true).await;
        return Err(invalid_code());
    };
    let step = i64::try_from(step).unwrap_or(i64::MAX);
    let mut tx = st.pool.begin().await?;
    let consumed = sqlx::query("DELETE FROM admin_mfa_enroll WHERE id_hash = $1 AND expires_at > now()")
        .bind(crypto::token_hash(&token))
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if consumed == 0 {
        return Err(ApiError::bad("invalid_token"));
    }
    let updated = match e.linked_user {
        // the user's VPN OTP (as /api/qr enrolls it): the VPN and the portal use it too
        Some(uid) => {
            let enc = crypto::seal(&st.keys.secretbox, super::vpn::AAD_TOTP, secret.as_bytes())?;
            let n = sqlx::query(
                "INSERT INTO vpn (user_id, totp_secret_enc, totp_last_step) VALUES ($1, $2, $3)
                 ON CONFLICT (user_id) DO UPDATE SET totp_secret_enc = EXCLUDED.totp_secret_enc,
                     totp_last_step = EXCLUDED.totp_last_step
                 WHERE vpn.totp_secret_enc IS NULL",
            )
            .bind(uid)
            .bind(enc)
            .bind(step)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n > 0 {
                if common::vpn_name(&mut *tx, uid).await?.is_some() {
                    jobs::enqueue(&mut *tx, jobs::AGENT, jobs::VPN_WRITE_SECRET, json!({ "user_id": uid })).await?;
                    jobs::policy_sync(&mut *tx).await?;
                }
                db::add_log(&mut *tx, uid, "VPN", "OTP enrolled (admin login).").await?;
                sqlx::query(
                    "UPDATE admin_accounts SET failed_logins = 0, locked_until = NULL, last_login_at = now(),
                         must_change_password = false
                     WHERE id = $1 AND NOT disabled",
                )
                .bind(e.admin_id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
            } else {
                0
            }
        }
        None => sqlx::query(
            "UPDATE admin_accounts SET totp_secret_enc = $2, totp_last_step = $3, failed_logins = 0, locked_until = NULL,
                 last_login_at = now(), password_hash = COALESCE($4, password_hash), must_change_password = false
             WHERE id = $1 AND totp_secret_enc IS NULL AND NOT disabled",
        )
        .bind(e.admin_id)
        .bind(&e.secret_enc)
        .bind(step)
        .bind(new_hash.as_deref())
        .execute(&mut *tx)
        .await?
        .rows_affected(),
    };
    if updated == 0 {
        return Err(ApiError::conflict("already_enrolled"));
    }
    let session_token = adm::create(&mut *tx, e.admin_id, ip, &session::user_agent(&headers)).await?;
    tx.commit().await?;
    let pw_note = if new_hash.is_some() { " Password changed." } else { "" };
    audit(&st, &e.username, ip, &format!("Admin TOTP enrolled, login successful.{pw_note}"), false).await;
    Ok(with_cookie(json!({ "success": true }), adm::cookie(&session_token)))
}

// ---------------------------------------------------------------------------------------------
// POST /api/admin/logout, GET /api/admin/me

pub async fn logout(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    me: Option<axum::Extension<Arc<AdminCtx>>>,
) -> ApiResult<Response> {
    if let Some(axum::Extension(me)) = me {
        sqlx::query("DELETE FROM admin_sessions WHERE id_hash = $1").bind(&me.id_hash).execute(&st.pool).await?;
        audit(&st, &me.username, ip, "Admin logout.", false).await;
    }
    Ok(with_cookie(json!({ "success": true }), adm::clear_cookie()))
}

pub async fn me(AnyAdmin(me): AnyAdmin) -> Json<Value> {
    Json(json!({
        "pk": me.id,
        "username": me.username,
        "name": me.name,
        "email": "",
        "is_superuser": me.is_superuser,
        "role": me.role,
        "is_groupadmin": me.scope.as_ref().is_some_and(|s| s.user.is_groupadmin),
        "lab_admin": me.lab_admin,
    }))
}

// ---------------------------------------------------------------------------------------------
// admin accounts

#[derive(Serialize, FromRow)]
pub struct AccountOut {
    /// null: a group admin who has not logged in yet (no admin account row)
    pk: Option<i64>,
    username: String,
    name: String,
    created_at: Option<DateTime<Utc>>,
    created_by: Option<String>,
    last_login_at: Option<DateTime<Utc>>,
    disabled: bool,
    is_superuser: bool,
    mfa_enrolled: bool,
    locked: bool,
    must_change_password: bool,
    ldap_user: Option<String>,
    role: String,
    /// groups the linked user administers (the scope of a group admin)
    groups: Vec<String>,
}

/// Superusers see every admin account, other admins only their own (to change their password).
pub async fn accounts(State(st): State<Shared>, Admin(me): Admin) -> ApiResult<Json<Vec<AccountOut>>> {
    let rows: Vec<AccountOut> = sqlx::query_as(
        "SELECT a.id AS pk, a.username, a.name, a.created_at, a.created_by, a.last_login_at, a.disabled, a.is_superuser,
                CASE WHEN l.user_id IS NOT NULL
                     THEN EXISTS (SELECT 1 FROM vpn v WHERE v.user_id = l.user_id AND v.totp_secret_enc IS NOT NULL)
                     ELSE a.totp_secret_enc IS NOT NULL END AS mfa_enrolled,
                COALESCE(a.locked_until > now(), false) AS locked, a.must_change_password, a.ldap_user, a.role,
                ARRAY(SELECT g.name FROM group_admins ga JOIN linux_groups g ON g.id = ga.group_id
                      WHERE ga.user_id = l.user_id ORDER BY g.name) AS groups
         FROM admin_accounts a LEFT JOIN linux_accounts l ON l.username = a.ldap_user
         WHERE $1 OR a.id = $2
         UNION ALL
         SELECT NULL, l.username, COALESCE(NULLIF(u.name, ''), l.username), NULL, NULL, NULL, false, false,
                EXISTS (SELECT 1 FROM vpn v WHERE v.user_id = u.id AND v.totp_secret_enc IS NOT NULL),
                false, false, l.username, 'group',
                ARRAY(SELECT g.name FROM group_admins ga JOIN linux_groups g ON g.id = ga.group_id
                      WHERE ga.user_id = u.id ORDER BY g.name)
         FROM users u JOIN linux_accounts l ON l.user_id = u.id
         WHERE $1 AND u.is_groupadmin AND u.is_active
           AND NOT EXISTS (SELECT 1 FROM admin_accounts a WHERE a.ldap_user = l.username OR a.username = l.username)
         ORDER BY 2",
    )
    .bind(me.is_superuser)
    .bind(me.id)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct AccountP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    password: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    is_superuser: Option<bool>,
    /// Linux user name whose LDAP password the account uses ("" = own password again); superusers only.
    #[serde(default, deserialize_with = "lenient::opt_string")]
    ldap_user: Option<String>,
}

/// `Some(Some(name))` link, `Some(None)` unlink, `None` unchanged. The user must be an active
/// regular DARI account with a Linux account.
async fn ldap_link(pool: &sqlx::PgPool, v: Option<String>) -> ApiResult<Option<Option<String>>> {
    let Some(v) = v else { return Ok(None) };
    let v = v.trim().to_string();
    if v.is_empty() {
        return Ok(Some(None));
    }
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM linux_accounts l JOIN users u ON u.id = l.user_id
          WHERE l.username = $1 AND u.is_active AND u.kind = 'regular')",
    )
    .bind(&v)
    .fetch_one(pool)
    .await?;
    if !ok || !crate::validate::is_valid_username(&v) {
        return Err(ApiError::bad("invalid_ldap_user"));
    }
    Ok(Some(Some(v)))
}

/// At least one enabled superuser other than `except` (call inside a transaction holding
/// `pg_advisory_xact_lock(4243)`).
async fn other_superuser(conn: &mut sqlx::PgConnection, except: i64) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM admin_accounts WHERE is_superuser AND NOT disabled AND id <> $1)")
        .bind(except)
        .fetch_one(conn)
        .await
}

fn clean_name(name: Option<String>) -> ApiResult<String> {
    let name = crate::validate::single_line(name.unwrap_or_default().trim());
    if name.is_empty() || name.chars().count() > 150 {
        return Err(ApiError::bad("invalid_name"));
    }
    Ok(name)
}

/// Create an admin account (pk absent) or update one. A new account's password is set by the
/// creating admin and must be replaced at the first login (TOTP enrollment). On update, a password
/// can only be set for your own account (others: reset). Superusers create and edit any account
/// and set the role (`is_superuser`; never their own, and one enabled superuser always remains);
/// other admins may only edit their own name / username / password.
pub async fn save_account(State(st): State<Shared>, Admin(me): Admin, Params(p): Params<AccountP>) -> ApiResult<Json<Value>> {
    let own = p.pk == Some(me.id);
    if !me.is_superuser && (!own || p.is_superuser.is_some_and(|v| v != me.is_superuser)) {
        return Err(ApiError::status(StatusCode::FORBIDDEN, "superuser_required"));
    }
    if own && p.is_superuser.is_some_and(|v| v != me.is_superuser) {
        return Err(ApiError::bad("cannot_change_own_role"));
    }
    let name = clean_name(p.name)?;
    let username = p.username.unwrap_or_default().trim().to_string();
    let password = p.password.filter(|pw| !pw.is_empty());
    if p.ldap_user.is_some() && !me.is_superuser {
        return Err(ApiError::status(StatusCode::FORBIDDEN, "superuser_required"));
    }
    let link = ldap_link(&st.pool, p.ldap_user).await?;
    match p.pk {
        None => {
            if !is_valid_admin_username(&username) {
                return Err(ApiError::bad("invalid_username"));
            }
            let linked = link.clone().flatten();
            let hash = match (&linked, password) {
                // linked: the local password is never used; a random one fills the column
                (Some(_), _) => crypto::hash_password(&temp_password())?,
                (None, Some(password)) => {
                    check_password_policy(&password, &username).map_err(ApiError::bad)?;
                    crypto::hash_password(&password)?
                }
                (None, None) => return Err(ApiError::bad("missing_password")),
            };
            let pk: Option<i64> = sqlx::query_scalar(
                "INSERT INTO admin_accounts (username, name, password_hash, must_change_password, is_superuser, created_by, ldap_user)
                 VALUES ($1, $2, $3, $6 IS NULL, $4, $5, $6) ON CONFLICT (username) DO NOTHING RETURNING id",
            )
            .bind(&username)
            .bind(&name)
            .bind(hash)
            .bind(p.is_superuser.unwrap_or(false))
            .bind(&me.username)
            .bind(linked.as_deref())
            .fetch_optional(&st.pool)
            .await?;
            let pk = pk.ok_or_else(|| ApiError::conflict("user_exists"))?;
            Ok(Json(json!({ "success": true, "pk": pk })))
        }
        Some(pk) => {
            let current: Option<(String, Option<String>, String)> =
                sqlx::query_as("SELECT username, ldap_user, role FROM admin_accounts WHERE id = $1")
                    .bind(pk)
                    .fetch_optional(&st.pool)
                    .await?;
            let (current, cur_link, role) = current.ok_or_else(ApiError::not_found)?;
            // a group admin's account is theirs (its user name and link follow the Linux account)
            if role == adm::ROLE_GROUP && (link.is_some() || p.is_superuser == Some(true) || (!username.is_empty() && username != current)) {
                return Err(ApiError::bad("group_account"));
            }
            let linked_after = match &link {
                Some(l) => l.is_some(),
                None => cur_link.is_some(),
            };
            if password.is_some() && linked_after {
                return Err(ApiError::bad("ldap_password"));
            }
            let username = if username.is_empty() { current.clone() } else { username };
            if !is_valid_admin_username(&username) {
                return Err(ApiError::bad("invalid_username"));
            }
            let hash = match password {
                None => None,
                Some(_) if pk != me.id => return Err(ApiError::bad("password_via_reset")),
                Some(pw) => {
                    check_password_policy(&pw, &username).map_err(ApiError::bad)?;
                    Some(crypto::hash_password(&pw)?)
                }
            };
            let mut tx = st.pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(4243)").execute(&mut *tx).await?;
            if p.is_superuser == Some(false) && !own && !other_superuser(&mut tx, pk).await? {
                return Err(ApiError::bad("last_superuser"));
            }
            sqlx::query(
                "UPDATE admin_accounts SET username = $2, name = $3, password_hash = COALESCE($4, password_hash),
                     is_superuser = COALESCE($5, is_superuser),
                     ldap_user = CASE WHEN $6 THEN $7 ELSE ldap_user END,
                     must_change_password = CASE WHEN $6 AND $7 IS NOT NULL THEN false ELSE must_change_password END
                 WHERE id = $1",
            )
            .bind(pk)
            .bind(&username)
            .bind(&name)
            .bind(hash.as_deref())
            .bind(p.is_superuser)
            .bind(link.is_some())
            .bind(link.clone().flatten())
            .execute(&mut *tx)
            .await
            .map_err(|e| match ApiError::from(e) {
                ApiError::Code(s, _) if s == StatusCode::CONFLICT => ApiError::conflict("user_exists"),
                other => other,
            })?;
            if hash.is_some() {
                // other sessions of this account end; the current one stays
                sqlx::query("DELETE FROM admin_sessions WHERE admin_id = $1 AND id_hash <> $2")
                    .bind(pk)
                    .bind(&me.id_hash)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(success())
        }
    }
}

#[derive(Deserialize)]
pub struct DisableP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    disabled: Option<bool>,
}

pub async fn disable_account(State(st): State<Shared>, Superuser(me): Superuser, Params(p): Params<DisableP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("invalid_params"))?;
    let disabled = p.disabled.unwrap_or(true);
    if disabled && pk == me.id {
        return Err(ApiError::bad("cannot_disable_self"));
    }
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(4243)").execute(&mut *tx).await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM admin_accounts WHERE id = $1)")
        .bind(pk)
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        return Err(ApiError::not_found());
    }
    if disabled {
        let others: i64 = sqlx::query_scalar("SELECT count(*) FROM admin_accounts WHERE NOT disabled AND id <> $1")
            .bind(pk)
            .fetch_one(&mut *tx)
            .await?;
        if others == 0 {
            return Err(ApiError::bad("last_admin"));
        }
        if !other_superuser(&mut tx, pk).await? {
            return Err(ApiError::bad("last_superuser"));
        }
        sqlx::query("DELETE FROM admin_sessions WHERE admin_id = $1").bind(pk).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM admin_mfa_enroll WHERE admin_id = $1").bind(pk).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE admin_accounts SET disabled = $2, failed_logins = 0, locked_until = NULL WHERE id = $1")
        .bind(pk)
        .bind(disabled)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(success())
}

#[derive(Deserialize)]
pub struct PkP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
}

/// One-time temporary password (must be replaced at the next login) for a password + TOTP reset.
pub fn temp_password() -> String {
    // 18 random bytes → 24 base64url characters
    crypto::random_token().chars().take(24).collect()
}

pub async fn reset_account(State(st): State<Shared>, Superuser(me): Superuser, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("invalid_params"))?;
    if pk == me.id {
        return Err(ApiError::bad("cannot_reset_self"));
    }
    let temp = temp_password();
    let hash = crypto::hash_password(&temp)?;
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query(
        "UPDATE admin_accounts SET password_hash = $2, must_change_password = true, totp_secret_enc = NULL,
             totp_last_step = NULL, failed_logins = 0, locked_until = NULL, ldap_user = NULL
         WHERE id = $1 AND role = 'admin'",
    )
    .bind(pk)
    .bind(hash)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    sqlx::query("DELETE FROM admin_sessions WHERE admin_id = $1").bind(pk).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM admin_mfa_enroll WHERE admin_id = $1").bind(pk).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "temp_password": temp })))
}

// ---------------------------------------------------------------------------------------------
// GET /api/admin/access-logs (접속기록)

pub const SERVICES: [&str; 6] = ["Portal", "SSO", "VPN", "Admin", "LabAdmin", "Email"];

#[derive(Deserialize)]
pub struct AccessLogP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    from: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    to: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    service: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    q: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    failures: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    format: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    cursor: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    limit: Option<i64>,
}

#[derive(Serialize, FromRow)]
pub struct AccessLogOut {
    #[serde(skip)]
    id: i64,
    created_at: DateTime<Utc>,
    service: String,
    actor: String,
    ip: Option<String>,
    content: String,
    failure: bool,
}

fn kst() -> FixedOffset {
    *crate::seoul_now().offset()
}

/// Start of a day (YYYY-MM-DD) in Korean time; `next` = start of the following day.
pub fn day_start(s: &str, next: bool) -> Result<Option<DateTime<Utc>>, ApiError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let d = NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|_| ApiError::bad("invalid_date"))?;
    let d = if next { d.succ_opt().ok_or_else(|| ApiError::bad("invalid_date"))? } else { d };
    let dt = d.and_hms_opt(0, 0, 0).ok_or_else(|| ApiError::bad("invalid_date"))?;
    Ok(kst().from_local_datetime(&dt).single().map(|t| t.with_timezone(&Utc)))
}

/// `%`/`_` taken literally in ILIKE.
pub fn like_pattern(q: &str) -> String {
    let mut out = String::from("%");
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// One CSV field: always quoted; cells that a spreadsheet would treat as a formula are prefixed.
pub fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", s.replace('"', "\"\""))
}

pub async fn access_logs(
    State(st): State<Shared>,
    AnyAdmin(me): AnyAdmin,
    ClientIp(ip): ClientIp,
    Params(p): Params<AccessLogP>,
) -> ApiResult<Response> {
    // group admins: the logins on the servers their groups own
    let labs: Option<Vec<i64>> = if me.role == adm::ROLE_GROUP {
        Some(
            sqlx::query_scalar(
                "SELECT ga.group_id FROM group_admins ga JOIN linux_accounts l ON l.user_id = ga.user_id WHERE l.username = $1",
            )
            .bind(me.ldap_user.as_deref().unwrap_or_default())
            .fetch_all(&st.pool)
            .await?,
        )
    } else {
        None
    };
    let from = day_start(p.from.as_deref().unwrap_or_default(), false)?;
    let to = day_start(p.to.as_deref().unwrap_or_default(), true)?;
    let service = p.service.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(s) = &service
        && !SERVICES.contains(&s.as_str())
    {
        return Err(ApiError::bad("invalid_service"));
    }
    let q = p.q.map(|q| q.trim().to_string()).filter(|q| !q.is_empty());
    if q.as_ref().is_some_and(|q| q.chars().count() > 100) {
        return Err(ApiError::bad("invalid_query"));
    }
    let q_ip: Option<String> = q.as_deref().and_then(|q| q.parse::<IpAddr>().ok()).map(|ip| ip.to_string());
    let failures = p.failures.as_deref().is_some_and(|f| matches!(f.trim(), "1" | "true" | "on" | "yes"));
    let csv = p.format.as_deref().is_some_and(|f| f.eq_ignore_ascii_case("csv"));
    let limit = if csv { 200_000 } else { p.limit.unwrap_or(100).clamp(1, 500) };
    let rows: Vec<AccessLogOut> = sqlx::query_as(
        "SELECT l.id, l.created_at, l.service, COALESCE(NULLIF(l.actor, ''), u.username, '') AS actor,
                host(l.ip) AS ip, l.content, l.failure
         FROM logs l LEFT JOIN users u ON u.id = l.user_id
         WHERE ($1::timestamptz IS NULL OR l.created_at >= $1)
           AND ($2::timestamptz IS NULL OR l.created_at < $2)
           AND ($3::text IS NULL OR l.service = $3)
           AND ($4::text IS NULL OR l.actor ILIKE $4 OR u.username ILIKE $4 OR l.content ILIKE $4
                OR ($5::inet IS NOT NULL AND l.ip = $5::inet))
           AND (NOT $6 OR l.failure)
           AND ($7::bigint IS NULL OR l.id < $7)
           AND ($9::bigint[] IS NULL OR l.server_id IN (SELECT id FROM servers WHERE lab_group_id = ANY($9)))
         ORDER BY l.id DESC LIMIT $8",
    )
    .bind(from)
    .bind(to)
    .bind(&service)
    .bind(q.as_deref().map(like_pattern))
    .bind(q_ip)
    .bind(failures)
    .bind(if csv { None } else { p.cursor })
    .bind(limit + 1)
    .bind(labs)
    .fetch_all(&st.pool)
    .await?;
    let mut rows = rows;
    let more = rows.len() as i64 > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    if csv {
        let filters = format!(
            "from={} to={} service={} q={} failures={failures}",
            p.from.as_deref().unwrap_or("-"),
            p.to.as_deref().unwrap_or("-"),
            service.as_deref().unwrap_or("-"),
            q.as_deref().unwrap_or("-"),
        );
        let truncated = if more { " (truncated)" } else { "" };
        let line = format!("Access log exported as CSV: {} rows{truncated} ({filters}).", rows.len());
        audit(&st, &me.username, ip, &line, false).await;
        let mut out = String::from("\u{feff}created_at,service,actor,ip,failure,content\r\n");
        for r in &rows {
            let t = r.created_at.with_timezone(&kst()).format("%Y-%m-%d %H:%M:%S%:z").to_string();
            out.push_str(&format!(
                "{},{},{},{},{},{}\r\n",
                csv_field(&t),
                csv_field(&r.service),
                csv_field(&r.actor),
                csv_field(r.ip.as_deref().unwrap_or("")),
                if r.failure { "1" } else { "0" },
                csv_field(&r.content),
            ));
        }
        let name = format!("access-logs-{}.csv", crate::seoul_now().format("%Y%m%d-%H%M%S"));
        return Ok((
            [
                (CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                (CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
            ],
            out,
        )
            .into_response());
    }
    let next = if more { rows.last().map(|r| r.id) } else { None };
    Ok(Json(json!({ "items": rows, "next": next })).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        for ok in ["adm", "admin", "ops-1", "j_park", "a234567890123456789012345678901b"] {
            assert!(is_valid_admin_username(ok), "{ok}");
        }
        for bad in ["", "ab", "Admin", "1adm", "_adm", "adm in", "a2345678901234567890123456789012x", "adm*", "ädm"] {
            assert!(!is_valid_admin_username(bad), "{bad}");
        }
    }

    #[test]
    fn dates_and_csv() {
        assert_eq!(day_start("", false).unwrap(), None);
        assert_eq!(day_start("2026-12-13", false).unwrap().unwrap().to_rfc3339(), "2026-12-12T15:00:00+00:00");
        assert_eq!(day_start("2026-12-13", true).unwrap().unwrap().to_rfc3339(), "2026-12-13T15:00:00+00:00");
        assert!(day_start("2026-13-01", false).is_err());
        assert!(day_start("13/12/2026", false).is_err());
        assert_eq!(like_pattern("a%b_c\\"), "%a\\%b\\_c\\\\%");
        assert_eq!(csv_field("x\"y"), "\"x\"\"y\"");
        assert_eq!(csv_field("=cmd()"), "\"'=cmd()\"");
        assert_eq!(csv_field("-1"), "\"'-1\"");
        assert_eq!(csv_field("normal, text"), "\"normal, text\"");
    }

    #[test]
    fn temp_passwords() {
        let t = temp_password();
        assert_eq!(t.chars().count(), 24);
        assert!(check_password_policy(&t, "someone").is_ok());
        assert_ne!(t, temp_password());
    }
}
