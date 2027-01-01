//! init / login / logout / register / verify-email / forgot / reset / password / me / mfa

use axum::Json;
use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Days, NaiveDate, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};

use super::common::{self, Account, UserFilter};
use crate::crypto;
use crate::db;
use crate::error::{ApiError, ApiResult, success};
use crate::identity::{Identity, Lookup};
use crate::jobs;
use crate::ldap::LdapUser;
use crate::mail;
use crate::state::Shared;
use crate::totp;
use crate::validate::{
    check_password_policy, is_valid_email, is_valid_groupname, is_valid_shell, is_valid_username,
};
use crate::web::params::{Params, lenient};
use crate::web::ratelimit::Limits;
use crate::web::session::{self, Authed, ClientIp, MaybeSession, PreMfa};

const STA_USER: &str = "사용자";

fn weak(e: &'static str) -> ApiError {
    ApiError::bad(e)
}

// ---------------------------------------------------------------------------------------------
// tokens (single use)

pub async fn create_token(conn: &mut PgConnection, user_id: i64, purpose: &str, hours: i64) -> sqlx::Result<String> {
    // Invalidate older unused tokens of the same purpose.
    sqlx::query("UPDATE user_tokens SET used_at = now() WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL")
        .bind(user_id)
        .bind(purpose)
        .execute(&mut *conn)
        .await?;
    let token = crypto::random_token();
    sqlx::query(
        "INSERT INTO user_tokens (id_hash, user_id, purpose, expires_at) VALUES ($1, $2, $3, now() + make_interval(hours => $4))",
    )
    .bind(crypto::token_hash(&token))
    .bind(user_id)
    .bind(purpose)
    .bind(hours as i32)
    .execute(&mut *conn)
    .await?;
    Ok(token)
}

async fn consume_token(conn: &mut PgConnection, token: &str, purpose: &str) -> sqlx::Result<Option<i64>> {
    if token.is_empty() || token.len() > 128 {
        return Ok(None);
    }
    sqlx::query_scalar(
        "UPDATE user_tokens SET used_at = now()
         WHERE id_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now() RETURNING user_id",
    )
    .bind(crypto::token_hash(token))
    .bind(purpose)
    .fetch_optional(conn)
    .await
}

/// The user of an unused token, without using it.
async fn peek_token(conn: &mut PgConnection, token: &str, purpose: &str) -> sqlx::Result<Option<i64>> {
    if token.is_empty() || token.len() > 128 {
        return Ok(None);
    }
    sqlx::query_scalar("SELECT user_id FROM user_tokens WHERE id_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now()")
        .bind(crypto::token_hash(token))
        .bind(purpose)
        .fetch_optional(conn)
        .await
}

// ---------------------------------------------------------------------------------------------
// /api/otp-setup: the OTP set up through an email link (after the email verification, accounts
// without an OTP, a lost phone). The new OTP replaces the old one once a code of it is entered.

const OTP_SETUP: &str = "otp_setup";

#[derive(Deserialize)]
pub struct OtpRequestP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
}

/// Mail an OTP setup link to the account's address. Always answers success (no account enumeration).
pub async fn otp_setup_request(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Params(p): Params<OtpRequestP>,
) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.forgot_ip, &ip)?;
    let username = p.username.unwrap_or_default().trim().to_string();
    if username.is_empty() || username.len() > 150 {
        return Ok(success());
    }
    if Limits::check(&st.limits.forgot_account, &format!("otp:{}", username.to_lowercase())).is_err() {
        return Ok(success());
    }
    let row: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, email FROM users WHERE username = $1 AND email <> '' AND (email_verified OR kind = 'guest')",
    )
    .bind(&username)
    .fetch_optional(&st.pool)
    .await?;
    if let Some((user_id, to)) = row {
        let mut tx = st.pool.begin().await?;
        let token = create_token(&mut tx, user_id, OTP_SETUP, 1).await?;
        let (subject, body) = mail::otp_setup_mail(&st.cfg.public_url, &token, &common::lang(&headers));
        mail::enqueue(&mut *tx, &st.keys, &to, &subject, &body).await?;
        db::add_log_ip(&mut *tx, user_id, "Portal", "OTP setup link sent.", Some(ip)).await?;
        tx.commit().await?;
    }
    Ok(success())
}

#[derive(Deserialize)]
pub struct OtpKeyP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    key: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    code: Option<String>,
}

/// A new (pending) OTP secret for the link's account, as a QR code.
pub async fn otp_setup_qr(State(st): State<Shared>, ClientIp(ip): ClientIp, Params(p): Params<OtpKeyP>) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.token_ip, &ip)?;
    let mut tx = st.pool.begin().await?;
    let Some(user_id) = peek_token(&mut tx, p.key.as_deref().unwrap_or_default().trim(), OTP_SETUP).await? else {
        return Err(ApiError::bad("invalid_token"));
    };
    let secret = totp::generate_secret();
    let enc = crypto::seal(&st.keys.secretbox, super::vpn::AAD_TOTP, secret.as_bytes())?;
    sqlx::query(
        "INSERT INTO otp_pending (user_id, secret_enc) VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, created_at = now()",
    )
    .bind(user_id)
    .bind(enc)
    .execute(&mut *tx)
    .await?;
    let username: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1").bind(user_id).fetch_one(&mut *tx).await?;
    let name = common::vpn_name(&mut *tx, user_id).await?;
    let account = name.as_deref().unwrap_or(&username);
    let names = totp::OtpNames::load(&mut *tx).await?;
    let qr = totp::qr_svg_data_url(&totp::otpauth_uri(&names, account, &secret))?;
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "qr": qr })))
}

/// A code of the pending secret: it becomes the account's OTP (VPN included); the link is used up.
pub async fn otp_setup_confirm(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    Params(p): Params<OtpKeyP>,
) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.token_ip, &ip)?;
    let key = p.key.as_deref().unwrap_or_default().trim().to_string();
    let mut tx = st.pool.begin().await?;
    let Some(user_id) = peek_token(&mut tx, &key, OTP_SETUP).await? else {
        return Err(ApiError::bad("invalid_token"));
    };
    Limits::check(&st.limits.mfa_user, &user_id)?;
    let enc: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT secret_enc FROM otp_pending WHERE user_id = $1").bind(user_id).fetch_optional(&mut *tx).await?;
    let Some(enc) = enc else { return Err(ApiError::bad("invalid_token")) };
    let secret = String::from_utf8(crypto::open(&st.keys.secretbox, super::vpn::AAD_TOTP, &enc)?)
        .map_err(|_| ApiError::internal(anyhow::anyhow!("bad totp secret")))?;
    let code: String = p.code.unwrap_or_default().split_whitespace().collect();
    let now = u64::try_from(Utc::now().timestamp()).unwrap_or_default();
    let Some(step) = totp::verify(&secret, &code, now) else {
        return Err(ApiError::status(StatusCode::UNAUTHORIZED, "invalid_code"));
    };
    sqlx::query(
        "INSERT INTO vpn (user_id, totp_secret_enc, totp_last_step, totp_confirmed_at) VALUES ($1, $2, $3, now())
         ON CONFLICT (user_id) DO UPDATE SET totp_secret_enc = EXCLUDED.totp_secret_enc,
             totp_last_step = EXCLUDED.totp_last_step, totp_confirmed_at = now()",
    )
    .bind(user_id)
    .bind(&enc)
    .bind(i64::try_from(step).unwrap_or(i64::MAX))
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM otp_pending WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?;
    consume_token(&mut tx, &key, OTP_SETUP).await?;
    if common::vpn_name(&mut *tx, user_id).await?.is_some() {
        jobs::enqueue(&mut *tx, jobs::AGENT, jobs::VPN_WRITE_SECRET, json!({ "user_id": user_id })).await?;
        jobs::policy_sync(&mut *tx).await?;
    }
    let is_guest: bool = sqlx::query_scalar("SELECT kind = 'guest' FROM users WHERE id = $1").bind(user_id).fetch_one(&mut *tx).await?;
    if is_guest {
        if let Err(e) = common::sync_guest_ldap(&mut tx, &st.ldap, user_id, None).await {
            tracing::warn!("cannot sync LDAP entry of guest {user_id}: {e:?}");
        }
    }
    db::add_log_ip(&mut *tx, user_id, "Portal", "OTP set up (email link).", Some(ip)).await?;
    tx.commit().await?;
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// LDAP account creation shared by init / register

/// Create (or repair) the LDAP entry with this password; `locked` = pending approval.
async fn ldap_create_user(st: &Shared, user: &LdapUser, password: &str, locked: bool) -> ApiResult<()> {
    let hash = crypto::ldap_password_hash(password)?;
    let created = st.ldap.upsert_user(user, Some(&hash), locked).await?;
    if !created {
        st.ldap.set_password_hash(&user.username, &hash).await?;
        if locked {
            st.ldap.lock(&user.username).await?;
        } else {
            st.ldap.unlock(&user.username).await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// /api/init

#[derive(Deserialize)]
pub struct InitP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    sitename: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    sitename_en: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    logo: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    favicon: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    gid: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    shell: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    allowed_email_domains: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    otp_issuer: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    otp_host: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    theme_primary: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    theme_secondary: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    bar: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    password: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    init_token: Option<String>,
}

/// `GET /api/init`, admin listener only: whether the first admin account still has to be created
/// (`needs_admin`) and whether the system settings exist (`configured`). An installation upgraded
/// from v1/v2 has settings but no admin account yet: the setup page then asks for the admin account
/// only. Reveals nothing beyond what `POST /api/init` answers (`already_initialized`).
pub async fn init_status(State(st): State<Shared>) -> ApiResult<Json<Value>> {
    let needs_admin = db::admin_count(&st.pool).await? == 0;
    let configured = db::get_setting(&st.pool, "sitename").await?.is_some_and(|v| !v.is_empty());
    Ok(Json(json!({ "needs_admin": needs_admin, "configured": configured })))
}

/// First-run setup, admin listener only (INIT_TOKEN): creates the first **admin account** (not a
/// portal user) and, on a fresh installation, the system settings + default Linux group.
/// On an installation that already has settings (e.g. upgraded from v1/v2), the settings fields
/// are ignored and only the admin account is created.
pub async fn init(State(st): State<Shared>, ClientIp(ip): ClientIp, Params(p): Params<InitP>) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.admin_login_ip, &ip)?;
    if db::admin_count(&st.pool).await? > 0 {
        return Err(ApiError::bad("already_initialized"));
    }
    if !st.init_token_matches(p.init_token.as_deref().unwrap_or_default().trim()) {
        tracing::warn!(service = "Admin", %ip, "init refused: invalid INIT_TOKEN");
        db::admin_log(&st.pool, "-", Some(ip), "Initial setup refused (invalid INIT_TOKEN).", true).await?;
        return Err(ApiError::status(StatusCode::FORBIDDEN, "invalid_init_token"));
    }
    let s = |o: &Option<String>| o.as_deref().unwrap_or_default().trim().to_string();
    let (username, name) = (s(&p.username), crate::validate::single_line(&s(&p.name)));
    let password = p.password.clone().unwrap_or_default();
    if username.is_empty() || password.is_empty() || name.is_empty() {
        return Err(ApiError::bad("missing_fields"));
    }
    if !super::admin::is_valid_admin_username(&username) {
        return Err(ApiError::bad("invalid_username"));
    }
    if name.chars().count() > 150 {
        return Err(ApiError::bad("invalid_name"));
    }
    check_password_policy(&password, &username).map_err(weak)?;

    let configured = db::get_setting(&st.pool, "sitename").await?.is_some_and(|v| !v.is_empty());
    let mut settings = None;
    if !configured {
        let (sitename, gid_name, shell) = (s(&p.sitename), s(&p.gid), s(&p.shell));
        if sitename.is_empty() || gid_name.is_empty() || shell.is_empty() {
            return Err(ApiError::bad("missing_settings"));
        }
        if !is_valid_groupname(&gid_name) {
            return Err(ApiError::bad("invalid_group"));
        }
        if !is_valid_shell(&shell) {
            return Err(ApiError::bad("invalid_shell"));
        }
        let logo = s(&p.logo);
        if !common::is_valid_logo(&logo) || (!logo.is_empty() && !crate::icons::convertible(logo.clone()).await) {
            return Err(ApiError::bad("invalid_logo"));
        }
        let favicon = s(&p.favicon);
        if !common::is_valid_favicon(&favicon)
            || (!favicon.is_empty() && !crate::icons::convertible(favicon.clone()).await)
        {
            return Err(ApiError::bad("invalid_favicon"));
        }
        let issuer = s(&p.otp_issuer);
        if !issuer.is_empty() && !crate::totp::is_valid_issuer(&issuer) {
            return Err(ApiError::bad("invalid_otp_issuer"));
        }
        if !crate::totp::is_valid_host(&s(&p.otp_host)) {
            return Err(ApiError::bad("invalid_otp_host"));
        }
        for c in [&p.theme_primary, &p.theme_secondary] {
            let c = s(c);
            if !c.is_empty() && !crate::validate::is_valid_color(&c.to_ascii_lowercase()) {
                return Err(ApiError::bad("invalid_color"));
            }
        }
        let bar = s(&p.bar);
        if !bar.is_empty() && super::settings::parse_bar(&bar).is_none() {
            return Err(ApiError::bad("invalid_bar"));
        }
        settings = Some((sitename, gid_name, shell, logo));
        st.ldap.ensure_base().await?;
    }
    let hash = crypto::hash_password(&password)?;

    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(4242)").execute(&mut *tx).await?;
    if db::admin_count(&mut *tx).await? > 0 {
        return Err(ApiError::bad("already_initialized"));
    }
    if let Some((sitename, gid_name, shell, logo)) = &settings {
        for (k, v) in [
            ("sitename", sitename.as_str()),
            ("sitename_en", s(&p.sitename_en).as_str()),
            ("gid", gid_name.as_str()),
            ("shell", shell.as_str()),
            ("logo", logo.as_str()),
            ("favicon", s(&p.favicon).as_str()),
            ("allowed_email_domains", s(&p.allowed_email_domains).as_str()),
            ("otp_issuer", s(&p.otp_issuer).as_str()),
            ("otp_host", s(&p.otp_host).to_ascii_lowercase().as_str()),
            ("theme_primary", s(&p.theme_primary).to_ascii_lowercase().as_str()),
            ("theme_secondary", s(&p.theme_secondary).to_ascii_lowercase().as_str()),
            ("bar", super::settings::parse_bar(&s(&p.bar)).map(|b| super::settings::bar_string(&b)).unwrap_or_default().as_str()),
        ] {
            db::set_setting(&mut *tx, k, v).await?;
        }
        let group: Option<(i64, i32)> = sqlx::query_as("SELECT id, gid FROM linux_groups WHERE name = $1")
            .bind(gid_name)
            .fetch_optional(&mut *tx)
            .await?;
        let (group_id, gid) = match group {
            Some(g) => g,
            None => {
                let gid: i32 =
                    sqlx::query_scalar("SELECT GREATEST(COALESCE(max(gid), 69999) + 1, 70000) FROM linux_groups")
                        .fetch_one(&mut *tx)
                        .await?;
                sqlx::query_as("INSERT INTO linux_groups (name, gid) VALUES ($1, $2) RETURNING id, gid")
                    .bind(gid_name)
                    .bind(gid)
                    .fetch_one(&mut *tx)
                    .await?
            }
        };
        jobs::regen_acl(&mut *tx).await?;
        let members: Vec<String> =
            sqlx::query_scalar("SELECT username FROM linux_group_members WHERE group_id = $1 ORDER BY username")
                .bind(group_id)
                .fetch_all(&mut *tx)
                .await?;
        st.ldap.upsert_group(gid_name, gid, &members).await?;
    }
    sqlx::query("INSERT INTO admin_accounts (username, name, password_hash, is_superuser, created_by) VALUES ($1, $2, $3, true, 'init')")
        .bind(&username)
        .bind(&name)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    db::admin_log(&mut *tx, &username, Some(ip), "Initial setup: first admin account created.", false).await?;
    tx.commit().await?;
    st.clear_init_token();
    crate::icons::invalidate(&st);
    tracing::warn!(service = "Admin", %ip, "system initialized, admin account {username} created");
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// /api/login, /api/logout

#[derive(Deserialize)]
pub struct LoginP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    id: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    pw: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    agree: Option<bool>,
    /// the OTP, checked together with the password (accounts without an OTP: empty)
    #[serde(default, deserialize_with = "lenient::opt_string")]
    code: Option<String>,
}

#[derive(FromRow)]
struct LoginUser {
    id: i64,
    kind: String,
    is_active: bool,
    is_staff: bool,
    email_verified: bool,
    password_hash: Option<String>,
    date_expire: Option<NaiveDate>,
    date_removal: Option<NaiveDate>,
    linux_username: Option<String>,
    provisioned_at: Option<DateTime<Utc>>,
}

fn invalid_credentials() -> ApiError {
    ApiError::status(StatusCode::UNAUTHORIZED, "invalid_credentials")
}

pub async fn login(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    MaybeSession(old): MaybeSession,
    headers: HeaderMap,
    Params(p): Params<LoginP>,
) -> ApiResult<Response> {
    Limits::check(&st.limits.login_ip, &ip)?;
    if !p.agree.unwrap_or(false) {
        return Err(ApiError::bad("agree_required"));
    }
    let username = p.id.unwrap_or_default().trim().to_string();
    let password = p.pw.unwrap_or_default();
    if username.is_empty() || username.len() > 150 || password.is_empty() {
        return Err(invalid_credentials());
    }
    Limits::check(&st.limits.login_user, &username.to_lowercase())?;

    let user: Option<LoginUser> = sqlx::query_as(
        "SELECT u.id, u.kind, u.is_active, u.is_staff, u.email_verified, u.password_hash, u.date_expire, u.date_removal,
                l.username AS linux_username, l.provisioned_at
         FROM users u LEFT JOIN linux_accounts l ON l.user_id = u.id WHERE u.username = $1",
    )
    .bind(&username)
    .fetch_optional(&st.pool)
    .await?;
    let Some(u) = user else {
        crypto::dummy_verify(&password);
        tracing::warn!("portal login failed for unknown user");
        return Err(invalid_credentials());
    };

    let ok = if u.kind == "guest" {
        let stored = u.password_hash.clone().unwrap_or_default();
        let (ok, rehash) = crypto::verify_password_hash(&password, &stored);
        if ok && rehash {
            let h = crypto::hash_password(&password)?;
            sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1").bind(u.id).bind(h).execute(&st.pool).await?;
        }
        if stored.is_empty() {
            crypto::dummy_verify(&password);
        }
        ok
    } else {
        match &u.linux_username {
            None => {
                crypto::dummy_verify(&password);
                false
            }
            Some(linux) if u.is_active => {
                let ok = st.ldap.check_password(linux, &password).await?;
                if ok {
                    upgrade_ldap_hash(&st, linux, &password).await;
                }
                ok
            }
            // Locked (pending / deactivated): verify the stored hash locally to report the state.
            Some(linux) => match st.ldap.get_password_hash(linux).await? {
                Some(h) => crypto::verify_ldap_hash(&password, &h),
                None => false,
            },
        }
    };
    if !ok {
        db::add_log_ip(&st.pool, u.id, "Portal", "Login failed.", Some(ip)).await?;
        tracing::warn!("portal user {username} failed to login (invalid credentials)");
        return Err(invalid_credentials());
    }
    // The password and the OTP are checked together: a wrong or missing OTP answers as a wrong
    // password, and nothing about the account is told before both pass. An account without an OTP
    // sets one up through an email link (/otp-setup).
    Limits::check(&st.limits.mfa_user, &u.id)?;
    let code: String = p.code.unwrap_or_default().split_whitespace().collect();
    if check_totp(&st, u.id, &code).await? != Some(true) {
        db::add_log_ip(&st.pool, u.id, "Portal", "Login failed (OTP).", Some(ip)).await?;
        tracing::warn!("portal user {username} failed to login (invalid or no OTP)");
        return Err(invalid_credentials());
    }
    if !u.is_active {
        db::add_log_ip(&st.pool, u.id, "Portal", "Login failed (account not active).", Some(ip)).await?;
        if u.date_expire.is_none() && u.date_removal.is_none() {
            return Err(ApiError::status(StatusCode::FORBIDDEN, "pending_approval"));
        }
        return Err(ApiError::status(StatusCode::FORBIDDEN, "account_deactivated"));
    }
    if u.kind != "guest" && !u.email_verified {
        return Err(ApiError::status(StatusCode::FORBIDDEN, "email_not_verified"));
    }

    let mut tx = st.pool.begin().await?;
    // Always a fresh session (new created_at = OIDC auth_time); drop the one the browser had.
    if let Some(old) = old {
        sqlx::query("DELETE FROM sessions WHERE id_hash = $1").bind(&old.id_hash).execute(&mut *tx).await?;
    }
    let token = session::create(&mut *tx, u.id, ip, &session::user_agent(&headers)).await?;
    sqlx::query("UPDATE sessions SET mfa_at = now() WHERE id_hash = $1")
        .bind(crypto::token_hash(&token))
        .execute(&mut *tx)
        .await?;
    if u.is_staff {
        sqlx::query("UPDATE users SET last_login = now() WHERE id = $1").bind(u.id).execute(&mut *tx).await?;
    } else {
        // non-staff accounts expire 6 months after the last login
        let expire = common::today().checked_add_days(Days::new(180));
        sqlx::query("UPDATE users SET last_login = now(), date_expire = $2 WHERE id = $1")
            .bind(u.id)
            .bind(expire)
            .execute(&mut *tx)
            .await?;
    }
    if u.linux_username.is_some() && u.provisioned_at.is_none() {
        crate::nodeops::enqueue_home(&mut tx, crate::nodeops::HomeOp::Provision { user_id: u.id }).await?;
    }
    if u.kind == "guest" {
        // Mirror the (possibly just re-hashed) password into ou=guests for VPN binds; creates the entry
        // for guests imported with a legacy hash. Best effort: the portal login does not need LDAP.
        if let Err(e) = common::sync_guest_ldap(&mut tx, &st.ldap, u.id, None).await {
            tracing::warn!("cannot sync LDAP entry of guest {username}: {e:?}");
        }
    }
    db::add_log_ip(&mut *tx, u.id, "Portal", "Login successful.", Some(ip)).await?;
    tx.commit().await?;
    tracing::info!("portal user {username} logged in");

    let mut resp = Json(json!({ "success": true })).into_response();
    resp.headers_mut().append(SET_COOKIE, session::cookie(&token, st.cfg.cookie_secure));
    Ok(resp)
}

/// Re-hash `{SSHA}` (or any non-argon2) LDAP passwords after a successful bind. Best effort.
async fn upgrade_ldap_hash(st: &Shared, linux: &str, password: &str) {
    match st.ldap.get_password_hash(linux).await {
        Ok(Some(h)) if h.starts_with("{ARGON2}") => {}
        Ok(Some(_)) => match crypto::ldap_password_hash(password) {
            Ok(new) => {
                if let Err(e) = st.ldap.set_password_hash(linux, &new).await {
                    tracing::warn!("cannot upgrade LDAP hash of {linux}: {e}");
                } else {
                    tracing::info!("upgraded LDAP password hash of {linux} to argon2");
                }
            }
            Err(e) => tracing::warn!("argon2 failed: {e}"),
        },
        Ok(None) => {}
        Err(e) => tracing::warn!("cannot read LDAP hash of {linux}: {e}"),
    }
}

pub async fn logout(State(st): State<Shared>, MaybeSession(s): MaybeSession) -> ApiResult<Response> {
    if let Some(s) = s {
        sqlx::query("DELETE FROM sessions WHERE id_hash = $1").bind(&s.id_hash).execute(&st.pool).await?;
    }
    let mut resp = Json(json!({ "success": true })).into_response();
    resp.headers_mut().append(SET_COOKIE, session::clear_cookie(st.cfg.cookie_secure));
    Ok(resp)
}

// ---------------------------------------------------------------------------------------------
// /api/register, /api/verify-email

#[derive(Deserialize)]
pub struct RegisterP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    password: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    email: Option<String>,
    /// `/api/register/lookup` result (required when an identity plugin is configured)
    #[serde(default, deserialize_with = "lenient::opt_string")]
    lookup_token: Option<String>,
}

pub fn email_domain_allowed(allowed: &str, email: &str) -> bool {
    let domains: Vec<String> =
        allowed.split(',').map(|d| d.trim().to_lowercase()).filter(|d| !d.is_empty()).collect();
    if domains.is_empty() {
        return true;
    }
    let domain = email.rsplit('@').next().unwrap_or_default().to_lowercase();
    domains.contains(&domain)
}

pub async fn register(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Params(p): Params<RegisterP>,
) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.register_ip, &ip)?;
    if !super::settings::registration_open(&st.pool).await? {
        return Err(ApiError::status(StatusCode::FORBIDDEN, "registration_closed"));
    }
    let username = p.username.unwrap_or_default().trim().to_string();
    let password = p.password.unwrap_or_default();
    let mut name = p.name.unwrap_or_default().trim().to_string();
    let email = p.email.unwrap_or_default().trim().to_string();
    let lookup_token = p.lookup_token.unwrap_or_default().trim().to_string();
    if st.identity.is_some() {
        // the name comes from the institution
        if lookup_token.is_empty() || lookup_token.len() > 128 {
            return Err(ApiError::bad("lookup_expired"));
        }
    } else if name.is_empty() {
        return Err(ApiError::bad("missing_fields"));
    }
    if username.is_empty() || password.is_empty() || email.is_empty() {
        return Err(ApiError::bad("missing_fields"));
    }
    if db::get_setting(&st.pool, "gid").await?.is_none_or(|g| g.is_empty()) {
        return Err(ApiError::bad("not_initialized"));
    }
    if username.starts_with("guest") || !is_valid_username(&username) {
        return Err(ApiError::bad("invalid_username"));
    }
    if name.chars().count() > 150 {
        return Err(ApiError::bad("invalid_name"));
    }
    if !is_valid_email(&email) {
        return Err(ApiError::bad("invalid_email"));
    }
    let allowed = db::get_setting(&st.pool, "allowed_email_domains").await?.unwrap_or_default();
    if !email_domain_allowed(&allowed, &email) {
        return Err(ApiError::bad("email_domain_not_allowed"));
    }
    check_password_policy(&password, &username).map_err(weak)?;

    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(4242)").execute(&mut *tx).await?;
    // the lookup is consumed only if the whole registration commits
    let identity: Option<Identity> = if st.identity.is_some() {
        let row: Option<Identity> = sqlx::query_as(
            "DELETE FROM identity_lookups WHERE token_hash = $1 AND created_at > now() - interval '30 minutes'
             RETURNING ext_id AS id, name, department, position, status, active",
        )
        .bind(crypto::token_hash(&lookup_token))
        .fetch_optional(&mut *tx)
        .await?;
        let Some(i) = row else {
            return Err(ApiError::bad("lookup_expired"));
        };
        let registered: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM user_affiliations WHERE ext_id = $1)")
            .bind(&i.id)
            .fetch_one(&mut *tx)
            .await?;
        if registered {
            return Err(ApiError::conflict("affiliation_registered"));
        }
        name = i.name.clone();
        Some(i)
    } else {
        None
    };
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE username = $1) OR EXISTS (SELECT 1 FROM linux_accounts WHERE username = $1)",
    )
    .bind(&username)
    .fetch_one(&mut *tx)
    .await?;
    if taken {
        return Err(ApiError::conflict("user_exists"));
    }
    let email_taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE lower(email) = lower($1))")
        .bind(&email)
        .fetch_one(&mut *tx)
        .await?;
    if email_taken {
        return Err(ApiError::conflict("email_in_use"));
    }
    let gid_name = db::get_setting(&mut *tx, "gid").await?.unwrap_or_default();
    let group: Option<(i64, i32)> = sqlx::query_as("SELECT id, gid FROM linux_groups WHERE name = $1")
        .bind(&gid_name)
        .fetch_optional(&mut *tx)
        .await?;
    let Some((group_id, gid)) = group else {
        tracing::error!("default group {gid_name:?} does not exist");
        return Err(ApiError::bad("not_initialized"));
    };
    let shell = db::get_setting(&mut *tx, "shell").await?.unwrap_or_else(|| "/bin/bash".into());
    let shell = if is_valid_shell(&shell) { shell } else { "/bin/bash".to_string() };

    let user_id: i64 = sqlx::query_scalar(
        "INSERT INTO users (username, email, name, sta, kind, is_active) VALUES ($1, $2, $3, $4, 'regular', false) RETURNING id",
    )
    .bind(&username)
    .bind(&email)
    .bind(&name)
    .bind(STA_USER)
    .fetch_one(&mut *tx)
    .await?;
    let uid = db::next_uid(&mut *tx).await?;
    sqlx::query("INSERT INTO linux_accounts (user_id, username, uid, group_id, shell) VALUES ($1, $2, $3, $4, $5)")
        .bind(user_id)
        .bind(&username)
        .bind(uid)
        .bind(group_id)
        .bind(&shell)
        .execute(&mut *tx)
        .await?;
    if let Some(i) = &identity {
        sqlx::query(
            "INSERT INTO user_affiliations (user_id, ext_id, department, position, status, active)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(user_id)
        .bind(&i.id)
        .bind(&i.department)
        .bind(&i.position)
        .bind(&i.status)
        .bind(i.active)
        .execute(&mut *tx)
        .await?;
    }
    let token = create_token(&mut tx, user_id, "verify_email", 48).await?;
    let (subject, body) = mail::verification_mail(&st.cfg.public_url, &token, &common::lang(&headers));
    mail::enqueue(&mut *tx, &st.keys, &email, &subject, &body).await?;
    // LDAP entry exists from the start (password lives only in LDAP) but stays locked until approval.
    let home_base = crate::topology::home_mount(&mut tx).await?;
    ldap_create_user(&st, &LdapUser { username: username.clone(), uid, gid, shell, home_base }, &password, true).await?;
    if let Err(e) = tx.commit().await {
        let _ = st.ldap.delete_user(&username).await;
        return Err(e.into());
    }
    tracing::info!("new user {username} registered (pending approval)");
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// /api/register/lookup: identity plugin (student / staff number + the institution's password)

#[derive(Deserialize)]
pub struct LookupP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    id: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    password: Option<String>,
}

/// Asks the identity plugin who `id` is. The result waits 30 minutes for `/api/register`
/// (`lookup_token`); the institution's password is passed on and never stored.
pub async fn register_lookup(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    Params(p): Params<LookupP>,
) -> ApiResult<Json<Value>> {
    let Some(plugin) = st.identity.as_ref() else {
        return Err(ApiError::not_found());
    };
    Limits::check(&st.limits.lookup_ip, &ip)?;
    if !super::settings::registration_open(&st.pool).await? {
        return Err(ApiError::status(StatusCode::FORBIDDEN, "registration_closed"));
    }
    let id = p.id.unwrap_or_default().trim().to_string();
    let password = p.password.unwrap_or_default();
    if id.is_empty() || password.is_empty() {
        return Err(ApiError::bad("missing_fields"));
    }
    if id.chars().count() > 64 || id.chars().any(char::is_control) || password.len() > 1024 {
        return Err(ApiError::bad("identity_rejected"));
    }
    Limits::check(&st.limits.lookup_id, &id.to_lowercase())?;
    if db::get_setting(&st.pool, "gid").await?.is_none_or(|g| g.is_empty()) {
        return Err(ApiError::bad("not_initialized"));
    }
    let found: Identity = match plugin.lookup(&id, &password).await {
        Ok(Lookup::Found(i)) => i,
        Ok(Lookup::Rejected) => return Err(ApiError::bad("identity_rejected")),
        Err(e) => {
            tracing::warn!("identity plugin: {e:#}");
            return Err(ApiError::status(StatusCode::BAD_GATEWAY, "identity_unavailable"));
        }
    };
    if !found.active {
        return Err(ApiError::bad("not_enrolled"));
    }
    let registered: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM user_affiliations WHERE ext_id = $1)")
        .bind(&found.id)
        .fetch_one(&st.pool)
        .await?;
    if registered {
        return Err(ApiError::conflict("affiliation_registered"));
    }
    let token = crypto::random_token();
    let mut tx = st.pool.begin().await?;
    sqlx::query("DELETE FROM identity_lookups WHERE created_at < now() - interval '30 minutes'").execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO identity_lookups (token_hash, ext_id, name, department, position, status, active)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(crypto::token_hash(&token))
    .bind(&found.id)
    .bind(&found.name)
    .bind(&found.department)
    .bind(&found.position)
    .bind(&found.status)
    .bind(found.active)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "token": token, "identity": found })))
}

#[derive(Deserialize)]
pub struct KeyP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    key: Option<String>,
}

pub async fn verify_email(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Params(p): Params<KeyP>,
) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.token_ip, &ip)?;
    let mut tx = st.pool.begin().await?;
    let Some(user_id) = consume_token(&mut tx, p.key.as_deref().unwrap_or_default().trim(), "verify_email").await? else {
        return Err(ApiError::bad("invalid_token"));
    };
    let (username, name, email, is_staff): (String, String, String, bool) = sqlx::query_as(
        "UPDATE users SET email_verified = true WHERE id = $1 RETURNING username, name, email, is_staff",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    if !is_staff {
        let lang = common::lang(&headers);
        let admins: Vec<String> = sqlx::query_scalar(
            "SELECT email FROM users WHERE is_staff AND is_active AND email <> '' ORDER BY id",
        )
        .fetch_all(&mut *tx)
        .await?;
        let aff: Option<mail::Affiliation> = sqlx::query_as(
            "SELECT ext_id, department, position, status, active FROM user_affiliations WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (subject, body) = mail::approval_mail(&st.cfg.public_url, &username, &name, &email, aff.as_ref(), &lang);
        for a in admins {
            mail::enqueue(&mut *tx, &st.keys, &a, &subject, &body).await?;
        }
    }
    // the OTP is set up right after the email verification (accounts with one keep it)
    let has_otp: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM vpn WHERE user_id = $1 AND totp_secret_enc IS NOT NULL)")
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
    let otp_key = if has_otp { None } else { Some(create_token(&mut tx, user_id, OTP_SETUP, 1).await?) };
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "otp_key": otp_key })))
}

// ---------------------------------------------------------------------------------------------
// /api/forgot-password, /api/reset-password

#[derive(Deserialize)]
pub struct ForgotP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    email: Option<String>,
}

pub async fn forgot_password(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Params(p): Params<ForgotP>,
) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.forgot_ip, &ip)?;
    let username = p.username.unwrap_or_default().trim().to_string();
    let email = p.email.unwrap_or_default().trim().to_string();
    if username.is_empty() || email.is_empty() || username.len() > 150 {
        return Ok(success());
    }
    // Per-account limit: silently drop (no account enumeration).
    if Limits::check(&st.limits.forgot_account, &username.to_lowercase()).is_err() {
        return Ok(success());
    }
    let row: Option<(i64, String)> = sqlx::query_as(
        "SELECT u.id, u.email FROM users u JOIN linux_accounts l ON l.user_id = u.id
         WHERE u.username = $1 AND u.is_active AND u.kind = 'regular' AND lower(u.email) = lower($2) AND u.email <> ''",
    )
    .bind(&username)
    .bind(&email)
    .fetch_optional(&st.pool)
    .await?;
    if let Some((user_id, to)) = row {
        let mut tx = st.pool.begin().await?;
        let token = create_token(&mut tx, user_id, "reset_password", 1).await?;
        let (subject, body) = mail::reset_mail(&st.cfg.public_url, &token, &common::lang(&headers));
        mail::enqueue(&mut *tx, &st.keys, &to, &subject, &body).await?;
        tx.commit().await?;
    }
    Ok(success())
}

#[derive(Deserialize)]
pub struct ResetP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    token: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    new_password: Option<String>,
}

pub async fn reset_password(
    State(st): State<Shared>,
    ClientIp(ip): ClientIp,
    Params(p): Params<ResetP>,
) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.token_ip, &ip)?;
    let new_password = p.new_password.unwrap_or_default();
    let mut tx = st.pool.begin().await?;
    let Some(user_id) = consume_token(&mut tx, p.token.as_deref().unwrap_or_default().trim(), "reset_password").await?
    else {
        return Err(ApiError::bad("invalid_token"));
    };
    let (kind, username): (String, String) = sqlx::query_as("SELECT kind, username FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
    if kind == "guest" {
        check_password_policy(&new_password, &username).map_err(weak)?;
        set_guest_password(&mut tx, &st, user_id, &new_password).await?;
    } else {
        let Some(acct) = common::account(&mut *tx, user_id).await? else {
            return Err(ApiError::bad("invalid_token"));
        };
        check_password_policy(&new_password, &acct.username).map_err(weak)?;
        common::ldap_set_password(&st, &acct, &new_password).await?;
    }
    session::delete_all_for_user(&mut *tx, user_id).await?;
    db::add_log(&mut *tx, user_id, "Portal", "Password reset via email.").await?;
    tx.commit().await?;
    tracing::info!("user {username} reset the password via email");
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// /api/password

#[derive(Deserialize)]
pub struct PasswordP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    old_password: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    new_password: Option<String>,
}

pub async fn change_password(
    State(st): State<Shared>,
    Authed(s): Authed,
    Params(p): Params<PasswordP>,
) -> ApiResult<Json<Value>> {
    let user = &s.user;
    if let Some(remaining) = st.limits.password_locked(user.id) {
        return Err(ApiError::extra(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            json!({ "retry_after": remaining }),
        ));
    }
    let old = p.old_password.unwrap_or_default();
    let new = p.new_password.unwrap_or_default();
    let acct: Option<Account> = common::account(&st.pool, user.id).await?;

    let ok = if user.is_guest() {
        let stored: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&st.pool)
            .await?;
        crypto::verify_password_hash(&old, stored.as_deref().unwrap_or_default()).0
    } else {
        let Some(a) = &acct else { return Err(ApiError::bad("no_linux_account")) };
        st.ldap.check_password(&a.username, &old).await?
    };
    if !ok {
        st.limits.password_failed(user.id);
        tracing::warn!("user {} failed to change password (invalid old password)", user.username);
        return Err(ApiError::status(StatusCode::UNAUTHORIZED, "invalid_old_password"));
    }
    let policy_name = acct.as_ref().map(|a| a.username.as_str()).unwrap_or(&user.username);
    check_password_policy(&new, policy_name).map_err(weak)?;

    let mut tx = st.pool.begin().await?;
    if user.is_guest() {
        set_guest_password(&mut tx, &st, user.id, &new).await?;
    } else if let Some(a) = &acct {
        common::ldap_set_password(&st, a, &new).await?;
    }
    // Other sessions are logged out; the current one stays.
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id_hash <> $2")
        .bind(user.id)
        .bind(&s.id_hash)
        .execute(&mut *tx)
        .await?;
    db::add_log(&mut *tx, user.id, "Portal", "Password changed.").await?;
    tx.commit().await?;
    st.limits.password_ok(user.id);
    Ok(success())
}

/// Guest password: argon2id hash into users.password_hash and the same hash into the ou=guests
/// entry (created if missing), inside the caller's transaction (LDAP failure = rollback).
pub async fn set_guest_password(conn: &mut PgConnection, st: &Shared, user_id: i64, password: &str) -> ApiResult<()> {
    let h = crypto::hash_password(password)?;
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1 AND kind = 'guest'")
        .bind(user_id)
        .bind(h)
        .execute(&mut *conn)
        .await?;
    common::sync_guest_ldap(conn, &st.ldap, user_id, None).await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// /api/me, /api/mfa

pub async fn me(State(st): State<Shared>, PreMfa(s): PreMfa) -> ApiResult<Response> {
    let mut users = common::fetch_users(&st.pool, UserFilter::Id(s.user.id)).await?;
    let u = users.pop().ok_or_else(ApiError::unauthorized)?;
    let mut conn = st.pool.acquire().await?;
    let lab_admin = super::lab::is_lab_admin(&mut conn, &s.user).await?;
    let mut v = serde_json::to_value(u).map_err(ApiError::internal)?;
    v["lab_admin"] = Value::Bool(lab_admin);
    v["mfa_enrolled"] = Value::Bool(s.mfa_enrolled);
    v["mfa_verified"] = Value::Bool(s.mfa_done());
    Ok(Json(v).into_response())
}

#[derive(Deserialize)]
pub struct MfaP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    code: Option<String>,
}

/// Check an OTP code of `user_id`; a time step is accepted once. `None`: no OTP set up.
async fn check_totp(st: &Shared, user_id: i64, code: &str) -> ApiResult<Option<bool>> {
    let enc: Option<Option<Vec<u8>>> = sqlx::query_scalar("SELECT totp_secret_enc FROM vpn WHERE user_id = $1")
        .bind(user_id)
        .fetch_optional(&st.pool)
        .await?;
    let Some(Some(enc)) = enc else { return Ok(None) };
    let secret = String::from_utf8(crypto::open(&st.keys.secretbox, super::vpn::AAD_TOTP, &enc)?)
        .map_err(|_| ApiError::internal(anyhow::anyhow!("bad totp secret")))?;
    let now = u64::try_from(Utc::now().timestamp()).unwrap_or_default();
    let Some(step) = totp::verify(&secret, code, now) else { return Ok(Some(false)) };
    let step = i64::try_from(step).unwrap_or(i64::MAX);
    // Reject reuse of the same (or an older) time step.
    let updated = sqlx::query(
        "UPDATE vpn SET totp_last_step = $2 WHERE user_id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
    )
    .bind(user_id)
    .bind(step)
    .execute(&st.pool)
    .await?
    .rows_affected();
    Ok(Some(updated > 0))
}

/// OTP entry of a session without it: the OTP setup after a login without an OTP.
pub async fn mfa(State(st): State<Shared>, PreMfa(s): PreMfa, Params(p): Params<MfaP>) -> ApiResult<Json<Value>> {
    Limits::check(&st.limits.mfa_user, &s.user.id)?;
    match check_totp(&st, s.user.id, p.code.as_deref().unwrap_or_default()).await? {
        None => return Err(ApiError::bad("mfa_not_enrolled")),
        Some(false) => return Err(ApiError::status(StatusCode::UNAUTHORIZED, "invalid_code")),
        Some(true) => {}
    }
    sqlx::query("UPDATE sessions SET mfa_at = now() WHERE id_hash = $1").bind(&s.id_hash).execute(&st.pool).await?;
    let confirmed = sqlx::query("UPDATE vpn SET totp_confirmed_at = now() WHERE user_id = $1 AND totp_confirmed_at IS NULL")
        .bind(s.user.id)
        .execute(&st.pool)
        .await?
        .rows_affected();
    if confirmed > 0 {
        db::add_log(&st.pool, s.user.id, "Portal", "OTP set up.").await?;
    }
    db::add_log(&st.pool, s.user.id, "Portal", "MFA verified.").await?;
    Ok(success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_domains() {
        assert!(email_domain_allowed("", "a@x.org"));
        assert!(email_domain_allowed("example.ac.kr, x.org", "a@X.org"));
        assert!(!email_domain_allowed("example.ac.kr", "a@evil.org"));
        assert!(!email_domain_allowed("example.ac.kr", "a@sub.example.ac.kr"));
    }
}
