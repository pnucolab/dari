//! DB-backed sessions (cookie `dari_session`, sha256 of the token stored), sliding 14 days.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::{COOKIE, SET_COOKIE, USER_AGENT};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgExecutor, PgPool};

use crate::crypto;
use crate::error::ApiError;
use crate::state::Shared;

pub const COOKIE_NAME: &str = "dari_session";
pub const LIFETIME_SECS: i64 = 14 * 24 * 3600;

#[derive(Clone, Debug, FromRow)]
pub struct CurrentUser {
    pub id: i64,
    pub username: String,
    pub kind: String,
    pub is_active: bool,
    pub is_groupadmin: bool,
}

impl CurrentUser {
    pub fn is_guest(&self) -> bool {
        self.kind == "guest"
    }
}

#[derive(Clone, Debug)]
pub struct SessionCtx {
    pub id_hash: Vec<u8>,
    pub user: CurrentUser,
    pub created_at: DateTime<Utc>,
    pub mfa_at: Option<DateTime<Utc>>,
    /// the user has an OTP secret
    pub mfa_enrolled: bool,
}

impl SessionCtx {
    /// OTP set up and entered in this session
    pub fn mfa_done(&self) -> bool {
        self.mfa_enrolled && self.mfa_at.is_some()
    }

    pub(crate) fn mfa_gate(&self) -> Result<(), ApiError> {
        if !self.mfa_enrolled {
            return Err(ApiError::status(axum::http::StatusCode::FORBIDDEN, "mfa_enroll_required"));
        }
        if self.mfa_at.is_none() {
            return Err(ApiError::status(axum::http::StatusCode::FORBIDDEN, "mfa_required"));
        }
        Ok(())
    }
}

#[derive(FromRow)]
struct SessionRow {
    created_at: DateTime<Utc>,
    mfa_at: Option<DateTime<Utc>>,
    mfa_enrolled: bool,
    stale: bool,
    #[sqlx(flatten)]
    user: CurrentUser,
}

/// Client IP of the request (resolved by the outer middleware).
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

pub fn token_from_headers(headers: &HeaderMap) -> Option<String> {
    cookie_token(headers, COOKIE_NAME)
}

/// Value of cookie `name` if it looks like one of our tokens.
pub fn cookie_token(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(COOKIE) {
        let Ok(v) = value.to_str() else { continue };
        for part in v.split(';') {
            if let Some(t) = part.trim().strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
                let t = t.trim_matches('"');
                if !t.is_empty() && t.len() <= 64 && t.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

/// A sign-in is complete only with the OTP: a session without it lasts this long (OTP entry or
/// setup), then the password is asked again.
pub const PRE_MFA_SECS: i64 = 600;

/// Resolve a session token. Returns the context and whether the expiry was slid forward.
pub async fn lookup(pool: &PgPool, token: &str) -> sqlx::Result<Option<(SessionCtx, bool)>> {
    let id_hash = crypto::token_hash(token);
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT s.created_at, s.mfa_at, (s.last_seen_at < now() - interval '5 minutes') AS stale,
                EXISTS (SELECT 1 FROM vpn v WHERE v.user_id = u.id AND v.totp_secret_enc IS NOT NULL) AS mfa_enrolled,
                u.id, u.username, u.kind, u.is_active, u.is_groupadmin
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.id_hash = $1 AND s.expires_at > now()
           AND (s.mfa_at IS NOT NULL OR s.created_at > now() - make_interval(secs => $2))",
    )
    .bind(&id_hash)
    .bind(PRE_MFA_SECS as f64)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else { return Ok(None) };
    if row.stale {
        sqlx::query(
            "UPDATE sessions SET last_seen_at = now(), expires_at = now() + make_interval(secs => $2) WHERE id_hash = $1",
        )
        .bind(&id_hash)
        .bind(LIFETIME_SECS as f64)
        .execute(pool)
        .await?;
    }
    Ok(Some((
        SessionCtx { id_hash, user: row.user, created_at: row.created_at, mfa_at: row.mfa_at, mfa_enrolled: row.mfa_enrolled },
        row.stale,
    )))
}

pub async fn create<'e>(ex: impl PgExecutor<'e>, user_id: i64, ip: IpAddr, user_agent: &str) -> sqlx::Result<String> {
    let token = crypto::random_token();
    let ua: String = user_agent.chars().take(256).collect();
    sqlx::query(
        "INSERT INTO sessions (id_hash, user_id, expires_at, ip, user_agent)
         VALUES ($1, $2, now() + make_interval(secs => $3), $4, $5)",
    )
    .bind(crypto::token_hash(&token))
    .bind(user_id)
    .bind(LIFETIME_SECS as f64)
    .bind(ip)
    .bind(ua)
    .execute(ex)
    .await?;
    Ok(token)
}

pub async fn delete_all_for_user<'e>(ex: impl PgExecutor<'e>, user_id: i64) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = $1").bind(user_id).execute(ex).await.map(|_| ())
}

pub use super::admin::{Admin, AnyAdmin, Superuser, Viewer};

pub fn cookie(token: &str, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={LIFETIME_SECS}{secure}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub fn clear_cookie(secure: bool) -> HeaderValue {
    if secure {
        HeaderValue::from_static("dari_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Secure")
    } else {
        HeaderValue::from_static("dari_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
    }
}

pub fn user_agent(headers: &HeaderMap) -> String {
    headers.get(USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
}

/// Resolves the session for `/api/*` routes and re-issues the cookie when the expiry slides.
pub async fn session_layer(State(state): State<Shared>, mut req: Request, next: Next) -> Response {
    let mut refreshed_token = None;
    if let Some(token) = token_from_headers(req.headers()) {
        match lookup(&state.pool, &token).await {
            Ok(Some((ctx, refreshed))) => {
                if refreshed {
                    refreshed_token = Some(token);
                }
                req.extensions_mut().insert(Arc::new(ctx));
            }
            Ok(None) => {}
            Err(e) => tracing::error!("session lookup failed: {e}"),
        }
    }
    let mut resp = next.run(req).await;
    if let Some(token) = refreshed_token {
        // Do not override a cookie set (or cleared) by the handler itself (login / logout).
        if !resp.headers().contains_key(SET_COOKIE) {
            resp.headers_mut().append(SET_COOKIE, cookie(&token, state.cfg.cookie_secure));
        }
    }
    resp
}

pub(crate) fn session_of(parts: &Parts) -> Option<Arc<SessionCtx>> {
    parts.extensions.get::<Arc<SessionCtx>>().cloned()
}

/// Logged in (any state).
pub struct MaybeSession(pub Option<Arc<SessionCtx>>);

/// Logged in, active, and the OTP entered in this session.
pub struct Authed(pub Arc<SessionCtx>);

/// Logged in and active, the OTP possibly not yet set up or entered (`/me`, OTP setup and entry).
pub struct PreMfa(pub Arc<SessionCtx>);

impl<S: Send + Sync> FromRequestParts<S> for PreMfa {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let s = session_of(parts).ok_or_else(ApiError::unauthorized)?;
        if !s.user.is_active {
            return Err(ApiError::forbidden());
        }
        Ok(PreMfa(s))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for MaybeSession {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(MaybeSession(session_of(parts)))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Authed {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let s = session_of(parts).ok_or_else(ApiError::unauthorized)?;
        if !s.user.is_active {
            return Err(ApiError::forbidden());
        }
        s.mfa_gate()?;
        Ok(Authed(s))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<ClientIp>()
            .copied()
            .unwrap_or(ClientIp(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_static("lang=ko; dari_session=abc-DEF_123; other=1"));
        assert_eq!(token_from_headers(&h).as_deref(), Some("abc-DEF_123"));
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_static("dari_session=a;b"));
        assert_eq!(token_from_headers(&h).as_deref(), Some("a"));
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_static("dari_session=bad%20value"));
        assert_eq!(token_from_headers(&h), None);
        let c = cookie("tok", true);
        let c = c.to_str().unwrap();
        assert!(c.contains("HttpOnly") && c.contains("SameSite=Lax") && c.contains("Secure") && c.contains("Max-Age=1209600"));
        assert!(!cookie("tok", false).to_str().unwrap().contains("Secure"));
        // the admin cookie is never taken for the portal session and vice versa
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_static("__Host-dari_admin=adm1n; x_dari_session=zz"));
        assert_eq!(token_from_headers(&h), None);
        assert_eq!(cookie_token(&h, crate::web::admin::COOKIE_NAME).as_deref(), Some("adm1n"));
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_static("dari_session=user1"));
        assert_eq!(cookie_token(&h, crate::web::admin::COOKIE_NAME), None);
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_static("dari_sessionx=user1"));
        assert_eq!(token_from_headers(&h), None);
    }
}
