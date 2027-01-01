//! Admin listener plumbing: admin sessions (cookie `__Host-dari_admin`, table `admin_sessions`,
//! 8 h absolute / 30 min idle), the `Admin` / `Viewer` extractors, the terminal (client IP) check,
//! CSRF against the admin origins and the audit log of every admin mutation.
//!
//! The admin listener is a unix socket that only caddy-admin can reach; the client address comes
//! from caddy-admin's `X-Forwarded-For` (set to the TCP peer), which is trusted only there.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgExecutor, PgPool};

use super::session::{self, ClientIp, CurrentUser, SessionCtx};
use crate::admin_net;
use crate::crypto;
use crate::db;
use crate::error::ApiError;
use crate::state::Shared;

pub const COOKIE_NAME: &str = "__Host-dari_admin";
pub const ABSOLUTE_SECS: i64 = 8 * 3600;
pub const IDLE_SECS: i64 = 30 * 60;

/// The logged-in admin account of an admin-listener request.
#[derive(Clone, Debug, FromRow)]
pub struct AdminCtx {
    pub id: i64,
    pub username: String,
    pub name: String,
    /// superuser: admin accounts, system settings, lab admins, sites, dari-home server
    pub is_superuser: bool,
    pub created_at: DateTime<Utc>,
    /// `admin`: the admin panel; `group`: a group / lab admin (DARI user `ldap_user`) managing
    /// only their own groups and labs
    pub role: String,
    pub ldap_user: Option<String>,
    #[sqlx(skip)]
    pub id_hash: Vec<u8>,
    /// role `group`: the DARI user, as a portal session would carry it (scopes the shared handlers)
    #[sqlx(skip)]
    pub scope: Option<Arc<SessionCtx>>,
    #[sqlx(skip)]
    pub lab_admin: bool,
}

impl AdminCtx {
    pub fn is_group_role(&self) -> bool {
        self.role == ROLE_GROUP
    }
}

pub const ROLE_GROUP: &str = "group";

/// The DARI user of a group / lab admin (active regular account with a Linux account `username`)
/// and whether they are a lab admin; `None` when they are neither a group nor a lab admin.
pub async fn group_scope_user(pool: &PgPool, username: &str) -> sqlx::Result<Option<(CurrentUser, bool)>> {
    let user: Option<CurrentUser> = sqlx::query_as(
        "SELECT u.id, u.username, u.kind, u.is_active, u.is_groupadmin
         FROM linux_accounts l JOIN users u ON u.id = l.user_id
         WHERE l.username = $1 AND u.is_active AND u.kind = 'regular'",
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;
    let Some(user) = user else { return Ok(None) };
    let mut conn = pool.acquire().await?;
    let lab = crate::api::lab::is_lab_admin(&mut conn, &user).await?;
    Ok((user.is_groupadmin || lab).then_some((user, lab)))
}

/// Marker inserted by the admin listener's edge middleware (requests of the admin router).
#[derive(Clone, Copy, Debug)]
pub struct AdminListener;

/// Marker: the request comes from an `ADMIN_GROUP_NETS` address, not a designated terminal (only
/// group / lab admins are served).
#[derive(Clone, Copy, Debug)]
pub struct GroupNet;

/// Absolute lifetime 8 h, idle timeout 30 min.
pub fn session_valid(created_at: DateTime<Utc>, last_seen: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    (now - created_at).num_seconds() < ABSOLUTE_SECS && (now - last_seen).num_seconds() < IDLE_SECS
}

#[derive(FromRow)]
struct SessionRow {
    last_seen: DateTime<Utc>,
    #[sqlx(flatten)]
    ctx: AdminCtx,
}

/// Resolve (and touch) an admin session; expired ones are deleted.
pub async fn lookup(pool: &PgPool, token: &str) -> sqlx::Result<Option<AdminCtx>> {
    let id_hash = crypto::token_hash(token);
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT a.id, a.username, a.name, a.is_superuser, a.role, a.ldap_user, s.created_at, s.last_seen
         FROM admin_sessions s JOIN admin_accounts a ON a.id = s.admin_id
         WHERE s.id_hash = $1 AND NOT a.disabled",
    )
    .bind(&id_hash)
    .fetch_optional(pool)
    .await?;
    let Some(SessionRow { last_seen, mut ctx }) = row else { return Ok(None) };
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()").fetch_one(pool).await?;
    if !session_valid(ctx.created_at, last_seen, now) {
        sqlx::query("DELETE FROM admin_sessions WHERE id_hash = $1").bind(&id_hash).execute(pool).await?;
        return Ok(None);
    }
    if ctx.is_group_role() {
        // still a group / lab admin? (checked on every request: losing the role ends the access)
        let scope = match ctx.ldap_user.as_deref() {
            Some(u) => group_scope_user(pool, u).await?,
            None => None,
        };
        let Some((user, lab)) = scope else { return Ok(None) };
        ctx.lab_admin = lab;
        ctx.scope = Some(Arc::new(SessionCtx {
            id_hash: id_hash.clone(),
            user,
            created_at: ctx.created_at,
            // the admin login verified the user's OTP
            mfa_at: Some(ctx.created_at),
            mfa_enrolled: true,
        }));
    }
    sqlx::query("UPDATE admin_sessions SET last_seen = now() WHERE id_hash = $1").bind(&id_hash).execute(pool).await?;
    ctx.id_hash = id_hash;
    Ok(Some(ctx))
}

pub async fn create<'e>(ex: impl PgExecutor<'e>, admin_id: i64, ip: IpAddr, user_agent: &str) -> sqlx::Result<String> {
    let token = crypto::random_token();
    let ua: String = user_agent.chars().take(256).collect();
    sqlx::query("INSERT INTO admin_sessions (id_hash, admin_id, ip, user_agent) VALUES ($1, $2, $3, $4)")
        .bind(crypto::token_hash(&token))
        .bind(admin_id)
        .bind(ip)
        .bind(ua)
        .execute(ex)
        .await?;
    Ok(token)
}

/// Delete expired admin sessions and enrollment tokens.
pub async fn purge(pool: &PgPool) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM admin_sessions WHERE created_at < now() - make_interval(secs => $1)
            OR last_seen < now() - make_interval(secs => $2)",
    )
    .bind(ABSOLUTE_SECS as f64)
    .bind(IDLE_SECS as f64)
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM admin_mfa_enroll WHERE expires_at < now()").execute(pool).await?;
    Ok(())
}

/// `__Host-` cookie: Secure, Path=/, no Domain; the admin site is HTTPS only.
pub fn cookie(token: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={ABSOLUTE_SECS}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static("__Host-dari_admin=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
}

pub fn token(headers: &HeaderMap) -> Option<String> {
    session::cookie_token(headers, COOKIE_NAME)
}

/// Client address on the admin socket: the right-most `X-Forwarded-For` entry (caddy-admin replaces
/// the header with the TCP peer). No header / garbage = unknown (refused).
pub fn forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let mut last = None;
    for value in headers.get_all("x-forwarded-for") {
        let v = value.to_str().ok()?;
        for part in v.split(',') {
            last = Some(part.trim().parse::<IpAddr>().ok()?);
        }
    }
    last.map(|ip| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    })
}

/// Outermost middleware of the admin listener: terminal check (404 for everyone else), CSRF.
pub async fn edge(State(state): State<Shared>, mut req: Request, next: Next) -> Response {
    let ip = forwarded_ip(req.headers());
    let terminal = ip.filter(|ip| admin_net::terminal_allowed(&state.cfg.admin_terminals, &state.cfg.admin_host_ips, *ip));
    let group_net = ip.filter(|ip| state.cfg.admin_group_nets.iter().any(|n| n.contains(ip)));
    let Some(ip) = terminal.or(group_net) else {
        tracing::warn!(ip = ?ip, path = %req.uri().path(), "Admin: request from a non-designated terminal refused");
        return ApiError::not_found().into_response();
    };
    if terminal.is_none() {
        // first-run setup: designated terminals only
        if req.uri().path() == "/api/init" {
            return ApiError::not_found().into_response();
        }
        req.extensions_mut().insert(GroupNet);
    }
    req.extensions_mut().insert(ClientIp(ip));
    req.extensions_mut().insert(AdminListener);
    if !super::csrf::admin_csrf_ok(req.method(), req.uri().path(), req.headers(), &state.cfg.admin_origins) {
        tracing::warn!(%ip, path = %req.uri().path(), "Admin: CSRF check failed");
        return ApiError::status(StatusCode::FORBIDDEN, "csrf").into_response();
    }
    next.run(req).await
}

/// Resolves the admin session (never the portal `dari_session`).
pub async fn session_layer(State(state): State<Shared>, mut req: Request, next: Next) -> Response {
    if let Some(token) = token(req.headers()) {
        let group_net = req.extensions().get::<GroupNet>().is_some();
        match lookup(&state.pool, &token).await {
            // an admin account's session from outside the terminals: none
            Ok(Some(ctx)) if group_net && !ctx.is_group_role() => {}
            Ok(Some(ctx)) => {
                // a group admin's user: the portal-scoped handlers mounted on the admin router
                if let Some(scope) = ctx.scope.clone() {
                    req.extensions_mut().insert(scope);
                }
                req.extensions_mut().insert(Arc::new(ctx));
            }
            Ok(None) => {}
            Err(e) => tracing::error!("admin session lookup failed: {e}"),
        }
    }
    next.run(req).await
}

/// Paths whose handlers write their own (more specific) audit lines.
fn self_logging(path: &str) -> bool {
    matches!(path, "/api/admin/login" | "/api/admin/logout" | "/api/admin/mfa-enroll" | "/api/init")
}

/// Audit line (service "Admin", admin username + client IP) for every state-changing admin request.
/// Request bodies are never logged (passwords); the query string is (ids / names only).
pub async fn audit_layer(State(state): State<Shared>, req: Request, next: Next) -> Response {
    let mutating = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let path = req.uri().path().to_string();
    if !mutating || self_logging(&path) {
        return next.run(req).await;
    }
    let method = req.method().clone();
    let query = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    let admin = req.extensions().get::<Arc<AdminCtx>>().map(|a| a.username.clone());
    let ip = req.extensions().get::<ClientIp>().map(|c| c.0);
    let resp = next.run(req).await;
    let status = resp.status();
    let failure = !status.is_success();
    let actor = admin.unwrap_or_else(|| "-".into());
    let content = format!("{method} {path}{query} -> {}", status.as_u16());
    tracing::info!(service = "Admin", admin = %actor, ip = ?ip, "{content}");
    if let Err(e) = db::admin_log(&state.pool, &actor, ip, &content, failure).await {
        tracing::error!("cannot write admin audit log: {e}");
    }
    resp
}

/// Any logged-in admin session (admin listener only), group admins included.
pub struct AnyAdmin(pub Arc<AdminCtx>);

impl<S: Send + Sync> FromRequestParts<S> for AnyAdmin {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        // Admin sessions exist only on the admin listener; defense in depth if a route were ever
        // mounted on the public router.
        if parts.extensions.get::<AdminListener>().is_none() {
            return Err(ApiError::not_found());
        }
        parts.extensions.get::<Arc<AdminCtx>>().cloned().map(AnyAdmin).ok_or_else(ApiError::unauthorized)
    }
}

/// A logged-in admin account with the full admin panel (not a group admin: 403 `admin_required`).
pub struct Admin(pub Arc<AdminCtx>);

impl<S: Send + Sync> FromRequestParts<S> for Admin {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let AnyAdmin(a) = AnyAdmin::from_request_parts(parts, state).await?;
        if a.is_group_role() {
            return Err(ApiError::status(StatusCode::FORBIDDEN, "admin_required"));
        }
        Ok(Admin(a))
    }
}

/// A logged-in **superuser** admin account: admin accounts, system settings (defaults, SMTP),
/// appointing lab admins (group admins), sites and the dari-home server. Other admin accounts get
/// 403 `superuser_required`.
pub struct Superuser(pub Arc<AdminCtx>);

impl<S: Send + Sync> FromRequestParts<S> for Superuser {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Admin(a) = Admin::from_request_parts(parts, state).await?;
        if !a.is_superuser {
            return Err(ApiError::status(StatusCode::FORBIDDEN, "superuser_required"));
        }
        Ok(Superuser(a))
    }
}

/// Endpoints shared by the portal and the admin panel (group list/update, package requests, lab
/// activity): an admin account on the admin listener sees everything, a portal user only their scope.
pub enum Viewer {
    Admin,
    User(Arc<SessionCtx>),
}

impl Viewer {
    pub fn is_admin(&self) -> bool {
        matches!(self, Viewer::Admin)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Viewer {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        if parts.extensions.get::<AdminListener>().is_some() {
            let a = parts.extensions.get::<Arc<AdminCtx>>().ok_or_else(ApiError::unauthorized)?;
            // a group admin sees what their portal session saw: their own groups and labs
            return match &a.scope {
                Some(s) => Ok(Viewer::User(s.clone())),
                None if a.is_group_role() => Err(ApiError::unauthorized()),
                None => Ok(Viewer::Admin),
            };
        }
        let s = session::session_of(parts).ok_or_else(ApiError::unauthorized)?;
        if !s.user.is_active {
            return Err(ApiError::forbidden());
        }
        s.mfa_gate()?;
        Ok(Viewer::User(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xff() {
        let mut h = HeaderMap::new();
        assert_eq!(forwarded_ip(&h), None);
        h.insert("x-forwarded-for", HeaderValue::from_static("192.168.1.20"));
        assert_eq!(forwarded_ip(&h), Some("192.168.1.20".parse().unwrap()));
        h.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6, ::ffff:192.168.1.20"));
        assert_eq!(forwarded_ip(&h), Some("192.168.1.20".parse().unwrap()));
        h.insert("x-forwarded-for", HeaderValue::from_static("192.168.1.20, junk"));
        assert_eq!(forwarded_ip(&h), None);
    }

    #[test]
    fn expiry() {
        let t0 = DateTime::parse_from_rfc3339("2026-12-13T09:00:00Z").unwrap().with_timezone(&Utc);
        let min = |m: i64| chrono::Duration::minutes(m);
        assert!(session_valid(t0, t0, t0));
        assert!(session_valid(t0, t0, t0 + min(29)));
        // idle timeout
        assert!(!session_valid(t0, t0, t0 + min(30)));
        // active use keeps it alive ...
        assert!(session_valid(t0, t0 + min(7 * 60 + 50), t0 + min(7 * 60 + 59)));
        // ... but never beyond 8 h
        assert!(!session_valid(t0, t0 + min(8 * 60 - 1), t0 + min(8 * 60)));
    }

    #[test]
    fn cookies() {
        let c = cookie("tok");
        let c = c.to_str().unwrap();
        assert!(c.starts_with("__Host-dari_admin=tok;"));
        for attr in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=28800"] {
            assert!(c.contains(attr), "{attr}");
        }
        assert!(!c.contains("Domain"));
        assert!(clear_cookie().to_str().unwrap().contains("Max-Age=0"));
    }
}
