//! `dari_oidc::IdentityProvider` for the portal: sessions, user claims, client IP, audit log.

use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;
use dari_oidc::{IdentityProvider, SessionInfo, UserClaims};

use crate::db;
use crate::state::Shared;
use crate::web::session;

pub struct Identity(pub Shared);

#[derive(sqlx::FromRow)]
struct ClaimsRow {
    id: i64,
    username: String,
    name: String,
    email: String,
    email_verified: bool,
    is_active: bool,
    is_staff: bool,
    mfa_enrolled: bool,
    is_guest: bool,
}

impl IdentityProvider for Identity {
    async fn session(&self, headers: &HeaderMap) -> Option<SessionInfo> {
        let token = session::token_from_headers(headers)?;
        match session::lookup(&self.0.pool, &token).await {
            // no sign-in through DARI before the OTP was entered in the session
            Ok(Some((ctx, _))) if ctx.user.is_active && ctx.mfa_done() => Some(SessionInfo {
                user_id: ctx.user.id,
                auth_time: ctx.created_at,
                mfa_at: ctx.mfa_at,
            }),
            Ok(_) => None,
            Err(e) => {
                tracing::error!("oidc session lookup failed: {e}");
                None
            }
        }
    }

    async fn user_claims(&self, user_id: i64) -> Option<UserClaims> {
        let pool = &self.0.pool;
        let row: Option<ClaimsRow> = sqlx::query_as(
            "SELECT u.id, COALESCE(l.username, u.username) AS username, u.name, u.email, u.email_verified, u.is_active,
                    u.is_staff, (u.kind = 'guest') AS is_guest, EXISTS (SELECT 1 FROM vpn v WHERE v.user_id = u.id AND v.totp_secret_enc IS NOT NULL) AS mfa_enrolled
             FROM users u LEFT JOIN linux_accounts l ON l.user_id = u.id WHERE u.id = $1",
        )
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| tracing::error!("user_claims: {e}"))
        .ok()?;
        let ClaimsRow { id, username, name, email, email_verified, is_active, is_staff, mfa_enrolled, is_guest } = row?;
        let groups = db::user_group_ids(pool, user_id)
            .await
            .map_err(|e| tracing::error!("user_claims groups: {e}"))
            .ok()?;
        let (group_ids, group_names) = groups.into_iter().unzip();
        Some(UserClaims {
            user_id: id,
            username,
            name,
            email,
            email_verified,
            is_active,
            is_staff,
            group_ids,
            group_names,
            mfa_enrolled,
            // guests: preferred_username = guestN, no groups (no Linux account), `dari_guest: true`
            is_guest,
        })
    }

    fn client_ip(&self, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
        self.0.proxies.client_ip(headers, peer.ip())
    }

    async fn audit(&self, user_id: i64, content: String) {
        if let Err(e) = db::add_log(&self.0.pool, user_id, "SSO", &content).await {
            tracing::warn!("audit log failed: {e}");
        }
    }

    async fn post_json(&self, url: &str, bearer: &str, body: serde_json::Value) -> Result<(u16, serde_json::Value), String> {
        post_json(&self.0, url, bearer, body).await
    }
}

/// Identity for the OAuth client administration on the admin listener: the "session" is an admin
/// session (cookie `__Host-dari_admin`), the "user" an admin account (always staff, never a portal
/// user: no groups, no e-mail).
pub struct AdminIdentity(pub Shared);

#[derive(sqlx::FromRow)]
struct AdminRow {
    username: String,
    name: String,
    disabled: bool,
}

impl IdentityProvider for AdminIdentity {
    async fn session(&self, headers: &HeaderMap) -> Option<SessionInfo> {
        let token = crate::web::admin::token(headers)?;
        match crate::web::admin::lookup(&self.0.pool, &token).await {
            Ok(Some(ctx)) => Some(SessionInfo { user_id: ctx.id, auth_time: ctx.created_at, mfa_at: Some(ctx.created_at) }),
            Ok(None) => None,
            Err(e) => {
                tracing::error!("admin session lookup failed: {e}");
                None
            }
        }
    }

    async fn user_claims(&self, admin_id: i64) -> Option<UserClaims> {
        let row: AdminRow = sqlx::query_as("SELECT username, name, disabled FROM admin_accounts WHERE id = $1")
            .bind(admin_id)
            .fetch_optional(&self.0.pool)
            .await
            .map_err(|e| tracing::error!("admin claims: {e}"))
            .ok()??;
        Some(UserClaims {
            user_id: admin_id,
            username: row.username,
            name: row.name,
            email: String::new(),
            email_verified: false,
            is_active: !row.disabled,
            is_staff: true,
            group_ids: vec![],
            group_names: vec![],
            mfa_enrolled: true,
            is_guest: false,
        })
    }

    fn client_ip(&self, headers: &HeaderMap, _peer: SocketAddr) -> IpAddr {
        crate::web::admin::forwarded_ip(headers).unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    async fn audit(&self, admin_id: i64, content: String) {
        let name: Option<String> = sqlx::query_scalar("SELECT username FROM admin_accounts WHERE id = $1")
            .bind(admin_id)
            .fetch_optional(&self.0.pool)
            .await
            .ok()
            .flatten();
        let actor = name.unwrap_or_else(|| "-".into());
        if let Err(e) = db::admin_log(&self.0.pool, &actor, None, &format!("OAuth: {content}"), false).await {
            tracing::warn!("admin audit log failed: {e}");
        }
    }

    async fn post_json(&self, url: &str, bearer: &str, body: serde_json::Value) -> Result<(u16, serde_json::Value), String> {
        post_json(&self.0, url, bearer, body).await
    }
}

/// Connecting an API (`dari_oidc::IdentityProvider::post_json`): HTTPS only, no redirects, a small answer.
async fn post_json(st: &Shared, url: &str, bearer: &str, body: serde_json::Value) -> Result<(u16, serde_json::Value), String> {
    if !url.starts_with("https://") {
        return Err(format!("{url}: not https"));
    }
    let response = st
        .http
        .post(url)
        .bearer_auth(bearer)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    let status = response.status().as_u16();
    let bytes = response.bytes().await.map_err(|e| format!("{url}: {e}"))?;
    if bytes.len() > 64 * 1024 {
        return Err(format!("{url}: answer too large"));
    }
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)))
}
