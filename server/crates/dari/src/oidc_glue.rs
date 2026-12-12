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
            Ok(Some((ctx, _))) if ctx.user.is_active => Some(SessionInfo {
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
}
