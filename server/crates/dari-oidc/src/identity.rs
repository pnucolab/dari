//! Interface between the OIDC provider and the host (DARI portal), which owns users and sessions.

use std::future::Future;

use axum::http::HeaderMap;

/// The browser session of the request, as resolved by the host from its session cookie.
#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub user_id: i64,
    /// When the user last authenticated with a password (OIDC `auth_time`).
    pub auth_time: chrono::DateTime<chrono::Utc>,
    /// When the user last passed a TOTP check in this session, if ever.
    pub mfa_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Everything the provider may put into tokens / userinfo about a user.
#[derive(Clone, Debug)]
pub struct UserClaims {
    pub user_id: i64,
    pub username: String,
    pub name: String,
    pub email: String,
    pub email_verified: bool,
    pub is_active: bool,
    pub is_staff: bool,
    /// Linux group ids (primary + secondary) the user belongs to.
    pub group_ids: Vec<i64>,
    /// Linux group names, same order as `group_ids`.
    pub group_names: Vec<String>,
    /// Whether the user has a TOTP secret enrolled (needed for clients with `require_mfa`).
    pub mfa_enrolled: bool,
    /// Guest account (created and vetted by an administrator, no Linux account / groups). Guests may
    /// sign in without a verified email; tokens carry `dari_guest: true`.
    pub is_guest: bool,
}

/// Implemented by the host binary.
pub trait IdentityProvider: Send + Sync + 'static {
    /// Resolve the session from the request headers (cookie). `None` if not logged in / expired.
    fn session(&self, headers: &HeaderMap) -> impl Future<Output = Option<SessionInfo>> + Send;

    /// Load claims for a user. `None` if the user does not exist.
    fn user_claims(&self, user_id: i64) -> impl Future<Output = Option<UserClaims>> + Send;

    /// Client IP of the request (honouring the trusted proxy), for rate limiting and audit.
    fn client_ip(&self, headers: &HeaderMap, peer: std::net::SocketAddr) -> std::net::IpAddr;

    /// Append an audit log line for the user (`service` = "SSO").
    fn audit(&self, user_id: i64, content: String) -> impl Future<Output = ()> + Send;

    /// POST `body` as JSON to `url` with `Authorization: Bearer <bearer>` (connecting an API):
    /// the status and the JSON answer (`Null` if none), or what went wrong.
    fn post_json(
        &self,
        url: &str,
        bearer: &str,
        body: serde_json::Value,
    ) -> impl Future<Output = Result<(u16, serde_json::Value), String>> + Send {
        let _ = (url, bearer, body);
        async { Err("outgoing requests are not available".to_string()) }
    }
}
