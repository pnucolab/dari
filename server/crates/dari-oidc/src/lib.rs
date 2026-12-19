//! OAuth2 / OpenID Connect provider for DARI.
//!
//! This crate owns the `oauth_*` and `signing_keys` tables (its own migrations, versions 2000+)
//! and the `/oauth/*`, `/.well-known/openid-configuration` (also as `oauth-authorization-server`),
//! `/api/oauth/*` routes.
//! It knows nothing about DARI users directly: the host binary supplies an [`IdentityProvider`].
//!
//! Spec: `docs/plan.md` ("OIDC provider").
//!
//! Requirements on the host:
//! - serve the router with `into_make_service_with_connect_info::<SocketAddr>()` (the peer address
//!   is passed to [`IdentityProvider::client_ip`]; without it `0.0.0.0` is used);
//! - enforce CSRF on non-GET `/api/*` (this crate does not), but never on `/oauth/*`.

pub mod identity;

mod authorize;
mod claims;
mod clients;
mod crypto;
mod discovery;
mod error;
mod keys;
mod params;
mod register;
mod scopes;
mod token;

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::routing::{get, post};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use sqlx::PgPool;

pub use identity::{IdentityProvider, SessionInfo, UserClaims};

/// Static configuration of the provider.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    /// Issuer and public base URL, e.g. `https://dari.example.org` (no trailing slash).
    pub issuer: String,
    /// 32-byte key for encrypting private signing keys at rest (derived by the host from SECRET_KEY).
    pub secretbox_key: [u8; 32],
}

/// Shared state handed to every OIDC route.
pub struct OidcState<I: IdentityProvider> {
    pub pool: PgPool,
    pub config: OidcConfig,
    pub identity: Arc<I>,
}

/// Database migrations of this crate (versions 2000+). The host runs them with
/// `ignore_missing(true)` next to its own migrator.
pub fn migrator() -> sqlx::migrate::Migrator {
    sqlx::migrate!("./migrations")
}

/// Access token lifetime.
pub const ACCESS_TOKEN_TTL_SECS: i64 = 3600;
/// Lifetime of access tokens for an API scope (JWTs, which the API verifies without asking us).
pub const API_TOKEN_TTL_SECS: i64 = 600;
/// Refresh token lifetime (sliding: every rotation issues a new 30-day token).
pub const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;
/// id_token lifetime.
pub const ID_TOKEN_TTL_SECS: i64 = 3600;
/// Authorization code lifetime.
pub const CODE_TTL_SECS: i64 = 60;
/// A TOTP check is considered recent (for clients with `require_mfa`) for this long.
pub const MFA_MAX_AGE_SECS: i64 = 12 * 3600;
/// `/oauth/token` rate limit, per client_id and per client IP.
pub const TOKEN_RATE_PER_MINUTE: u32 = 60;
/// `/oauth/register` rate limit, per client IP.
pub const REGISTER_RATE_PER_HOUR: u32 = 20;

/// Internal per-router context: the host's state plus caches owned by this crate.
pub(crate) struct Ctx<I: IdentityProvider> {
    pub st: Arc<OidcState<I>>,
    pub keys: keys::KeyStore,
    pub rl_client: DefaultKeyedRateLimiter<String>,
    pub rl_ip: DefaultKeyedRateLimiter<IpAddr>,
    pub rl_register: DefaultKeyedRateLimiter<IpAddr>,
}

impl<I: IdentityProvider> Ctx<I> {
    pub fn new(st: Arc<OidcState<I>>) -> Self {
        let quota = Quota::per_minute(NonZeroU32::new(TOKEN_RATE_PER_MINUTE).expect("non-zero"));
        Self {
            keys: keys::KeyStore::new(st.config.secretbox_key),
            st,
            rl_client: RateLimiter::keyed(quota),
            rl_ip: RateLimiter::keyed(quota),
            rl_register: RateLimiter::keyed(Quota::per_hour(
                NonZeroU32::new(REGISTER_RATE_PER_HOUR).expect("non-zero"),
            )),
        }
    }
    pub fn pool(&self) -> &PgPool {
        &self.st.pool
    }
    pub fn issuer(&self) -> &str {
        self.st.config.issuer.trim_end_matches('/')
    }
    pub fn identity(&self) -> &I {
        &self.st.identity
    }
}

pub(crate) type S<I> = Arc<Ctx<I>>;

/// The TCP peer of the request (from `ConnectInfo`), `0.0.0.0:0` if the host did not provide it.
pub(crate) struct Peer(pub SocketAddr);

impl<St: Send + Sync> FromRequestParts<St> for Peer {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &St) -> Result<Self, Self::Rejection> {
        Ok(Peer(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0)
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
        ))
    }
}

/// All routes of the provider, to be merged into the host router: [`provider_router`] plus
/// [`admin_router`] on one state (single-listener hosts and tests).
pub fn router<I: IdentityProvider>(state: Arc<OidcState<I>>) -> Router {
    let ctx: S<I> = Arc::new(Ctx::new(state));
    spawn_background(ctx.clone());
    provider_routes::<I>()
        .merge(admin_routes::<I>())
        .with_state(ctx)
}

/// The provider itself (`/oauth/*`, discovery, consent): everything except the client
/// administration. For a host that serves the admin API on a separate listener.
pub fn provider_router<I: IdentityProvider>(state: Arc<OidcState<I>>) -> Router {
    let ctx: S<I> = Arc::new(Ctx::new(state));
    spawn_background(ctx.clone());
    provider_routes::<I>().with_state(ctx)
}

/// Client and API scope administration only (`/api/oauth/clients*`, `/api/oauth/scopes`). The state's [`IdentityProvider`] decides
/// who is an administrator (`session` + `user_claims().is_staff`); a host with a separate admin
/// listener passes an identity that resolves its admin sessions. No background tasks.
pub fn admin_router<I: IdentityProvider>(state: Arc<OidcState<I>>) -> Router {
    let ctx: S<I> = Arc::new(Ctx::new(state));
    admin_routes::<I>().with_state(ctx)
}

fn provider_routes<I: IdentityProvider>() -> Router<S<I>> {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(discovery::configuration::<I>),
        )
        // same document under the RFC 8414 name, which plain OAuth clients and APIs look up
        .route(
            "/.well-known/oauth-authorization-server",
            get(discovery::configuration::<I>),
        )
        .route("/oauth/jwks", get(discovery::jwks::<I>))
        .route("/oauth/authorize", get(authorize::authorize::<I>))
        .route("/oauth/token", post(token::token::<I>))
        .route("/oauth/register", post(register::register::<I>))
        .route(
            "/oauth/userinfo",
            get(token::userinfo::<I>).post(token::userinfo::<I>),
        )
        .route("/oauth/revoke", post(token::revoke::<I>))
        .route("/oauth/introspect", post(token::introspect::<I>))
        .route(
            "/oauth/logout",
            get(discovery::logout_get::<I>).post(discovery::logout_post::<I>),
        )
        .route("/api/oauth/consent-info", get(authorize::consent_info::<I>))
        .route("/api/oauth/consent", post(authorize::consent::<I>))
}

fn admin_routes<I: IdentityProvider>() -> Router<S<I>> {
    Router::new()
        .route(
            "/api/oauth/clients",
            get(clients::list::<I>)
                .post(clients::create::<I>)
                .put(clients::update::<I>)
                .delete(clients::delete::<I>),
        )
        .route(
            "/api/oauth/clients/rotate-secret",
            post(clients::rotate_secret::<I>),
        )
        .route(
            "/api/oauth/scopes",
            get(scopes::list::<I>)
                .post(scopes::create::<I>)
                .put(scopes::update::<I>)
                .delete(scopes::delete::<I>),
        )
}

/// Make sure a signing key exists (generating the first 3072-bit RSA key if needed).
/// Optional: the router does this lazily on first use and in the background at start;
/// the host may call it at start-up to fail fast.
pub async fn ensure_signing_key<I: IdentityProvider>(state: &OidcState<I>) -> Result<(), String> {
    keys::KeyStore::new(state.config.secretbox_key)
        .ensure(&state.pool)
        .await
        .map_err(|e| e.to_string())
}

/// Rotate the signing key now. The previous key stays published in the JWKS for 30 days.
/// Keys are also rotated automatically every 180 days. Returns the new `kid`.
/// (A running router picks up the new key within 10 minutes.)
pub async fn rotate_signing_key<I: IdentityProvider>(
    state: &OidcState<I>,
) -> Result<String, String> {
    keys::KeyStore::new(state.config.secretbox_key)
        .rotate(&state.pool)
        .await
        .map_err(|e| e.to_string())
}

/// Delete expired codes / tokens (kept one day past expiry for replay / reuse detection) and unused
/// self-registered clients.
pub async fn purge_expired(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM oauth_codes WHERE expires_at < now() - interval '1 day'")
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM oauth_tokens WHERE expires_at < now() - interval '1 day'")
        .execute(pool)
        .await?;
    // self-registered clients nobody uses (any more)
    sqlx::query(
        "DELETE FROM oauth_clients c WHERE self_registered AND created_at < now() - interval '7 days' \
         AND NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.client_id = c.id) \
         AND NOT EXISTS (SELECT 1 FROM oauth_codes o WHERE o.client_id = c.id)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

fn spawn_background<I: IdentityProvider>(ctx: S<I>) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak = Arc::downgrade(&ctx);
    drop(ctx);
    handle.spawn(async move {
        // Warm up (creates the first signing key) shortly after start, then housekeeping.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut first = true;
        loop {
            let Some(ctx) = weak.upgrade() else { return };
            if first {
                if let Err(e) = ctx.keys.ensure(ctx.pool()).await {
                    tracing::warn!(error = %e, "OIDC signing key not ready yet");
                }
                first = false;
            } else {
                if let Err(e) = purge_expired(ctx.pool()).await {
                    tracing::warn!(error = %e, "purging expired OAuth codes/tokens failed");
                }
                ctx.rl_client.retain_recent();
                ctx.rl_ip.retain_recent();
                ctx.rl_register.retain_recent();
            }
            drop(ctx);
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}
