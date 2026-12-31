//! HTTP plumbing: app assembly, client-IP + CSRF middleware.

pub mod admin;
pub mod clientip;
pub mod csrf;
pub mod params;
pub mod ratelimit;
pub mod session;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

use crate::error::ApiError;
use crate::oidc_glue::{AdminIdentity, Identity};
use crate::state::Shared;
use session::ClientIp;

async fn edge(State(state): State<Shared>, mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let ip = state.proxies.client_ip(req.headers(), peer);
    req.extensions_mut().insert(ClientIp(ip));
    if !csrf::csrf_ok(req.method(), req.uri().path(), req.headers(), &state.cfg.public_origin) {
        tracing::warn!(%ip, path = %req.uri().path(), "CSRF check failed");
        return ApiError::status(StatusCode::FORBIDDEN, "csrf").into_response();
    }
    next.run(req).await
}

async fn health() -> &'static str {
    "ok"
}

async fn api_fallback() -> ApiError {
    ApiError::not_found()
}

fn common_layers(router: Router) -> Router {
    router
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            header::HeaderValue::from_static("nosniff"),
        ))
        .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(60)))
}

/// Until the first-run setup on the admin site is done (admin account + system settings), the
/// public site does not work: every request but `/health`, `/api/brand` (the SPA shows the
/// "not set up yet" page from it) and the site icons answers 503 `not_initialized`. Once set up, the flag stays.
static INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn require_init(State(state): State<Shared>, req: Request, next: Next) -> Response {
    use std::sync::atomic::Ordering::Relaxed;
    let path = req.uri().path();
    let open = matches!(path, "/health" | "/api/brand" | "/api/favicon.ico" | "/api/favicon.png" | "/api/apple-touch-icon.png");
    if INITIALIZED.load(Relaxed) || open {
        return next.run(req).await;
    }
    match crate::api::settings::is_initialized(&state.pool).await {
        Ok(true) => {
            INITIALIZED.store(true, Relaxed);
            next.run(req).await
        }
        Ok(false) => ApiError::status(StatusCode::SERVICE_UNAVAILABLE, "not_initialized").into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

/// Mutating requests hold the LDAP reconciliation gate (shared) until their response is ready.
async fn ldap_gate(State(state): State<Shared>, req: Request, next: Next) -> Response {
    use axum::http::Method;
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let _shared = state.ldap_gate.read().await;
    next.run(req).await
}

/// Public listener (`LISTEN`, behind the public Caddy): portal, OIDC provider, node APIs.
pub fn app(state: Shared) -> Router {
    let oidc_state = Arc::new(oidc_state_for(&state));
    common_layers(
        Router::new()
            .merge(crate::api::public_router(state.clone()))
            .merge(dari_oidc::provider_router(oidc_state))
            .route("/health", get(health))
            .route("/api/{*rest}", axum::routing::any(api_fallback))
            .method_not_allowed_fallback(api_fallback)
            .layer(middleware::from_fn_with_state(state.clone(), ldap_gate))
            .layer(middleware::from_fn_with_state(state.clone(), require_init))
            .layer(middleware::from_fn_with_state(state, edge)),
    )
}

/// Admin listener (`ADMIN_SOCKET`, behind caddy-admin only): admin panel API with admin-account
/// sessions, designated terminals only, CSRF against the admin origins, audit of every mutation.
pub fn admin_app(state: Shared) -> Router {
    let oidc_admin = Arc::new(dari_oidc::OidcState {
        pool: state.pool.clone(),
        config: dari_oidc::OidcConfig {
            issuer: state.cfg.public_url.clone(),
            secretbox_key: state.keys.oidc_secretbox,
        },
        identity: Arc::new(AdminIdentity(state.clone())),
    });
    common_layers(
        Router::new()
            .merge(crate::api::admin_router(state.clone()))
            .merge(dari_oidc::admin_router(oidc_admin))
            .fallback(api_fallback)
            .method_not_allowed_fallback(api_fallback)
            .layer(middleware::from_fn_with_state(state.clone(), ldap_gate))
            .layer(middleware::from_fn_with_state(state.clone(), admin::audit_layer))
            .layer(middleware::from_fn_with_state(state.clone(), admin::session_layer))
            .layer(middleware::from_fn_with_state(state, admin::edge)),
    )
}

pub fn oidc_state_for(state: &Shared) -> dari_oidc::OidcState<Identity> {
    dari_oidc::OidcState {
        pool: state.pool.clone(),
        config: dari_oidc::OidcConfig {
            issuer: state.cfg.public_url.clone(),
            secretbox_key: state.keys.oidc_secretbox,
        },
        identity: Arc::new(Identity(state.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use tower::ServiceExt;

    /// Every route of the admin router (method, path).
    const ADMIN_ONLY: &[(&str, &str)] = &[
        ("POST", "/api/init"),
        ("POST", "/api/admin/login"),
        ("POST", "/api/admin/logout"),
        ("GET", "/api/admin/me"),
        ("GET", "/api/admin/mfa-enroll"),
        ("POST", "/api/admin/mfa-enroll"),
        ("GET", "/api/admin/accounts"),
        ("POST", "/api/admin/account"),
        ("POST", "/api/admin/account/disable"),
        ("POST", "/api/admin/account/reset"),
        ("GET", "/api/admin/access-logs"),
        ("GET", "/api/users"),
        ("GET", "/api/guests"),
        ("GET", "/api/deactivated"),
        ("PATCH", "/api/user"),
        ("DELETE", "/api/user"),
        ("POST", "/api/guest"),
        ("POST", "/api/transfer"),
        ("GET", "/api/enroll-ranges"),
        ("POST", "/api/enroll-ranges"),
        ("DELETE", "/api/enroll-ranges"),
        ("GET", "/api/groupadmins"),
        ("POST", "/api/groupadmin"),
        ("DELETE", "/api/groupadmin"),
        ("POST", "/api/group"),
        ("DELETE", "/api/group"),
        ("GET", "/api/defaults"),
        ("POST", "/api/defaults"),
        ("GET", "/api/smtp"),
        ("POST", "/api/smtp"),
        ("POST", "/api/smtp/test"),
        ("POST", "/api/emailsend"),
        ("GET", "/api/servers"),
        ("GET", "/api/servers/stats"),
        ("POST", "/api/server"),
        ("DELETE", "/api/server"),
        ("POST", "/api/server/rotate-key"),
        ("GET", "/api/nfsshares"),
        ("POST", "/api/nfsshare"),
        ("DELETE", "/api/nfsshare"),
        ("GET", "/api/dari-home-server"),
        ("POST", "/api/dari-home-server"),
        ("GET", "/api/sites"),
        ("POST", "/api/site"),
        ("DELETE", "/api/site"),
        ("POST", "/api/site/rotate-key"),
        ("POST", "/api/package-requests/decide"),
        ("GET", "/api/groups"),
        ("PUT", "/api/group"),
        ("GET", "/api/package-requests"),
        ("POST", "/api/package-requests"),
        ("DELETE", "/api/package-requests"),
        ("GET", "/api/package-requests/servers"),
        ("GET", "/api/lab/activity"),
        ("GET", "/api/lab/mine"),
        ("GET", "/api/group/oauth"),
        ("PUT", "/api/group/oauth"),
        ("DELETE", "/api/group/oauth"),
        ("GET", "/api/oauth/clients"),
        ("POST", "/api/oauth/clients"),
        ("PUT", "/api/oauth/clients"),
        ("DELETE", "/api/oauth/clients"),
        ("POST", "/api/oauth/clients/rotate-secret"),
        ("GET", "/api/oauth/scopes"),
        ("POST", "/api/oauth/scopes"),
        ("PUT", "/api/oauth/scopes"),
        ("DELETE", "/api/oauth/scopes"),
    ];

    /// Routes on both listeners (scoped by `Viewer` / public data).
    const SHARED: &[(&str, &str)] = &[
        ("GET", "/api/brand"),
        ("GET", "/api/allowed-email-domains"),
    ];

    /// Portal / node routes that must not exist on the admin listener.
    const PUBLIC_ONLY: &[(&str, &str)] = &[
        ("POST", "/api/login"),
        ("GET", "/api/me"),
        ("POST", "/api/mfa"),
        ("POST", "/api/qr"),
        ("GET", "/api/logs"),
        ("GET", "/api/node/config"),
        ("POST", "/api/node/enroll"),
        ("GET", "/api/site/config"),
        ("POST", "/api/oauth/consent"),
        ("GET", "/.well-known/openid-configuration"),
        ("GET", "/.well-known/oauth-authorization-server"),
        ("GET", "/health"),
    ];

    fn state(terminals: &str) -> Shared {
        // no database here: the public listener's first-run gate counts as passed
        super::INITIALIZED.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut cfg = crate::config::Config::from_env().expect("config");
        cfg.admin_terminals = crate::admin_net::parse_terminals(terminals).unwrap();
        cfg.admin_origins = vec!["https://192.168.1.10:9443".into()];
        cfg.public_origin = "https://dari.example.org".into();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(300))
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .expect("lazy pool");
        Arc::new(crate::state::AppState::new(cfg, pool).expect("state"))
    }

    fn req(method: &str, path: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut b = Request::builder().method(Method::from_bytes(method.as_bytes()).unwrap()).uri(path);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut r = b.body(Body::empty()).unwrap();
        r.extensions_mut().insert(axum::extract::ConnectInfo(SocketAddr::from(([203, 0, 113, 7], 40000))));
        r
    }

    async fn status(app: &Router, r: Request<Body>) -> StatusCode {
        app.clone().oneshot(r).await.unwrap().status()
    }

    const ADMIN_HDRS: &[(&str, &str)] =
        &[("x-forwarded-for", "192.168.1.20"), ("x-dari-csrf", "1"), ("origin", "https://192.168.1.10:9443")];

    #[tokio::test]
    async fn no_admin_route_on_public_listener() {
        let st = state("192.168.1.20@aa:bb:cc:dd:ee:01");
        let public = app(st.clone());
        let admin = admin_app(st);
        // a portal (even staff) session cookie changes nothing: the routes do not exist
        let public_hdrs = [("x-dari-csrf", "1"), ("cookie", "dari_session=abc; __Host-dari_admin=def")];
        for (m, p) in ADMIN_ONLY {
            assert_eq!(status(&public, req(m, p, &public_hdrs)).await, StatusCode::NOT_FOUND, "public {m} {p}");
            let s = status(&admin, req(m, p, ADMIN_HDRS)).await;
            assert_ne!(s, StatusCode::NOT_FOUND, "admin {m} {p}");
            assert_ne!(s, StatusCode::METHOD_NOT_ALLOWED, "admin {m} {p}");
        }
        for (m, p) in PUBLIC_ONLY {
            assert_eq!(status(&admin, req(m, p, ADMIN_HDRS)).await, StatusCode::NOT_FOUND, "admin {m} {p}");
        }
        for (m, p) in SHARED {
            assert_ne!(status(&admin, req(m, p, ADMIN_HDRS)).await, StatusCode::NOT_FOUND, "admin {m} {p}");
            assert_ne!(status(&public, req(m, p, &public_hdrs)).await, StatusCode::NOT_FOUND, "public {m} {p}");
        }
        // unknown method on a shared path: 404 too, not 405
        assert_eq!(status(&public, req("DELETE", "/api/group", &public_hdrs)).await, StatusCode::NOT_FOUND);
        assert_eq!(status(&public, req("POST", "/api/package-requests/decide", &public_hdrs)).await, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn admin_listener_terminals_csrf_and_cookies() {
        let st = state("192.168.1.20, fd00::21@aa:bb:cc:dd:ee:01");
        let admin = admin_app(st.clone());
        // designated terminal, no session: 401
        assert_eq!(status(&admin, req("GET", "/api/admin/me", ADMIN_HDRS)).await, StatusCode::UNAUTHORIZED);
        assert_eq!(
            status(&admin, req("GET", "/api/users", &[("x-forwarded-for", "fd00::21")])).await,
            StatusCode::UNAUTHORIZED
        );
        // loopback (the host itself) is always a terminal
        assert_eq!(
            status(&admin, req("GET", "/api/admin/me", &[("x-forwarded-for", "127.0.0.1")])).await,
            StatusCode::UNAUTHORIZED
        );
        // anybody else: 404 for everything, without an X-Forwarded-For too
        for xff in [Some("192.168.1.21"), Some("10.0.0.1"), Some("garbage"), None] {
            let h: Vec<(&str, &str)> = xff.map(|x| vec![("x-forwarded-for", x)]).unwrap_or_default();
            for (m, p) in [("GET", "/api/admin/me"), ("POST", "/api/admin/login"), ("POST", "/api/init"), ("GET", "/api/users")] {
                let mut h = h.clone();
                h.push(("x-dari-csrf", "1"));
                assert_eq!(status(&admin, req(m, p, &h)).await, StatusCode::NOT_FOUND, "{xff:?} {m} {p}");
            }
        }
        // CSRF: header required, Origin must be an admin origin (not the public site)
        let post = |h: &'static [(&'static str, &'static str)]| req("POST", "/api/admin/logout", h);
        assert_eq!(status(&admin, post(&[("x-forwarded-for", "192.168.1.20")])).await, StatusCode::FORBIDDEN);
        assert_eq!(
            status(
                &admin,
                post(&[("x-forwarded-for", "192.168.1.20"), ("x-dari-csrf", "1"), ("origin", "https://dari.example.org")])
            )
            .await,
            StatusCode::FORBIDDEN
        );
        // a portal session cookie is no admin session (no DB lookup happens for it)
        assert_eq!(
            status(&admin, req("GET", "/api/users", &[("x-forwarded-for", "192.168.1.20"), ("cookie", "dari_session=abc")])).await,
            StatusCode::UNAUTHORIZED
        );
        // and the admin cookie is no portal session
        let public = app(st);
        assert_eq!(status(&public, req("GET", "/api/me", &[("cookie", "__Host-dari_admin=abc")])).await, StatusCode::UNAUTHORIZED);
        // public CSRF origin is not the admin origin
        assert_eq!(
            status(
                &public,
                req("POST", "/api/logout", &[("x-dari-csrf", "1"), ("origin", "https://192.168.1.10:9443")])
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }
}
