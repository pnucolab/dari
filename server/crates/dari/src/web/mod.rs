//! HTTP plumbing: app assembly, client-IP + CSRF middleware.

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
use crate::oidc_glue::Identity;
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

pub fn app(state: Shared) -> Router {
    let oidc_state = Arc::new(dari_oidc::OidcState {
        pool: state.pool.clone(),
        config: dari_oidc::OidcConfig {
            issuer: state.cfg.public_url.clone(),
            secretbox_key: state.keys.oidc_secretbox,
        },
        identity: Arc::new(Identity(state.clone())),
    });
    Router::new()
        .merge(crate::api::router(state.clone()))
        .merge(dari_oidc::router(oidc_state))
        .route("/health", get(health))
        .route("/api/{*rest}", axum::routing::any(api_fallback))
        .layer(middleware::from_fn_with_state(state, edge))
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
