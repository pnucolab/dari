//! Authorization endpoint (`GET /oauth/authorize`) and the SPA consent API
//! (`GET /api/oauth/consent-info`, `POST /api/oauth/consent`).

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::claims;
use crate::clients::{self, Client};
use crate::error::{ApiError, Error};
use crate::scopes::{self, ApiScope};
use crate::{
    CODE_TTL_SECS, IdentityProvider, MFA_MAX_AGE_SECS, S, SessionInfo, UserClaims, crypto, params,
};

/// Internal parameter added when the user is sent to log in again (`prompt=login`, `max_age`):
/// the login requirement is satisfied by a session authenticated at or after this unix time.
pub const REAUTH_PARAM: &str = "dari_reauth";

/// Outcome of processing an authorization request, other than success.
#[derive(Debug)]
pub enum Flow {
    /// The request cannot be trusted enough to redirect back (unknown client, bad redirect_uri).
    Bad {
        error: &'static str,
        description: String,
    },
    /// Send the browser here (an error response to the RP, or the SPA login / MFA / consent page).
    Redirect { reason: &'static str, url: String },
}

/// A validated authorization request.
#[derive(Debug)]
pub struct AuthRequest {
    pub params: HashMap<String, String>,
    pub client: Client,
    pub redirect_uri: String,
    pub state: Option<String>,
    /// Normalized, space separated.
    pub scope: String,
    /// The API scopes in `scope`.
    pub api_scopes: Vec<ApiScope>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub prompt: Vec<String>,
    pub max_age: Option<i64>,
    pub reauth_after: Option<i64>,
}

impl AuthRequest {
    fn prompt_has(&self, p: &str) -> bool {
        self.prompt.iter().any(|x| x == p)
    }

    /// Error response to the RP (RFC 6749 §4.1.2.1, RFC 9207 `iss`).
    fn rp_error(&self, issuer: &str, error: &'static str, description: &str) -> Flow {
        Flow::Redirect {
            reason: error,
            url: self.rp_error_url(issuer, error, description),
        }
    }

    fn rp_error_url(&self, issuer: &str, error: &str, description: &str) -> String {
        let mut pairs = vec![("error", error), ("error_description", description)];
        if let Some(s) = &self.state {
            pairs.push(("state", s));
        }
        pairs.push(("iss", issuer));
        params::append_query(&self.redirect_uri, &pairs)
    }

    fn authorize_path(&self) -> String {
        format!("/oauth/authorize?{}", params::to_query(&self.params))
    }
}

fn bad(error: &'static str, description: impl Into<String>) -> Flow {
    Flow::Bad {
        error,
        description: description.into(),
    }
}

/// Parse and validate the request. Errors before the redirect_uri is validated are `Flow::Bad`;
/// afterwards they are redirected to the client.
pub async fn validate_request(
    pool: &sqlx::PgPool,
    issuer: &str,
    query: &str,
) -> Result<Result<AuthRequest, Flow>, Error> {
    let params = match params::parse_form(query) {
        Ok(p) => p,
        Err(e) => return Ok(Err(bad("invalid_request", e))),
    };
    let Some(client_id) = params.get("client_id") else {
        return Ok(Err(bad("invalid_request", "client_id is required")));
    };
    let Some(client) = clients::find_by_client_id(pool, client_id).await? else {
        return Ok(Err(bad("invalid_client", "unknown client")));
    };
    let Some(redirect_uri) = params.get("redirect_uri").cloned() else {
        return Ok(Err(bad("invalid_request", "redirect_uri is required")));
    };
    if !params::redirect_uri_registered(&client.redirect_uris, &redirect_uri) {
        return Ok(Err(bad(
            "invalid_redirect_uri",
            "redirect_uri is not registered for this client",
        )));
    }
    let state = params.get("state").cloned();
    if state.as_ref().is_some_and(|s| s.len() > 2048) {
        return Ok(Err(bad("invalid_request", "state is too long")));
    }

    let mut req = AuthRequest {
        client,
        redirect_uri,
        state,
        scope: String::new(),
        api_scopes: vec![],
        nonce: params.get("nonce").cloned(),
        code_challenge: params.get("code_challenge").cloned().unwrap_or_default(),
        prompt: params
            .get("prompt")
            .map(|p| {
                p.split(' ')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        max_age: None,
        reauth_after: params.get(REAUTH_PARAM).and_then(|v| v.parse().ok()),
        params,
    };
    let p = &req.params;

    // From here on, errors go back to the client.
    if p.contains_key("request") {
        return Ok(Err(req.rp_error(
            issuer,
            "request_not_supported",
            "request objects are not supported",
        )));
    }
    if p.contains_key("request_uri") {
        return Ok(Err(req.rp_error(
            issuer,
            "request_uri_not_supported",
            "request_uri is not supported",
        )));
    }
    match p.get("response_type").map(String::as_str) {
        Some("code") => {}
        None => {
            return Ok(Err(req.rp_error(
                issuer,
                "invalid_request",
                "response_type is required",
            )));
        }
        Some(_) => {
            return Ok(Err(req.rp_error(
                issuer,
                "unsupported_response_type",
                "only response_type=code is supported",
            )));
        }
    }
    if p.get("response_mode").is_some_and(|m| m != "query") {
        return Ok(Err(req.rp_error(
            issuer,
            "invalid_request",
            "only response_mode=query is supported",
        )));
    }
    let resource = p.get("resource").map(String::as_str);
    let mut scope = claims::normalize_scopes(p.get("scope").map(String::as_str).unwrap_or(""));
    if scope.is_empty() && req.client.self_registered {
        // a client that does not name a scope gets those it registered for (at that API)
        scope = scopes::of_client(pool, &req.client, resource).await?;
    }
    let api_scopes = scopes::find(pool, &scope.join(" ")).await?;
    // unknown scopes are dropped
    scope.retain(|s| {
        claims::SUPPORTED_SCOPES.contains(&s.as_str()) || api_scopes.iter().any(|a| a.scope == *s)
    });
    if scope.is_empty() {
        return Ok(Err(req.rp_error(
            issuer,
            "invalid_scope",
            "no supported scope requested",
        )));
    }
    if req.client.self_registered && api_scopes.is_empty() {
        return Ok(Err(req.rp_error(
            issuer,
            "invalid_scope",
            "a self-registered client must request an API scope",
        )));
    }
    if let Err((error, description)) = scopes::audience(&req.client, &api_scopes, resource) {
        return Ok(Err(req.rp_error(issuer, error, description)));
    }
    match p.get("code_challenge_method").map(String::as_str) {
        Some("S256") => {}
        _ => {
            return Ok(Err(req.rp_error(
                issuer,
                "invalid_request",
                "PKCE is required: code_challenge_method must be S256",
            )));
        }
    }
    if !crypto::valid_s256_challenge(&req.code_challenge) {
        return Ok(Err(req.rp_error(
            issuer,
            "invalid_request",
            "invalid or missing code_challenge",
        )));
    }
    if req.nonce.as_ref().is_some_and(|n| n.len() > 512) {
        return Ok(Err(req.rp_error(
            issuer,
            "invalid_request",
            "nonce is too long",
        )));
    }
    if req.prompt_has("none") && req.prompt.len() > 1 {
        return Ok(Err(req.rp_error(
            issuer,
            "invalid_request",
            "prompt=none cannot be combined",
        )));
    }
    if let Some(m) = p.get("max_age") {
        match m.parse::<i64>() {
            Ok(v) if v >= 0 => req.max_age = Some(v),
            _ => {
                return Ok(Err(req.rp_error(
                    issuer,
                    "invalid_request",
                    "invalid max_age",
                )));
            }
        }
    }
    req.scope = scope.join(" ");
    req.api_scopes = api_scopes;
    Ok(Ok(req))
}

/// A validated request with an authenticated, authorized user (MFA satisfied).
pub struct Prepared {
    pub req: AuthRequest,
    pub session: SessionInfo,
    pub user: UserClaims,
}

/// Validation + login + access policy + MFA. Everything except consent.
async fn prepare<I: IdentityProvider>(
    ctx: &S<I>,
    query: &str,
    headers: &HeaderMap,
) -> Result<Result<Prepared, Flow>, Error> {
    let issuer = ctx.issuer();
    let req = match validate_request(ctx.pool(), issuer, query).await? {
        Ok(r) => r,
        Err(f) => return Ok(Err(f)),
    };
    let now = Utc::now();
    let session = ctx.identity().session(headers).await;

    let need_login = match &session {
        None => true,
        Some(s) => {
            let reauthed = req
                .reauth_after
                .is_some_and(|t| s.auth_time.timestamp() >= t);
            let too_old = req
                .max_age
                .is_some_and(|m| (now - s.auth_time).num_seconds() > m);
            !reauthed && (req.prompt_has("login") || too_old)
        }
    };
    let session = match session {
        Some(s) if !need_login => s,
        _ => {
            if req.prompt_has("none") {
                return Ok(Err(req.rp_error(
                    issuer,
                    "login_required",
                    "the user is not logged in",
                )));
            }
            let mut next = req.params.clone();
            let remaining: Vec<&String> = req.prompt.iter().filter(|p| *p != "login").collect();
            if remaining.is_empty() {
                next.remove("prompt");
            } else {
                next.insert(
                    "prompt".into(),
                    remaining
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            }
            next.insert(REAUTH_PARAM.into(), now.timestamp().to_string());
            let path = format!("/oauth/authorize?{}", params::to_query(&next));
            return Ok(Err(Flow::Redirect {
                reason: "login_required",
                url: format!("{issuer}/login?next={}", params::encode(&path)),
            }));
        }
    };

    let Some(user) = ctx.identity().user_claims(session.user_id).await else {
        return Ok(Err(req.rp_error(issuer, "access_denied", "unknown user")));
    };
    if let Err(d) = claims::check_access(&req.client, &user) {
        return Ok(Err(req.rp_error(issuer, "access_denied", d.describe())));
    }
    if !scopes::user_allowed(&user, &req.api_scopes) {
        return Ok(Err(req.rp_error(
            issuer,
            "access_denied",
            "user is not a member of a group allowed to use the requested scope",
        )));
    }
    if req.client.require_mfa {
        if !user.mfa_enrolled {
            return Ok(Err(req.rp_error(
                issuer,
                "access_denied",
                "this application requires two-factor authentication (TOTP), which is not set up",
            )));
        }
        let recent = session
            .mfa_at
            .is_some_and(|t| (now - t).num_seconds() <= MFA_MAX_AGE_SECS);
        if !recent {
            if req.prompt_has("none") {
                return Ok(Err(req.rp_error(
                    issuer,
                    "interaction_required",
                    "two-factor authentication required",
                )));
            }
            return Ok(Err(Flow::Redirect {
                reason: "mfa_required",
                url: format!(
                    "{issuer}/mfa?next={}",
                    params::encode(&req.authorize_path())
                ),
            }));
        }
    }
    Ok(Ok(Prepared { req, session, user }))
}

async fn has_consent(
    pool: &sqlx::PgPool,
    user_id: i64,
    client_id: i64,
    scope: &str,
) -> Result<bool, Error> {
    let granted: Option<String> = sqlx::query_scalar(
        "SELECT scope FROM oauth_consents WHERE user_id = $1 AND client_id = $2",
    )
    .bind(user_id)
    .bind(client_id)
    .fetch_optional(pool)
    .await?;
    Ok(granted.is_some_and(|g| claims::scopes_subset(scope, &g)))
}

async fn record_consent(
    pool: &sqlx::PgPool,
    user_id: i64,
    client_id: i64,
    scope: &str,
) -> Result<(), Error> {
    let mut tx = pool.begin().await?;
    let granted: Option<String> = sqlx::query_scalar(
        "SELECT scope FROM oauth_consents WHERE user_id = $1 AND client_id = $2 FOR UPDATE",
    )
    .bind(user_id)
    .bind(client_id)
    .fetch_optional(&mut *tx)
    .await?;
    let merged = claims::scopes_union(granted.as_deref().unwrap_or(""), scope);
    sqlx::query(
        "INSERT INTO oauth_consents (user_id, client_id, scope, granted_at) VALUES ($1, $2, $3, now()) \
         ON CONFLICT (user_id, client_id) DO UPDATE SET scope = EXCLUDED.scope, granted_at = now()",
    )
    .bind(user_id)
    .bind(client_id)
    .bind(&merged)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Store a new single-use authorization code and build the success redirect.
async fn issue_code(pool: &sqlx::PgPool, issuer: &str, p: &Prepared) -> Result<String, Error> {
    let code = crypto::new_token();
    sqlx::query(
        "INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce, \
         code_challenge, code_challenge_method, auth_time, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'S256', $8, now() + make_interval(secs => $9))",
    )
    .bind(crypto::token_hash(&code))
    .bind(p.req.client.id)
    .bind(p.user.user_id)
    .bind(&p.req.redirect_uri)
    .bind(&p.req.scope)
    .bind(&p.req.nonce)
    .bind(&p.req.code_challenge)
    .bind(p.session.auth_time)
    .bind(CODE_TTL_SECS as f64)
    .execute(pool)
    .await?;
    let mut pairs = vec![("code", code.as_str())];
    if let Some(s) = &p.req.state {
        pairs.push(("state", s));
    }
    pairs.push(("iss", issuer));
    Ok(params::append_query(&p.req.redirect_uri, &pairs))
}

fn redirect(url: &str) -> Response {
    let mut r = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(url) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Error page for requests that cannot be redirected back to the client.
pub fn error_page(error: &str, description: &str) -> Response {
    let body = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Sign-in error</title></head>\
         <body><h1>Sign-in request rejected</h1><p><code>{}</code>: {}</p>\
         <p>Please contact the administrator of the application you came from.</p></body></html>",
        html_escape(error),
        html_escape(description)
    );
    let mut r = (StatusCode::BAD_REQUEST, axum::response::Html(body)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `GET /oauth/authorize`
pub async fn authorize<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let p = match prepare(&ctx, query.as_deref().unwrap_or(""), &headers).await? {
        Ok(p) => p,
        Err(Flow::Bad { error, description }) => return Ok(error_page(error, &description)),
        Err(Flow::Redirect { url, .. }) => return Ok(redirect(&url)),
    };
    let issuer = ctx.issuer();
    let need_consent = p.req.prompt_has("consent")
        || (!p.req.client.skip_consent
            && !has_consent(ctx.pool(), p.user.user_id, p.req.client.id, &p.req.scope).await?);
    if need_consent {
        if p.req.prompt_has("none") {
            let url = p
                .req
                .rp_error_url(issuer, "consent_required", "user consent is required");
            return Ok(redirect(&url));
        }
        return Ok(redirect(&format!(
            "{issuer}/consent?{}",
            params::to_query(&p.req.params)
        )));
    }
    let url = issue_code(ctx.pool(), issuer, &p).await?;
    Ok(redirect(&url))
}

fn flow_to_api(f: Flow) -> ApiError {
    match f {
        Flow::Bad { error, description } => ApiError::bad(error).desc(description),
        Flow::Redirect { reason, url } => {
            let mut e = ApiError::bad(reason);
            e.description = Some(url);
            e
        }
    }
}

/// `GET /api/oauth/consent-info?<authorize query>` →
/// `{client_name, client_id, scopes, scope_names:{<API scope>: name}, user:{username,name},
/// redirect_origin}` (`redirect_origin`: only for self-registered clients, else null).
/// Errors: 400 `{error, error_description}`; when the browser must go somewhere else first
/// (login, MFA, or an error redirect to the RP) the error is e.g. `login_required` and
/// `redirect` holds the absolute URL to navigate to.
pub async fn consent_info<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let p = match prepare(&ctx, query.as_deref().unwrap_or(""), &headers).await? {
        Ok(p) => p,
        Err(Flow::Redirect { reason, url }) => {
            let body = json!({ "error": reason, "redirect": url });
            return Ok((StatusCode::BAD_REQUEST, Json(body)).into_response());
        }
        Err(f) => return Err(flow_to_api(f)),
    };
    let scopes: Vec<&str> = p.req.scope.split(' ').collect();
    let scope_names: HashMap<&str, &str> = p
        .req
        .api_scopes
        .iter()
        .map(|s| (s.scope.as_str(), s.name.as_str()))
        .collect();
    // anyone can register a client under any name: say where the user will be sent
    let redirect_origin = p
        .req
        .client
        .self_registered
        .then(|| params::uri_origin(&p.req.redirect_uri));
    Ok(Json(json!({
        "client_name": p.req.client.name,
        "redirect_origin": redirect_origin,
        "client_id": p.req.client.client_id,
        "scopes": scopes,
        "scope_names": scope_names,
        "user": { "username": p.user.username, "name": p.user.name },
    }))
    .into_response())
}

#[derive(Deserialize)]
struct ConsentBody {
    request: String,
    approve: bool,
}

/// `POST /api/oauth/consent {request:"<authorize query>", approve}` → `{redirect:"<absolute URL>"}`.
pub async fn consent<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let body: ConsentBody = serde_json::from_slice(&body)
        .map_err(|_| ApiError::invalid_request("expected {request, approve}"))?;
    let query = body.request.trim_start_matches('?');
    let issuer = ctx.issuer();
    let p = match prepare(&ctx, query, &headers).await? {
        Ok(p) => p,
        Err(Flow::Redirect { url, .. }) => return Ok(Json(json!({ "redirect": url }))),
        Err(f) => return Err(flow_to_api(f)),
    };
    if !body.approve {
        let url = p
            .req
            .rp_error_url(issuer, "access_denied", "the user denied the request");
        return Ok(Json(json!({ "redirect": url })));
    }
    record_consent(ctx.pool(), p.user.user_id, p.req.client.id, &p.req.scope).await?;
    ctx.identity()
        .audit(
            p.user.user_id,
            format!(
                "SSO consent granted to {} ({}): {}",
                p.req.client.name, p.req.client.client_id, p.req.scope
            ),
        )
        .await;
    let url = issue_code(ctx.pool(), issuer, &p).await?;
    Ok(Json(json!({ "redirect": url })))
}
