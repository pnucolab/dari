//! Back-channel endpoints: token (RFC 6749), userinfo (OIDC), revocation (RFC 7009),
//! introspection (RFC 7662).

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::{Postgres, Transaction};

use crate::claims::{self, has_scope};
use crate::clients::{self, Client};
use crate::error::{ApiError, Error};
use crate::keys::ACCESS_TOKEN_TYP;
use crate::{
    ACCESS_TOKEN_TTL_SECS, API_TOKEN_TTL_SECS, ID_TOKEN_TTL_SECS, IdentityProvider, Peer,
    REFRESH_TOKEN_TTL_SECS, S, UserClaims, crypto, params, scopes,
};

fn no_store(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

fn parse_body(body: &Bytes) -> Result<HashMap<String, String>, ApiError> {
    let s =
        std::str::from_utf8(body).map_err(|_| ApiError::invalid_request("body is not UTF-8"))?;
    params::parse_form(s).map_err(ApiError::invalid_request)
}

#[derive(Debug, sqlx::FromRow)]
struct TokenRow {
    token_hash: Vec<u8>,
    kind: String,
    client_id: i64,
    user_id: i64,
    scope: String,
    audience: Option<String>,
    auth_time: DateTime<Utc>,
    family: Vec<u8>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
}

macro_rules! token_cols {
    () => {
        "token_hash, kind, client_id, user_id, scope, audience, auth_time, family, created_at, expires_at, revoked_at"
    };
}

async fn revoke_family(
    tx: &mut Transaction<'_, Postgres>,
    family: &[u8],
) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE oauth_tokens SET revoked_at = now() WHERE family = $1 AND revoked_at IS NULL",
    )
    .bind(family)
    .execute(&mut **tx)
    .await?
    .rows_affected())
}

/// What to put into the new token set.
struct Grant<'a> {
    client: &'a Client,
    user: &'a UserClaims,
    /// Scope of the access token / id_token.
    scope: &'a str,
    /// Scope of the refresh token (the original grant; may be wider than `scope`).
    refresh_scope: &'a str,
    auth_time: DateTime<Utc>,
    family: &'a [u8],
    parent: Option<&'a [u8]>,
    nonce: Option<&'a str>,
    /// API the access token is for (see [`scopes::audience`]); `None` = DARI itself.
    audience: Option<&'a str>,
}

/// Insert a new access + refresh token and build the token response (with id_token for `openid`).
async fn issue_tokens<I: IdentityProvider>(
    ctx: &S<I>,
    tx: &mut Transaction<'_, Postgres>,
    g: Grant<'_>,
) -> Result<Value, Error> {
    let (access, access_ttl) = match g.audience {
        None => (crypto::new_token(), ACCESS_TOKEN_TTL_SECS),
        Some(aud) => {
            let claims = api_token_claims(
                ctx.issuer(),
                &g.client.client_id,
                g.user,
                g.scope,
                aud,
                g.auth_time,
                Utc::now(),
            );
            let jwt = ctx.keys.sign(ctx.pool(), ACCESS_TOKEN_TYP, &claims).await?;
            (jwt, API_TOKEN_TTL_SECS)
        }
    };
    let refresh = crypto::new_token();
    let insert = "INSERT INTO oauth_tokens (token_hash, kind, client_id, user_id, scope, auth_time, family, \
                  parent_hash, expires_at, audience) \
                  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(secs => $9), $10)";
    sqlx::query(insert)
        .bind(crypto::token_hash(&access))
        .bind("access")
        .bind(g.client.id)
        .bind(g.user.user_id)
        .bind(g.scope)
        .bind(g.auth_time)
        .bind(g.family)
        .bind(g.parent)
        .bind(access_ttl as f64)
        .bind(g.audience)
        .execute(&mut **tx)
        .await?;
    sqlx::query(insert)
        .bind(crypto::token_hash(&refresh))
        .bind("refresh")
        .bind(g.client.id)
        .bind(g.user.user_id)
        .bind(g.refresh_scope)
        .bind(g.auth_time)
        .bind(g.family)
        .bind(g.parent)
        .bind(REFRESH_TOKEN_TTL_SECS as f64)
        .bind(None::<&str>)
        .execute(&mut **tx)
        .await?;

    let mut resp = json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": access_ttl,
        "refresh_token": refresh,
        "scope": g.scope,
    });
    if has_scope(g.scope, "openid") {
        let claims = id_token_claims(
            ctx.issuer(),
            &g.client.client_id,
            g.user,
            g.scope,
            g.auth_time,
            g.nonce,
            &access,
            Utc::now(),
        );
        resp["id_token"] = json!(ctx.keys.sign(ctx.pool(), "JWT", &claims).await?);
    }
    Ok(resp)
}

/// Claims of an access token for an API (RFC 9068). `scope` holds only the API's scopes; what the
/// token says about the user depends on the identity scopes granted, as in an id_token.
fn api_token_claims(
    issuer: &str,
    client_id: &str,
    user: &UserClaims,
    scope: &str,
    audience: &str,
    auth_time: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Map<String, Value> {
    let api_scope: Vec<&str> = scope
        .split(' ')
        .filter(|s| !claims::SUPPORTED_SCOPES.contains(s))
        .collect();
    let mut m = claims::user_claims(user, scope);
    // a role in DARI, not in the API
    m.remove("dari_admin");
    m.insert("iss".into(), json!(issuer));
    m.insert("aud".into(), json!(audience));
    m.insert("client_id".into(), json!(client_id));
    m.insert("scope".into(), json!(api_scope.join(" ")));
    m.insert("iat".into(), json!(now.timestamp()));
    m.insert("exp".into(), json!(now.timestamp() + API_TOKEN_TTL_SECS));
    m.insert("auth_time".into(), json!(auth_time.timestamp()));
    m.insert(
        "jti".into(),
        json!(crypto::b64url(&crypto::random_bytes::<16>())),
    );
    m
}

/// Why API scopes of an existing grant cannot be used (any more).
enum ScopeDenied {
    /// The request is wrong, or the client lost the scope.
    Request(ApiError),
    /// The user is no longer in an allowed group.
    User,
}

/// Check the API scopes in `scope` against their current registration and return the audience.
async fn api_audience(
    pool: &sqlx::PgPool,
    client: &Client,
    user: &UserClaims,
    scope: &str,
    resource: Option<&str>,
) -> Result<Result<Option<String>, ScopeDenied>, Error> {
    let api = scopes::find(pool, scope).await?;
    let known = |s: &str| claims::SUPPORTED_SCOPES.contains(&s) || api.iter().any(|a| a.scope == s);
    if !scope.split(' ').all(known) {
        return Ok(Err(ScopeDenied::Request(
            ApiError::bad("invalid_scope").desc("scope no longer exists"),
        )));
    }
    if !scopes::user_allowed(user, &api) {
        return Ok(Err(ScopeDenied::User));
    }
    Ok(scopes::audience(client, &api, resource)
        .map_err(|(error, desc)| ScopeDenied::Request(ApiError::bad(error).desc(desc))))
}

const USER_LOST_SCOPE: &str = "user is not a member of a group allowed to use the granted scope";

/// Claims of an id_token.
#[allow(clippy::too_many_arguments)]
pub fn id_token_claims(
    issuer: &str,
    client_id: &str,
    user: &UserClaims,
    scope: &str,
    auth_time: DateTime<Utc>,
    nonce: Option<&str>,
    access_token: &str,
    now: DateTime<Utc>,
) -> Map<String, Value> {
    let mut m = claims::user_claims(user, scope);
    m.insert("iss".into(), json!(issuer));
    m.insert("aud".into(), json!(client_id));
    m.insert("azp".into(), json!(client_id));
    m.insert("iat".into(), json!(now.timestamp()));
    m.insert("exp".into(), json!(now.timestamp() + ID_TOKEN_TTL_SECS));
    m.insert("auth_time".into(), json!(auth_time.timestamp()));
    m.insert("at_hash".into(), json!(crypto::at_hash(access_token)));
    if let Some(n) = nonce {
        m.insert("nonce".into(), json!(n));
    }
    m
}

/// `POST /oauth/token` (application/x-www-form-urlencoded).
pub async fn token<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    Peer(peer): Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = ctx.identity().client_ip(&headers, peer);
    if ctx.rl_ip.check_key(&ip).is_err() {
        return ApiError::rate_limited().into_response();
    }
    let result = async {
        let form = parse_body(&body)?;
        let presented = clients::presented_credentials(&headers, &form)?;
        if ctx.rl_client.check_key(&presented.client_id).is_err() {
            return Err(ApiError::rate_limited());
        }
        let client = clients::authenticate(ctx.pool(), &headers, &form).await?;
        match form.get("grant_type").map(String::as_str) {
            Some("authorization_code") => authorization_code_grant(&ctx, &client, &form).await,
            Some("refresh_token") => refresh_token_grant(&ctx, &client, &form).await,
            None => Err(ApiError::invalid_request("grant_type is required")),
            Some(_) => Err(ApiError::bad("unsupported_grant_type")),
        }
    }
    .await;
    match result {
        Ok(v) => no_store(Json(v).into_response()),
        Err(e) => e.into_response(),
    }
}

#[derive(sqlx::FromRow)]
struct CodeRow {
    client_id: i64,
    user_id: i64,
    redirect_uri: String,
    scope: String,
    nonce: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
    auth_time: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

async fn authorization_code_grant<I: IdentityProvider>(
    ctx: &S<I>,
    client: &Client,
    form: &HashMap<String, String>,
) -> Result<Value, ApiError> {
    let code = form
        .get("code")
        .ok_or_else(|| ApiError::invalid_request("code is required"))?;
    let redirect_uri = form
        .get("redirect_uri")
        .ok_or_else(|| ApiError::invalid_request("redirect_uri is required"))?;
    let verifier = form
        .get("code_verifier")
        .ok_or_else(|| ApiError::invalid_request("code_verifier is required (PKCE)"))?;
    let code_hash = crypto::token_hash(code);

    let mut tx = ctx.pool().begin().await?;
    // Single use: consume atomically. The row lock serializes concurrent redemptions, so a
    // replay always observes the tokens committed by the first redemption.
    let row: Option<CodeRow> = sqlx::query_as(
        "UPDATE oauth_codes SET used_at = now() WHERE code_hash = $1 AND used_at IS NULL \
         RETURNING client_id, user_id, redirect_uri, scope, nonce, code_challenge, \
         code_challenge_method, auth_time, expires_at",
    )
    .bind(&code_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        // Replay of a used code → revoke everything issued from it (RFC 6749 §4.1.2).
        let used: Option<(i64, i64)> =
            sqlx::query_as("SELECT user_id, client_id FROM oauth_codes WHERE code_hash = $1")
                .bind(&code_hash)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some((user_id, client_db_id)) = used {
            let n = revoke_family(&mut tx, &code_hash).await?;
            tx.commit().await?;
            tracing::warn!(
                client_db_id,
                user_id,
                revoked = n,
                "authorization code replay detected"
            );
            ctx.identity()
                .audit(
                    user_id,
                    format!(
                        "SSO: authorization code replay detected for client {}; {n} token(s) revoked",
                        client.client_id
                    ),
                )
                .await;
        }
        return Err(ApiError::invalid_grant(
            "invalid, expired or used authorization code",
        ));
    };
    // Commit the consumption even if the checks below fail (the code is burnt either way).
    let fail = |tx: Transaction<'static, Postgres>, msg: &'static str| async move {
        tx.commit().await?;
        Err::<Value, ApiError>(ApiError::invalid_grant(msg))
    };
    if row.expires_at <= Utc::now() {
        return fail(tx, "authorization code expired").await;
    }
    if row.client_id != client.id {
        return fail(tx, "authorization code was issued to another client").await;
    }
    if &row.redirect_uri != redirect_uri {
        return fail(tx, "redirect_uri does not match the authorization request").await;
    }
    if !crypto::verify_pkce(verifier, &row.code_challenge, &row.code_challenge_method) {
        return fail(tx, "PKCE verification failed").await;
    }
    let Some(user) = ctx.identity().user_claims(row.user_id).await else {
        return fail(tx, "unknown user").await;
    };
    if let Err(d) = claims::check_access(client, &user) {
        tx.commit().await?;
        return Err(ApiError::invalid_grant(d.describe()));
    }
    let resource = form.get("resource").map(String::as_str);
    let audience = match api_audience(ctx.pool(), client, &user, &row.scope, resource).await? {
        Ok(a) => a,
        Err(ScopeDenied::User) => return fail(tx, USER_LOST_SCOPE).await,
        Err(ScopeDenied::Request(e)) => {
            tx.commit().await?;
            return Err(e);
        }
    };
    let resp = issue_tokens(
        ctx,
        &mut tx,
        Grant {
            client,
            user: &user,
            scope: &row.scope,
            refresh_scope: &row.scope,
            auth_time: row.auth_time,
            family: &code_hash,
            parent: None,
            nonce: row.nonce.as_deref(),
            audience: audience.as_deref(),
        },
    )
    .await?;
    tx.commit().await?;
    ctx.identity()
        .audit(
            user.user_id,
            format!(
                "SSO sign-in to {} ({}): {}",
                client.name, client.client_id, row.scope
            ),
        )
        .await;
    Ok(resp)
}

async fn refresh_token_grant<I: IdentityProvider>(
    ctx: &S<I>,
    client: &Client,
    form: &HashMap<String, String>,
) -> Result<Value, ApiError> {
    let presented = form
        .get("refresh_token")
        .ok_or_else(|| ApiError::invalid_request("refresh_token is required"))?;
    let hash = crypto::token_hash(presented);
    let mut tx = ctx.pool().begin().await?;
    let row: Option<TokenRow> = sqlx::query_as(concat!(
        "SELECT ",
        token_cols!(),
        " FROM oauth_tokens WHERE token_hash = $1 AND kind = 'refresh' FOR UPDATE"
    ))
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Err(ApiError::invalid_grant("invalid refresh token"));
    };
    if row.client_id != client.id {
        return Err(ApiError::invalid_grant("invalid refresh token"));
    }
    if row.revoked_at.is_some() {
        // A rotated (or revoked) refresh token was presented again: assume theft and revoke
        // the whole family, including the legitimately rotated successor.
        let n = revoke_family(&mut tx, &row.family).await?;
        tx.commit().await?;
        tracing::warn!(user_id = row.user_id, client = %client.client_id, revoked = n, "refresh token reuse detected");
        ctx.identity()
            .audit(
                row.user_id,
                format!(
                    "SSO: refresh token reuse detected for {} ({}); session revoked",
                    client.name, client.client_id
                ),
            )
            .await;
        return Err(ApiError::invalid_grant("invalid refresh token"));
    }
    if row.expires_at <= Utc::now() {
        return Err(ApiError::invalid_grant("refresh token expired"));
    }
    let scope = match form.get("scope") {
        None => row.scope.clone(),
        Some(s) => {
            let wanted = claims::normalize_scopes(s).join(" ");
            if wanted.is_empty() || !claims::scopes_subset(s, &row.scope) {
                return Err(ApiError::bad("invalid_scope"));
            }
            wanted
        }
    };
    let user = match ctx.identity().user_claims(row.user_id).await {
        Some(u) => u,
        None => {
            revoke_family(&mut tx, &row.family).await?;
            tx.commit().await?;
            return Err(ApiError::invalid_grant("unknown user"));
        }
    };
    if let Err(d) = claims::check_access(client, &user) {
        revoke_family(&mut tx, &row.family).await?;
        tx.commit().await?;
        return Err(ApiError::invalid_grant(d.describe()));
    }
    let resource = form.get("resource").map(String::as_str);
    let audience = match api_audience(ctx.pool(), client, &user, &scope, resource).await? {
        Ok(a) => a,
        Err(ScopeDenied::User) => {
            revoke_family(&mut tx, &row.family).await?;
            tx.commit().await?;
            return Err(ApiError::invalid_grant(USER_LOST_SCOPE));
        }
        Err(ScopeDenied::Request(e)) => return Err(e),
    };
    // Rotate: the presented token is spent.
    sqlx::query("UPDATE oauth_tokens SET revoked_at = now() WHERE token_hash = $1")
        .bind(&row.token_hash)
        .execute(&mut *tx)
        .await?;
    let resp = issue_tokens(
        ctx,
        &mut tx,
        Grant {
            client,
            user: &user,
            scope: &scope,
            refresh_scope: &row.scope,
            auth_time: row.auth_time,
            family: &row.family,
            parent: Some(&row.token_hash),
            nonce: None,
            audience: audience.as_deref(),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(resp)
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then(|| token.to_string())
}

fn invalid_token() -> ApiError {
    let mut e = ApiError::new(StatusCode::UNAUTHORIZED, "invalid_token");
    e.www_authenticate = Some("Bearer error=\"invalid_token\"");
    e
}

/// Look up an active token; returns the row and its client.
async fn active_token(
    pool: &sqlx::PgPool,
    token: &str,
) -> Result<Option<(TokenRow, Client)>, Error> {
    let row: Option<TokenRow> = sqlx::query_as(concat!(
        "SELECT ",
        token_cols!(),
        " FROM oauth_tokens WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now()"
    ))
    .bind(crypto::token_hash(token))
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let client: Option<Client> = sqlx::query_as(concat!(
        "SELECT ",
        crate::clients::client_cols!(),
        " FROM oauth_clients WHERE id = $1"
    ))
    .bind(row.client_id)
    .fetch_optional(pool)
    .await?;
    Ok(client.map(|c| (row, c)))
}

/// `GET|POST /oauth/userinfo` with `Authorization: Bearer <access_token>`.
pub async fn userinfo<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Some(token) = bearer(&headers) else {
        let mut e = ApiError::new(StatusCode::UNAUTHORIZED, "invalid_token");
        e.www_authenticate = Some("Bearer realm=\"dari\"");
        return Err(e);
    };
    let Some((row, client)) = active_token(ctx.pool(), &token).await? else {
        return Err(invalid_token());
    };
    // a token for an API is not valid here: the API could replay it
    if row.kind != "access" || row.audience.is_some() {
        return Err(invalid_token());
    }
    if !has_scope(&row.scope, "openid") {
        let mut e = ApiError::new(StatusCode::FORBIDDEN, "insufficient_scope");
        e.www_authenticate = Some("Bearer error=\"insufficient_scope\", scope=\"openid\"");
        return Err(e);
    }
    let Some(user) = ctx.identity().user_claims(row.user_id).await else {
        return Err(invalid_token());
    };
    if claims::check_access(&client, &user).is_err() {
        return Err(invalid_token());
    }
    Ok(no_store(
        Json(Value::Object(claims::user_claims(&user, &row.scope))).into_response(),
    ))
}

/// `POST /oauth/revoke` (RFC 7009). Always 200 for authenticated clients.
/// Revoking a refresh token revokes the whole grant (all its access and refresh tokens).
pub async fn revoke<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let form = parse_body(&body)?;
    let client = clients::authenticate(ctx.pool(), &headers, &form).await?;
    let token = form
        .get("token")
        .ok_or_else(|| ApiError::invalid_request("token is required"))?;
    let hash = crypto::token_hash(token);
    let mut tx = ctx.pool().begin().await?;
    let row: Option<(String, i64, Vec<u8>)> =
        sqlx::query_as("SELECT kind, client_id, family FROM oauth_tokens WHERE token_hash = $1")
            .bind(&hash)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some((kind, client_id, family)) = row
        && client_id == client.id
    {
        if kind == "refresh" {
            revoke_family(&mut tx, &family).await?;
        } else {
            sqlx::query("UPDATE oauth_tokens SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL")
                .bind(&hash)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(no_store(StatusCode::OK.into_response()))
}

/// `POST /oauth/introspect` (RFC 7662). Confidential clients only; a client can introspect
/// only tokens issued to itself (anything else is reported as inactive).
pub async fn introspect<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let form = parse_body(&body)?;
    // an API connected with oauth2: only tokens issued for it
    let presented = clients::presented_credentials(&headers, &form)?;
    if let Some(api) = scopes::resource_by_credentials(ctx.pool(), &presented.client_id, presented.secret.as_deref()).await? {
        if api.linked_at.is_none() {
            sqlx::query("UPDATE oauth_scopes SET linked_at = now() WHERE id = $1 AND linked_at IS NULL")
                .bind(api.id)
                .execute(ctx.pool())
                .await?;
        }
        return introspect_for(&ctx, &form, None, Some(&api)).await;
    }
    let client = clients::authenticate(ctx.pool(), &headers, &form).await?;
    if client.is_public {
        return Err(
            ApiError::invalid_client(false).desc("introspection requires a confidential client")
        );
    }
    introspect_for(&ctx, &form, Some(&client), None).await
}

/// Introspection for the client the token was issued to, or for the API it is for.
async fn introspect_for<I: IdentityProvider>(
    ctx: &S<I>,
    form: &HashMap<String, String>,
    client: Option<&Client>,
    api: Option<&scopes::ApiScope>,
) -> Result<Response, ApiError> {
    let token = form
        .get("token")
        .ok_or_else(|| ApiError::invalid_request("token is required"))?;
    let inactive = || no_store(Json(json!({ "active": false })).into_response());
    let Some((row, tclient)) = active_token(ctx.pool(), token).await? else {
        return Ok(inactive());
    };
    if client.is_some_and(|c| tclient.id != c.id) {
        return Ok(inactive());
    }
    if let Some(api) = api
        && (row.audience.as_deref() != Some(api.audience.as_str()) || !row.scope.split(' ').any(|s| s == api.scope))
    {
        return Ok(inactive());
    }
    let Some(user) = ctx.identity().user_claims(row.user_id).await else {
        return Ok(inactive());
    };
    if claims::check_access(&tclient, &user).is_err() {
        return Ok(inactive());
    }
    if row.audience.is_some()
        && api_audience(ctx.pool(), &tclient, &user, &row.scope, None)
            .await?
            .is_err()
    {
        return Ok(inactive());
    }
    let mut out = json!({
        "active": true,
        "scope": row.scope,
        "client_id": tclient.client_id,
        "username": user.username,
        "sub": user.user_id.to_string(),
        "aud": row.audience.as_ref().unwrap_or(&tclient.client_id),
        "iss": ctx.issuer(),
        "exp": row.expires_at.timestamp(),
        "iat": row.created_at.timestamp(),
        "auth_time": row.auth_time.timestamp(),
    });
    if row.kind == "access" {
        out["token_type"] = json!("Bearer");
    } else {
        out["token_type"] = json!("refresh_token");
    }
    Ok(no_store(Json(out).into_response()))
}
