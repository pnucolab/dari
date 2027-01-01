//! API scopes: permissions of other applications that accept tokens issued by DARI.
//!
//! An administrator registers a scope with the resource URI of the API it belongs to and,
//! optionally, the groups whose members may hold it, and then allows individual clients to
//! request it. An access token granted such a scope is a JWT (RFC 9068) whose audience is that
//! API, which verifies it with the published JWKS. Because it is verified offline it lives only
//! [`crate::API_TOKEN_TTL_SECS`]; client, user and groups are checked again at every refresh.

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::claims::SUPPORTED_SCOPES;
use crate::clients::{self, Client};
use crate::error::ApiError;
use crate::{IdentityProvider, S, UserClaims, crypto, params};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ApiScope {
    pub id: i64,
    pub scope: String,
    pub name: String,
    pub audience: String,
    pub allowed_groups: Option<Vec<i64>>,
    /// Clients may register themselves for this scope.
    pub self_registration: bool,
    pub created_at: DateTime<Utc>,
    /// How the API is connected: `bearer` or `oauth2` (see migration 2004).
    pub link_mode: String,
    /// Tokens for the scope are issued only once the API is connected.
    pub linked_at: Option<DateTime<Utc>>,
    /// `oauth2`: the API's credentials for the introspection endpoint.
    pub resource_client_id: Option<String>,
    pub resource_secret_hash: Option<Vec<u8>>,
}

/// Where an API is connected with a bearer token: `<origin of its URL>/.well-known/oauth-issuer-link`.
pub fn link_url(audience: &str) -> Option<String> {
    let u = url::Url::parse(audience).ok()?;
    Some(format!("{}/.well-known/oauth-issuer-link", u.origin().ascii_serialization()))
}

/// Present the API's bearer token at its link endpoint; the API must confirm this issuer, its
/// resource URL and the scope.
async fn connect<I: IdentityProvider>(ctx: &S<I>, audience: &str, scope: &str, token: &str) -> Result<(), ApiError> {
    let failed = |d: String| ApiError::bad("link_failed").desc(d);
    let url = link_url(audience).ok_or_else(|| ApiError::bad("invalid_audience"))?;
    let body = json!({ "issuer": ctx.issuer(), "resource": audience, "scope": scope });
    let (status, answer) = ctx.identity().post_json(&url, token, body).await.map_err(failed)?;
    if status != 200 {
        return Err(failed(format!("{url} answered {status}")));
    }
    let resource_ok = answer.get("resource").and_then(Value::as_str) == Some(audience);
    let scope_ok = answer
        .get("scopes_supported")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|s| s.as_str() == Some(scope)));
    if answer.get("linked") != Some(&Value::Bool(true)) || !resource_ok || !scope_ok {
        return Err(failed(format!("{url} did not confirm {audience} / {scope}")));
    }
    Ok(())
}

/// The API scope whose introspection credentials are `client_id` / `secret` (mode `oauth2`).
pub(crate) async fn resource_by_credentials(
    pool: &PgPool,
    client_id: &str,
    secret: Option<&str>,
) -> Result<Option<ApiScope>, sqlx::Error> {
    let Some(secret) = secret else { return Ok(None) };
    let row: Option<ApiScope> = sqlx::query_as("SELECT * FROM oauth_scopes WHERE link_mode = 'oauth2' AND resource_client_id = $1")
        .bind(client_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.filter(|s| s.resource_secret_hash.as_deref().is_some_and(|h| crate::crypto::verify_secret(secret, h))))
}

/// The registered API scopes among `scope` (space separated), sorted by scope.
pub async fn find(pool: &PgPool, scope: &str) -> Result<Vec<ApiScope>, sqlx::Error> {
    let wanted: Vec<&str> = scope
        .split(' ')
        .filter(|s| !s.is_empty() && !SUPPORTED_SCOPES.contains(s))
        .collect();
    if wanted.is_empty() {
        return Ok(vec![]);
    }
    sqlx::query_as("SELECT * FROM oauth_scopes WHERE scope = ANY($1) ORDER BY scope")
        .bind(&wanted)
        .fetch_all(pool)
        .await
}

/// The scopes a client may request, only those of the API `resource` if given.
pub async fn of_client(
    pool: &PgPool,
    client: &Client,
    resource: Option<&str>,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT scope FROM oauth_scopes WHERE id = ANY($1) AND ($2::text IS NULL OR audience = $2) \
         ORDER BY scope",
    )
    .bind(&client.api_scopes)
    .bind(resource)
    .fetch_all(pool)
    .await
}

/// The API the token is for (`None`: no API scope, i.e. a token for DARI itself).
/// `resource` is the RFC 8707 parameter; it is optional but has to match. Errors are
/// `(error code, description)`.
pub fn audience(
    client: &Client,
    api: &[ApiScope],
    resource: Option<&str>,
) -> Result<Option<String>, (&'static str, &'static str)> {
    let allowed = |s: &ApiScope| {
        client.api_scopes.contains(&s.id) && (s.self_registration || !client.self_registered)
    };
    if !api.iter().all(allowed) {
        return Err(("invalid_scope", "scope is not allowed for this client"));
    }
    if api.iter().any(|s| s.linked_at.is_none()) {
        return Err(("invalid_scope", "the API of this scope is not connected"));
    }
    let aud = api.first().map(|s| s.audience.as_str());
    if api.iter().any(|s| Some(s.audience.as_str()) != aud) {
        return Err((
            "invalid_scope",
            "scopes of different APIs cannot be combined",
        ));
    }
    if resource.is_some() && resource != aud {
        return Err((
            "invalid_target",
            "resource does not match the requested scopes",
        ));
    }
    Ok(aud.map(str::to_string))
}

/// Whether the user may hold all of these scopes (group restriction).
pub fn user_allowed(user: &UserClaims, api: &[ApiScope]) -> bool {
    api.iter().all(|s| match &s.allowed_groups {
        None => true,
        Some(allowed) => user.group_ids.iter().any(|g| allowed.contains(g)),
    })
}

/// id → scope of all API scopes.
pub(crate) async fn names(pool: &PgPool) -> Result<HashMap<i64, String>, sqlx::Error> {
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, scope FROM oauth_scopes")
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().collect())
}

/// Resolve scopes to ids; unknown ones are an error.
pub(crate) async fn ids(pool: &PgPool, scopes: &[String]) -> Result<Vec<i64>, ApiError> {
    let mut wanted: Vec<&str> = scopes.iter().map(|s| s.trim()).collect();
    wanted.sort_unstable();
    wanted.dedup();
    let rows: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, scope FROM oauth_scopes WHERE scope = ANY($1) ORDER BY id")
            .bind(&wanted)
            .fetch_all(pool)
            .await?;
    if let Some(missing) = wanted.iter().find(|w| !rows.iter().any(|(_, n)| n == *w)) {
        return Err(ApiError::bad("unknown_scope").desc(missing.to_string()));
    }
    Ok(rows.into_iter().map(|(id, _)| id).collect())
}

// ---------------------------------------------------------------------------------------------
// Admin API
// ---------------------------------------------------------------------------------------------

/// RFC 6749 §3.3 scope-token, not one of the built-in scopes.
fn valid_scope(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
        && !SUPPORTED_SCOPES.contains(&s)
}

#[derive(Debug, Deserialize)]
struct ScopeInput {
    #[serde(default, deserialize_with = "clients::de_id")]
    id: Option<i64>,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    audience: String,
    #[serde(default)]
    allowed_groups: Option<Vec<String>>,
    /// Absent in an update = unchanged.
    #[serde(default)]
    self_registration: Option<bool>,
    /// `bearer` (default) or `oauth2`; fixed once created.
    #[serde(default)]
    link_mode: Option<String>,
    /// `bearer`: the API's token, presented to connect (again); never stored.
    #[serde(default)]
    link_token: Option<String>,
}

struct Validated {
    name: String,
    audience: String,
    allowed_groups: Option<Vec<i64>>,
}

async fn validate(pool: &PgPool, input: &ScopeInput) -> Result<Validated, ApiError> {
    let name = input.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::bad("invalid_name"));
    }
    let audience = input.audience.trim().to_string();
    if !params::valid_registered_uri(&audience) {
        return Err(ApiError::bad("invalid_audience"));
    }
    let allowed_groups = match &input.allowed_groups {
        None => None,
        Some(names) if names.is_empty() => None,
        Some(names) => Some(clients::group_ids(pool, names).await?),
    };
    Ok(Validated {
        name,
        audience,
        allowed_groups,
    })
}

fn parse<T: serde::de::DeserializeOwned>(query: Option<&str>, body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_value(clients::merged_params(query, body)?)
        .map_err(|_| ApiError::invalid_request("invalid scope"))
}

fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_found")
}

fn scope_json(s: &ApiScope, groups: &HashMap<i64, String>) -> Value {
    let allowed: Vec<&String> = s
        .allowed_groups
        .iter()
        .flatten()
        .filter_map(|id| groups.get(id))
        .collect();
    json!({
        "id": s.id,
        "scope": s.scope,
        "name": s.name,
        "audience": s.audience,
        "restricted": s.allowed_groups.is_some(),
        "allowed_groups": allowed,
        "self_registration": s.self_registration,
        "created_at": s.created_at,
        "link_mode": s.link_mode,
        "linked_at": s.linked_at,
        "link_url": if s.link_mode == "bearer" { link_url(&s.audience) } else { None },
        "resource_client_id": s.resource_client_id,
    })
}

fn group_ids_of(scopes: &[ApiScope]) -> Vec<i64> {
    scopes
        .iter()
        .flat_map(|s| s.allowed_groups.iter().flatten().copied())
        .collect()
}

/// `GET /api/oauth/scopes`
pub async fn list<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    clients::require_admin(&ctx, &headers).await?;
    let scopes: Vec<ApiScope> = sqlx::query_as("SELECT * FROM oauth_scopes ORDER BY scope")
        .fetch_all(ctx.pool())
        .await?;
    let groups = clients::group_names(ctx.pool(), group_ids_of(&scopes)).await?;
    Ok(Json(Value::Array(
        scopes.iter().map(|s| scope_json(s, &groups)).collect(),
    )))
}

/// `POST /api/oauth/scopes`
pub async fn create<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let admin = clients::require_admin(&ctx, &headers).await?;
    let input: ScopeInput = parse(query.as_deref(), &body)?;
    let scope = input.scope.trim();
    if !valid_scope(scope) {
        return Err(ApiError::bad("invalid_scope"));
    }
    let v = validate(ctx.pool(), &input).await?;
    let mode = input.link_mode.as_deref().unwrap_or("bearer");
    let token = input.link_token.as_deref().map(str::trim).filter(|t| !t.is_empty());
    let (linked, client_id, secret) = match mode {
        "bearer" => {
            let token = token.ok_or_else(|| ApiError::bad("link_token_required"))?;
            let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM oauth_scopes WHERE scope = $1)")
                .bind(scope)
                .fetch_one(ctx.pool())
                .await?;
            if exists {
                return Err(ApiError::bad("conflict"));
            }
            connect(&ctx, &v.audience, scope, token).await?;
            (true, None, None)
        }
        "oauth2" => {
            let id = format!("rs-{}", &crypto::new_token()[..22]);
            (false, Some(id), Some(crypto::new_token()))
        }
        _ => return Err(ApiError::bad("invalid_link_mode")),
    };
    let row: Option<ApiScope> = sqlx::query_as(
        "INSERT INTO oauth_scopes (scope, name, audience, allowed_groups, self_registration, link_mode, linked_at, \
             resource_client_id, resource_secret_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $7 THEN now() END, $8, $9) \
         ON CONFLICT (scope) DO NOTHING RETURNING *",
    )
    .bind(scope)
    .bind(&v.name)
    .bind(&v.audience)
    .bind(&v.allowed_groups)
    .bind(input.self_registration.unwrap_or(false))
    .bind(mode)
    .bind(linked)
    .bind(&client_id)
    .bind(secret.as_deref().map(crypto::token_hash))
    .fetch_optional(ctx.pool())
    .await?;
    let row = row.ok_or_else(|| ApiError::bad("conflict"))?;
    ctx.identity()
        .audit(
            admin.user_id,
            format!(
                "OAuth API scope created: {} for {}",
                row.scope, row.audience
            ),
        )
        .await;
    let groups = clients::group_names(ctx.pool(), group_ids_of(std::slice::from_ref(&row))).await?;
    let mut out = scope_json(&row, &groups);
    // the API's secret is shown exactly once
    if let Some(s) = secret {
        out["resource_client_secret"] = json!(s);
    }
    Ok(Json(out))
}

/// `PUT /api/oauth/scopes {id, name, audience, allowed_groups}` → `{success:true}`.
/// The scope itself cannot be changed: users consented to it by that name.
pub async fn update<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let admin = clients::require_admin(&ctx, &headers).await?;
    let input: ScopeInput = parse(query.as_deref(), &body)?;
    let id = input
        .id
        .ok_or_else(|| ApiError::invalid_request("id required"))?;
    let v = validate(ctx.pool(), &input).await?;
    let current: Option<ApiScope> = sqlx::query_as("SELECT * FROM oauth_scopes WHERE id = $1")
        .bind(id)
        .fetch_optional(ctx.pool())
        .await?;
    let current = current.ok_or_else(not_found)?;
    let token = input.link_token.as_deref().map(str::trim).filter(|t| !t.is_empty());
    // true: connected now; false: disconnected; None: as it was
    let linked: Option<bool> = if current.link_mode == "bearer" {
        match token {
            Some(t) => {
                connect(&ctx, &v.audience, &current.scope, t).await?;
                Some(true)
            }
            None if v.audience != current.audience => Some(false),
            None => None,
        }
    } else {
        (v.audience != current.audience).then_some(false)
    };
    let scope: Option<String> = sqlx::query_scalar(
        "UPDATE oauth_scopes SET name = $2, audience = $3, allowed_groups = $4, \
         self_registration = COALESCE($5, self_registration), \
         linked_at = CASE WHEN $6 IS NULL THEN linked_at WHEN $6 THEN now() END WHERE id = $1 \
         RETURNING scope",
    )
    .bind(id)
    .bind(&v.name)
    .bind(&v.audience)
    .bind(&v.allowed_groups)
    .bind(input.self_registration)
    .bind(linked)
    .fetch_optional(ctx.pool())
    .await?;
    let scope = scope.ok_or_else(not_found)?;
    ctx.identity()
        .audit(
            admin.user_id,
            format!("OAuth API scope updated: {scope} for {}", v.audience),
        )
        .await;
    Ok(Json(json!({ "success": true })))
}

/// `DELETE /api/oauth/scopes?id=` → `{success:true}`. Grants that include the scope end, so that
/// a scope registered later under the same name does not inherit them.
pub async fn delete<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let admin = clients::require_admin(&ctx, &headers).await?;
    let input: ScopeInput = parse(query.as_deref(), &body)?;
    let id = input
        .id
        .ok_or_else(|| ApiError::invalid_request("id required"))?;
    let mut tx = ctx.pool().begin().await?;
    let scope: Option<String> =
        sqlx::query_scalar("DELETE FROM oauth_scopes WHERE id = $1 RETURNING scope")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let scope = scope.ok_or_else(not_found)?;
    sqlx::query(
        "UPDATE oauth_clients SET api_scopes = array_remove(api_scopes, $1) \
         WHERE $1 = ANY(api_scopes)",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    for sql in [
        "DELETE FROM oauth_codes WHERE $1 = ANY(string_to_array(scope, ' '))",
        "UPDATE oauth_tokens SET revoked_at = now() \
         WHERE revoked_at IS NULL AND $1 = ANY(string_to_array(scope, ' '))",
        "UPDATE oauth_consents \
         SET scope = array_to_string(array_remove(string_to_array(scope, ' '), $1), ' ') \
         WHERE $1 = ANY(string_to_array(scope, ' '))",
    ] {
        sqlx::query(sql).bind(&scope).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    ctx.identity()
        .audit(admin.user_id, format!("OAuth API scope deleted: {scope}"))
        .await;
    Ok(Json(json!({ "success": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_syntax() {
        for ok in ["wiki.edit", "repo:write", "https://api.example.org/x"] {
            assert!(valid_scope(ok), "{ok}");
        }
        for bad in [
            "",
            "a b",
            "a\"b",
            "a\\b",
            "한글",
            "openid",
            "offline_access",
        ] {
            assert!(!valid_scope(bad), "{bad}");
        }
        assert!(!valid_scope(&"x".repeat(101)));
    }
}
