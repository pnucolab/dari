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
use crate::{IdentityProvider, S, UserClaims, params};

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
    let row: Option<ApiScope> = sqlx::query_as(
        "INSERT INTO oauth_scopes (scope, name, audience, allowed_groups, self_registration) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (scope) DO NOTHING RETURNING *",
    )
    .bind(scope)
    .bind(&v.name)
    .bind(&v.audience)
    .bind(&v.allowed_groups)
    .bind(input.self_registration.unwrap_or(false))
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
    Ok(Json(scope_json(&row, &groups)))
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
    let scope: Option<String> = sqlx::query_scalar(
        "UPDATE oauth_scopes SET name = $2, audience = $3, allowed_groups = $4, \
         self_registration = COALESCE($5, self_registration) WHERE id = $1 \
         RETURNING scope",
    )
    .bind(id)
    .bind(&v.name)
    .bind(&v.audience)
    .bind(&v.allowed_groups)
    .bind(input.self_registration)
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
