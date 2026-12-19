//! OAuth clients: model, client authentication, admin CRUD API (`/api/oauth/clients`).

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::error::ApiError;
use crate::{IdentityProvider, S, UserClaims, crypto, params, scopes};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Client {
    pub id: i64,
    pub client_id: String,
    pub secret_hash: Option<Vec<u8>>,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub is_public: bool,
    pub require_mfa: bool,
    pub skip_consent: bool,
    pub allowed_groups: Option<Vec<i64>>,
    /// `oauth_scopes.id` the client may request.
    pub api_scopes: Vec<i64>,
    /// Registered by itself (see [`crate::register`]), not by an administrator.
    pub self_registered: bool,
    pub created_at: DateTime<Utc>,
}

/// Column list of [`Client`] (a macro so that queries stay `&'static str` literals).
macro_rules! client_cols {
    () => {
        "id, client_id, secret_hash, name, redirect_uris, post_logout_redirect_uris, \
         is_public, require_mfa, skip_consent, allowed_groups, api_scopes, self_registered, created_at"
    };
}
pub(crate) use client_cols;

pub async fn find_by_client_id(
    pool: &PgPool,
    client_id: &str,
) -> Result<Option<Client>, sqlx::Error> {
    if client_id.is_empty() || client_id.len() > 128 {
        return Ok(None);
    }
    sqlx::query_as::<_, Client>(concat!(
        "SELECT ",
        client_cols!(),
        " FROM oauth_clients WHERE client_id = $1"
    ))
    .bind(client_id)
    .fetch_optional(pool)
    .await
}

async fn find_by_id(pool: &PgPool, id: i64) -> Result<Option<Client>, sqlx::Error> {
    sqlx::query_as::<_, Client>(concat!(
        "SELECT ",
        client_cols!(),
        " FROM oauth_clients WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await
}

// ---------------------------------------------------------------------------------------------
// Client authentication (token / revocation / introspection endpoints)
// ---------------------------------------------------------------------------------------------

/// Credentials as presented by the client, before lookup.
#[derive(Debug, PartialEq, Eq)]
pub struct Presented {
    pub client_id: String,
    pub secret: Option<String>,
    pub basic: bool,
}

/// Extract client credentials: `client_secret_basic` (RFC 6749 §2.3.1, form-urlencoded inside
/// Basic), `client_secret_post`, or `none` (client_id only). Using more than one method is an error.
pub fn presented_credentials(
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> Result<Presented, ApiError> {
    let basic = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            scheme
                .eq_ignore_ascii_case("basic")
                .then(|| rest.trim().to_string())
        });
    if let Some(b64) = basic {
        let raw = STANDARD
            .decode(b64)
            .map_err(|_| ApiError::invalid_client(true))?;
        let raw = String::from_utf8(raw).map_err(|_| ApiError::invalid_client(true))?;
        let (id, secret) = raw
            .split_once(':')
            .ok_or_else(|| ApiError::invalid_client(true))?;
        let dec = |s: &str| -> String {
            url::form_urlencoded::parse(format!("x={s}").as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        };
        let (id, secret) = (dec(id), dec(secret));
        if form.contains_key("client_secret") {
            return Err(ApiError::invalid_request(
                "more than one client authentication method",
            ));
        }
        if form.get("client_id").is_some_and(|f| *f != id) {
            return Err(ApiError::invalid_request("client_id mismatch"));
        }
        if id.is_empty() {
            return Err(ApiError::invalid_client(true));
        }
        return Ok(Presented {
            client_id: id,
            secret: (!secret.is_empty()).then_some(secret),
            basic: true,
        });
    }
    let client_id = form
        .get("client_id")
        .cloned()
        .ok_or_else(|| ApiError::invalid_client(false).desc("client authentication required"))?;
    Ok(Presented {
        client_id,
        secret: form.get("client_secret").cloned(),
        basic: false,
    })
}

/// Check presented credentials against a client: confidential clients need the right secret
/// (SHA-256 compared in constant time); public clients must not send one.
pub fn verify_credentials(client: &Client, p: &Presented) -> bool {
    if client.is_public {
        return p.secret.is_none();
    }
    match (&client.secret_hash, &p.secret) {
        (Some(hash), Some(secret)) => crypto::verify_secret(secret, hash),
        _ => false,
    }
}

/// Authenticate the calling client of a back-channel endpoint.
pub async fn authenticate(
    pool: &PgPool,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> Result<Client, ApiError> {
    let p = presented_credentials(headers, form)?;
    let client = find_by_client_id(pool, &p.client_id).await?;
    match client {
        Some(c) if verify_credentials(&c, &p) => Ok(c),
        _ => {
            // Equalize timing a little for unknown clients.
            if let Some(s) = &p.secret {
                let _ = crypto::token_hash(s);
            }
            Err(ApiError::invalid_client(p.basic))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Admin API
// ---------------------------------------------------------------------------------------------

pub(crate) async fn require_admin<I: IdentityProvider>(
    ctx: &S<I>,
    headers: &HeaderMap,
) -> Result<UserClaims, ApiError> {
    let session = ctx
        .identity()
        .session(headers)
        .await
        .ok_or_else(ApiError::unauthorized)?;
    let user = ctx
        .identity()
        .user_claims(session.user_id)
        .await
        .ok_or_else(ApiError::unauthorized)?;
    if !(user.is_active && user.is_staff) {
        return Err(ApiError::forbidden());
    }
    Ok(user)
}

/// Accepts an integer or a string containing one (ids may come from the query string).
pub(crate) fn de_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    match Option::<Value>::deserialize(d)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("id")),
        Some(Value::String(s)) => s.trim().parse().map(Some).map_err(serde::de::Error::custom),
        _ => Err(serde::de::Error::custom("id")),
    }
}

#[derive(Debug, Deserialize)]
struct ClientInput {
    #[serde(default, deserialize_with = "de_id")]
    id: Option<i64>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    is_public: bool,
    #[serde(default)]
    require_mfa: bool,
    #[serde(default)]
    skip_consent: bool,
    #[serde(default)]
    allowed_groups: Option<Vec<String>>,
    /// Absent in an update = unchanged.
    #[serde(default)]
    api_scopes: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct IdInput {
    #[serde(default, deserialize_with = "de_id")]
    id: Option<i64>,
}

/// Query parameters merged with a JSON object body (body wins).
pub(crate) fn merged_params(query: Option<&str>, body: &Bytes) -> Result<Value, ApiError> {
    let mut obj = serde_json::Map::new();
    if let Some(q) = query {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            obj.insert(k.into_owned(), Value::String(v.into_owned()));
        }
    }
    if !body.is_empty() {
        match serde_json::from_slice::<Value>(body) {
            Ok(Value::Object(b)) => obj.extend(b),
            Ok(Value::Null) => {}
            _ => return Err(ApiError::invalid_request("JSON object expected")),
        }
    }
    Ok(Value::Object(obj))
}

struct Validated {
    name: String,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    allowed_groups: Option<Vec<i64>>,
    api_scopes: Option<Vec<i64>>,
}

fn clean_uris(list: &[String], what: &'static str) -> Result<Vec<String>, ApiError> {
    if list.len() > 20 {
        return Err(ApiError::bad(what));
    }
    let mut out: Vec<String> = Vec::new();
    for u in list {
        let u = u.trim();
        if !params::valid_registered_uri(u) {
            return Err(ApiError::bad(what).desc(format!("not allowed: {u}")));
        }
        if !out.iter().any(|x| x == u) {
            out.push(u.to_string());
        }
    }
    Ok(out)
}

async fn validate(pool: &PgPool, input: &ClientInput) -> Result<Validated, ApiError> {
    let name = input.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::bad("invalid_name"));
    }
    let redirect_uris = clean_uris(&input.redirect_uris, "invalid_redirect_uri")?;
    if redirect_uris.is_empty() {
        return Err(
            ApiError::bad("invalid_redirect_uri").desc("at least one redirect URI is required")
        );
    }
    let post_logout_redirect_uris = clean_uris(
        &input.post_logout_redirect_uris,
        "invalid_post_logout_redirect_uri",
    )?;
    let allowed_groups = match &input.allowed_groups {
        None => None,
        Some(names) if names.is_empty() => None,
        Some(names) => Some(group_ids(pool, names).await?),
    };
    let api_scopes = match &input.api_scopes {
        None => None,
        Some(list) => Some(scopes::ids(pool, list).await?),
    };
    Ok(Validated {
        name,
        redirect_uris,
        post_logout_redirect_uris,
        allowed_groups,
        api_scopes,
    })
}

/// Resolve group names to `linux_groups.id`; unknown names are an error.
pub(crate) async fn group_ids(pool: &PgPool, names: &[String]) -> Result<Vec<i64>, ApiError> {
    let mut wanted: Vec<String> = names.iter().map(|n| n.trim().to_string()).collect();
    wanted.sort();
    wanted.dedup();
    let rows: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, name FROM linux_groups WHERE name = ANY($1) ORDER BY name")
            .bind(&wanted)
            .fetch_all(pool)
            .await?;
    if let Some(missing) = wanted.iter().find(|w| !rows.iter().any(|(_, n)| n == *w)) {
        return Err(ApiError::bad("unknown_group").desc(missing.clone()));
    }
    Ok(rows.into_iter().map(|(id, _)| id).collect())
}

pub(crate) async fn group_names(
    pool: &PgPool,
    ids: Vec<i64>,
) -> Result<HashMap<i64, String>, ApiError> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, name FROM linux_groups WHERE id = ANY($1)")
            .bind(&ids)
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().collect())
}

/// Names of the groups and API scopes the clients refer to.
struct Names {
    groups: HashMap<i64, String>,
    scopes: HashMap<i64, String>,
}

async fn names(pool: &PgPool, clients: &[Client]) -> Result<Names, ApiError> {
    let group_ids = clients
        .iter()
        .flat_map(|c| c.allowed_groups.iter().flatten().copied())
        .collect();
    Ok(Names {
        groups: group_names(pool, group_ids).await?,
        scopes: scopes::names(pool).await?,
    })
}

fn client_json(c: &Client, names: &Names) -> Value {
    let groups: Vec<&String> = c
        .allowed_groups
        .iter()
        .flatten()
        .filter_map(|id| names.groups.get(id))
        .collect();
    let api_scopes: Vec<&String> = c
        .api_scopes
        .iter()
        .filter_map(|id| names.scopes.get(id))
        .collect();
    json!({
        "id": c.id,
        "client_id": c.client_id,
        "name": c.name,
        "redirect_uris": c.redirect_uris,
        "post_logout_redirect_uris": c.post_logout_redirect_uris,
        "is_public": c.is_public,
        "require_mfa": c.require_mfa,
        "skip_consent": c.skip_consent,
        "allowed_groups": groups,
        "api_scopes": api_scopes,
        "self_registered": c.self_registered,
        "created_at": c.created_at,
    })
}

/// `GET /api/oauth/clients`
pub async fn list<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_admin(&ctx, &headers).await?;
    let clients = sqlx::query_as::<_, Client>(concat!(
        "SELECT ",
        client_cols!(),
        " FROM oauth_clients ORDER BY id"
    ))
    .fetch_all(ctx.pool())
    .await?;
    let names = names(ctx.pool(), &clients).await?;
    Ok(Json(Value::Array(
        clients.iter().map(|c| client_json(c, &names)).collect(),
    )))
}

/// `POST /api/oauth/clients`
pub async fn create<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let admin = require_admin(&ctx, &headers).await?;
    let input: ClientInput = serde_json::from_value(merged_params(query.as_deref(), &body)?)
        .map_err(|_| ApiError::invalid_request("invalid client"))?;
    let v = validate(ctx.pool(), &input).await?;
    let client_id = crypto::b64url(&crypto::random_bytes::<16>());
    let secret = (!input.is_public).then(crypto::new_token);
    let secret_hash = secret.as_deref().map(crypto::token_hash);
    let client = sqlx::query_as::<_, Client>(concat!(
        "INSERT INTO oauth_clients (client_id, secret_hash, name, redirect_uris, post_logout_redirect_uris, \
         is_public, require_mfa, skip_consent, allowed_groups, api_scopes) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING ",
        client_cols!()
    ))
    .bind(&client_id)
    .bind(&secret_hash)
    .bind(&v.name)
    .bind(&v.redirect_uris)
    .bind(&v.post_logout_redirect_uris)
    .bind(input.is_public)
    .bind(input.require_mfa)
    .bind(input.skip_consent)
    .bind(&v.allowed_groups)
    .bind(v.api_scopes.unwrap_or_default())
    .fetch_one(ctx.pool())
    .await?;
    ctx.identity()
        .audit(
            admin.user_id,
            format!(
                "OIDC client created: {} ({})",
                client.name, client.client_id
            ),
        )
        .await;
    let names = names(ctx.pool(), std::slice::from_ref(&client)).await?;
    let mut out = client_json(&client, &names);
    if let Some(s) = secret {
        out["client_secret"] = json!(s);
    }
    Ok(Json(out))
}

/// `PUT /api/oauth/clients` — `{id, …same fields as create}` → `{success:true}`
/// (+ `client_secret` if the client was switched from public to confidential).
pub async fn update<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let admin = require_admin(&ctx, &headers).await?;
    let input: ClientInput = serde_json::from_value(merged_params(query.as_deref(), &body)?)
        .map_err(|_| ApiError::invalid_request("invalid client"))?;
    let id = input
        .id
        .ok_or_else(|| ApiError::invalid_request("id required"))?;
    let existing = find_by_id(ctx.pool(), id)
        .await?
        .ok_or_else(|| ApiError::new(axum::http::StatusCode::NOT_FOUND, "not_found"))?;
    let v = validate(ctx.pool(), &input).await?;
    // Switching to public drops the secret; switching to confidential creates one.
    let new_secret = (!input.is_public && existing.secret_hash.is_none()).then(crypto::new_token);
    let secret_hash: Option<Vec<u8>> = if input.is_public {
        None
    } else if let Some(s) = &new_secret {
        Some(crypto::token_hash(s))
    } else {
        existing.secret_hash.clone()
    };
    let mut tx = ctx.pool().begin().await?;
    sqlx::query(
        "UPDATE oauth_clients SET secret_hash = $2, name = $3, redirect_uris = $4, \
         post_logout_redirect_uris = $5, is_public = $6, require_mfa = $7, skip_consent = $8, \
         allowed_groups = $9, api_scopes = COALESCE($10, api_scopes) WHERE id = $1",
    )
    .bind(id)
    .bind(&secret_hash)
    .bind(&v.name)
    .bind(&v.redirect_uris)
    .bind(&v.post_logout_redirect_uris)
    .bind(input.is_public)
    .bind(input.require_mfa)
    .bind(input.skip_consent)
    .bind(&v.allowed_groups)
    .bind(&v.api_scopes)
    .execute(&mut *tx)
    .await?;
    // Changing the client type invalidates outstanding grants.
    if existing.is_public != input.is_public {
        revoke_all_for_client(&mut tx, id).await?;
    }
    tx.commit().await?;
    ctx.identity()
        .audit(
            admin.user_id,
            format!("OIDC client updated: {} ({})", v.name, existing.client_id),
        )
        .await;
    let mut out = json!({ "success": true });
    if let Some(s) = new_secret {
        out["client_secret"] = json!(s);
    }
    Ok(Json(out))
}

async fn revoke_all_for_client(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE oauth_tokens SET revoked_at = now() WHERE client_id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM oauth_codes WHERE client_id = $1")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// `DELETE /api/oauth/clients?id=` → `{success:true}` (codes, tokens and consents cascade).
pub async fn delete<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let admin = require_admin(&ctx, &headers).await?;
    let input: IdInput = serde_json::from_value(merged_params(query.as_deref(), &body)?)
        .map_err(|_| ApiError::invalid_request("id required"))?;
    let id = input
        .id
        .ok_or_else(|| ApiError::invalid_request("id required"))?;
    let deleted: Option<(String, String)> =
        sqlx::query_as("DELETE FROM oauth_clients WHERE id = $1 RETURNING name, client_id")
            .bind(id)
            .fetch_optional(ctx.pool())
            .await?;
    let (name, client_id) =
        deleted.ok_or_else(|| ApiError::new(axum::http::StatusCode::NOT_FOUND, "not_found"))?;
    ctx.identity()
        .audit(
            admin.user_id,
            format!("OIDC client deleted: {name} ({client_id})"),
        )
        .await;
    Ok(Json(json!({ "success": true })))
}

/// `POST /api/oauth/clients/rotate-secret {id}` → `{client_secret}`.
/// Outstanding tokens of the client stay valid (rotate the secret without downtime of sessions).
pub async fn rotate_secret<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let admin = require_admin(&ctx, &headers).await?;
    let input: IdInput = serde_json::from_value(merged_params(query.as_deref(), &body)?)
        .map_err(|_| ApiError::invalid_request("id required"))?;
    let id = input
        .id
        .ok_or_else(|| ApiError::invalid_request("id required"))?;
    let client = find_by_id(ctx.pool(), id)
        .await?
        .ok_or_else(|| ApiError::new(axum::http::StatusCode::NOT_FOUND, "not_found"))?;
    if client.is_public {
        return Err(ApiError::bad("public_client"));
    }
    let secret = crypto::new_token();
    sqlx::query("UPDATE oauth_clients SET secret_hash = $2 WHERE id = $1")
        .bind(id)
        .bind(crypto::token_hash(&secret))
        .execute(ctx.pool())
        .await?;
    ctx.identity()
        .audit(
            admin.user_id,
            format!(
                "OIDC client secret rotated: {} ({})",
                client.name, client.client_id
            ),
        )
        .await;
    Ok(Json(json!({ "client_secret": secret })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn form(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn client(public: bool, secret: Option<&str>) -> Client {
        Client {
            id: 1,
            client_id: "app".into(),
            secret_hash: secret.map(crypto::token_hash),
            name: "App".into(),
            redirect_uris: vec![],
            post_logout_redirect_uris: vec![],
            is_public: public,
            require_mfa: false,
            skip_consent: false,
            allowed_groups: None,
            api_scopes: vec![],
            self_registered: false,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn basic_auth_is_form_decoded() {
        let mut h = HeaderMap::new();
        let v = STANDARD.encode("my%3Aapp:s%2Bec+ret");
        h.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {v}")).unwrap(),
        );
        let p = presented_credentials(&h, &form(&[])).unwrap();
        assert_eq!(p.client_id, "my:app");
        assert_eq!(p.secret.as_deref(), Some("s+ec ret"));
        assert!(p.basic);
        // Two methods at once
        assert!(presented_credentials(&h, &form(&[("client_secret", "x")])).is_err());
        assert!(presented_credentials(&h, &form(&[("client_id", "other")])).is_err());
    }

    #[test]
    fn post_and_none_auth() {
        let h = HeaderMap::new();
        let p = presented_credentials(&h, &form(&[("client_id", "app"), ("client_secret", "s")]))
            .unwrap();
        assert_eq!(p.secret.as_deref(), Some("s"));
        let p = presented_credentials(&h, &form(&[("client_id", "app")])).unwrap();
        assert_eq!(p.secret, None);
        assert!(presented_credentials(&h, &form(&[])).is_err());
    }

    #[test]
    fn credential_verification() {
        let conf = client(false, Some("topsecret"));
        let ok = Presented {
            client_id: "app".into(),
            secret: Some("topsecret".into()),
            basic: false,
        };
        let bad = Presented {
            client_id: "app".into(),
            secret: Some("topsecreT".into()),
            basic: false,
        };
        let none = Presented {
            client_id: "app".into(),
            secret: None,
            basic: false,
        };
        assert!(verify_credentials(&conf, &ok));
        assert!(!verify_credentials(&conf, &bad));
        assert!(!verify_credentials(&conf, &none));
        let public = client(true, None);
        assert!(verify_credentials(&public, &none));
        assert!(!verify_credentials(&public, &ok));
    }
}
