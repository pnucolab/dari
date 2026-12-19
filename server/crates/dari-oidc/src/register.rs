//! Dynamic client registration (RFC 7591), `POST /oauth/register`.
//!
//! Open only while an administrator allows it for at least one API scope. Anyone can register, so
//! such a client is worth little by itself: it is public (PKCE, no secret), always asks for
//! consent (showing where it sends the user back to), and can be used only together with one of
//! those API scopes, i.e. only by users who may hold it.

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;

use crate::claims::SUPPORTED_SCOPES;
use crate::clients::{Client, client_cols};
use crate::error::ApiError;
use crate::{IdentityProvider, Peer, S, crypto, params};

/// Self-registered clients kept at a time (unused ones are deleted, see [`crate::purge_expired`]).
const MAX_CLIENTS: i64 = 1000;

/// The API scopes open to self-registered clients, sorted by scope.
pub async fn open_scopes(pool: &PgPool) -> Result<Vec<(i64, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, scope FROM oauth_scopes WHERE self_registration ORDER BY scope")
        .fetch_all(pool)
        .await
}

/// Client metadata; everything else a client may send is ignored (RFC 7591 §2).
#[derive(Debug, Deserialize)]
struct Metadata {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    scope: Option<String>,
}

fn invalid(d: impl Into<String>) -> ApiError {
    ApiError::bad("invalid_client_metadata").desc(d)
}

/// The name shown to users: the client's own, or the host it redirects to.
fn display_name(name: Option<&str>, redirect_uri: &str) -> String {
    let clean: String = name
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    match clean.trim() {
        "" => params::uri_origin(redirect_uri).chars().take(100).collect(),
        n => n.to_string(),
    }
}

fn redirect_uris(list: &[String]) -> Result<Vec<String>, ApiError> {
    if list.is_empty() || list.len() > 10 {
        return Err(
            ApiError::bad("invalid_redirect_uri").desc("1 to 10 redirect URIs are required")
        );
    }
    let mut out: Vec<String> = Vec::new();
    for u in list {
        if !params::valid_registered_uri(u) && !params::valid_app_uri(u) {
            return Err(ApiError::bad("invalid_redirect_uri").desc(
                "redirect URIs must be https, http on a loopback host, or a reverse-domain app scheme",
            ));
        }
        if !out.contains(u) {
            out.push(u.clone());
        }
    }
    out.sort();
    Ok(out)
}

pub async fn register<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    Peer(peer): Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let open = open_scopes(ctx.pool()).await?;
    if open.is_empty() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found"));
    }
    let ip = ctx.identity().client_ip(&headers, peer);
    if ctx.rl_register.check_key(&ip).is_err() {
        return Err(ApiError::rate_limited());
    }
    if body.len() > 16 * 1024 {
        return Err(invalid("too large"));
    }
    let m: Metadata =
        serde_json::from_slice(&body).map_err(|_| invalid("a JSON object is expected"))?;
    let uris = redirect_uris(&m.redirect_uris)?;
    if m.grant_types
        .as_ref()
        .is_some_and(|g| !g.iter().any(|x| x == "authorization_code"))
    {
        return Err(invalid("only the authorization_code grant is supported"));
    }
    if m.response_types
        .as_ref()
        .is_some_and(|r| !r.iter().any(|x| x == "code"))
    {
        return Err(invalid("only response_type code is supported"));
    }
    let name = display_name(m.client_name.as_deref(), &uris[0]);

    // the scopes asked for, as far as they are open; all of them if none was named
    let asked: Vec<&str> = m
        .scope
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    let mut api: Vec<&(i64, String)> = open
        .iter()
        .filter(|(_, s)| asked.contains(&s.as_str()))
        .collect();
    if api.is_empty() {
        api = open.iter().collect();
    }
    let mut ids: Vec<i64> = api.iter().map(|(id, _)| *id).collect();
    ids.sort_unstable();

    let mut tx = ctx.pool().begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(2003)")
        .execute(&mut *tx)
        .await?;
    // The client has no secret, so an identical registration is the same client.
    let existing = sqlx::query_as::<_, Client>(concat!(
        "SELECT ",
        client_cols!(),
        " FROM oauth_clients WHERE self_registered AND is_public AND name = $1 \
         AND redirect_uris = $2 AND api_scopes = $3 ORDER BY id LIMIT 1"
    ))
    .bind(&name)
    .bind(&uris)
    .bind(&ids)
    .fetch_optional(&mut *tx)
    .await?;
    let client = match existing {
        Some(c) => c,
        None => {
            let n: i64 =
                sqlx::query_scalar("SELECT count(*) FROM oauth_clients WHERE self_registered")
                    .fetch_one(&mut *tx)
                    .await?;
            if n >= MAX_CLIENTS {
                tracing::warn!("client registration refused: {n} self-registered clients");
                return Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                ));
            }
            let c = sqlx::query_as::<_, Client>(concat!(
                "INSERT INTO oauth_clients (client_id, name, redirect_uris, is_public, api_scopes, \
                 self_registered) VALUES ($1, $2, $3, true, $4, true) RETURNING ",
                client_cols!()
            ))
            .bind(crypto::b64url(&crypto::random_bytes::<16>()))
            .bind(&name)
            .bind(&uris)
            .bind(&ids)
            .fetch_one(&mut *tx)
            .await?;
            tracing::info!(%ip, client_id = %c.client_id, uri = %uris[0], "OAuth client registered itself");
            c
        }
    };
    tx.commit().await?;

    let scope: Vec<&str> = SUPPORTED_SCOPES
        .iter()
        .copied()
        .filter(|s| asked.contains(s))
        .chain(api.iter().map(|(_, s)| s.as_str()))
        .collect();
    let mut r = (
        StatusCode::CREATED,
        Json(json!({
            "client_id": client.client_id,
            "client_id_issued_at": client.created_at.timestamp(),
            "client_name": client.name,
            "redirect_uris": client.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "scope": scope.join(" "),
        })),
    )
        .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            display_name(Some(" My\u{0} App\n"), "https://a.test/cb"),
            "My App"
        );
        assert_eq!(
            display_name(None, "https://a.test:8443/cb"),
            "https://a.test:8443"
        );
        assert_eq!(
            display_name(Some("\t"), "org.example.app:/cb"),
            "org.example.app:"
        );
    }

    #[test]
    fn uris() {
        let list = |l: &[&str]| redirect_uris(&l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(list(&[]).is_err());
        assert!(
            list(&[
                "https://a.test/cb",
                "http://127.0.0.1:9/cb",
                "org.example.app:/cb"
            ])
            .is_ok()
        );
        for bad in [
            "http://a.test/cb",
            "javascript:alert(1)",
            "data:text/html,x",
            "app:/cb",
            "https://a.test/#x",
        ] {
            assert!(list(&[bad]).is_err(), "{bad}");
        }
    }
}
