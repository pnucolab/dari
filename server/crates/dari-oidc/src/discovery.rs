//! Discovery document, JWKS, RP-initiated logout.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::authorize::error_page;
use crate::claims::{SUPPORTED_CLAIMS, SUPPORTED_SCOPES};
use crate::error::Error;
use crate::{IdentityProvider, S, clients, params, register};

/// The OpenID Provider metadata for `issuer`. `open` are the API scopes clients may register
/// themselves for; without any, registration is not offered.
pub fn metadata(issuer: &str, open: &[String]) -> Value {
    let scopes: Vec<&str> = SUPPORTED_SCOPES
        .iter()
        .copied()
        .chain(open.iter().map(String::as_str))
        .collect();
    let mut m = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "userinfo_endpoint": format!("{issuer}/oauth/userinfo"),
        "jwks_uri": format!("{issuer}/oauth/jwks"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "introspection_endpoint": format!("{issuer}/oauth/introspect"),
        "end_session_endpoint": format!("{issuer}/oauth/logout"),
        "scopes_supported": scopes,
        "claims_supported": SUPPORTED_CLAIMS,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "prompt_values_supported": ["none", "login", "consent", "select_account"],
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "authorization_response_iss_parameter_supported": true,
        "frontchannel_logout_supported": false,
        "backchannel_logout_supported": false,
    });
    if !open.is_empty() {
        m["registration_endpoint"] = json!(format!("{issuer}/oauth/register"));
    }
    m
}

fn cacheable(mut r: Response, secs: u32) -> Response {
    if let Ok(v) = HeaderValue::from_str(&format!("public, max-age={secs}")) {
        r.headers_mut().insert(header::CACHE_CONTROL, v);
    }
    r
}

/// `GET /.well-known/openid-configuration`, `GET /.well-known/oauth-authorization-server`
pub async fn configuration<I: IdentityProvider>(
    State(ctx): State<S<I>>,
) -> Result<Response, Error> {
    let open: Vec<String> = register::open_scopes(ctx.pool())
        .await?
        .into_iter()
        .map(|(_, scope)| scope)
        .collect();
    Ok(cacheable(
        Json(metadata(ctx.issuer(), &open)).into_response(),
        300,
    ))
}

/// `GET /oauth/jwks`
pub async fn jwks<I: IdentityProvider>(State(ctx): State<S<I>>) -> Result<Response, Error> {
    let keys = ctx.keys.jwks(ctx.pool()).await?;
    Ok(cacheable(Json(keys).into_response(), 300))
}

/// Internal marker: the SPA has already cleared the DARI session.
const DONE_PARAM: &str = "dari_done";

/// `GET /oauth/logout` (RP-initiated logout 1.0).
pub async fn logout_get<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Response, Error> {
    logout(&ctx, query.as_deref().unwrap_or(""), &headers).await
}

/// `POST /oauth/logout` (form-encoded, same parameters).
pub async fn logout_post<I: IdentityProvider>(
    State(ctx): State<S<I>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Error> {
    let q = String::from_utf8_lossy(&body).into_owned();
    logout(&ctx, &q, &headers).await
}

fn found(url: &str) -> Response {
    let mut r = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(url) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Flow:
/// 1. validate `id_token_hint` (our signature + issuer; expiry ignored), `client_id`,
///    `post_logout_redirect_uri` (must be registered exactly for that client) and `state`;
/// 2. if the browser still has a DARI session → redirect to the SPA
///    `/logout?next=/oauth/logout?<params>&dari_done=1`; the SPA clears the session
///    (`POST /api/logout`) and then navigates to `next`;
/// 3. otherwise redirect to the validated `post_logout_redirect_uri` (+ `state`),
///    or to the portal's `/login` page.
async fn logout<I: IdentityProvider>(
    ctx: &S<I>,
    query: &str,
    headers: &HeaderMap,
) -> Result<Response, Error> {
    let issuer = ctx.issuer();
    let mut p = match params::parse_form(query) {
        Ok(p) => p,
        Err(e) => return Ok(error_page("invalid_request", &e)),
    };
    let mut aud: Option<String> = None;
    if let Some(hint) = p.get("id_token_hint") {
        let claims: Option<Value> = ctx.keys.verify(ctx.pool(), hint, issuer, false).await;
        let Some(claims) = claims else {
            return Ok(error_page("invalid_request", "invalid id_token_hint"));
        };
        aud = match &claims["aud"] {
            Value::String(s) => Some(s.clone()),
            Value::Array(a) if a.len() == 1 => a[0].as_str().map(str::to_string),
            _ => None,
        };
    }
    let client_id = match (p.get("client_id"), &aud) {
        (Some(c), Some(a)) if c != a => {
            return Ok(error_page(
                "invalid_request",
                "client_id does not match id_token_hint",
            ));
        }
        (Some(c), _) => Some(c.clone()),
        (None, a) => a.clone(),
    };
    let mut target = format!("{issuer}/login");
    if let Some(uri) = p.get("post_logout_redirect_uri") {
        let Some(cid) = &client_id else {
            return Ok(error_page(
                "invalid_request",
                "post_logout_redirect_uri requires id_token_hint or client_id",
            ));
        };
        let client = clients::find_by_client_id(ctx.pool(), cid).await?;
        let Some(client) = client else {
            return Ok(error_page("invalid_request", "unknown client"));
        };
        if !params::redirect_uri_registered(&client.post_logout_redirect_uris, uri) {
            return Ok(error_page(
                "invalid_request",
                "post_logout_redirect_uri is not registered",
            ));
        }
        target = match p.get("state") {
            Some(s) => params::append_query(uri, &[("state", s)]),
            None => uri.clone(),
        };
    }
    let done = p.remove(DONE_PARAM).is_some();
    if !done && ctx.identity().session(headers).await.is_some() {
        p.insert(DONE_PARAM.into(), "1".into());
        let next = format!("/oauth/logout?{}", params::to_query(&p));
        return Ok(found(&format!(
            "{issuer}/logout?next={}",
            params::encode(&next)
        )));
    }
    Ok(found(&target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_document() {
        let m = metadata("https://dari.example.org", &[]);
        assert!(m.get("registration_endpoint").is_none());
        let open = metadata("https://dari.example.org", &["wiki.edit".to_string()]);
        assert_eq!(
            open["registration_endpoint"],
            "https://dari.example.org/oauth/register"
        );
        assert!(
            open["scopes_supported"]
                .as_array()
                .unwrap()
                .contains(&json!("wiki.edit"))
        );
        assert_eq!(m["issuer"], "https://dari.example.org");
        assert_eq!(
            m["authorization_endpoint"],
            "https://dari.example.org/oauth/authorize"
        );
        assert_eq!(m["token_endpoint"], "https://dari.example.org/oauth/token");
        assert_eq!(
            m["userinfo_endpoint"],
            "https://dari.example.org/oauth/userinfo"
        );
        assert_eq!(m["jwks_uri"], "https://dari.example.org/oauth/jwks");
        assert_eq!(
            m["end_session_endpoint"],
            "https://dari.example.org/oauth/logout"
        );
        assert_eq!(
            m["revocation_endpoint"],
            "https://dari.example.org/oauth/revoke"
        );
        assert_eq!(
            m["introspection_endpoint"],
            "https://dari.example.org/oauth/introspect"
        );
        assert_eq!(m["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(m["response_types_supported"], json!(["code"]));
        assert_eq!(
            m["grant_types_supported"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(m["id_token_signing_alg_values_supported"], json!(["RS256"]));
        let scopes = m["scopes_supported"].as_array().unwrap();
        for s in ["openid", "profile", "email", "groups"] {
            assert!(scopes.contains(&json!(s)));
        }
        assert!(
            !m["token_endpoint_auth_methods_supported"]
                .as_array()
                .unwrap()
                .contains(&json!("private_key_jwt"))
        );
    }
}
