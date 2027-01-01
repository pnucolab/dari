//! End-to-end tests of the provider against a real PostgreSQL.
//!
//! Set `DARI_OIDC_TEST_DATABASE_URL` (a superuser URL, e.g.
//! `postgres://test:test@127.0.0.1:55432/postgres`) to run them; every test creates and drops
//! its own database. Without the variable the tests are skipped.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use dari_oidc::{IdentityProvider, OidcConfig, OidcState, SessionInfo, UserClaims};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgPool};
use tower::ServiceExt;

const ISSUER: &str = "https://dari.test";
const RP: &str = "https://rp.test/callback";
const RP_LOGOUT: &str = "https://rp.test/bye";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[derive(Default)]
struct MockIdentity {
    sessions: Mutex<HashMap<String, SessionInfo>>,
    users: Mutex<HashMap<i64, UserClaims>>,
    audit: Mutex<Vec<(i64, String)>>,
}

impl IdentityProvider for MockIdentity {
    async fn session(&self, headers: &HeaderMap) -> Option<SessionInfo> {
        let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
        let token = cookie.strip_prefix("dari_session=")?;
        self.sessions.lock().unwrap().get(token).cloned()
    }
    async fn user_claims(&self, user_id: i64) -> Option<UserClaims> {
        self.users.lock().unwrap().get(&user_id).cloned()
    }
    fn client_ip(&self, _headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
        peer.ip()
    }
    async fn audit(&self, user_id: i64, content: String) {
        self.audit.lock().unwrap().push((user_id, content));
    }

    /// A connecting API: accepts the bearer token `api-token` and confirms what it was sent.
    async fn post_json(&self, url: &str, bearer: &str, body: Value) -> Result<(u16, Value), String> {
        if !url.ends_with("/.well-known/oauth-issuer-link") || bearer != "api-token" {
            return Ok((401, Value::Null));
        }
        Ok((200, json!({"linked": true, "resource": body["resource"], "scopes_supported": [body["scope"]]})))
    }
}

struct Env {
    app: Router,
    id: Arc<MockIdentity>,
    pool: PgPool,
    admin_pool: PgPool,
    db: String,
}

impl Env {
    async fn new() -> Option<Env> {
        let Ok(url) = std::env::var("DARI_OIDC_TEST_DATABASE_URL") else {
            eprintln!("DARI_OIDC_TEST_DATABASE_URL not set; skipping");
            return None;
        };
        let admin_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        let mut r = [0u8; 8];
        rand::fill(&mut r[..]);
        let db = format!(
            "oidc_test_{}",
            r.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        admin_pool
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db}")))
            .await
            .unwrap();
        let base = url.rsplit_once('/').unwrap().0;
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(&format!("{base}/{db}"))
            .await
            .unwrap();
        // Host-owned tables the OIDC schema references.
        pool.execute(
            "CREATE TABLE users (id bigserial PRIMARY KEY, username text NOT NULL);
             CREATE TABLE linux_groups (id bigserial PRIMARY KEY, name text UNIQUE NOT NULL, gid int);
             INSERT INTO users (id, username) VALUES (1, 'admin'), (2, 'alice'), (3, 'bob');
             INSERT INTO linux_groups (id, name, gid) VALUES (10, 'lab', 70010), (11, 'gpu', 70011);",
        )
        .await
        .unwrap();
        dari_oidc::migrator().run(&pool).await.unwrap();

        let id = Arc::new(MockIdentity::default());
        let user = |uid: i64, name: &str, staff: bool, groups: Vec<(i64, &str)>| UserClaims {
            user_id: uid,
            username: name.into(),
            name: format!("{name} Name"),
            email: format!("{name}@example.org"),
            email_verified: true,
            is_active: true,
            is_staff: staff,
            group_ids: groups.iter().map(|g| g.0).collect(),
            group_names: groups.iter().map(|g| g.1.to_string()).collect(),
            mfa_enrolled: false,
            is_guest: false,
        };
        {
            let mut u = id.users.lock().unwrap();
            u.insert(1, user(1, "admin", true, vec![]));
            u.insert(2, user(2, "alice", false, vec![(10, "lab")]));
            u.insert(3, user(3, "bob", false, vec![(11, "gpu")]));
        }
        let state = Arc::new(OidcState {
            pool: pool.clone(),
            config: OidcConfig {
                issuer: ISSUER.into(),
                secretbox_key: [42u8; 32],
            },
            identity: id.clone(),
        });
        Some(Env {
            app: dari_oidc::router(state),
            id,
            pool,
            admin_pool,
            db,
        })
    }

    fn login(
        &self,
        user_id: i64,
        auth_time: DateTime<Utc>,
        mfa_at: Option<DateTime<Utc>>,
    ) -> String {
        let token = format!("s{user_id}-{}", auth_time.timestamp_micros());
        self.id.sessions.lock().unwrap().insert(
            token.clone(),
            SessionInfo {
                user_id,
                auth_time,
                mfa_at,
            },
        );
        format!("dari_session={token}")
    }

    async fn call(&self, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut req = req;
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::from((
                [10, 0, 0, 1],
                1234,
            ))));
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    async fn get(&self, uri: &str, cookie: Option<&str>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut b = Request::builder().method(Method::GET).uri(uri);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        self.call(b.body(Body::empty()).unwrap()).await
    }

    async fn json(
        &self,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        let (s, _, body) = self
            .call(b.body(Body::from(body.to_string())).unwrap())
            .await;
        (s, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn form(
        &self,
        uri: &str,
        basic: Option<(&str, &str)>,
        pairs: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Value) {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs {
            ser.append_pair(k, v);
        }
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some((id, secret)) = basic {
            b = b.header(
                header::AUTHORIZATION,
                format!("Basic {}", STANDARD.encode(format!("{id}:{secret}"))),
            );
        }
        let (s, h, body) = self.call(b.body(Body::from(ser.finish())).unwrap()).await;
        (s, h, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn drop_db(self) {
        let Env {
            app,
            pool,
            admin_pool,
            db,
            ..
        } = self;
        drop(app);
        pool.close().await;
        admin_pool
            .execute(sqlx::AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {db} WITH (FORCE)"
            )))
            .await
            .unwrap();
    }

    /// Create a client through the admin API.
    async fn create_client(&self, body: Value) -> Value {
        let admin = self.login(1, Utc::now(), None);
        let (s, v) = self
            .json(Method::POST, "/api/oauth/clients", Some(&admin), body)
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }
}

fn location(h: &HeaderMap) -> String {
    h.get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

fn query_of(url: &str) -> HashMap<String, String> {
    let u = url::Url::parse(url).unwrap();
    u.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn authorize_query(client_id: &str, extra: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", RP)
        .append_pair("scope", "openid profile email groups")
        .append_pair("state", "st&1")
        .append_pair("nonce", "n-0S6_WzA2Mj")
        .append_pair("code_challenge", CHALLENGE)
        .append_pair("code_challenge_method", "S256");
    for (k, v) in extra {
        ser.append_pair(k, v);
    }
    ser.finish()
}

/// Run authorize (+ consent if needed) and return the code.
async fn get_code(env: &Env, client_id: &str, cookie: &str) -> String {
    let q = authorize_query(client_id, &[]);
    let (s, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(cookie))
        .await;
    assert_eq!(s, StatusCode::FOUND);
    let mut loc = location(&h);
    if loc.starts_with(&format!("{ISSUER}/consent?")) {
        let req = loc.split_once('?').unwrap().1.to_string();
        let (s, v) = env
            .json(
                Method::POST,
                "/api/oauth/consent",
                Some(cookie),
                json!({"request": req, "approve": true}),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        loc = v["redirect"].as_str().unwrap().to_string();
    }
    assert!(loc.starts_with(RP), "{loc}");
    let q = query_of(&loc);
    assert_eq!(q["state"], "st&1");
    assert_eq!(q["iss"], ISSUER);
    q["code"].clone()
}

async fn exchange(
    env: &Env,
    client_id: &str,
    secret: &str,
    code: &str,
    verifier: &str,
) -> (StatusCode, HeaderMap, Value) {
    env.form(
        "/oauth/token",
        Some((client_id, secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", RP),
            ("code_verifier", verifier),
        ],
    )
    .await
}

async fn userinfo(env: &Env, access: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .uri("/oauth/userinfo")
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .body(Body::empty())
        .unwrap();
    let (s, _, b) = env.call(req).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn verify_id_token(env: &Env, jwt: &str, aud: &str) -> Value {
    let (s, _, body) = env.get("/oauth/jwks", None).await;
    assert_eq!(s, StatusCode::OK);
    let jwks: Value = serde_json::from_slice(&body).unwrap();
    let header = jsonwebtoken::decode_header(jwt).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    let kid = header.kid.unwrap();
    let jwk = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == kid.as_str())
        .expect("kid published in JWKS");
    // 3072-bit modulus
    let n = URL_SAFE_NO_PAD.decode(jwk["n"].as_str().unwrap()).unwrap();
    assert_eq!(n.len(), 384);
    let key = jsonwebtoken::DecodingKey::from_rsa_components(
        jwk["n"].as_str().unwrap(),
        jwk["e"].as_str().unwrap(),
    )
    .unwrap();
    let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    v.set_issuer(&[ISSUER]);
    v.set_audience(&[aud]);
    jsonwebtoken::decode::<Value>(jwt, &key, &v).unwrap().claims
}

#[tokio::test]
async fn full_code_flow_with_replay_and_refresh_reuse() {
    let Some(env) = Env::new().await else { return };

    // Discovery
    let (s, _, body) = env.get("/.well-known/openid-configuration", None).await;
    assert_eq!(s, StatusCode::OK);
    let d: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(d["issuer"], ISSUER);
    assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));

    // Admin API: create a confidential client restricted to group "lab".
    let c = env
        .create_client(json!({
            "name": "Wiki", "redirect_uris": [RP], "post_logout_redirect_uris": [RP_LOGOUT],
            "is_public": false, "require_mfa": false, "skip_consent": false, "allowed_groups": ["lab"]
        }))
        .await;
    let cid = c["client_id"].as_str().unwrap().to_string();
    let secret = c["client_secret"].as_str().unwrap().to_string();
    assert_eq!(c["allowed_groups"], json!(["lab"]));
    // Non-admins cannot use the admin API.
    let alice = env.login(2, Utc::now() - Duration::seconds(30), None);
    let (s, _) = env
        .json(Method::GET, "/api/oauth/clients", Some(&alice), Value::Null)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = env
        .json(Method::GET, "/api/oauth/clients", None, Value::Null)
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // No session → SPA login with next = authorize URL.
    let q = authorize_query(&cid, &[]);
    let (s, h, _) = env.get(&format!("/oauth/authorize?{q}"), None).await;
    assert_eq!(s, StatusCode::FOUND);
    let loc = location(&h);
    assert!(
        loc.starts_with(&format!("{ISSUER}/login?next=%2Foauth%2Fauthorize%3F")),
        "{loc}"
    );
    assert!(query_of(&loc)["next"].starts_with("/oauth/authorize?"));

    // prompt=none without session → login_required to the RP.
    let q = authorize_query(&cid, &[("prompt", "none")]);
    let (_, h, _) = env.get(&format!("/oauth/authorize?{q}"), None).await;
    let rq = query_of(&location(&h));
    assert_eq!(rq["error"], "login_required");
    assert_eq!(rq["state"], "st&1");

    // Consent info / consent.
    let q = authorize_query(&cid, &[]);
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    let loc = location(&h);
    assert!(loc.starts_with(&format!("{ISSUER}/consent?")), "{loc}");
    let (s, info) = env
        .json(
            Method::GET,
            &format!("/api/oauth/consent-info?{}", loc.split_once('?').unwrap().1),
            Some(&alice),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(info["client_name"], "Wiki");
    assert_eq!(
        info["scopes"],
        json!(["openid", "profile", "email", "groups"])
    );
    assert_eq!(info["user"]["username"], "alice");

    let code = get_code(&env, &cid, &alice).await;
    assert!(
        env.id
            .audit
            .lock()
            .unwrap()
            .iter()
            .any(|(u, m)| *u == 2 && m.contains("consent granted"))
    );

    // Wrong client secret
    let (s, _, v) = exchange(&env, &cid, "wrong", &code, VERIFIER).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"], "invalid_client");

    // Successful exchange
    let (s, h, tok) = exchange(&env, &cid, &secret, &code, VERIFIER).await;
    assert_eq!(s, StatusCode::OK, "{tok}");
    assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(h.get(header::PRAGMA).unwrap(), "no-cache");
    assert_eq!(tok["token_type"], "Bearer");
    assert_eq!(tok["expires_in"], 3600);
    let access = tok["access_token"].as_str().unwrap().to_string();
    let refresh = tok["refresh_token"].as_str().unwrap().to_string();
    let claims = verify_id_token(&env, tok["id_token"].as_str().unwrap(), &cid).await;
    assert_eq!(claims["sub"], "2");
    assert_eq!(claims["nonce"], "n-0S6_WzA2Mj");
    assert_eq!(claims["preferred_username"], "alice");
    assert_eq!(claims["email_verified"], true);
    assert_eq!(claims["groups"], json!(["lab"]));
    assert!(claims.get("dari_admin").is_none());
    let expect_at_hash = URL_SAFE_NO_PAD.encode(&Sha256::digest(access.as_bytes())[..16]);
    assert_eq!(claims["at_hash"], expect_at_hash.as_str());
    assert!(claims["auth_time"].as_i64().unwrap() <= Utc::now().timestamp() - 29);
    assert!(
        env.id
            .audit
            .lock()
            .unwrap()
            .iter()
            .any(|(u, m)| *u == 2 && m.contains("SSO sign-in to Wiki"))
    );

    // userinfo
    let (s, ui) = userinfo(&env, &access).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ui["sub"], "2");
    assert_eq!(ui["email"], "alice@example.org");

    // Code replay → invalid_grant and all tokens from that code revoked.
    let (s, _, v) = exchange(&env, &cid, &secret, &code, VERIFIER).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"], "invalid_grant");
    let (s, _) = userinfo(&env, &access).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, _, v) = env
        .form(
            "/oauth/token",
            Some((&cid, &secret)),
            &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
        )
        .await;
    assert_eq!(v["error"], "invalid_grant");

    // A fresh code (consent remembered → straight to the RP). Wrong PKCE verifier burns it.
    let code = get_code(&env, &cid, &alice).await;
    let (_, _, v) = exchange(&env, &cid, &secret, &code, &"x".repeat(43)).await;
    assert_eq!(v["error"], "invalid_grant");
    let (_, _, v) = exchange(&env, &cid, &secret, &code, VERIFIER).await;
    assert_eq!(v["error"], "invalid_grant");

    // Fresh code → tokens → refresh rotation.
    let code = get_code(&env, &cid, &alice).await;
    let (s, _, tok) = exchange(&env, &cid, &secret, &code, VERIFIER).await;
    assert_eq!(s, StatusCode::OK);
    let r1 = tok["refresh_token"].as_str().unwrap().to_string();
    let (s, _, tok2) = env
        .form(
            "/oauth/token",
            Some((&cid, &secret)),
            &[("grant_type", "refresh_token"), ("refresh_token", &r1)],
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{tok2}");
    let a2 = tok2["access_token"].as_str().unwrap().to_string();
    let r2 = tok2["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(r1, r2);
    let c2 = verify_id_token(&env, tok2["id_token"].as_str().unwrap(), &cid).await;
    assert!(c2.get("nonce").is_none());
    assert_eq!(userinfo(&env, &a2).await.0, StatusCode::OK);
    // Reuse of r1 → family revoked (r2 and a2 die too).
    let (_, _, v) = env
        .form(
            "/oauth/token",
            Some((&cid, &secret)),
            &[("grant_type", "refresh_token"), ("refresh_token", &r1)],
        )
        .await;
    assert_eq!(v["error"], "invalid_grant");
    assert_eq!(userinfo(&env, &a2).await.0, StatusCode::UNAUTHORIZED);
    let (_, _, v) = env
        .form(
            "/oauth/token",
            Some((&cid, &secret)),
            &[("grant_type", "refresh_token"), ("refresh_token", &r2)],
        )
        .await;
    assert_eq!(v["error"], "invalid_grant");
    assert!(
        env.id
            .audit
            .lock()
            .unwrap()
            .iter()
            .any(|(_, m)| m.contains("refresh token reuse"))
    );

    // Introspection + revocation.
    let code = get_code(&env, &cid, &alice).await;
    let (_, _, tok) = exchange(&env, &cid, &secret, &code, VERIFIER).await;
    let a3 = tok["access_token"].as_str().unwrap().to_string();
    let r3 = tok["refresh_token"].as_str().unwrap().to_string();
    let (s, _, v) = env
        .form(
            "/oauth/introspect",
            Some((&cid, &secret)),
            &[("token", &a3)],
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["active"], true);
    assert_eq!(v["sub"], "2");
    assert_eq!(v["client_id"], cid.as_str());
    let (s, _, _) = env
        .form("/oauth/revoke", Some((&cid, &secret)), &[("token", &r3)])
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, _, v) = env
        .form(
            "/oauth/introspect",
            Some((&cid, &secret)),
            &[("token", &a3)],
        )
        .await;
    assert_eq!(v["active"], false);
    let (s, _, _) = env
        .form(
            "/oauth/revoke",
            Some((&cid, &secret)),
            &[("token", "garbage")],
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // Access policy: bob is not in "lab".
    let bob = env.login(3, Utc::now(), None);
    let q = authorize_query(&cid, &[]);
    let (_, h, _) = env.get(&format!("/oauth/authorize?{q}"), Some(&bob)).await;
    assert_eq!(query_of(&location(&h))["error"], "access_denied");

    // Deactivated user: refresh fails.
    let code = get_code(&env, &cid, &alice).await;
    let (_, _, tok) = exchange(&env, &cid, &secret, &code, VERIFIER).await;
    let r4 = tok["refresh_token"].as_str().unwrap().to_string();
    env.id.users.lock().unwrap().get_mut(&2).unwrap().is_active = false;
    let (_, _, v) = env
        .form(
            "/oauth/token",
            Some((&cid, &secret)),
            &[("grant_type", "refresh_token"), ("refresh_token", &r4)],
        )
        .await;
    assert_eq!(v["error"], "invalid_grant");
    env.id.users.lock().unwrap().get_mut(&2).unwrap().is_active = true;

    // RP-initiated logout.
    let code = get_code(&env, &cid, &alice).await;
    let (_, _, tok) = exchange(&env, &cid, &secret, &code, VERIFIER).await;
    let idt = tok["id_token"].as_str().unwrap().to_string();
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("id_token_hint", &idt)
        .append_pair("post_logout_redirect_uri", RP_LOGOUT)
        .append_pair("state", "bye");
    let lq = ser.finish();
    let (s, h, _) = env.get(&format!("/oauth/logout?{lq}"), Some(&alice)).await;
    assert_eq!(s, StatusCode::FOUND);
    let loc = location(&h);
    assert!(
        loc.starts_with(&format!("{ISSUER}/logout?next=%2Foauth%2Flogout%3F")),
        "{loc}"
    );
    let next = query_of(&loc)["next"].clone();
    let (s, h, _) = env.get(&next, None).await;
    assert_eq!(s, StatusCode::FOUND);
    assert_eq!(location(&h), format!("{RP_LOGOUT}?state=bye"));
    // Unregistered post_logout_redirect_uri
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("id_token_hint", &idt)
        .append_pair("post_logout_redirect_uri", "https://evil.test/");
    let (s, _, _) = env
        .get(&format!("/oauth/logout?{}", ser.finish()), None)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Forged id_token_hint
    let forged = format!("{}x", &idt[..idt.len() - 1]);
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("id_token_hint", &forged)
        .append_pair("post_logout_redirect_uri", RP_LOGOUT);
    let (s, _, _) = env
        .get(&format!("/oauth/logout?{}", ser.finish()), None)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Admin list / update / rotate / delete.
    let admin = env.login(1, Utc::now(), None);
    let (s, list) = env
        .json(Method::GET, "/api/oauth/clients", Some(&admin), Value::Null)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list[0]["client_id"], cid.as_str());
    assert!(list[0].get("client_secret").is_none());
    let id = list[0]["id"].as_i64().unwrap();
    let (s, v) = env
        .json(Method::PUT, "/api/oauth/clients", Some(&admin), json!({
            "id": id, "name": "Wiki2", "redirect_uris": [RP], "post_logout_redirect_uris": [],
            "is_public": false, "require_mfa": false, "skip_consent": true, "allowed_groups": ["nope"]
        }))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"], "unknown_group");
    let (s, v) = env
        .json(
            Method::PUT,
            "/api/oauth/clients",
            Some(&admin),
            json!({
                "id": id, "name": "Wiki2", "redirect_uris": [RP], "post_logout_redirect_uris": [],
                "is_public": false, "require_mfa": false, "skip_consent": true, "allowed_groups": []
            }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"success": true}));
    let (s, v) = env
        .json(
            Method::POST,
            "/api/oauth/clients/rotate-secret",
            Some(&admin),
            json!({"id": id}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let new_secret = v["client_secret"].as_str().unwrap().to_string();
    let code = get_code(&env, &cid, &bob).await; // skip_consent, no group restriction now
    let (s, _, _) = exchange(&env, &cid, &secret, &code, VERIFIER).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let code = get_code(&env, &cid, &bob).await;
    let (s, _, _) = exchange(&env, &cid, &new_secret, &code, VERIFIER).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = env
        .json(
            Method::DELETE,
            &format!("/api/oauth/clients?id={id}"),
            Some(&admin),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, list) = env
        .json(Method::GET, "/api/oauth/clients", Some(&admin), Value::Null)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list, json!([]));

    env.drop_db().await;
}

#[tokio::test]
async fn authorize_request_validation_and_mfa() {
    let Some(env) = Env::new().await else { return };
    let c = env
        .create_client(json!({
            "name": "Public SPA", "redirect_uris": [RP], "is_public": true,
            "require_mfa": true, "skip_consent": true
        }))
        .await;
    assert!(c.get("client_secret").is_none());
    let cid = c["client_id"].as_str().unwrap().to_string();
    let alice = env.login(2, Utc::now(), None);

    // Unregistered redirect_uri → error page, never a redirect.
    let q = authorize_query(&cid, &[]).replace("rp.test%2Fcallback", "rp.test%2Fcallback2");
    let (s, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(h.get(header::LOCATION).is_none());
    // Unknown client
    let q = authorize_query("nope", &[]);
    let (s, _, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Duplicate parameter
    let q = format!("{}&scope=openid", authorize_query(&cid, &[]));
    let (s, _, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // plain PKCE → error redirect to the RP
    let q = authorize_query(&cid, &[])
        .replace("code_challenge_method=S256", "code_challenge_method=plain");
    let (s, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    assert_eq!(s, StatusCode::FOUND);
    let rq = query_of(&location(&h));
    assert_eq!(rq["error"], "invalid_request");
    assert_eq!(rq["state"], "st&1");
    // Missing PKCE
    let q = authorize_query(&cid, &[]).replace(&format!("code_challenge={CHALLENGE}&"), "");
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    assert_eq!(query_of(&location(&h))["error"], "invalid_request");
    // Implicit flow refused
    let q = authorize_query(&cid, &[]).replace("response_type=code", "response_type=token");
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    assert_eq!(
        query_of(&location(&h))["error"],
        "unsupported_response_type"
    );

    // require_mfa but alice has no TOTP → access_denied.
    let q = authorize_query(&cid, &[]);
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    assert_eq!(query_of(&location(&h))["error"], "access_denied");
    // Enrolled but no recent MFA → SPA /mfa
    env.id
        .users
        .lock()
        .unwrap()
        .get_mut(&2)
        .unwrap()
        .mfa_enrolled = true;
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    let loc = location(&h);
    assert!(
        loc.starts_with(&format!("{ISSUER}/mfa?next=%2Foauth%2Fauthorize%3F")),
        "{loc}"
    );
    // Stale MFA (13 h ago) → /mfa again; prompt=none → interaction_required
    let stale = env.login(2, Utc::now(), Some(Utc::now() - Duration::hours(13)));
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&stale))
        .await;
    assert!(location(&h).starts_with(&format!("{ISSUER}/mfa?")));
    let qn = authorize_query(&cid, &[("prompt", "none")]);
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{qn}"), Some(&stale))
        .await;
    assert_eq!(query_of(&location(&h))["error"], "interaction_required");
    // Recent MFA → code; public client redeems with client_id only (no secret).
    let fresh = env.login(2, Utc::now() - Duration::minutes(10), Some(Utc::now()));
    let code = get_code(&env, &cid, &fresh).await;
    let (s, _, tok) = env
        .form(
            "/oauth/token",
            None,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &cid),
                ("code", &code),
                ("redirect_uri", RP),
                ("code_verifier", VERIFIER),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{tok}");
    // Public clients cannot introspect.
    let (s, _, _) = env
        .form(
            "/oauth/introspect",
            None,
            &[
                ("client_id", &cid),
                ("token", tok["access_token"].as_str().unwrap()),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // prompt=login / max_age force re-authentication; a newer login satisfies it.
    let q = authorize_query(&cid, &[("prompt", "login")]);
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&fresh))
        .await;
    let loc = location(&h);
    assert!(loc.starts_with(&format!("{ISSUER}/login?next=")), "{loc}");
    let next = query_of(&loc)["next"].clone();
    assert!(!next.contains("prompt=login"));
    assert!(next.contains("dari_reauth="));
    let relogged = env.login(2, Utc::now() + Duration::seconds(1), Some(Utc::now()));
    let (_, h, _) = env.get(&next, Some(&relogged)).await;
    assert!(location(&h).starts_with(RP), "{}", location(&h));
    let q = authorize_query(&cid, &[("max_age", "60")]);
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&fresh))
        .await; // auth 10 min ago
    assert!(location(&h).starts_with(&format!("{ISSUER}/login?next=")));

    // Rate limit on /oauth/token: 60/min per client.
    let mut limited = false;
    for _ in 0..70 {
        let (s, _, v) = env
            .form(
                "/oauth/token",
                None,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", &cid),
                    ("refresh_token", "x"),
                ],
            )
            .await;
        if s == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(v["error"], "rate_limited");
            limited = true;
            break;
        }
    }
    assert!(limited);

    env.drop_db().await;
}

#[tokio::test]
async fn consent_denial_prompt_none_and_key_recovery() {
    let Some(env) = Env::new().await else { return };
    let c = env
        .create_client(json!({"name": "App", "redirect_uris": [RP], "is_public": true}))
        .await;
    let cid = c["client_id"].as_str().unwrap().to_string();
    let alice = env.login(2, Utc::now(), None);

    // prompt=none without consent → consent_required
    let q = authorize_query(&cid, &[("prompt", "none")]);
    let (_, h, _) = env
        .get(&format!("/oauth/authorize?{q}"), Some(&alice))
        .await;
    assert_eq!(query_of(&location(&h))["error"], "consent_required");

    // Denial → access_denied to the RP, nothing recorded.
    let q = authorize_query(&cid, &[]);
    let (s, v) = env
        .json(
            Method::POST,
            "/api/oauth/consent",
            Some(&alice),
            json!({"request": q, "approve": false}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let rq = query_of(v["redirect"].as_str().unwrap());
    assert_eq!(rq["error"], "access_denied");
    assert!(!rq.contains_key("code"));
    // consent without a session → redirect to login
    let (s, v) = env
        .json(
            Method::POST,
            "/api/oauth/consent",
            None,
            json!({"request": q, "approve": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        v["redirect"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{ISSUER}/login?next="))
    );
    // consent-info with a bad redirect_uri → 400
    let bad = q.replace("rp.test%2Fcallback", "evil.test%2Fcallback");
    let (s, v) = env
        .json(
            Method::GET,
            &format!("/api/oauth/consent-info?{bad}"),
            Some(&alice),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"], "invalid_redirect_uri");

    // First key
    let (_, _, body) = env.get("/oauth/jwks", None).await;
    let jwks: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
    let old_kid = jwks["keys"][0]["kid"].as_str().unwrap().to_string();
    let enc: Vec<u8> = sqlx::query_scalar("SELECT private_der_enc FROM signing_keys")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert!(enc.len() > 1000);
    assert!(!enc.windows(4).any(|w| w == [0x30, 0x82, 0x06, 0xe4])); // no plaintext DER header

    // A router with a different secretbox key (SECRET_KEY changed) recovers with a new key;
    // the old public key stays published.
    let other = dari_oidc::router(Arc::new(OidcState {
        pool: env.pool.clone(),
        config: OidcConfig {
            issuer: ISSUER.into(),
            secretbox_key: [7u8; 32],
        },
        identity: env.id.clone(),
    }));
    let resp = other
        .oneshot(
            Request::builder()
                .uri("/oauth/jwks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let jwks: Value = serde_json::from_slice(&body).unwrap();
    let kids: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert_eq!(kids.len(), 2);
    assert_ne!(kids[0], old_kid);
    assert_eq!(kids[1], old_kid);

    env.drop_db().await;
}

const API: &str = "https://wiki.test/mcp";

/// Authorize with `scope` (consenting if asked) and return the parameters of the redirect to the RP.
async fn authorize_api(
    env: &Env,
    client_id: &str,
    cookie: &str,
    scope: &str,
    resource: Option<&str>,
) -> HashMap<String, String> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", RP)
        .append_pair("scope", scope)
        .append_pair("code_challenge", CHALLENGE)
        .append_pair("code_challenge_method", "S256");
    if let Some(r) = resource {
        ser.append_pair("resource", r);
    }
    let (s, h, _) = env
        .get(&format!("/oauth/authorize?{}", ser.finish()), Some(cookie))
        .await;
    assert_eq!(s, StatusCode::FOUND);
    let mut loc = location(&h);
    if loc.starts_with(&format!("{ISSUER}/consent?")) {
        let req = loc.split_once('?').unwrap().1.to_string();
        let (s, _, body) = env
            .get(&format!("/api/oauth/consent-info?{req}"), Some(cookie))
            .await;
        assert_eq!(s, StatusCode::OK);
        let info: Value = serde_json::from_slice(&body).unwrap();
        if scope.contains("wiki.edit") {
            assert_eq!(info["scope_names"]["wiki.edit"], "Edit the wiki");
        }
        let (s, v) = env
            .json(
                Method::POST,
                "/api/oauth/consent",
                Some(cookie),
                json!({"request": req, "approve": true}),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        loc = v["redirect"].as_str().unwrap().to_string();
    }
    assert!(loc.starts_with(RP), "{loc}");
    query_of(&loc)
}

async fn refresh(
    env: &Env,
    basic: (&str, &str),
    token: &Value,
    extra: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Value) {
    let mut pairs = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", token.as_str().unwrap()),
    ];
    pairs.extend_from_slice(extra);
    env.form("/oauth/token", Some(basic), &pairs).await
}

/// Verify as an API would: published key, signature, issuer, audience, expiry.
async fn verify_at_api(env: &Env, token: &str, audience: &str) -> Option<Value> {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation};
    let (_, _, body) = env
        .get("/.well-known/oauth-authorization-server", None)
        .await;
    let meta: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(meta["issuer"], ISSUER);
    let jwks_path = meta["jwks_uri"]
        .as_str()
        .unwrap()
        .strip_prefix(ISSUER)
        .unwrap();
    let (_, _, body) = env.get(jwks_path, None).await;
    let jwks: Value = serde_json::from_slice(&body).unwrap();
    let header = jsonwebtoken::decode_header(token).ok()?;
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));
    let key = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == json!(header.kid))
        .unwrap();
    let key =
        DecodingKey::from_rsa_components(key["n"].as_str().unwrap(), key["e"].as_str().unwrap())
            .unwrap();
    let mut v = Validation::new(Algorithm::RS256);
    v.set_issuer(&[ISSUER]);
    v.set_audience(&[audience]);
    jsonwebtoken::decode::<Value>(token, &key, &v)
        .ok()
        .map(|d| d.claims)
}

#[tokio::test]
async fn api_scopes() {
    let Some(env) = Env::new().await else { return };
    let admin = env.login(1, Utc::now(), None);
    let alice = env.login(2, Utc::now(), None); // lab
    let bob = env.login(3, Utc::now(), None); // gpu
    let scopes = "/api/oauth/scopes";

    // Administration
    let wiki = json!({"scope": "wiki.edit", "name": "Edit the wiki", "audience": API,
                      "allowed_groups": ["lab"], "link_token": "api-token"});
    for cookie in [None, Some(alice.as_str())] {
        let (s, _) = env.json(Method::POST, scopes, cookie, wiki.clone()).await;
        assert!(s == StatusCode::UNAUTHORIZED || s == StatusCode::FORBIDDEN);
    }
    let (s, v) = env
        .json(Method::POST, scopes, Some(&admin), wiki.clone())
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["allowed_groups"], json!(["lab"]));
    let wiki_id = v["id"].as_i64().unwrap();
    for (change, error) in [
        (json!({}), "conflict"),
        (json!({"scope": "openid"}), "invalid_scope"),
        (json!({"scope": "a b"}), "invalid_scope"),
        (
            json!({"scope": "x", "audience": "http://wiki.test"}),
            "invalid_audience",
        ),
        (json!({"scope": "x", "name": ""}), "invalid_name"),
        (json!({"scope": "x", "link_token": ""}), "link_token_required"),
        (json!({"scope": "x", "link_token": "wrong"}), "link_failed"),
        (json!({"scope": "x", "link_mode": "other"}), "invalid_link_mode"),
        (
            json!({"scope": "x", "allowed_groups": ["nope"]}),
            "unknown_group",
        ),
    ] {
        let mut body = wiki.clone();
        for (k, val) in change.as_object().unwrap() {
            body[k] = val.clone();
        }
        let (s, v) = env.json(Method::POST, scopes, Some(&admin), body).await;
        assert_eq!((s, &v["error"]), (StatusCode::BAD_REQUEST, &json!(error)));
    }
    let (s, _) = env
        .json(
            Method::POST,
            scopes,
            Some(&admin),
            json!({"scope": "other.read", "name": "Other", "audience": "https://other.test",
                   "link_token": "api-token"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // An API connected with oauth2: its credentials once; connected at its first introspection
    let (s, v) = env
        .json(
            Method::POST,
            scopes,
            Some(&admin),
            json!({"scope": "svc.read", "name": "Service", "audience": "https://svc.test",
                   "link_mode": "oauth2"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["linked_at"].is_null());
    let rs_id = v["resource_client_id"].as_str().unwrap().to_string();
    let rs_secret = v["resource_client_secret"].as_str().unwrap().to_string();
    let (s, _, _) = env
        .form("/oauth/introspect", Some((&rs_id, "wrong")), &[("token", "x")])
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, _, v) = env
        .form("/oauth/introspect", Some((&rs_id, &rs_secret)), &[("token", "x")])
        .await;
    assert_eq!(v["active"], json!(false));
    let (_, list) = env.json(Method::GET, scopes, Some(&admin), Value::Null).await;
    let svc = list.as_array().unwrap().iter().find(|x| x["scope"] == "svc.read").unwrap();
    assert!(!svc["linked_at"].is_null());
    assert!(svc.get("resource_client_secret").is_none());

    let c = env
        .create_client(json!({"name": "Assistant", "redirect_uris": [RP],
                              "api_scopes": ["wiki.edit", "other.read"]}))
        .await;
    assert_eq!(c["api_scopes"], json!(["wiki.edit", "other.read"]));
    let (cid, secret) = (
        c["client_id"].as_str().unwrap(),
        c["client_secret"].as_str().unwrap(),
    );
    let basic = (cid, secret);
    let plain = env
        .create_client(json!({"name": "Plain", "redirect_uris": [RP], "skip_consent": true}))
        .await;

    // Authorization errors
    let plain_id = plain["client_id"].as_str().unwrap();
    let full = "openid profile email offline_access wiki.edit";
    let q = authorize_api(&env, plain_id, &alice, full, None).await;
    assert_eq!(q["error"], "invalid_scope");
    let q = authorize_api(&env, cid, &bob, full, None).await;
    assert_eq!(q["error"], "access_denied");
    let q = authorize_api(&env, cid, &alice, full, Some("https://other.test")).await;
    assert_eq!(q["error"], "invalid_target");
    let q = authorize_api(&env, cid, &alice, "openid", Some(API)).await;
    assert_eq!(q["error"], "invalid_target");
    let q = authorize_api(&env, cid, &alice, "wiki.edit other.read", None).await;
    assert_eq!(q["error"], "invalid_scope");
    let q = authorize_api(&env, cid, &alice, "no.such", None).await;
    assert_eq!(q["error"], "invalid_scope");

    // Success: a JWT for the API
    let q = authorize_api(&env, cid, &alice, full, Some(API)).await;
    let (s, _, t) = exchange(&env, cid, secret, &q["code"], VERIFIER).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["expires_in"], 600);
    assert_eq!(t["scope"], full);
    assert!(t["id_token"].is_string());
    let access = t["access_token"].as_str().unwrap();
    let claims = verify_at_api(&env, access, API).await.unwrap();
    assert_eq!(claims["sub"], "2");
    assert_eq!(claims["scope"], "wiki.edit");
    assert_eq!(claims["client_id"], cid);
    assert_eq!(claims["preferred_username"], "alice");
    assert_eq!(claims["email"], "alice@example.org");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        600
    );
    assert!(claims.get("groups").is_none());
    assert!(
        verify_at_api(&env, access, "https://other.test")
            .await
            .is_none()
    );

    // It is neither a token for DARI nor an id_token
    let (s, _, _) = env
        .call(
            Request::builder()
                .uri("/oauth/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = env
        .get(&format!("/oauth/logout?id_token_hint={access}"), None)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, _, v) = env
        .form("/oauth/introspect", Some(basic), &[("token", access)])
        .await;
    assert_eq!((&v["active"], &v["aud"]), (&json!(true), &json!(API)));

    // Consent was remembered
    let (_, h, _) = env
        .get(
            &format!(
                "/oauth/authorize?{}",
                authorize_query(cid, &[]).replace("openid+profile+email+groups", "wiki.edit")
            ),
            Some(&alice),
        )
        .await;
    assert!(location(&h).starts_with(RP));

    // Refresh: still the API; narrowed to the identity scopes it is an ordinary token again
    let (s, _, v) = refresh(
        &env,
        basic,
        &t["refresh_token"],
        &[("resource", "https://x.test")],
    )
    .await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_target"))
    );
    let (s, _, t2) = refresh(&env, basic, &t["refresh_token"], &[("resource", API)]).await;
    assert_eq!(s, StatusCode::OK, "{t2}");
    let again = t2["access_token"].as_str().unwrap();
    assert_ne!(again, access);
    assert!(verify_at_api(&env, again, API).await.is_some());
    let (s, _, t3) = refresh(&env, basic, &t2["refresh_token"], &[("scope", "openid")]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!t3["access_token"].as_str().unwrap().contains('.'));
    assert_eq!(t3["expires_in"], 3600);

    // An update without api_scopes keeps them; taking the scope from the client ends its use
    let update = |extra: Value| {
        let mut body = json!({"id": c["id"], "name": "Assistant", "redirect_uris": [RP]});
        if !extra.is_null() {
            body["api_scopes"] = extra;
        }
        env.json(Method::PUT, "/api/oauth/clients", Some(&admin), body)
    };
    update(Value::Null).await;
    let (s, _, t4) = refresh(&env, basic, &t3["refresh_token"], &[]).await;
    assert_eq!(s, StatusCode::OK, "{t4}");
    let (s, _) = update(json!(["nope"])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    update(json!([])).await;
    let (s, _, v) = refresh(&env, basic, &t4["refresh_token"], &[]).await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_scope"))
    );
    update(json!(["wiki.edit"])).await;
    let (s, _, t5) = refresh(&env, basic, &t4["refresh_token"], &[]).await;
    assert_eq!(s, StatusCode::OK, "{t5}");

    // Leaving the group ends the grant at the next refresh, and introspection at once
    let set_groups = |ids: Vec<i64>| {
        env.id.users.lock().unwrap().get_mut(&2).unwrap().group_ids = ids;
    };
    set_groups(vec![]);
    let (_, _, v) = env
        .form(
            "/oauth/introspect",
            Some(basic),
            &[("token", t5["access_token"].as_str().unwrap())],
        )
        .await;
    assert_eq!(v["active"], false);
    let (s, _, v) = refresh(&env, basic, &t5["refresh_token"], &[]).await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_grant"))
    );
    set_groups(vec![10]);
    let (s, _, _) = refresh(&env, basic, &t5["refresh_token"], &[]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // ... also between authorization and the code exchange
    let q = authorize_api(&env, cid, &alice, full, None).await;
    set_groups(vec![]);
    let (s, _, v) = exchange(&env, cid, secret, &q["code"], VERIFIER).await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_grant"))
    );
    set_groups(vec![10]);

    // Deleting the scope ends the grants and forgets the consent
    let q = authorize_api(&env, cid, &alice, full, None).await;
    let (_, _, t) = exchange(&env, cid, secret, &q["code"], VERIFIER).await;
    let uri = format!("{scopes}?id={wiki_id}");
    let (s, _) = env
        .json(Method::DELETE, &uri, Some(&admin), Value::Null)
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = env
        .json(Method::DELETE, &uri, Some(&admin), Value::Null)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = refresh(&env, basic, &t["refresh_token"], &[]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let consent: String = sqlx::query_scalar("SELECT scope FROM oauth_consents WHERE user_id = 2")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert!(!consent.contains("wiki.edit"), "{consent}");
    let (_, list) = env
        .json(Method::GET, "/api/oauth/clients", Some(&admin), Value::Null)
        .await;
    assert_eq!(list[0]["api_scopes"], json!([]));

    env.drop_db().await;
}

#[tokio::test]
async fn self_registration() {
    let Some(env) = Env::new().await else { return };
    let admin = env.login(1, Utc::now(), None);
    let alice = env.login(2, Utc::now(), None); // lab
    let bob = env.login(3, Utc::now(), None); // gpu
    let scopes = "/api/oauth/scopes";
    let register = "/oauth/register";
    let meta = async || -> Value {
        let (_, _, body) = env
            .get("/.well-known/oauth-authorization-server", None)
            .await;
        serde_json::from_slice(&body).unwrap()
    };
    let wanted = json!({"client_name": "Helper", "redirect_uris": [RP],
                        "token_endpoint_auth_method": "client_secret_post",
                        "grant_types": ["authorization_code", "refresh_token"],
                        "scope": "profile wiki.edit other.read"});

    // Closed until a scope allows it
    for (scope, audience) in [("wiki.edit", API), ("other.read", "https://other.test")] {
        let (s, v) = env
            .json(
                Method::POST,
                scopes,
                Some(&admin),
                json!({"scope": scope, "name": "Edit the wiki", "audience": audience,
                       "allowed_groups": ["lab"], "link_token": "api-token"}),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["self_registration"], false);
    }
    assert!(meta().await.get("registration_endpoint").is_none());
    let (s, _) = env.json(Method::POST, register, None, wanted.clone()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (_, list) = env
        .json(Method::GET, scopes, Some(&admin), Value::Null)
        .await;
    let wiki = list
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["scope"] == "wiki.edit")
        .unwrap()
        .clone();
    let set = async |open: Option<bool>| {
        let mut body = json!({"id": wiki["id"], "name": "Edit the wiki", "audience": API,
                              "allowed_groups": ["lab"]});
        if let Some(o) = open {
            body["self_registration"] = json!(o);
        }
        let (s, v) = env.json(Method::PUT, scopes, Some(&admin), body).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    };
    set(Some(true)).await;
    set(None).await; // absent = unchanged
    let m = meta().await;
    assert_eq!(m["registration_endpoint"], format!("{ISSUER}{register}"));
    assert!(
        m["scopes_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("wiki.edit"))
    );
    assert!(
        !m["scopes_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("other.read"))
    );

    // Registration: a public client for the open scope only
    for (change, error) in [
        (json!({"redirect_uris": []}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris": ["http://evil.test/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris": ["javascript:alert(1)"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"grant_types": ["client_credentials"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"response_types": ["token"]}),
            "invalid_client_metadata",
        ),
    ] {
        let mut body = wanted.clone();
        for (k, val) in change.as_object().unwrap() {
            body[k] = val.clone();
        }
        let (s, v) = env.json(Method::POST, register, None, body).await;
        assert_eq!((s, &v["error"]), (StatusCode::BAD_REQUEST, &json!(error)));
    }
    let (s, c) = env.json(Method::POST, register, None, wanted.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!(c["token_endpoint_auth_method"], "none");
    assert!(c.get("client_secret").is_none());
    assert_eq!(c["scope"], "profile wiki.edit");
    let cid = c["client_id"].as_str().unwrap();
    // the same registration again is the same client
    let (_, again) = env.json(Method::POST, register, None, wanted.clone()).await;
    assert_eq!(again["client_id"], cid);
    let (_, all) = env
        .json(Method::GET, "/api/oauth/clients", Some(&admin), Value::Null)
        .await;
    assert_eq!(all.as_array().unwrap().len(), 1);
    assert_eq!(all[0]["self_registered"], true);
    assert_eq!(all[0]["skip_consent"], false);
    assert_eq!(all[0]["api_scopes"], json!(["wiki.edit"]));

    // Only with the API scope, and only for users who may hold it
    let q = authorize_api(&env, cid, &alice, "openid profile", None).await;
    assert_eq!(q["error"], "invalid_scope");
    let q = authorize_api(&env, cid, &alice, "other.read", None).await;
    assert_eq!(q["error"], "invalid_scope");
    let q = authorize_api(&env, cid, &bob, "wiki.edit", Some(API)).await;
    assert_eq!(q["error"], "access_denied");

    // Consent names the place the user is sent to
    let uri = format!(
        "response_type=code&client_id={cid}&redirect_uri={}&scope=wiki.edit\
         &code_challenge={CHALLENGE}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(RP.as_bytes()).collect::<String>()
    );
    let (s, _, body) = env
        .get(&format!("/api/oauth/consent-info?{uri}"), Some(&alice))
        .await;
    assert_eq!(s, StatusCode::OK);
    let info: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(info["redirect_origin"], "https://rp.test");

    // No scope named: those it registered for. No secret; PKCE is checked.
    let token = async |code: &str, verifier: &str| {
        env.form(
            "/oauth/token",
            None,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", cid),
                ("code", code),
                ("redirect_uri", RP),
                ("code_verifier", verifier),
                ("resource", API),
            ],
        )
        .await
    };
    let q = authorize_api(&env, cid, &alice, "", Some(API)).await;
    let wrong = "x".repeat(43);
    let (s, _, v) = token(&q["code"], &wrong).await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_grant"))
    );
    let q = authorize_api(&env, cid, &alice, "", Some(API)).await;
    let (s, _, t) = token(&q["code"], VERIFIER).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["scope"], "wiki.edit");
    let claims = verify_at_api(&env, t["access_token"].as_str().unwrap(), API)
        .await
        .unwrap();
    assert_eq!(
        (&claims["sub"], &claims["scope"]),
        (&json!("2"), &json!("wiki.edit"))
    );

    // Unused clients go, used ones stay
    let mut other = wanted.clone();
    other["client_name"] = json!("Unused");
    let (s, _) = env.json(Method::POST, register, None, other).await;
    assert_eq!(s, StatusCode::CREATED);
    env.pool
        .execute("UPDATE oauth_clients SET created_at = now() - interval '8 days'")
        .await
        .unwrap();
    dari_oidc::purge_expired(&env.pool).await.unwrap();
    let left: Vec<String> = sqlx::query_scalar("SELECT client_id FROM oauth_clients")
        .fetch_all(&env.pool)
        .await
        .unwrap();
    assert_eq!(left, [cid]);

    // Switching it off stops registration and the clients that came through it
    set(Some(false)).await;
    let (s, _) = env.json(Method::POST, register, None, wanted.clone()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let q = authorize_api(&env, cid, &alice, "wiki.edit", None).await;
    assert_eq!(q["error"], "invalid_scope");
    let (s, _, v) = env
        .form(
            "/oauth/token",
            None,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", cid),
                ("refresh_token", t["refresh_token"].as_str().unwrap()),
            ],
        )
        .await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_scope"))
    );

    // Flooding is limited per address
    set(Some(true)).await;
    let mut limited = false;
    for i in 0..25 {
        let mut body = wanted.clone();
        body["client_name"] = json!(format!("Flood {i}"));
        let (s, _) = env.json(Method::POST, register, None, body).await;
        limited |= s == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(limited);
    env.drop_db().await;
}
