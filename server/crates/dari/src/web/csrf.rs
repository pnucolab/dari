//! CSRF protection for `/api/*`: every state-changing request carries `X-DARI-CSRF: 1`
//! (a custom header cannot be sent cross-site without a CORS preflight, which we never grant),
//! and if an `Origin` header is present it must be our own origin.

use axum::http::{HeaderMap, Method};

pub const HEADER: &str = "x-dari-csrf";

/// Node and satellite endpoints authenticate with a bearer API key and are never called by
/// browsers. (`/api/site` itself and `/api/site/rotate-key` are admin endpoints: not exempt.)
fn exempt(path: &str) -> bool {
    path.starts_with("/api/node/")
        || path.starts_with("/api/storage/")
        || matches!(path, "/api/site/config" | "/api/site/register" | "/api/site/heartbeat")
}

pub fn csrf_ok(method: &Method, path: &str, headers: &HeaderMap, expected_origin: &str) -> bool {
    if !(path == "/api" || path.starts_with("/api/")) {
        return true;
    }
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) || exempt(path) {
        return true;
    }
    let header_ok = headers
        .get(HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1");
    if !header_ok {
        return false;
    }
    match headers.get("origin") {
        None => true,
        Some(o) => o.to_str().is_ok_and(|o| o == expected_origin),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    const ORIGIN: &str = "https://dari.example.org";

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn get_is_exempt() {
        assert!(csrf_ok(&Method::GET, "/api/me", &HeaderMap::new(), ORIGIN));
        assert!(csrf_ok(&Method::POST, "/oauth/token", &HeaderMap::new(), ORIGIN));
        assert!(csrf_ok(&Method::POST, "/api/node/wireguard", &HeaderMap::new(), ORIGIN));
        assert!(csrf_ok(&Method::POST, "/api/site/register", &HeaderMap::new(), ORIGIN));
        assert!(csrf_ok(&Method::POST, "/api/site/heartbeat", &HeaderMap::new(), ORIGIN));
        // admin site endpoints keep the CSRF check
        assert!(!csrf_ok(&Method::POST, "/api/site", &HeaderMap::new(), ORIGIN));
        assert!(!csrf_ok(&Method::POST, "/api/site/rotate-key", &HeaderMap::new(), ORIGIN));
        assert!(!csrf_ok(&Method::DELETE, "/api/site", &HeaderMap::new(), ORIGIN));
    }

    #[test]
    fn post_requires_header() {
        assert!(!csrf_ok(&Method::POST, "/api/login", &HeaderMap::new(), ORIGIN));
        assert!(!csrf_ok(&Method::DELETE, "/api/group", &headers(&[(HEADER, "0")]), ORIGIN));
        assert!(csrf_ok(&Method::POST, "/api/login", &headers(&[(HEADER, "1")]), ORIGIN));
        assert!(csrf_ok(&Method::PATCH, "/api/user", &headers(&[(HEADER, "1"), ("origin", ORIGIN)]), ORIGIN));
        assert!(!csrf_ok(
            &Method::POST,
            "/api/login",
            &headers(&[(HEADER, "1"), ("origin", "https://evil.example")]),
            ORIGIN
        ));
        assert!(!csrf_ok(&Method::POST, "/api/login", &headers(&[(HEADER, "1"), ("origin", "null")]), ORIGIN));
        assert!(!csrf_ok(&Method::POST, "/api/oauth/consent", &HeaderMap::new(), ORIGIN));
    }
}
