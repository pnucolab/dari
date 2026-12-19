//! Parameter parsing and URL helpers.

use std::collections::HashMap;

use url::Url;

/// Parse an `application/x-www-form-urlencoded` string. Repeated parameters are an error
/// (RFC 6749 §3.1: "Request and response parameters MUST NOT be included more than once").
/// Empty values are treated as absent.
pub fn parse_form(input: &str) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(input.as_bytes()) {
        if v.is_empty() {
            continue;
        }
        if map.insert(k.to_string(), v.to_string()).is_some() {
            return Err(format!("parameter '{k}' given more than once"));
        }
    }
    Ok(map)
}

/// Serialize parameters into a query string (stable order for readability).
pub fn to_query(params: &HashMap<String, String>) -> String {
    let mut keys: Vec<&String> = params.keys().collect();
    keys.sort();
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for k in keys {
        ser.append_pair(k, &params[k]);
    }
    ser.finish()
}

/// Percent-encode a single query component.
pub fn encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Append query parameters to a (validated, absolute) URL.
pub fn append_query(base: &str, pairs: &[(&str, &str)]) -> String {
    match Url::parse(base) {
        Ok(mut u) => {
            {
                let mut q = u.query_pairs_mut();
                for (k, v) in pairs {
                    q.append_pair(k, v);
                }
            }
            u.to_string()
        }
        Err(_) => base.to_string(),
    }
}

/// Validate a redirect URI for client registration:
/// absolute, `https` (or `http` on a loopback host, for development / native apps),
/// no fragment, no userinfo, at most 2000 characters.
pub fn valid_registered_uri(uri: &str) -> bool {
    if uri.len() > 2000 || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Ok(u) = Url::parse(uri) else { return false };
    if u.fragment().is_some() || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    match u.scheme() {
        "https" => true,
        "http" => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
        _ => false,
    }
}

/// Redirect URI of an installed app: a private-use scheme in reverse-domain form (RFC 8252 §7.1),
/// e.g. `org.example.app:/callback`.
pub fn valid_app_uri(uri: &str) -> bool {
    if uri.len() > 2000 || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Ok(u) = Url::parse(uri) else { return false };
    u.scheme().contains('.') && u.fragment().is_none()
}

/// Where a redirect URI leads, for people: scheme, host and port, or the scheme of an app.
pub fn uri_origin(uri: &str) -> String {
    match Url::parse(uri) {
        Ok(u) if u.origin().is_tuple() => u.origin().ascii_serialization(),
        Ok(u) => format!("{}:", u.scheme()),
        Err(_) => String::new(),
    }
}

/// Exact (simple string comparison, RFC 6749 §3.1.2.3 / OAuth 2.1) redirect URI match.
pub fn redirect_uri_registered(registered: &[String], presented: &str) -> bool {
    registered.iter().any(|r| r == presented)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_params_rejected() {
        assert!(parse_form("a=1&a=2").is_err());
        let m = parse_form("a=1&b=&c=x%20y").unwrap();
        assert_eq!(m.get("a").unwrap(), "1");
        assert!(!m.contains_key("b"));
        assert_eq!(m.get("c").unwrap(), "x y");
    }

    #[test]
    fn redirect_uri_exact_match() {
        let reg = vec!["https://app.example/cb".to_string()];
        assert!(redirect_uri_registered(&reg, "https://app.example/cb"));
        for bad in [
            "https://app.example/cb/",
            "https://app.example/cb?x=1",
            "https://app.example/CB",
            "https://APP.example/cb",
            "https://app.example/cb#f",
            "https://app.example:443/cb",
            "http://app.example/cb",
            "https://app.example/cb/../cb",
            "https://app.example.evil/cb",
            "",
        ] {
            assert!(!redirect_uri_registered(&reg, bad), "{bad}");
        }
    }

    #[test]
    fn registration_rules() {
        assert!(valid_registered_uri("https://app.example/cb"));
        assert!(valid_registered_uri("https://app.example/cb?tenant=1"));
        assert!(valid_registered_uri("http://localhost:8080/cb"));
        assert!(valid_registered_uri("http://127.0.0.1/cb"));
        assert!(!valid_registered_uri("http://app.example/cb"));
        assert!(!valid_registered_uri("https://app.example/cb#x"));
        assert!(!valid_registered_uri("https://user:pw@app.example/cb"));
        assert!(!valid_registered_uri("javascript:alert(1)"));
        assert!(!valid_registered_uri("/relative"));
        assert!(!valid_registered_uri("https://app.example/c b"));
    }

    #[test]
    fn append_keeps_existing_query() {
        assert_eq!(
            append_query(
                "https://a.example/cb?x=1",
                &[("code", "a b"), ("state", "s&t")]
            ),
            "https://a.example/cb?x=1&code=a+b&state=s%26t"
        );
    }
}
