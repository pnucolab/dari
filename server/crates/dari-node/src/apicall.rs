//! `dari-node api <GET|POST> <path>`: one DARI API call for node-sync on systems whose curl
//! cannot do post-quantum TLS. Uses the node's api_url and API key (`/etc/dari/api-key`), the
//! same PQ-only client as the node-ops executor. A POST body is read from stdin (empty = `{}`).
//! Prints the JSON response; exits non-zero unless the status is 2xx. Only `/node/…` and `/storage/…` paths.

use std::io::Read;
use std::time::Duration;

use anyhow::{Context, bail};
use serde_json::Value;

use crate::config;
use crate::http::Api;

pub fn valid_path(p: &str) -> bool {
    (p.starts_with("/node/") || p.starts_with("/storage/"))
        && p.len() <= 128
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_".contains(&b))
        && !p.contains("//")
}

pub async fn run(method: &str, path: &str) -> anyhow::Result<()> {
    if !valid_path(path) {
        bail!("invalid API path {path:?} (only /node/… and /storage/… paths)");
    }
    let role = config::detect_role(None)?;
    let cfg = config::load(role)?;
    let api = Api::new(&cfg, Duration::from_secs(30))?;
    let resp = match method {
        "GET" => api.get(path, &[]).await?,
        "POST" => {
            let mut s = String::new();
            std::io::stdin().take(1 << 20).read_to_string(&mut s).context("reading the request body")?;
            let body: Value = if s.trim().is_empty() {
                Value::Object(Default::default())
            } else {
                serde_json::from_str(&s).context("request body is not JSON")?
            };
            api.post(path, &body).await?
        }
        _ => bail!("method must be GET or POST"),
    };
    println!("{}", resp.body);
    if !resp.ok() {
        bail!("{method} {path}: HTTP {} {}", resp.status, resp.error_code());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert!(valid_path("/node/config"));
        assert!(valid_path("/node/ldap-credential"));
        assert!(valid_path("/storage/config"));
        for bad in ["/admin/users", "/node/../admin", "/node/x?y=1", "/node//x", "node/config", "/node/a b", "/storagex/config", "/storage/../admin"] {
            assert!(!valid_path(bad), "{bad}");
        }
    }
}
