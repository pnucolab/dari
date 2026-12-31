//! DARI API client: rustls (aws-lc-rs), TLS 1.3 only, key exchange restricted to the hybrid
//! ML-KEM groups, system roots (the web certificate itself may be classical ECDSA). There is no
//! classical fallback: classical names in `tls_groups` are ignored.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use serde_json::Value;

use crate::config::NodeConfig;

const MAX_BODY: usize = 4 << 20;

/// Map configured group names to the PQ hybrid groups rustls supports. Anything else is ignored
/// (with a warning); an empty result means all three.
pub fn pq_groups(names: &[String]) -> Vec<&'static dyn SupportedKxGroup> {
    let all: [(&str, &'static dyn SupportedKxGroup); 3] = [
        ("x25519mlkem768", kx_group::X25519MLKEM768),
        ("secp256r1mlkem768", kx_group::SECP256R1MLKEM768),
        ("secp384r1mlkem1024", kx_group::SECP384R1MLKEM1024),
    ];
    let mut out: Vec<&'static dyn SupportedKxGroup> = Vec::new();
    for n in names {
        match all.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)) {
            Some((_, g)) => {
                if !out.iter().any(|x| x.name() == g.name()) {
                    out.push(*g);
                }
            }
            None => {
                tracing::warn!("tls_groups: ignoring {n:?} (only ML-KEM hybrid groups are used)")
            }
        }
    }
    if out.is_empty() {
        out = all.iter().map(|(_, g)| *g).collect();
    }
    out
}

pub fn tls_config(groups: &[String]) -> anyhow::Result<rustls::ClientConfig> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = pq_groups(groups);
    let provider = Arc::new(provider);
    // anything that asks rustls for the process default gets the PQ-only provider as well
    let _ = rustls::crypto::CryptoProvider::install_default((*provider).clone());
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for e in &native.errors {
        tracing::warn!("loading system CA certificates: {e}");
    }
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        bail!("no system CA certificates found (install ca-certificates)");
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3 with ML-KEM")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub body: Value,
}

impl Resp {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// `{"error": "<code>"}` of an error response.
    pub fn error_code(&self) -> &str {
        self.body.get("error").and_then(Value::as_str).unwrap_or("")
    }
}

#[derive(Clone)]
pub struct Api {
    client: reqwest::Client,
    base: String,
    key: String,
}

impl Api {
    pub fn new(cfg: &NodeConfig, timeout: Duration) -> anyhow::Result<Api> {
        let tls = tls_config(&cfg.tls_groups)?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(15))
            .user_agent(concat!("dari-node/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building the HTTPS client")?;
        Ok(Api {
            client,
            base: cfg.api_url.clone(),
            key: cfg.api_key.clone(),
        })
    }

    fn url(&self, path: &str, query: &[(&str, &str)]) -> anyhow::Result<reqwest::Url> {
        let mut u = reqwest::Url::parse(&format!("{}{}", self.base, path)).context("API URL")?;
        if !query.is_empty() {
            let mut q = u.query_pairs_mut();
            for (k, v) in query {
                q.append_pair(k, v);
            }
        }
        Ok(u)
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> anyhow::Result<Resp> {
        // no key yet: enrollment
        let req = if self.key.is_empty() { req } else { req.bearer_auth(&self.key) };
        let resp = req
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| anyhow!("DARI API request failed: {e}"))?;
        let status = resp.status().as_u16();
        if resp.content_length().is_some_and(|n| n > MAX_BODY as u64) {
            bail!("DARI API response too large");
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| anyhow!("reading the DARI API response: {e}"))?;
        if bytes.len() > MAX_BODY {
            bail!("DARI API response too large");
        }
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        Ok(Resp { status, body })
    }

    pub async fn get(&self, path: &str, query: &[(&str, &str)]) -> anyhow::Result<Resp> {
        self.get_with_timeout(path, query, None).await
    }

    pub async fn get_with_timeout(
        &self,
        path: &str,
        query: &[(&str, &str)],
        timeout: Option<Duration>,
    ) -> anyhow::Result<Resp> {
        let mut req = self.client.get(self.url(path, query)?);
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        self.send(req).await
    }

    pub async fn post(&self, path: &str, body: &Value) -> anyhow::Result<Resp> {
        let req = self
            .client
            .post(self.url(path, &[])?)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(body)?);
        self.send(req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pq_groups() {
        let names = |v: Vec<&'static dyn SupportedKxGroup>| {
            v.iter()
                .map(|g| format!("{:?}", g.name()))
                .collect::<Vec<_>>()
        };
        assert_eq!(pq_groups(&[]).len(), 3);
        let g = pq_groups(&["X25519".into(), "secp256r1".into()]);
        assert_eq!(g.len(), 3, "classical names never select a classical group");
        let g = pq_groups(&[
            "SecP384r1MLKEM1024".into(),
            "X25519MLKEM768".into(),
            "x25519mlkem768".into(),
        ]);
        assert_eq!(names(g), vec!["secp384r1MLKEM1024", "X25519MLKEM768"]);
        for g in pq_groups(&[]) {
            assert!(format!("{:?}", g.name()).contains("MLKEM"));
        }
    }

    #[test]
    fn tls13_config_builds() {
        // system roots may be missing in minimal build containers
        if let Ok(cfg) = tls_config(&[]) {
            assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
        }
    }
}

#[cfg(test)]
mod net_tests {
    use super::*;

    /// Manual check against a public ML-KEM server: `cargo test -p dari-node -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn pq_handshake_with_public_server() {
        let cfg = NodeConfig {
            role: crate::config::Role::Compute,
            api_url: "https://pq.cloudflareresearch.com".into(),
            api_key: "0123456789abcdef0123".into(),
            tls_groups: vec![],
        };
        let api = Api::new(&cfg, Duration::from_secs(20)).unwrap();
        let r = api.get("/cdn-cgi/trace", &[]).await.unwrap();
        assert!(r.status < 500, "{}", r.status);
    }
}
