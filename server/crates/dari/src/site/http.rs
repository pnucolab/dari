//! HTTPS client for the satellite (and dari's own outgoing HTTP client): rustls with aws-lc-rs,
//! TLS 1.3 only, key exchange restricted to the hybrid ML-KEM groups, system roots plus an
//! optional extra CA file. No classical fallback.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::CertificateDer;
use serde_json::Value;

const MAX_BODY: usize = 4 << 20;

/// PQ-only TLS client config. `extra_roots`: DER certificates trusted in addition to the system roots.
pub fn tls_config(extra_roots: &[Vec<u8>]) -> anyhow::Result<rustls::ClientConfig> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768, kx_group::SECP384R1MLKEM1024];
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for e in &native.errors {
        tracing::debug!("loading system CA certificates: {e}");
    }
    roots.add_parsable_certificates(native.certs);
    for der in extra_roots {
        roots.add(CertificateDer::from(der.clone())).context("adding the extra CA certificate")?;
    }
    if roots.is_empty() {
        bail!("no CA certificates (install ca-certificates or set DARI_CA_FILE)");
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3 with ML-KEM")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// DER bodies of the `CERTIFICATE` blocks of a PEM file.
pub fn pem_ders(pem: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    use base64::Engine;
    let (norm, _) = crate::api::sites::parse_ca_pem(pem).ok_or_else(|| anyhow!("not a PEM certificate bundle"))?;
    let mut out = Vec::new();
    for block in norm.split("-----END CERTIFICATE-----") {
        let b64: String = block.lines().filter(|l| !l.starts_with("-----")).collect();
        if !b64.is_empty() {
            out.push(base64::engine::general_purpose::STANDARD.decode(b64)?);
        }
    }
    Ok(out)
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
}

#[derive(Clone)]
pub struct Api {
    client: reqwest::Client,
    base: String,
    key: String,
}

impl Api {
    pub fn new(base: &str, key: &str, extra_roots: &[Vec<u8>]) -> anyhow::Result<Api> {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config(extra_roots)?)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(15))
            .user_agent(concat!("dari-site/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building the HTTPS client")?;
        Ok(Api { client, base: base.trim_end_matches('/').to_string(), key: key.to_string() })
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> anyhow::Result<Resp> {
        let resp = req
            .bearer_auth(&self.key)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| anyhow!("DARI API request failed: {e}"))?;
        let status = resp.status().as_u16();
        if resp.content_length().is_some_and(|n| n > MAX_BODY as u64) {
            bail!("DARI API response too large");
        }
        let bytes = resp.bytes().await.map_err(|e| anyhow!("reading the DARI API response: {e}"))?;
        if bytes.len() > MAX_BODY {
            bail!("DARI API response too large");
        }
        let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
        Ok(Resp { status, body })
    }

    pub async fn get(&self, path: &str) -> anyhow::Result<Resp> {
        self.send(self.client.get(format!("{}{path}", self.base))).await
    }

    pub async fn post(&self, path: &str, body: &Value) -> anyhow::Result<Resp> {
        let req = self
            .client
            .post(format!("{}{path}", self.base))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(body)?);
        self.send(req).await
    }
}
