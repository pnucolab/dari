//! `dari-node ldap-relay`: LDAP for systems whose libldap cannot do post-quantum TLS (OpenSSL
//! < 3.5, GnuTLS). nslcd talks plain LDAP to 127.0.0.1; every connection is carried on to the
//! DARI LDAP server over TLS 1.3 with ML-KEM key exchange only, and the server certificate
//! (ML-DSA) must chain to the pinned CA bundle the package keeps in `/etc/dari/ldap-ca.crt`.
//!
//! Routes come from `/etc/dari/ldap-relay`, written by node-sync, one per line:
//! `<local port> <host> <port>` (host: DNS name, IPv4 or bracketed IPv6), in failover order.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

pub const SPEC_FILE: &str = "/etc/dari/ldap-relay";
pub const CA_FILE: &str = "/etc/dari/ldap-ca.crt";
const MAX_ROUTES: usize = 8;
const MAX_CONNECTIONS: usize = 256;
/// per address: a name can resolve to addresses that are not reachable from here (e.g. a
/// public address next to the internal one), so every address gets its own attempt
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ADDRESSES: usize = 4;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub listen: u16,
    /// without brackets (IPv6) — as used for the connection and the certificate name
    pub host: String,
    pub port: u16,
}

fn valid_dns(h: &str) -> bool {
    h.len() <= 253
        && !h.is_empty()
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

fn parse_host(h: &str) -> Option<String> {
    if let Some(inner) = h.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().ok().map(|a| a.to_string());
    }
    if h.parse::<Ipv4Addr>().is_ok() || valid_dns(h) {
        return Some(h.to_string());
    }
    None
}

pub fn parse_spec(text: &str) -> anyhow::Result<Vec<Route>> {
    let mut routes: Vec<Route> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let [listen, host, port] = f.as_slice() else {
            bail!("line {}: expected <local port> <host> <port>", n + 1);
        };
        let listen: u16 = listen.parse().ok().filter(|p| *p >= 1024).with_context(|| format!("line {}: invalid local port", n + 1))?;
        let port: u16 = port.parse().ok().filter(|p| *p >= 1).with_context(|| format!("line {}: invalid port", n + 1))?;
        let host = parse_host(host).with_context(|| format!("line {}: invalid host", n + 1))?;
        if routes.iter().any(|r| r.listen == listen) {
            bail!("line {}: local port {listen} used twice", n + 1);
        }
        routes.push(Route { listen, host, port });
    }
    if routes.is_empty() {
        bail!("no routes");
    }
    if routes.len() > MAX_ROUTES {
        bail!("more than {MAX_ROUTES} routes");
    }
    Ok(routes)
}

/// TLS 1.3, ML-KEM hybrid groups only, trust = the pinned CA bundle (no system roots).
pub fn tls_config(ca_pem: &[u8]) -> anyhow::Result<rustls::ClientConfig> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = crate::http::pq_groups(&[]);
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(cert.context("parsing the pinned CA bundle")?).context("adding a pinned CA")?;
    }
    if roots.is_empty() {
        bail!("the pinned CA bundle {CA_FILE} holds no certificate");
    }
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3 with ML-KEM")?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

pub async fn run() -> anyhow::Result<()> {
    let spec = std::fs::read_to_string(SPEC_FILE).with_context(|| format!("reading {SPEC_FILE}"))?;
    let routes = parse_spec(&spec).with_context(|| format!("in {SPEC_FILE}"))?;
    let ca = std::fs::read(CA_FILE).with_context(|| format!("reading {CA_FILE}"))?;
    let connector = TlsConnector::from(Arc::new(tls_config(&ca)?));
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = tokio::task::JoinSet::new();
    for r in routes {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, r.listen))
            .await
            .with_context(|| format!("listening on 127.0.0.1:{}", r.listen))?;
        tracing::info!("127.0.0.1:{} -> {}:{} (TLS 1.3, ML-KEM, pinned CA)", r.listen, r.host, r.port);
        tasks.spawn(serve(listener, r, connector.clone(), limit.clone()));
    }
    // a listener only ends on error: exit so that systemd restarts the relay
    match tasks.join_next().await {
        Some(Ok(res)) => res,
        Some(Err(e)) => Err(e.into()),
        None => Ok(()),
    }
}

async fn serve(listener: TcpListener, r: Route, connector: TlsConnector, limit: Arc<Semaphore>) -> anyhow::Result<()> {
    let name = ServerName::try_from(r.host.clone()).context("server name")?;
    loop {
        let (sock, _) = listener.accept().await.context("accept")?;
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            tracing::warn!("{}:{}: too many connections; refused", r.host, r.port);
            continue;
        };
        let (r, name, connector) = (r.clone(), name.clone(), connector.clone());
        tokio::spawn(async move {
            if let Err(e) = relay_one(sock, &r, name, &connector).await {
                tracing::warn!("{}:{}: {e:#}", r.host, r.port);
            }
            drop(permit);
        });
    }
}

/// Try the resolved addresses in order, each with its own timeout.
async fn connect(host: &str, port: u16) -> anyhow::Result<TcpStream> {
    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .context("resolving timed out")?
        .context("resolving")?
        .take(MAX_ADDRESSES)
        .collect();
    let mut last = anyhow::anyhow!("{host} has no address");
    for a in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = anyhow::Error::from(e).context(format!("connect {a}")),
            Err(_) => last = anyhow::anyhow!("connect {a} timed out"),
        }
    }
    Err(last)
}

async fn relay_one(mut down: TcpStream, r: &Route, name: ServerName<'static>, connector: &TlsConnector) -> anyhow::Result<()> {
    let _ = down.set_nodelay(true);
    let up = connect(&r.host, r.port).await?;
    let _ = up.set_nodelay(true);
    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(name, up))
        .await
        .context("TLS handshake timed out")?
        .context("TLS handshake")?;
    tokio::io::copy_bidirectional(&mut down, &mut tls).await.context("relaying")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec() {
        let r = parse_spec("# x\n16389 gate.example.org 16360\n16390 10.0.0.5 636\n16391 [fd00::5] 636\n").unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[0], Route { listen: 16389, host: "gate.example.org".into(), port: 16360 });
        assert_eq!(r[2].host, "fd00::5");
        for bad in [
            "",
            "80 a.example 636",
            "3389 a.example",
            "3389 a.example 0",
            "3389 -a.example 636",
            "3389 a_b.example 636",
            "3389 fd00::5 636",
            "3389 a.example 636\n3389 b.example 636",
            "3389 a.example 636 x",
        ] {
            assert!(parse_spec(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn empty_ca_rejected() {
        assert!(tls_config(b"").is_err());
    }
}
