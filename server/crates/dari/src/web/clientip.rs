//! Client IP resolution: `X-Forwarded-For` is trusted only when the TCP peer is a trusted proxy.
//! The header is walked from the right, skipping trusted proxies; the first untrusted hop is the client.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::http::HeaderMap;
use ipnet::IpNet;

#[derive(Clone, Default)]
pub struct TrustedProxies {
    nets: Arc<RwLock<Vec<IpNet>>>,
}

impl TrustedProxies {
    fn set(&self, nets: Vec<IpNet>) {
        if let Ok(mut w) = self.nets.write() {
            *w = nets;
        }
    }

    /// Resolve TRUSTED_PROXIES entries (CIDRs, IPs or host names) now and every 10 seconds: a
    /// recreated proxy container gets a new address, and until then every client would appear as
    /// the proxy (rate limits, audit addresses, enrollment ranges).
    pub fn spawn_refresh(&self, entries: Vec<String>) {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                let nets = resolve(&entries).await;
                if !nets.is_empty() {
                    this.set(nets);
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }

    pub async fn resolve_now(&self, entries: &[String]) {
        self.set(resolve(entries).await);
    }

    pub fn client_ip(&self, headers: &HeaderMap, peer: IpAddr) -> IpAddr {
        let nets = self.nets.read();
        match nets {
            Ok(nets) => client_ip(&nets, headers, peer),
            Err(_) => peer,
        }
    }
}

async fn resolve(entries: &[String]) -> Vec<IpNet> {
    let mut out = Vec::new();
    for e in entries {
        if let Ok(net) = e.parse::<IpNet>() {
            out.push(net);
        } else if let Ok(ip) = e.parse::<IpAddr>() {
            out.push(IpNet::from(ip));
        } else {
            match tokio::net::lookup_host((e.as_str(), 0)).await {
                Ok(addrs) => out.extend(addrs.map(|a: SocketAddr| IpNet::from(canonical(a.ip())))),
                Err(err) => tracing::debug!("cannot resolve trusted proxy {e}: {err}"),
            }
        }
    }
    out
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn is_trusted(nets: &[IpNet], ip: IpAddr) -> bool {
    let ip = canonical(ip);
    nets.iter().any(|n| n.contains(&ip))
}

/// Pure logic (unit-tested).
pub fn client_ip(trusted: &[IpNet], headers: &HeaderMap, peer: IpAddr) -> IpAddr {
    let peer = canonical(peer);
    if !is_trusted(trusted, peer) {
        return peer;
    }
    let mut hops: Vec<IpAddr> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(v) = value.to_str() else { return peer };
        for part in v.split(',') {
            match part.trim().parse::<IpAddr>() {
                Ok(ip) => hops.push(canonical(ip)),
                // A garbage hop means we cannot trust anything left of it.
                Err(_) => hops.push(peer),
            }
        }
    }
    let mut candidate = peer;
    for ip in hops.into_iter().rev() {
        candidate = ip;
        if !is_trusted(trusted, ip) {
            return ip;
        }
    }
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn nets() -> Vec<IpNet> {
        vec!["172.18.0.5/32".parse().unwrap(), "10.9.0.0/24".parse().unwrap()]
    }

    fn h(xff: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert("x-forwarded-for", HeaderValue::from_str(xff).unwrap());
        m
    }

    #[test]
    fn untrusted_peer_ignores_header() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(client_ip(&nets(), &h("1.2.3.4"), peer), peer);
    }

    #[test]
    fn trusted_peer_uses_rightmost_untrusted() {
        let caddy: IpAddr = "172.18.0.5".parse().unwrap();
        assert_eq!(client_ip(&nets(), &h("1.2.3.4"), caddy), "1.2.3.4".parse::<IpAddr>().unwrap());
        // spoofed left-most value is ignored; front proxy 10.9.0.2 is trusted and skipped
        assert_eq!(
            client_ip(&nets(), &h("6.6.6.6, 1.2.3.4, 10.9.0.2"), caddy),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        // no header: the proxy itself
        assert_eq!(client_ip(&nets(), &HeaderMap::new(), caddy), caddy);
        // garbage
        assert_eq!(client_ip(&nets(), &h("nonsense"), caddy), caddy);
        // ipv4-mapped peer
        let mapped: IpAddr = "::ffff:172.18.0.5".parse().unwrap();
        assert_eq!(client_ip(&nets(), &h("1.2.3.4"), mapped), "1.2.3.4".parse::<IpAddr>().unwrap());
    }
}
