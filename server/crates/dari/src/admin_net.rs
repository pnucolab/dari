//! Admin panel network settings shared by `dari serve` (admin listener) and `dari host-guard`:
//! `ADMIN_BIND` (addresses caddy-admin listens on), `ADMIN_HOSTNAMES`, `ADMIN_TERMINALS`
//! (designated admin terminals, `ip` or `ip@mac`) and `LDAPS_ALLOWED`. Everything is parsed
//! strictly; any invalid entry is an error (the services refuse to start: fail closed).

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;

pub const DEFAULT_ADMIN_PORT: u16 = 9443;
pub const DEFAULT_ADMIN_BIND: &str = "127.0.0.1:9443";
pub const MAX_TERMINALS: usize = 256;
pub const MAX_BINDS: usize = 16;

/// A designated admin terminal: its IP and, optionally, the MAC address it must come from
/// (checked only by the host guard; dari sees IPs only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Terminal {
    pub ip: IpAddr,
    pub mac: Option<[u8; 6]>,
}

impl Terminal {
    pub fn mac_string(&self) -> Option<String> {
        self.mac.map(|m| m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
    }
}

impl std::fmt::Display for Terminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.mac_string() {
            Some(m) => write!(f, "{}@{m}", self.ip),
            None => write!(f, "{}", self.ip),
        }
    }
}

fn items(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty())
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Strict unicast IP (no unspecified / multicast / broadcast).
fn parse_host_ip(s: &str) -> Option<IpAddr> {
    let ip = canonical(s.parse::<IpAddr>().ok()?);
    let bad = ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    (!bad).then_some(ip)
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    // multicast / broadcast source MACs never belong to a terminal
    if mac[0] & 1 == 1 {
        return None;
    }
    Some(mac)
}

/// `ADMIN_TERMINALS`: comma/space separated `ip` or `ip@mac` (≤ 256 entries, IPv4 or IPv6; the same
/// IP may appear with several MACs and vice versa). Empty = no terminal (only the host itself).
pub fn parse_terminals(s: &str) -> Result<Vec<Terminal>, String> {
    let mut out = BTreeSet::new();
    for item in items(s) {
        let (ip_s, mac_s) = match item.split_once('@') {
            Some((i, m)) => (i, Some(m)),
            None => (item, None),
        };
        let ip_s = ip_s.trim_start_matches('[').trim_end_matches(']');
        let ip = parse_host_ip(ip_s).ok_or_else(|| format!("ADMIN_TERMINALS: invalid IP in {item:?}"))?;
        let mac = match mac_s {
            None => None,
            Some(m) => Some(parse_mac(m).ok_or_else(|| format!("ADMIN_TERMINALS: invalid MAC in {item:?}"))?),
        };
        out.insert(Terminal { ip, mac });
        if out.len() > MAX_TERMINALS {
            return Err(format!("ADMIN_TERMINALS: more than {MAX_TERMINALS} entries"));
        }
    }
    Ok(out.into_iter().collect())
}

/// `ADMIN_BIND`: comma/space separated `ip[:port]` (`[v6]:port` for IPv6; port defaults to 9443).
/// Wildcard addresses are refused: the admin site binds only to explicit (local) addresses.
pub fn parse_binds(s: &str) -> Result<Vec<SocketAddr>, String> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for item in items(s) {
        let addr = if let Ok(a) = item.parse::<SocketAddr>() {
            a
        } else {
            let bare = item.trim_start_matches('[').trim_end_matches(']');
            match bare.parse::<IpAddr>() {
                Ok(ip) => SocketAddr::new(ip, DEFAULT_ADMIN_PORT),
                Err(_) => return Err(format!("ADMIN_BIND: invalid address {item:?} (ip:port)")),
            }
        };
        let ip = canonical(addr.ip());
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(format!("ADMIN_BIND: {item:?} is not allowed (bind to explicit local addresses only)"));
        }
        if addr.port() == 0 {
            return Err(format!("ADMIN_BIND: invalid port in {item:?}"));
        }
        let addr = SocketAddr::new(ip, addr.port());
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    if out.is_empty() {
        return Err("ADMIN_BIND: no address".into());
    }
    if out.len() > MAX_BINDS {
        return Err(format!("ADMIN_BIND: more than {MAX_BINDS} addresses"));
    }
    Ok(out)
}

fn is_hostname(h: &str) -> bool {
    h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && h.parse::<IpAddr>().is_err()
}

/// `ADMIN_HOSTNAMES`: optional internal DNS names of the admin site.
pub fn parse_hostnames(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in items(s) {
        let h = item.to_ascii_lowercase();
        if !is_hostname(&h) {
            return Err(format!("ADMIN_HOSTNAMES: invalid host name {item:?}"));
        }
        if !out.contains(&h) {
            out.push(h);
        }
    }
    Ok(out)
}

fn origin(host: &str, port: u16) -> String {
    if port == 443 { format!("https://{host}") } else { format!("https://{host}:{port}") }
}

/// Origins the admin SPA can be served from: every bind address, `localhost` for loopback binds,
/// and every host name on every bind port. CSRF (`Origin`) is checked against this list.
pub fn admin_origins(binds: &[SocketAddr], hostnames: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |o: String| {
        if !out.contains(&o) {
            out.push(o);
        }
    };
    for b in binds {
        let host = match b.ip() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        push(origin(&host, b.port()));
        if b.ip().is_loopback() {
            push(origin("localhost", b.port()));
        }
    }
    for b in binds {
        for h in hostnames {
            push(origin(h, b.port()));
        }
    }
    out
}

/// Addresses of the DARI host itself on the admin site: the `ADMIN_BIND` addresses. A browser on the
/// host that opens `https://<ADMIN_BIND>` connects from that address (over `lo`, which host-guard
/// accepts), not from 127.0.0.1. Packets from outside with a local source address are dropped by the
/// kernel as martians, so this cannot be spoofed.
pub fn host_ips(binds: &[SocketAddr]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for b in binds {
        let ip = canonical(b.ip());
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// May this client IP use the admin listener? The host itself (loopback and its own admin
/// addresses `host`, see [`host_ips`]) always may, everyone else only as a designated terminal.
pub fn terminal_allowed(terminals: &[Terminal], host: &[IpAddr], ip: IpAddr) -> bool {
    let ip = canonical(ip);
    ip.is_loopback() || host.contains(&ip) || terminals.iter().any(|t| t.ip == ip)
}

/// `LDAPS_ALLOWED`: comma/space separated IPs or CIDRs allowed to reach LDAPS (636); empty = open.
pub fn parse_net_list(var: &str, s: &str) -> Result<Vec<IpNet>, String> {
    let mut out = Vec::new();
    for item in items(s) {
        let net = if let Ok(n) = item.parse::<IpNet>() {
            n.trunc()
        } else if let Some(ip) = parse_host_ip(item) {
            IpNet::from(ip)
        } else {
            return Err(format!("{var}: invalid IP/CIDR {item:?}"));
        };
        if !out.contains(&net) {
            out.push(net);
        }
        if out.len() > 1024 {
            return Err(format!("{var}: too many entries"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminals() {
        let t = parse_terminals(
            "192.168.1.20@AA:bb:cc:dd:ee:01, 192.168.1.20@aa-bb-cc-dd-ee-02 192.168.1.21\n\
             fd00::20@aa:bb:cc:dd:ee:01,[fd00::21],192.168.1.21",
        )
        .unwrap();
        assert_eq!(t.len(), 5, "{t:?}"); // duplicate 192.168.1.21 folded
        assert!(t.iter().any(|x| x.to_string() == "192.168.1.20@aa:bb:cc:dd:ee:01"));
        assert!(t.iter().any(|x| x.to_string() == "192.168.1.20@aa:bb:cc:dd:ee:02"));
        assert!(t.iter().any(|x| x.to_string() == "fd00::20@aa:bb:cc:dd:ee:01"));
        assert!(t.iter().any(|x| x.to_string() == "fd00::21"));
        assert!(parse_terminals("").unwrap().is_empty());
        assert!(parse_terminals("  ,, ").unwrap().is_empty());
        // fail closed on anything odd
        for bad in [
            "192.168.1.0/24",
            "192.168.1.300",
            "host.example",
            "192.168.1.20@aa:bb:cc:dd:ee",
            "192.168.1.20@aa:bb:cc:dd:ee:zz",
            "192.168.1.20@01:00:5e:00:00:01",
            "192.168.1.20@",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
            "1.2.3.4;rm",
            "1.2.3.4@aa:bb:cc:dd:ee:ff@x",
        ] {
            assert!(parse_terminals(bad).is_err(), "{bad} accepted");
        }
        // ≤ 256 entries
        let many: Vec<String> = (0..256).map(|i| format!("10.0.{}.{}", i / 250, i % 250 + 1)).collect();
        assert_eq!(parse_terminals(&many.join(",")).unwrap().len(), 256);
        let too_many: Vec<String> = (0..257).map(|i| format!("10.0.{}.{}", i / 250, i % 250 + 1)).collect();
        assert!(parse_terminals(&too_many.join(",")).is_err());
        // ipv4-mapped is folded to ipv4
        assert_eq!(parse_terminals("::ffff:10.1.2.3").unwrap()[0].ip, "10.1.2.3".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn allowed() {
        let t = parse_terminals("192.168.1.20@aa:bb:cc:dd:ee:01,fd00::21").unwrap();
        let host = host_ips(&parse_binds("192.168.1.5:9443,[fd00::5]:9443,192.168.1.5:9444").unwrap());
        assert_eq!(host.len(), 2);
        assert!(terminal_allowed(&t, &host, "192.168.1.20".parse().unwrap()));
        assert!(terminal_allowed(&t, &host, "::ffff:192.168.1.20".parse().unwrap()));
        assert!(terminal_allowed(&t, &host, "fd00::21".parse().unwrap()));
        assert!(terminal_allowed(&t, &host, "127.0.0.1".parse().unwrap()));
        assert!(terminal_allowed(&t, &host, "::1".parse().unwrap()));
        assert!(!terminal_allowed(&t, &host, "192.168.1.21".parse().unwrap()));
        assert!(!terminal_allowed(&[], &[], "10.0.0.1".parse().unwrap()));
        assert!(terminal_allowed(&[], &[], "127.0.0.1".parse().unwrap()));
        // the host itself on its admin address, also without any terminal
        assert!(terminal_allowed(&[], &host, "192.168.1.5".parse().unwrap()));
        assert!(terminal_allowed(&[], &host, "::ffff:192.168.1.5".parse().unwrap()));
        assert!(terminal_allowed(&[], &host, "fd00::5".parse().unwrap()));
        assert!(!terminal_allowed(&[], &host, "192.168.1.6".parse().unwrap()));
    }

    #[test]
    fn binds_and_origins() {
        let b = parse_binds(DEFAULT_ADMIN_BIND).unwrap();
        assert_eq!(b, vec!["127.0.0.1:9443".parse::<SocketAddr>().unwrap()]);
        let b = parse_binds("192.168.1.10, [fd00::10]:8443 10.0.0.5:443 192.168.1.10:9443").unwrap();
        assert_eq!(b.len(), 3);
        let h = parse_hostnames("Dari-Admin.lan").unwrap();
        let o = admin_origins(&b, &h);
        assert_eq!(
            o,
            vec![
                "https://192.168.1.10:9443",
                "https://[fd00::10]:8443",
                "https://10.0.0.5",
                "https://dari-admin.lan:9443",
                "https://dari-admin.lan:8443",
                "https://dari-admin.lan",
            ]
        );
        let o = admin_origins(&parse_binds("127.0.0.1:9443").unwrap(), &[]);
        assert_eq!(o, vec!["https://127.0.0.1:9443", "https://localhost:9443"]);
        for bad in ["0.0.0.0:9443", "[::]:9443", "", "host:9443", "1.2.3.4:0", "1.2.3.4:99999", "224.0.0.1"] {
            assert!(parse_binds(bad).is_err(), "{bad} accepted");
        }
        for bad in ["-x.lan", "a..b", "1.2.3.4", "a_b.lan", "x.lan/evil"] {
            assert!(parse_hostnames(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn net_list() {
        let n = parse_net_list("LDAPS_ALLOWED", "10.0.0.5, 192.168.1.0/24 fd00::/64 192.168.1.7/24").unwrap();
        assert_eq!(n.len(), 3);
        assert!(parse_net_list("LDAPS_ALLOWED", "").unwrap().is_empty());
        assert!(parse_net_list("LDAPS_ALLOWED", "10.0.0.0/33").is_err());
        assert!(parse_net_list("LDAPS_ALLOWED", "x").is_err());
    }
}
