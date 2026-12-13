//! The site config sent by the central DARI (`GET /api/site/config`), validated into typed values,
//! and everything rendered from it (WireGuard config, nftables ruleset, syncrepl directive). Nothing
//! from the API is ever used without being parsed first; the rendered text only contains values
//! re-formatted from parsed types (addresses, keys checked as base64 of 32 bytes, numbers).

use std::net::Ipv4Addr;

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::api::sites::{parse_ca_pem, parse_endpoint};
use crate::validate::{is_valid_base_dn, is_valid_hostname, is_valid_wg_key};

pub const IFACE: &str = "dari-site";
/// nftables table owned by `dari site` (replaced atomically on every apply).
pub const NFT_TABLE: &str = "dari_site";
/// `proto` of the routes managed by `dari site` / `dari site-routes`.
pub const ROUTE_PROTO: &str = "222";
pub const PQ_GROUPS: &str = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub name: String,
    pub public_key: String,
    pub preshared_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<Ipv4Net>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteCfg {
    pub site_id: i64,
    pub site_name: String,
    pub subnet: Ipv4Net,
    pub satellite_ip: Option<Ipv4Addr>,
    pub provider_uri: String,
    pub base_dn: String,
    pub bind_dn: String,
    pub password: String,
    pub central_ca_pem: String,
    pub acls: Vec<String>,
    /// interface address with the overlay prefix
    pub wg_address: Ipv4Net,
    pub listen_port: u16,
    pub mtu: u16,
    pub peers: Vec<Peer>,
    pub central_ip: Option<Ipv4Addr>,
    pub tcp_ports: Vec<u16>,
}

fn s<'a>(v: &'a Value, k: &str) -> anyhow::Result<&'a str> {
    v.get(k).and_then(Value::as_str).ok_or_else(|| anyhow!("site config: missing {k}"))
}

fn opt_s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|x| !x.is_empty())
}

/// `ldaps://host[:port]` (DNS name or IPv4), no path. Normalised.
pub fn parse_ldaps_uri(u: &str) -> Option<String> {
    let rest = u.trim().strip_prefix("ldaps://")?.trim_end_matches('/');
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p.parse::<u16>().ok().filter(|n| *n > 0 && p.bytes().all(|c| c.is_ascii_digit()))?)),
        None => (rest, None),
    };
    let host_ok = host.parse::<Ipv4Addr>().is_ok() || (is_valid_hostname(host) && !host.bytes().all(|c| c.is_ascii_digit() || c == b'.'));
    if !host_ok {
        return None;
    }
    Some(match port {
        Some(p) => format!("ldaps://{}:{p}", host.to_ascii_lowercase()),
        None => format!("ldaps://{}", host.to_ascii_lowercase()),
    })
}

/// Replication password: the central DARI issues random URL-safe tokens.
fn is_valid_password(p: &str) -> bool {
    (16..=128).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn is_valid_psk(k: &str) -> bool {
    is_valid_wg_key(k)
}

/// olcAccess value from central: `{n}to …`, single line, bounded. (Central is the authority for
/// the replica's ACLs; this only guards the LDAP modify against garbage.)
fn is_sane_acl(i: usize, a: &str) -> bool {
    a.len() <= 64 * 1024 && a.starts_with(&format!("{{{i}}}to ")) && !a.chars().any(|c| c.is_control())
}

impl SiteCfg {
    pub fn parse(v: &Value) -> anyhow::Result<SiteCfg> {
        let site = v.get("site").context("site config: missing site")?;
        let site_id = site.get("id").and_then(Value::as_i64).filter(|i| *i > 0).context("site config: site.id")?;
        let site_name: String = s(site, "name")?.chars().filter(|c| !c.is_control()).take(64).collect();
        let subnet: Ipv4Net = s(site, "nfs_subnet")?.parse::<Ipv4Net>().context("site config: nfs_subnet")?.trunc();
        let satellite_ip = opt_s(site, "satellite_ip").map(|x| x.parse::<Ipv4Addr>()).transpose().context("satellite_ip")?;

        let ldap = v.get("ldap").context("site config: missing ldap")?;
        let provider_uri = parse_ldaps_uri(s(ldap, "provider_uri")?).context("site config: provider_uri must be ldaps://host[:port]")?;
        let base_dn = s(ldap, "base_dn")?.to_string();
        if !is_valid_base_dn(&base_dn) {
            bail!("site config: invalid base_dn");
        }
        let bind_dn = s(ldap, "bind_dn")?.to_string();
        if bind_dn != crate::acl::site_dn(site_id, &base_dn) {
            bail!("site config: unexpected bind_dn");
        }
        let password = s(ldap, "password")?.to_string();
        if !is_valid_password(&password) {
            bail!("site config: invalid replication password");
        }
        let (central_ca_pem, _) =
            parse_ca_pem(s(ldap, "central_ca_pem")?).context("site config: central_ca_pem is not a PEM certificate")?;

        let acls: Vec<String> = v
            .get("acls")
            .and_then(Value::as_array)
            .context("site config: missing acls")?
            .iter()
            .map(|a| a.as_str().map(str::to_string))
            .collect::<Option<_>>()
            .context("site config: acls must be strings")?;
        if acls.is_empty() || acls.len() > 4096 || !acls.iter().enumerate().all(|(i, a)| is_sane_acl(i, a)) {
            bail!("site config: invalid acls");
        }

        let wg = v.get("wg").context("site config: missing wg")?;
        let wg_address: Ipv4Net = s(wg, "address")?.parse().context("site config: wg.address")?;
        let listen_port = wg.get("listen_port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0);
        let listen_port = listen_port.context("site config: wg.listen_port")?;
        let mtu = wg.get("mtu").and_then(Value::as_u64).and_then(|m| u16::try_from(m).ok()).filter(|m| (1280..=8920).contains(m));
        let mtu = mtu.context("site config: wg.mtu")?;
        let mut peers = Vec::new();
        for p in wg.get("peers").and_then(Value::as_array).context("site config: wg.peers")? {
            let public_key = s(p, "public_key")?.to_string();
            let preshared_key = s(p, "preshared_key")?.to_string();
            if !is_valid_wg_key(&public_key) || !is_valid_psk(&preshared_key) {
                bail!("site config: invalid peer key");
            }
            let endpoint = match opt_s(p, "endpoint") {
                None => None,
                Some(e) => Some(parse_endpoint(e).context("site config: invalid peer endpoint")?),
            };
            let allowed_ips: Vec<Ipv4Net> = p
                .get("allowed_ips")
                .and_then(Value::as_array)
                .context("site config: peer allowed_ips")?
                .iter()
                .map(|a| a.as_str().and_then(|x| x.parse::<Ipv4Net>().ok()).map(|n| n.trunc()))
                .collect::<Option<_>>()
                .context("site config: invalid allowed_ips")?;
            // a peer must never claim our own network or a default route
            if allowed_ips.iter().any(|n| n.prefix_len() < 8 || n.contains(&subnet) || subnet.contains(n)) {
                bail!("site config: peer allowed_ips overlap the own site network");
            }
            let name: String = opt_s(p, "name").unwrap_or("").chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(64).collect();
            peers.push(Peer { name, public_key, preshared_key, endpoint, allowed_ips });
        }
        let fw = v.get("firewall");
        let central_ip = fw.and_then(|f| opt_s(f, "central_ip")).map(|x| x.parse::<Ipv4Addr>()).transpose().context("central_ip")?;
        let mut tcp_ports: Vec<u16> = match fw.and_then(|f| f.get("tcp_ports")).and_then(Value::as_array) {
            None => vec![],
            Some(a) => a
                .iter()
                .map(|p| p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0))
                .collect::<Option<_>>()
                .context("site config: invalid tcp_ports")?,
        };
        tcp_ports.sort_unstable();
        tcp_ports.dedup();
        tcp_ports.retain(|p| *p != 2049);
        if tcp_ports.len() > 20 {
            bail!("site config: too many tcp_ports");
        }
        Ok(SiteCfg {
            site_id,
            site_name,
            subnet,
            satellite_ip,
            provider_uri,
            base_dn,
            bind_dn,
            password,
            central_ca_pem,
            acls,
            wg_address,
            listen_port,
            mtu,
            peers,
            central_ip,
            tcp_ports,
        })
    }

    /// Networks of the other sites (peers' allowed IPs outside the overlay), routed via the tunnel.
    pub fn remote_subnets(&self) -> Vec<Ipv4Net> {
        let overlay = self.wg_address.trunc();
        let mut v: Vec<Ipv4Net> =
            self.peers.iter().flat_map(|p| p.allowed_ips.iter().copied()).filter(|n| !overlay.contains(n)).collect();
        v.sort();
        v.dedup();
        v
    }

    /// `wg syncconf` input.
    pub fn wg_conf(&self, private_key: &str) -> anyhow::Result<String> {
        if !is_valid_wg_key(private_key) {
            bail!("invalid WireGuard private key");
        }
        let mut c = format!("[Interface]\nPrivateKey = {private_key}\nListenPort = {}\n", self.listen_port);
        for p in &self.peers {
            c.push_str(&format!("\n[Peer]\nPublicKey = {}\nPresharedKey = {}\n", p.public_key, p.preshared_key));
            if let Some(e) = &p.endpoint {
                c.push_str(&format!("Endpoint = {e}\n"));
            }
            let allowed: Vec<String> = p.allowed_ips.iter().map(Ipv4Net::to_string).collect();
            c.push_str(&format!("AllowedIPs = {}\nPersistentKeepalive = 25\n", allowed.join(", ")));
        }
        Ok(c)
    }

    /// nftables ruleset (one atomic transaction): forwarding over the tunnel only between site
    /// networks (NFS, ICMP, established, `site_forward_ports`), anything from the central DARI host
    /// (VPN clients, masqueraded there), MSS clamping to the tunnel MTU, no NAT. Traffic not
    /// touching the tunnel is left alone (Docker and the host's own rules).
    pub fn nft_ruleset(&self) -> String {
        let remote = self.remote_subnets();
        let elems = |v: &[Ipv4Net]| v.iter().map(Ipv4Net::to_string).collect::<Vec<_>>().join(", ");
        let mss = self.mtu.saturating_sub(40);
        let i = IFACE;
        let mut r = String::new();
        r.push_str(&format!("add table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n"));
        r.push_str(&format!("table inet {NFT_TABLE} {{\n"));
        r.push_str(&format!("  set local4 {{\n    type ipv4_addr; flags interval;\n    elements = {{ {} }}\n  }}\n", self.subnet));
        r.push_str("  set remote4 {\n    type ipv4_addr; flags interval;\n");
        if !remote.is_empty() {
            r.push_str(&format!("    elements = {{ {} }}\n", elems(&remote)));
        }
        r.push_str("  }\n");
        r.push_str("  chain forward {\n    type filter hook forward priority filter; policy accept;\n");
        // MSS clamping (both directions, never raises the MSS)
        for dir in ["oifname", "iifname"] {
            r.push_str(&format!(
                "    {dir} \"{i}\" tcp flags & (syn | rst) == syn tcp option maxseg size > {mss} tcp option maxseg size set {mss}\n"
            ));
        }
        r.push_str(&format!("    iifname != \"{i}\" oifname != \"{i}\" accept\n"));
        r.push_str("    ct state established,related accept\n    ct state invalid drop\n");
        let mut tcp: Vec<String> = vec!["2049".into()];
        tcp.extend(self.tcp_ports.iter().map(u16::to_string));
        let tcp = tcp.join(", ");
        let icmp = "icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem }";
        for (dir, src, dst) in [("oifname", "@local4", "@remote4"), ("iifname", "@remote4", "@local4")] {
            r.push_str(&format!("    {dir} \"{i}\" ip saddr {src} ip daddr {dst} tcp dport {{ {tcp} }} accept\n"));
            r.push_str(&format!("    {dir} \"{i}\" ip saddr {src} ip daddr {dst} {icmp} accept\n"));
        }
        if let Some(c) = self.central_ip {
            // the central DARI host (VPN clients are masqueraded to its site address): any port
            if self.subnet.contains(&c) {
                r.push_str(&format!("    oifname \"{i}\" ip saddr {c} ip daddr @remote4 accept\n"));
            } else if remote.iter().any(|n| n.contains(&c)) {
                r.push_str(&format!("    iifname \"{i}\" ip saddr {c} ip daddr @local4 accept\n"));
            }
        }
        r.push_str(&format!("    iifname \"{i}\" counter drop\n    oifname \"{i}\" counter drop\n  }}\n}}\n"));
        r
    }

    /// Path of the central CA file as slapd sees it.
    pub fn syncrepl(&self, central_ca_path: &str) -> anyhow::Result<String> {
        if !central_ca_path.starts_with('/') || central_ca_path.bytes().any(|c| c.is_ascii_whitespace() || c == b'"') {
            bail!("invalid CA path");
        }
        // everything readable by cn=site-<id> (central ACL: base entry, ou=users/groups/nodes/
        // policies; never ou=guests or ou=sites), all user and operational attributes (password
        // hashes, ppolicy locks), refreshAndPersist, retry forever
        Ok(format!(
            "{{0}}rid={rid:03} provider={uri} bindmethod=simple binddn=\"{dn}\" credentials={pw} searchbase=\"{base}\" \
             scope=sub attrs=\"*,+\" type=refreshAndPersist retry=\"5 12 30 +\" timeout=15 network-timeout=10 \
             keepalive=240:10:30 schemachecking=off tls_cacert={ca} tls_reqcert=demand tls_protocol_min=3.4 \
             tls_ecname={PQ_GROUPS}",
            rid = 1,
            uri = self.provider_uri,
            dn = self.bind_dn,
            pw = self.password,
            base = self.base_dn,
            ca = central_ca_path,
        ))
    }
}

/// `wg show <if> latest-handshakes` → (public key, unix time).
pub fn parse_handshakes(out: &str) -> Vec<(String, i64)> {
    out.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (k, t) = (it.next()?, it.next()?.parse::<i64>().ok()?);
            is_valid_wg_key(k).then(|| (k.to_string(), t))
        })
        .collect()
}

/// Base64 public key check for keys read back from `wg`.
pub fn b64_32(s: &str) -> bool {
    base64::engine::general_purpose::STANDARD.decode(s.trim()).is_ok_and(|k| k.len() == 32)
}

/// Lines `<subnet> <gateway>` of `/vpn_policy/routes` (invalid lines are skipped).
pub fn parse_routes_file(s: &str) -> Vec<(Ipv4Net, Ipv4Addr)> {
    let mut v: Vec<(Ipv4Net, Ipv4Addr)> = s
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let net = it.next()?.parse::<Ipv4Net>().ok()?.trunc();
            let via = it.next()?.parse::<Ipv4Addr>().ok()?;
            (it.next().is_none() && net.prefix_len() >= 8 && !via.is_unspecified()).then_some((net, via))
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;

    pub fn key(b: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([b; 32])
    }

    pub fn pem() -> String {
        let der: Vec<u8> = (0..120u32).map(|i| i as u8).collect();
        format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", base64::engine::general_purpose::STANDARD.encode(&der))
    }

    pub fn sample() -> Value {
        json!({
            "site": {"id": 1, "name": "A", "nfs_subnet": "192.168.1.0/24", "satellite_ip": "192.168.1.250"},
            "ldap": {"provider_uri": "ldaps://dari.example.org", "base_dn": "dc=example,dc=org",
                     "bind_dn": "cn=site-1,ou=sites,dc=example,dc=org", "password": "abcdefghijklmnop_-123", "central_ca_pem": pem()},
            "acls": ["{0}to * by * break", "{1}to * by * none"],
            "wg": {"address": "10.250.0.1/16", "listen_port": 51820, "mtu": 1420, "peers": [
                {"name": "B", "public_key": key(2), "preshared_key": key(9), "endpoint": "sat-b.example.org:51820",
                 "allowed_ips": ["10.250.0.2/32", "192.168.2.0/24"]},
                {"name": "C", "public_key": key(3), "preshared_key": key(8), "endpoint": null,
                 "allowed_ips": ["10.250.0.3/32", "10.20.0.0/16"]}
            ]},
            "nodes": [{"nfs_ip": "192.168.1.3"}],
            "firewall": {"central_ip": "192.168.1.5", "tcp_ports": [8888, 22]}
        })
    }

    #[test]
    fn parses_and_renders() {
        let c = SiteCfg::parse(&sample()).unwrap();
        assert_eq!(c.remote_subnets(), vec!["10.20.0.0/16".parse::<Ipv4Net>().unwrap(), "192.168.2.0/24".parse().unwrap()]);
        assert_eq!(c.tcp_ports, vec![22, 8888]);
        let wg = c.wg_conf(&key(1)).unwrap();
        assert!(wg.contains("ListenPort = 51820\n"));
        assert!(wg.contains("Endpoint = sat-b.example.org:51820\n"));
        assert!(wg.contains("AllowedIPs = 10.250.0.2/32, 192.168.2.0/24\n"));
        assert_eq!(wg.matches("[Peer]").count(), 2);
        assert_eq!(wg.matches("Endpoint").count(), 1, "peer C has no endpoint (it connects to us)");
        assert!(c.wg_conf("bad").is_err());
        let sr = c.syncrepl("/etc/openldap/replica/central-ca.pem").unwrap();
        assert!(sr.starts_with("{0}rid=001 provider=ldaps://dari.example.org bindmethod=simple"));
        assert!(sr.contains("binddn=\"cn=site-1,ou=sites,dc=example,dc=org\""));
        assert!(sr.contains("type=refreshAndPersist"));
        assert!(sr.contains("tls_reqcert=demand tls_protocol_min=3.4 tls_ecname=X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"));
        assert!(c.syncrepl("/x y").is_err());
    }

    #[test]
    fn nft_rules() {
        let c = SiteCfg::parse(&sample()).unwrap();
        let r = c.nft_ruleset();
        assert!(r.starts_with("add table inet dari_site\ndelete table inet dari_site\n"));
        assert!(r.contains("elements = { 192.168.1.0/24 }"));
        assert!(r.contains("elements = { 10.20.0.0/16, 192.168.2.0/24 }"));
        assert!(r.contains("oifname \"dari-site\" tcp flags & (syn | rst) == syn tcp option maxseg size > 1380 tcp option maxseg size set 1380"));
        assert!(r.contains("oifname \"dari-site\" ip saddr @local4 ip daddr @remote4 tcp dport { 2049, 22, 8888 } accept"));
        assert!(r.contains("iifname \"dari-site\" ip saddr @remote4 ip daddr @local4 tcp dport { 2049, 22, 8888 } accept"));
        assert!(r.contains("oifname \"dari-site\" ip saddr 192.168.1.5 ip daddr @remote4 accept"), "central host in this site");
        assert!(!r.contains("masquerade") && !r.contains(" nat") && !r.contains("snat"), "no NAT");
        assert!(r.trim_end().ends_with("oifname \"dari-site\" counter drop\n  }\n}"));
        // central host in a remote site: incoming from it, any port
        let mut v = sample();
        v["firewall"]["central_ip"] = json!("192.168.2.9");
        v["firewall"]["tcp_ports"] = json!([]);
        let r = SiteCfg::parse(&v).unwrap().nft_ruleset();
        assert!(r.contains("iifname \"dari-site\" ip saddr 192.168.2.9 ip daddr @local4 accept"));
        assert!(r.contains("tcp dport { 2049 } accept"));
        // no peers: empty remote set without elements
        let mut v = sample();
        v["wg"]["peers"] = json!([]);
        v["wg"]["mtu"] = json!(9000 - 80);
        let r = SiteCfg::parse(&v).unwrap().nft_ruleset();
        assert!(r.contains("set remote4 {\n    type ipv4_addr; flags interval;\n  }"));
        assert!(r.contains("maxseg size set 8880"));
    }

    #[test]
    fn rejects_bad_input() {
        let bad = |f: &dyn Fn(&mut Value)| {
            let mut v = sample();
            f(&mut v);
            SiteCfg::parse(&v).is_err()
        };
        assert!(bad(&|v| v["ldap"]["provider_uri"] = json!("ldap://x.org")));
        assert!(bad(&|v| v["ldap"]["provider_uri"] = json!("ldaps://x.org/dc=a")));
        assert!(bad(&|v| v["ldap"]["provider_uri"] = json!("ldaps://x.org\" by * write")));
        assert!(bad(&|v| v["ldap"]["bind_dn"] = json!("cn=admin,dc=example,dc=org")));
        assert!(bad(&|v| v["ldap"]["base_dn"] = json!("dc=x)(a")));
        assert!(bad(&|v| v["ldap"]["password"] = json!("short")));
        assert!(bad(&|v| v["ldap"]["password"] = json!("abcdefghijklmnop qrs\"")));
        assert!(bad(&|v| v["ldap"]["central_ca_pem"] = json!("nope")));
        assert!(bad(&|v| v["acls"] = json!(["{1}to *"])));
        assert!(bad(&|v| v["acls"] = json!(["{0}to *\n"])));
        assert!(bad(&|v| v["acls"] = json!([])));
        assert!(bad(&|v| v["wg"]["peers"][0]["public_key"] = json!("x\nPostUp = rm -rf /")));
        assert!(bad(&|v| v["wg"]["peers"][0]["preshared_key"] = json!("abc")));
        assert!(bad(&|v| v["wg"]["peers"][0]["endpoint"] = json!("h:1\nPostUp=x")));
        assert!(bad(&|v| v["wg"]["peers"][0]["allowed_ips"] = json!(["0.0.0.0/0"])));
        assert!(bad(&|v| v["wg"]["peers"][0]["allowed_ips"] = json!(["192.168.1.0/25"])), "own network");
        assert!(bad(&|v| v["wg"]["peers"][0]["allowed_ips"] = json!(["192.168.2.0/24; drop"])));
        assert!(bad(&|v| v["wg"]["mtu"] = json!(100)));
        assert!(bad(&|v| v["wg"]["listen_port"] = json!(0)));
        assert!(bad(&|v| v["firewall"]["tcp_ports"] = json!(["22; flush ruleset"])));
        assert!(bad(&|v| v["firewall"]["central_ip"] = json!("1.2.3.4 accept")));
        assert!(bad(&|v| v["site"]["nfs_subnet"] = json!("fd00::/64")));
        // 2049 in tcp_ports is ignored (always open)
        let mut v = sample();
        v["firewall"]["tcp_ports"] = json!([2049]);
        assert!(SiteCfg::parse(&v).unwrap().tcp_ports.is_empty());
    }

    #[test]
    fn ldaps_uris() {
        assert_eq!(parse_ldaps_uri("ldaps://Dari.Example.org/").as_deref(), Some("ldaps://dari.example.org"));
        assert_eq!(parse_ldaps_uri("ldaps://10.0.0.1:636").as_deref(), Some("ldaps://10.0.0.1:636"));
        for bad in ["ldap://x.org", "ldaps://", "ldaps://x.org:0", "ldaps://1.2.3.999", "ldaps://a b", "ldaps://x.org/dc=x"] {
            assert_eq!(parse_ldaps_uri(bad), None, "{bad}");
        }
    }

    #[test]
    fn helpers() {
        let k = key(4);
        let out = format!("{k}\t1765600000\n{}\t0\ngarbage\n", key(5));
        assert_eq!(parse_handshakes(&out), vec![(k.clone(), 1765600000), (key(5), 0)]);
        assert!(b64_32(&k));
        let r = parse_routes_file("192.168.2.0/24 192.168.1.250\n10.20.0.7/16 192.168.1.250\nbad line\n0.0.0.0/0 1.1.1.1\n1.2.3.0/24 1.1.1.1 x\n");
        assert_eq!(
            r,
            vec![("10.20.0.0/16".parse().unwrap(), "192.168.1.250".parse().unwrap()), ("192.168.2.0/24".parse().unwrap(), "192.168.1.250".parse().unwrap())]
        );
    }
}
