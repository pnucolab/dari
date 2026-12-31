//! `dari host-guard` (central DARI host; host network, NET_ADMIN): the host firewall part of the
//! admin access model plus the site routes of `dari site-routes`.
//!
//! nftables table `inet dari_guard` (replaced atomically):
//! - admin ports (every port of `ADMIN_BIND`, tcp + udp; caddy-admin runs in the host network
//!   namespace, so the normal `input` hook sees the packets, no Docker DNAT involved): accepted only
//!   from loopback and from the designated terminals of `ADMIN_TERMINALS` — `ip` entries match the
//!   source IP, `ip@mac` entries the source IP **and** source MAC (only meaningful when the terminal
//!   is on the same L2 segment as the DARI host). Everything else is dropped (rate-limited log).
//! - LDAPS (636, published by Docker): if `LDAPS_ALLOWED` is set, only those sources (IPs/CIDRs);
//!   hooked at prerouting priority -300, i.e. before Docker's DNAT. Empty = open (default).
//!
//! Invalid settings make the guard refuse to start (fail closed).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::Context;
use ipnet::IpNet;

use crate::admin_net::{self, Terminal};
use crate::site::net;

pub const TABLE: &str = "dari_guard";
pub const LDAPS_PORT: u16 = 636;

#[derive(Clone, Debug, PartialEq)]
pub struct GuardCfg {
    pub admin_ports: BTreeSet<u16>,
    pub terminals: Vec<Terminal>,
    pub ldaps_allowed: Vec<IpNet>,
    /// `ADMIN_GROUP_NETS`: also reach the admin port(s) (dari admits only group admins from there)
    pub group_nets: Vec<IpNet>,
}

fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_default()
}

impl GuardCfg {
    pub fn parse(admin_bind: &str, terminals: &str, ldaps_allowed: &str) -> anyhow::Result<Self> {
        let bind = if admin_bind.trim().is_empty() { admin_net::DEFAULT_ADMIN_BIND } else { admin_bind };
        let binds = admin_net::parse_binds(bind).map_err(anyhow::Error::msg)?;
        Ok(GuardCfg {
            admin_ports: binds.iter().map(|b| b.port()).collect(),
            terminals: admin_net::parse_terminals(terminals).map_err(anyhow::Error::msg)?,
            ldaps_allowed: admin_net::parse_net_list("LDAPS_ALLOWED", ldaps_allowed).map_err(anyhow::Error::msg)?,
            group_nets: Vec::new(),
        })
    }

    pub fn with_group_nets(mut self, nets: &str) -> anyhow::Result<Self> {
        self.group_nets = admin_net::parse_net_list("ADMIN_GROUP_NETS", nets).map_err(anyhow::Error::msg)?;
        Ok(self)
    }

    pub fn from_env() -> anyhow::Result<Self> {
        Self::parse(&env("ADMIN_BIND"), &env("ADMIN_TERMINALS"), &env("LDAPS_ALLOWED"))?.with_group_nets(&env("ADMIN_GROUP_NETS"))
    }

    /// One atomic nft transaction (all values come from the strict parsers above).
    pub fn ruleset(&self) -> String {
        let ports = self.admin_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
        let mut r = String::new();
        r.push_str(&format!("add table inet {TABLE}\ndelete table inet {TABLE}\n"));
        r.push_str(&format!("table inet {TABLE} {{\n"));
        r.push_str("  chain admin_input {\n    type filter hook input priority filter - 10; policy accept;\n");
        r.push_str("    iifname \"lo\" accept\n");
        r.push_str(&format!("    tcp dport {{ {ports} }} jump admin_terminal\n"));
        r.push_str(&format!("    udp dport {{ {ports} }} jump admin_terminal\n"));
        r.push_str("  }\n");
        r.push_str("  chain admin_terminal {\n");
        for t in &self.terminals {
            let fam = if t.ip.is_ipv4() { "ip" } else { "ip6" };
            match t.mac_string() {
                Some(mac) => r.push_str(&format!("    {fam} saddr {} ether saddr {mac} accept\n", t.ip)),
                None => r.push_str(&format!("    {fam} saddr {} accept\n", t.ip)),
            }
        }
        let gv4: Vec<String> = self.group_nets.iter().filter(|n| matches!(n, IpNet::V4(_))).map(IpNet::to_string).collect();
        let gv6: Vec<String> = self.group_nets.iter().filter(|n| matches!(n, IpNet::V6(_))).map(IpNet::to_string).collect();
        if !gv4.is_empty() {
            r.push_str(&format!("    ip saddr {{ {} }} accept\n", gv4.join(", ")));
        }
        if !gv6.is_empty() {
            r.push_str(&format!("    ip6 saddr {{ {} }} accept\n", gv6.join(", ")));
        }
        r.push_str("    limit rate 10/minute burst 20 packets log prefix \"dari-guard admin drop: \" level warn\n");
        r.push_str("    drop\n  }\n");
        if !self.ldaps_allowed.is_empty() {
            let v4: Vec<String> = self.ldaps_allowed.iter().filter(|n| matches!(n, IpNet::V4(_))).map(IpNet::to_string).collect();
            let v6: Vec<String> = self.ldaps_allowed.iter().filter(|n| matches!(n, IpNet::V6(_))).map(IpNet::to_string).collect();
            r.push_str("  chain ldaps_prerouting {\n    type filter hook prerouting priority -300; policy accept;\n");
            r.push_str(&format!("    tcp dport {LDAPS_PORT} fib daddr type local jump ldaps_allowed\n  }}\n"));
            r.push_str("  chain ldaps_allowed {\n");
            if !v4.is_empty() {
                r.push_str(&format!("    ip saddr {{ {} }} accept\n", v4.join(", ")));
            }
            if !v6.is_empty() {
                r.push_str(&format!("    ip6 saddr {{ {} }} accept\n", v6.join(", ")));
            }
            r.push_str("    limit rate 10/minute burst 20 packets log prefix \"dari-guard ldaps drop: \" level warn\n");
            r.push_str("    drop\n  }\n");
        }
        r.push_str("}\n");
        r
    }

    pub fn summary(&self) -> String {
        let with_mac = self.terminals.iter().filter(|t| t.mac.is_some()).count();
        let ips: BTreeSet<IpAddr> = self.terminals.iter().map(|t| t.ip).collect();
        format!(
            "admin port(s) {:?}: {} terminal entr(ies) ({} IPs, {with_mac} with MAC), {} group-admin network(s); LDAPS: {}",
            self.admin_ports,
            self.terminals.len(),
            ips.len(),
            self.group_nets.len(),
            if self.ldaps_allowed.is_empty() { "open".to_string() } else { format!("{} allowed source(s)", self.ldaps_allowed.len()) }
        )
    }
}

async fn apply(cfg: &GuardCfg) -> anyhow::Result<()> {
    net::must("nft", &["-f", "-"], Some(cfg.ruleset().as_bytes())).await.map(|_| ())
}

async fn present() -> bool {
    matches!(net::run("nft", &["list", "table", "inet", TABLE], None).await, Ok(o) if o.ok)
}

/// Install the guard table, re-install it if something flushed it, keep the site routes in sync.
pub async fn run() -> anyhow::Result<()> {
    let cfg = GuardCfg::from_env().context("host guard configuration (fail closed)")?;
    apply(&cfg).await.context("installing the nftables host guard")?;
    tracing::info!("dari host-guard: {}", cfg.summary());
    let guard = async {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if !present().await {
                tracing::warn!("nftables table inet {TABLE} missing (firewall reloaded?): re-installing");
                if let Err(e) = apply(&cfg).await {
                    tracing::error!("host guard: {e:#}");
                }
            }
        }
    };
    tokio::select! {
        r = crate::site::run_routes() => r,
        () = guard => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset() {
        let c = GuardCfg::parse(
            "192.168.1.10:9443",
            "192.168.1.20@aa:bb:cc:dd:ee:01,192.168.1.20@aa:bb:cc:dd:ee:02,192.168.1.21,fd00::21@aa:bb:cc:dd:ee:03",
            "",
        )
        .unwrap();
        let r = c.ruleset();
        assert!(r.starts_with("add table inet dari_guard\ndelete table inet dari_guard\n"));
        assert!(r.contains("type filter hook input priority filter - 10; policy accept;"));
        assert!(r.contains("tcp dport { 9443 } jump admin_terminal"));
        assert!(r.contains("udp dport { 9443 } jump admin_terminal"));
        assert!(r.contains("ip saddr 192.168.1.20 ether saddr aa:bb:cc:dd:ee:01 accept"));
        assert!(r.contains("ip saddr 192.168.1.20 ether saddr aa:bb:cc:dd:ee:02 accept"));
        assert!(r.contains("ip saddr 192.168.1.21 accept"));
        assert!(r.contains("ip6 saddr fd00::21 ether saddr aa:bb:cc:dd:ee:03 accept"));
        assert!(r.contains("iifname \"lo\" accept"));
        assert!(r.trim_end().ends_with('}'));
        assert!(!r.contains("ldaps"), "LDAPS open by default");
        // order: accepts before the final drop
        assert!(r.find("ether saddr aa:bb:cc:dd:ee:03 accept").unwrap() < r.rfind("drop").unwrap());

        let c = GuardCfg::parse("127.0.0.1:9443 10.0.0.5:8443", "", "10.1.0.0/16, 10.2.3.4 fd00::/64").unwrap();
        let r = c.ruleset();
        assert!(r.contains("tcp dport { 8443, 9443 }"));
        assert!(r.contains("type filter hook prerouting priority -300; policy accept;"));
        assert!(r.contains("tcp dport 636 fib daddr type local jump ldaps_allowed"));
        assert!(r.contains("ip saddr { 10.1.0.0/16, 10.2.3.4/32 } accept"));
        assert!(r.contains("ip6 saddr { fd00::/64 } accept"));
        // no terminal: only loopback reaches the admin port
        let admin_terminal = &r[r.find("chain admin_terminal").unwrap()..r.find("chain ldaps_prerouting").unwrap()];
        assert!(!admin_terminal.contains("accept\n    ip"), "{admin_terminal}");
        assert!(!admin_terminal.contains("saddr"));

        // fail closed
        assert!(GuardCfg::parse("0.0.0.0:9443", "", "").is_err());
        assert!(GuardCfg::parse("", "192.168.1.0/24", "").is_err());
        assert!(GuardCfg::parse("", "1.2.3.4@zz", "").is_err());
        assert!(GuardCfg::parse("", "", "nonsense").is_err());
        // default bind
        assert_eq!(GuardCfg::parse("", "", "").unwrap().admin_ports, BTreeSet::from([9443]));
        let g = GuardCfg::parse("", "10.0.0.9", "").unwrap().with_group_nets("10.1.0.0/16 fd00::/64").unwrap();
        let rs = g.ruleset();
        assert!(rs.contains("ip saddr { 10.1.0.0/16 } accept"), "{rs}");
        assert!(rs.contains("ip6 saddr { fd00::/64 } accept"), "{rs}");
        assert!(GuardCfg::parse("", "", "").unwrap().with_group_nets("junk").is_err());
    }
}
