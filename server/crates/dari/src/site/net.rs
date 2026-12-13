//! Network state of a satellite (or the central host): `ip`, `wg` and `nft` run via execve (never a
//! shell), with a cleared environment; inputs are rendered from validated types only.

use std::net::Ipv4Addr;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use ipnet::Ipv4Net;
use serde_json::Value;
use tokio::io::AsyncWriteExt;

use super::config::{IFACE, ROUTE_PROTO, SiteCfg};

const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

pub struct Out {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Run `prog args…` (no shell), optionally feeding `stdin`; 30 s timeout.
pub async fn run(prog: &str, args: &[&str], stdin: Option<&[u8]>) -> anyhow::Result<Out> {
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .env("PATH", PATH)
        .env("LC_ALL", "C")
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().with_context(|| format!("starting {prog}"))?;
    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(data).await.with_context(|| format!("writing to {prog}"))?;
        drop(pipe);
    }
    let out = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .with_context(|| format!("{prog} timed out"))??;
    Ok(Out {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().chars().take(2000).collect(),
    })
}

/// Like [`run`], failing on a non-zero exit.
pub async fn must(prog: &str, args: &[&str], stdin: Option<&[u8]>) -> anyhow::Result<String> {
    let o = run(prog, args, stdin).await?;
    if !o.ok {
        bail!("{prog} {}: {}", args.join(" "), o.stderr);
    }
    Ok(o.stdout)
}

/// Generate a WireGuard private key (`wg genkey`) and derive its public key.
pub async fn wg_genkey() -> anyhow::Result<String> {
    Ok(must("wg", &["genkey"], None).await?.trim().to_string())
}

pub async fn wg_pubkey(private: &str) -> anyhow::Result<String> {
    let k = must("wg", &["pubkey"], Some(format!("{private}\n").as_bytes())).await?.trim().to_string();
    if !super::config::b64_32(&k) {
        bail!("wg pubkey returned garbage");
    }
    Ok(k)
}

/// Make sure IPv4 forwarding is on (the host network namespace); best effort.
pub fn ensure_forwarding() {
    let p = "/proc/sys/net/ipv4/ip_forward";
    match std::fs::read_to_string(p) {
        Ok(v) if v.trim() == "1" => {}
        _ => {
            if std::fs::write(p, "1\n").is_err() {
                tracing::error!("IPv4 forwarding is off and cannot be enabled from here: set net.ipv4.ip_forward=1 on the host");
            } else {
                tracing::info!("enabled IPv4 forwarding");
            }
        }
    }
}

/// Docker sets the iptables FORWARD policy to drop when it enables forwarding itself; that would
/// drop the routed site traffic regardless of our table. Warn (iptables-nft hosts only).
pub async fn warn_forward_drop() {
    if let Ok(o) = run("nft", &["list", "chain", "ip", "filter", "FORWARD"], None).await
        && o.ok
        && o.stdout.contains("policy drop")
    {
        tracing::warn!(
            "the iptables FORWARD policy is DROP (Docker): routed site traffic is dropped. Enable net.ipv4.ip_forward \
             before Docker starts or set \"ip-forward-no-drop\": true in /etc/docker/daemon.json (see site/README.md)"
        );
    }
}

/// Create/configure the `dari-site` WireGuard interface. An existing interface of that name is
/// reused (e.g. a userspace implementation started beforehand).
pub async fn apply_wireguard(cfg: &SiteCfg, private_key: &str) -> anyhow::Result<()> {
    if !run("ip", &["link", "show", "dev", IFACE], None).await?.ok {
        let o = run("ip", &["link", "add", "dev", IFACE, "type", "wireguard"], None).await?;
        if !o.ok {
            bail!("cannot create the WireGuard interface {IFACE} ({}); is the wireguard kernel module available?", o.stderr);
        }
        tracing::info!("created WireGuard interface {IFACE}");
    }
    let conf = cfg.wg_conf(private_key)?;
    must("wg", &["syncconf", IFACE, "/dev/stdin"], Some(conf.as_bytes())).await?;
    let mtu = cfg.mtu.to_string();
    must("ip", &["link", "set", "dev", IFACE, "mtu", &mtu, "up"], None).await?;
    // interface address: replace only when it differs (no flap every minute)
    let want = cfg.wg_address.to_string();
    let cur = must("ip", &["-j", "-4", "address", "show", "dev", IFACE], None).await?;
    let have = addresses(&cur);
    if have != [want.clone()] {
        must("ip", &["-4", "address", "flush", "dev", IFACE], None).await?;
        must("ip", &["address", "add", &want, "dev", IFACE], None).await?;
        tracing::info!("{IFACE} address {want}");
    }
    Ok(())
}

/// `a.b.c.d/nn` list from `ip -j address show`.
pub fn addresses(json: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(json).unwrap_or(Value::Null);
    let mut out = Vec::new();
    for link in v.as_array().into_iter().flatten() {
        for a in link.get("addr_info").and_then(Value::as_array).into_iter().flatten() {
            if let (Some(ip), Some(p)) = (a.get("local").and_then(Value::as_str), a.get("prefixlen").and_then(Value::as_u64)) {
                out.push(format!("{ip}/{p}"));
            }
        }
    }
    out
}

/// Where a managed route points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gw {
    Dev,
    Via(Ipv4Addr),
}

/// Destinations of the routes with our protocol number (`ip -j route show proto 222`).
pub fn managed_dsts(json: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(json).unwrap_or(Value::Null);
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r.get("dst").and_then(Value::as_str))
        .filter_map(|d| d.parse::<Ipv4Net>().ok().or_else(|| d.parse::<Ipv4Addr>().ok().map(Ipv4Net::from)).map(|n| n.to_string()))
        .collect()
}

/// Make the `proto 222` routes exactly `wanted` (replace them, delete stale ones).
pub async fn sync_routes(wanted: &[(Ipv4Net, Gw)]) -> anyhow::Result<usize> {
    let cur = must("ip", &["-j", "-4", "route", "show", "proto", ROUTE_PROTO], None).await?;
    for dst in managed_dsts(&cur) {
        if !wanted.iter().any(|(n, _)| n.to_string() == dst) {
            let o = run("ip", &["-4", "route", "del", &dst, "proto", ROUTE_PROTO], None).await?;
            if o.ok {
                tracing::info!("removed route {dst}");
            } else {
                tracing::warn!("cannot remove route {dst}: {}", o.stderr);
            }
        }
    }
    for (net, gw) in wanted {
        let dst = net.to_string();
        let res = match gw {
            Gw::Dev => run("ip", &["-4", "route", "replace", &dst, "dev", IFACE, "proto", ROUTE_PROTO], None).await?,
            Gw::Via(v) => {
                let via = v.to_string();
                run("ip", &["-4", "route", "replace", &dst, "via", &via, "proto", ROUTE_PROTO], None).await?
            }
        };
        if !res.ok {
            tracing::warn!("cannot set route {dst}: {}", res.stderr);
        }
    }
    Ok(wanted.len())
}

/// Load the forwarding policy (one nft transaction).
pub async fn apply_nft(cfg: &SiteCfg) -> anyhow::Result<()> {
    must("nft", &["-f", "-"], Some(cfg.nft_ruleset().as_bytes())).await.map(|_| ())
}

/// `[(public key, latest handshake)]` of the tunnel peers.
pub async fn handshakes() -> Vec<(String, i64)> {
    match run("wg", &["show", IFACE, "latest-handshakes"], None).await {
        Ok(o) if o.ok => super::config::parse_handshakes(&o.stdout),
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_json() {
        let a = r#"[{"ifindex":5,"ifname":"dari-site","addr_info":[{"family":"inet","local":"10.250.0.1","prefixlen":16}]}]"#;
        assert_eq!(addresses(a), vec!["10.250.0.1/16"]);
        assert!(addresses("garbage").is_empty());
        let r = r#"[{"dst":"192.168.2.0/24","dev":"dari-site","protocol":"222"},{"dst":"default"},{"dst":"10.20.0.0/16"}]"#;
        assert_eq!(managed_dsts(r), vec!["192.168.2.0/24", "10.20.0.0/16"]);
    }
}
