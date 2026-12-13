//! `dari site`: the satellite agent of a building (plan Phase 4). Runs as root in the host network
//! namespace with CAP_NET_ADMIN only:
//!  - polls `GET /api/site/config` every 60 s (bearer site key, PQ-only HTTPS);
//!  - configures the local LDAP replica over ldapi (syncrepl from the central LDAPS, the site's
//!    node ACLs);
//!  - WireGuard interface `dari-site` (key generated locally, registered with
//!    `POST /api/site/register`), routes to the other sites, nftables forwarding policy;
//!  - keeps the last good config on disk and keeps running when central is unreachable.
//!
//! `dari site-routes`: on the central DARI host, keeps the routes of `/vpn_policy/routes` (written
//! by the agent: other sites via this building's satellite) in the host routing table.

pub mod config;
pub mod http;
pub mod net;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::ldap::{Ldap, MDB_CONFIG_DN};
use config::SiteCfg;
use net::Gw;

const DEFAULT_LDAPI: &str = "ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi";

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

pub struct SiteEnv {
    pub dari_url: String,
    pub key: String,
    pub extra_roots: Vec<Vec<u8>>,
    pub satellite_ip: std::net::Ipv4Addr,
    pub endpoint: Option<String>,
    pub state_dir: PathBuf,
    pub ldap_uri: String,
    /// directory shared with the ldap container (same path there): central CA for syncrepl
    pub replica_dir: PathBuf,
    /// CA of the replica's own LDAPS certificate (reported to central)
    pub replica_ca_file: PathBuf,
    pub interval: Duration,
}

impl SiteEnv {
    pub fn from_env() -> anyhow::Result<SiteEnv> {
        let dari_url = env("DARI_URL").context("DARI_URL is required (https://<central DARI>)")?;
        if !dari_url.starts_with("https://") || url::Url::parse(&dari_url).is_err() {
            bail!("DARI_URL must be an https:// URL");
        }
        let key = match (env("SITE_KEY"), env("SITE_KEY_FILE")) {
            (Some(k), _) => k,
            (None, Some(f)) => std::fs::read_to_string(&f).with_context(|| format!("reading {f}"))?.trim().to_string(),
            (None, None) => bail!("SITE_KEY or SITE_KEY_FILE is required (shown once when the site is created)"),
        };
        if key.len() < 16 || key.len() > 128 || !key.bytes().all(|c| c.is_ascii_graphic()) {
            bail!("invalid site key");
        }
        let extra_roots = match env("DARI_CA_FILE") {
            None => vec![],
            Some(f) => http::pem_ders(&std::fs::read_to_string(&f).with_context(|| format!("reading {f}"))?)?,
        };
        let satellite_ip = env("SATELLITE_IP")
            .context("SATELLITE_IP is required (this satellite's address on the site network)")?
            .parse()
            .context("SATELLITE_IP must be an IPv4 address")?;
        let endpoint = match env("SITE_ENDPOINT") {
            None => None,
            Some(e) => Some(crate::api::sites::parse_endpoint(&e).context("SITE_ENDPOINT must be host:port")?),
        };
        let interval = env("SITE_POLL_SECS").and_then(|s| s.parse::<u64>().ok()).unwrap_or(60).clamp(5, 3600);
        Ok(SiteEnv {
            dari_url,
            key,
            extra_roots,
            satellite_ip,
            endpoint,
            state_dir: PathBuf::from(env("STATE_DIR").unwrap_or_else(|| "/var/lib/dari-site".into())),
            ldap_uri: env("LDAP_URI").unwrap_or_else(|| DEFAULT_LDAPI.into()),
            replica_dir: PathBuf::from(env("REPLICA_DIR").unwrap_or_else(|| "/etc/openldap/replica".into())),
            replica_ca_file: PathBuf::from(env("REPLICA_CA_FILE").unwrap_or_else(|| "/etc/openldap/certs/ca.crt".into())),
            interval: Duration::from_secs(interval),
        })
    }
}

/// Write `dir/name` atomically with `mode` (no symlink following).
fn write_file(dir: &Path, name: &str, content: &[u8], mode: u32) -> anyhow::Result<()> {
    crate::agent::vpn::atomic_write(dir, name, content, mode)
}

fn read_opt(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// What was applied to the replica last (slapd normalises the values, so compare our own hashes).
#[derive(Default, Serialize, Deserialize, PartialEq, Eq)]
struct Applied {
    syncrepl: String,
    acls: String,
    acl_count: usize,
    registered: String,
}

fn digest(s: &str) -> String {
    hex::encode(crate::crypto::sha256(s.as_bytes()))
}

struct Satellite {
    env: SiteEnv,
    api: http::Api,
    private_key: String,
    public_key: String,
    applied: Applied,
}

impl Satellite {
    fn applied_path(&self) -> PathBuf {
        self.env.state_dir.join("applied.json")
    }

    fn save_applied(&self) {
        if let Ok(b) = serde_json::to_vec(&self.applied)
            && let Err(e) = write_file(&self.env.state_dir, "applied.json", &b, 0o600)
        {
            tracing::warn!("cannot save state: {e:#}");
        }
    }

    async fn fetch(&self) -> anyhow::Result<SiteCfg> {
        let r = self.api.get("/api/site/config").await?;
        if !r.ok() {
            bail!("GET /api/site/config: HTTP {} {}", r.status, r.body);
        }
        let cfg = SiteCfg::parse(&r.body)?;
        // keep the last good config (secrets inside: root-only)
        write_file(&self.env.state_dir, "config.json", &serde_json::to_vec(&cfg)?, 0o600)?;
        Ok(cfg)
    }

    fn last_good(&self) -> Option<SiteCfg> {
        read_opt(&self.env.state_dir.join("config.json")).and_then(|s| serde_json::from_str(&s).ok())
    }

    async fn apply(&mut self, cfg: &SiteCfg) {
        net::ensure_forwarding();
        if let Err(e) = net::apply_wireguard(cfg, &self.private_key).await {
            tracing::error!("WireGuard: {e:#}");
        }
        let routes: Vec<_> = cfg.remote_subnets().into_iter().map(|n| (n, Gw::Dev)).collect();
        match net::sync_routes(&routes).await {
            Ok(n) => tracing::debug!("{n} site routes"),
            Err(e) => tracing::error!("routes: {e:#}"),
        }
        if let Err(e) = net::apply_nft(cfg).await {
            tracing::error!("nftables: {e:#}");
        }
        if let Err(e) = self.apply_replica(cfg).await {
            tracing::error!("LDAP replica: {e:#}");
        }
    }

    /// Central CA file for slapd, syncrepl directive and the site's ACLs (via ldapi, root peercred).
    async fn apply_replica(&mut self, cfg: &SiteCfg) -> anyhow::Result<()> {
        let ca_path = self.env.replica_dir.join("central-ca.pem");
        if read_opt(&ca_path).as_deref() != Some(cfg.central_ca_pem.as_str()) {
            std::fs::create_dir_all(&self.env.replica_dir)?;
            write_file(&self.env.replica_dir, "central-ca.pem", cfg.central_ca_pem.as_bytes(), 0o644)?;
            // slapd caches TLS contexts per syncrepl connection: force a reconfigure
            self.applied.syncrepl.clear();
        }
        let ldap = Ldap::new(&self.env.ldap_uri, &cfg.base_dn);
        let sr = cfg.syncrepl(ca_path.to_str().context("CA path")?)?;
        let current = ldap.read_values(MDB_CONFIG_DN, "olcSyncrepl").await?;
        if self.applied.syncrepl != digest(&sr) || current.is_empty() {
            ldap.replace_ordered(MDB_CONFIG_DN, "olcSyncrepl", vec![sr.clone()]).await?;
            self.applied.syncrepl = digest(&sr);
            self.save_applied();
            tracing::info!("replica: syncrepl from {} as {}", cfg.provider_uri, cfg.bind_dn);
        }
        let acls_digest = digest(&cfg.acls.join("\n"));
        let current = ldap.read_values(MDB_CONFIG_DN, "olcAccess").await?;
        if self.applied.acls != acls_digest || current.len() != cfg.acls.len() {
            ldap.apply_acls(cfg.acls.clone()).await?;
            self.applied.acls = acls_digest;
            self.applied.acl_count = cfg.acls.len();
            self.save_applied();
            tracing::info!("replica: {} ACL rules applied", cfg.acls.len());
        }
        Ok(())
    }

    /// Register key, replica CA, endpoint and own address when any of them changed.
    async fn register(&mut self) -> anyhow::Result<()> {
        let Some(ca) = read_opt(&self.env.replica_ca_file) else {
            bail!("replica CA {} not there yet (ldap container still starting?)", self.env.replica_ca_file.display());
        };
        let body = json!({
            "wg_public_key": self.public_key,
            "ldap_ca_pem": ca,
            "endpoint": self.env.endpoint,
            "nfs_ip": self.env.satellite_ip.to_string(),
        });
        let d = digest(&body.to_string());
        if self.applied.registered == d {
            return Ok(());
        }
        let r = self.api.post("/api/site/register", &body).await?;
        if !r.ok() {
            bail!("POST /api/site/register: HTTP {} {}", r.status, r.body);
        }
        self.applied.registered = d;
        self.save_applied();
        tracing::info!("registered with the central DARI (public key {})", self.public_key);
        Ok(())
    }

    async fn heartbeat(&self, cfg: &SiteCfg) -> anyhow::Result<()> {
        let csn = Ldap::new(&self.env.ldap_uri, &cfg.base_dn).context_csn().await.ok().flatten();
        let tunnel: Vec<_> =
            net::handshakes().await.into_iter().map(|(k, t)| json!({ "public_key": k, "latest_handshake": t })).collect();
        let r = self.api.post("/api/site/heartbeat", &json!({ "replica_csn": csn, "tunnel": tunnel })).await?;
        if !r.ok() {
            bail!("POST /api/site/heartbeat: HTTP {}", r.status);
        }
        Ok(())
    }
}

async fn load_or_create_key(dir: &Path) -> anyhow::Result<String> {
    let p = dir.join("wg.key");
    if let Some(k) = read_opt(&p).map(|k| k.trim().to_string())
        && config::b64_32(&k)
    {
        return Ok(k);
    }
    let k = net::wg_genkey().await?;
    if !config::b64_32(&k) {
        bail!("wg genkey returned garbage");
    }
    write_file(dir, "wg.key", format!("{k}\n").as_bytes(), 0o600)?;
    tracing::info!("generated the WireGuard key of this satellite");
    Ok(k)
}

/// `dari site`
pub async fn run() -> anyhow::Result<()> {
    let env = SiteEnv::from_env()?;
    std::fs::create_dir_all(&env.state_dir)?;
    std::fs::set_permissions(&env.state_dir, std::fs::Permissions::from_mode(0o700))?;
    let api = http::Api::new(&env.dari_url, &env.key, &env.extra_roots)?;
    let private_key = load_or_create_key(&env.state_dir).await?;
    let public_key = net::wg_pubkey(&private_key).await?;
    let mut sat = Satellite { env, api, private_key, public_key, applied: Applied::default() };
    if let Some(a) = read_opt(&sat.applied_path()).and_then(|s| serde_json::from_str(&s).ok()) {
        sat.applied = a;
    }
    // the last good config first: the building keeps working when central is unreachable
    let mut current = sat.last_good();
    if let Some(cfg) = current.clone() {
        tracing::info!("applying the last good config of site {} ({})", cfg.site_id, cfg.site_name);
        sat.apply(&cfg).await;
    }
    net::warn_forward_drop().await;
    tracing::info!("dari site started (central {})", sat.env.dari_url);
    loop {
        match sat.fetch().await {
            Ok(cfg) => {
                if current.as_ref() != Some(&cfg) {
                    tracing::info!("site {} ({}): config changed, {} peer(s)", cfg.site_id, cfg.site_name, cfg.peers.len());
                }
                if cfg.satellite_ip.is_some_and(|ip| ip != sat.env.satellite_ip) {
                    tracing::info!("satellite address changes to {}", sat.env.satellite_ip);
                }
                if !cfg.subnet.contains(&sat.env.satellite_ip) {
                    tracing::error!("SATELLITE_IP {} is not inside the site network {}", sat.env.satellite_ip, cfg.subnet);
                }
                current = Some(cfg);
            }
            Err(e) => tracing::warn!("central unreachable or config rejected ({e:#}); keeping the last good config"),
        }
        if let Some(cfg) = current.clone() {
            // re-applied every round: repairs drift (interface/rules removed, ldap restarted)
            sat.apply(&cfg).await;
            if let Err(e) = sat.register().await {
                tracing::warn!("register: {e:#}");
            }
            if let Err(e) = sat.heartbeat(&cfg).await {
                tracing::debug!("heartbeat: {e:#}");
            }
        }
        tokio::select! {
            _ = crate::shutdown_signal() => return Ok(()),
            _ = tokio::time::sleep(sat.env.interval) => {}
        }
    }
}

/// `dari site-routes`: apply `ROUTES_FILE` (default `/vpn_policy/routes`) every 10 s.
pub async fn run_routes() -> anyhow::Result<()> {
    let file = PathBuf::from(env("ROUTES_FILE").unwrap_or_else(|| "/vpn_policy/routes".into()));
    tracing::info!("dari site-routes: applying {}", file.display());
    let mut last: Option<Vec<(ipnet::Ipv4Net, Gw)>> = None;
    loop {
        // a missing file means "no routes" only once the agent wrote it; before that keep what is there
        if let Some(text) = read_opt(&file) {
            let wanted: Vec<_> = config::parse_routes_file(&text).into_iter().map(|(n, v)| (n, Gw::Via(v))).collect();
            // re-applied every round (routes vanish when an interface goes down)
            match net::sync_routes(&wanted).await {
                Ok(n) => {
                    if last.as_ref() != Some(&wanted) {
                        tracing::info!("{n} site route(s) via the building's satellite");
                    }
                    last = Some(wanted);
                }
                Err(e) => tracing::error!("routes: {e:#}"),
            }
        }
        tokio::select! {
            _ = crate::shutdown_signal() => return Ok(()),
            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
        }
    }
}
