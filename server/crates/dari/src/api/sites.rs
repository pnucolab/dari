//! Sites and their satellites (plan Phase 4): admin API (`/api/sites`, `/api/site`,
//! `/api/site/rotate-key`), the satellite API (bearer site key: `/api/site/config`,
//! `/api/site/register`, `/api/site/heartbeat`) and the site routing model shared with the node
//! config and the central VPN routes.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use base64::Engine;
use chrono::{DateTime, Utc};
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};

use super::servers::{PkP, bearer};
use crate::crypto;
use crate::db;
use crate::error::{ApiError, ApiResult, success};
use crate::jobs;
use crate::ldapsync;
use crate::state::Shared;
use crate::validate::{is_valid_hostname, is_valid_site_name, is_valid_wg_key, parse_ip};
use crate::web::params::{Params, lenient};
use crate::web::session::{Admin, Superuser};

const AAD_SITE_PSK: &[u8] = b"dari:site_psk";
const AAD_SITE_LDAP: &[u8] = b"dari:site_ldap_password";
pub const SETTING_CENTRAL_NFS_IP: &str = "central_nfs_ip";
pub const SETTING_FORWARD_PORTS: &str = "site_forward_ports";
pub const DEFAULT_WG_MTU: u16 = 1420;
const MAX_FORWARD_PORTS: usize = 20;
const MAX_CA_PEM: usize = 32 * 1024;

// ---------------------------------------------------------------------------------------------
// model

#[derive(Clone, Debug, FromRow)]
pub struct SiteRow {
    pub id: i64,
    pub name: String,
    pub nfs_subnet: IpNet,
    pub has_key: bool,
    pub wg_public_key: Option<String>,
    pub wg_address: Option<IpNet>,
    pub endpoint: Option<String>,
    pub registered_endpoint: Option<String>,
    pub satellite_ip: Option<IpNet>,
    pub ldap_ca_pem: Option<String>,
    pub last_seen: Option<DateTime<Utc>>,
    pub replica_csn: Option<String>,
    pub tunnel: Option<Value>,
}

pub const SITE_COLS: &str = "id, nfs_subnet::inet AS nfs_subnet, name, api_key_hash IS NOT NULL AS has_key, wg_public_key,
    wg_address, endpoint, registered_endpoint, satellite_ip, ldap_ca_pem, last_seen, replica_csn, tunnel";

impl SiteRow {
    pub fn satellite(&self) -> Option<IpAddr> {
        self.satellite_ip.map(|n| n.addr())
    }

    /// IPv4 site network (routes and firewall rules are IPv4 only).
    pub fn subnet_v4(&self) -> Option<Ipv4Net> {
        match self.nfs_subnet.trunc() {
            IpNet::V4(n) => Some(n),
            IpNet::V6(_) => None,
        }
    }

    /// The satellite has registered (WireGuard key + overlay address + its own site address):
    /// it is part of the mesh, its subnet is routed.
    pub fn active(&self) -> bool {
        self.wg_public_key.as_deref().is_some_and(is_valid_wg_key)
            && self.wg_address.is_some()
            && self.satellite().is_some_and(|ip| self.nfs_subnet.contains(&ip))
            && self.subnet_v4().is_some()
    }

    /// Admin-set endpoint wins over the one the satellite registered.
    pub fn effective_endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref().filter(|e| !e.is_empty()).or(self.registered_endpoint.as_deref().filter(|e| !e.is_empty()))
    }

    /// `ldaps://<satellite ip>` once the satellite reported its replica CA.
    pub fn replica_uri(&self) -> Option<String> {
        let ip = self.satellite()?;
        self.ldap_ca_pem.as_ref()?;
        Some(match ip {
            IpAddr::V4(v4) => format!("ldaps://{v4}"),
            IpAddr::V6(v6) => format!("ldaps://[{v6}]"),
        })
    }
}

pub async fn load_sites(conn: &mut PgConnection) -> sqlx::Result<Vec<SiteRow>> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {SITE_COLS} FROM sites ORDER BY id"))).fetch_all(conn).await
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Route {
    pub subnet: String,
    pub via: String,
}

/// Routes a host in site `own` needs: every other active site's subnet via the own satellite.
/// Empty when the own site has no active satellite.
pub fn routes_via_site(sites: &[SiteRow], own: i64) -> Vec<Route> {
    let Some(me) = sites.iter().find(|s| s.id == own && s.active()) else { return vec![] };
    let Some(IpAddr::V4(via)) = me.satellite() else { return vec![] };
    let mut out: Vec<Route> = sites
        .iter()
        .filter(|s| s.id != own && s.active())
        .filter_map(|s| s.subnet_v4())
        .filter(|n| n.prefix_len() >= 8 && !n.contains(&via))
        .map(|n| Route { subnet: n.to_string(), via: via.to_string() })
        .collect();
    out.sort_by(|a, b| a.subnet.cmp(&b.subnet));
    out.dedup();
    out
}

/// What a node gets from its site (plan Phase 4 "Nodes").
#[derive(Debug, PartialEq, Eq)]
pub struct NodeSiteView {
    /// site replica first (when the node is on its site network and the satellite registered its
    /// CA), then the central directory
    pub ldap_uris: Vec<String>,
    /// central CA first, then the replica's CA
    pub ldap_ca_pem: String,
    pub routes: Vec<Route>,
}

pub fn node_site_view(sites: &[SiteRow], node: &crate::topology::Srv, central_uri: &str, central_ca: &str) -> NodeSiteView {
    let mut ca = central_ca.trim().to_string();
    if !ca.is_empty() {
        ca.push('\n');
    }
    let mut uris = Vec::new();
    let mut routes = Vec::new();
    let own = node.site_id.and_then(|id| sites.iter().find(|s| s.id == id)).filter(|_| node.nfs().is_some());
    if let Some(site) = own {
        if let (Some(uri), Some((site_ca, _))) = (site.replica_uri(), site.ldap_ca_pem.as_deref().and_then(parse_ca_pem)) {
            uris.push(uri);
            ca.push_str(&site_ca);
        }
        routes = routes_via_site(sites, site.id);
    }
    uris.push(central_uri.to_string());
    NodeSiteView { ldap_uris: uris, ldap_ca_pem: ca, routes }
}

/// Site containing `ip` (the site networks never overlap).
pub fn site_of(sites: &[SiteRow], ip: IpAddr) -> Option<&SiteRow> {
    sites.iter().find(|s| s.nfs_subnet.contains(&ip))
}

/// Routes of the central DARI host (VPN traffic to other buildings): via its building's satellite.
pub fn central_routes(sites: &[SiteRow], central_ip: Option<IpAddr>) -> Vec<Route> {
    match central_ip.and_then(|ip| site_of(sites, ip)) {
        Some(s) => routes_via_site(sites, s.id),
        None => vec![],
    }
}

/// `host:port` of a satellite's WireGuard: DNS name, IPv4 or `[IPv6]`, port 1–65535. Normalised.
pub fn parse_endpoint(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() || s.len() > 260 {
        return None;
    }
    let (host, port) = s.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let ip: std::net::Ipv6Addr = v6.parse().ok()?;
        return Some(format!("[{ip}]:{port}"));
    }
    if host.contains(':') {
        return None;
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(format!("{ip}:{port}"));
    }
    // a host name must not look like a (bad) IPv4 address
    if host.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        return None;
    }
    is_valid_hostname(host).then(|| format!("{}:{port}", host.to_ascii_lowercase()))
}

/// Port of a normalised endpoint.
pub fn endpoint_port(e: &str) -> Option<u16> {
    e.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

/// `site_forward_ports`: "" or a comma list of TCP ports 1–65535 except 2049 (always open), at most
/// 20. Returns the sorted unique list.
pub fn parse_forward_ports(s: &str) -> Option<Vec<u16>> {
    let s = s.trim();
    if s.is_empty() {
        return Some(vec![]);
    }
    let mut out = BTreeSet::new();
    for p in s.split(',') {
        let p: u16 = p.trim().parse().ok()?;
        if p == 0 || p == 2049 {
            return None;
        }
        out.insert(p);
    }
    (out.len() <= MAX_FORWARD_PORTS).then(|| out.into_iter().collect())
}

pub fn format_ports(p: &[u16]) -> String {
    p.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
}

/// Private site network: an IPv4 CIDR (host bits dropped, prefix 8–30) that does not overlap the
/// WireGuard overlay. IPv4 only: routes and the satellites' firewall are IPv4.
pub fn parse_site_subnet(s: &str, wg: &Ipv4Net) -> Option<IpNet> {
    let net: Ipv4Net = s.trim().parse().ok()?;
    let net = net.trunc();
    if !(8..=30).contains(&net.prefix_len()) || net.contains(wg) || wg.contains(&net) || net.network().is_unspecified() {
        return None;
    }
    Some(IpNet::V4(net))
}

/// PEM bundle of CA certificates (only `CERTIFICATE` blocks, base64 bodies, at most 8).
/// Returns the normalised PEM and the SHA-256 fingerprint (hex) of the first certificate.
pub fn parse_ca_pem(pem: &str) -> Option<(String, String)> {
    if pem.len() > MAX_CA_PEM {
        return None;
    }
    let mut out = String::new();
    let mut fp = None;
    let mut rest = pem.trim();
    let mut n = 0;
    while !rest.is_empty() {
        let body_start = rest.strip_prefix("-----BEGIN CERTIFICATE-----")?;
        let (body, after) = body_start.split_once("-----END CERTIFICATE-----")?;
        let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if b64.is_empty() || !b64.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')) {
            return None;
        }
        let der = base64::engine::general_purpose::STANDARD.decode(&b64).ok()?;
        if der.len() < 64 {
            return None;
        }
        if fp.is_none() {
            fp = Some(hex::encode(crypto::sha256(&der)));
        }
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).ok()?);
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        n += 1;
        if n > 8 {
            return None;
        }
        rest = after.trim_start();
    }
    Some((out, fp?))
}

/// Overlay address of site `id` inside `subnet` (network + id).
pub fn wg_address_for(subnet: &Ipv4Net, id: i64) -> Option<Ipv4Addr> {
    let base = u32::from(subnet.network());
    let host_bits = 32 - u32::from(subnet.prefix_len());
    let max_hosts: i64 = if host_bits >= 32 { i64::from(u32::MAX) } else { (1i64 << host_bits) - 2 };
    if id < 1 || id > max_hosts {
        return None;
    }
    Some(Ipv4Addr::from(base.checked_add(u32::try_from(id).ok()?)?))
}

/// WireGuard peer of satellite `me`: every other active site, allowed = overlay /32 + site network.
pub fn peer_sites(sites: &[SiteRow], me: i64) -> Vec<&SiteRow> {
    sites.iter().filter(|s| s.id != me && s.active()).collect()
}

pub fn peer_allowed_ips(s: &SiteRow) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(w) = s.wg_address {
        v.push(format!("{}/32", w.addr()));
    }
    if let Some(n) = s.subnet_v4() {
        v.push(n.to_string());
    }
    v
}

/// Optional WireGuard MTU (`settings.wg_mtu`, 1280–8920).
pub async fn wg_mtu(conn: &mut PgConnection) -> sqlx::Result<u16> {
    Ok(db::get_setting(conn, "wg_mtu").await?.as_deref().and_then(crate::validate::parse_wg_mtu).unwrap_or(DEFAULT_WG_MTU))
}

pub async fn central_nfs_ip(conn: &mut PgConnection) -> sqlx::Result<Option<IpAddr>> {
    Ok(db::get_setting(conn, SETTING_CENTRAL_NFS_IP).await?.as_deref().and_then(parse_ip))
}

pub async fn forward_ports(conn: &mut PgConnection) -> sqlx::Result<Vec<u16>> {
    Ok(db::get_setting(conn, SETTING_FORWARD_PORTS).await?.as_deref().and_then(parse_forward_ports).unwrap_or_default())
}

// ---------------------------------------------------------------------------------------------
// admin

#[derive(Serialize)]
pub struct SiteOut {
    pk: i64,
    name: String,
    nfs_subnet: String,
    server_count: i64,
    /// effective endpoint (admin-set, else registered by the satellite)
    endpoint: Option<String>,
    endpoint_admin: Option<String>,
    registered_endpoint: Option<String>,
    wg_address: Option<String>,
    wg_public_key: Option<String>,
    satellite_ip: Option<String>,
    last_seen: Option<DateTime<Utc>>,
    has_key: bool,
    ldap_ca_fingerprint: Option<String>,
    replica_uri: Option<String>,
    replica_csn: Option<String>,
    tunnel: Value,
}

pub async fn sites(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<SiteOut>>> {
    let mut conn = st.pool.acquire().await?;
    let rows = load_sites(&mut conn).await?;
    let counts: Vec<(i64, i64)> =
        sqlx::query_as("SELECT site_id, count(*) FROM servers WHERE site_id IS NOT NULL GROUP BY site_id").fetch_all(&mut *conn).await?;
    let mut out: Vec<SiteOut> = rows
        .iter()
        .map(|s| SiteOut {
            pk: s.id,
            name: s.name.clone(),
            nfs_subnet: s.nfs_subnet.trunc().to_string(),
            server_count: counts.iter().find(|(id, _)| *id == s.id).map_or(0, |(_, n)| *n),
            endpoint: s.effective_endpoint().map(str::to_string),
            endpoint_admin: s.endpoint.clone(),
            registered_endpoint: s.registered_endpoint.clone(),
            wg_address: s.wg_address.map(|w| w.addr().to_string()),
            wg_public_key: s.wg_public_key.clone(),
            satellite_ip: s.satellite().map(|a| a.to_string()),
            last_seen: s.last_seen,
            has_key: s.has_key,
            ldap_ca_fingerprint: s.ldap_ca_pem.as_deref().and_then(parse_ca_pem).map(|(_, fp)| fp),
            replica_uri: s.replica_uri(),
            replica_csn: s.replica_csn.clone(),
            tunnel: tunnel_view(s, &rows),
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.pk.cmp(&b.pk)));
    Ok(Json(out))
}

/// Heartbeat tunnel list with the peer site names resolved.
fn tunnel_view(s: &SiteRow, all: &[SiteRow]) -> Value {
    let Some(Value::Array(items)) = &s.tunnel else { return json!([]) };
    json!(items
        .iter()
        .map(|t| {
            let key = t.get("public_key").and_then(Value::as_str).unwrap_or_default();
            let site = all.iter().find(|o| o.wg_public_key.as_deref() == Some(key)).map(|o| o.name.clone());
            json!({ "site": site, "public_key": key, "latest_handshake": t.get("latest_handshake") })
        })
        .collect::<Vec<_>>())
}

#[derive(Deserialize)]
pub struct SiteP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    nfs_subnet: Option<String>,
    /// missing = unchanged, "" / null = clear (the satellite's registered endpoint is used)
    #[serde(default, deserialize_with = "lenient::nullable_string")]
    endpoint: Option<Option<String>>,
}

pub async fn save_site(State(st): State<Shared>, _a: Superuser, Params(p): Params<SiteP>) -> ApiResult<Json<Value>> {
    let name = p.name.unwrap_or_default().trim().to_string();
    if !is_valid_site_name(&name) {
        return Err(ApiError::bad("invalid_name"));
    }
    let subnet = parse_site_subnet(p.nfs_subnet.as_deref().unwrap_or_default(), &st.cfg.wg_subnet)
        .ok_or_else(|| ApiError::bad("invalid_subnet"))?;
    let endpoint: Option<Option<String>> = match p.endpoint {
        None => None,
        Some(None) => Some(None),
        Some(Some(e)) => Some(Some(parse_endpoint(&e).ok_or_else(|| ApiError::bad("invalid_endpoint"))?)),
    };
    let mut tx = st.pool.begin().await?;
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sites WHERE name = $1 AND id IS DISTINCT FROM $2)")
        .bind(&name)
        .bind(p.pk)
        .fetch_one(&mut *tx)
        .await?;
    if taken {
        return Err(ApiError::conflict("name_taken"));
    }
    // sites are routed between buildings: their networks must not overlap
    let overlap: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sites WHERE nfs_subnet && $1::cidr AND id IS DISTINCT FROM $2)")
            .bind(subnet.to_string())
            .bind(p.pk)
            .fetch_one(&mut *tx)
            .await?;
    if overlap {
        return Err(ApiError::conflict("subnet_overlap"));
    }
    let mut api_key = None;
    let id = match p.pk {
        Some(pk) => {
            let n = sqlx::query(
                "UPDATE sites SET name = $2, nfs_subnet = $3::cidr, endpoint = CASE WHEN $4 THEN $5 ELSE endpoint END,
                     satellite_ip = CASE WHEN satellite_ip <<= $3::cidr THEN satellite_ip END
                 WHERE id = $1",
            )
            .bind(pk)
            .bind(&name)
            .bind(subnet.to_string())
            .bind(endpoint.is_some())
            .bind(endpoint.clone().flatten())
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n == 0 {
                return Err(ApiError::not_found());
            }
            // the servers' NFS addresses must stay inside the (new) subnet
            let outside: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM servers v JOIN sites s ON s.id = v.site_id
                                WHERE s.id = $1 AND v.nfs_ip IS NOT NULL AND NOT (v.nfs_ip <<= s.nfs_subnet))",
            )
            .bind(pk)
            .fetch_one(&mut *tx)
            .await?;
            if outside {
                return Err(ApiError::bad("nfs_ip_not_in_site"));
            }
            pk
        }
        None => {
            let key = crypto::random_token();
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO sites (name, nfs_subnet, endpoint, api_key_hash) VALUES ($1, $2::cidr, $3, $4) RETURNING id",
            )
            .bind(&name)
            .bind(subnet.to_string())
            .bind(endpoint.clone().flatten())
            .bind(crypto::token_hash(&key))
            .fetch_one(&mut *tx)
            .await?;
            if let Some(a) = wg_address_for(&st.cfg.wg_subnet, id) {
                sqlx::query("UPDATE sites SET wg_address = $2 WHERE id = $1")
                    .bind(id)
                    .bind(IpNet::from(IpAddr::V4(a)))
                    .execute(&mut *tx)
                    .await?;
            }
            api_key = Some(key);
            id
        }
    };
    jobs::policy_sync(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(match api_key {
        Some(k) => json!({ "success": true, "pk": id, "api_key": k }),
        None => json!({ "success": true, "pk": id }),
    }))
}

pub async fn delete_site(State(st): State<Shared>, _a: Superuser, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let mut tx = st.pool.begin().await?;
    // servers fall back to "no site" (and lose their NFS address: trigger servers_site_cleared)
    let n = sqlx::query("DELETE FROM sites WHERE id = $1").bind(pk).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    let central = central_nfs_ip(&mut tx).await?;
    let left = load_sites(&mut tx).await?;
    if central.is_some_and(|ip| site_of(&left, ip).is_none()) {
        sqlx::query("DELETE FROM settings WHERE key = $1").bind(SETTING_CENTRAL_NFS_IP).execute(&mut *tx).await?;
    }
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;
    st.ldap.delete_site(pk).await?;
    tx.commit().await?;
    Ok(success())
}

/// New site API key; the LDAP replication password is rotated on the next config fetch.
pub async fn rotate_site_key(State(st): State<Shared>, _a: Superuser, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let key = crypto::random_token();
    let n = sqlx::query("UPDATE sites SET api_key_hash = $2, ldap_password_enc = NULL WHERE id = $1")
        .bind(pk)
        .bind(crypto::token_hash(&key))
        .execute(&st.pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    Ok(Json(json!({ "api_key": key })))
}

// ---------------------------------------------------------------------------------------------
// satellite API (Authorization: Bearer <site key>)

async fn site_auth(st: &Shared, headers: &HeaderMap) -> ApiResult<SiteRow> {
    let token = bearer(headers).ok_or_else(|| ApiError::status(StatusCode::FORBIDDEN, "invalid_api_key"))?;
    sqlx::query_as::<_, SiteRow>(sqlx::AssertSqlSafe(format!("SELECT {SITE_COLS} FROM sites WHERE api_key_hash = $1")))
        .bind(crypto::token_hash(&token))
        .fetch_optional(&st.pool)
        .await?
        .ok_or_else(|| ApiError::status(StatusCode::FORBIDDEN, "invalid_api_key"))
}

async fn site_psk(st: &Shared, conn: &mut PgConnection, a: i64, b: i64) -> ApiResult<String> {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let enc = crypto::seal(&st.keys.secretbox, AAD_SITE_PSK, &crypto::random_bytes::<32>())?;
    sqlx::query("INSERT INTO site_psks (site_a, site_b, psk_enc) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
        .bind(lo)
        .bind(hi)
        .bind(enc)
        .execute(&mut *conn)
        .await?;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT psk_enc FROM site_psks WHERE site_a = $1 AND site_b = $2")
        .bind(lo)
        .bind(hi)
        .fetch_one(&mut *conn)
        .await?;
    Ok(base64::engine::general_purpose::STANDARD.encode(crypto::open(&st.keys.secretbox, AAD_SITE_PSK, &stored)?))
}

/// Replication password of the site (issued, written to LDAP and stored encrypted when missing).
async fn site_ldap_password(st: &Shared, conn: &mut PgConnection, id: i64) -> ApiResult<String> {
    let enc: Option<Vec<u8>> = sqlx::query_scalar("SELECT ldap_password_enc FROM sites WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
    if let Some(enc) = enc {
        return String::from_utf8(crypto::open(&st.keys.secretbox, AAD_SITE_LDAP, &enc)?).map_err(ApiError::internal);
    }
    let password = crypto::random_token();
    st.ldap.set_site_password(id, &crypto::ldap_password_hash(&password)?).await?;
    let enc = crypto::seal(&st.keys.secretbox, AAD_SITE_LDAP, password.as_bytes())?;
    sqlx::query("UPDATE sites SET ldap_password_enc = $2 WHERE id = $1").bind(id).bind(enc).execute(&mut *conn).await?;
    tracing::info!("issued LDAP replication password for site {id}");
    Ok(password)
}

/// Serve start: recreate the replication accounts of sites whose password is stored (LDAP restored
/// from an older backup, or a fresh directory).
pub async fn sync_site_accounts(st: &Shared) -> anyhow::Result<()> {
    let rows: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT id, ldap_password_enc FROM sites WHERE ldap_password_enc IS NOT NULL").fetch_all(&st.pool).await?;
    for (id, enc) in rows {
        let password = String::from_utf8(crypto::open(&st.keys.secretbox, AAD_SITE_LDAP, &enc)?)?;
        st.ldap.set_site_password(id, &crypto::ldap_password_hash(&password)?).await?;
    }
    Ok(())
}

/// `GET /api/site/config` (shape: plan Phase 4 "Central side").
pub async fn site_config(State(st): State<Shared>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let site = site_auth(&st, &headers).await?;
    let mut tx = st.pool.begin().await?;
    // Serialise config fetches: two satellites creating their shared site_psks row would otherwise
    // deadlock (each holds its own sites row and FK-checks the other one).
    sqlx::query("SELECT pg_advisory_xact_lock(4246)").execute(&mut *tx).await?;
    let addr = wg_address_for(&st.cfg.wg_subnet, site.id).ok_or_else(|| ApiError::bad("wg_subnet_exhausted"))?;
    sqlx::query("UPDATE sites SET last_seen = now(), wg_address = $2 WHERE id = $1")
        .bind(site.id)
        .bind(IpNet::from(IpAddr::V4(addr)))
        .execute(&mut *tx)
        .await?;
    let password = site_ldap_password(&st, &mut tx, site.id).await?;
    let sites = load_sites(&mut tx).await?;
    let mut peers = Vec::new();
    for peer in peer_sites(&sites, site.id) {
        let psk = site_psk(&st, &mut tx, site.id, peer.id).await?;
        peers.push(json!({
            "name": peer.name,
            "public_key": peer.wg_public_key,
            "preshared_key": psk,
            "endpoint": peer.effective_endpoint(),
            "allowed_ips": peer_allowed_ips(peer),
        }));
    }
    let nodes: Vec<IpNet> =
        sqlx::query_scalar("SELECT nfs_ip FROM servers WHERE site_id = $1 AND nfs_ip IS NOT NULL ORDER BY nfs_ip")
            .bind(site.id)
            .fetch_all(&mut *tx)
            .await?;
    let mtu = wg_mtu(&mut tx).await?;
    let central = central_nfs_ip(&mut tx).await?.filter(|ip| site_of(&sites, *ip).is_some());
    let ports = forward_ports(&mut tx).await?;
    tx.commit().await?;
    let acls = ldapsync::replica_acls(&st.pool, &st.cfg.ldap_base_dn, site.id).await?;
    let central_ca = tokio::fs::read_to_string(&st.cfg.ldap_ca_file).await.unwrap_or_else(|e| {
        tracing::warn!("cannot read LDAP CA file {}: {e}", st.cfg.ldap_ca_file.display());
        String::new()
    });
    let listen_port = site.effective_endpoint().and_then(endpoint_port).unwrap_or(st.cfg.wg_port);
    Ok(Json(json!({
        "site": {
            "id": site.id,
            "name": site.name,
            "nfs_subnet": site.nfs_subnet.trunc().to_string(),
            "satellite_ip": site.satellite().map(|a| a.to_string()),
        },
        "ldap": {
            "provider_uri": st.cfg.ldap_public_uri,
            "base_dn": st.cfg.ldap_base_dn,
            "bind_dn": st.ldap.site_dn(site.id),
            "password": password,
            "central_ca_pem": central_ca,
        },
        "acls": acls,
        "wg": {
            "address": format!("{addr}/{}", st.cfg.wg_subnet.prefix_len()),
            "listen_port": listen_port,
            "mtu": mtu,
            "peers": peers,
        },
        "nodes": nodes.iter().map(|n| json!({ "nfs_ip": n.addr().to_string() })).collect::<Vec<_>>(),
        "firewall": {
            "central_ip": central.map(|c| c.to_string()),
            "tcp_ports": ports,
        },
    })))
}

#[derive(Deserialize)]
pub struct RegisterP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    wg_public_key: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    ldap_ca_pem: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    endpoint: Option<String>,
    /// the satellite's own address on the site network (replica + gateway for the other sites)
    #[serde(default, deserialize_with = "lenient::opt_string")]
    nfs_ip: Option<String>,
}

pub async fn site_register(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<RegisterP>) -> ApiResult<Json<Value>> {
    let site = site_auth(&st, &headers).await?;
    let key = p.wg_public_key.unwrap_or_default().trim().to_string();
    if !is_valid_wg_key(&key) {
        return Err(ApiError::bad("invalid_public_key"));
    }
    let (ca, _) = parse_ca_pem(p.ldap_ca_pem.as_deref().unwrap_or_default()).ok_or_else(|| ApiError::bad("invalid_ca"))?;
    let endpoint = match p.endpoint.as_deref().map(str::trim).filter(|e| !e.is_empty()) {
        None => None,
        Some(e) => Some(parse_endpoint(e).ok_or_else(|| ApiError::bad("invalid_endpoint"))?),
    };
    let ip = match p.nfs_ip.as_deref().map(str::trim).filter(|e| !e.is_empty()) {
        None => site.satellite(),
        Some(s) => Some(parse_ip(s).ok_or_else(|| ApiError::bad("invalid_ip"))?),
    };
    if ip.is_some_and(|ip| !site.nfs_subnet.contains(&ip)) {
        return Err(ApiError::bad("nfs_ip_not_in_site"));
    }
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sites WHERE wg_public_key = $1 AND id <> $2)")
        .bind(&key)
        .bind(site.id)
        .fetch_one(&st.pool)
        .await?;
    if taken {
        return Err(ApiError::conflict("public_key_taken"));
    }
    let mut tx = st.pool.begin().await?;
    sqlx::query(
        "UPDATE sites SET wg_public_key = $2, ldap_ca_pem = $3, registered_endpoint = COALESCE($4, registered_endpoint),
             satellite_ip = $5, last_seen = now() WHERE id = $1",
    )
    .bind(site.id)
    .bind(&key)
    .bind(&ca)
    .bind(endpoint)
    .bind(ip.map(IpNet::from))
    .execute(&mut *tx)
    .await?;
    jobs::policy_sync(&mut *tx).await?;
    tx.commit().await?;
    tracing::info!("site {} ({}) satellite registered", site.id, site.name);
    Ok(success())
}

#[derive(Deserialize)]
pub struct TunnelP {
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    latest_handshake: Option<i64>,
}

#[derive(Deserialize)]
pub struct HeartbeatP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    replica_csn: Option<String>,
    #[serde(default)]
    tunnel: Vec<TunnelP>,
}

/// `contextCSN` value: `YYYYmmddHHMMSS.ffffffZ#xxxxxx#xxx#xxxxxx`.
pub fn is_valid_csn(s: &str) -> bool {
    s.len() <= 64 && !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit() || matches!(c, b'.' | b'#' | b'Z'))
}

pub async fn site_heartbeat(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<HeartbeatP>) -> ApiResult<Json<Value>> {
    let site = site_auth(&st, &headers).await?;
    if p.tunnel.len() > 256 {
        return Err(ApiError::bad("invalid_params"));
    }
    let tunnel: Vec<Value> = p
        .tunnel
        .iter()
        .filter(|t| is_valid_wg_key(&t.public_key))
        .map(|t| json!({ "public_key": t.public_key, "latest_handshake": t.latest_handshake.filter(|h| *h >= 0) }))
        .collect();
    let csn = p.replica_csn.filter(|c| is_valid_csn(c));
    sqlx::query("UPDATE sites SET last_seen = now(), tunnel = $2, replica_csn = COALESCE($3, replica_csn) WHERE id = $1")
        .bind(site.id)
        .bind(json!(tunnel))
        .bind(csn)
        .execute(&st.pool)
        .await?;
    Ok(success())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn site(id: i64, subnet: &str, sat: Option<&str>, key: bool) -> SiteRow {
        SiteRow {
            id,
            name: format!("site{id}"),
            nfs_subnet: subnet.parse().unwrap(),
            has_key: true,
            wg_public_key: key.then(|| base64::engine::general_purpose::STANDARD.encode([id as u8; 32])),
            wg_address: Some(format!("10.250.0.{id}/32").parse().unwrap()),
            endpoint: None,
            registered_endpoint: Some(format!("sat{id}.example.org:51820")),
            satellite_ip: sat.map(|s| IpNet::from(s.parse::<IpAddr>().unwrap())),
            ldap_ca_pem: None,
            last_seen: None,
            replica_csn: None,
            tunnel: None,
        }
    }

    fn sample() -> Vec<SiteRow> {
        vec![
            site(1, "192.168.1.0/24", Some("192.168.1.250"), true),
            site(2, "192.168.2.0/24", Some("192.168.2.250"), true),
            site(3, "10.20.0.0/16", Some("10.20.0.1"), true),
            // registered nothing yet
            site(4, "192.168.4.0/24", None, false),
            // key but satellite ip outside its subnet (subnet edited): not active
            site(5, "192.168.5.0/24", Some("192.168.9.9"), true),
        ]
    }

    #[test]
    fn routes() {
        let s = sample();
        let r = routes_via_site(&s, 1);
        assert_eq!(
            r,
            vec![
                Route { subnet: "10.20.0.0/16".into(), via: "192.168.1.250".into() },
                Route { subnet: "192.168.2.0/24".into(), via: "192.168.1.250".into() },
            ]
        );
        assert!(routes_via_site(&s, 4).is_empty(), "own site has no satellite");
        assert!(routes_via_site(&s, 5).is_empty(), "inactive satellite");
        assert!(routes_via_site(&s, 99).is_empty());
        assert_eq!(routes_via_site(&s, 3).iter().map(|r| r.via.as_str()).collect::<Vec<_>>(), vec!["10.20.0.1"; 2]);
        // central host in site 2
        let c = central_routes(&s, Some("192.168.2.7".parse().unwrap()));
        assert_eq!(c.iter().map(|r| r.subnet.as_str()).collect::<Vec<_>>(), vec!["10.20.0.0/16", "192.168.1.0/24"]);
        assert!(c.iter().all(|r| r.via == "192.168.2.250"));
        assert!(central_routes(&s, Some("172.16.0.1".parse().unwrap())).is_empty());
        assert!(central_routes(&s, None).is_empty());
    }

    #[test]
    fn peers() {
        let s = sample();
        let p: Vec<i64> = peer_sites(&s, 1).iter().map(|x| x.id).collect();
        assert_eq!(p, vec![2, 3]);
        assert_eq!(peer_allowed_ips(&s[1]), vec!["10.250.0.2/32", "192.168.2.0/24"]);
        assert_eq!(s[0].effective_endpoint(), Some("sat1.example.org:51820"));
        let mut a = s[0].clone();
        a.endpoint = Some("1.2.3.4:4500".into());
        assert_eq!(a.effective_endpoint(), Some("1.2.3.4:4500"));
        a.endpoint = Some(String::new());
        assert_eq!(a.effective_endpoint(), Some("sat1.example.org:51820"));
        assert_eq!(a.replica_uri(), None, "no CA registered yet");
        a.ldap_ca_pem = Some("x".into());
        assert_eq!(a.replica_uri().as_deref(), Some("ldaps://192.168.1.250"));
    }

    #[test]
    fn node_view() {
        use crate::topology::tests::srv;
        let der: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", base64::engine::general_purpose::STANDARD.encode(&der));
        let mut s = sample();
        s[0].ldap_ca_pem = Some(pem.clone());
        let central = "ldaps://dari.example.org";
        let ca = "-----BEGIN CERTIFICATE-----\nCENTRAL\n-----END CERTIFICATE-----";
        // node in site 1 with an nfs ip: replica first, CA bundle central first, routes
        let n = srv(3, "compute", Some(1), Some("192.168.1.3"));
        let v = node_site_view(&s, &n, central, ca);
        assert_eq!(v.ldap_uris, vec!["ldaps://192.168.1.250".to_string(), central.to_string()]);
        assert!(v.ldap_ca_pem.starts_with(ca));
        assert!(v.ldap_ca_pem.ends_with(&parse_ca_pem(&pem).unwrap().0));
        assert_eq!(v.routes.len(), 2);
        // storage servers get the same routes (their replies to remote clients)
        let st = srv(4, "storage", Some(1), Some("192.168.1.4"));
        assert_eq!(node_site_view(&s, &st, central, ca).routes, v.routes);
        // site 2: satellite without a registered CA -> central only, but routes
        let n2 = srv(5, "compute", Some(2), Some("192.168.2.5"));
        let v2 = node_site_view(&s, &n2, central, ca);
        assert_eq!(v2.ldap_uris, vec![central.to_string()]);
        assert_eq!(v2.ldap_ca_pem, format!("{ca}\n"));
        assert_eq!(v2.routes.iter().map(|r| r.via.as_str()).collect::<Vec<_>>(), vec!["192.168.2.250"; 2]);
        // no nfs ip / no site: nothing site-related
        for n in [srv(6, "compute", Some(1), None), srv(7, "compute", None, Some("192.168.1.7"))] {
            let v = node_site_view(&s, &n, central, ca);
            assert_eq!(v.ldap_uris, vec![central.to_string()]);
            assert!(v.routes.is_empty());
        }
    }

    #[test]
    fn endpoints() {
        assert_eq!(parse_endpoint("Sat1.Example.org:51820").as_deref(), Some("sat1.example.org:51820"));
        assert_eq!(parse_endpoint(" 203.0.113.5:4500 ").as_deref(), Some("203.0.113.5:4500"));
        assert_eq!(parse_endpoint("[2001:db8::1]:51820").as_deref(), Some("[2001:db8::1]:51820"));
        for bad in ["", "host", "host:0", "host:70000", "2001:db8::1:51820", "a b:1", "-x.org:1", "1.2.3.999:5", "h:1\nx", "[x]:1",
            "host:51820;rm", "x.org:+1"]
        {
            assert_eq!(parse_endpoint(bad), None, "{bad:?}");
        }
        assert_eq!(endpoint_port("x.org:4500"), Some(4500));
    }

    #[test]
    fn forward_ports() {
        assert_eq!(parse_forward_ports(""), Some(vec![]));
        assert_eq!(parse_forward_ports("8888, 22,22"), Some(vec![22, 8888]));
        assert_eq!(format_ports(&[22, 8888]), "22,8888");
        for bad in ["2049", "0", "65536", "22,x", "22;8888", "-1", "22,"] {
            assert_eq!(parse_forward_ports(bad), None, "{bad:?}");
        }
        let many: String = (1..=21).map(|p| (p + 1000).to_string()).collect::<Vec<_>>().join(",");
        assert_eq!(parse_forward_ports(&many), None);
        let twenty: String = (1..=20).map(|p| (p + 1000).to_string()).collect::<Vec<_>>().join(",");
        assert_eq!(parse_forward_ports(&twenty).unwrap().len(), 20);
    }

    #[test]
    fn subnets() {
        let wg: Ipv4Net = "10.250.0.0/16".parse().unwrap();
        assert_eq!(parse_site_subnet("192.168.10.7/24", &wg).unwrap().to_string(), "192.168.10.0/24");
        assert!(parse_site_subnet("10.250.3.0/24", &wg).is_none(), "inside the overlay");
        assert!(parse_site_subnet("10.0.0.0/8", &wg).is_none(), "contains the overlay");
        assert!(parse_site_subnet("192.168.1.1/32", &wg).is_none());
        assert!(parse_site_subnet("192.168.1.0/31", &wg).is_none());
        assert!(parse_site_subnet("0.0.0.0/0", &wg).is_none());
        assert!(parse_site_subnet("192.168.1.0", &wg).is_none());
        assert!(parse_site_subnet("fd00:1::/64", &wg).is_none(), "IPv4 only");
        assert!(parse_site_subnet("11.0.0.0/7", &wg).is_none());
    }

    #[test]
    fn overlay_addresses() {
        let net: Ipv4Net = "10.250.0.0/16".parse().unwrap();
        assert_eq!(wg_address_for(&net, 1), Some("10.250.0.1".parse().unwrap()));
        assert_eq!(wg_address_for(&net, 300), Some("10.250.1.44".parse().unwrap()));
        assert_eq!(wg_address_for(&net, 0), None);
        assert_eq!(wg_address_for(&net, 65535), None);
    }

    #[test]
    fn ca_pem() {
        let der: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
        let (norm, fp) = parse_ca_pem(&pem).unwrap();
        assert_eq!(fp, hex::encode(crypto::sha256(&der)));
        assert!(norm.lines().all(|l| l.len() <= 64 || l.starts_with("-----")));
        let (two, fp2) = parse_ca_pem(&format!("{pem}{pem}")).unwrap();
        assert_eq!(fp2, fp);
        assert_eq!(two.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(parse_ca_pem("").is_none());
        assert!(parse_ca_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----").is_none());
        assert!(parse_ca_pem(&format!("{pem}garbage")).is_none());
        assert!(parse_ca_pem(&pem.replace("BEGIN CERTIFICATE-----\n", "BEGIN CERTIFICATE-----\n\"; ")).is_none());
        assert!(parse_ca_pem(&pem.repeat(9)).is_none());
        assert!(is_valid_csn("20261213120000.123456Z#000000#000#000000"));
        assert!(!is_valid_csn("x y"));
    }
}
