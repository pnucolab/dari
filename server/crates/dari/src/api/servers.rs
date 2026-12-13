//! Servers, sites, NFS shares, dari-home server, and the node API (bearer API key).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use base64::Engine;
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};

use crate::crypto;
use crate::db;
use crate::error::{ApiError, ApiResult, success};
use crate::jobs;
use crate::state::Shared;
use crate::topology::{self, SRV_COLS, Srv, Topology, address_for, same_site};
use crate::validate::{
    is_valid_abs_path, is_valid_hostname, is_valid_scratch_dir, is_valid_share_name, is_valid_site_name, is_valid_wg_key,
    labadm_name, parse_ip,
};
use crate::web::params::{Params, lenient};
use crate::web::session::{Admin, Authed};

const AAD_PSK: &[u8] = b"dari:wg_psk";

async fn group_names_by_server(conn: &mut PgConnection) -> sqlx::Result<HashMap<i64, Vec<String>>> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT sg.server_id, g.name FROM server_allowed_groups sg JOIN linux_groups g ON g.id = sg.group_id ORDER BY g.name",
    )
    .fetch_all(conn)
    .await?;
    let mut map: HashMap<i64, Vec<String>> = HashMap::new();
    for (id, name) in rows {
        map.entry(id).or_default().push(name);
    }
    Ok(map)
}

// ---------------------------------------------------------------------------------------------
// admin: sites

#[derive(Serialize, FromRow)]
pub struct SiteOut {
    pk: i64,
    name: String,
    nfs_subnet: String,
    server_count: i64,
}

pub async fn sites(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<SiteOut>>> {
    let rows: Vec<SiteOut> = sqlx::query_as(
        "SELECT s.id AS pk, s.name, s.nfs_subnet::text AS nfs_subnet,
                (SELECT count(*) FROM servers v WHERE v.site_id = s.id) AS server_count
         FROM sites s ORDER BY s.name, s.id",
    )
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct SiteP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    nfs_subnet: Option<String>,
}

/// Private NFS subnet of a site: a CIDR (host bits dropped) that does not overlap the WireGuard
/// overlay and is not a host route.
pub fn parse_site_subnet(s: &str, wg: &Ipv4Net) -> Option<IpNet> {
    let net: IpNet = s.trim().parse().ok()?;
    let net = net.trunc();
    let too_small = match net {
        IpNet::V4(n) => n.prefix_len() > 30,
        IpNet::V6(n) => n.prefix_len() > 126,
    };
    let wg = IpNet::V4(*wg);
    if too_small || net.contains(&wg) || wg.contains(&net) || net.addr().is_unspecified() {
        return None;
    }
    Some(net)
}

pub async fn save_site(State(st): State<Shared>, _a: Admin, Params(p): Params<SiteP>) -> ApiResult<Json<Value>> {
    let name = p.name.unwrap_or_default().trim().to_string();
    if !is_valid_site_name(&name) {
        return Err(ApiError::bad("invalid_name"));
    }
    let subnet = parse_site_subnet(p.nfs_subnet.as_deref().unwrap_or_default(), &st.cfg.wg_subnet)
        .ok_or_else(|| ApiError::bad("invalid_subnet"))?;
    let mut tx = st.pool.begin().await?;
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sites WHERE name = $1 AND id IS DISTINCT FROM $2)")
        .bind(&name)
        .bind(p.pk)
        .fetch_one(&mut *tx)
        .await?;
    if taken {
        return Err(ApiError::conflict("name_taken"));
    }
    // sites are routed between buildings: their NFS subnets must not overlap
    let overlap: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sites WHERE nfs_subnet && $1::cidr AND id IS DISTINCT FROM $2)",
    )
    .bind(subnet.to_string())
    .bind(p.pk)
    .fetch_one(&mut *tx)
    .await?;
    if overlap {
        return Err(ApiError::conflict("subnet_overlap"));
    }
    let id = match p.pk {
        Some(pk) => {
            let n = sqlx::query("UPDATE sites SET name = $2, nfs_subnet = $3::cidr WHERE id = $1")
                .bind(pk)
                .bind(&name)
                .bind(subnet.to_string())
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
        None => sqlx::query_scalar("INSERT INTO sites (name, nfs_subnet) VALUES ($1, $2::cidr) RETURNING id")
            .bind(&name)
            .bind(subnet.to_string())
            .fetch_one(&mut *tx)
            .await?,
    };
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "pk": id })))
}

pub async fn delete_site(State(st): State<Shared>, _a: Admin, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    // servers fall back to "no site" (and lose their NFS address: trigger servers_site_cleared)
    let n = sqlx::query("DELETE FROM sites WHERE id = $1").bind(pk).execute(&st.pool).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// admin: servers

#[derive(Serialize)]
pub struct ServerOut {
    pk: i64,
    domainname: String,
    ip: String,
    port: Option<i32>,
    visible: bool,
    allowed_groups: Vec<String>,
    has_api_key: bool,
    server_type: String,
    wg_address: Option<String>,
    ldap_bind_set: bool,
    site_pk: Option<i64>,
    site_name: Option<String>,
    nfs_ip: Option<String>,
    lab_group_pk: Option<i64>,
    lab_group: Option<String>,
    scratch_dir: String,
    scratch_purge_days: i32,
}

#[derive(FromRow)]
struct AdminServerRow {
    id: i64,
    domainname: String,
    ip: IpNet,
    port: Option<i32>,
    visible: bool,
    server_type: String,
    wg_address: Option<IpNet>,
    ldap_bind_set: bool,
    site_id: Option<i64>,
    site_name: Option<String>,
    nfs_ip: Option<IpNet>,
    lab_group_id: Option<i64>,
    lab_group: Option<String>,
    scratch_dir: String,
    scratch_purge_days: i32,
}

pub async fn servers(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<ServerOut>>> {
    let mut conn = st.pool.acquire().await?;
    let groups = group_names_by_server(&mut conn).await?;
    let rows: Vec<AdminServerRow> = sqlx::query_as(
        "SELECT v.id, v.domainname, v.ip, v.port, v.visible, v.server_type, v.wg_address, v.ldap_bind_set,
                v.site_id, s.name AS site_name, v.nfs_ip, v.lab_group_id, g.name AS lab_group, v.scratch_dir,
                v.scratch_purge_days
         FROM servers v LEFT JOIN sites s ON s.id = v.site_id LEFT JOIN linux_groups g ON g.id = v.lab_group_id
         ORDER BY v.id",
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| ServerOut {
                pk: r.id,
                domainname: r.domainname,
                ip: r.ip.addr().to_string(),
                port: r.port,
                visible: r.visible,
                allowed_groups: groups.get(&r.id).cloned().unwrap_or_default(),
                has_api_key: true,
                server_type: r.server_type,
                wg_address: r.wg_address.map(|w| w.addr().to_string()),
                ldap_bind_set: r.ldap_bind_set,
                site_pk: r.site_id,
                site_name: r.site_name,
                nfs_ip: r.nfs_ip.map(|n| n.addr().to_string()),
                lab_group_pk: r.lab_group_id,
                lab_group: r.lab_group,
                scratch_dir: r.scratch_dir,
                scratch_purge_days: r.scratch_purge_days,
            })
            .collect(),
    ))
}

fn host_port(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        IpAddr::V4(v4) => format!("{v4}:{port}"),
    }
}

pub async fn servers_stats(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, IpNet, Option<IpNet>)> =
        sqlx::query_as("SELECT id, ip, wg_address FROM servers ORDER BY id").fetch_all(&st.pool).await?;
    let mut tasks = tokio::task::JoinSet::new();
    for (id, ip, wg) in rows {
        let http = st.http.clone();
        let target = wg.map(|w| w.addr()).unwrap_or(ip.addr());
        tasks.spawn(async move {
            let url = format!("http://{}/stats", host_port(target, 8438));
            let value = match http.get(url).send().await {
                Ok(r) if r.status().is_success() => match r.bytes().await {
                    Ok(b) if b.len() <= 1024 * 1024 => serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null),
                    _ => Value::Null,
                },
                _ => Value::Null,
            };
            (id, value)
        });
    }
    let mut out = BTreeMap::new();
    while let Some(res) = tasks.join_next().await {
        if let Ok((id, v)) = res {
            out.insert(id.to_string(), v);
        }
    }
    Ok(Json(json!(out)))
}

#[derive(Serialize, FromRow)]
pub struct UserServerOut {
    domainname: String,
    #[sqlx(try_from = "IpNet")]
    #[serde(serialize_with = "ser_ipnet")]
    ip: IpNetAddr,
    port: Option<i32>,
}

/// `inet` column rendered as a bare address.
#[derive(Debug)]
pub struct IpNetAddr(IpAddr);
impl From<IpNet> for IpNetAddr {
    fn from(n: IpNet) -> Self {
        IpNetAddr(n.addr())
    }
}
fn ser_ipnet<S: serde::Serializer>(v: &IpNetAddr, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&v.0.to_string())
}

pub async fn myservers(State(st): State<Shared>, Authed(s): Authed) -> ApiResult<Json<Vec<UserServerOut>>> {
    let rows: Vec<UserServerOut> = sqlx::query_as(
        "SELECT s.domainname, s.ip, s.port FROM servers s
         WHERE s.visible AND (
             NOT EXISTS (SELECT 1 FROM server_allowed_groups sg WHERE sg.server_id = s.id)
             OR EXISTS (SELECT 1 FROM server_allowed_groups sg WHERE sg.server_id = s.id AND sg.group_id IN (
                 SELECT group_id FROM linux_accounts WHERE user_id = $1 AND group_id IS NOT NULL
                 UNION
                 SELECT m.group_id FROM linux_group_members m JOIN linux_accounts l ON l.username = m.username
                 WHERE l.user_id = $1)))
         ORDER BY s.domainname, s.id",
    )
    .bind(s.user.id)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct ServerP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    domainname: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    ip: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    port: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    allowed_groups: Option<Vec<String>>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    server_type: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    visible: Option<bool>,
    /// missing = unchanged, null = no site
    #[serde(default, deserialize_with = "lenient::nullable_i64")]
    site_pk: Option<Option<i64>>,
    /// missing = unchanged, "" = clear
    #[serde(default, deserialize_with = "lenient::opt_string")]
    nfs_ip: Option<String>,
    /// missing = unchanged, null = no owner lab
    #[serde(default, deserialize_with = "lenient::nullable_i64")]
    lab_group_pk: Option<Option<i64>>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    scratch_dir: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    scratch_purge_days: Option<i64>,
}

async fn group_ids(conn: &mut PgConnection, names: &[String]) -> ApiResult<Vec<i64>> {
    let ids: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM linux_groups WHERE name = ANY($1)")
        .bind(names)
        .fetch_all(&mut *conn)
        .await?;
    if ids.len() != names.len() {
        return Err(ApiError::bad("unknown_group"));
    }
    Ok(ids.into_iter().map(|(id, _)| id).collect())
}

#[derive(FromRow, Default)]
struct ServerPhase3 {
    site_id: Option<i64>,
    nfs_ip: Option<IpNet>,
    lab_group_id: Option<i64>,
    scratch_dir: Option<String>,
    scratch_purge_days: Option<i32>,
}

/// Owner lab after an edit: an explicit choice must be one of the allowed groups (and only on
/// compute servers); a kept one is dropped when it is no longer allowed or the server is storage.
pub fn resolve_owner_lab(
    requested: Option<Option<i64>>,
    existing: Option<i64>,
    allowed: &[i64],
    compute: bool,
) -> Result<Option<i64>, &'static str> {
    match requested {
        Some(Some(lab)) => {
            if !compute {
                return Err("lab_only_compute");
            }
            if !allowed.contains(&lab) {
                return Err("lab_not_allowed_group");
            }
            Ok(Some(lab))
        }
        Some(None) => Ok(None),
        None => Ok(existing.filter(|l| compute && allowed.contains(l))),
    }
}

/// Delete the WireGuard PSKs of pairs that are now in the same site (no tunnel between them).
async fn delete_same_site_psks(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM wg_psks p USING servers a, servers b
         WHERE p.server_a = a.id AND p.server_b = b.id AND a.site_id IS NOT NULL AND a.site_id = b.site_id
           AND a.nfs_ip IS NOT NULL AND b.nfs_ip IS NOT NULL",
    )
    .execute(conn)
    .await
    .map(|_| ())
}

pub async fn save_server(State(st): State<Shared>, Admin(me): Admin, Params(p): Params<ServerP>) -> ApiResult<Json<Value>> {
    let domainname = p.domainname.unwrap_or_default().trim().to_string();
    if !is_valid_hostname(&domainname) {
        return Err(ApiError::bad("invalid_domainname"));
    }
    let ip = parse_ip(p.ip.as_deref().unwrap_or_default()).ok_or_else(|| ApiError::bad("invalid_ip"))?;
    let server_type = p.server_type.unwrap_or_else(|| "compute".into());
    if server_type != "compute" && server_type != "storage" {
        return Err(ApiError::bad("invalid_server_type"));
    }
    let compute = server_type == "compute";
    let port: Option<i32> = if server_type == "storage" {
        None
    } else {
        match p.port {
            None => None,
            Some(n) => Some(i32::try_from(n).ok().filter(|n| (1..=65535).contains(n)).ok_or_else(|| ApiError::bad("invalid_port"))?),
        }
    };
    let names = p.allowed_groups.unwrap_or_default();
    let mut tx = st.pool.begin().await?;
    let gids = group_ids(&mut tx, &names).await?;

    let old: ServerPhase3 = match p.pk {
        Some(pk) => sqlx::query_as(
            "SELECT site_id, nfs_ip, lab_group_id, scratch_dir, scratch_purge_days FROM servers WHERE id = $1 FOR UPDATE",
        )
        .bind(pk)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(ApiError::not_found)?,
        None => ServerPhase3::default(),
    };

    // site + private NFS address
    let site_id = match p.site_pk {
        None => old.site_id,
        Some(None) => None,
        Some(Some(s)) => Some(s),
    };
    let nfs_ip: Option<IpAddr> = match p.nfs_ip.as_deref().map(str::trim) {
        None => old.nfs_ip.map(|n| n.addr()),
        Some("") => None,
        Some(s) => Some(parse_ip(s).ok_or_else(|| ApiError::bad("invalid_ip"))?),
    };
    if let Some(addr) = nfs_ip {
        let Some(site) = site_id else { return Err(ApiError::bad("nfs_ip_not_in_site")) };
        let inside: Option<bool> = sqlx::query_scalar("SELECT $2::inet <<= nfs_subnet FROM sites WHERE id = $1")
            .bind(site)
            .bind(IpNet::from(addr))
            .fetch_optional(&mut *tx)
            .await?;
        match inside {
            None => return Err(ApiError::bad("invalid_site")),
            Some(false) => return Err(ApiError::bad("nfs_ip_not_in_site")),
            Some(true) => {}
        }
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM servers WHERE site_id = $1 AND nfs_ip = $2 AND id IS DISTINCT FROM $3)",
        )
        .bind(site)
        .bind(IpNet::from(addr))
        .bind(p.pk)
        .fetch_one(&mut *tx)
        .await?;
        if taken {
            return Err(ApiError::conflict("nfs_ip_taken"));
        }
    } else if let Some(site) = site_id {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sites WHERE id = $1)").bind(site).fetch_one(&mut *tx).await?;
        if !exists {
            return Err(ApiError::bad("invalid_site"));
        }
    }

    let lab = resolve_owner_lab(p.lab_group_pk, old.lab_group_id, &gids, compute).map_err(ApiError::bad)?;
    let scratch_dir = match p.scratch_dir.as_deref().map(str::trim) {
        None | Some("") => old.scratch_dir.unwrap_or_else(|| "/scratch".into()),
        Some(d) => d.to_string(),
    };
    if !is_valid_scratch_dir(&scratch_dir) {
        return Err(ApiError::bad("invalid_scratch_dir"));
    }
    let purge = match p.scratch_purge_days {
        None => old.scratch_purge_days.unwrap_or(0),
        Some(n) => i32::try_from(n).ok().filter(|n| (0..=3650).contains(n)).ok_or_else(|| ApiError::bad("invalid_purge_days"))?,
    };

    let mut api_key = None;
    let id = match p.pk {
        Some(pk) => {
            sqlx::query(
                "UPDATE servers SET domainname = $2, ip = $3, port = $4, server_type = $5, visible = COALESCE($6, visible)
                 WHERE id = $1",
            )
            .bind(pk)
            .bind(&domainname)
            .bind(IpNet::from(ip))
            .bind(port)
            .bind(&server_type)
            .bind(p.visible)
            .execute(&mut *tx)
            .await?;
            pk
        }
        None => {
            let key = crypto::random_token();
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO servers (domainname, ip, port, server_type, visible, api_key_hash) VALUES ($1, $2, $3, $4, COALESCE($5, true), $6) RETURNING id",
            )
            .bind(&domainname)
            .bind(IpNet::from(ip))
            .bind(port)
            .bind(&server_type)
            .bind(p.visible)
            .bind(crypto::token_hash(&key))
            .fetch_one(&mut *tx)
            .await?;
            api_key = Some(key);
            id
        }
    };
    sqlx::query(
        "UPDATE servers SET site_id = $2, nfs_ip = $3, lab_group_id = $4, scratch_dir = $5, scratch_purge_days = $6 WHERE id = $1",
    )
    .bind(id)
    .bind(site_id)
    .bind(nfs_ip.map(IpNet::from))
    .bind(lab)
    .bind(&scratch_dir)
    .bind(purge)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM server_allowed_groups WHERE server_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO server_allowed_groups (server_id, group_id) SELECT $1, unnest($2::bigint[])")
        .bind(id)
        .bind(&gids)
        .execute(&mut *tx)
        .await?;
    delete_same_site_psks(&mut tx).await?;
    if lab != old.lab_group_id {
        // audit for both the previous and the new owner lab
        let labs: Vec<i64> = [lab, old.lab_group_id].into_iter().flatten().collect();
        let lab_name: Option<String> = match lab {
            Some(l) => sqlx::query_scalar("SELECT name FROM linux_groups WHERE id = $1").bind(l).fetch_optional(&mut *tx).await?,
            None => None,
        };
        let content = match lab_name {
            Some(n) => format!("owner lab of {domainname} set to {n} by {} (its admins get sudo)", me.user.username),
            None => format!("owner lab of {domainname} removed by {}", me.user.username),
        };
        db::add_lab_log(&mut *tx, me.user.id, &labs, &content, None).await?;
    }
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(match api_key {
        Some(k) => json!({ "success": true, "pk": id, "api_key": k }),
        None => json!({ "success": true, "pk": id }),
    }))
}

#[derive(Deserialize)]
pub struct PkP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
}

pub async fn delete_server(State(st): State<Shared>, _a: Admin, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query("DELETE FROM servers WHERE id = $1").bind(pk).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    if db::get_setting(&mut *tx, topology::SETTING_HOME_SERVER).await?.as_deref() == Some(pk.to_string().as_str()) {
        sqlx::query("DELETE FROM settings WHERE key = $1").bind(topology::SETTING_HOME_SERVER).execute(&mut *tx).await?;
    }
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;
    st.ldap.delete_node(pk).await?;
    tx.commit().await?;
    Ok(success())
}

pub async fn rotate_key(State(st): State<Shared>, _a: Admin, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let key = crypto::random_token();
    let n = sqlx::query("UPDATE servers SET api_key_hash = $2 WHERE id = $1")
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
// NFS shares

#[derive(Serialize)]
pub struct ShareOut {
    pk: i64,
    name: String,
    server_ip: String,
    export_path: String,
    mount_point: String,
    allowed_groups: Vec<String>,
    allowed_servers: Vec<String>,
}

#[derive(FromRow)]
struct ShareRow {
    id: i64,
    name: String,
    server_ip: IpAddr,
    export_path: String,
    mount_point: String,
    groups: Option<Vec<String>>,
    servers: Option<Vec<String>>,
}

pub async fn nfsshares(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<ShareOut>>> {
    let rows: Vec<ShareRow> = sqlx::query_as(
        "SELECT n.id, n.name, n.server_ip, n.export_path, n.mount_point,
                (SELECT array_agg(g.name ORDER BY g.name) FROM nfs_share_groups ng JOIN linux_groups g ON g.id = ng.group_id WHERE ng.share_id = n.id) AS groups,
                (SELECT array_agg(s.domainname ORDER BY s.domainname) FROM nfs_share_servers ns JOIN servers s ON s.id = ns.server_id WHERE ns.share_id = n.id) AS servers
         FROM nfs_shares n ORDER BY n.id",
    )
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| ShareOut {
                pk: r.id,
                name: r.name,
                server_ip: r.server_ip.to_string(),
                export_path: r.export_path,
                mount_point: r.mount_point,
                allowed_groups: r.groups.unwrap_or_default(),
                allowed_servers: r.servers.unwrap_or_default(),
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
pub struct ShareP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    server_ip: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    export_path: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    mount_point: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    allowed_groups: Option<Vec<String>>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    allowed_servers: Option<Vec<String>>,
}

pub async fn save_share(State(st): State<Shared>, _a: Admin, Params(p): Params<ShareP>) -> ApiResult<Json<Value>> {
    let name = p.name.unwrap_or_default().trim().to_string();
    if !is_valid_share_name(&name) {
        return Err(ApiError::bad("invalid_name"));
    }
    let ip = parse_ip(p.server_ip.as_deref().unwrap_or_default()).ok_or_else(|| ApiError::bad("invalid_ip"))?;
    let export_path = p.export_path.unwrap_or_default().trim().to_string();
    let mount_point = p.mount_point.unwrap_or_default().trim().to_string();
    if !is_valid_abs_path(&export_path) || !is_valid_abs_path(&mount_point) {
        return Err(ApiError::bad("invalid_path"));
    }
    let groups = p.allowed_groups.unwrap_or_default();
    let servers = p.allowed_servers.unwrap_or_default();
    let mut tx = st.pool.begin().await?;
    let gids = group_ids(&mut tx, &groups).await?;
    let sids: Vec<(i64, String)> = sqlx::query_as("SELECT id, domainname FROM servers WHERE domainname = ANY($1)")
        .bind(&servers)
        .fetch_all(&mut *tx)
        .await?;
    let found: BTreeSet<&String> = sids.iter().map(|(_, n)| n).collect();
    if servers.iter().any(|s| !found.contains(s)) {
        return Err(ApiError::bad("unknown_server"));
    }
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO nfs_shares (name, server_ip, export_path, mount_point) VALUES ($1, $2, $3, $4)
         ON CONFLICT (name) DO UPDATE SET server_ip = EXCLUDED.server_ip, export_path = EXCLUDED.export_path,
             mount_point = EXCLUDED.mount_point
         RETURNING id",
    )
    .bind(&name)
    .bind(IpNet::from(ip))
    .bind(&export_path)
    .bind(&mount_point)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM nfs_share_groups WHERE share_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO nfs_share_groups (share_id, group_id) SELECT $1, unnest($2::bigint[])")
        .bind(id)
        .bind(&gids)
        .execute(&mut *tx)
        .await?;
    let sid_list: Vec<i64> = sids.into_iter().map(|(i, _)| i).collect();
    sqlx::query("DELETE FROM nfs_share_servers WHERE share_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO nfs_share_servers (share_id, server_id) SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING")
        .bind(id)
        .bind(&sid_list)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "pk": id })))
}

pub async fn delete_share(State(st): State<Shared>, _a: Admin, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let n = sqlx::query("DELETE FROM nfs_shares WHERE id = $1").bind(pk).execute(&st.pool).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// dari-home server

pub async fn get_home_server(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Value>> {
    let mut conn = st.pool.acquire().await?;
    let (id, home_root) = topology::home_setting(&mut conn).await?;
    let row: Option<(i64, String)> = match id {
        Some(id) => sqlx::query_as("SELECT id, domainname FROM servers WHERE id = $1").bind(id).fetch_optional(&mut *conn).await?,
        None => None,
    };
    Ok(Json(match row {
        Some((pk, d)) => json!({ "server_pk": pk, "domainname": d, "home_root": home_root }),
        None => json!({ "server_pk": null, "domainname": null, "home_root": home_root }),
    }))
}

#[derive(Deserialize)]
pub struct HomeP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    server_pk: Option<i64>,
    /// export root of the homes on the storage server (default `/dari-home`)
    #[serde(default, deserialize_with = "lenient::opt_string")]
    home_root: Option<String>,
}

pub async fn set_home_server(State(st): State<Shared>, _a: Admin, Params(p): Params<HomeP>) -> ApiResult<Json<Value>> {
    let mut tx = st.pool.begin().await?;
    if let Some(root) = p.home_root.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        let root = topology::clean_root(root);
        if !is_valid_abs_path(&root) {
            return Err(ApiError::bad("invalid_path"));
        }
        db::set_setting(&mut *tx, topology::SETTING_HOME_ROOT, &root).await?;
    }
    match p.server_pk {
        None => {
            sqlx::query("DELETE FROM settings WHERE key = $1").bind(topology::SETTING_HOME_SERVER).execute(&mut *tx).await?;
        }
        Some(pk) => {
            let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1 AND server_type = 'storage')")
                .bind(pk)
                .fetch_one(&mut *tx)
                .await?;
            if !ok {
                return Err(ApiError::status(axum::http::StatusCode::NOT_FOUND, "storage_server_not_found"));
            }
            db::set_setting(&mut *tx, topology::SETTING_HOME_SERVER, &pk.to_string()).await?;
        }
    }
    tx.commit().await?;
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// node API (Authorization: Bearer <api key>)

fn bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() || token.len() > 128 {
        return None;
    }
    // legacy keys are UUIDs, stored as the hash of the lower-case hyphenated form
    if token.len() == 36 && token.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
        return Some(token.to_ascii_lowercase());
    }
    Some(token.to_string())
}

/// The server a node API request comes from (bearer API key).
pub async fn node_auth(st: &Shared, headers: &HeaderMap) -> ApiResult<Srv> {
    let token = bearer(headers).ok_or_else(|| ApiError::status(axum::http::StatusCode::FORBIDDEN, "invalid_api_key"))?;
    let sql = format!("SELECT {SRV_COLS} FROM servers WHERE api_key_hash = $1");
    sqlx::query_as::<_, Srv>(sqlx::AssertSqlSafe(sql))
        .bind(crypto::token_hash(&token))
        .fetch_optional(&st.pool)
        .await?
        .ok_or_else(|| ApiError::status(axum::http::StatusCode::FORBIDDEN, "invalid_api_key"))
}

/// Overlay address of server `id` inside `subnet` (network + id).
pub fn wg_address_for(subnet: &Ipv4Net, id: i64) -> Option<Ipv4Addr> {
    let base = u32::from(subnet.network());
    let host_bits = 32 - u32::from(subnet.prefix_len());
    let max_hosts: i64 = if host_bits >= 32 { i64::from(u32::MAX) } else { (1i64 << host_bits) - 2 };
    if id < 1 || id > max_hosts {
        return None;
    }
    Some(Ipv4Addr::from(base.checked_add(u32::try_from(id).ok()?)?))
}

/// Optional node WireGuard MTU (`settings.wg_mtu`, 1280–8920); `null` = node default (1420).
async fn wg_mtu(conn: &mut PgConnection) -> sqlx::Result<Option<u16>> {
    Ok(db::get_setting(conn, "wg_mtu").await?.as_deref().and_then(crate::validate::parse_wg_mtu))
}

/// `owner_lab` of a compute server: its lab and the lab's admin group (only when that exists).
pub async fn owner_lab(conn: &mut PgConnection, srv: &Srv) -> sqlx::Result<Value> {
    let Some(lab_id) = srv.lab_group_id.filter(|_| srv.is_compute()) else { return Ok(Value::Null) };
    let row: Option<(String, Option<i32>)> =
        sqlx::query_as("SELECT name, labadm_gid FROM linux_groups WHERE id = $1").bind(lab_id).fetch_optional(conn).await?;
    Ok(match row {
        Some((name, Some(_))) => match labadm_name(&name) {
            Some(adm) => json!({ "group": name, "sudo_group": adm }),
            None => Value::Null,
        },
        _ => Value::Null,
    })
}

pub async fn node_config(State(st): State<Shared>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    let mut conn = st.pool.acquire().await?;
    let server_groups: Vec<(i64, String)> = sqlx::query_as(
        "SELECT g.id, g.name FROM server_allowed_groups sg JOIN linux_groups g ON g.id = sg.group_id WHERE sg.server_id = $1",
    )
    .bind(srv.id)
    .fetch_all(&mut *conn)
    .await?;
    let restricted = !server_groups.is_empty();
    let group_ids: Vec<i64> = server_groups.iter().map(|(i, _)| *i).collect();

    let (allowed_users, allowed_groups): (Vec<String>, Vec<String>) = if restricted {
        let users: Vec<String> = sqlx::query_scalar(
            "SELECT username FROM linux_accounts WHERE group_id = ANY($1)
             UNION SELECT username FROM linux_group_members WHERE group_id = ANY($1) ORDER BY 1",
        )
        .bind(&group_ids)
        .fetch_all(&mut *conn)
        .await?;
        let mut names: Vec<String> = server_groups.into_iter().map(|(_, n)| n).collect();
        names.sort();
        (users, names)
    } else {
        (
            sqlx::query_scalar("SELECT username FROM linux_accounts ORDER BY username").fetch_all(&mut *conn).await?,
            sqlx::query_scalar("SELECT name FROM linux_groups ORDER BY name").fetch_all(&mut *conn).await?,
        )
    };

    let topo = Topology::load(&mut conn).await?;
    let mut nfs = Vec::new();
    for (share, storage, addr) in topo.node_shares(&srv) {
        match addr {
            Some(a) => nfs.push(json!({
                "name": share.name,
                "address": a.to_string(),
                "server_ip": a.to_string(),
                "export_path": topology::clean_root(&share.export_path),
                "mount_point": share.mount_point,
                "same_site": same_site(storage, &srv),
            })),
            None => tracing::info!("node config: NFS share {}: storage server has no usable address yet", share.id),
        }
    }
    let home_server_address = topo
        .home_server()
        .and_then(|h| address_for(h, &srv))
        .map(|a| a.to_string())
        .unwrap_or_default();
    let home_server_same_site = topo.home_server().is_some_and(|h| same_site(h, &srv));
    let site: Value = match (srv.site_id, srv.nfs()) {
        (Some(site_id), nfs_ip) => {
            let name: Option<String> =
                sqlx::query_scalar("SELECT name FROM sites WHERE id = $1").bind(site_id).fetch_optional(&mut *conn).await?;
            match name {
                Some(n) => json!({ "name": n, "nfs_ip": nfs_ip.map(|a| a.to_string()) }),
                None => Value::Null,
            }
        }
        _ => Value::Null,
    };
    let owner = owner_lab(&mut conn, &srv).await?;
    let ca = tokio::fs::read_to_string(&st.cfg.ldap_ca_file).await.unwrap_or_else(|e| {
        tracing::warn!("cannot read LDAP CA file {}: {e}", st.cfg.ldap_ca_file.display());
        String::new()
    });
    let mut out = json!({
        "nfs_shares": nfs,
        "allowed_users": allowed_users,
        "allowed_groups": allowed_groups,
        "ldap_base_dn": st.cfg.ldap_base_dn,
        "home_server_address": home_server_address,
        "home_server_ip": home_server_address,
        "home_server_same_site": home_server_same_site,
        "home_root": topo.home_root,
        "ldap_bind_dn": st.ldap.node_dn(srv.id),
        "ldap_uri": st.cfg.ldap_public_uri,
        "ldap_ca_pem": ca,
        "site": site,
        "server_type": srv.server_type,
        "wg_mtu": wg_mtu(&mut conn).await?,
    });
    if srv.is_compute() {
        out["owner_lab"] = owner;
        out["scratch"] = json!({ "dir": srv.scratch_dir, "purge_days": srv.scratch_purge_days });
    } else {
        out["owner_lab"] = Value::Null;
    }
    Ok(Json(out))
}

pub async fn node_ldap_credential(State(st): State<Shared>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    let password = crypto::random_token();
    let hash = crypto::ldap_password_hash(&password)?;
    let dn = st.ldap.set_node_password(srv.id, &hash).await?;
    let mut tx = st.pool.begin().await?;
    sqlx::query("UPDATE servers SET ldap_bind_set = true WHERE id = $1").bind(srv.id).execute(&mut *tx).await?;
    jobs::regen_acl(&mut *tx).await?;
    tx.commit().await?;
    tracing::info!("issued LDAP credential for node {} ({})", srv.id, srv.domainname);
    Ok(Json(json!({ "bind_dn": dn, "password": password })))
}

#[derive(Deserialize)]
pub struct WgP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    public_key: Option<String>,
}

async fn pair_psk(st: &Shared, conn: &mut PgConnection, a: i64, b: i64) -> ApiResult<String> {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let psk = crypto::random_bytes::<32>();
    let enc = crypto::seal(&st.keys.secretbox, AAD_PSK, &psk)?;
    sqlx::query("INSERT INTO wg_psks (server_a, server_b, psk_enc) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
        .bind(lo)
        .bind(hi)
        .bind(enc)
        .execute(&mut *conn)
        .await?;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT psk_enc FROM wg_psks WHERE server_a = $1 AND server_b = $2")
        .bind(lo)
        .bind(hi)
        .fetch_one(&mut *conn)
        .await?;
    let raw = crypto::open(&st.keys.secretbox, AAD_PSK, &stored)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(raw))
}

/// WireGuard tunnels only between cross-site compute↔storage and storage↔storage pairs.
pub fn wg_peer_wanted(me: &Srv, peer: &Srv) -> bool {
    me.id != peer.id && (me.is_storage() || peer.is_storage()) && !same_site(me, peer)
}

pub async fn node_wireguard(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<WgP>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    let key = p.public_key.unwrap_or_default().trim().to_string();
    if !is_valid_wg_key(&key) {
        return Err(ApiError::bad("invalid_public_key"));
    }
    let subnet = st.cfg.wg_subnet;
    let addr = wg_address_for(&subnet, srv.id).ok_or_else(|| ApiError::bad("wg_subnet_exhausted"))?;
    let mut tx = st.pool.begin().await?;
    sqlx::query("UPDATE servers SET wg_public_key = $2, wg_address = $3 WHERE id = $1")
        .bind(srv.id)
        .bind(&key)
        .bind(IpNet::from(IpAddr::V4(addr)))
        .execute(&mut *tx)
        .await?;
    delete_same_site_psks(&mut tx).await?;
    let servers: Vec<Srv> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {SRV_COLS} FROM servers ORDER BY id"))).fetch_all(&mut *tx).await?;
    let mut peers = Vec::new();
    for peer in servers.iter().filter(|s| wg_peer_wanted(&srv, s)) {
        let (Some(pk), Some(paddr)) = (&peer.wg_public_key, peer.wg()) else { continue };
        if !is_valid_wg_key(pk) {
            continue;
        }
        let psk = pair_psk(&st, &mut tx, srv.id, peer.id).await?;
        peers.push(json!({
            "public_key": pk,
            "preshared_key": psk,
            "endpoint": host_port(peer.ip(), st.cfg.wg_port),
            "allowed_ips": [format!("{paddr}/32")],
            "domainname": peer.domainname,
        }));
    }
    let mtu = wg_mtu(&mut tx).await?;
    tx.commit().await?;
    Ok(Json(json!({
        "address": format!("{addr}/{}", subnet.prefix_len()),
        "listen_port": st.cfg.wg_port,
        "peers": peers,
        "wg_mtu": mtu,
    })))
}

pub async fn storage_config(State(st): State<Shared>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    if !srv.is_storage() {
        return Err(ApiError::status(axum::http::StatusCode::FORBIDDEN, "invalid_api_key"));
    }
    let mut conn = st.pool.acquire().await?;
    let topo = Topology::load(&mut conn).await?;
    let mut seen = BTreeSet::new();
    let exports: Vec<Value> = topo
        .share_exports(&srv)
        .into_iter()
        .filter(|(path, _)| seen.insert(path.clone()))
        .map(|(path, clients)| {
            let ips: Vec<&str> = clients.iter().map(|c| c.address.as_str()).collect();
            json!({ "path": path, "clients": clients, "allowed_ips": ips })
        })
        .collect();
    let dari_home = topo.home_server == Some(srv.id);
    let homes: Vec<Value> = topo
        .home_exports(&srv)
        .into_iter()
        .map(|(a, clients)| json!({ "username": a.username, "uid": a.uid, "gid": a.gid, "clients": clients }))
        .collect();
    Ok(Json(json!({
        "exports": exports,
        "dari_home": dari_home,
        "home_root": topo.home_root,
        "homes": homes,
        "dari_home_ips": [],
        "site": srv.site_id.map(|_| json!({ "nfs_ip": srv.nfs().map(|a| a.to_string()) })),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::tests::srv;
    use axum::http::HeaderValue;

    #[test]
    fn wg_addresses() {
        let net: Ipv4Net = "10.250.0.0/16".parse().unwrap();
        assert_eq!(wg_address_for(&net, 1), Some("10.250.0.1".parse().unwrap()));
        assert_eq!(wg_address_for(&net, 300), Some("10.250.1.44".parse().unwrap()));
        assert_eq!(wg_address_for(&net, 0), None);
        assert_eq!(wg_address_for(&net, 65535), None);
        assert_eq!(wg_address_for(&net, 65534), Some("10.250.255.254".parse().unwrap()));
    }

    #[test]
    fn bearer_parsing() {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_static("Bearer 3F2504E0-4F89-11D3-9A0C-0305E82C3301"));
        assert_eq!(bearer(&h).as_deref(), Some("3f2504e0-4f89-11d3-9a0c-0305e82c3301"));
        h.insert(AUTHORIZATION, HeaderValue::from_static("bearer abcDEF_-1"));
        assert_eq!(bearer(&h).as_deref(), Some("abcDEF_-1"));
        h.insert(AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(bearer(&h), None);
        assert_eq!(host_port("fd00::1".parse().unwrap(), 51820), "[fd00::1]:51820");
    }

    #[test]
    fn wireguard_peers_cross_site_only() {
        let s1 = srv(1, "storage", Some(1), Some("192.168.1.1"));
        let s2 = srv(2, "storage", None, None);
        let c3 = srv(3, "compute", Some(1), Some("192.168.1.3"));
        let c4 = srv(4, "compute", Some(2), Some("192.168.2.4"));
        let c5 = srv(5, "compute", Some(1), None);
        assert!(!wg_peer_wanted(&c3, &s1), "same site");
        assert!(wg_peer_wanted(&c3, &s2));
        assert!(wg_peer_wanted(&c4, &s1));
        assert!(wg_peer_wanted(&c5, &s1), "no nfs ip -> own site");
        assert!(!wg_peer_wanted(&c3, &c4), "compute <-> compute never");
        assert!(wg_peer_wanted(&s1, &s2), "storage <-> storage across sites");
        assert!(!wg_peer_wanted(&s1, &s1));
    }

    #[test]
    fn owner_lab_rules() {
        assert_eq!(resolve_owner_lab(Some(Some(3)), None, &[3, 4], true), Ok(Some(3)));
        assert_eq!(resolve_owner_lab(Some(Some(5)), None, &[3, 4], true), Err("lab_not_allowed_group"));
        assert_eq!(resolve_owner_lab(Some(Some(3)), None, &[], true), Err("lab_not_allowed_group"));
        assert_eq!(resolve_owner_lab(Some(Some(3)), None, &[3], false), Err("lab_only_compute"));
        assert_eq!(resolve_owner_lab(Some(None), Some(3), &[3], true), Ok(None));
        // kept unless the allowed groups drop it or the server became storage
        assert_eq!(resolve_owner_lab(None, Some(3), &[3, 4], true), Ok(Some(3)));
        assert_eq!(resolve_owner_lab(None, Some(3), &[4], true), Ok(None));
        assert_eq!(resolve_owner_lab(None, Some(3), &[3], false), Ok(None));
    }

    #[test]
    fn site_subnets() {
        let wg: Ipv4Net = "10.250.0.0/16".parse().unwrap();
        assert_eq!(parse_site_subnet("192.168.10.7/24", &wg).unwrap().to_string(), "192.168.10.0/24");
        assert!(parse_site_subnet("10.250.3.0/24", &wg).is_none(), "inside the overlay");
        assert!(parse_site_subnet("10.0.0.0/8", &wg).is_none(), "contains the overlay");
        assert!(parse_site_subnet("192.168.1.1/32", &wg).is_none());
        assert!(parse_site_subnet("0.0.0.0/0", &wg).is_none());
        assert!(parse_site_subnet("192.168.1.0", &wg).is_none());
        assert!(parse_site_subnet("fd00:1::/64", &wg).is_some());
    }
}
