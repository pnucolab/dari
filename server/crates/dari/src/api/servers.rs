//! Servers, sites, NFS shares, dari-home server, and the node API (bearer API key).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;

use ipnet::IpNet;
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
    is_valid_abs_path, is_valid_hostname, is_valid_scratch_dir, is_valid_share_name,
    labadm_name, parse_ip,
};
use crate::web::params::{Params, lenient};
use crate::web::admin::Viewer;
use crate::web::session::{Admin, Authed, CurrentUser, Superuser};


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
    ldap_bind_set: bool,
    site_pk: Option<i64>,
    site_name: Option<String>,
    nfs_ip: Option<String>,
    lab_group_pk: Option<i64>,
    lab_group: Option<String>,
    scratch_dir: String,
    scratch_purge_days: i32,
    home_removal_days: i32,
    stats_igpu: bool,
    wakeable: bool,
    storage: bool,
}

#[derive(FromRow)]
struct AdminServerRow {
    id: i64,
    domainname: String,
    ip: IpNet,
    port: Option<i32>,
    visible: bool,
    server_type: String,
    ldap_bind_set: bool,
    site_id: Option<i64>,
    site_name: Option<String>,
    nfs_ip: Option<IpNet>,
    lab_group_id: Option<i64>,
    lab_group: Option<String>,
    scratch_dir: String,
    scratch_purge_days: i32,
    home_removal_days: i32,
    stats_igpu: bool,
    wakeable: bool,
    storage: bool,
}

pub async fn servers(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<ServerOut>>> {
    list_servers(&st, None).await
}

/// `labs`: only the servers owned by these groups (a group admin's own servers).
async fn list_servers(st: &Shared, labs: Option<&[i64]>) -> ApiResult<Json<Vec<ServerOut>>> {
    let mut conn = st.pool.acquire().await?;
    let groups = group_names_by_server(&mut conn).await?;
    let rows: Vec<AdminServerRow> = sqlx::query_as(
        "SELECT v.id, v.domainname, v.ip, v.port, v.visible, v.server_type, v.ldap_bind_set,
                v.site_id, s.name AS site_name, v.nfs_ip, v.lab_group_id, g.name AS lab_group, v.scratch_dir,
                v.scratch_purge_days, v.home_removal_days, v.stats_igpu,
                COALESCE(jsonb_array_length(v.nic->'macs') > 0, false) AS wakeable, v.storage
         FROM servers v LEFT JOIN sites s ON s.id = v.site_id LEFT JOIN linux_groups g ON g.id = v.lab_group_id
         WHERE $1::bigint[] IS NULL OR v.lab_group_id = ANY($1)
         ORDER BY v.id",
    )
    .bind(labs)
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
                ldap_bind_set: r.ldap_bind_set,
                site_pk: r.site_id,
                site_name: r.site_name,
                nfs_ip: r.nfs_ip.map(|n| n.addr().to_string()),
                lab_group_pk: r.lab_group_id,
                lab_group: r.lab_group,
                scratch_dir: r.scratch_dir,
                scratch_purge_days: r.scratch_purge_days,
                home_removal_days: r.home_removal_days,
                stats_igpu: r.stats_igpu,
                wakeable: r.wakeable,
                storage: r.storage,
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
    stats_of(&st, None).await
}

/// The nodes' last resource reports (pushed by node-sync); older than a minute counts as none.
async fn stats_of(st: &Shared, labs: Option<&[i64]>) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, Option<Value>, bool)> = sqlx::query_as(
        "SELECT id, CASE WHEN stats_at > now() - interval '1 minute' THEN stats END, stats_igpu FROM servers
         WHERE $1::bigint[] IS NULL OR lab_group_id = ANY($1) ORDER BY id",
    )
    .bind(labs)
    .fetch_all(&st.pool)
    .await?;
    let out: BTreeMap<String, Value> = rows
        .into_iter()
        .map(|(id, v, igpu)| {
            let v = v.map(|mut v| {
                // integrated GPUs (part of the CPU) are left out unless the server counts them
                if !igpu && let Some(g) = v.get_mut("gpus").and_then(Value::as_array_mut) {
                    g.retain(|x| x.get("integrated") != Some(&Value::Bool(true)));
                }
                v
            });
            (id.to_string(), v.unwrap_or(Value::Null))
        })
        .collect();
    Ok(Json(json!(out)))
}

fn num(v: &Value, k: &str) -> Value {
    match v.get(k).and_then(Value::as_f64) {
        Some(x) if x.is_finite() && x >= 0.0 && x < 1e16 => json!((x * 10.0).round() / 10.0),
        _ => Value::Null,
    }
}

fn valid_mac(m: &str) -> bool {
    m.len() == 17
        && m.split(':').count() == 6
        && m.split(':').all(|b| b.len() == 2 && b.chars().all(|c| c.is_ascii_hexdigit()))
        && m != "00:00:00:00:00:00"
        && m != "ff:ff:ff:ff:ff:ff"
}

/// `POST /api/node/nic`: the interface behind the default route, its network and the hardware
/// addresses of its physical ports (Wake-on-LAN through a neighbour on that network).
pub async fn node_nic(State(st): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    let net: Option<IpNet> = body.get("cidr").and_then(Value::as_str).and_then(|c| c.parse().ok());
    let Some(IpNet::V4(net)) = net else { return Err(ApiError::bad("invalid_cidr")) };
    let mut macs: Vec<String> = body
        .get("macs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|m| valid_mac(m))
        .take(8)
        .collect();
    macs.dedup();
    let dev: String = body.get("dev").and_then(Value::as_str).unwrap_or_default().chars().filter(|c| c.is_ascii_graphic()).take(32).collect();
    let nic = json!({ "dev": dev, "cidr": net.to_string(), "macs": macs, "wol": body.get("wol") == Some(&Value::Bool(true)) });
    sqlx::query("UPDATE servers SET nic = $2 WHERE id = $1").bind(srv.id).bind(nic).execute(&st.pool).await?;
    Ok(success())
}

#[derive(Deserialize)]
pub struct WakeP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
}

/// Queue a magic packet for `pk` on a live node of the same network.
async fn wake(st: &Shared, pk: i64, requested_by: Option<i64>) -> ApiResult<Json<Value>> {
    let mut tx = st.pool.begin().await?;
    let nic: Option<Option<Value>> =
        sqlx::query_scalar("SELECT nic FROM servers WHERE id = $1").bind(pk).fetch_optional(&mut *tx).await?;
    let nic = nic.ok_or_else(ApiError::not_found)?.ok_or_else(|| ApiError::bad("no_wake_info"))?;
    let net: Option<IpNet> = nic["cidr"].as_str().and_then(|c| c.parse().ok());
    let Some(IpNet::V4(net)) = net else { return Err(ApiError::bad("no_wake_info")) };
    let macs: Vec<&str> = nic["macs"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|m| valid_mac(m)).collect();
    if macs.is_empty() {
        return Err(ApiError::bad("no_wake_info"));
    }
    let cands: Vec<(i64, String, Value)> = sqlx::query_as(
        "SELECT id, domainname, nic FROM servers WHERE id <> $1 AND nic IS NOT NULL AND last_seen > now() - interval '3 minutes'
         ORDER BY last_seen DESC",
    )
    .bind(pk)
    .fetch_all(&mut *tx)
    .await?;
    let relay = cands.into_iter().find(|(_, _, n)| {
        matches!(n["cidr"].as_str().and_then(|c| c.parse::<IpNet>().ok()), Some(IpNet::V4(o)) if o.trunc() == net.trunc())
    });
    let Some((relay_id, relay_name, _)) = relay else { return Err(ApiError::bad("no_wake_relay")) };
    let payload = json!({ "macs": macs, "broadcast": net.broadcast().to_string() });
    crate::nodeops::insert(&mut tx, relay_id, "wol.send", &payload, requested_by, None).await?;
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "relay": relay_name })))
}

#[derive(Deserialize)]
pub struct AccessP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    allowed_groups: Option<Vec<String>>,
}

/// `POST /api/server/access`: the groups that may log in to a server.
pub async fn server_access(State(st): State<Shared>, a: Admin, Params(p): Params<AccessP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_pk"))?;
    let mut tx = st.pool.begin().await?;
    let name: Option<String> = sqlx::query_scalar("SELECT domainname FROM servers WHERE id = $1").bind(pk).fetch_optional(&mut *tx).await?;
    let name = name.ok_or_else(ApiError::not_found)?;
    let names = p.allowed_groups.unwrap_or_default();
    let gids = group_ids(&mut tx, &names).await?;
    sqlx::query("DELETE FROM server_allowed_groups WHERE server_id = $1").bind(pk).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO server_allowed_groups (server_id, group_id) SELECT $1, unnest($2::bigint[])")
        .bind(pk)
        .bind(&gids)
        .execute(&mut *tx)
        .await?;
    // an owner lab that may no longer log in is dropped (as when editing the server)
    sqlx::query("UPDATE servers SET lab_group_id = NULL WHERE id = $1 AND lab_group_id IS NOT NULL AND NOT (lab_group_id = ANY($2))")
        .bind(pk)
        .bind(&gids)
        .execute(&mut *tx)
        .await?;
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;
    tx.commit().await?;
    tracing::info!(server = name, groups = ?names, admin = a.0.username, "server access groups set");
    Ok(success())
}

pub async fn wake_server(State(st): State<Shared>, _a: Admin, Params(p): Params<WakeP>) -> ApiResult<Json<Value>> {
    wake(&st, p.pk.ok_or_else(|| ApiError::bad("missing_pk"))?, None).await
}

pub async fn lab_wake_server(State(st): State<Shared>, Authed(s): Authed, Params(p): Params<WakeP>) -> ApiResult<Json<Value>> {
    let mut conn = st.pool.acquire().await?;
    let mine = my_groups(&mut conn, &s.user).await?;
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_pk"))?;
    own_server(&mut conn, pk, &mine).await?;
    drop(conn);
    wake(&st, pk, Some(s.user.id)).await
}

/// `POST /api/node/stats`: temperature, CPU and memory use, GPUs (from all-smi).
pub async fn node_stats(State(st): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    let gpus: Vec<Value> = body
        .get("gpus")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(64)
        .map(|g| {
            let name: String = g.get("name").and_then(Value::as_str).unwrap_or_default().chars().filter(|c| !c.is_control()).take(80).collect();
            let integrated = g.get("integrated").is_some_and(|i| i.as_f64().is_some_and(|x| x > 0.0) || i.as_bool() == Some(true));
            json!({ "name": name, "util": num(g, "util"), "mem_used": num(g, "mem_used"), "mem_total": num(g, "mem_total"),
                "temp": num(g, "temp"), "integrated": integrated })
        })
        .collect();
    let stats = json!({
        "cpu": num(&body, "cpu"),
        "temp": num(&body, "temp"),
        "mem_used": num(&body, "mem_used"),
        "mem_total": num(&body, "mem_total"),
        "gpus": gpus.clone(),
    });
    let dedicated = gpus.iter().filter(|g| g["integrated"] != Value::Bool(true)).count() as i32;
    sqlx::query("UPDATE servers SET stats = $2, stats_at = now(), gpu_seen = GREATEST(COALESCE(gpu_seen, 0), $3) WHERE id = $1")
        .bind(srv.id)
        .bind(&stats)
        .bind(dedicated)
        .execute(&st.pool)
        .await?;
    Ok(success())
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
    /// days after deactivation until a user's home on this server is archived and removed (0 = never)
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    home_removal_days: Option<i64>,
    /// advanced: count integrated GPUs in the stats (missing = unchanged)
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    stats_igpu: Option<bool>,
    /// compute / desktop: also exports NFS shares (admins only; missing = unchanged)
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    storage: Option<bool>,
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
    home_removal_days: Option<i32>,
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

pub async fn save_server(State(st): State<Shared>, Admin(me): Admin, Params(p): Params<ServerP>) -> ApiResult<Json<Value>> {
    save(&st, &format!("admin {}", me.username), p).await
}

async fn save(st: &Shared, actor: &str, p: ServerP) -> ApiResult<Json<Value>> {
    let domainname = p.domainname.unwrap_or_default().trim().to_string();
    if !is_valid_hostname(&domainname) {
        return Err(ApiError::bad("invalid_domainname"));
    }
    let ip = parse_ip(p.ip.as_deref().unwrap_or_default()).ok_or_else(|| ApiError::bad("invalid_ip"))?;
    let server_type = p.server_type.unwrap_or_else(|| "compute".into());
    if !matches!(server_type.as_str(), "compute" | "desktop" | "storage") {
        return Err(ApiError::bad("invalid_server_type"));
    }
    // desktop servers are connected exactly like compute servers
    let compute = server_type != "storage";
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
            "SELECT site_id, nfs_ip, lab_group_id, scratch_dir, scratch_purge_days, home_removal_days FROM servers WHERE id = $1 FOR UPDATE",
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
    let home_removal = match p.home_removal_days {
        None => old.home_removal_days.unwrap_or(0),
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
        "UPDATE servers SET site_id = $2, nfs_ip = $3, lab_group_id = $4, scratch_dir = $5, scratch_purge_days = $6,
             home_removal_days = $7 WHERE id = $1",
    )
    .bind(id)
    .bind(site_id)
    .bind(nfs_ip.map(IpNet::from))
    .bind(lab)
    .bind(&scratch_dir)
    .bind(purge)
    .bind(home_removal)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE servers SET gpu_seen = NULL, alerts = alerts - 'gpu_missing' WHERE id = $1").bind(id).execute(&mut *tx).await?;
    let storage = if server_type == "storage" { Some(true) } else { p.storage };
    if let Some(storage) = storage {
        if !storage {
            // not while shares or the home directories are served from it
            let in_use: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM servers s JOIN nfs_shares n
                     ON host(n.server_ip) = host(s.ip) OR host(n.server_ip) = host(s.nfs_ip) WHERE s.id = $1 AND s.storage)
                 OR EXISTS (SELECT 1 FROM settings WHERE key = $2 AND value = $1::text)",
            )
            .bind(id)
            .bind(topology::SETTING_HOME_SERVER)
            .fetch_one(&mut *tx)
            .await?;
            if in_use {
                return Err(ApiError::bad("storage_in_use"));
            }
        }
        sqlx::query("UPDATE servers SET storage = $2 WHERE id = $1").bind(id).bind(storage).execute(&mut *tx).await?;
    }
    if let Some(igpu) = p.stats_igpu {
        sqlx::query("UPDATE servers SET stats_igpu = $2 WHERE id = $1").bind(id).bind(igpu).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM server_allowed_groups WHERE server_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO server_allowed_groups (server_id, group_id) SELECT $1, unnest($2::bigint[])")
        .bind(id)
        .bind(&gids)
        .execute(&mut *tx)
        .await?;
    if lab != old.lab_group_id {
        // audit for both the previous and the new owner lab
        let labs: Vec<i64> = [lab, old.lab_group_id].into_iter().flatten().collect();
        let lab_name: Option<String> = match lab {
            Some(l) => sqlx::query_scalar("SELECT name FROM linux_groups WHERE id = $1").bind(l).fetch_optional(&mut *tx).await?,
            None => None,
        };
        let content = match lab_name {
            Some(n) => format!("owner lab of {domainname} set to {n} by {actor} (its admins get sudo)"),
            None => format!("owner lab of {domainname} removed by {actor}"),
        };
        db::add_lab_log(&mut *tx, None, &labs, &content, None).await?;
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
    pub pk: Option<i64>,
}

pub async fn delete_server(State(st): State<Shared>, _a: Admin, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    remove(&st, pk).await
}

async fn remove(st: &Shared, pk: i64) -> ApiResult<Json<Value>> {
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
    rotate(&st, pk).await
}

async fn rotate(st: &Shared, pk: i64) -> ApiResult<Json<Value>> {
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
// group admins: the servers their groups own (`/api/lab/servers`, `/api/lab/server`)

/// Groups the user administers; a group admin is required.
async fn my_groups(conn: &mut PgConnection, user: &CurrentUser) -> ApiResult<Vec<i64>> {
    if !user.is_groupadmin {
        return Err(ApiError::forbidden());
    }
    Ok(sqlx::query_scalar("SELECT group_id FROM group_admins WHERE user_id = $1").bind(user.id).fetch_all(conn).await?)
}

/// The server exists and is owned by one of `mine`.
async fn own_server(conn: &mut PgConnection, pk: i64, mine: &[i64]) -> ApiResult<()> {
    let lab: Option<Option<i64>> =
        sqlx::query_scalar("SELECT lab_group_id FROM servers WHERE id = $1").bind(pk).fetch_optional(conn).await?;
    match lab {
        None => Err(ApiError::not_found()),
        Some(Some(l)) if mine.contains(&l) => Ok(()),
        Some(_) => Err(ApiError::forbidden()),
    }
}

pub async fn lab_servers(State(st): State<Shared>, Authed(s): Authed) -> ApiResult<Json<Vec<ServerOut>>> {
    let mine = my_groups(&mut *st.pool.acquire().await?, &s.user).await?;
    list_servers(&st, Some(&mine)).await
}

pub async fn lab_servers_stats(State(st): State<Shared>, Authed(s): Authed) -> ApiResult<Json<Value>> {
    let mine = my_groups(&mut *st.pool.acquire().await?, &s.user).await?;
    stats_of(&st, Some(&mine)).await
}

/// Add or edit a compute / desktop server owned by one of the user's groups. Login groups outside
/// the user's groups that an admin set are kept; site, NFS address and home removal stay as the
/// admins set them.
pub async fn lab_save_server(State(st): State<Shared>, Authed(s): Authed, Params(mut p): Params<ServerP>) -> ApiResult<Json<Value>> {
    p.storage = None;
    let mut conn = st.pool.acquire().await?;
    let mine = my_groups(&mut conn, &s.user).await?;
    let server_type = p.server_type.clone().unwrap_or_else(|| "compute".into());
    if server_type != "compute" && server_type != "desktop" {
        return Err(ApiError::bad("invalid_server_type"));
    }
    let Some(Some(lab)) = p.lab_group_pk else { return Err(ApiError::bad("lab_required")) };
    if !mine.contains(&lab) {
        return Err(ApiError::forbidden());
    }
    let requested = group_ids(&mut conn, &p.allowed_groups.clone().unwrap_or_default()).await?;
    if requested.iter().any(|g| !mine.contains(g)) {
        return Err(ApiError::forbidden());
    }
    let mut keep: Vec<String> = Vec::new();
    if let Some(pk) = p.pk {
        own_server(&mut conn, pk, &mine).await?;
        keep = sqlx::query_scalar(
            "SELECT g.name FROM server_allowed_groups sg JOIN linux_groups g ON g.id = sg.group_id
             WHERE sg.server_id = $1 AND NOT (g.id = ANY($2))",
        )
        .bind(pk)
        .bind(&mine)
        .fetch_all(&mut *conn)
        .await?;
    }
    let mut names = p.allowed_groups.take().unwrap_or_default();
    let lab_name: String = sqlx::query_scalar("SELECT name FROM linux_groups WHERE id = $1").bind(lab).fetch_one(&mut *conn).await?;
    if !names.contains(&lab_name) {
        names.push(lab_name);
    }
    names.extend(keep);
    drop(conn);
    p.allowed_groups = Some(names);
    p.site_pk = None;
    p.nfs_ip = None;
    p.home_removal_days = None;
    p.server_type = Some(server_type);
    save(&st, &format!("group admin {}", s.user.username), p).await
}

pub async fn lab_delete_server(State(st): State<Shared>, Authed(s): Authed, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let mut conn = st.pool.acquire().await?;
    let mine = my_groups(&mut conn, &s.user).await?;
    own_server(&mut conn, pk, &mine).await?;
    let (name, lab): (String, Option<i64>) =
        sqlx::query_as("SELECT domainname, lab_group_id FROM servers WHERE id = $1").bind(pk).fetch_one(&mut *conn).await?;
    drop(conn);
    let out = remove(&st, pk).await?;
    let labs: Vec<i64> = lab.into_iter().collect();
    db::add_lab_log(&st.pool, s.user.id, &labs, &format!("server {name} deleted by group admin {}", s.user.username), None).await?;
    Ok(out)
}

pub async fn lab_rotate_key(State(st): State<Shared>, Authed(s): Authed, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let mut conn = st.pool.acquire().await?;
    let mine = my_groups(&mut conn, &s.user).await?;
    own_server(&mut conn, pk, &mine).await?;
    drop(conn);
    rotate(&st, pk).await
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
    mount_options: String,
    export_options: String,
    allowed_groups: Vec<String>,
    allowed_servers: Vec<String>,
    /// group admins: only shares of their groups alone (servers and groups editable, paths not)
    editable: bool,
}

#[derive(FromRow)]
struct ShareRow {
    id: i64,
    name: String,
    server_ip: IpAddr,
    export_path: String,
    mount_point: String,
    mount_options: String,
    export_options: String,
    groups: Option<Vec<String>>,
    servers: Option<Vec<String>>,
    editable: bool,
}

/// Admins: every share. Group admins: the shares of their groups.
pub async fn nfsshares(State(st): State<Shared>, viewer: Viewer) -> ApiResult<Json<Vec<ShareOut>>> {
    let mine: Option<Vec<i64>> = match &viewer {
        Viewer::Admin => None,
        Viewer::User(s) => Some(my_groups(&mut *st.pool.acquire().await?, &s.user).await?),
    };
    let rows: Vec<ShareRow> = sqlx::query_as(
        "SELECT n.id, n.name, n.server_ip, n.export_path, n.mount_point, n.mount_options, n.export_options,
                ($1::bigint[] IS NULL OR NOT EXISTS (SELECT 1 FROM nfs_share_groups ng WHERE ng.share_id = n.id
                     AND NOT (ng.group_id = ANY($1)))) AS editable,
                (SELECT array_agg(g.name ORDER BY g.name) FROM nfs_share_groups ng JOIN linux_groups g ON g.id = ng.group_id WHERE ng.share_id = n.id) AS groups,
                (SELECT array_agg(s.domainname ORDER BY s.domainname) FROM nfs_share_servers ns JOIN servers s ON s.id = ns.server_id WHERE ns.share_id = n.id) AS servers
         FROM nfs_shares n
         WHERE $1::bigint[] IS NULL
            OR EXISTS (SELECT 1 FROM nfs_share_groups ng WHERE ng.share_id = n.id AND ng.group_id = ANY($1))
         ORDER BY n.id",
    )
    .bind(mine)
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
                mount_options: r.mount_options,
                export_options: r.export_options,
                allowed_groups: r.groups.unwrap_or_default(),
                allowed_servers: r.servers.unwrap_or_default(),
                editable: r.editable,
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
    /// advanced: autofs mount options ('' = the node default)
    #[serde(default, deserialize_with = "lenient::opt_string")]
    mount_options: Option<String>,
    /// advanced (admins): NFS export options ('' = the node default; missing = unchanged)
    #[serde(default, deserialize_with = "lenient::opt_string")]
    export_options: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    allowed_groups: Option<Vec<String>>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    allowed_servers: Option<Vec<String>>,
}

/// Admins create and edit any share. A group admin edits only a share of their groups alone: its
/// groups (theirs, at least one) and the servers mounting it (their own; others stay); its storage
/// address and paths stay as the admins set them.
pub async fn save_share(State(st): State<Shared>, viewer: Viewer, Params(mut p): Params<ShareP>) -> ApiResult<Json<Value>> {
    if let Viewer::User(s) = &viewer {
        let mut conn = st.pool.acquire().await?;
        let mine = my_groups(&mut conn, &s.user).await?;
        let name = p.name.clone().unwrap_or_default().trim().to_string();
        let share: Option<(i64, IpAddr, String, String, String)> =
            sqlx::query_as("SELECT id, host(server_ip)::inet, export_path, mount_point, mount_options FROM nfs_shares WHERE name = $1")
                .bind(&name)
                .fetch_optional(&mut *conn)
                .await?;
        let Some((id, ip, export_path, mount_point, mount_options)) = share else { return Err(ApiError::forbidden()) };
        let foreign: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM nfs_share_groups WHERE share_id = $1 AND NOT (group_id = ANY($2)))",
        )
        .bind(id)
        .bind(&mine)
        .fetch_one(&mut *conn)
        .await?;
        let gids = group_ids(&mut conn, &p.allowed_groups.clone().unwrap_or_default()).await?;
        if foreign || gids.is_empty() || gids.iter().any(|g| !mine.contains(g)) {
            return Err(ApiError::forbidden());
        }
        let own: Vec<String> =
            sqlx::query_scalar("SELECT domainname FROM servers WHERE lab_group_id = ANY($1)").bind(&mine).fetch_all(&mut *conn).await?;
        let mut servers = p.allowed_servers.take().unwrap_or_default();
        if servers.iter().any(|n| !own.contains(n)) {
            return Err(ApiError::forbidden());
        }
        let keep: Vec<String> = sqlx::query_scalar(
            "SELECT s.domainname FROM nfs_share_servers ns JOIN servers s ON s.id = ns.server_id
             WHERE ns.share_id = $1 AND (s.lab_group_id IS NULL OR NOT (s.lab_group_id = ANY($2)))",
        )
        .bind(id)
        .bind(&mine)
        .fetch_all(&mut *conn)
        .await?;
        servers.extend(keep);
        // no server listed means every server: not for group admins
        if servers.is_empty() {
            return Err(ApiError::bad("servers_required"));
        }
        p.allowed_servers = Some(servers);
        p.server_ip = Some(ip.to_string());
        p.export_path = Some(export_path);
        p.mount_point = Some(mount_point);
        p.mount_options = Some(mount_options);
        p.export_options = None;
    }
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
    let mount_options = p.mount_options.unwrap_or_default().trim().to_string();
    if !topology::valid_mount_options(&mount_options) {
        return Err(ApiError::bad("invalid_mount_options"));
    }
    let export_options = p.export_options.as_deref().map(|o| o.trim().to_string());
    if export_options.as_deref().is_some_and(|o| !topology::valid_export_options(o)) {
        return Err(ApiError::bad("invalid_export_options"));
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
        "INSERT INTO nfs_shares (name, server_ip, export_path, mount_point, mount_options, export_options)
         VALUES ($1, $2, $3, $4, $5, COALESCE($6, ''))
         ON CONFLICT (name) DO UPDATE SET server_ip = EXCLUDED.server_ip, export_path = EXCLUDED.export_path,
             mount_point = EXCLUDED.mount_point, mount_options = EXCLUDED.mount_options,
             export_options = COALESCE($6, nfs_shares.export_options)
         RETURNING id",
    )
    .bind(&name)
    .bind(IpNet::from(ip))
    .bind(&export_path)
    .bind(&mount_point)
    .bind(&mount_options)
    .bind(&export_options)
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
    let share = topology::home_share(&mut conn).await?;
    let mount = topology::home_mount(&mut conn).await?;
    let row: Option<(i64, String)> = match id {
        Some(id) => sqlx::query_as("SELECT id, domainname FROM servers WHERE id = $1").bind(id).fetch_optional(&mut *conn).await?,
        None => None,
    };
    let (pk, d) = row.map_or((None, None), |(p, d)| (Some(p), Some(d)));
    let options = db::get_setting(&mut *conn, topology::SETTING_HOME_MOUNT_OPTIONS).await?.unwrap_or_default();
    Ok(Json(json!({ "server_pk": pk, "domainname": d, "home_root": home_root, "share_pk": share, "home_mount": mount,
        "home_mount_options": options })))
}

#[derive(Deserialize)]
pub struct HomeP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    server_pk: Option<i64>,
    /// export root of the homes on the storage server (default `/dari-home`)
    #[serde(default, deserialize_with = "lenient::opt_string")]
    home_root: Option<String>,
    /// NFS share holding the homes (missing = unchanged, null = none: server and root above)
    #[serde(default, deserialize_with = "lenient::nullable_i64")]
    share_pk: Option<Option<i64>>,
    /// where nodes mount the homes (missing = unchanged)
    #[serde(default, deserialize_with = "lenient::opt_string")]
    home_mount: Option<String>,
    /// advanced: autofs options of the home mount (missing = unchanged, '' = the node default)
    #[serde(default)]
    home_mount_options: Option<String>,
}

pub async fn set_home_server(State(st): State<Shared>, _a: Superuser, Params(p): Params<HomeP>) -> ApiResult<Json<Value>> {
    let mut tx = st.pool.begin().await?;
    if let Some(o) = p.home_mount_options.as_deref().map(str::trim) {
        if !topology::valid_mount_options(o) {
            return Err(ApiError::bad("invalid_mount_options"));
        }
        db::set_setting(&mut *tx, topology::SETTING_HOME_MOUNT_OPTIONS, o).await?;
    }
    let mut mount_changed = false;
    if let Some(m) = p.home_mount.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        let m = topology::clean_root(m);
        if !topology::valid_home_mount(&m) {
            return Err(ApiError::bad("invalid_mount_point"));
        }
        // not inside or around another share's mount point (the home share itself is mounted as
        // the homes, so its own mount point does not count)
        let home = match p.share_pk {
            Some(s) => s,
            None => topology::home_share(&mut tx).await?,
        };
        let clash: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM nfs_shares WHERE id IS DISTINCT FROM $2
               AND (mount_point = $1 OR mount_point LIKE $1 || '/%' OR $1 LIKE mount_point || '/%'))",
        )
        .bind(&m)
        .bind(home)
        .fetch_one(&mut *tx)
        .await?;
        if clash {
            return Err(ApiError::conflict("mount_point_in_use"));
        }
        mount_changed = topology::home_mount(&mut tx).await? != m;
        db::set_setting(&mut *tx, topology::SETTING_HOME_MOUNT, &m).await?;
    }
    match p.share_pk {
        None => {}
        Some(None) => {
            sqlx::query("DELETE FROM settings WHERE key = $1").bind(topology::SETTING_HOME_SHARE).execute(&mut *tx).await?;
        }
        Some(Some(share)) => {
            // the share's address must be a storage server's
            let ok: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM nfs_shares n JOIN servers s ON s.storage
                   AND (host(s.ip) = host(n.server_ip) OR host(s.nfs_ip) = host(n.server_ip)) WHERE n.id = $1)",
            )
            .bind(share)
            .fetch_one(&mut *tx)
            .await?;
            if !ok {
                return Err(ApiError::status(axum::http::StatusCode::NOT_FOUND, "storage_server_not_found"));
            }
            db::set_setting(&mut *tx, topology::SETTING_HOME_SHARE, &share.to_string()).await?;
            tx.commit().await?;
            return finish_home(&st, mount_changed).await;
        }
    }
    if p.share_pk.is_some() || p.server_pk.is_some() || p.home_root.is_some() {
        legacy_home(&mut tx, &p).await?;
    }
    tx.commit().await?;
    finish_home(&st, mount_changed).await
}

/// After a change: nodes and storage pick it up at their next sync; a new mount directory changes
/// every user's LDAP home directory.
async fn finish_home(st: &Shared, mount_changed: bool) -> ApiResult<Json<Value>> {
    {
        let mut tx = st.pool.begin().await?;
        jobs::policy_sync(&mut *tx).await?;
        tx.commit().await?;
    }
    if mount_changed {
        let st = st.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::ldapsync::resync(&st.pool, &st.ldap).await {
                tracing::warn!("LDAP resync after the home mount change failed: {e:#}");
            }
        });
    }
    Ok(success())
}

/// Home server and export root set directly (no share).
async fn legacy_home(tx: &mut PgConnection, p: &HomeP) -> ApiResult<()> {
    if let Some(root) = p.home_root.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        let root = topology::clean_root(root);
        if !is_valid_abs_path(&root) {
            return Err(ApiError::bad("invalid_path"));
        }
        db::set_setting(&mut *tx, topology::SETTING_HOME_ROOT, &root).await?;
    }
    if p.server_pk.is_none() && p.share_pk.is_none() {
        return Ok(());
    }
    match p.server_pk {
        None => {
            sqlx::query("DELETE FROM settings WHERE key = $1").bind(topology::SETTING_HOME_SERVER).execute(&mut *tx).await?;
        }
        Some(pk) => {
            let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1 AND storage)")
                .bind(pk)
                .fetch_one(&mut *tx)
                .await?;
            if !ok {
                return Err(ApiError::status(axum::http::StatusCode::NOT_FOUND, "storage_server_not_found"));
            }
            db::set_setting(&mut *tx, topology::SETTING_HOME_SERVER, &pk.to_string()).await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// node API (Authorization: Bearer <api key>)

pub fn bearer(headers: &HeaderMap) -> Option<String> {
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
    let srv = sqlx::query_as::<_, Srv>(sqlx::AssertSqlSafe(sql))
        .bind(crypto::token_hash(&token))
        .fetch_optional(&st.pool)
        .await?
        .ok_or_else(|| ApiError::status(axum::http::StatusCode::FORBIDDEN, "invalid_api_key"))?;
    sqlx::query("UPDATE servers SET last_seen = now() WHERE id = $1 AND (last_seen IS NULL OR last_seen < now() - interval '20 seconds')")
        .bind(srv.id)
        .execute(&st.pool)
        .await?;
    Ok(srv)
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
                "mount_options": share.mount_options,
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
    let sites = super::sites::load_sites(&mut conn).await?;
    let site: Value = match srv.site_id.and_then(|id| sites.iter().find(|s| s.id == id)) {
        Some(s) => json!({ "name": s.name, "nfs_ip": srv.nfs().map(|a| a.to_string()) }),
        None => Value::Null,
    };
    let owner = owner_lab(&mut conn, &srv).await?;
    // storage role: every user is visible, so logins are limited to the access groups (none = no
    // DARI user); other nodes only see the users they may log in with
    let login_users: Option<Vec<String>> = if srv.is_storage() {
        let gids: Vec<i64> = group_ids.clone();
        Some(
            sqlx::query_scalar(
                "SELECT DISTINCT l.username FROM linux_accounts l JOIN users u ON u.id = l.user_id
                 WHERE u.is_active AND (l.group_id = ANY($1)
                     OR l.username IN (SELECT username FROM linux_group_members WHERE group_id = ANY($1)))
                 ORDER BY 1",
            )
            .bind(&gids)
            .fetch_all(&mut *conn)
            .await?,
        )
    } else {
        None
    };
    let ca = tokio::fs::read_to_string(&st.cfg.ldap_ca_file).await.unwrap_or_else(|e| {
        tracing::warn!("cannot read LDAP CA file {}: {e}", st.cfg.ldap_ca_file.display());
        String::new()
    });
    let view = super::sites::node_site_view(&sites, &srv, &st.cfg.ldap_public_uri, &ca);
    let mut out = json!({
        "nfs_shares": nfs,
        "allowed_users": allowed_users,
        "allowed_groups": allowed_groups,
        "ldap_base_dn": st.cfg.ldap_base_dn,
        "home_server_address": home_server_address,
        "home_server_ip": home_server_address,
        "home_server_same_site": home_server_same_site,
        "home_root": topo.home_root,
        "home_mount": topo.home_mount,
        "home_mount_options": db::get_setting(&mut *conn, topology::SETTING_HOME_MOUNT_OPTIONS).await?.unwrap_or_default(),
        "ldap_bind_dn": st.ldap.node_dn(srv.id),
        // central, kept for one release; nodes use ldap_uris (site replica first, then central)
        "ldap_uri": st.cfg.ldap_public_uri,
        "ldap_uris": view.ldap_uris,
        // central CA first, then the site replica's CA
        "ldap_ca_pem": view.ldap_ca_pem,
        // other sites' networks via the own satellite (applied by node-sync, proto 222)
        "routes": view.routes,
        "site": site,
        "server_type": srv.server_type,
        "compute": srv.is_compute(),
        "storage": srv.is_storage(),
        "login_users": login_users,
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
pub struct ClientCertP {
    #[serde(default)]
    public_key: String,
}

/// `POST /api/node/client-cert`: a short-lived LDAPS client certificate (CN=node-<id>) for the
/// ML-DSA-65 public key (SubjectPublicKeyInfo, base64) of a key pair the node generated itself.
pub async fn node_client_cert(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<ClientCertP>) -> ApiResult<Json<Value>> {
    use base64::Engine;
    let srv = node_auth(&st, &headers).await?;
    let spki = base64::engine::general_purpose::STANDARD
        .decode(p.public_key.trim())
        .map_err(|_| ApiError::bad("invalid_public_key"))?;
    if crate::nodeca::ml_dsa_65_public_key(&spki).is_none() {
        return Err(ApiError::bad("invalid_public_key"));
    }
    let ca = crate::nodeca::load_or_create(&st.pool).await.map_err(ApiError::internal)?;
    let (cert, not_after) = crate::nodeca::issue(&ca, srv.id, &spki).map_err(ApiError::internal)?;
    sqlx::query("UPDATE servers SET client_cert_expires = $2 WHERE id = $1").bind(srv.id).bind(not_after).execute(&st.pool).await?;
    tracing::info!("issued an LDAP client certificate for node {} ({}), valid until {not_after}", srv.id, srv.domainname);
    Ok(Json(json!({
        "certificate": crate::nodeca::pem("CERTIFICATE", &cert),
        "ca": crate::nodeca::pem("CERTIFICATE", &ca.cert_der),
        "not_after": not_after.timestamp(),
        "renew_days": crate::nodeca::RENEW_DAYS,
    })))
}

#[derive(Deserialize)]
pub struct LoginEvent {
    #[serde(default)]
    user: String,
    #[serde(default)]
    service: String,
    #[serde(default)]
    rhost: String,
    #[serde(default)]
    tty: String,
    #[serde(default)]
    at: Option<i64>,
}

#[derive(Deserialize)]
pub struct LoginsP {
    #[serde(default)]
    events: Vec<LoginEvent>,
}

fn login_field_ok(s: &str, max: usize) -> bool {
    s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-:/@".contains(&b))
}

/// `POST /api/node/logins`: session openings (PAM: ssh with password or key, console, desktop)
/// recorded by the node, logged as service "Linux".
pub async fn node_logins(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<LoginsP>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    if p.events.len() > 200 {
        return Err(ApiError::bad("too_many_entries"));
    }
    let now = chrono::Utc::now();
    let mut tx = st.pool.begin().await?;
    let mut stored = 0usize;
    for e in &p.events {
        let user_ok = !e.user.is_empty() && login_field_ok(&e.user, 64) && !e.user.contains(['/', ':', '@']);
        if !user_ok || !login_field_ok(&e.service, 32) || !login_field_ok(&e.rhost, 253) || !login_field_ok(&e.tty, 32) {
            continue;
        }
        let at = e
            .at
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
            .filter(|t| *t <= now + chrono::Duration::minutes(5) && *t >= now - chrono::Duration::days(7))
            .unwrap_or(now);
        let ip: Option<IpAddr> = e.rhost.parse().ok();
        let mut content = format!("Logged in to {}", srv.domainname);
        if !e.service.is_empty() {
            content.push_str(&format!(" via {}", e.service));
        }
        if !e.rhost.is_empty() {
            content.push_str(&format!(" from {}", e.rhost));
        } else if !e.tty.is_empty() {
            content.push_str(&format!(" on {}", e.tty));
        }
        content.push('.');
        sqlx::query(
            "INSERT INTO logs (user_id, service, content, actor, ip, failure, created_at, server_id)
             VALUES ((SELECT user_id FROM linux_accounts WHERE username = $1 LIMIT 1), 'Linux', $2, $1, $3, false, $4, $5)",
        )
        .bind(&e.user)
        .bind(&content)
        .bind(ip)
        .bind(at)
        .bind(srv.id)
        .execute(&mut *tx)
        .await?;
        stored += 1;
    }
    tx.commit().await?;
    Ok(Json(json!({ "stored": stored })))
}

/// `POST /api/node/wireguard`: node-level WireGuard was replaced by the site satellites (Phase 4).
/// Kept for one release so old node packages get a clear answer (they then drop their interface).
pub async fn node_wireguard(State(st): State<Shared>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    tracing::info!("node {} ({}) still calls /api/node/wireguard: update its dari package", srv.id, srv.domainname);
    Err(ApiError::status(axum::http::StatusCode::GONE, "gone"))
}


/// `POST /api/node/mounts` (compute node): the NFS mounts it has itself (fstab, own autofs maps).
pub async fn node_mounts(State(st): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    let clean = |v: &Value, k: &str, max: usize| -> String {
        v.get(k).and_then(Value::as_str).unwrap_or_default().chars().filter(|c| !c.is_control()).take(max).collect()
    };
    let mut out = Vec::new();
    for (kind, list) in [("fstab", body.get("fstab")), ("autofs", body.get("autofs"))] {
        for e in list.and_then(Value::as_array).into_iter().flatten().take(200) {
            out.push(json!({
                "kind": kind,
                "source": clean(e, "source", 512),
                "mount_point": clean(e, "mount_point", 255),
                "fstype": clean(e, "fstype", 16),
                "options": clean(e, "options", 512),
                "map": clean(e, "map", 255),
            }));
        }
    }
    sqlx::query("UPDATE servers SET mount_report = $2, mount_report_at = now() WHERE id = $1")
        .bind(srv.id)
        .bind(Value::Array(out))
        .execute(&st.pool)
        .await?;
    Ok(success())
}

/// `GET /api/mount-reports`: the nodes' own NFS mounts, with the storage server of the source
/// address and whether a DARI share already has the mount point.
pub async fn mount_reports(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, String, Option<Value>, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "SELECT id, domainname, mount_report, mount_report_at FROM servers WHERE mount_report IS NOT NULL ORDER BY domainname",
    )
    .fetch_all(&st.pool)
    .await?;
    let storages: Vec<(i64, String, IpNet, Option<IpNet>)> =
        sqlx::query_as("SELECT id, domainname, ip, nfs_ip FROM servers WHERE storage").fetch_all(&st.pool).await?;
    let shares: Vec<(String, String)> = sqlx::query_as("SELECT mount_point, name FROM nfs_shares").fetch_all(&st.pool).await?;
    let mut out = Vec::new();
    for (id, name, report, at) in rows {
        for mut e in report.and_then(|r| r.as_array().cloned()).unwrap_or_default() {
            let source = e["source"].as_str().unwrap_or_default().to_string();
            let (host, path) = source.rsplit_once(':').map_or((String::new(), String::new()), |(h, p)| (h.trim_matches(['[', ']']).to_string(), p.to_string()));
            let storage = host.parse::<IpAddr>().ok().and_then(|a| {
                storages.iter().find(|(_, _, ip, nfs)| ip.addr() == a || nfs.is_some_and(|n| n.addr() == a))
            });
            let mp = e["mount_point"].as_str().unwrap_or_default().to_string();
            e["server_pk"] = json!(id);
            e["server"] = json!(name);
            e["reported_at"] = json!(at);
            e["host"] = json!(host);
            e["export_path"] = json!(path);
            e["storage_pk"] = json!(storage.map(|s| s.0));
            e["storage"] = json!(storage.map(|s| s.1.clone()));
            e["share"] = json!(shares.iter().find(|(m, _)| *m == mp).map(|(_, n)| n.clone()));
            out.push(e);
        }
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
pub struct CandidatesP {
    #[serde(default)]
    paths: Vec<String>,
}

/// `POST /api/storage/export-candidates` (storage node): the directories it could export.
pub async fn storage_export_candidates(
    State(st): State<Shared>,
    headers: HeaderMap,
    Json(p): Json<CandidatesP>,
) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    if !srv.is_storage() {
        return Err(ApiError::status(axum::http::StatusCode::FORBIDDEN, "invalid_api_key"));
    }
    let paths: Vec<String> = p
        .paths
        .iter()
        .map(|x| topology::clean_root(x.trim()))
        .filter(|x| x.len() <= 255 && is_valid_abs_path(x) && x != "/")
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(500)
        .collect();
    sqlx::query("UPDATE servers SET export_candidates = $2 WHERE id = $1").bind(srv.id).bind(&paths).execute(&st.pool).await?;
    Ok(success())
}

#[derive(Deserialize)]
pub struct ExportsQ {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
}

/// `GET /api/storage-exports?pk=`: export paths offered for a storage server (reported ones and
/// those of its shares).
pub async fn storage_exports(State(st): State<Shared>, _a: Admin, Params(q): Params<ExportsQ>) -> ApiResult<Json<Value>> {
    let pk = q.pk.ok_or_else(|| ApiError::bad("pk_required"))?;
    let row: Option<(Vec<String>,)> =
        sqlx::query_as("SELECT export_candidates FROM servers WHERE id = $1 AND storage").bind(pk).fetch_optional(&st.pool).await?;
    let Some((mut paths,)) = row else {
        return Err(ApiError::status(axum::http::StatusCode::NOT_FOUND, "storage_server_not_found"));
    };
    let used: Vec<String> = sqlx::query_scalar(
        "SELECT n.export_path FROM nfs_shares n JOIN servers s ON s.id = $1
          AND (host(s.ip) = host(n.server_ip) OR host(s.nfs_ip) = host(n.server_ip))",
    )
    .bind(pk)
    .fetch_all(&st.pool)
    .await?;
    paths.extend(used.iter().cloned());
    let paths: BTreeSet<String> = paths.into_iter().collect();
    Ok(Json(json!({ "paths": paths, "used": used })))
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
        .share_exports_with_options(&srv)
        .into_iter()
        .filter(|(path, _, _)| seen.insert(path.clone()))
        .map(|(path, clients, options)| {
            let ips: Vec<&str> = clients.iter().map(|c| c.address.as_str()).collect();
            json!({ "path": path, "clients": clients, "allowed_ips": ips, "options": options })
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
    use axum::http::HeaderValue;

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
}

// ---- VPN hosts: reachable through the VPN, not DARI servers (nothing installed on them) ----

#[derive(Serialize)]
pub struct VpnHostOut {
    /// "server" (a DARI server: its access groups, managed on the server page) or "manual"
    kind: &'static str,
    pk: i64,
    name: String,
    ip: String,
    lab_group_pk: Option<i64>,
    lab_group: Option<String>,
    allowed_groups: Vec<String>,
}

/// Everything reachable through the VPN: the DARI servers (their access groups) and the manual
/// hosts. Admins: all. Group admins: the servers and hosts of their groups.
pub async fn vpn_hosts(State(st): State<Shared>, viewer: Viewer) -> ApiResult<Json<Vec<VpnHostOut>>> {
    let mine: Option<Vec<i64>> = match &viewer {
        Viewer::Admin => None,
        Viewer::User(s) => Some(my_groups(&mut *st.pool.acquire().await?, &s.user).await?),
    };
    type Row = (i64, String, String, Option<i64>, Option<String>, Option<Vec<String>>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT h.id, h.name, host(h.ip), h.lab_group_id, g.name,
                (SELECT array_agg(ag.name ORDER BY ag.name) FROM vpn_host_groups vg JOIN linux_groups ag ON ag.id = vg.group_id
                 WHERE vg.host_id = h.id)
         FROM vpn_hosts h LEFT JOIN linux_groups g ON g.id = h.lab_group_id
         WHERE $1::bigint[] IS NULL OR h.lab_group_id = ANY($1)
         ORDER BY h.name",
    )
    .bind(&mine)
    .fetch_all(&st.pool)
    .await?;
    let servers: Vec<Row> = sqlx::query_as(
        "SELECT s.id, s.domainname, host(s.ip), s.lab_group_id, g.name,
                (SELECT array_agg(ag.name ORDER BY ag.name) FROM server_allowed_groups sg JOIN linux_groups ag ON ag.id = sg.group_id
                 WHERE sg.server_id = s.id)
         FROM servers s LEFT JOIN linux_groups g ON g.id = s.lab_group_id
         WHERE $1::bigint[] IS NULL OR s.lab_group_id = ANY($1)
            OR EXISTS (SELECT 1 FROM server_allowed_groups sg WHERE sg.server_id = s.id AND sg.group_id = ANY($1))
         ORDER BY s.domainname",
    )
    .bind(&mine)
    .fetch_all(&st.pool)
    .await?;
    let kinds = servers.into_iter().map(|r| ("server", r)).chain(rows.into_iter().map(|r| ("manual", r)));
    Ok(Json(
        kinds
            .map(|(kind, (pk, name, ip, lab_group_pk, lab_group, groups))| VpnHostOut {
                kind,
                pk,
                name,
                ip,
                lab_group_pk,
                lab_group,
                allowed_groups: groups.unwrap_or_default(),
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
pub struct VpnHostP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    ip: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    lab_group_pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    allowed_groups: Option<Vec<String>>,
}

/// The owner group of VPN host `pk` when a group admin may manage it (one of their groups).
async fn own_vpn_host(conn: &mut PgConnection, pk: i64, mine: &[i64]) -> ApiResult<()> {
    let owner: Option<Option<i64>> =
        sqlx::query_scalar("SELECT lab_group_id FROM vpn_hosts WHERE id = $1").bind(pk).fetch_optional(&mut *conn).await?;
    match owner {
        None => Err(ApiError::not_found()),
        Some(Some(g)) if mine.contains(&g) => Ok(()),
        Some(_) => Err(ApiError::forbidden()),
    }
}

/// Admins add and edit any VPN host. Group admins: hosts owned by one of their groups, with their
/// own groups only.
pub async fn save_vpn_host(State(st): State<Shared>, viewer: Viewer, Params(p): Params<VpnHostP>) -> ApiResult<Json<Value>> {
    let name = p.name.unwrap_or_default().trim().to_string();
    if !is_valid_hostname(&name) {
        return Err(ApiError::bad("invalid_name"));
    }
    let ip = parse_ip(p.ip.as_deref().unwrap_or_default()).ok_or_else(|| ApiError::bad("invalid_ip"))?;
    let mut tx = st.pool.begin().await?;
    let gids = group_ids(&mut tx, &p.allowed_groups.unwrap_or_default()).await?;
    if let Some(g) = p.lab_group_pk {
        let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM linux_groups WHERE id = $1)").bind(g).fetch_one(&mut *tx).await?;
        if !ok {
            return Err(ApiError::bad("unknown_group"));
        }
    }
    if let Viewer::User(s) = &viewer {
        let mine = my_groups(&mut tx, &s.user).await?;
        if !p.lab_group_pk.is_some_and(|g| mine.contains(&g)) || gids.iter().any(|g| !mine.contains(g)) {
            return Err(ApiError::forbidden());
        }
        if let Some(pk) = p.pk {
            own_vpn_host(&mut tx, pk, &mine).await?;
        }
    }
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM vpn_hosts WHERE (name = $1 OR ip = $2) AND id IS DISTINCT FROM $3)
             OR EXISTS (SELECT 1 FROM servers WHERE host(ip) = host($2))",
    )
    .bind(&name)
    .bind(IpNet::from(ip))
    .bind(p.pk)
    .fetch_one(&mut *tx)
    .await?;
    if taken {
        return Err(ApiError::bad("vpn_host_in_use"));
    }
    let id: i64 = match p.pk {
        Some(pk) => sqlx::query_scalar("UPDATE vpn_hosts SET name = $2, ip = $3, lab_group_id = $4 WHERE id = $1 RETURNING id")
            .bind(pk)
            .bind(&name)
            .bind(IpNet::from(ip))
            .bind(p.lab_group_pk)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(ApiError::not_found)?,
        None => sqlx::query_scalar("INSERT INTO vpn_hosts (name, ip, lab_group_id) VALUES ($1, $2, $3) RETURNING id")
            .bind(&name)
            .bind(IpNet::from(ip))
            .bind(p.lab_group_pk)
            .fetch_one(&mut *tx)
            .await?,
    };
    sqlx::query("DELETE FROM vpn_host_groups WHERE host_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO vpn_host_groups (host_id, group_id) SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING")
        .bind(id)
        .bind(&gids)
        .execute(&mut *tx)
        .await?;
    jobs::policy_sync(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "pk": id })))
}

pub async fn delete_vpn_host(State(st): State<Shared>, viewer: Viewer, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let mut tx = st.pool.begin().await?;
    if let Viewer::User(s) = &viewer {
        let mine = my_groups(&mut tx, &s.user).await?;
        own_vpn_host(&mut tx, pk, &mine).await?;
    }
    let n = sqlx::query("DELETE FROM vpn_hosts WHERE id = $1").bind(pk).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    jobs::policy_sync(&mut *tx).await?;
    tx.commit().await?;
    Ok(success())
}
