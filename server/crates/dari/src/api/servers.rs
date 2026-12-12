//! Servers, NFS shares, dari-home server, and the node API (bearer API key).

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
use crate::validate::{is_valid_abs_path, is_valid_hostname, is_valid_share_name, is_valid_wg_key, parse_ip};
use crate::web::params::{Params, lenient};
use crate::web::session::{Admin, Authed};

const AAD_PSK: &[u8] = b"dari:wg_psk";

#[derive(FromRow, Clone)]
struct ServerRow {
    id: i64,
    domainname: String,
    ip: IpAddr,
    server_type: String,
    wg_public_key: Option<String>,
    wg_address: Option<IpAddr>,
}

const SERVER_COLS: &str = "id, domainname, ip, server_type, wg_public_key, wg_address";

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
    wg_address: Option<String>,
    ldap_bind_set: bool,
}

#[derive(FromRow)]
struct AdminServerRow {
    id: i64,
    domainname: String,
    ip: IpAddr,
    port: Option<i32>,
    visible: bool,
    server_type: String,
    wg_address: Option<IpAddr>,
    ldap_bind_set: bool,
}

pub async fn servers(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<ServerOut>>> {
    let mut conn = st.pool.acquire().await?;
    let groups = group_names_by_server(&mut conn).await?;
    let rows: Vec<AdminServerRow> = sqlx::query_as(
        "SELECT id, domainname, ip, port, visible, server_type, wg_address, ldap_bind_set FROM servers ORDER BY id",
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| ServerOut {
                pk: r.id,
                domainname: r.domainname,
                ip: r.ip.to_string(),
                port: r.port,
                visible: r.visible,
                allowed_groups: groups.get(&r.id).cloned().unwrap_or_default(),
                has_api_key: true,
                server_type: r.server_type,
                wg_address: r.wg_address.map(|w| w.to_string()),
                ldap_bind_set: r.ldap_bind_set,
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

pub async fn save_server(State(st): State<Shared>, _a: Admin, Params(p): Params<ServerP>) -> ApiResult<Json<Value>> {
    let domainname = p.domainname.unwrap_or_default().trim().to_string();
    if !is_valid_hostname(&domainname) {
        return Err(ApiError::bad("invalid_domainname"));
    }
    let ip = parse_ip(p.ip.as_deref().unwrap_or_default()).ok_or_else(|| ApiError::bad("invalid_ip"))?;
    let server_type = p.server_type.unwrap_or_else(|| "compute".into());
    if server_type != "compute" && server_type != "storage" {
        return Err(ApiError::bad("invalid_server_type"));
    }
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
    let mut api_key = None;
    let id = match p.pk {
        Some(pk) => {
            let n = sqlx::query(
                "UPDATE servers SET domainname = $2, ip = $3, port = $4, server_type = $5, visible = COALESCE($6, visible) WHERE id = $1",
            )
            .bind(pk)
            .bind(&domainname)
            .bind(IpNet::from(ip))
            .bind(port)
            .bind(&server_type)
            .bind(p.visible)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n == 0 {
                return Err(ApiError::not_found());
            }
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
    sqlx::query("DELETE FROM server_allowed_groups WHERE server_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO server_allowed_groups (server_id, group_id) SELECT $1, unnest($2::bigint[])")
        .bind(id)
        .bind(&gids)
        .execute(&mut *tx)
        .await?;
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
    if db::get_setting(&mut *tx, "dari_home_server").await?.as_deref() == Some(pk.to_string().as_str()) {
        sqlx::query("DELETE FROM settings WHERE key = 'dari_home_server'").execute(&mut *tx).await?;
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

async fn home_server_id(conn: &mut PgConnection) -> sqlx::Result<Option<i64>> {
    Ok(db::get_setting(conn, "dari_home_server").await?.and_then(|v| v.trim().parse().ok()))
}

pub async fn get_home_server(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Value>> {
    let mut conn = st.pool.acquire().await?;
    let row: Option<(i64, String)> = match home_server_id(&mut conn).await? {
        Some(id) => sqlx::query_as("SELECT id, domainname FROM servers WHERE id = $1").bind(id).fetch_optional(&mut *conn).await?,
        None => None,
    };
    Ok(Json(match row {
        Some((pk, d)) => json!({ "server_pk": pk, "domainname": d }),
        None => json!({ "server_pk": null, "domainname": null }),
    }))
}

#[derive(Deserialize)]
pub struct HomeP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    server_pk: Option<i64>,
}

pub async fn set_home_server(State(st): State<Shared>, _a: Admin, Params(p): Params<HomeP>) -> ApiResult<Json<Value>> {
    match p.server_pk {
        None => {
            sqlx::query("DELETE FROM settings WHERE key = 'dari_home_server'").execute(&st.pool).await?;
        }
        Some(pk) => {
            let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1 AND server_type = 'storage')")
                .bind(pk)
                .fetch_one(&st.pool)
                .await?;
            if !ok {
                return Err(ApiError::status(axum::http::StatusCode::NOT_FOUND, "storage_server_not_found"));
            }
            db::set_setting(&st.pool, "dari_home_server", &pk.to_string()).await?;
        }
    }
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

async fn node_auth(st: &Shared, headers: &HeaderMap) -> ApiResult<ServerRow> {
    let token = bearer(headers).ok_or_else(|| ApiError::status(axum::http::StatusCode::FORBIDDEN, "invalid_api_key"))?;
    let sql = format!("SELECT {SERVER_COLS} FROM servers WHERE api_key_hash = $1");
    sqlx::query_as::<_, ServerRow>(sqlx::AssertSqlSafe(sql))
        .bind(crypto::token_hash(&token))
        .fetch_optional(&st.pool)
        .await?
        .ok_or_else(|| ApiError::status(axum::http::StatusCode::FORBIDDEN, "invalid_api_key"))
}

async fn all_servers(conn: &mut PgConnection) -> sqlx::Result<Vec<ServerRow>> {
    let sql = format!("SELECT {SERVER_COLS} FROM servers ORDER BY id");
    sqlx::query_as::<_, ServerRow>(sqlx::AssertSqlSafe(sql)).fetch_all(conn).await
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

    // overlay address of each storage server, by physical IP
    let servers = all_servers(&mut conn).await?;
    let overlay_by_ip: HashMap<IpAddr, IpAddr> =
        servers.iter().filter_map(|s| s.wg_address.map(|w| (s.ip, w))).collect();

    let shares: Vec<(i64, IpNet, String, String)> = sqlx::query_as(
        "SELECT n.id, n.server_ip, n.export_path, n.mount_point FROM nfs_shares n
         WHERE (NOT $1 OR NOT EXISTS (SELECT 1 FROM nfs_share_groups ng WHERE ng.share_id = n.id)
                OR EXISTS (SELECT 1 FROM nfs_share_groups ng WHERE ng.share_id = n.id AND ng.group_id = ANY($2)))
           AND (NOT EXISTS (SELECT 1 FROM nfs_share_servers ns WHERE ns.share_id = n.id)
                OR EXISTS (SELECT 1 FROM nfs_share_servers ns WHERE ns.share_id = n.id AND ns.server_id = $3))
         ORDER BY n.id",
    )
    .bind(restricted)
    .bind(&group_ids)
    .bind(srv.id)
    .fetch_all(&mut *conn)
    .await?;
    let mut nfs = Vec::new();
    for (id, ip, export_path, mount_point) in shares {
        if !is_valid_abs_path(&export_path) || !is_valid_abs_path(&mount_point) {
            tracing::warn!("node config: skipping NFS share {id} with invalid path");
            continue;
        }
        match overlay_by_ip.get(&ip.addr()) {
            Some(overlay) => nfs.push(json!({ "server_ip": overlay.to_string(), "export_path": export_path, "mount_point": mount_point })),
            None => tracing::info!("node config: NFS share {id}: storage server has no WireGuard address yet"),
        }
    }

    let home_server_ip = match home_server_id(&mut conn).await? {
        Some(hid) => servers.iter().find(|s| s.id == hid).and_then(|s| s.wg_address).map(|a| a.to_string()).unwrap_or_default(),
        None => String::new(),
    };
    let ca = tokio::fs::read_to_string(&st.cfg.ldap_ca_file).await.unwrap_or_else(|e| {
        tracing::warn!("cannot read LDAP CA file {}: {e}", st.cfg.ldap_ca_file.display());
        String::new()
    });
    Ok(Json(json!({
        "nfs_shares": nfs,
        "allowed_users": allowed_users,
        "allowed_groups": allowed_groups,
        "ldap_base_dn": st.cfg.ldap_base_dn,
        "home_server_ip": home_server_ip,
        "ldap_bind_dn": st.ldap.node_dn(srv.id),
        "ldap_uri": st.cfg.ldap_public_uri,
        "ldap_ca_pem": ca,
    })))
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
    let servers = all_servers(&mut tx).await?;
    let mut peers = Vec::new();
    for peer in servers.iter().filter(|s| s.id != srv.id) {
        // compute nodes talk to storage nodes; storage nodes to everyone
        if srv.server_type == "compute" && peer.server_type != "storage" {
            continue;
        }
        let (Some(pk), Some(paddr)) = (&peer.wg_public_key, peer.wg_address) else { continue };
        if !is_valid_wg_key(pk) {
            continue;
        }
        let psk = pair_psk(&st, &mut tx, srv.id, peer.id).await?;
        peers.push(json!({
            "public_key": pk,
            "preshared_key": psk,
            "endpoint": host_port(peer.ip, st.cfg.wg_port),
            "allowed_ips": [format!("{paddr}/32")],
            "domainname": peer.domainname,
        }));
    }
    tx.commit().await?;
    Ok(Json(json!({
        "address": format!("{addr}/{}", subnet.prefix_len()),
        "listen_port": st.cfg.wg_port,
        "peers": peers,
    })))
}

pub async fn storage_config(State(st): State<Shared>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    if srv.server_type != "storage" {
        return Err(ApiError::status(axum::http::StatusCode::FORBIDDEN, "invalid_api_key"));
    }
    let mut conn = st.pool.acquire().await?;
    let servers = all_servers(&mut conn).await?;
    let compute_overlay: BTreeSet<String> = servers
        .iter()
        .filter(|s| s.server_type == "compute")
        .filter_map(|s| s.wg_address.map(|a| a.to_string()))
        .collect();
    let overlay_by_id: HashMap<i64, IpAddr> = servers.iter().filter_map(|s| s.wg_address.map(|a| (s.id, a))).collect();

    let shares: Vec<(i64, String, Option<Vec<i64>>)> = sqlx::query_as(
        "SELECT n.id, n.export_path, (SELECT array_agg(server_id) FROM nfs_share_servers ns WHERE ns.share_id = n.id)
         FROM nfs_shares n WHERE n.server_ip = $1 ORDER BY n.id",
    )
    .bind(IpNet::from(srv.ip))
    .fetch_all(&mut *conn)
    .await?;
    let mut exports = Vec::new();
    for (id, path, allowed) in shares {
        if !is_valid_abs_path(&path) {
            tracing::warn!("storage config: skipping share {id} with invalid export path");
            continue;
        }
        let ips: BTreeSet<String> = match allowed {
            Some(ids) if !ids.is_empty() => ids.iter().filter_map(|i| overlay_by_id.get(i)).map(|a| a.to_string()).collect(),
            _ => compute_overlay.clone(),
        };
        exports.push(json!({ "path": path, "allowed_ips": ips }));
    }
    let dari_home = home_server_id(&mut conn).await? == Some(srv.id);
    let dari_home_ips: Vec<String> = if dari_home { compute_overlay.into_iter().collect() } else { vec![] };
    Ok(Json(json!({ "exports": exports, "dari_home": dari_home, "dari_home_ips": dari_home_ips })))
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
