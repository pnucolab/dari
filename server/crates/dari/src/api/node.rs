//! Node API of Phase 3 (bearer API key): node ops queue (§6), nfssudo (§5), owner-lab sudo audit (§7).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};
use tokio::sync::broadcast::error::RecvError;

use super::servers::node_auth;
use crate::crypto;
use crate::db;
use crate::error::{ApiError, ApiResult, success};
use crate::nodeops;
use crate::state::Shared;
use crate::topology::{MapErr, Srv, Topology};
use crate::validate::{is_valid_groupname, is_valid_username, single_line};
use crate::web::params::{Params, lenient};
use crate::web::ratelimit::Limits;

const GRANT_SECS: i64 = 300;
const MAX_PATHS: usize = 256;

// ---------------------------------------------------------------------------------------------
// node ops queue

#[derive(Deserialize)]
pub struct NextP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    wait: Option<i64>,
}

/// `GET /api/node/ops/next?wait=25` → `204` after `wait` seconds without work, or `{id, kind, payload}`.
pub async fn ops_next(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<NextP>) -> ApiResult<Response> {
    let srv = node_auth(&st, &headers).await?;
    let wait = Duration::from_secs(u64::try_from(p.wait.unwrap_or(25).clamp(0, 30)).unwrap_or(25));
    // subscribe before the first claim: a NOTIFY in between is not lost
    let mut rx = st.node_ops.subscribe();
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if let Some(op) = nodeops::claim(&st.pool, srv.id).await? {
            tracing::info!(op = op.id, kind = %op.kind, server = srv.id, "node op handed out");
            return Ok(Json(json!({ "id": op.id, "kind": op.kind, "payload": op.payload })).into_response());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        // re-check at least every 10 s (missed notifications while the listener reconnects)
        let slice = (deadline - now).min(Duration::from_secs(10));
        let woke = tokio::time::timeout(slice, async {
            loop {
                match rx.recv().await {
                    Ok(id) if id == srv.id || id == 0 => return true,
                    Ok(_) => continue,
                    Err(RecvError::Lagged(_)) => return true,
                    Err(RecvError::Closed) => return false,
                }
            }
        })
        .await;
        if let Ok(false) = woke {
            tokio::time::sleep_until(deadline).await;
        }
    }
}

#[derive(Deserialize)]
pub struct ResultP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    id: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    ok: Option<bool>,
    #[serde(default)]
    result: Value,
}

pub async fn ops_result(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<ResultP>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    let (Some(id), Some(ok)) = (p.id, p.ok) else { return Err(ApiError::bad("missing_fields")) };
    if !nodeops::finish(&st.pool, srv.id, id, ok, &p.result).await? {
        return Err(ApiError::not_found());
    }
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// nfssudo

#[derive(Clone, Debug, FromRow)]
pub struct Lab {
    pub id: i64,
    pub name: String,
    pub gid: i32,
    pub labadm_gid: Option<i32>,
}

/// A lab admin acting through nfssudo on a compute server.
struct LabCtx {
    user_id: i64,
    username: String,
    uid: i32,
    /// labs the user administers, capped by the server's owner lab
    labs: Vec<Lab>,
}

fn compute_only(srv: &Srv) -> ApiResult<()> {
    if srv.is_compute() { Ok(()) } else { Err(ApiError::status(StatusCode::FORBIDDEN, "compute_only")) }
}

/// Labs a lab-owned node may act for: a lab-owned node (whose root is that lab's admin) can never
/// act for another lab.
pub fn apply_ceiling(mut labs: Vec<Lab>, owner_lab: Option<i64>) -> Vec<Lab> {
    if let Some(owner) = owner_lab {
        labs.retain(|l| l.id == owner);
    }
    labs
}

async fn admin_labs(conn: &mut PgConnection, user_id: i64) -> sqlx::Result<Vec<Lab>> {
    sqlx::query_as(
        "SELECT g.id, g.name, g.gid, g.labadm_gid FROM group_admins ga JOIN linux_groups g ON g.id = ga.group_id
         WHERE ga.user_id = $1 ORDER BY g.name",
    )
    .bind(user_id)
    .fetch_all(conn)
    .await
}

/// Active, non-guest user with a Linux account `uid`, and their labs on `srv`.
/// `Ok(None)`: no such user. Err `not_lab_admin`: no lab (after the ceiling).
async fn lab_ctx_by_uid(conn: &mut PgConnection, srv: &Srv, uid: i64) -> ApiResult<Option<LabCtx>> {
    let row: Option<(i64, String, i32)> = sqlx::query_as(
        "SELECT u.id, l.username, l.uid FROM linux_accounts l JOIN users u ON u.id = l.user_id
         WHERE l.uid = $1 AND u.is_active AND u.kind <> 'guest'",
    )
    .bind(uid)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((user_id, username, uid)) = row else { return Ok(None) };
    let labs = apply_ceiling(admin_labs(conn, user_id).await?, srv.lab_group_id);
    if labs.is_empty() {
        return Err(ApiError::status(StatusCode::FORBIDDEN, "not_lab_admin"));
    }
    Ok(Some(LabCtx { user_id, username, uid, labs }))
}

fn invalid_token() -> ApiError {
    ApiError::status(StatusCode::UNAUTHORIZED, "invalid_token")
}

/// Token → user (bound to this server, not expired), then the full per-call re-check.
async fn lab_ctx_by_token(conn: &mut PgConnection, srv: &Srv, token: &str, uid: Option<i64>) -> ApiResult<LabCtx> {
    if token.is_empty() || token.len() > 128 {
        return Err(invalid_token());
    }
    let user_id: Option<i64> = sqlx::query_scalar(
        "SELECT user_id FROM nfssudo_sessions WHERE token_hash = $1 AND server_id = $2 AND expires_at > now()",
    )
    .bind(crypto::token_hash(token))
    .bind(srv.id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(user_id) = user_id else { return Err(invalid_token()) };
    let acct_uid: Option<i32> = sqlx::query_scalar("SELECT uid FROM linux_accounts WHERE user_id = $1")
        .bind(user_id)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(acct_uid) = acct_uid else { return Err(invalid_token()) };
    if uid.is_some_and(|u| u != i64::from(acct_uid)) {
        return Err(invalid_token());
    }
    lab_ctx_by_uid(conn, srv, i64::from(acct_uid)).await?.ok_or_else(invalid_token)
}

#[derive(Deserialize)]
pub struct AuthP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    uid: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    password: Option<String>,
}

fn invalid_credentials() -> ApiError {
    ApiError::status(StatusCode::UNAUTHORIZED, "invalid_credentials")
}

pub async fn nfssudo_auth(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<AuthP>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    compute_only(&srv)?;
    Limits::check(&st.limits.nfssudo_auth_server, &srv.id)?;
    let password = p.password.unwrap_or_default();
    let Some(uid) = p.uid.filter(|u| *u > 0) else { return Err(invalid_credentials()) };
    let mut conn = st.pool.acquire().await?;
    let Some(ctx) = lab_ctx_by_uid(&mut conn, &srv, uid).await? else {
        crypto::dummy_verify(&password);
        return Err(invalid_credentials());
    };
    Limits::check(&st.limits.login_user, &ctx.username)?;
    let lab_ids: Vec<i64> = ctx.labs.iter().map(|l| l.id).collect();
    if !st.ldap.check_password(&ctx.username, &password).await? {
        db::add_lab_log(&mut *conn, ctx.user_id, &lab_ids, &format!("nfssudo authentication failed on {}", srv.domainname), None)
            .await?;
        tracing::warn!("nfssudo: wrong password for {} on {}", ctx.username, srv.domainname);
        return Err(invalid_credentials());
    }
    let token = crypto::random_token();
    sqlx::query(
        "INSERT INTO nfssudo_sessions (token_hash, server_id, user_id, expires_at)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
    )
    .bind(crypto::token_hash(&token))
    .bind(srv.id)
    .bind(ctx.user_id)
    .bind(GRANT_SECS as f64)
    .execute(&mut *conn)
    .await?;
    let labs: Vec<&str> = ctx.labs.iter().map(|l| l.name.as_str()).collect();
    Ok(Json(json!({ "token": token, "expires_in": GRANT_SECS, "labs": labs })))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NfsOp {
    Chown,
    Chgrp,
    Chmod,
    Rm,
    Takeover,
    Fixperm,
}

impl NfsOp {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "chown" => NfsOp::Chown,
            "chgrp" => NfsOp::Chgrp,
            "chmod" => NfsOp::Chmod,
            "rm" => NfsOp::Rm,
            "takeover" => NfsOp::Takeover,
            "fixperm" => NfsOp::Fixperm,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            NfsOp::Chown => "chown",
            NfsOp::Chgrp => "chgrp",
            NfsOp::Chmod => "chmod",
            NfsOp::Rm => "rm",
            NfsOp::Takeover => "takeover",
            NfsOp::Fixperm => "fixperm",
        }
    }
}

/// chmod mode: octal ≤ 2777 without setuid/sticky (normalised to 4 digits), or a symbolic list
/// `[ugoa]*[+-=][rwxXs]*[,…]` where `s` is only allowed for the group (`g+s`).
pub fn validate_mode(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    if s.bytes().all(|c| c.is_ascii_digit()) {
        if s.len() > 4 || s.bytes().any(|c| c > b'7') {
            return None;
        }
        let v = u32::from_str_radix(s, 8).ok()?;
        if v > 0o2777 || v & 0o5000 != 0 {
            return None;
        }
        return Some(format!("{v:04o}"));
    }
    for clause in s.split(',') {
        let op_at = clause.find(['+', '-', '='])?;
        let (who, rest) = clause.split_at(op_at);
        if !who.bytes().all(|c| matches!(c, b'u' | b'g' | b'o' | b'a')) {
            return None;
        }
        let perms = &rest[1..];
        if !perms.bytes().all(|c| matches!(c, b'r' | b'w' | b'x' | b'X' | b's')) {
            return None;
        }
        // `s` sets setuid for u/a/(empty = a): only `g+s` style is acceptable
        if perms.contains('s') && (who.is_empty() || who.bytes().any(|c| c != b'g')) {
            return None;
        }
    }
    Some(s.to_string())
}

#[derive(Deserialize)]
pub struct OpP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    token: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    uid: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    op: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    recursive: Option<bool>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
}

#[derive(Serialize, Debug, PartialEq)]
struct Target {
    server_id: i64,
    rel_root: String,
    rel_paths: Vec<String>,
}

/// Group mapped paths per (storage server, export root), keeping the request order of paths.
fn group_targets(topo: &Topology, node: &Srv, paths: &[String], op: NfsOp) -> ApiResult<Vec<Target>> {
    let mut out: Vec<Target> = Vec::new();
    for p in paths {
        let m = topo.map_path(node, p).map_err(|e| match e {
            MapErr::InvalidPath => ApiError::bad("invalid_path"),
            MapErr::NotNfsPath => ApiError::bad("not_nfs_path"),
        })?;
        if op == NfsOp::Rm && m.rel_path == "." {
            return Err(ApiError::bad("cannot_remove_root"));
        }
        match out.iter_mut().find(|t| t.server_id == m.server_id && t.rel_root == m.rel_root) {
            Some(t) => {
                if !t.rel_paths.contains(&m.rel_path) {
                    t.rel_paths.push(m.rel_path);
                }
            }
            None => out.push(Target { server_id: m.server_id, rel_root: m.rel_root, rel_paths: vec![m.rel_path] }),
        }
    }
    Ok(out)
}

/// uids of the members (primary or secondary) of each lab, keyed by the lab's gid.
async fn chown_targets(conn: &mut PgConnection, labs: &[Lab]) -> sqlx::Result<BTreeMap<String, Vec<i32>>> {
    let mut out = BTreeMap::new();
    for lab in labs {
        let uids: Vec<i32> = sqlx::query_scalar(
            "SELECT uid FROM linux_accounts WHERE group_id = $1
             UNION SELECT l.uid FROM linux_group_members m JOIN linux_accounts l ON l.username = m.username WHERE m.group_id = $1
             ORDER BY 1",
        )
        .bind(lab.id)
        .fetch_all(&mut *conn)
        .await?;
        out.insert(lab.gid.to_string(), uids);
    }
    Ok(out)
}

/// gid of a lab the caller may act for.
async fn group_gid(conn: &mut PgConnection, allowed: &BTreeSet<i32>, name: &str) -> ApiResult<i32> {
    if !is_valid_groupname(name) {
        return Err(ApiError::bad("unknown_group"));
    }
    let gid: Option<i32> =
        sqlx::query_scalar("SELECT gid FROM linux_groups WHERE name = $1").bind(name).fetch_optional(conn).await?;
    let gid = gid.ok_or_else(|| ApiError::bad("unknown_group"))?;
    if !allowed.contains(&gid) {
        return Err(ApiError::bad("group_not_allowed"));
    }
    Ok(gid)
}

/// Resolved op arguments for the storage node.
async fn resolve_args(conn: &mut PgConnection, ctx: &LabCtx, op: NfsOp, args: &[String]) -> ApiResult<(Value, Option<Value>)> {
    let allowed: BTreeSet<i32> = ctx.labs.iter().map(|l| l.gid).collect();
    let one = || -> ApiResult<&str> {
        match args {
            [a] => Ok(a.trim()),
            _ => Err(ApiError::bad("invalid_args")),
        }
    };
    Ok(match op {
        NfsOp::Chown => {
            let spec = one()?;
            let (user, group) = match spec.split_once(':') {
                Some((u, g)) => (u, Some(g)),
                None => (spec, None),
            };
            let gid = match group {
                Some(g) => Some(group_gid(conn, &allowed, g).await?),
                None => None,
            };
            if !is_valid_username(user) {
                return Err(ApiError::bad("unknown_user"));
            }
            let uid: Option<i32> = sqlx::query_scalar("SELECT uid FROM linux_accounts WHERE username = $1")
                .bind(user)
                .fetch_optional(&mut *conn)
                .await?;
            let uid = uid.ok_or_else(|| ApiError::bad("unknown_user"))?;
            let targets = chown_targets(conn, &ctx.labs).await?;
            // the new owner must be a member of the new group, or of some lab the caller administers
            let member = match gid {
                Some(g) => targets.get(&g.to_string()).is_some_and(|u| u.contains(&uid)),
                None => targets.values().any(|u| u.contains(&uid)),
            };
            if !member {
                return Err(ApiError::bad("not_lab_member"));
            }
            let t = json!(targets);
            (json!({ "uid": uid, "gid": gid, "chown_targets": t }), Some(t))
        }
        NfsOp::Chgrp => (json!({ "gid": group_gid(conn, &allowed, one()?).await? }), None),
        NfsOp::Chmod => (json!({ "mode": validate_mode(one()?).ok_or_else(|| ApiError::bad("invalid_mode"))? }), None),
        NfsOp::Takeover | NfsOp::Rm | NfsOp::Fixperm => {
            if !args.is_empty() {
                return Err(ApiError::bad("invalid_args"));
            }
            match op {
                NfsOp::Takeover => (json!({ "uid": ctx.uid }), None),
                _ => (json!({}), None),
            }
        }
    })
}

pub async fn nfssudo_op(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<OpP>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    compute_only(&srv)?;
    let mut tx = st.pool.begin().await?;
    let ctx = lab_ctx_by_token(&mut tx, &srv, p.token.as_deref().unwrap_or_default(), p.uid).await?;
    Limits::check(&st.limits.nfssudo_ops_user, &ctx.user_id)?;
    let op = p.op.as_deref().and_then(NfsOp::parse).ok_or_else(|| ApiError::bad("invalid_op"))?;
    if p.paths.is_empty() {
        return Err(ApiError::bad("invalid_args"));
    }
    if p.paths.len() > MAX_PATHS {
        return Err(ApiError::bad("too_many_paths"));
    }
    let recursive = p.recursive.unwrap_or(false);
    let (args, targets_top) = resolve_args(&mut tx, &ctx, op, &p.args).await?;
    let topo = Topology::load(&mut tx).await?;
    let targets = group_targets(&topo, &srv, &p.paths, op)?;

    let allowed_gids: Vec<i32> = ctx.labs.iter().map(|l| l.gid).collect();
    let labadm: BTreeMap<String, i32> =
        ctx.labs.iter().filter_map(|l| l.labadm_gid.map(|g| (l.gid.to_string(), g))).collect();
    let lab_names: BTreeMap<String, &str> = ctx.labs.iter().map(|l| (l.gid.to_string(), l.name.as_str())).collect();
    let kind = format!("nfs.{}", op.name());
    let mut ids = Vec::new();
    let mut where_ = Vec::new();
    for t in &targets {
        let mut payload = json!({
            "op": op.name(),
            "recursive": recursive,
            "rel_root": t.rel_root,
            "rel_paths": t.rel_paths,
            "allowed_gids": allowed_gids,
            "args": args,
            "caller_uid": ctx.uid,
            "labadm": labadm,
            "lab_names": lab_names,
        });
        if let Some(ct) = &targets_top {
            payload["chown_targets"] = ct.clone();
        }
        ids.push(nodeops::insert(&mut tx, t.server_id, &kind, &payload, Some(ctx.user_id), Some(srv.id)).await?);
        let storage = topo.server(t.server_id).map(|s| s.domainname.as_str()).unwrap_or("?");
        where_.push(format!("{storage}:{} [{}]", t.rel_root, t.rel_paths.join(", ")));
    }
    let flag = if recursive { " -R" } else { "" };
    let arg_txt = if p.args.is_empty() { String::new() } else { format!(" {}", p.args.join(" ")) };
    let line = format!("nfssudo {}{flag}{arg_txt} by {} on {}: {}", op.name(), ctx.username, srv.domainname, where_.join("; "));
    let lab_ids: Vec<i64> = ctx.labs.iter().map(|l| l.id).collect();
    db::add_lab_log(&mut *tx, ctx.user_id, &lab_ids, &line, None).await?;
    tx.commit().await?;
    Ok(Json(json!({ "ops": ids })))
}

#[derive(Deserialize)]
pub struct IdsP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    ids: Option<String>,
}

pub async fn nfssudo_status(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<IdsP>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    compute_only(&srv)?;
    let ids: Vec<i64> = p
        .ids
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().parse::<i64>())
        .collect::<Result<_, _>>()
        .map_err(|_| ApiError::bad("invalid_params"))?;
    if ids.len() > 100 {
        return Err(ApiError::bad("invalid_params"));
    }
    let rows: Vec<(i64, String, Option<Value>)> = sqlx::query_as(
        "SELECT id, status, result FROM node_ops WHERE id = ANY($1) AND origin_server_id = $2 ORDER BY id",
    )
    .bind(&ids)
    .bind(srv.id)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(json!(rows.into_iter().map(|(id, status, result)| json!({ "id": id, "status": status, "result": result })).collect::<Vec<_>>())))
}

#[derive(Serialize, FromRow)]
pub struct LabLogOut {
    pub created_at: DateTime<Utc>,
    pub username: String,
    pub content: String,
}

/// Newest LabAdmin lines about any of `lab_ids`.
pub async fn lab_lines(conn: &mut PgConnection, lab_ids: &[i64], limit: i64) -> sqlx::Result<Vec<LabLogOut>> {
    sqlx::query_as(
        "SELECT l.created_at, u.username, l.content FROM logs l JOIN users u ON u.id = l.user_id
         WHERE l.service = $1 AND l.lab_ids && $2 ORDER BY l.created_at DESC, l.id DESC LIMIT $3",
    )
    .bind(db::LABADMIN)
    .bind(lab_ids)
    .bind(limit)
    .fetch_all(conn)
    .await
}

#[derive(Deserialize)]
pub struct TokenP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    token: Option<String>,
}

pub async fn nfssudo_log(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<TokenP>) -> ApiResult<Json<Vec<LabLogOut>>> {
    let srv = node_auth(&st, &headers).await?;
    compute_only(&srv)?;
    let mut conn = st.pool.acquire().await?;
    let ctx = lab_ctx_by_token(&mut conn, &srv, p.token.as_deref().unwrap_or_default(), None).await?;
    let ids: Vec<i64> = ctx.labs.iter().map(|l| l.id).collect();
    Ok(Json(lab_lines(&mut conn, &ids, 50).await?))
}

// ---------------------------------------------------------------------------------------------
// owner-lab sudo audit

#[derive(Deserialize)]
pub struct AuditEntry {
    #[serde(default)]
    username: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    at: Option<String>,
}

#[derive(Deserialize)]
pub struct AuditP {
    #[serde(default)]
    entries: Vec<AuditEntry>,
}

/// Accept the node's timestamp if it is plausible (not in the future, at most 7 days old).
pub fn audit_time(at: Option<&str>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let t = DateTime::parse_from_rfc3339(at?.trim()).ok()?.with_timezone(&Utc);
    (t <= now + chrono::Duration::minutes(5) && t >= now - chrono::Duration::days(7)).then_some(t)
}

pub async fn node_audit(State(st): State<Shared>, headers: HeaderMap, Params(p): Params<AuditP>) -> ApiResult<Json<Value>> {
    let srv = node_auth(&st, &headers).await?;
    compute_only(&srv)?;
    if p.entries.len() > 200 {
        return Err(ApiError::bad("too_many_entries"));
    }
    let Some(lab_id) = srv.lab_group_id else { return Ok(Json(json!({ "success": true, "stored": 0 }))) };
    let mut tx = st.pool.begin().await?;
    // admins and members of the owner lab
    let known: Vec<(String, i64)> = sqlx::query_as(
        "SELECT l.username, l.user_id FROM linux_accounts l WHERE l.user_id IN (SELECT user_id FROM group_admins WHERE group_id = $1)
            OR l.group_id = $1 OR l.username IN (SELECT username FROM linux_group_members WHERE group_id = $1)",
    )
    .bind(lab_id)
    .fetch_all(&mut *tx)
    .await?;
    let known: BTreeMap<String, i64> = known.into_iter().collect();
    let now = Utc::now();
    let mut stored = 0;
    for e in &p.entries {
        let Some(user_id) = known.get(e.username.trim()) else { continue };
        let cmd: String = single_line(&e.command).chars().take(1024).collect();
        let line = format!("sudo by {} on {}: {cmd}", e.username.trim(), srv.domainname);
        db::add_lab_log(&mut *tx, *user_id, &[lab_id], &line, Some(audit_time(e.at.as_deref(), now).unwrap_or(now))).await?;
        stored += 1;
    }
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "stored": stored })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::tests::sample;

    fn lab(id: i64, gid: i32) -> Lab {
        Lab { id, name: format!("lab{id}"), gid, labadm_gid: Some(90000 + gid) }
    }

    #[test]
    fn gid_ceiling() {
        let labs = vec![lab(10, 70010), lab(11, 70011)];
        assert_eq!(apply_ceiling(labs.clone(), None).len(), 2);
        let capped = apply_ceiling(labs.clone(), Some(11));
        assert_eq!(capped.iter().map(|l| l.gid).collect::<Vec<_>>(), vec![70011]);
        // an owner lab the user does not administer: nothing allowed
        assert!(apply_ceiling(labs, Some(12)).is_empty());
    }

    #[test]
    fn modes() {
        assert_eq!(validate_mode("755").as_deref(), Some("0755"));
        assert_eq!(validate_mode("2770").as_deref(), Some("2770"));
        assert_eq!(validate_mode("0640").as_deref(), Some("0640"));
        for bad in ["4755", "1777", "3770", "6755", "7777", "888", "07555", "", "u+s", "+s", "a+s", "ug+s", "o+t", "g+t",
            "g+w;rm", "g+w,", "x+w", "g", "u+s,g+s"]
        {
            assert_eq!(validate_mode(bad), None, "{bad:?}");
        }
        for ok in ["g+s", "g+w", "u=rwX,g=rX,o=", "go-rwx", "a+r", "+x", "g+rws", "=r"] {
            assert_eq!(validate_mode(ok).as_deref(), Some(ok), "{ok:?}");
        }
        assert_eq!(NfsOp::parse("chmod"), Some(NfsOp::Chmod));
        assert_eq!(NfsOp::parse("apt"), None);
    }

    #[test]
    fn targets_per_export() {
        let t = sample();
        let node = t.server(3).unwrap();
        let paths: Vec<String> =
            ["/data/lab-a/x", "/home/alice/y", "/data/lab-a/z", "/data/lab-a/x", "/home/carol"].iter().map(|s| s.to_string()).collect();
        let out = group_targets(&t, node, &paths, NfsOp::Chmod).unwrap();
        assert_eq!(
            out,
            vec![
                Target { server_id: 1, rel_root: "/export/lab-a".into(), rel_paths: vec!["x".into(), "z".into()] },
                Target { server_id: 1, rel_root: "/dari-home/alice".into(), rel_paths: vec!["y".into()] },
                Target { server_id: 1, rel_root: "/dari-home/carol".into(), rel_paths: vec![".".into()] },
            ]
        );
        assert!(group_targets(&t, node, &["/home/carol".to_string()], NfsOp::Rm).is_err());
        assert!(group_targets(&t, node, &["/data/lab-a".to_string()], NfsOp::Rm).is_err());
        assert!(group_targets(&t, node, &["/data/lab-a/f".to_string()], NfsOp::Rm).is_ok());
        assert!(group_targets(&t, node, &["/etc/shadow".to_string()], NfsOp::Chmod).is_err());
    }

    #[test]
    fn audit_times() {
        let now = Utc::now();
        let t = (now - chrono::Duration::hours(1)).to_rfc3339();
        assert!(audit_time(Some(&t), now).is_some());
        assert!(audit_time(Some(&(now + chrono::Duration::days(1)).to_rfc3339()), now).is_none());
        assert!(audit_time(Some(&(now - chrono::Duration::days(30)).to_rfc3339()), now).is_none());
        assert!(audit_time(Some("yesterday"), now).is_none());
        assert!(audit_time(None, now).is_none());
    }
}
