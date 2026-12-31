//! Lab admin portal API (plan Phase 3 §8, §13): `/api/lab/*` and package requests for shared
//! compute servers.

use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};

use super::node::{LabLogOut, lab_lines};
use crate::db;
use crate::error::{ApiError, ApiResult, success};
use crate::nodeops;
use crate::state::Shared;
use crate::validate::{is_valid_package_name, labadm_name, single_line};
use crate::web::params::{Params, lenient};
use crate::web::session::{Admin, Authed, CurrentUser, Viewer};

const MAX_PACKAGES: usize = 20;

fn not_lab_admin() -> ApiError {
    ApiError::status(axum::http::StatusCode::FORBIDDEN, "not_lab_admin")
}

/// Is the user an admin of at least one lab? Guests never are.
pub async fn is_lab_admin(conn: &mut PgConnection, user: &CurrentUser) -> sqlx::Result<bool> {
    if user.is_guest() {
        return Ok(false);
    }
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM group_admins WHERE user_id = $1)").bind(user.id).fetch_one(conn).await
}

#[derive(Serialize)]
pub struct MyLab {
    group_pk: i64,
    group: String,
    labadm_group: Option<String>,
}

pub async fn mine(State(st): State<Shared>, Authed(s): Authed) -> ApiResult<Json<Vec<MyLab>>> {
    if s.user.is_guest() {
        return Ok(Json(vec![]));
    }
    let rows: Vec<(i64, String, Option<i32>)> = sqlx::query_as(
        "SELECT g.id, g.name, g.labadm_gid FROM group_admins ga JOIN linux_groups g ON g.id = ga.group_id
         WHERE ga.user_id = $1 ORDER BY g.name",
    )
    .bind(s.user.id)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(group_pk, group, gid)| MyLab { labadm_group: gid.and_then(|_| labadm_name(&group)), group_pk, group })
            .collect(),
    ))
}

#[derive(Deserialize)]
pub struct ActivityP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    group_pk: Option<i64>,
}

pub async fn activity(State(st): State<Shared>, viewer: Viewer, Params(p): Params<ActivityP>) -> ApiResult<Json<Vec<LabLogOut>>> {
    let group = p.group_pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let mut conn = st.pool.acquire().await?;
    if let Viewer::User(s) = &viewer {
        let admin: bool = !s.user.is_guest()
            && sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM group_admins WHERE user_id = $1 AND group_id = $2)")
                .bind(s.user.id)
                .bind(group)
                .fetch_one(&mut *conn)
                .await?;
        if !admin {
            return Err(ApiError::forbidden());
        }
    }
    Ok(Json(lab_lines(&mut conn, &[group], 100).await?))
}

// ---------------------------------------------------------------------------------------------
// package requests

/// Shared compute servers (no owner lab) a lab admin may request packages on: the server's allowed
/// groups include a lab they administer (any lab admin when the server is unrestricted).
const REQUESTABLE_SQL: &str = "SELECT s.id, s.domainname FROM servers s
    WHERE s.server_type IN ('compute', 'desktop') AND s.lab_group_id IS NULL
      AND EXISTS (SELECT 1 FROM group_admins ga WHERE ga.user_id = $1)
      AND (NOT EXISTS (SELECT 1 FROM server_allowed_groups sg WHERE sg.server_id = s.id)
           OR EXISTS (SELECT 1 FROM server_allowed_groups sg JOIN group_admins ga ON ga.group_id = sg.group_id
                      WHERE sg.server_id = s.id AND ga.user_id = $1))";

async fn requestable(conn: &mut PgConnection, user: &CurrentUser) -> sqlx::Result<Vec<(i64, String)>> {
    if user.is_guest() {
        return Ok(vec![]);
    }
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{REQUESTABLE_SQL} ORDER BY s.domainname, s.id")))
        .bind(user.id)
        .fetch_all(conn)
        .await
}

/// Labs a package request line is about: the requester's labs among the server's allowed groups
/// (all the requester's labs for an unrestricted server).
async fn request_labs(conn: &mut PgConnection, server_id: i64, user_id: Option<i64>) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar(
        "SELECT ga.group_id FROM group_admins ga WHERE ga.user_id = $2
           AND (NOT EXISTS (SELECT 1 FROM server_allowed_groups sg WHERE sg.server_id = $1)
                OR ga.group_id IN (SELECT group_id FROM server_allowed_groups WHERE server_id = $1))",
    )
    .bind(server_id)
    .bind(user_id)
    .fetch_all(conn)
    .await
}

/// Compute servers and desktops owned by a lab the user administers: packages are installed there
/// right away (no admin approval).
async fn own_lab_servers(conn: &mut PgConnection, user: &CurrentUser) -> sqlx::Result<Vec<(i64, String)>> {
    if user.is_guest() {
        return Ok(vec![]);
    }
    sqlx::query_as(
        "SELECT s.id, s.domainname FROM servers s
         WHERE s.server_type IN ('compute', 'desktop')
           AND s.lab_group_id IN (SELECT group_id FROM group_admins WHERE user_id = $1)
         ORDER BY s.domainname, s.id",
    )
    .bind(user.id)
    .fetch_all(conn)
    .await
}

/// Servers for the package form: the own labs' servers (`direct`) first, then the shared ones
/// (requests an admin approves).
pub async fn servers(State(st): State<Shared>, Authed(s): Authed) -> ApiResult<Json<Value>> {
    let mut conn = st.pool.acquire().await?;
    let own = own_lab_servers(&mut conn, &s.user).await?;
    let shared = requestable(&mut conn, &s.user).await?;
    let out: Vec<Value> = own
        .into_iter()
        .map(|(pk, d)| json!({ "pk": pk, "domainname": d, "direct": true }))
        .chain(shared.into_iter().map(|(pk, d)| json!({ "pk": pk, "domainname": d, "direct": false })))
        .collect();
    Ok(Json(json!(out)))
}

#[derive(Serialize, FromRow)]
pub struct RequestOut {
    pk: i64,
    server_pk: i64,
    server: String,
    action: String,
    packages: Vec<String>,
    reason: String,
    status: String,
    requester: Option<String>,
    created_at: DateTime<Utc>,
    decided_by: Option<String>,
    decided_at: Option<DateTime<Utc>>,
    note: String,
    result: Option<String>,
}

#[derive(Deserialize)]
pub struct ListP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    status: Option<String>,
}

const STATUSES: &[&str] = &["pending", "approved", "rejected", "done", "failed"];

pub async fn list(State(st): State<Shared>, viewer: Viewer, Params(p): Params<ListP>) -> ApiResult<Json<Vec<RequestOut>>> {
    let status = p.status.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if status.as_deref().is_some_and(|s| !STATUSES.contains(&s)) {
        return Err(ApiError::bad("invalid_status"));
    }
    let mut conn = st.pool.acquire().await?;
    let servers: Option<Vec<i64>> = match &viewer {
        Viewer::Admin => None,
        Viewer::User(s) => {
            if !is_lab_admin(&mut conn, &s.user).await? {
                return Err(not_lab_admin());
            }
            let mut ids: Vec<i64> = requestable(&mut conn, &s.user).await?.into_iter().map(|(id, _)| id).collect();
            ids.extend(own_lab_servers(&mut conn, &s.user).await?.into_iter().map(|(id, _)| id));
            Some(ids)
        }
    };
    let rows: Vec<RequestOut> = sqlx::query_as(
        "SELECT r.id AS pk, r.server_id AS server_pk, s.domainname AS server, r.action, r.packages, r.reason, r.status,
                u.username AS requester, r.created_at, COALESCE(d.username, r.decided_by_admin) AS decided_by, r.decided_at, r.note, r.result
         FROM package_requests r JOIN servers s ON s.id = r.server_id
         LEFT JOIN users u ON u.id = r.user_id LEFT JOIN users d ON d.id = r.decided_by
         WHERE ($1::text IS NULL OR r.status = $1) AND ($2::bigint[] IS NULL OR r.server_id = ANY($2))
         ORDER BY (r.status = 'pending') DESC, r.id DESC LIMIT 500",
    )
    .bind(status)
    .bind(servers)
    .fetch_all(&mut *conn)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    server_pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    action: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    packages: Option<Vec<String>>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    reason: Option<String>,
}

/// 1–20 valid, unique package names.
pub fn check_packages(names: &[String]) -> Result<Vec<String>, &'static str> {
    let mut out: Vec<String> = Vec::new();
    for n in names {
        let n = n.trim();
        if !is_valid_package_name(n) {
            return Err("invalid_package_name");
        }
        if !out.iter().any(|x| x == n) {
            out.push(n.to_string());
        }
    }
    if out.is_empty() {
        return Err("invalid_package_name");
    }
    if out.len() > MAX_PACKAGES {
        return Err("too_many_packages");
    }
    Ok(out)
}

pub async fn create(State(st): State<Shared>, Authed(s): Authed, Params(p): Params<CreateP>) -> ApiResult<Json<Value>> {
    let server_id = p.server_pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let action = p.action.unwrap_or_default();
    if action != "install" && action != "remove" {
        return Err(ApiError::bad("invalid_action"));
    }
    let packages = check_packages(&p.packages.unwrap_or_default()).map_err(ApiError::bad)?;
    let reason: String = p.reason.unwrap_or_default().trim().chars().take(1000).collect();
    let mut tx = st.pool.begin().await?;
    if !is_lab_admin(&mut tx, &s.user).await? {
        return Err(not_lab_admin());
    }
    let server: Option<(String, String, Option<i64>)> =
        sqlx::query_as("SELECT domainname, server_type, lab_group_id FROM servers WHERE id = $1")
            .bind(server_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((domainname, kind, owner)) = server else { return Err(ApiError::not_found()) };
    if kind != "compute" && kind != "desktop" {
        return Err(ApiError::not_found());
    }
    // a server of the user's own lab: run right away; a shared one: a request for the admins
    let direct = match owner {
        Some(lab) => {
            let admin: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM group_admins WHERE user_id = $1 AND group_id = $2)")
                .bind(s.user.id)
                .bind(lab)
                .fetch_one(&mut *tx)
                .await?;
            if !admin {
                return Err(not_lab_admin());
            }
            true
        }
        None => {
            if !requestable(&mut tx, &s.user).await?.iter().any(|(id, _)| *id == server_id) {
                return Err(not_lab_admin());
            }
            false
        }
    };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO package_requests (server_id, user_id, action, packages, reason, status, decided_by, decided_at)
         VALUES ($1, $2, $3, $4, $5, CASE WHEN $6 THEN 'approved' ELSE 'pending' END,
                 CASE WHEN $6 THEN $2 END, CASE WHEN $6 THEN now() END)
         RETURNING id",
    )
    .bind(server_id)
    .bind(s.user.id)
    .bind(&action)
    .bind(&packages)
    .bind(&reason)
    .bind(direct)
    .fetch_one(&mut *tx)
    .await?;
    let labs = match owner {
        Some(lab) => vec![lab],
        None => request_labs(&mut tx, server_id, Some(s.user.id)).await?,
    };
    let line = if direct {
        let kind = if action == "remove" { "apt.remove" } else { "apt.install" };
        let op = nodeops::insert(&mut tx, server_id, kind, &json!({ "request_id": id, "packages": packages }), None, None).await?;
        sqlx::query("UPDATE package_requests SET node_op_id = $2 WHERE id = $1").bind(id).bind(op).execute(&mut *tx).await?;
        format!("package #{id} by {}: {action} {} on {domainname} (lab server, run directly)", s.user.username, packages.join(" "))
    } else {
        format!("package request #{id} by {}: {action} {} on {domainname}", s.user.username, packages.join(" "))
    };
    db::add_lab_log(&mut *tx, s.user.id, &labs, &line, None).await?;
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "pk": id, "direct": direct })))
}

#[derive(Deserialize)]
pub struct PkP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
}

pub async fn delete(State(st): State<Shared>, Authed(s): Authed, Params(p): Params<PkP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let mut tx = st.pool.begin().await?;
    let row: Option<(Option<i64>, String)> =
        sqlx::query_as("SELECT user_id, status FROM package_requests WHERE id = $1 FOR UPDATE").bind(pk).fetch_optional(&mut *tx).await?;
    let Some((owner, status)) = row else { return Err(ApiError::not_found()) };
    if owner != Some(s.user.id) {
        return Err(ApiError::forbidden());
    }
    if status != "pending" {
        return Err(ApiError::conflict("not_pending"));
    }
    sqlx::query("DELETE FROM package_requests WHERE id = $1").bind(pk).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(success())
}

#[derive(Deserialize)]
pub struct DecideP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    approve: Option<bool>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    note: Option<String>,
}

pub async fn decide(State(st): State<Shared>, Admin(me): Admin, Params(p): Params<DecideP>) -> ApiResult<Json<Value>> {
    let (Some(pk), Some(approve)) = (p.pk, p.approve) else { return Err(ApiError::bad("missing_fields")) };
    let note: String = single_line(p.note.as_deref().unwrap_or_default().trim()).chars().take(1000).collect();
    let mut tx = st.pool.begin().await?;
    type Row = (i64, Option<i64>, String, Vec<String>, String);
    let row: Option<Row> = sqlx::query_as(
        "SELECT server_id, user_id, action, packages, status FROM package_requests WHERE id = $1 FOR UPDATE",
    )
    .bind(pk)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((server_id, requester, action, packages, status)) = row else { return Err(ApiError::not_found()) };
    if status != "pending" {
        return Err(ApiError::conflict("not_pending"));
    }
    let (domainname, owner): (String, Option<i64>) =
        sqlx::query_as("SELECT domainname, lab_group_id FROM servers WHERE id = $1").bind(server_id).fetch_one(&mut *tx).await?;
    let op_id = if approve {
        if owner.is_some() {
            return Err(ApiError::bad("server_has_owner_lab"));
        }
        // revalidate before anything reaches a node
        let packages = check_packages(&packages).map_err(ApiError::bad)?;
        let kind = if action == "remove" { "apt.remove" } else { "apt.install" };
        Some(nodeops::insert(&mut tx, server_id, kind, &json!({ "request_id": pk, "packages": packages }), None, None).await?)
    } else {
        None
    };
    sqlx::query(
        "UPDATE package_requests SET status = $2, decided_by = NULL, decided_by_admin = $3, decided_at = now(), note = $4, node_op_id = $5 WHERE id = $1",
    )
    .bind(pk)
    .bind(if approve { "approved" } else { "rejected" })
    .bind(&me.username)
    .bind(&note)
    .bind(op_id)
    .execute(&mut *tx)
    .await?;
    let labs = request_labs(&mut tx, server_id, requester).await?;
    let verdict = if approve { "approved" } else { "rejected" };
    let line = format!("package request #{pk} ({action} {} on {domainname}) {verdict} by {}", packages.join(" "), me.username);
    db::add_lab_log(&mut *tx, requester, &labs, &line, None).await?;
    tx.commit().await?;
    Ok(success())
}

/// Text kept in `package_requests.result`: the node's output, then its errors (≤ 16 KiB).
pub fn result_text(result: &Value) -> String {
    let mut out = result.get("output").and_then(Value::as_str).unwrap_or_default().to_string();
    if let Some(errors) = result.get("errors").and_then(Value::as_array) {
        for e in errors {
            let msg = e.get("error").and_then(Value::as_str).unwrap_or_default();
            if !msg.is_empty() {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str("error: ");
                out.push_str(msg);
            }
        }
    }
    let mut end = out.len().min(nodeops::MAX_OUTPUT);
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    out.truncate(end);
    out
}

/// A node finished (or gave up on) the apt op of a request.
pub async fn package_op_finished(conn: &mut PgConnection, op_id: i64, ok: bool, result: &Value) -> sqlx::Result<()> {
    type Row = (i64, i64, Option<i64>, Option<i64>, String);
    let row: Option<Row> = sqlx::query_as(
        "UPDATE package_requests r SET status = $2, result = $3 FROM servers s
         WHERE r.node_op_id = $1 AND s.id = r.server_id
         RETURNING r.id, r.server_id, r.user_id, r.decided_by, s.domainname",
    )
    .bind(op_id)
    .bind(if ok { "done" } else { "failed" })
    .bind(result_text(result))
    .fetch_optional(&mut *conn)
    .await?;
    let Some((id, server_id, requester, decider, domainname)) = row else { return Ok(()) };
    let labs = request_labs(conn, server_id, requester).await?;
    if let Some(user) = requester.or(decider) {
        let line = format!("package request #{id} on {domainname}: {}", if ok { "done" } else { "failed" });
        db::add_lab_log(&mut *conn, user, &labs, &line, None).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_lists() {
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(check_packages(&v(&["vim", " htop ", "vim"])).unwrap(), v(&["vim", "htop"]));
        assert_eq!(check_packages(&v(&[])), Err("invalid_package_name"));
        assert_eq!(check_packages(&v(&["vim; rm -rf /"])), Err("invalid_package_name"));
        assert_eq!(check_packages(&v(&["-oAPT::x"])), Err("invalid_package_name"));
        let many: Vec<String> = (0..21).map(|i| format!("pkg{i}")).collect();
        assert_eq!(check_packages(&many), Err("too_many_packages"));
        assert!(check_packages(&many[..20]).is_ok());
    }

    #[test]
    fn result_texts() {
        let r = json!({ "output": "Setting up vim", "errors": [{ "path": "", "error": "dpkg failed" }] });
        assert_eq!(result_text(&r), "Setting up vim\nerror: dpkg failed");
        assert_eq!(result_text(&json!({})), "");
        assert!(result_text(&json!({ "output": "x".repeat(40000) })).len() <= nodeops::MAX_OUTPUT);
    }
}
