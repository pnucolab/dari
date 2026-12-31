//! GET /api/groups, POST/PUT/DELETE /api/group

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;

use crate::db;
use crate::error::{ApiError, ApiResult, success};
use crate::jobs;
use crate::state::Shared;
use crate::validate::{is_reserved_groupname, is_valid_groupname, is_valid_username};
use crate::web::params::{Params, lenient};
use crate::web::session::{Admin, Viewer};

#[derive(Serialize)]
pub struct GroupOut {
    pk: i64,
    name: String,
    gid: i32,
    members: String,
}

pub async fn members_of(conn: &mut PgConnection, group_id: i64) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("SELECT username FROM linux_group_members WHERE group_id = $1 ORDER BY username")
        .bind(group_id)
        .fetch_all(conn)
        .await
}

pub async fn groups(State(st): State<Shared>, viewer: Viewer) -> ApiResult<Json<Vec<GroupOut>>> {
    let filter: Option<i64> = match &viewer {
        Viewer::Admin => None,
        Viewer::User(s) if s.user.is_groupadmin => Some(s.user.id),
        Viewer::User(_) => return Err(ApiError::forbidden()),
    };
    let rows: Vec<(i64, String, i32, Option<String>)> = sqlx::query_as(
        "SELECT g.id, g.name, g.gid,
                (SELECT string_agg(m.username, ',' ORDER BY m.username) FROM linux_group_members m WHERE m.group_id = g.id)
         FROM linux_groups g
         WHERE $1::bigint IS NULL OR g.id IN (SELECT group_id FROM group_admins WHERE user_id = $1)
         ORDER BY g.gid",
    )
    .bind(filter)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(pk, name, gid, members)| GroupOut { pk, name, gid, members: members.unwrap_or_default() })
            .collect(),
    ))
}

#[derive(Deserialize)]
pub struct GroupP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pk: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    gid: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    members: Option<Vec<String>>,
}

fn valid_gid(gid: Option<i64>) -> ApiResult<i32> {
    gid.and_then(|g| i32::try_from(g).ok()).filter(|g| *g >= 1000).ok_or_else(|| ApiError::bad("invalid_gid"))
}

/// Members must be valid user names of existing Linux accounts; names already in the group are kept
/// even if the account is gone (legacy data), so editing such a group still works.
async fn check_members(conn: &mut PgConnection, members: &[String], existing: &[String]) -> ApiResult<()> {
    for m in members {
        if !is_valid_username(m) {
            return Err(ApiError::bad("invalid_member"));
        }
        if existing.contains(m) {
            continue;
        }
        let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM linux_accounts WHERE username = $1)")
            .bind(m)
            .fetch_one(&mut *conn)
            .await?;
        if !exists {
            return Err(ApiError::bad("unknown_member"));
        }
    }
    Ok(())
}

async fn set_members(conn: &mut PgConnection, group_id: i64, members: &[String]) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM linux_group_members WHERE group_id = $1").bind(group_id).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO linux_group_members (group_id, username) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING")
        .bind(group_id)
        .bind(members)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

pub async fn create_group(State(st): State<Shared>, _a: Admin, Params(p): Params<GroupP>) -> ApiResult<Json<Value>> {
    let name = p.name.unwrap_or_default().trim().to_string();
    if !is_valid_groupname(&name) || is_reserved_groupname(&name) {
        return Err(ApiError::bad("invalid_name"));
    }
    let gid = valid_gid(p.gid)?;
    let members = p.members.unwrap_or_default();
    let mut tx = st.pool.begin().await?;
    check_members(&mut tx, &members, &[]).await?;
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM linux_groups WHERE name = $1 OR gid = $2 OR labadm_gid = $2)")
        .bind(&name)
        .bind(gid)
        .fetch_one(&mut *tx)
        .await?;
    if taken {
        return Err(ApiError::conflict("group_exists"));
    }
    let id: i64 = sqlx::query_scalar("INSERT INTO linux_groups (name, gid) VALUES ($1, $2) RETURNING id")
        .bind(&name)
        .bind(gid)
        .fetch_one(&mut *tx)
        .await?;
    set_members(&mut tx, id, &members).await?;
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;
    st.ldap.upsert_group(&name, gid, &members).await?;
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "pk": id })))
}

pub async fn update_group(State(st): State<Shared>, viewer: Viewer, Params(p): Params<GroupP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let is_admin = viewer.is_admin();
    let mut tx = st.pool.begin().await?;
    if let Viewer::User(s) = &viewer {
        let allowed: bool = s.user.is_groupadmin
            && sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM group_admins WHERE user_id = $1 AND group_id = $2)")
                .bind(s.user.id)
                .bind(pk)
                .fetch_one(&mut *tx)
                .await?;
        if !allowed {
            return Err(ApiError::forbidden());
        }
    }
    let (old_name, old_gid): (String, i32) = sqlx::query_as("SELECT name, gid FROM linux_groups WHERE id = $1 FOR UPDATE")
        .bind(pk)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let existing = members_of(&mut tx, pk).await?;
    let members = match p.members {
        Some(m) => m,
        None => existing.clone(),
    };
    check_members(&mut tx, &members, &existing).await?;

    // Only admins may rename / renumber (group admins: members only, as before).
    let (mut name, mut gid) = (old_name.clone(), old_gid);
    if is_admin {
        if let Some(n) = p.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            if !is_valid_groupname(n) || (n != old_name && is_reserved_groupname(n)) {
                return Err(ApiError::bad("invalid_name"));
            }
            name = n.to_string();
        }
        if p.gid.is_some() {
            gid = valid_gid(p.gid)?;
        }
    }
    if name != old_name || gid != old_gid {
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM linux_groups WHERE ((name = $1 OR gid = $2) AND id <> $3) OR labadm_gid = $2)",
        )
        .bind(&name)
        .bind(gid)
        .bind(pk)
        .fetch_one(&mut *tx)
        .await?;
        if taken {
            return Err(ApiError::conflict("group_exists"));
        }
        sqlx::query("UPDATE linux_groups SET name = $2, gid = $3 WHERE id = $1")
            .bind(pk)
            .bind(&name)
            .bind(gid)
            .execute(&mut *tx)
            .await?;
        if name != old_name && db::get_setting(&mut *tx, "gid").await?.as_deref() == Some(old_name.as_str()) {
            db::set_setting(&mut *tx, "gid", &name).await?;
        }
    }
    set_members(&mut tx, pk, &members).await?;
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;

    if name != old_name {
        st.ldap.rename_group(&old_name, &name).await?;
        crate::labadm::lab_renamed(&mut tx, &st.ldap, pk, &old_name).await?;
    }
    st.ldap.upsert_group(&name, gid, &members).await?;
    if gid != old_gid {
        // primary members: new gidNumber + home ownership
        let ids: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM linux_accounts WHERE group_id = $1")
            .bind(pk)
            .fetch_all(&mut *tx)
            .await?;
        for id in ids {
            if let Some(a) = super::common::account(&mut *tx, id).await? {
                st.ldap.upsert_user(&a.ldap_user()?, None, false).await?;
                crate::nodeops::enqueue_home(&mut tx, crate::nodeops::HomeOp::Provision { user_id: id }).await?;
            }
        }
    }
    tx.commit().await?;
    Ok(success())
}

pub async fn delete_group(State(st): State<Shared>, _a: Admin, Params(p): Params<GroupP>) -> ApiResult<Json<Value>> {
    let pk = p.pk.ok_or_else(|| ApiError::bad("missing_fields"))?;
    let mut tx = st.pool.begin().await?;
    let name: String = sqlx::query_scalar("SELECT name FROM linux_groups WHERE id = $1 FOR UPDATE")
        .bind(pk)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let in_use: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM linux_accounts WHERE group_id = $1)")
        .bind(pk)
        .fetch_one(&mut *tx)
        .await?;
    if in_use || db::get_setting(&mut *tx, "gid").await?.as_deref() == Some(name.as_str()) {
        return Err(ApiError::conflict("group_in_use"));
    }
    sqlx::query("DELETE FROM linux_groups WHERE id = $1").bind(pk).execute(&mut *tx).await?;
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;
    st.ldap.delete_group(&name).await?;
    crate::labadm::lab_deleted(&st.ldap, &name).await?;
    tx.commit().await?;
    Ok(success())
}
