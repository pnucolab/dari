//! External OAuth access for group admins (portal): the API scopes reserved to groups they
//! administer, the clients that hold them, self-registration on/off and blocking a client.
//!
//! A group admin manages a scope only if every group it is reserved to is one of theirs, so a
//! scope shared with another group stays with the DARI admins.

use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{FromRow, PgConnection};

use crate::db;
use crate::error::{ApiError, ApiResult, success};
use crate::state::Shared;
use crate::web::params::{Params, lenient};
use crate::web::session::{Authed, CurrentUser};

#[derive(FromRow)]
struct ScopeRow {
    id: i64,
    scope: String,
    name: String,
    audience: String,
    self_registration: bool,
    allowed_groups: Vec<i64>,
}

#[derive(Serialize, FromRow)]
pub struct ClientOut {
    id: i64,
    client_id: String,
    name: String,
    redirect_uris: Vec<String>,
    self_registered: bool,
    created_at: DateTime<Utc>,
    users: i64,
    last_used: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct ScopeOut {
    id: i64,
    scope: String,
    name: String,
    audience: String,
    self_registration: bool,
    groups: Vec<String>,
    clients: Vec<ClientOut>,
}

/// Groups (ids) the user administers; none for guests.
async fn admin_groups(conn: &mut PgConnection, user: &CurrentUser) -> sqlx::Result<Vec<i64>> {
    if user.is_guest() {
        return Ok(vec![]);
    }
    sqlx::query_scalar("SELECT group_id FROM group_admins WHERE user_id = $1").bind(user.id).fetch_all(conn).await
}

macro_rules! managed {
    () => {
        "SELECT id, scope, name, audience, self_registration, allowed_groups FROM oauth_scopes
     WHERE allowed_groups IS NOT NULL AND cardinality(allowed_groups) > 0 AND allowed_groups <@ $1::bigint[]"
    };
}

async fn managed_scope(conn: &mut PgConnection, groups: &[i64], id: i64) -> ApiResult<ScopeRow> {
    sqlx::query_as::<_, ScopeRow>(concat!(managed!(), " AND id = $2 FOR UPDATE"))
        .bind(groups)
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// `GET /api/group/oauth`
pub async fn list(State(st): State<Shared>, Authed(s): Authed) -> ApiResult<Json<Vec<ScopeOut>>> {
    let mut conn = st.pool.acquire().await?;
    let groups = admin_groups(&mut conn, &s.user).await?;
    if groups.is_empty() {
        return Err(ApiError::forbidden());
    }
    let scopes: Vec<ScopeRow> =
        sqlx::query_as(concat!(managed!(), " ORDER BY scope")).bind(&groups).fetch_all(&mut *conn).await?;
    let mut out = Vec::with_capacity(scopes.len());
    for sc in scopes {
        let names: Vec<String> = sqlx::query_scalar("SELECT name FROM linux_groups WHERE id = ANY($1) ORDER BY name")
            .bind(&sc.allowed_groups)
            .fetch_all(&mut *conn)
            .await?;
        let clients: Vec<ClientOut> = sqlx::query_as(
            "SELECT c.id, c.client_id, c.name, c.redirect_uris, c.self_registered, c.created_at,
                    (SELECT count(*) FROM oauth_consents k
                      WHERE k.client_id = c.id AND $2 = ANY(string_to_array(k.scope, ' '))) AS users,
                    (SELECT max(t.created_at) FROM oauth_tokens t
                      WHERE t.client_id = c.id AND $2 = ANY(string_to_array(t.scope, ' '))) AS last_used
             FROM oauth_clients c WHERE $1 = ANY(c.api_scopes) ORDER BY c.created_at",
        )
        .bind(sc.id)
        .bind(&sc.scope)
        .fetch_all(&mut *conn)
        .await?;
        out.push(ScopeOut {
            id: sc.id,
            scope: sc.scope,
            name: sc.name,
            audience: sc.audience,
            self_registration: sc.self_registration,
            groups: names,
            clients,
        });
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct ScopeP {
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    scope_id: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    self_registration: Option<bool>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    client: Option<i64>,
}

/// `PUT /api/group/oauth {scope_id, self_registration}`
pub async fn update(State(st): State<Shared>, Authed(s): Authed, Params(p): Params<ScopeP>) -> ApiResult<Json<Value>> {
    let (Some(id), Some(on)) = (p.scope_id, p.self_registration) else {
        return Err(ApiError::bad("missing_fields"));
    };
    let mut tx = st.pool.begin().await?;
    let groups = admin_groups(&mut tx, &s.user).await?;
    let sc = managed_scope(&mut tx, &groups, id).await?;
    sqlx::query("UPDATE oauth_scopes SET self_registration = $2 WHERE id = $1").bind(id).bind(on).execute(&mut *tx).await?;
    if on != sc.self_registration {
        let what = if on { "on" } else { "off" };
        db::add_log(&mut *tx, s.user.id, "SSO", &format!("OAuth self-registration for {} turned {what}", sc.scope)).await?;
    }
    tx.commit().await?;
    Ok(success())
}

/// `DELETE /api/group/oauth {scope_id, client}`: the client loses the scope, its grants, codes
/// and tokens for it; a self-registered client left without API scopes is deleted.
pub async fn block(State(st): State<Shared>, Authed(s): Authed, Params(p): Params<ScopeP>) -> ApiResult<Json<Value>> {
    let (Some(id), Some(client)) = (p.scope_id, p.client) else {
        return Err(ApiError::bad("missing_fields"));
    };
    let mut tx = st.pool.begin().await?;
    let groups = admin_groups(&mut tx, &s.user).await?;
    let sc = managed_scope(&mut tx, &groups, id).await?;
    let row: Option<(String, String, bool, Vec<i64>)> = sqlx::query_as(
        "UPDATE oauth_clients SET api_scopes = array_remove(api_scopes, $2)
         WHERE id = $1 AND $2 = ANY(api_scopes)
         RETURNING client_id, name, self_registered, api_scopes",
    )
    .bind(client)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let (client_id, name, self_registered, left) = row.ok_or_else(ApiError::not_found)?;
    for sql in [
        "DELETE FROM oauth_codes WHERE client_id = $1 AND $2 = ANY(string_to_array(scope, ' '))",
        "UPDATE oauth_tokens SET revoked_at = now()
         WHERE client_id = $1 AND revoked_at IS NULL AND $2 = ANY(string_to_array(scope, ' '))",
        "UPDATE oauth_consents SET scope = array_to_string(array_remove(string_to_array(scope, ' '), $2), ' ')
         WHERE client_id = $1 AND $2 = ANY(string_to_array(scope, ' '))",
    ] {
        sqlx::query(sql).bind(client).bind(&sc.scope).execute(&mut *tx).await?;
    }
    let deleted = self_registered && left.is_empty();
    if deleted {
        sqlx::query("DELETE FROM oauth_clients WHERE id = $1").bind(client).execute(&mut *tx).await?;
    }
    let name: String = name.chars().filter(|c| !c.is_control()).take(100).collect();
    let tail = if deleted { "; client deleted" } else { "" };
    db::add_log(&mut *tx, s.user.id, "SSO", &format!("OAuth access to {} removed from {name} ({client_id}){tail}", sc.scope))
        .await?;
    tx.commit().await?;
    Ok(success())
}
