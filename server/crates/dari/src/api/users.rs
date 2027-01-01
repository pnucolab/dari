//! users / guests / deactivated / user PATCH+DELETE / guest / transfer / logs / groupadmin(s)

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::FromRow;

use super::common::{self, UserFilter, UserOut};
use crate::crypto;
use crate::db;
use crate::error::{ApiError, ApiResult, success};
use crate::jobs;
use crate::ldap::GuestSync;
use crate::state::Shared;
use crate::validate::{check_password_policy, is_guest_username, is_valid_email, is_valid_username};
use crate::web::params::{Params, lenient};
use crate::web::session::{self, Admin, Authed, Superuser};

const STA_GUEST: &str = "게스트";

pub async fn users(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<UserOut>>> {
    Ok(Json(common::fetch_users(&st.pool, UserFilter::ActiveRegular).await?))
}

pub async fn guests(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<UserOut>>> {
    Ok(Json(common::fetch_users(&st.pool, UserFilter::ActiveGuests).await?))
}

pub async fn deactivated(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<UserOut>>> {
    Ok(Json(common::fetch_users(&st.pool, UserFilter::Deactivated).await?))
}

#[derive(FromRow)]
struct TargetUser {
    id: i64,
    username: String,
    kind: String,
    is_superuser: bool,
    is_active: bool,
}

async fn target(conn: &mut sqlx::PgConnection, username: &str) -> ApiResult<TargetUser> {
    sqlx::query_as("SELECT id, username, kind, is_superuser, is_active FROM users WHERE username = $1 FOR UPDATE")
        .bind(username)
        .fetch_optional(conn)
        .await?
        .ok_or_else(ApiError::not_found)
}

async fn email_free(conn: &mut sqlx::PgConnection, email: &str, except: i64) -> ApiResult<()> {
    if email.is_empty() {
        return Ok(());
    }
    if !is_valid_email(email) {
        return Err(ApiError::bad("invalid_email"));
    }
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE lower(email) = lower($1) AND id <> $2)")
        .bind(email)
        .bind(except)
        .fetch_one(conn)
        .await?;
    if taken {
        return Err(ApiError::conflict("email_in_use"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// PATCH /api/user

#[derive(Deserialize)]
pub struct PatchUserP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    linuxid: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    linuxuid: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    linuxgroup: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    email: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    staff: Option<bool>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    otp: Option<bool>,
    #[serde(default, deserialize_with = "lenient::nullable_string")]
    date_expire: Option<Option<String>>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    pw: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    institute: Option<String>,
    #[serde(default, deserialize_with = "lenient::nullable_string")]
    date_of_birth: Option<Option<String>>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    reference: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    mobile: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    is_active: Option<bool>,
}

fn nonempty(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

#[derive(Deserialize)]
pub struct OtpLinkP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
}

/// Mail the user an OTP setup link (1 hour): an account without an OTP, or a lost phone (the old
/// OTP keeps working until the new one is set up).
pub async fn send_otp_link(
    State(st): State<Shared>,
    a: Admin,
    headers: HeaderMap,
    Params(p): Params<OtpLinkP>,
) -> ApiResult<Json<Value>> {
    let username = nonempty(&p.username).ok_or_else(|| ApiError::bad("missing_fields"))?.to_string();
    let mut tx = st.pool.begin().await?;
    let u = target(&mut tx, &username).await?;
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1").bind(u.id).fetch_one(&mut *tx).await?;
    if email.trim().is_empty() {
        return Err(ApiError::bad("no_email"));
    }
    let token = super::auth::create_token(&mut tx, u.id, super::auth::OTP_SETUP, 1).await?;
    let (subject, body) = crate::mail::otp_setup_mail(&st.cfg.public_url, &token, &common::lang(&headers));
    crate::mail::enqueue(&mut *tx, &st.keys, &email, &subject, &body).await?;
    db::add_log(&mut *tx, u.id, "Portal", "OTP setup link sent by an admin.").await?;
    tx.commit().await?;
    tracing::info!(user = username, admin = a.0.username, "OTP setup link sent");
    Ok(success())
}

pub async fn patch_user(State(st): State<Shared>, _a: Admin, Params(p): Params<PatchUserP>) -> ApiResult<Json<Value>> {
    let username = nonempty(&p.username).ok_or_else(|| ApiError::bad("missing_fields"))?.to_string();
    let mut tx = st.pool.begin().await?;
    let u = target(&mut tx, &username).await?;
    let mut acct = common::account(&mut *tx, u.id).await?;
    let mut acl_changed = false;

    if let Some(email) = p.email.as_deref() {
        let email = email.trim();
        email_free(&mut tx, email, u.id).await?;
        // a guest's email is entered by the admin: it counts as verified
        sqlx::query(
            "UPDATE users SET email = $2,
                email_verified = CASE WHEN kind = 'guest' THEN $2 <> '' ELSE email_verified END
             WHERE id = $1",
        )
        .bind(u.id)
        .bind(email)
        .execute(&mut *tx)
        .await?;
    }

    // Linux account: name / uid / primary group
    let linux_change = nonempty(&p.linuxid).is_some() || p.linuxuid.is_some() || nonempty(&p.linuxgroup).is_some();
    if linux_change {
        let Some(old) = acct.clone() else { return Err(ApiError::bad("no_linux_account")) };
        let new_name = nonempty(&p.linuxid).unwrap_or(&old.username).to_string();
        // `guestN` names belong to guest accounts (VPN / ou=guests)
        if !is_valid_username(&new_name) || (new_name != old.username && is_guest_username(&new_name)) {
            return Err(ApiError::bad("invalid_username"));
        }
        if new_name != old.username {
            let taken: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM linux_accounts WHERE username = $1 AND user_id <> $2)",
            )
            .bind(&new_name)
            .bind(u.id)
            .fetch_one(&mut *tx)
            .await?;
            if taken {
                return Err(ApiError::conflict("linux_username_exists"));
            }
        }
        let new_uid = match p.linuxuid {
            Some(n) => i32::try_from(n).ok().filter(|n| *n >= 1000).ok_or_else(|| ApiError::bad("invalid_uid"))?,
            None => old.uid,
        };
        if new_uid != old.uid {
            let taken: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM linux_accounts WHERE uid = $1 AND user_id <> $2)")
                    .bind(new_uid)
                    .bind(u.id)
                    .fetch_one(&mut *tx)
                    .await?;
            if taken {
                return Err(ApiError::conflict("uid_exists"));
            }
        }
        let new_group = match nonempty(&p.linuxgroup) {
            Some(g) => sqlx::query_scalar::<_, i64>("SELECT id FROM linux_groups WHERE name = $1")
                .bind(g)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| ApiError::bad("unknown_group"))
                .map(Some)?,
            None => old.group_id,
        };
        sqlx::query("UPDATE linux_accounts SET username = $2, uid = $3, group_id = $4 WHERE user_id = $1")
            .bind(u.id)
            .bind(&new_name)
            .bind(new_uid)
            .bind(new_group)
            .execute(&mut *tx)
            .await?;
        let renamed = new_name != old.username;
        if renamed {
            sqlx::query("UPDATE linux_group_members SET username = $2 WHERE username = $1")
                .bind(&old.username)
                .bind(&new_name)
                .execute(&mut *tx)
                .await?;
        }
        let new = common::account(&mut *tx, u.id).await?.ok_or_else(ApiError::not_found)?;
        let ldap_user = new.ldap_user()?;
        if renamed {
            st.ldap.rename_user(&old.username, &ldap_user).await?;
            // memberUid values of the groups the user is a secondary member of
            let groups: Vec<(i64, String, i32)> = sqlx::query_as(
                "SELECT g.id, g.name, g.gid FROM linux_groups g JOIN linux_group_members m ON m.group_id = g.id WHERE m.username = $1",
            )
            .bind(&new_name)
            .fetch_all(&mut *tx)
            .await?;
            for (gid_id, gname, gid) in groups {
                let members = super::groups::members_of(&mut tx, gid_id).await?;
                st.ldap.upsert_group(&gname, gid, &members).await?;
            }
            let labs = crate::labadm::labs_of_user(&mut tx, u.id).await?;
            crate::labadm::sync_labs(&mut tx, &st.ldap, labs).await?;
            crate::nodeops::enqueue_home(&mut tx, crate::nodeops::HomeOp::Rename { old: old.username.clone(), new: new_name.clone() })
                .await?;
            // VPN secret file follows the Linux name
            let has_vpn: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM vpn WHERE user_id = $1 AND totp_secret_enc IS NOT NULL)",
            )
            .bind(u.id)
            .fetch_one(&mut *tx)
            .await?;
            jobs::enqueue(&mut *tx, jobs::AGENT, jobs::VPN_REVOKE, json!({ "username": old.username })).await?;
            if has_vpn {
                jobs::enqueue(&mut *tx, jobs::AGENT, jobs::VPN_WRITE_SECRET, json!({ "user_id": u.id })).await?;
            }
        } else {
            st.ldap.upsert_user(&ldap_user, None, false).await?;
        }
        if new.uid != old.uid || new.gid != old.gid {
            crate::nodeops::enqueue_home(&mut tx, crate::nodeops::HomeOp::Provision { user_id: u.id }).await?;
        }
        acct = Some(new);
        acl_changed = true;
    }

    if let Some(pw) = p.pw.as_deref().filter(|s| !s.is_empty()) {
        if u.kind == "guest" {
            check_password_policy(pw, &u.username).map_err(ApiError::bad)?;
            super::auth::set_guest_password(&mut tx, &st, u.id, pw).await?;
        } else {
            let a = acct.as_ref().ok_or_else(|| ApiError::bad("no_linux_account"))?;
            check_password_policy(pw, &a.username).map_err(ApiError::bad)?;
            common::ldap_set_password(&st, a, pw).await?;
        }
        session::delete_all_for_user(&mut *tx, u.id).await?;
        db::add_log(&mut *tx, u.id, "Portal", "Password reset by admin.").await?;
    }

    if let Some(staff) = p.staff {
        if u.is_superuser && !staff {
            return Err(ApiError::bad("superuser"));
        }
        sqlx::query("UPDATE users SET is_staff = $2 WHERE id = $1").bind(u.id).bind(staff).execute(&mut *tx).await?;
    }

    // otp=true cannot create a secret for someone else (the user enrols via /api/qr): no-op.
    if p.otp == Some(false) {
        let name = common::vpn_name(&mut *tx, u.id).await?;
        common::revoke_vpn(&mut tx, u.id, name.as_deref()).await?;
    }

    if let Some(d) = &p.date_expire {
        let d = common::opt_date(d)?;
        sqlx::query("UPDATE users SET date_expire = $2 WHERE id = $1").bind(u.id).bind(d).execute(&mut *tx).await?;
    }
    if let Some(name) = nonempty(&p.name) {
        let name: String = name.chars().take(150).collect();
        sqlx::query("UPDATE users SET name = $2 WHERE id = $1").bind(u.id).bind(name).execute(&mut *tx).await?;
        if st.cfg.scim.is_some() {
            jobs::scim_sync(&mut *tx).await?;
        }
    }
    if u.kind == "guest" {
        update_guest_info(&mut tx, u.id, &p.institute, &p.date_of_birth, &p.reference, &p.mobile).await?;
    }

    let mut guest_lock = None;
    if let Some(active) = p.is_active {
        if !active && u.is_active {
            if u.is_superuser {
                return Err(ApiError::bad("cannot_deactivate"));
            }
            common::deactivate(&mut tx, &st.ldap, u.id, None).await?;
            db::add_log(&mut *tx, u.id, "Portal", "Account deactivated by admin.").await?;
            acl_changed = true;
        } else if active {
            sqlx::query("UPDATE users SET is_active = true, date_expire = NULL, date_removal = NULL WHERE id = $1")
                .bind(u.id)
                .execute(&mut *tx)
                .await?;
            if let Some(a) = &acct {
                st.ldap.unlock(&a.username).await?;
                if a.provisioned_at.is_none() {
                    crate::nodeops::enqueue_home(&mut tx, crate::nodeops::HomeOp::Provision { user_id: u.id }).await?;
                }
            }
            if !u.is_active {
                db::add_log(&mut *tx, u.id, "Portal", "Account activated by admin.").await?;
            }
            guest_lock = Some(false);
            acl_changed = true;
        }
    }

    if u.kind == "guest" {
        // ou=guests entry: mail, lock state (and the password, if it was not just set above)
        common::sync_guest_ldap(&mut tx, &st.ldap, u.id, guest_lock).await?;
    }

    if acl_changed {
        jobs::regen_acl(&mut *tx).await?;
        jobs::policy_sync(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(success())
}

async fn update_guest_info(
    tx: &mut sqlx::PgConnection,
    user_id: i64,
    institute: &Option<String>,
    date_of_birth: &Option<Option<String>>,
    reference: &Option<String>,
    mobile: &Option<String>,
) -> ApiResult<()> {
    sqlx::query("INSERT INTO guest_info (user_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    let clip = |v: &Option<String>| v.as_ref().map(|s| s.trim().chars().take(255).collect::<String>());
    let dob: Option<Option<NaiveDate>> = match date_of_birth {
        Some(d) => Some(common::opt_date(d)?),
        None => None,
    };
    sqlx::query(
        "UPDATE guest_info SET
            institute = COALESCE($2, institute),
            reference = COALESCE($3, reference),
            mobile = COALESCE($4, mobile),
            date_of_birth = CASE WHEN $5 THEN $6 ELSE date_of_birth END
         WHERE user_id = $1",
    )
    .bind(user_id)
    .bind(clip(institute))
    .bind(clip(reference))
    .bind(clip(mobile))
    .bind(dob.is_some())
    .bind(dob.flatten())
    .execute(&mut *tx)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// DELETE /api/user  (deactivate now + queued removal)

#[derive(Deserialize)]
pub struct UsernameP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
}

pub async fn delete_user(State(st): State<Shared>, Admin(me): Admin, Params(p): Params<UsernameP>) -> ApiResult<Json<Value>> {
    let username = nonempty(&p.username).ok_or_else(|| ApiError::bad("missing_fields"))?.to_string();
    let mut tx = st.pool.begin().await?;
    let u = target(&mut tx, &username).await?;
    if u.is_superuser {
        return Err(ApiError::bad("cannot_delete"));
    }
    common::deactivate(&mut tx, &st.ldap, u.id, Some(common::today())).await?;
    jobs::enqueue(&mut *tx, jobs::AGENT, jobs::USER_REMOVE, json!({ "user_id": u.id })).await?;
    jobs::regen_acl(&mut *tx).await?;
    tx.commit().await?;
    tracing::warn!("user {username} queued for removal by admin {}", me.username);
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// POST /api/guest

#[derive(Deserialize)]
pub struct GuestP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    pw: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    email: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    institute: Option<String>,
    #[serde(default, deserialize_with = "lenient::nullable_string")]
    date_of_birth: Option<Option<String>>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    reference: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    mobile: Option<String>,
    #[serde(default, deserialize_with = "lenient::nullable_string")]
    date_expire: Option<Option<String>>,
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    otp: Option<bool>,
}

pub async fn guest(State(st): State<Shared>, _a: Admin, Params(p): Params<GuestP>) -> ApiResult<Json<Value>> {
    let mut tx = st.pool.begin().await?;
    let pw = p.pw.clone().unwrap_or_default();
    let email = p.email.as_deref().map(str::trim).map(str::to_string);
    let name: Option<String> = nonempty(&p.name).map(|n| n.chars().take(150).collect());

    let (user_id, username) = match nonempty(&p.username) {
        Some(username) => {
            let u = target(&mut tx, username).await?;
            if u.kind != "guest" {
                return Err(ApiError::bad("not_a_guest"));
            }
            if !pw.is_empty() {
                check_password_policy(&pw, &u.username).map_err(ApiError::bad)?;
                let h = crypto::hash_password(&pw)?;
                sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1").bind(u.id).bind(h).execute(&mut *tx).await?;
                session::delete_all_for_user(&mut *tx, u.id).await?;
            }
            if p.otp != Some(true) {
                // old semantics: saving a guest without `otp` drops its VPN/OTP enrolment
                let name = common::vpn_name(&mut *tx, u.id).await?;
                if common::revoke_vpn(&mut tx, u.id, None).await? && let Some(n) = name {
                    jobs::enqueue(&mut *tx, jobs::AGENT, jobs::VPN_REVOKE, json!({ "username": n })).await?;
                    jobs::policy_sync(&mut *tx).await?;
                }
            }
            if let Some(n) = &name {
                sqlx::query("UPDATE users SET name = $2 WHERE id = $1").bind(u.id).bind(n).execute(&mut *tx).await?;
                if st.cfg.scim.is_some() {
                    jobs::scim_sync(&mut *tx).await?;
                }
            }
            if let Some(e) = &email {
                email_free(&mut tx, e, u.id).await?;
                // entered by the admin: counts as verified
                sqlx::query("UPDATE users SET email = $2, email_verified = ($2 <> '') WHERE id = $1")
                    .bind(u.id)
                    .bind(e)
                    .execute(&mut *tx)
                    .await?;
            }
            (u.id, u.username)
        }
        None => {
            if pw.is_empty() {
                return Err(ApiError::bad("missing_fields"));
            }
            if let Some(e) = &email {
                email_free(&mut tx, e, 0).await?;
            }
            // Serialize guest creation; next number = max existing + 1 (no collisions after deletions).
            sqlx::query("SELECT pg_advisory_xact_lock(4243)").execute(&mut *tx).await?;
            let next: i64 = sqlx::query_scalar(
                "SELECT COALESCE(max(substring(username from 6)::bigint), 0) + 1 FROM users WHERE username ~ '^guest[0-9]{1,15}$'",
            )
            .fetch_one(&mut *tx)
            .await?;
            let username = format!("guest{next}");
            check_password_policy(&pw, &username).map_err(ApiError::bad)?;
            let h = crypto::hash_password(&pw)?;
            // an email entered by the admin counts as verified
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO users (username, email, name, sta, kind, is_active, email_verified, password_hash)
                 VALUES ($1, $2, $3, $4, 'guest', true, $2 <> '', $5) RETURNING id",
            )
            .bind(&username)
            .bind(email.clone().unwrap_or_default())
            .bind(name.clone().unwrap_or_default())
            .bind(STA_GUEST)
            .bind(h)
            .fetch_one(&mut *tx)
            .await?;
            (id, username)
        }
    };
    if let Some(d) = &p.date_expire {
        let d = common::opt_date(d)?;
        sqlx::query("UPDATE users SET date_expire = $2 WHERE id = $1").bind(user_id).bind(d).execute(&mut *tx).await?;
    }
    update_guest_info(&mut tx, user_id, &p.institute, &p.date_of_birth, &p.reference, &p.mobile).await?;
    // ou=guests entry (VPN password check): created / password and mail mirrored from the DB
    let created = common::sync_guest_ldap(&mut tx, &st.ldap, user_id, None).await? == Some(GuestSync::Created);
    if let Err(e) = tx.commit().await {
        if created {
            let _ = st.ldap.delete_guest(&username).await;
        }
        return Err(e.into());
    }
    Ok(Json(json!({ "success": true, "username": username })))
}

// ---------------------------------------------------------------------------------------------
// POST /api/transfer

#[derive(Deserialize)]
pub struct TransferP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username_from: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_string")]
    username_to: Option<String>,
}

/// Move the VPN enrolment and the Linux account (with home) of `from` to `to`. If `to` already had a
/// Linux account, its home is moved into the transferred home as `<to>-backup` and the account removed.
pub async fn transfer(State(st): State<Shared>, Admin(me): Admin, Params(p): Params<TransferP>) -> ApiResult<Json<Value>> {
    let from_name = nonempty(&p.username_from).ok_or_else(|| ApiError::bad("missing_fields"))?.to_string();
    let to_name = nonempty(&p.username_to).ok_or_else(|| ApiError::bad("missing_fields"))?.to_string();
    if from_name == to_name {
        return Err(ApiError::bad("same_user"));
    }
    let mut tx = st.pool.begin().await?;
    let from = target(&mut tx, &from_name).await?;
    let to = target(&mut tx, &to_name).await?;
    let from_acct = common::account(&mut *tx, from.id).await?;
    let to_acct = common::account(&mut *tx, to.id).await?;

    // VPN name of `from` before anything moves (Linux name, or guestN)
    let from_vpn_name = common::vpn_name(&mut *tx, from.id).await?;
    let to_vpn_name = common::vpn_name(&mut *tx, to.id).await?;

    // VPN enrolment
    let from_vpn: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM vpn WHERE user_id = $1)")
        .bind(from.id)
        .fetch_one(&mut *tx)
        .await?;
    if from_vpn {
        common::revoke_vpn(&mut tx, to.id, to_vpn_name.as_deref()).await?;
        sqlx::query("UPDATE vpn SET user_id = $2 WHERE user_id = $1").bind(from.id).bind(to.id).execute(&mut *tx).await?;
    }

    if let Some(fa) = &from_acct {
        if let Some(ta) = &to_acct {
            let gid = fa.gid.ok_or_else(|| ApiError::conflict("no_primary_group"))?;
            crate::nodeops::enqueue_home(
                &mut tx,
                crate::nodeops::HomeOp::Transfer { from: fa.username.clone(), to: ta.username.clone(), uid: fa.uid, gid },
            )
            .await?;
            sqlx::query("DELETE FROM linux_group_members WHERE username = $1").bind(&ta.username).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM linux_accounts WHERE user_id = $1").bind(to.id).execute(&mut *tx).await?;
            st.ldap.delete_user(&ta.username).await?;
        }
        sqlx::query("UPDATE linux_accounts SET user_id = $2 WHERE user_id = $1")
            .bind(from.id)
            .bind(to.id)
            .execute(&mut *tx)
            .await?;
    }
    if from_vpn {
        // the secret file follows the VPN name of `to` after the move
        let new_name = common::vpn_name(&mut *tx, to.id).await?;
        if let Some(old) = &from_vpn_name
            && Some(old) != new_name.as_ref()
        {
            jobs::enqueue(&mut *tx, jobs::AGENT, jobs::VPN_REVOKE, json!({ "username": old })).await?;
        }
        jobs::enqueue(&mut *tx, jobs::AGENT, jobs::VPN_WRITE_SECRET, json!({ "user_id": to.id })).await?;
    }
    // labadm memberUid follows the Linux account
    let mut labs = crate::labadm::labs_of_user(&mut tx, from.id).await?;
    labs.extend(crate::labadm::labs_of_user(&mut tx, to.id).await?);
    crate::labadm::sync_labs(&mut tx, &st.ldap, labs).await?;
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;
    let note = format!("Account transferred from {from_name} by admin {}.", me.username);
    db::add_log(&mut *tx, to.id, "Portal", &note).await?;
    tx.commit().await?;
    Ok(success())
}

// ---------------------------------------------------------------------------------------------
// GET /api/logs

#[derive(Deserialize)]
pub struct LogsP {
    #[serde(default, deserialize_with = "lenient::opt_bool")]
    all: Option<bool>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    page: Option<i64>,
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    per_page: Option<i64>,
}

#[derive(Serialize, FromRow)]
struct LogOut {
    username: String,
    name: String,
    service: String,
    content: String,
    created_at: DateTime<Utc>,
}

pub async fn logs(State(st): State<Shared>, Authed(s): Authed, Params(p): Params<LogsP>) -> ApiResult<Json<Value>> {
    let page = p.page.unwrap_or(1).max(1);
    let per_page = p.per_page.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1).saturating_mul(per_page);
    // own lines only (the admin panel reviews everything via /api/admin/access-logs)
    let _ = p.all;
    let filter: Option<i64> = Some(s.user.id);
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM logs WHERE ($1::bigint IS NULL OR user_id = $1)")
        .bind(filter)
        .fetch_one(&st.pool)
        .await?;
    let items: Vec<LogOut> = sqlx::query_as(
        "SELECT u.username, u.name, l.service, l.content, l.created_at
         FROM logs l JOIN users u ON u.id = l.user_id
         WHERE ($1::bigint IS NULL OR l.user_id = $1)
         ORDER BY l.created_at DESC, l.id DESC LIMIT $2 OFFSET $3",
    )
    .bind(filter)
    .bind(per_page)
    .bind(offset)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(json!({ "items": items, "total": total, "page": page, "per_page": per_page })))
}

// ---------------------------------------------------------------------------------------------
// GET /api/user-directory: Linux user names and names of active users (member pickers)

#[derive(Serialize, FromRow)]
pub struct DirectoryOut {
    username: String,
    name: String,
}

pub async fn user_directory(State(st): State<Shared>, viewer: crate::web::admin::Viewer) -> ApiResult<Json<Vec<DirectoryOut>>> {
    if let crate::web::admin::Viewer::User(s) = &viewer
        && !s.user.is_groupadmin
    {
        return Err(ApiError::forbidden());
    }
    let rows = sqlx::query_as(
        "SELECT l.username, u.name FROM linux_accounts l JOIN users u ON u.id = l.user_id
         WHERE u.is_active ORDER BY l.username",
    )
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(rows))
}

// ---------------------------------------------------------------------------------------------
// group admins

#[derive(Serialize)]
pub struct GroupAdminOut {
    linux_username: String,
    group_names: Vec<String>,
}

pub async fn groupadmins(State(st): State<Shared>, _a: Admin) -> ApiResult<Json<Vec<GroupAdminOut>>> {
    let rows: Vec<(String, Option<Vec<String>>)> = sqlx::query_as(
        "SELECT l.username,
                array_remove(array_agg(g.name ORDER BY g.name), NULL)
         FROM users u JOIN linux_accounts l ON l.user_id = u.id
         LEFT JOIN group_admins ga ON ga.user_id = u.id
         LEFT JOIN linux_groups g ON g.id = ga.group_id
         WHERE u.is_groupadmin
         GROUP BY l.username ORDER BY l.username",
    )
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(linux_username, names)| GroupAdminOut { linux_username, group_names: names.unwrap_or_default() })
            .collect(),
    ))
}

#[derive(Deserialize)]
pub struct GroupAdminP {
    #[serde(default, deserialize_with = "lenient::opt_string")]
    linux_username: Option<String>,
    #[serde(default, deserialize_with = "lenient::opt_csv")]
    group_names: Option<Vec<String>>,
}

async fn user_by_linux(conn: &mut sqlx::PgConnection, linux: &str) -> ApiResult<i64> {
    sqlx::query_scalar("SELECT user_id FROM linux_accounts WHERE username = $1")
        .bind(linux)
        .fetch_optional(conn)
        .await?
        .ok_or_else(ApiError::not_found)
}

pub async fn set_groupadmin(State(st): State<Shared>, _a: Superuser, Params(p): Params<GroupAdminP>) -> ApiResult<Json<Value>> {
    let linux = nonempty(&p.linux_username).ok_or_else(|| ApiError::bad("missing_fields"))?.to_string();
    let names = p.group_names.unwrap_or_default();
    let mut tx = st.pool.begin().await?;
    let user_id = user_by_linux(&mut tx, &linux).await?;
    let mut labs = crate::labadm::labs_of_user(&mut tx, user_id).await?;
    sqlx::query("DELETE FROM group_admins WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?;
    for name in &names {
        let gid: i64 = sqlx::query_scalar("SELECT id FROM linux_groups WHERE name = $1")
            .bind(name)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| ApiError::bad("unknown_group"))?;
        sqlx::query("INSERT INTO group_admins (user_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(user_id)
            .bind(gid)
            .execute(&mut *tx)
            .await?;
        labs.push(gid);
    }
    sqlx::query("UPDATE users SET is_groupadmin = $2 WHERE id = $1")
        .bind(user_id)
        .bind(!names.is_empty())
        .execute(&mut *tx)
        .await?;
    if names.is_empty() {
        sqlx::query("DELETE FROM admin_accounts WHERE role = 'group' AND ldap_user = $1").bind(&linux).execute(&mut *tx).await?;
    }
    crate::labadm::sync_labs(&mut tx, &st.ldap, labs).await?;
    tx.commit().await?;
    Ok(success())
}

pub async fn delete_groupadmin(State(st): State<Shared>, _a: Superuser, Params(p): Params<GroupAdminP>) -> ApiResult<Json<Value>> {
    let linux = nonempty(&p.linux_username).ok_or_else(|| ApiError::bad("missing_fields"))?.to_string();
    let mut tx = st.pool.begin().await?;
    let user_id = user_by_linux(&mut tx, &linux).await?;
    let labs = crate::labadm::labs_of_user(&mut tx, user_id).await?;
    sqlx::query("DELETE FROM group_admins WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?;
    sqlx::query("UPDATE users SET is_groupadmin = false WHERE id = $1").bind(user_id).execute(&mut *tx).await?;
    // its admin account (role group) goes too; sessions cascade
    sqlx::query("DELETE FROM admin_accounts WHERE role = 'group' AND ldap_user = $1").bind(&linux).execute(&mut *tx).await?;
    crate::labadm::sync_labs(&mut tx, &st.ldap, labs).await?;
    tx.commit().await?;
    Ok(success())
}
