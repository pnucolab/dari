//! Helpers shared by the API handlers: user JSON shape, account lookups, VPN revoke, deactivation.

use axum::http::HeaderMap;
use axum::http::header::COOKIE;
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use serde_json::json;
use sqlx::{FromRow, PgConnection, PgExecutor};

use crate::error::{ApiError, ApiResult};
use crate::jobs;
use crate::ldap::{GuestSync, LdapGuest, LdapUser, guest_ldap_hash};
use crate::state::AppState;

/// Ninja `UserSchema` shape (+ `mfa_enabled`).
#[derive(Serialize)]
pub struct UserOut {
    pub username: String,
    pub email: String,
    pub date_joined: DateTime<Utc>,
    pub profile: ProfileOut,
    pub guestinfo: Option<GuestOut>,
    pub vpn: Option<serde_json::Value>,
    pub linux: Option<LinuxOut>,
    pub is_active: bool,
    pub is_staff: bool,
    pub mfa_enabled: bool,
    /// Guest account (`guestN`): no Linux account; VPN / SSO with the portal username.
    pub is_guest: bool,
    /// verified by the identity plugin at registration
    pub affiliation: Option<AffiliationOut>,
}

#[derive(Serialize)]
pub struct AffiliationOut {
    pub id: String,
    pub department: String,
    pub position: String,
    pub status: String,
    pub active: bool,
    pub verified_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct ProfileOut {
    pub name: String,
    pub sta: String,
    pub date_expire: Option<NaiveDate>,
    pub date_removal: Option<NaiveDate>,
    pub is_groupadmin: bool,
}

#[derive(Serialize)]
pub struct GuestOut {
    pub institute: String,
    pub date_of_birth: Option<NaiveDate>,
    pub mobile: String,
    pub reference: String,
}

#[derive(Serialize)]
pub struct LinuxOut {
    pub username: String,
    pub group: Option<GroupShort>,
    pub uid: i32,
}

#[derive(Serialize)]
pub struct GroupShort {
    pub name: String,
}

#[derive(FromRow)]
struct UserRow {
    username: String,
    email: String,
    date_joined: DateTime<Utc>,
    name: String,
    sta: String,
    date_expire: Option<NaiveDate>,
    date_removal: Option<NaiveDate>,
    is_groupadmin: bool,
    is_active: bool,
    is_staff: bool,
    is_guest: bool,
    has_guest: bool,
    institute: Option<String>,
    date_of_birth: Option<NaiveDate>,
    mobile: Option<String>,
    reference: Option<String>,
    has_vpn: bool,
    has_secret: bool,
    linux_username: Option<String>,
    linux_uid: Option<i32>,
    linux_group: Option<String>,
    aff_id: Option<String>,
    aff_department: Option<String>,
    aff_position: Option<String>,
    aff_status: Option<String>,
    aff_active: Option<bool>,
    aff_verified_at: Option<DateTime<Utc>>,
}

impl From<UserRow> for UserOut {
    fn from(r: UserRow) -> Self {
        UserOut {
            username: r.username,
            email: r.email,
            date_joined: r.date_joined,
            profile: ProfileOut {
                name: r.name,
                sta: r.sta,
                date_expire: r.date_expire,
                date_removal: r.date_removal,
                is_groupadmin: r.is_groupadmin,
            },
            guestinfo: r.has_guest.then(|| GuestOut {
                institute: r.institute.unwrap_or_default(),
                date_of_birth: r.date_of_birth,
                mobile: r.mobile.unwrap_or_default(),
                reference: r.reference.unwrap_or_default(),
            }),
            vpn: r.has_vpn.then(|| json!({})),
            linux: match (r.linux_username, r.linux_uid) {
                (Some(username), Some(uid)) => {
                    Some(LinuxOut { username, uid, group: r.linux_group.map(|name| GroupShort { name }) })
                }
                _ => None,
            },
            is_active: r.is_active,
            is_staff: r.is_staff,
            mfa_enabled: r.has_secret,
            is_guest: r.is_guest,
            affiliation: r.aff_id.map(|id| AffiliationOut {
                id,
                department: r.aff_department.unwrap_or_default(),
                position: r.aff_position.unwrap_or_default(),
                status: r.aff_status.unwrap_or_default(),
                active: r.aff_active.unwrap_or(false),
                verified_at: r.aff_verified_at,
            }),
        }
    }
}

const USER_SELECT: &str = "SELECT u.username, u.email, u.date_joined, u.name, u.sta, u.date_expire, u.date_removal,
        u.is_groupadmin, u.is_active, u.is_staff, (u.kind = 'guest') AS is_guest,
        (g.user_id IS NOT NULL) AS has_guest, g.institute, g.date_of_birth, g.mobile, g.reference,
        (v.user_id IS NOT NULL) AS has_vpn, (v.totp_secret_enc IS NOT NULL) AS has_secret,
        l.username AS linux_username, l.uid AS linux_uid, lg.name AS linux_group,
        a.ext_id AS aff_id, a.department AS aff_department, a.position AS aff_position,
        a.status AS aff_status, a.active AS aff_active, a.verified_at AS aff_verified_at
    FROM users u
    LEFT JOIN guest_info g ON g.user_id = u.id
    LEFT JOIN vpn v ON v.user_id = u.id
    LEFT JOIN linux_accounts l ON l.user_id = u.id
    LEFT JOIN linux_groups lg ON lg.id = l.group_id
    LEFT JOIN user_affiliations a ON a.user_id = u.id";

pub enum UserFilter {
    Id(i64),
    ActiveRegular,
    ActiveGuests,
    Deactivated,
}

pub async fn fetch_users<'e>(ex: impl PgExecutor<'e>, filter: UserFilter) -> sqlx::Result<Vec<UserOut>> {
    let (clause, id) = match filter {
        UserFilter::Id(id) => ("WHERE u.id = $1", id),
        UserFilter::ActiveRegular => (
            "WHERE u.kind = 'regular' AND u.is_active AND $1 = 0 ORDER BY u.is_staff DESC, u.username, u.name",
            0,
        ),
        UserFilter::ActiveGuests => ("WHERE u.kind = 'guest' AND u.is_active AND $1 = 0 ORDER BY u.username", 0),
        UserFilter::Deactivated => ("WHERE NOT u.is_active AND $1 = 0 ORDER BY u.username", 0),
    };
    let sql = format!("{USER_SELECT} {clause}");
    let rows: Vec<UserRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql)).bind(id).fetch_all(ex).await?;
    Ok(rows.into_iter().map(UserOut::from).collect())
}

/// A user's Linux account with its primary group.
#[derive(Clone, Debug, FromRow)]
pub struct Account {
    pub username: String,
    pub uid: i32,
    pub group_id: Option<i64>,
    pub gid: Option<i32>,
    pub shell: String,
    pub provisioned_at: Option<DateTime<Utc>>,
    pub home_base: String,
}

impl Account {
    pub fn ldap_user(&self) -> ApiResult<LdapUser> {
        let gid = self.gid.ok_or_else(|| ApiError::conflict("no_primary_group"))?;
        Ok(LdapUser { username: self.username.clone(), uid: self.uid, gid, shell: self.shell.clone(), home_base: self.home_base.clone() })
    }
}

pub async fn account<'e>(ex: impl PgExecutor<'e>, user_id: i64) -> sqlx::Result<Option<Account>> {
    sqlx::query_as(
        "SELECT l.username, l.uid, l.group_id, g.gid, l.shell, l.provisioned_at,
                COALESCE((SELECT value FROM settings WHERE key = 'dari_home_mount'), '/home') AS home_base
         FROM linux_accounts l LEFT JOIN linux_groups g ON g.id = l.group_id WHERE l.user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(ex)
    .await
}

/// Set a user's LDAP password, creating the entry if it is missing (e.g. users imported from
/// Django who never logged in before the cutover).
pub async fn ldap_set_password(st: &AppState, acct: &Account, password: &str) -> ApiResult<()> {
    let hash = crate::crypto::ldap_password_hash(password)?;
    let created = st.ldap.upsert_user(&acct.ldap_user()?, Some(&hash), false).await?;
    if !created {
        st.ldap.set_password_hash(&acct.username, &hash).await?;
    }
    Ok(())
}

/// Name a user has on the VPN: `/etc/qr/<name>`, OpenVPN common name, policy `acl` and the LDAP bind
/// (`cn=<name>,ou=users` or `cn=<name>,ou=guests`). Regular users: their Linux username; guests
/// without a Linux account: the portal username (`guestN`). `None`: the user cannot use the VPN.
pub fn vpn_name_of(kind: &str, username: &str, linux_username: Option<&str>) -> Option<String> {
    match linux_username {
        Some(l) => Some(l.to_string()),
        None if kind == "guest" && crate::validate::is_guest_username(username) && crate::validate::is_valid_username(username) => {
            Some(username.to_string())
        }
        None => None,
    }
}

/// SQL expression of [`vpn_name_of`] for `users u LEFT JOIN linux_accounts l`.
pub const VPN_NAME_SQL: &str =
    "COALESCE(l.username, CASE WHEN u.kind = 'guest' AND u.username ~ '^guest[0-9]{1,26}$' THEN u.username END)";

pub async fn vpn_name<'e>(ex: impl PgExecutor<'e>, user_id: i64) -> sqlx::Result<Option<String>> {
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT u.kind, u.username, l.username FROM users u LEFT JOIN linux_accounts l ON l.user_id = u.id WHERE u.id = $1",
    )
    .bind(user_id)
    .fetch_optional(ex)
    .await?;
    Ok(row.and_then(|(kind, username, linux)| vpn_name_of(&kind, &username, linux.as_deref())))
}

/// Full VPN revoke: drop the row (secret), agent deletes /etc/qr/<name> and kills sessions.
/// `vpn_name` from [`vpn_name`].
pub async fn revoke_vpn(conn: &mut PgConnection, user_id: i64, vpn_name: Option<&str>) -> sqlx::Result<bool> {
    let deleted = sqlx::query("DELETE FROM vpn WHERE user_id = $1").bind(user_id).execute(&mut *conn).await?.rows_affected() > 0;
    if let Some(name) = vpn_name {
        jobs::enqueue(&mut *conn, jobs::AGENT, jobs::VPN_REVOKE, json!({ "username": name })).await?;
        jobs::policy_sync(&mut *conn).await?;
    }
    Ok(deleted)
}

/// Mirror a guest into `ou=guests` from the DB row (read through `conn`, so uncommitted changes of the
/// caller's transaction count): mail and `userPassword` (= `{ARGON2}` + users.password_hash).
/// `lock`: see [`crate::ldap::Ldap::sync_guest`]; inactive guests are always locked.
/// Not a guest / unknown user: `Ok(None)`.
pub async fn sync_guest_ldap(
    conn: &mut PgConnection,
    ldap: &crate::ldap::Ldap,
    user_id: i64,
    lock: Option<bool>,
) -> ApiResult<Option<GuestSync>> {
    let row: Option<(String, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT username, email, password_hash, is_active FROM users WHERE id = $1 AND kind = 'guest'",
    )
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((username, email, hash, active)) = row else { return Ok(None) };
    if !crate::validate::is_guest_username(&username) || !crate::validate::is_valid_username(&username) {
        tracing::warn!("guest {username:?} has no valid guest name; not mirrored to LDAP");
        return Ok(None);
    }
    let ldap_hash = hash.as_deref().and_then(guest_ldap_hash);
    let lock = if active { lock } else { Some(true) };
    let r = ldap.sync_guest(&LdapGuest { username, email }, ldap_hash.as_deref(), lock).await?;
    Ok(Some(r))
}

pub fn today() -> NaiveDate {
    crate::seoul_now().date_naive()
}

/// Deactivate: DB flags, LDAP lock, VPN revoke, sessions. Caller commits (LDAP first: if the lock
/// fails, the transaction is rolled back). `date_expire` becomes the deactivation date; `removal`
/// is set only for an admin's explicit removal (accounts are never removed automatically).
pub async fn deactivate(conn: &mut PgConnection, ldap: &crate::ldap::Ldap, user_id: i64, removal: Option<NaiveDate>) -> ApiResult<()> {
    sqlx::query("UPDATE users SET is_active = false, date_expire = $2, date_removal = $3 WHERE id = $1")
        .bind(user_id)
        .bind(today())
        .bind(removal)
        .execute(&mut *conn)
        .await?;
    let acct = account(&mut *conn, user_id).await?;
    let name = vpn_name(&mut *conn, user_id).await?;
    revoke_vpn(conn, user_id, name.as_deref()).await?;
    crate::web::session::delete_all_for_user(&mut *conn, user_id).await?;
    if let Some(a) = &acct {
        ldap.lock(&a.username).await?;
    }
    // guests: lock the ou=guests entry (no-op for regular users)
    sync_guest_ldap(conn, ldap, user_id, Some(true)).await?;
    Ok(())
}

pub fn lang(headers: &HeaderMap) -> String {
    for v in headers.get_all(COOKIE) {
        if let Ok(s) = v.to_str() {
            for part in s.split(';') {
                if let Some(l) = part.trim().strip_prefix("lang=") {
                    return if l == "en" { "en".into() } else { "ko".into() };
                }
            }
        }
    }
    "ko".into()
}

pub fn parse_date(s: &str) -> ApiResult<NaiveDate> {
    let s = s.trim();
    // accept "YYYY-MM-DD" and full ISO datetimes
    let d = s.get(..10).unwrap_or(s);
    NaiveDate::parse_from_str(d, "%Y-%m-%d").map_err(|_| ApiError::bad("invalid_date"))
}

pub fn opt_date(v: &Option<String>) -> ApiResult<Option<NaiveDate>> {
    match v.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => parse_date(s).map(Some),
    }
}

/// Image types accepted for the logo and the favicon.
const IMAGE_TYPES: [&str; 8] = ["png", "jpeg", "gif", "webp", "svg+xml", "x-icon", "vnd.microsoft.icon", "bmp"];

/// Logo: empty, or a base64 data URL of a common image type.
pub fn is_valid_logo(s: &str) -> bool {
    is_image_data_url(s, 8 * 1024 * 1024)
}

/// Favicon: empty, or a base64 data URL of a common image type (smaller than a logo).
pub fn is_valid_favicon(s: &str) -> bool {
    is_image_data_url(s, 2 * 1024 * 1024)
}

fn is_image_data_url(s: &str, max: usize) -> bool {
    if s.is_empty() {
        return true;
    }
    let ok_prefix = IMAGE_TYPES.iter().any(|t| s.starts_with(&format!("data:image/{t};base64,")));
    ok_prefix
        && s.len() <= max
        && s.split_once(',').is_some_and(|(_, d)| {
            d.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logo_validation() {
        assert!(is_valid_logo(""));
        assert!(is_valid_logo("data:image/png;base64,iVBORw0KGgo="));
        assert!(is_valid_logo("data:image/svg+xml;base64,PHN2Zz4="));
        assert!(!is_valid_logo("javascript:alert(1)"));
        assert!(!is_valid_logo("data:text/html;base64,PGh0bWw+"));
        assert!(!is_valid_logo("data:image/png;base64,abc\"onerror"));
        assert!(!is_valid_logo("https://example.org/logo.png"));
        assert!(is_valid_favicon("data:image/x-icon;base64,AAABAA=="));
        assert!(is_valid_favicon("data:image/vnd.microsoft.icon;base64,AAABAA=="));
        assert!(!is_valid_favicon(&format!("data:image/png;base64,{}", "A".repeat(2 * 1024 * 1024))));
    }

    #[test]
    fn vpn_names() {
        assert_eq!(vpn_name_of("regular", "alice@x", Some("alice")).as_deref(), Some("alice"));
        assert_eq!(vpn_name_of("guest", "guest7", None).as_deref(), Some("guest7"));
        assert_eq!(vpn_name_of("guest", "guest7", Some("bob")).as_deref(), Some("bob"));
        assert_eq!(vpn_name_of("regular", "carol", None), None);
        assert_eq!(vpn_name_of("guest", "visitor", None), None);
        assert_eq!(vpn_name_of("guest", "guest", None), None);
    }

    #[test]
    fn dates() {
        assert_eq!(parse_date("2027-01-31").unwrap().to_string(), "2027-01-31");
        assert_eq!(parse_date("2027-01-31T00:00:00Z").unwrap().to_string(), "2027-01-31");
        assert!(parse_date("31/01/2027").is_err());
        assert_eq!(opt_date(&Some(String::new())).unwrap(), None);
    }
}
