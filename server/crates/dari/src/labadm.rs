//! `labadm-<lab>` LDAP posixGroups (plan Phase 3 §4): one per linux group with at least one group
//! admin that has a Linux account; gid allocated from `LABADM_GID_RANGE` (default 90000–99999, `linux_groups.labadm_gid`),
//! `memberUid` = the admins' Linux user names. Used for `sudo` on lab-owned compute nodes and for
//! the `group:labadm-<lab>` ACL entries written by `nfssudo fixperm`.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicI32, Ordering};

use sqlx::{PgConnection, PgPool};

use crate::ldap::{LResult, Ldap};
use crate::validate::{is_valid_username, labadm_name};

pub const GID_MIN: i32 = 90000;
pub const GID_MAX: i32 = 99999;

static RANGE_MIN: AtomicI32 = AtomicI32::new(GID_MIN);
static RANGE_MAX: AtomicI32 = AtomicI32::new(GID_MAX);

/// `LABADM_GID_RANGE` (set once from the config at startup).
pub fn set_gid_range(min: i32, max: i32) {
    RANGE_MIN.store(min, Ordering::Relaxed);
    RANGE_MAX.store(max, Ordering::Relaxed);
}

pub fn gid_range() -> (i32, i32) {
    (RANGE_MIN.load(Ordering::Relaxed), RANGE_MAX.load(Ordering::Relaxed))
}

/// `"79000-79999"` -> (79000, 79999); gids below 1000 (system groups) are refused.
pub fn parse_gid_range(s: &str) -> Option<(i32, i32)> {
    let (a, b) = s.split_once('-')?;
    let (a, b): (i32, i32) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
    (1000 <= a && a <= b && b < i32::MAX).then_some((a, b))
}

/// Lowest gid in `min..=max` not in `used`.
pub fn lowest_free_gid(used: &BTreeSet<i32>, min: i32, max: i32) -> Option<i32> {
    (min..=max).find(|g| !used.contains(g))
}

/// Linux user names of the (non-guest) admins of a group.
async fn admin_names(conn: &mut PgConnection, group_id: i64) -> sqlx::Result<Vec<String>> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT l.username FROM group_admins ga JOIN users u ON u.id = ga.user_id
         JOIN linux_accounts l ON l.user_id = u.id
         WHERE ga.group_id = $1 AND u.kind <> 'guest' ORDER BY l.username",
    )
    .bind(group_id)
    .fetch_all(conn)
    .await?;
    Ok(names.into_iter().filter(|n| is_valid_username(n)).collect())
}

#[derive(Debug, thiserror::Error)]
pub enum SyncErr {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Ldap(#[from] crate::ldap::LdapErr),
    #[error("no free labadm gid in 90000-99999")]
    Exhausted,
}

impl From<SyncErr> for crate::error::ApiError {
    fn from(e: SyncErr) -> Self {
        match e {
            SyncErr::Db(e) => e.into(),
            SyncErr::Ldap(e) => e.into(),
            SyncErr::Exhausted => crate::error::ApiError::conflict("labadm_gid_exhausted"),
        }
    }
}

/// Bring one lab's `labadm_gid` and LDAP group in line with its admins (inside the caller's
/// transaction; LDAP is written before the caller commits, as elsewhere).
pub async fn sync_lab(conn: &mut PgConnection, ldap: &Ldap, group_id: i64) -> Result<(), SyncErr> {
    // serialises gid allocation
    sqlx::query("SELECT pg_advisory_xact_lock(4245)").execute(&mut *conn).await?;
    let row: Option<(String, Option<i32>)> =
        sqlx::query_as("SELECT name, labadm_gid FROM linux_groups WHERE id = $1").bind(group_id).fetch_optional(&mut *conn).await?;
    let Some((name, current)) = row else { return Ok(()) };
    let Some(group_name) = labadm_name(&name) else {
        tracing::warn!("group {name:?} cannot have a labadm group");
        return Ok(());
    };
    // a (legacy) regular group of the same name wins: never overwrite it
    let clash: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM linux_groups WHERE name = $1)")
        .bind(&group_name)
        .fetch_one(&mut *conn)
        .await?;
    let admins = if clash { vec![] } else { admin_names(conn, group_id).await? };
    if admins.is_empty() {
        if current.is_some() {
            sqlx::query("UPDATE linux_groups SET labadm_gid = NULL WHERE id = $1").bind(group_id).execute(&mut *conn).await?;
            if !clash {
                ldap.delete_group(&group_name).await?;
            }
            tracing::info!("removed {group_name}");
        }
        return Ok(());
    }
    let (min, max) = gid_range();
    let gid = match current {
        Some(g) if (min..=max).contains(&g) => g,
        _ => {
            if let Some(old) = current {
                tracing::info!("{group_name}: gid {old} is outside {min}-{max}, reallocating");
            }
            let used: BTreeSet<i32> = sqlx::query_scalar(
                "SELECT labadm_gid FROM linux_groups WHERE labadm_gid IS NOT NULL
                 UNION SELECT gid FROM linux_groups WHERE gid BETWEEN $1 AND $2",
            )
            .bind(min)
            .bind(max)
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .collect();
            let g = lowest_free_gid(&used, min, max).ok_or(SyncErr::Exhausted)?;
            sqlx::query("UPDATE linux_groups SET labadm_gid = $2 WHERE id = $1").bind(group_id).bind(g).execute(&mut *conn).await?;
            tracing::info!("allocated gid {g} for {group_name}");
            g
        }
    };
    ldap.upsert_group(&group_name, gid, &admins).await?;
    Ok(())
}

/// Sync several labs (e.g. all labs a user administered before and after a change).
pub async fn sync_labs(conn: &mut PgConnection, ldap: &Ldap, ids: impl IntoIterator<Item = i64>) -> Result<(), SyncErr> {
    let ids: BTreeSet<i64> = ids.into_iter().collect();
    for id in ids {
        sync_lab(conn, ldap, id).await?;
    }
    Ok(())
}

/// Labs (group ids) a portal user administers.
pub async fn labs_of_user(conn: &mut PgConnection, user_id: i64) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar("SELECT group_id FROM group_admins WHERE user_id = $1").bind(user_id).fetch_all(conn).await
}

/// A lab was renamed: drop the old `labadm-<old>` entry, then sync under the new name.
pub async fn lab_renamed(conn: &mut PgConnection, ldap: &Ldap, group_id: i64, old_name: &str) -> Result<(), SyncErr> {
    if let Some(old) = labadm_name(old_name) {
        let clash: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM linux_groups WHERE name = $1)")
            .bind(&old)
            .fetch_one(&mut *conn)
            .await?;
        if !clash {
            ldap.delete_group(&old).await?;
        }
    }
    sync_lab(conn, ldap, group_id).await
}

/// A lab is being deleted.
pub async fn lab_deleted(ldap: &Ldap, name: &str) -> LResult<()> {
    match labadm_name(name) {
        Some(g) => ldap.delete_group(&g).await,
        None => Ok(()),
    }
}

/// Resync: every lab, and delete `labadm-*` LDAP groups without a lab. Returns (synced, deleted).
pub async fn resync(pool: &PgPool, ldap: &Ldap) -> anyhow::Result<(usize, usize)> {
    let ids: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM linux_groups ORDER BY id").fetch_all(pool).await?;
    let mut synced = 0;
    for (id, _) in &ids {
        let mut tx = pool.begin().await?;
        sync_lab(&mut tx, ldap, *id).await?;
        tx.commit().await?;
        synced += 1;
    }
    let wanted: BTreeSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT name FROM linux_groups WHERE labadm_gid IS NOT NULL",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .filter_map(|n| labadm_name(n))
    .collect();
    let regular: BTreeSet<String> = ids.into_iter().map(|(_, n)| n).collect();
    let mut deleted = 0;
    for cn in ldap.list_cns("groups").await? {
        if crate::validate::is_valid_labadm_name(&cn) && !wanted.contains(&cn) && !regular.contains(&cn) {
            ldap.delete_group(&cn).await?;
            deleted += 1;
        }
    }
    Ok((synced, deleted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gid_allocation() {
        let (a, b) = (GID_MIN, GID_MAX);
        assert_eq!(lowest_free_gid(&BTreeSet::new(), a, b), Some(90000));
        assert_eq!(lowest_free_gid(&BTreeSet::from([90000, 90001, 90003]), a, b), Some(90002));
        let full: BTreeSet<i32> = (GID_MIN..=GID_MAX).collect();
        assert_eq!(lowest_free_gid(&full, a, b), None);
        let mut almost = full.clone();
        almost.remove(&99999);
        assert_eq!(lowest_free_gid(&almost, a, b), Some(99999));
        assert_eq!(lowest_free_gid(&full, 79000, 79999), Some(79000));
    }

    #[test]
    fn gid_range_syntax() {
        assert_eq!(parse_gid_range("79000-79999"), Some((79000, 79999)));
        assert_eq!(parse_gid_range(" 79000 - 79000 "), Some((79000, 79000)));
        for bad in ["", "79000", "79999-79000", "999-2000", "a-b", "79000-"] {
            assert_eq!(parse_gid_range(bad), None, "{bad}");
        }
    }
}
