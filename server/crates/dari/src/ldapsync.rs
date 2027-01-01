//! DB -> LDAP synchronisation: ACL regeneration, resync (never touches passwords / locks),
//! locking of inactive accounts after the legacy import.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use sqlx::PgPool;

use crate::acl::{AclFor, AclServer, build_acls, build_acls_for};
use crate::ldap::{GuestSync, Ldap, LdapGuest, LdapUser, guest_ldap_hash};
use crate::validate::{is_guest_username, is_reserved_groupname, is_valid_groupname, is_valid_shell, is_valid_username};

/// Regenerate olcAccess (central directory) from the servers table.
pub async fn regenerate_acls(pool: &PgPool, ldap: &Ldap) -> anyhow::Result<()> {
    // deactivated accounts are visible on every node (below): make sure each is expired first
    let (expired, cleared) = ldap.sync_expiry().await?;
    if expired + cleared > 0 {
        tracing::info!("LDAP account expiry synced: {expired} deactivated accounts expired, {cleared} cleared");
    }
    let acl_servers = acl_servers(pool, None).await?;
    let rules = build_acls(ldap.base(), &acl_servers)?;
    let n = rules.len();
    ldap.apply_acls(rules).await?;
    tracing::info!("LDAP ACLs regenerated: {n} rules for {} nodes", acl_servers.len());
    crate::nodeca::install(pool, ldap).await?;
    Ok(())
}

/// olcAccess list for the replica of site `site_id`: the same rules, for the nodes of that site
/// only, identified by their NFS address (they reach the replica over the site network).
pub async fn replica_acls(pool: &PgPool, base: &str, site_id: i64) -> anyhow::Result<Vec<String>> {
    let servers = acl_servers(pool, Some(site_id)).await?;
    build_acls_for(base, &servers, AclFor::Replica)
}

/// Nodes with their visibility. `site`: only the servers of that site with an NFS address, which
/// then replaces the public address in `peername.ip`.
pub async fn acl_servers(pool: &PgPool, site: Option<i64>) -> anyhow::Result<Vec<AclServer>> {
    let servers: Vec<(i64, IpNet, bool)> = match site {
        None => sqlx::query_as("SELECT id, ip, storage FROM servers ORDER BY id").fetch_all(pool).await?,
        Some(s) => {
            sqlx::query_as("SELECT id, nfs_ip, storage FROM servers WHERE site_id = $1 AND nfs_ip IS NOT NULL ORDER BY id")
                .bind(s)
                .fetch_all(pool)
                .await?
        }
    };
    let groups: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT sg.server_id, g.id, g.name FROM server_allowed_groups sg JOIN linux_groups g ON g.id = sg.group_id",
    )
    .fetch_all(pool)
    .await?;
    let members: Vec<(i64, String)> = sqlx::query_as(
        "SELECT group_id, username FROM linux_accounts WHERE group_id IS NOT NULL
         UNION SELECT group_id, username FROM linux_group_members",
    )
    .fetch_all(pool)
    .await?;
    let mut members_by_group: HashMap<i64, Vec<String>> = HashMap::new();
    for (g, u) in members {
        members_by_group.entry(g).or_default().push(u);
    }
    // primary group of each account, so `id <user>` on a restricted node resolves its group name too
    let primaries: Vec<(String, String)> = sqlx::query_as(
        "SELECT l.username, g.name FROM linux_accounts l JOIN linux_groups g ON g.id = l.group_id",
    )
    .fetch_all(pool)
    .await?;
    let primary_of: HashMap<String, String> = primaries.into_iter().collect();
    // Deactivated accounts (former members) stay visible on every node, so the owners of their
    // files keep their names; they cannot log in (locked, and expired for logins without a
    // password, see Ldap::lock).
    let inactive: Vec<String> = sqlx::query_scalar(
        "SELECT l.username FROM linux_accounts l JOIN users u ON u.id = l.user_id WHERE NOT u.is_active",
    )
    .fetch_all(pool)
    .await?;
    let mut groups_by_server: HashMap<i64, Vec<(i64, String)>> = HashMap::new();
    for (s, gid, name) in groups {
        groups_by_server.entry(s).or_default().push((gid, name));
    }
    let acl_servers: Vec<AclServer> = servers
        .into_iter()
        .map(|(id, ip, storage)| {
            let ip: IpAddr = ip.addr();
            // a node with the storage role sees every user (the owners of the files it serves); who
            // may log in there is limited on the node itself (node config `login_users`)
            let restricted = groups_by_server.get(&id).filter(|_| !storage).map(|gs| {
                let mut users: Vec<String> =
                    gs.iter().flat_map(|(g, _)| members_by_group.get(g).cloned().unwrap_or_default()).collect();
                users.extend(inactive.iter().cloned());
                users.sort();
                users.dedup();
                let mut names: Vec<String> = gs.iter().map(|(_, n)| n.clone()).collect();
                names.extend(users.iter().filter_map(|u| primary_of.get(u).cloned()));
                names.sort();
                names.dedup();
                (users, names)
            });
            AclServer { id, ip, restricted }
        })
        .collect();
    Ok(acl_servers)
}

#[derive(Default, Debug)]
pub struct ResyncReport {
    pub users_created: usize,
    pub users_updated: usize,
    pub users_deleted: usize,
    pub groups_synced: usize,
    pub groups_deleted: usize,
    pub labadm_synced: usize,
    pub guests: GuestReport,
}

#[derive(Default, Debug)]
pub struct GuestReport {
    pub created: usize,
    pub updated: usize,
    /// Guests whose DB hash is still a legacy Django pbkdf2 hash: no entry until their next portal login.
    pub pending_legacy: usize,
    pub deleted: usize,
}

/// Mirror every guest into `ou=guests` (DB is authoritative for guest passwords): create missing
/// entries for guests with argon2 hashes, fix mail / userPassword, lock inactive guests, delete
/// entries of guests that no longer exist. Locks of active guests are left alone (ppolicy lockouts).
pub async fn sync_guests(pool: &PgPool, ldap: &Ldap) -> anyhow::Result<GuestReport> {
    let mut report = GuestReport::default();
    let guests: Vec<(String, String, Option<String>, bool)> =
        sqlx::query_as("SELECT username, email, password_hash, is_active FROM users WHERE kind = 'guest' ORDER BY id")
            .fetch_all(pool)
            .await?;
    let mut wanted = HashSet::new();
    for (username, email, hash, active) in guests {
        if !is_valid_username(&username) || !is_guest_username(&username) {
            continue;
        }
        wanted.insert(username.clone());
        let ldap_hash = hash.as_deref().and_then(guest_ldap_hash);
        let lock = (!active).then_some(true);
        match ldap.sync_guest(&LdapGuest { username, email }, ldap_hash.as_deref(), lock).await? {
            GuestSync::Created => report.created += 1,
            GuestSync::Updated => report.updated += 1,
            GuestSync::Unchanged => {}
            GuestSync::Skipped => report.pending_legacy += 1,
        }
    }
    for cn in ldap.list_cns("guests").await? {
        if !wanted.contains(&cn) && is_guest_username(&cn) && is_valid_username(&cn) {
            ldap.delete_guest(&cn).await?;
            report.deleted += 1;
        }
    }
    if report.pending_legacy > 0 {
        tracing::warn!(
            "{} guest(s) still have a legacy (pbkdf2) password hash: their LDAP entry (VPN) is created at their next portal login",
            report.pending_legacy
        );
    }
    tracing::info!("LDAP guest sync: {report:?}");
    Ok(report)
}

/// Quick check (run every minute): do the user and group entries match the DB (names only)?
/// An error (e.g. a recreated, empty directory without the base OUs) counts as drift.
pub async fn drifted(pool: &PgPool, ldap: &Ldap) -> anyhow::Result<bool> {
    let users: HashSet<String> = sqlx::query_scalar("SELECT username FROM linux_accounts")
        .fetch_all(pool)
        .await?
        .into_iter()
        .filter(|u: &String| is_valid_username(u))
        .collect();
    let groups: HashSet<String> = sqlx::query_scalar("SELECT name FROM linux_groups")
        .fetch_all(pool)
        .await?
        .into_iter()
        .filter(|g: &String| is_valid_groupname(g))
        .collect();
    let (Ok(ldap_users), Ok(ldap_groups)) = (ldap.list_cns("users").await, ldap.list_cns("groups").await) else {
        return Ok(true);
    };
    let ldap_users: HashSet<String> = ldap_users.into_iter().filter(|u| is_valid_username(u)).collect();
    let ldap_groups: HashSet<String> =
        ldap_groups.into_iter().filter(|g| is_valid_groupname(g) && !is_reserved_groupname(g)).collect();
    Ok(ldap_users != users || !groups.iter().filter(|g| !is_reserved_groupname(g)).all(|g| ldap_groups.contains(g))
        || !ldap_groups.iter().all(|g| groups.contains(g)))
}

/// Recreate missing entries and fix attributes; delete entries that are not in the DB.
/// Never writes userPassword or pwdAccountLockedTime of existing entries. Entries recreated here
/// have no password (the user must use "forgot password") and are locked if the user is inactive.
pub async fn resync(pool: &PgPool, ldap: &Ldap) -> anyhow::Result<ResyncReport> {
    ldap.ensure_base().await?;
    let mut report = ResyncReport::default();

    let accounts: Vec<(String, i32, Option<i32>, String, bool)> = sqlx::query_as(
        "SELECT l.username, l.uid, g.gid, l.shell, u.is_active
         FROM linux_accounts l JOIN users u ON u.id = l.user_id LEFT JOIN linux_groups g ON g.id = l.group_id",
    )
    .fetch_all(pool)
    .await?;
    let home_base = crate::topology::home_mount(&mut *pool.acquire().await?).await?;
    let mut wanted_users = HashSet::new();
    for (username, uid, gid, shell, active) in accounts {
        if !is_valid_username(&username) {
            continue;
        }
        // keep (never delete) the entry of an account even when it cannot be written now
        wanted_users.insert(username.clone());
        let Some(gid) = gid else {
            tracing::warn!("resync: {username} has no primary group; its LDAP entry is left as is");
            continue;
        };
        let shell = if is_valid_shell(&shell) { shell } else { "/bin/bash".into() };
        let home_base = home_base.clone();
        let created = ldap.upsert_user(&LdapUser { username: username.clone(), uid, gid, shell, home_base }, None, !active).await?;
        if created {
            report.users_created += 1;
        } else {
            report.users_updated += 1;
        }
    }
    for cn in ldap.list_cns("users").await? {
        if !wanted_users.contains(&cn) && is_valid_username(&cn) {
            ldap.delete_user(&cn).await?;
            report.users_deleted += 1;
        }
    }

    let groups: Vec<(i64, String, i32)> = sqlx::query_as("SELECT id, name, gid FROM linux_groups").fetch_all(pool).await?;
    let members: Vec<(i64, String)> = sqlx::query_as("SELECT group_id, username FROM linux_group_members ORDER BY username")
        .fetch_all(pool)
        .await?;
    let mut by_group: HashMap<i64, Vec<String>> = HashMap::new();
    for (g, u) in members {
        by_group.entry(g).or_default().push(u);
    }
    let mut wanted_groups = HashSet::new();
    for (id, name, gid) in groups {
        if !is_valid_groupname(&name) {
            continue;
        }
        wanted_groups.insert(name.clone());
        ldap.upsert_group(&name, gid, by_group.get(&id).map(Vec::as_slice).unwrap_or(&[])).await?;
        report.groups_synced += 1;
    }
    for cn in ldap.list_cns("groups").await? {
        // labadm-* groups are handled by labadm::resync below
        if !wanted_groups.contains(&cn) && is_valid_groupname(&cn) && !is_reserved_groupname(&cn) {
            ldap.delete_group(&cn).await?;
            report.groups_deleted += 1;
        }
    }

    let (labs, labadm_deleted) = crate::labadm::resync(pool, ldap).await?;
    report.labadm_synced = labs;
    report.groups_deleted += labadm_deleted;

    report.guests = sync_guests(pool, ldap).await?;

    let server_ids: HashSet<String> = sqlx::query_scalar::<_, i64>("SELECT id FROM servers")
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|id| format!("node-{id}"))
        .collect();
    for cn in ldap.list_cns("nodes").await? {
        if !server_ids.contains(&cn)
            && let Some(id) = cn.strip_prefix("node-").and_then(|n| n.parse::<i64>().ok())
        {
            ldap.delete_node(id).await?;
        }
    }
    // replication accounts of deleted sites
    let site_ids: HashSet<String> = sqlx::query_scalar::<_, i64>("SELECT id FROM sites")
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|id| format!("site-{id}"))
        .collect();
    for cn in ldap.list_cns("sites").await? {
        if !site_ids.contains(&cn)
            && let Some(id) = cn.strip_prefix("site-").and_then(|n| n.parse::<i64>().ok())
        {
            ldap.delete_site(id).await?;
        }
    }
    tracing::info!("LDAP resync: {report:?}");
    Ok(report)
}

/// After the legacy import: lock every inactive account (the old system never locked anyone).
pub async fn lock_inactive(pool: &PgPool, ldap: &Ldap) -> anyhow::Result<()> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT l.username FROM linux_accounts l JOIN users u ON u.id = l.user_id WHERE NOT u.is_active",
    )
    .fetch_all(pool)
    .await?;
    for n in &names {
        if is_valid_username(n) {
            ldap.lock(n).await?;
        }
    }
    tracing::info!("locked {} inactive LDAP accounts", names.len());
    Ok(())
}
