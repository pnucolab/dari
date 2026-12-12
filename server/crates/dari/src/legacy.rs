//! One-time import of the Django tables (same database) into the new schema, in ONE transaction,
//! then the Django tables are moved to schema `legacy` as a backup.

use anyhow::{Context, bail};
use serde_json::json;
use sqlx::{AssertSqlSafe, PgConnection, PgPool};

use crate::jobs;

async fn exists(conn: &mut PgConnection, table: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL").bind(format!("public.{table}")).fetch_one(conn).await
}

async fn exec(conn: &mut PgConnection, what: &str, sql: &'static str) -> anyhow::Result<u64> {
    let n = sqlx::query(sql).execute(&mut *conn).await.with_context(|| format!("legacy import: {what}"))?.rows_affected();
    tracing::info!("legacy import: {what}: {n} rows");
    Ok(n)
}

const DJANGO_TABLES: &str =
    "^(auth|django|account|socialaccount|dariauth|mfa|usersessions|celery|django_celery_beat|django_celery_results)_[a-z0-9_]+$";

pub async fn import_if_needed(pool: &PgPool) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(4241)").execute(&mut *tx).await?;
    if !exists(&mut tx, "auth_user").await? {
        return Ok(());
    }
    let users_empty: bool = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM users)").fetch_one(&mut *tx).await?;
    if !users_empty {
        tracing::warn!("Django tables found in schema public but the new users table is not empty; not importing");
        return Ok(());
    }
    for t in ["dariauth_profile", "dariauth_linuxinfo", "dariauth_linuxgroup", "dariauth_server", "dariauth_default"] {
        if !exists(&mut tx, t).await? {
            bail!("legacy import: Django table {t} missing (run the old Django migrations to 0003 first)");
        }
    }
    tracing::warn!("importing the Django database into the new schema (one transaction)");

    // --- sanity checks that would otherwise abort the import with a constraint error
    let dup_uids: Vec<i32> = sqlx::query_scalar(
        "SELECT uid FROM dariauth_linuxinfo WHERE user_id IS NOT NULL GROUP BY uid HAVING count(*) > 1",
    )
    .fetch_all(&mut *tx)
    .await?;
    if !dup_uids.is_empty() {
        bail!("legacy import: duplicate Linux uids {dup_uids:?}; fix them in dariauth_linuxinfo first");
    }
    let dup_gids: Vec<i32> = sqlx::query_scalar(
        "SELECT gid FROM dariauth_linuxgroup WHERE name ~ '^[a-z][a-z0-9_-]{0,30}$' GROUP BY gid HAVING count(*) > 1",
    )
    .fetch_all(&mut *tx)
    .await?;
    if !dup_gids.is_empty() {
        bail!("legacy import: duplicate group gids {dup_gids:?}; fix them in dariauth_linuxgroup first");
    }
    let bad_groups: Vec<String> =
        sqlx::query_scalar("SELECT name FROM dariauth_linuxgroup WHERE name !~ '^[a-z][a-z0-9_-]{0,30}$' OR gid <= 0")
            .fetch_all(&mut *tx)
            .await?;
    for g in &bad_groups {
        tracing::warn!("legacy import: skipping group with invalid name/gid: {g:?}");
    }
    let bad_accounts: Vec<String> = sqlx::query_scalar(
        "SELECT username FROM dariauth_linuxinfo WHERE user_id IS NOT NULL AND (username !~ '^[a-z][a-z0-9]{0,30}$' OR uid <= 0)",
    )
    .fetch_all(&mut *tx)
    .await?;
    for a in &bad_accounts {
        tracing::warn!("legacy import: skipping Linux account with invalid name/uid: {a:?}");
    }
    let dup_emails: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT lower(email) FROM auth_user WHERE email <> '' GROUP BY lower(email) HAVING count(*) > 1) d",
    )
    .fetch_one(&mut *tx)
    .await?;
    if dup_emails > 0 {
        tracing::warn!("legacy import: {dup_emails} e-mail addresses are used by several users; only the oldest account keeps it");
    }

    // --- users
    let verified = if exists(&mut tx, "account_emailaddress").await? {
        "EXISTS (SELECT 1 FROM account_emailaddress e WHERE e.user_id = a.id AND e.verified)"
    } else {
        "true"
    };
    let has_guestinfo = exists(&mut tx, "dariauth_guestinfo").await?;
    let guest_join = if has_guestinfo { "LEFT JOIN dariauth_guestinfo g ON g.user_id = a.id" } else { "" };
    let guest_cond = if has_guestinfo {
        "(g.id IS NOT NULL OR (a.username ~ '^guest[0-9]+$' AND li.id IS NULL))"
    } else {
        "(a.username ~ '^guest[0-9]+$' AND li.id IS NULL)"
    };
    let users_sql = format!(
        "INSERT INTO users (id, username, email, name, sta, kind, is_active, is_staff, is_superuser, is_groupadmin,
                            email_verified, password_hash, date_joined, last_login, date_expire, date_removal)
         SELECT a.id, a.username,
                CASE WHEN a.email <> '' AND row_number() OVER (PARTITION BY lower(a.email) ORDER BY a.id) = 1
                     THEN a.email ELSE '' END,
                COALESCE(NULLIF(p.name, ''), trim(a.first_name || ' ' || a.last_name), ''),
                COALESCE(p.sta, ''),
                CASE WHEN {guest_cond} THEN 'guest' ELSE 'regular' END,
                a.is_active, a.is_staff, a.is_superuser, COALESCE(p.is_groupadmin, false),
                {verified},
                CASE WHEN {guest_cond} AND a.password LIKE 'pbkdf2_sha256$%' THEN a.password ELSE NULL END,
                a.date_joined, a.last_login, p.date_expire, p.date_removal
         FROM auth_user a
         LEFT JOIN dariauth_profile p ON p.user_id = a.id
         LEFT JOIN dariauth_linuxinfo li ON li.user_id = a.id
         {guest_join}"
    );
    let n = sqlx::query(AssertSqlSafe(users_sql)).execute(&mut *tx).await.context("legacy import: users")?.rows_affected();
    tracing::info!("legacy import: users: {n} rows");

    if has_guestinfo {
        exec(
            &mut tx,
            "guest_info",
            "INSERT INTO guest_info (user_id, institute, date_of_birth, mobile, reference)
             SELECT user_id, COALESCE(institute, ''), date_of_birth, COALESCE(mobile, ''), COALESCE(reference, '')
             FROM dariauth_guestinfo WHERE user_id IS NOT NULL",
        )
        .await?;
    }

    // --- groups, accounts, members
    exec(
        &mut tx,
        "linux_groups",
        "INSERT INTO linux_groups (id, name, gid)
         SELECT id, name, gid FROM dariauth_linuxgroup WHERE name ~ '^[a-z][a-z0-9_-]{0,30}$' AND gid > 0",
    )
    .await?;
    exec(
        &mut tx,
        "linux_accounts",
        "INSERT INTO linux_accounts (user_id, username, uid, group_id, shell)
         SELECT li.user_id, li.username, li.uid,
                CASE WHEN li.group_id IN (SELECT id FROM linux_groups) THEN li.group_id END,
                COALESCE(NULLIF(li.shell, ''), '/bin/bash')
         FROM dariauth_linuxinfo li
         WHERE li.user_id IS NOT NULL AND li.username ~ '^[a-z][a-z0-9]{0,30}$' AND li.uid > 0",
    )
    .await?;
    let bad_members: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT trim(m) FROM dariauth_linuxgroup g CROSS JOIN LATERAL unnest(string_to_array(g.members, ',')) AS m
         WHERE trim(m) <> '' AND trim(m) !~ '^[a-z][a-z0-9]{0,30}$'",
    )
    .fetch_all(&mut *tx)
    .await?;
    for m in &bad_members {
        tracing::warn!("legacy import: dropping invalid group member name {m:?}");
    }
    exec(
        &mut tx,
        "linux_group_members",
        "INSERT INTO linux_group_members (group_id, username)
         SELECT DISTINCT g.id, trim(m) FROM dariauth_linuxgroup g
         CROSS JOIN LATERAL unnest(string_to_array(g.members, ',')) AS m
         WHERE g.id IN (SELECT id FROM linux_groups) AND trim(m) ~ '^[a-z][a-z0-9]{0,30}$'",
    )
    .await?;
    if exists(&mut tx, "dariauth_groupadmin").await? {
        exec(
            &mut tx,
            "group_admins",
            "INSERT INTO group_admins (user_id, group_id)
             SELECT DISTINCT user_id, group_id FROM dariauth_groupadmin
             WHERE group_id IN (SELECT id FROM linux_groups) AND user_id IN (SELECT id FROM users)",
        )
        .await?;
    }
    if exists(&mut tx, "dariauth_vpninfo").await? {
        exec(
            &mut tx,
            "vpn (secrets follow via totp.import)",
            "INSERT INTO vpn (user_id) SELECT DISTINCT user_id FROM dariauth_vpninfo
             WHERE user_id IN (SELECT id FROM users) ON CONFLICT DO NOTHING",
        )
        .await?;
    }

    // --- servers (api key: sha256 of the hyphenated lower-case UUID, so installed nodes keep working)
    exec(
        &mut tx,
        "servers",
        "INSERT INTO servers (id, domainname, ip, port, visible, server_type, api_key_hash)
         SELECT id, domainname, ip::inet, CASE WHEN port BETWEEN 1 AND 65535 THEN port END, visible,
                CASE WHEN server_type IN ('compute', 'storage') THEN server_type ELSE 'compute' END,
                sha256(convert_to(lower(api_key::text), 'UTF8'))
         FROM dariauth_server",
    )
    .await?;
    if exists(&mut tx, "dariauth_server_allowed_groups").await? {
        exec(
            &mut tx,
            "server_allowed_groups",
            "INSERT INTO server_allowed_groups (server_id, group_id)
             SELECT DISTINCT server_id, linuxgroup_id FROM dariauth_server_allowed_groups
             WHERE linuxgroup_id IN (SELECT id FROM linux_groups)",
        )
        .await?;
    }
    if exists(&mut tx, "dariauth_nfsshare").await? {
        exec(
            &mut tx,
            "nfs_shares",
            "INSERT INTO nfs_shares (id, name, server_ip, export_path, mount_point)
             SELECT id, CASE WHEN row_number() OVER (PARTITION BY name ORDER BY id) = 1 THEN name ELSE name || '-' || id END,
                    server_ip::inet, export_path, mount_point
             FROM dariauth_nfsshare",
        )
        .await?;
        if exists(&mut tx, "dariauth_nfsshare_allowed_groups").await? {
            exec(
                &mut tx,
                "nfs_share_groups",
                "INSERT INTO nfs_share_groups (share_id, group_id)
                 SELECT DISTINCT nfsshare_id, linuxgroup_id FROM dariauth_nfsshare_allowed_groups
                 WHERE linuxgroup_id IN (SELECT id FROM linux_groups)",
            )
            .await?;
        }
        if exists(&mut tx, "dariauth_nfsshare_allowed_servers").await? {
            exec(
                &mut tx,
                "nfs_share_servers",
                "INSERT INTO nfs_share_servers (share_id, server_id)
                 SELECT DISTINCT nfsshare_id, server_id FROM dariauth_nfsshare_allowed_servers",
            )
            .await?;
        }
    }
    exec(
        &mut tx,
        "settings",
        "INSERT INTO settings (key, value) SELECT key, value FROM dariauth_default
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .await?;
    if exists(&mut tx, "dariauth_log").await? {
        exec(
            &mut tx,
            "logs",
            "INSERT INTO logs (id, user_id, service, content, created_at)
             SELECT id, user_id, service, content, created_at FROM dariauth_log WHERE user_id IN (SELECT id FROM users)",
        )
        .await?;
    }

    for t in ["users", "linux_groups", "servers", "nfs_shares", "logs"] {
        let sql = format!("SELECT setval(pg_get_serial_sequence('{t}', 'id'), GREATEST((SELECT max(id) FROM {t}), 1))");
        sqlx::query(AssertSqlSafe(sql)).execute(&mut *tx).await?;
    }

    // --- follow-up work: lock inactive accounts in LDAP, ACLs, VPN policy, TOTP secrets
    jobs::enqueue(&mut *tx, jobs::SERVE, jobs::LDAP_LOCK_INACTIVE, json!({})).await?;
    jobs::regen_acl(&mut *tx).await?;
    jobs::policy_sync(&mut *tx).await?;
    jobs::enqueue_unique(&mut *tx, jobs::AGENT, jobs::TOTP_IMPORT, jobs::TOTP_IMPORT, json!({})).await?;

    // --- move Django tables out of the way (backup)
    sqlx::query("CREATE SCHEMA IF NOT EXISTS legacy").execute(&mut *tx).await?;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' AND tablename ~ $1 ORDER BY 1",
    )
    .bind(DJANGO_TABLES)
    .fetch_all(&mut *tx)
    .await?;
    for t in &tables {
        if !t.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') {
            bail!("unexpected table name {t:?}");
        }
        sqlx::query(AssertSqlSafe(format!("ALTER TABLE public.\"{t}\" SET SCHEMA legacy"))).execute(&mut *tx).await?;
    }
    tx.commit().await.context("legacy import: commit")?;
    tracing::warn!("legacy import done; {} Django tables moved to schema legacy", tables.len());
    Ok(())
}
