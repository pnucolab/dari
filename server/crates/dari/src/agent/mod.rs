//! `dari agent`: privileged jobs (home directories, VPN secret files, VPN policy, lifecycle).

pub mod events;
pub mod home;
pub mod vpn;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use anyhow::{Context, bail};
use chrono::Days;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::api::common;
use crate::config::Config;
use crate::crypto::{self, Keys};
use crate::jobs::{self, Job};
use crate::ldap::Ldap;
use crate::totp;
use crate::validate::{is_guest_username, is_valid_username};

pub struct Agent {
    pub cfg: Config,
    pub pool: PgPool,
    pub keys: Keys,
    pub ldap: Ldap,
    pub homes: home::Homes,
}

fn s<'a>(p: &'a Value, k: &str) -> anyhow::Result<&'a str> {
    p[k].as_str().with_context(|| format!("missing {k}"))
}

fn i(p: &Value, k: &str) -> anyhow::Result<i64> {
    p[k].as_i64().with_context(|| format!("missing {k}"))
}

fn u32_of(v: i64) -> anyhow::Result<u32> {
    u32::try_from(v).ok().filter(|v| *v > 0).context("invalid id")
}

impl Agent {
    pub fn new(cfg: Config, pool: PgPool) -> Self {
        let keys = Keys::derive(&cfg.secret_key);
        let ldap = Ldap::new(&cfg.ldap_uri, &cfg.ldap_base_dn);
        let homes = home::Homes { root: cfg.home_root.clone(), skel: cfg.skel_dir.clone(), archive: cfg.archive_dir.clone() };
        Agent { cfg, pool, keys, ldap, homes }
    }

    async fn blocking<F>(self: &Arc<Self>, f: F) -> anyhow::Result<()>
    where
        F: FnOnce(&Agent) -> anyhow::Result<()> + Send + 'static,
    {
        let this = self.clone();
        tokio::task::spawn_blocking(move || f(&this)).await.context("blocking task panicked")?
    }

    pub async fn handle(self: Arc<Self>, job: Job) -> anyhow::Result<()> {
        let p = &job.payload;
        match job.kind.as_str() {
            jobs::HOME_PROVISION => self.provision(i(p, "user_id")?).await,
            jobs::HOME_RENAME => {
                let (old, new) = (s(p, "old")?.to_string(), s(p, "new")?.to_string());
                self.blocking(move |a| a.homes.rename(&old, &new)).await
            }
            jobs::HOME_ARCHIVE_REMOVE => {
                let u = s(p, "username")?.to_string();
                self.blocking(move |a| a.homes.archive_remove(&u)).await
            }
            jobs::HOME_TRANSFER => {
                let (from, to) = (s(p, "from")?.to_string(), s(p, "to")?.to_string());
                let (uid, gid) = (u32_of(i(p, "uid")?)?, u32_of(i(p, "gid")?)?);
                self.blocking(move |a| a.homes.transfer(&from, &to, uid, gid)).await
            }
            jobs::VPN_WRITE_SECRET => self.write_secret(i(p, "user_id")?).await,
            jobs::VPN_REVOKE => {
                let u = s(p, "username")?.to_string();
                self.blocking(move |a| {
                    vpn::delete_secret(&a.cfg.qr_dir, &u)?;
                    vpn::kill_sessions(&a.cfg.vpn_mgmt_dir, &u)
                })
                .await
            }
            jobs::VPN_POLICY_SYNC => self.policy_sync().await,
            jobs::LIFECYCLE_DAILY => self.lifecycle().await,
            jobs::USER_REMOVE => self.remove_user(i(p, "user_id")?).await,
            jobs::TOTP_IMPORT => self.totp_import().await,
            other => bail!("unknown job kind {other:?}"),
        }
    }

    async fn provision(self: &Arc<Self>, user_id: i64) -> anyhow::Result<()> {
        let Some(acct) = common::account(&self.pool, user_id).await? else {
            tracing::info!("provision: user {user_id} has no Linux account (anymore)");
            return Ok(());
        };
        let gid = acct.gid.context("account without primary group")?;
        let (name, uid, gid) = (acct.username.clone(), u32_of(i64::from(acct.uid))?, u32_of(i64::from(gid))?);
        self.blocking(move |a| a.homes.provision(&name, uid, gid)).await.map_err(|e| {
            if home::is_uid_map_error(&e) { e.context(home::UID_MAP_HINT) } else { e }
        })?;
        sqlx::query("UPDATE linux_accounts SET provisioned_at = now() WHERE user_id = $1 AND username = $2")
            .bind(user_id)
            .bind(&acct.username)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn write_secret(self: &Arc<Self>, user_id: i64) -> anyhow::Result<()> {
        // Linux username, or guestN for guests without a Linux account
        let row: Option<(Option<String>, Option<Vec<u8>>, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {}, v.totp_secret_enc, u.is_active FROM vpn v
             JOIN users u ON u.id = v.user_id LEFT JOIN linux_accounts l ON l.user_id = v.user_id WHERE v.user_id = $1",
            common::VPN_NAME_SQL
        )))
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some((Some(username), Some(enc), true)) = row else {
            tracing::info!("write_secret: user {user_id} has no active VPN enrolment");
            return Ok(());
        };
        let secret = String::from_utf8(crypto::open(&self.keys.secretbox, crate::api::vpn::AAD_TOTP, &enc)?)?;
        self.blocking(move |a| vpn::write_secret(&a.cfg.qr_dir, &username, &secret)).await
    }

    pub async fn policy_sync(self: &Arc<Self>) -> anyhow::Result<()> {
        let servers: Vec<String> =
            sqlx::query_scalar("SELECT DISTINCT host(ip) FROM (SELECT ip FROM servers UNION SELECT ip FROM vpn_hosts) x ORDER BY 1")
                .fetch_all(&self.pool)
                .await?;
        // Guests without a Linux account (VPN name guestN) have no groups: they reach the servers
        // without a group restriction.
        let acl: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "WITH h AS (
                 SELECT s.ip, ARRAY(SELECT sg.group_id FROM server_allowed_groups sg WHERE sg.server_id = s.id) AS g
                 FROM servers s
                 UNION ALL
                 -- VPN hosts: the owner group and the allowed groups
                 SELECT vh.ip, ARRAY(SELECT vg.group_id FROM vpn_host_groups vg WHERE vg.host_id = vh.id)
                     || CASE WHEN vh.lab_group_id IS NULL THEN '{{}}'::bigint[] ELSE ARRAY[vh.lab_group_id] END
                 FROM vpn_hosts vh
             )
             SELECT DISTINCT {name}, host(h.ip)
             FROM users u
             LEFT JOIN linux_accounts l ON l.user_id = u.id
             JOIN vpn v ON v.user_id = u.id AND v.totp_secret_enc IS NOT NULL
             CROSS JOIN h
             WHERE u.is_active AND {name} IS NOT NULL AND (
                 cardinality(h.g) = 0
                 OR l.group_id = ANY(h.g)
                 OR EXISTS (SELECT 1 FROM linux_group_members m WHERE m.username = l.username AND m.group_id = ANY(h.g)))
             ORDER BY 1, 2",
            name = common::VPN_NAME_SQL
        )))
        .fetch_all(&self.pool)
        .await?;
        let (servers_txt, acl_txt) = vpn::policy_content(&servers, &acl);
        // Phase 4: the central host reaches the other buildings' site networks through its own
        // building's satellite (applied on the host by `dari site-routes`)
        let routes = {
            let mut conn = self.pool.acquire().await?;
            let sites = crate::api::sites::load_sites(&mut conn).await?;
            crate::api::sites::central_routes(&sites, crate::api::sites::central_nfs_ip(&mut conn).await?)
        };
        let routes_txt = vpn::routes_content(&routes);
        let n_routes = routes.len();
        self.blocking(move |a| {
            std::fs::create_dir_all(&a.cfg.vpn_policy_dir)?;
            vpn::atomic_write(&a.cfg.vpn_policy_dir, "servers", servers_txt.as_bytes(), 0o644)?;
            vpn::atomic_write(&a.cfg.vpn_policy_dir, "acl", acl_txt.as_bytes(), 0o644)?;
            vpn::atomic_write(&a.cfg.vpn_policy_dir, "routes", routes_txt.as_bytes(), 0o644)
        })
        .await?;
        tracing::info!("VPN policy written: {} servers, {} acl entries, {n_routes} site routes", servers.len(), acl.len());
        Ok(())
    }

    /// Deactivate expired accounts, remove the homes of long-deactivated users where the home
    /// server says so (`servers.home_removal_days`), clean up. Accounts themselves are never
    /// removed automatically (their files elsewhere keep their owner names).
    async fn lifecycle(self: &Arc<Self>) -> anyhow::Result<()> {
        let today = common::today();
        let expired: Vec<(i64, String)> = sqlx::query_as(
            "SELECT id, username FROM users WHERE is_active AND NOT is_staff AND date_expire IS NOT NULL AND date_expire < $1",
        )
        .bind(today)
        .fetch_all(&self.pool)
        .await?;
        for (id, username) in expired {
            let mut tx = self.pool.begin().await?;
            if let Err(e) = common::deactivate(&mut tx, &self.ldap, id, None).await {
                tracing::error!("lifecycle: cannot deactivate {username}: {e:?}");
                continue;
            }
            crate::db::add_log(&mut *tx, id, "Portal", "Account expired and deactivated.").await?;
            tx.commit().await?;
            tracing::info!("lifecycle: deactivated expired user {username}");
        }

        if let Err(e) = self.remove_stale_homes(today).await {
            tracing::error!("lifecycle: home removal failed: {e:#}");
        }

        sqlx::query(
            "DELETE FROM sessions WHERE expires_at < now() OR (mfa_at IS NULL AND created_at < now() - make_interval(secs => $1))",
        )
        .bind(crate::web::session::PRE_MFA_SECS as f64)
        .execute(&self.pool)
        .await?;
        sqlx::query("DELETE FROM user_tokens WHERE expires_at < now() - interval '7 days'").execute(&self.pool).await?;
        jobs::cleanup(&self.pool).await?;
        if let Err(e) = dari_oidc::purge_expired(&self.pool).await {
            tracing::warn!("oidc purge failed: {e}");
        }
        jobs::regen_acl(&self.pool).await?;
        self.policy_sync().await
    }

    /// Homes on the dari-home storage server of users deactivated at least `home_removal_days`
    /// of that server ago (0 = never): archived and removed there, once per user and server.
    async fn remove_stale_homes(self: &Arc<Self>, today: chrono::NaiveDate) -> anyhow::Result<()> {
        let (home_server, _) = {
            let mut conn = self.pool.acquire().await?;
            crate::topology::home_setting(&mut conn).await?
        };
        let Some(server) = home_server else { return Ok(()) };
        let days: Option<(i32, String)> =
            sqlx::query_as("SELECT home_removal_days, domainname FROM servers WHERE id = $1 AND storage")
                .bind(server)
                .fetch_optional(&self.pool)
                .await?;
        let Some((days, host)) = days.filter(|(d, _)| *d > 0) else { return Ok(()) };
        let Some(cutoff) = today.checked_sub_days(Days::new(days as u64)) else { return Ok(()) };
        let due: Vec<(i64, String)> = sqlx::query_as(
            "SELECT u.id, l.username FROM users u JOIN linux_accounts l ON l.user_id = u.id
             WHERE NOT u.is_active AND NOT u.is_superuser AND u.date_expire IS NOT NULL AND u.date_expire <= $1
               AND NOT EXISTS (SELECT 1 FROM home_removals h WHERE h.user_id = u.id AND h.server_id = $2)",
        )
        .bind(cutoff)
        .bind(server)
        .fetch_all(&self.pool)
        .await?;
        for (id, username) in due {
            if !is_valid_username(&username) {
                continue;
            }
            let mut tx = self.pool.begin().await?;
            crate::nodeops::enqueue_home(&mut tx, crate::nodeops::HomeOp::ArchiveRemove { username: username.clone() }).await?;
            sqlx::query("INSERT INTO home_removals (user_id, server_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                .bind(id)
                .bind(server)
                .execute(&mut *tx)
                .await?;
            crate::db::add_log(&mut *tx, id, "Portal", &format!("Home on {host} archived and removed ({days} days after deactivation)."))
                .await?;
            tx.commit().await?;
            tracing::info!("lifecycle: home of {username} on {host} queued for archive + removal");
        }
        Ok(())
    }

    /// Archive + delete home, delete LDAP entry and VPN secret, delete the user.
    async fn remove_user(self: &Arc<Self>, user_id: i64) -> anyhow::Result<()> {
        let user: Option<(String, String, bool, bool)> =
            sqlx::query_as("SELECT username, kind, is_active, is_superuser FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some((username, kind, active, superuser)) = user else { return Ok(()) };
        if active || superuser {
            tracing::warn!("remove_user: {username} is active or superuser, skipped");
            return Ok(());
        }
        if kind == "guest" && is_guest_username(&username) && is_valid_username(&username) {
            // ou=guests entry, and the VPN secret / sessions of a guest without a Linux account
            self.ldap.delete_guest(&username).await?;
            if common::vpn_name_of(&kind, &username, None).is_some() {
                let name = username.clone();
                self.blocking(move |a| {
                    vpn::delete_secret(&a.cfg.qr_dir, &name)?;
                    vpn::kill_sessions(&a.cfg.vpn_mgmt_dir, &name)
                })
                .await?;
            }
        }
        if let Some(acct) = common::account(&self.pool, user_id).await? {
            let name = acct.username.clone();
            // homes on a dari-home storage server are archived there (node op), else here
            // homes on a dari-home storage server are removed only if that server allows it
            // (`home_removal_days` > 0); a server set to 0 keeps them
            let (remote_home, keep_home) = {
                let mut conn = self.pool.acquire().await?;
                match crate::topology::home_setting(&mut conn).await?.0 {
                    Some(id) => {
                        let days: Option<i32> = sqlx::query_scalar("SELECT home_removal_days FROM servers WHERE id = $1")
                            .bind(id)
                            .fetch_optional(&mut *conn)
                            .await?;
                        (true, days.unwrap_or(0) == 0)
                    }
                    None => (false, false),
                }
            };
            self.blocking(move |a| {
                if !remote_home {
                    a.homes.archive_remove(&name)?;
                }
                vpn::delete_secret(&a.cfg.qr_dir, &name)?;
                vpn::kill_sessions(&a.cfg.vpn_mgmt_dir, &name)
            })
            .await?;
            self.ldap.delete_user(&acct.username).await?;
            let mut tx = self.pool.begin().await?;
            if remote_home && !keep_home {
                crate::nodeops::enqueue_home(&mut tx, crate::nodeops::HomeOp::ArchiveRemove { username: acct.username.clone() })
                    .await?;
            } else if keep_home {
                tracing::info!("remove_user: home of {} kept (home server keeps homes)", acct.username);
            }
            let labs = crate::labadm::labs_of_user(&mut tx, user_id).await?;
            let groups: Vec<(i64, String, i32)> = sqlx::query_as(
                "DELETE FROM linux_group_members m USING linux_groups g
                 WHERE m.group_id = g.id AND m.username = $1 RETURNING g.id, g.name, g.gid",
            )
            .bind(&acct.username)
            .fetch_all(&mut *tx)
            .await?;
            for (gid_id, gname, gid) in groups {
                let members: Vec<String> =
                    sqlx::query_scalar("SELECT username FROM linux_group_members WHERE group_id = $1 ORDER BY username")
                        .bind(gid_id)
                        .fetch_all(&mut *tx)
                        .await?;
                self.ldap.upsert_group(&gname, gid, &members).await?;
            }
            sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&mut *tx).await?;
            // group_admins rows are gone with the user: drop them from labadm-* (or the group)
            crate::labadm::sync_labs(&mut tx, &self.ldap, labs).await?;
            jobs::regen_acl(&mut *tx).await?;
            jobs::policy_sync(&mut *tx).await?;
            tx.commit().await?;
        } else {
            sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&self.pool).await?;
        }
        tracing::warn!("removed user {username}");
        Ok(())
    }

    /// One-time import of legacy /etc/qr/<name> files into `vpn.totp_secret_enc`.
    pub async fn totp_import(self: &Arc<Self>) -> anyhow::Result<()> {
        let rows: Vec<(i64, String, String, Option<String>)> = sqlx::query_as(
            "SELECT v.user_id, u.kind, u.username, l.username FROM vpn v JOIN users u ON u.id = v.user_id
             LEFT JOIN linux_accounts l ON l.user_id = v.user_id WHERE v.totp_secret_enc IS NULL",
        )
        .fetch_all(&self.pool)
        .await?;
        let (mut imported, mut dropped) = (0, 0);
        for (user_id, kind, portal, linux) in rows {
            let vpn_name = common::vpn_name_of(&kind, &portal, linux.as_deref());
            let mut secret = None;
            let mut found_name = None;
            for name in [linux.as_deref(), Some(portal.as_str())].into_iter().flatten() {
                if !is_valid_username(name) {
                    continue;
                }
                if let Ok(content) = std::fs::read_to_string(self.cfg.qr_dir.join(name))
                    && let Some(s) = totp::parse_pam_file(&content)
                {
                    secret = Some(s);
                    found_name = Some(name.to_string());
                    break;
                }
            }
            match secret {
                Some(secret) => {
                    let enc = crypto::seal(&self.keys.secretbox, crate::api::vpn::AAD_TOTP, secret.as_bytes())?;
                    sqlx::query("UPDATE vpn SET totp_secret_enc = $2 WHERE user_id = $1")
                        .bind(user_id)
                        .bind(enc)
                        .execute(&self.pool)
                        .await?;
                    if let Some(l) = &vpn_name {
                        let (l2, s2) = (l.clone(), secret.clone());
                        self.blocking(move |a| vpn::write_secret(&a.cfg.qr_dir, &l2, &s2)).await?;
                        if found_name.as_deref() != Some(l.as_str())
                            && let Some(old) = found_name
                        {
                            self.blocking(move |a| vpn::delete_secret(&a.cfg.qr_dir, &old)).await?;
                        }
                    }
                    imported += 1;
                }
                None => {
                    sqlx::query("DELETE FROM vpn WHERE user_id = $1").bind(user_id).execute(&self.pool).await?;
                    tracing::warn!("totp import: no secret file for {portal}; VPN enrolment dropped (user must re-enrol)");
                    dropped += 1;
                }
            }
        }
        tracing::info!("totp import: {imported} imported, {dropped} dropped");
        if imported + dropped > 0 {
            self.policy_sync().await?;
        }
        Ok(())
    }
}

/// Homes handled locally (no dari-home storage server): check that HOME_ROOT can hold uids ≥ 70000.
async fn home_preflight(agent: &Arc<Agent>) {
    let local = match agent.pool.acquire().await {
        Ok(mut conn) => crate::topology::home_setting(&mut conn).await.map(|(server, _)| server.is_none()).unwrap_or(true),
        Err(_) => true,
    };
    if !local {
        return;
    }
    let a = agent.clone();
    let r = tokio::task::spawn_blocking(move || a.homes.check_uid_range()).await;
    match r {
        Ok(Ok(())) => tracing::debug!("home preflight: {} can hold uids >= 70000", agent.cfg.home_root.display()),
        Ok(Err(e)) if home::is_uid_map_error(&e) => tracing::error!("{} ({e:#})", home::UID_MAP_HINT),
        Ok(Err(e)) => tracing::warn!("home preflight on {} failed: {e:#}", agent.cfg.home_root.display()),
        Err(e) => tracing::warn!("home preflight panicked: {e}"),
    }
}

/// `dari agent`
pub async fn run(cfg: Config) -> anyhow::Result<()> {
    cfg.require_full()?;
    let pool = crate::db::connect(&cfg, 4).await?;
    crate::db::migrate(&pool).await?;
    crate::legacy::import_if_needed(&pool).await?;
    let agent = Arc::new(Agent::new(cfg, pool.clone()));

    // /etc/qr must stay searchable for the OpenVPN client-connect script (runs as nobody).
    if let Ok(meta) = std::fs::metadata(&agent.cfg.qr_dir) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o011 != 0o011 {
            let _ = std::fs::set_permissions(&agent.cfg.qr_dir, std::fs::Permissions::from_mode(0o755));
        }
    }
    let pending_import: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM vpn WHERE totp_secret_enc IS NULL)").fetch_one(&pool).await?;
    if pending_import {
        jobs::enqueue_unique(&pool, jobs::AGENT, jobs::TOTP_IMPORT, jobs::TOTP_IMPORT, json!({})).await?;
    }
    jobs::policy_sync(&pool).await?;
    home_preflight(&agent).await;
    tracing::info!("dari agent started");

    tokio::spawn(events::ingest_loop(agent.pool.clone(), agent.cfg.vpn_events_dir.clone()));

    let handler_agent = agent.clone();
    let worker = tokio::spawn(jobs::run_worker(pool, jobs::AGENT, move |job| handler_agent.clone().handle(job)));
    tokio::select! {
        _ = crate::shutdown_signal() => {}
        r = worker => { r.context("agent worker stopped")?; }
    }
    Ok(())
}
