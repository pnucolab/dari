//! `dari serve`: HTTP API + OIDC, serve-queue worker (mail, LDAP ACLs), scheduler.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use chrono::{Days, TimeZone};
use serde_json::json;

use crate::config::Config;
use crate::jobs::{self, Job};
use crate::state::{AppState, Shared};
use crate::{db, ldapsync, mail, scim, seoul_now, web};

async fn handle_serve_job(st: Shared, job: Job) -> anyhow::Result<()> {
    match job.kind.as_str() {
        jobs::MAIL_SEND => mail::run_job(&st.pool, &st.cfg, &st.keys, &job.payload).await,
        jobs::LDAP_ACL => ldapsync::regenerate_acls(&st.pool, &st.ldap).await,
        jobs::LDAP_LOCK_INACTIVE => ldapsync::lock_inactive(&st.pool, &st.ldap).await,
        jobs::SCIM_SYNC => scim::sync(&st.pool, &st.cfg).await,
        other => anyhow::bail!("unknown job kind {other:?}"),
    }
}

/// Enqueue `lifecycle.daily` once per day at 00:00 Asia/Seoul (and on start for today).
async fn scheduler(st: Shared) {
    if st.cfg.scim.is_some()
        && let Err(e) = jobs::scim_sync(&st.pool).await
    {
        tracing::warn!("cannot enqueue the SCIM sync: {e}");
    }
    loop {
        let now = seoul_now();
        let key = format!("lifecycle.daily:{}", now.date_naive());
        if let Err(e) = jobs::enqueue_once(&st.pool, jobs::AGENT, jobs::LIFECYCLE_DAILY, &key, json!({})).await {
            tracing::warn!("cannot schedule lifecycle job: {e}");
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        }
        if st.cfg.scim.is_some() {
            let key = format!("scim.sync:{}", now.date_naive());
            if let Err(e) = jobs::enqueue_once(&st.pool, jobs::SERVE, jobs::SCIM_SYNC, &key, json!(null)).await {
                tracing::warn!("cannot schedule the SCIM sync: {e}");
            }
        }
        let next_midnight = now
            .date_naive()
            .checked_add_days(Days::new(1))
            .and_then(|d| d.and_hms_opt(0, 0, 5))
            .and_then(|dt| now.timezone().from_local_datetime(&dt).single());
        let wait = next_midnight
            .map(|t| (t - now).to_std().unwrap_or(Duration::from_secs(60)))
            .unwrap_or(Duration::from_secs(3600));
        tokio::time::sleep(wait.min(Duration::from_secs(3600))).await;
    }
}

async fn housekeeping(st: Shared) {
    let mut round: u64 = 0;
    loop {
        tokio::time::sleep(Duration::from_secs(600)).await;
        round += 1;
        st.limits.gc();
        if let Err(e) = sqlx::query("DELETE FROM sessions WHERE expires_at < now()").execute(&st.pool).await {
            tracing::warn!("session cleanup failed: {e}");
        }
        if let Err(e) = web::admin::purge(&st.pool).await {
            tracing::warn!("admin session cleanup failed: {e}");
        }
        // access log retention (never below 190 days), every 6 hours
        if round % 36 == 1 {
            match db::purge_logs(&st.pool).await {
                Ok(0) => {}
                Ok(n) => tracing::info!("access log retention: {n} old line(s) deleted"),
                Err(e) => tracing::warn!("access log purge failed: {e}"),
            }
        }
    }
}

/// Bind the admin listener's unix socket (0660, the directory is shared with caddy-admin only).
fn bind_admin_socket(path: &std::path::Path) -> anyhow::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing stale {}", path.display())),
    }
    let listener = tokio::net::UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("chmod {}", path.display()))?;
    Ok(listener)
}

/// DB -> LDAP reconciliation (missing entries, attributes, stale entries; never passwords or locks
/// of existing entries) with the gate held exclusively. Logs only when something changed.
async fn ldap_reconcile(st: &Shared, why: &str) {
    let _exclusive = st.ldap_gate.write().await;
    match ldapsync::resync(&st.pool, &st.ldap).await {
        Ok(r) => {
            let changed = r.users_created + r.users_deleted + r.groups_deleted + r.guests.created + r.guests.deleted;
            if changed > 0 {
                tracing::info!("LDAP reconciled ({why}): {r:?}");
            } else {
                tracing::debug!("LDAP reconciled ({why}): no changes");
            }
        }
        Err(e) => tracing::warn!("LDAP reconciliation ({why}) failed: {e:#}"),
    }
}

/// Keeps LDAP in line with the DB without any manual step: a name check every minute (catches a
/// recreated or restored directory) and a full reconciliation every hour (attributes, members).
async fn ldap_watch(st: Shared) {
    let mut minute: u64 = 0;
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        minute += 1;
        if minute % 60 == 0 {
            ldap_reconcile(&st, "hourly").await;
            continue;
        }
        let drift = {
            let _shared = st.ldap_gate.read().await;
            ldapsync::drifted(&st.pool, &st.ldap).await
        };
        match drift {
            Ok(false) => {}
            Ok(true) => ldap_reconcile(&st, "drift").await,
            Err(e) => tracing::warn!("LDAP drift check failed: {e:#}"),
        }
    }
}

/// LDAP may start after us: retry creating the base OUs, reconcile, regenerate ACLs, then watch.
async fn ldap_bootstrap(st: Shared) {
    let mut delay = Duration::from_secs(2);
    loop {
        match st.ldap.ensure_base().await {
            Ok(()) => break,
            Err(e) => {
                tracing::warn!("LDAP not ready ({e}); retrying in {}s", delay.as_secs());
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(60));
            }
        }
    }
    if let Err(e) = crate::api::sites::sync_site_accounts(&st).await {
        tracing::warn!("LDAP site account sync failed: {e:#}");
    }
    ldap_reconcile(&st, "startup").await;
    if let Err(e) = jobs::regen_acl(&st.pool).await {
        tracing::warn!("cannot enqueue ACL regeneration: {e}");
    }
    ldap_watch(st).await;
}

pub async fn run(cfg: Config) -> anyhow::Result<()> {
    cfg.require_full()?;
    let pool = db::connect(&cfg, 16).await?;
    db::migrate(&pool).await?;
    crate::legacy::import_if_needed(&pool).await?;

    let listen = cfg.listen;
    let state: Shared = Arc::new(AppState::new(cfg, pool.clone())?);
    state.proxies.resolve_now(&state.cfg.trusted_proxies).await;
    state.proxies.spawn_refresh(state.cfg.trusted_proxies.clone());

    if db::admin_count(&pool).await? == 0 {
        let token = state.cfg.init_token.clone().unwrap_or_else(crate::crypto::random_token);
        if let Ok(mut g) = state.init_token.write() {
            *g = Some(token.clone());
        }
        let admin_url = state.cfg.admin_origins.first().cloned().unwrap_or_default();
        if state.cfg.init_token.is_some() {
            tracing::warn!("no admin account yet: open {admin_url}/init (admin address) and use INIT_TOKEN from the environment");
        } else {
            tracing::warn!("no admin account yet: open {admin_url}/init (admin address) with INIT_TOKEN={token}");
        }
    }
    if state.cfg.admin_terminals.is_empty() {
        tracing::warn!("ADMIN_TERMINALS is empty: the admin panel is reachable only from the DARI host itself");
    }

    let oidc = web::oidc_state_for(&state);
    if let Err(e) = dari_oidc::ensure_signing_key(&oidc).await {
        tracing::warn!("OIDC signing key not ready: {e}");
    }

    tokio::spawn(ldap_bootstrap(state.clone()));
    let worker_state = state.clone();
    tokio::spawn(jobs::run_worker(pool.clone(), jobs::SERVE, move |job| handle_serve_job(worker_state.clone(), job)));
    tokio::spawn(scheduler(state.clone()));
    tokio::spawn(housekeeping(state.clone()));
    tokio::spawn(crate::alerts::run(state.clone()));
    tokio::spawn(crate::nodeops::listen(pool.clone(), state.node_ops.clone()));
    tokio::spawn(crate::nodeops::maintenance(pool.clone()));

    let admin_app = web::admin_app(state.clone());
    let admin_listener = bind_admin_socket(&state.cfg.admin_socket)?;
    tracing::info!(
        "dari serve: admin listener on unix:{} (origins {})",
        state.cfg.admin_socket.display(),
        state.cfg.admin_origins.join(" ")
    );
    let app = web::app(state);
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    tracing::info!("dari serve listening on {listen}");
    let public = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(crate::shutdown_signal());
    let admin = axum::serve(admin_listener, admin_app.into_make_service()).with_graceful_shutdown(crate::shutdown_signal());
    // either listener failing stops the process (Docker restarts it)
    tokio::select! {
        r = public => r.context("public listener")?,
        r = admin => r.context("admin listener")?,
    }
    Ok(())
}
