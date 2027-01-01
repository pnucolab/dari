//! DARI: portal API + OIDC provider (`serve`), privileged worker (`agent`), `migrate`, `healthcheck`,
//! site satellite agent (`site`), the central host's site routes (`site-routes`) and host firewall
//! guard (`host-guard`).

mod acl;
mod admin_net;
mod alerts;
mod agent;
mod api;
mod config;
mod crypto;
mod db;
mod error;
mod hostguard;
mod icons;
mod identity;
mod jobs;
mod labadm;
mod ldap;
mod ldapsync;
mod legacy;
mod mail;
mod nodeca;
mod nodeops;
mod oidc_glue;
mod scim;
mod serve;
mod site;
mod state;
mod topology;
mod totp;
mod validate;
mod web;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::ExitCode;
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Offset, Utc};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "dari", version, about = "DARI identity & infrastructure manager")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// HTTP API + OIDC provider (runs migrations and the legacy import on start)
    Serve,
    /// Privileged job worker (home directories, VPN files, lifecycle)
    Agent,
    /// Run database migrations and the one-time Django import, then exit
    Migrate,
    /// GET /health on LISTEN; exit code 0 if healthy
    Healthcheck,
    /// Site satellite agent: LDAP replica config, site-to-site WireGuard, routes, forwarding policy
    Site,
    /// Central host: keep the routes to the other sites (written by the agent) in the host table
    SiteRoutes,
    /// Central host (host network, NET_ADMIN): nftables guard of the admin port (designated
    /// terminals, IP + MAC) and LDAPS, plus the site routes of `site-routes`
    HostGuard,
}

/// Asia/Seoul (UTC+9, no DST).
pub fn seoul_now() -> DateTime<FixedOffset> {
    let tz = FixedOffset::east_opt(9 * 3600).unwrap_or(Utc.fix());
    Utc::now().with_timezone(&tz)
}


pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
    }
    tracing::info!("shutting down");
}

fn healthcheck() -> ExitCode {
    let listen = std::env::var("LISTEN").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let Ok(mut addr) = listen.parse::<SocketAddr>() else { return ExitCode::FAILURE };
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    let check = || -> std::io::Result<bool> {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf)?;
        Ok(buf[..n].starts_with(b"HTTP/1.1 200"))
    };
    match check() {
        Ok(true) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn"));
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stderr());
    tracing_subscriber::fmt().with_env_filter(filter).with_target(false).with_ansi(ansi).with_writer(std::io::stderr).init();
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Cmd::Healthcheck = cli.cmd {
        return healthcheck();
    }
    init_tracing();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::thread::available_parallelism().map(|n| n.get().min(4)).unwrap_or(2))
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = rt.block_on(async {
        // satellite subcommands need neither the database nor SECRET_KEY
        match cli.cmd {
            Cmd::Site => return site::run().await,
            Cmd::SiteRoutes => return site::run_routes().await,
            Cmd::HostGuard => return hostguard::run().await,
            _ => {}
        }
        let cfg = config::Config::from_env()?;
        match cli.cmd {
            Cmd::Serve => serve::run(cfg).await,
            Cmd::Agent => agent::run(cfg).await,
            Cmd::Migrate => {
                cfg.require_full()?;
                let pool = db::connect(&cfg, 2).await?;
                db::migrate(&pool).await?;
                legacy::import_if_needed(&pool).await?;
                tracing::info!("migrations done");
                Ok(())
            }
            Cmd::Healthcheck | Cmd::Site | Cmd::SiteRoutes | Cmd::HostGuard => Ok(()),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}
