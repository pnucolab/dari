//! Shared application state of `dari serve`.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use sqlx::PgPool;

use crate::config::Config;
use crate::crypto::Keys;
use crate::ldap::Ldap;
use crate::web::clientip::TrustedProxies;
use crate::web::ratelimit::Limits;

pub struct AppState {
    pub cfg: Config,
    pub pool: PgPool,
    pub keys: Keys,
    pub ldap: Ldap,
    pub limits: Limits,
    pub proxies: TrustedProxies,
    /// Required by `/api/init` while no user exists.
    pub init_token: RwLock<Option<String>>,
    pub http: reqwest::Client,
    /// Server ids with new node ops (fed by `nodeops::listen`); 0 = wake everyone.
    pub node_ops: tokio::sync::broadcast::Sender<i64>,
    /// DB -> LDAP reconciliation gate: mutating requests hold it shared for their whole duration
    /// (handlers write LDAP before their DB commit), the reconciliation holds it exclusively, so it
    /// never sees an LDAP write whose transaction is still open.
    pub ldap_gate: tokio::sync::RwLock<()>,
    /// Site icons converted from the favicon / logo setting (rebuilt after a change).
    pub icons: crate::icons::Cache,
    /// Identity plugin (`IDENTITY_PLUGIN_URL`), if configured.
    pub identity: Option<crate::identity::Plugin>,
}

pub type Shared = Arc<AppState>;

impl AppState {
    pub fn new(cfg: Config, pool: PgPool) -> anyhow::Result<Self> {
        let keys = Keys::derive(&cfg.secret_key);
        let ldap = Ldap::new(&cfg.ldap_uri, &cfg.ldap_base_dn);
        let identity = match &cfg.identity_plugin_url {
            Some(u) => Some(crate::identity::Plugin::new(u, cfg.identity_plugin_token.clone())?),
            None => None,
        };
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(crate::site::http::tls_config(&[])?)
            .timeout(Duration::from_secs(3))
            .connect_timeout(Duration::from_secs(2))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(AppState {
            cfg,
            pool,
            keys,
            ldap,
            limits: Limits::new(),
            proxies: TrustedProxies::default(),
            init_token: RwLock::new(None),
            http,
            node_ops: tokio::sync::broadcast::channel(256).0,
            ldap_gate: tokio::sync::RwLock::new(()),
            icons: std::sync::RwLock::new(None),
            identity,
        })
    }

    pub fn init_token_matches(&self, given: &str) -> bool {
        let guard = self.init_token.read();
        match guard {
            Ok(g) => g.as_deref().is_some_and(|t| crate::crypto::ct_eq(t.as_bytes(), given.as_bytes())),
            Err(_) => false,
        }
    }

    pub fn clear_init_token(&self) {
        if let Ok(mut g) = self.init_token.write() {
            *g = None;
        }
    }
}
