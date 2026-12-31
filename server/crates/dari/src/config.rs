//! Configuration from environment variables (see plan "Env vars").

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, bail};
use ipnet::Ipv4Net;

use crate::{admin_net, validate};

#[derive(Clone, Debug)]
pub struct EmailDefaults {
    pub host: String,
    pub port: String,
    pub user: String,
    pub password: String,
    pub use_ssl: bool,
    pub from: String,
    pub subject_prefix: String,
}

#[derive(Clone)]
pub struct Config {
    pub db_host: String,
    pub db_port: u16,
    pub db_name: String,
    pub db_user: String,
    pub db_password: String,
    pub secret_key: String,
    /// e.g. `https://dari.example.org` (no trailing slash)
    pub public_url: String,
    /// scheme://host[:port] of PUBLIC_URL, compared against the Origin header
    pub public_origin: String,
    pub cookie_secure: bool,
    pub listen: SocketAddr,
    /// Unix socket of the admin listener (proxied by caddy-admin only)
    pub admin_socket: PathBuf,
    /// Allowed `Origin` values on the admin listener
    pub admin_origins: Vec<String>,
    /// Designated admin terminals (the admin listener accepts only these client IPs + the host)
    pub admin_terminals: Vec<crate::admin_net::Terminal>,
    /// `ADMIN_GROUP_NETS`: networks from which group / lab admins (role `group`) use the admin
    /// site; admin accounts still need a designated terminal. Empty = terminals only.
    pub admin_group_nets: Vec<ipnet::IpNet>,
    /// The DARI host's own admin addresses (`ADMIN_BIND`), always allowed like loopback
    pub admin_host_ips: Vec<std::net::IpAddr>,
    pub trusted_proxies: Vec<String>,
    pub init_token: Option<String>,
    pub ldap_base_dn: String,
    pub ldap_uri: String,
    pub ldap_public_uri: String,
    pub ldap_ca_file: PathBuf,
    pub email: EmailDefaults,
    pub wg_subnet: Ipv4Net,
    pub wg_port: u16,
    pub home_root: PathBuf,
    pub skel_dir: PathBuf,
    pub qr_dir: PathBuf,
    pub archive_dir: PathBuf,
    pub vpn_policy_dir: PathBuf,
    pub vpn_mgmt_dir: PathBuf,
    /// Spool of VPN connect / disconnect / auth-failure events (written by the vpn container)
    pub vpn_events_dir: PathBuf,
    pub ovpn_profile: PathBuf,
    /// Identity plugin endpoint (`IDENTITY_PLUGIN_URL`); registration goes through it when set
    pub identity_plugin_url: Option<String>,
    /// Bearer token sent to the plugin (`IDENTITY_PLUGIN_TOKEN`)
    pub identity_plugin_token: Option<String>,
    /// SCIM base URL and bearer token (`SCIM_URL`, `SCIM_TOKEN`): display names are pushed there
    pub scim: Option<(String, String)>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print secrets.
        f.debug_struct("Config")
            .field("db_host", &self.db_host)
            .field("db_name", &self.db_name)
            .field("public_url", &self.public_url)
            .field("listen", &self.listen)
            .field("admin_socket", &self.admin_socket)
            .field("admin_origins", &self.admin_origins)
            .field("ldap_base_dn", &self.ldap_base_dn)
            .field("ldap_uri", &self.ldap_uri)
            .finish_non_exhaustive()
    }
}

fn env(key: &str) -> Option<String> {
    std::env::var(key).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn env_or(key: &str, default: &str) -> String {
    env(key).unwrap_or_else(|| default.to_string())
}

fn env_path(key: &str, default: &str) -> PathBuf {
    PathBuf::from(env_or(key, default))
}

/// `example.org` -> `dc=example,dc=org`
pub fn base_dn_from_domain(domain: &str) -> String {
    domain
        .split('.')
        .filter(|p| !p.is_empty())
        .map(|p| format!("dc={p}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Origin (scheme://host[:port]) of an absolute URL.
pub fn origin_of(url: &str) -> anyhow::Result<String> {
    let u = url::Url::parse(url).context("PUBLIC_URL is not a valid URL")?;
    Ok(u.origin().ascii_serialization())
}

impl Config {
    /// Settings needed by every subcommand. `require_secret` is false only for `healthcheck`.
    pub fn from_env() -> anyhow::Result<Self> {
        let secret_key = env("SECRET_KEY").unwrap_or_default();
        let site_domain = env_or("SITE_DOMAIN", "localhost");
        let public_url = env("PUBLIC_URL")
            .unwrap_or_else(|| format!("https://{site_domain}"))
            .trim_end_matches('/')
            .to_string();
        let public_origin = origin_of(&public_url)?;
        let cookie_secure = !public_url.starts_with("http://");

        let ldap_base_dn = match env("LDAP_BASE_DN") {
            Some(b) => b,
            None => base_dn_from_domain(&env("LDAP_DOMAIN").unwrap_or_default()),
        };

        let wg_subnet: Ipv4Net = env_or("WG_SUBNET", "10.250.0.0/16")
            .parse()
            .context("WG_SUBNET must be an IPv4 CIDR")?;
        let wg_subnet = wg_subnet.trunc();

        let listen: SocketAddr = env_or("LISTEN", "0.0.0.0:8080").parse().context("LISTEN must be host:port")?;
        let admin_bind = admin_net::parse_binds(&env_or("ADMIN_BIND", admin_net::DEFAULT_ADMIN_BIND)).map_err(anyhow::Error::msg)?;
        let admin_hostnames = admin_net::parse_hostnames(&env_or("ADMIN_HOSTNAMES", "")).map_err(anyhow::Error::msg)?;
        let admin_origins = admin_net::admin_origins(&admin_bind, &admin_hostnames);
        let admin_terminals = admin_net::parse_terminals(&env_or("ADMIN_TERMINALS", "")).map_err(anyhow::Error::msg)?;
        let admin_host_ips = admin_net::host_ips(&admin_bind);
        let admin_group_nets =
            admin_net::parse_net_list("ADMIN_GROUP_NETS", &env_or("ADMIN_GROUP_NETS", "")).map_err(anyhow::Error::msg)?;

        let min_password: usize = env_or("PASSWORD_MIN_LENGTH", "12").parse().context("PASSWORD_MIN_LENGTH")?;
        anyhow::ensure!((8..=64).contains(&min_password), "PASSWORD_MIN_LENGTH must be 8 to 64");
        crate::validate::set_min_password_len(min_password);
        if let Some(r) = env("LABADM_GID_RANGE") {
            let (a, b) = crate::labadm::parse_gid_range(&r)
                .ok_or_else(|| anyhow::anyhow!("LABADM_GID_RANGE must be MIN-MAX with 1000 <= MIN <= MAX"))?;
            crate::labadm::set_gid_range(a, b);
        }

        let scim = match (env("SCIM_URL"), env("SCIM_TOKEN")) {
            (None, None) => None,
            (Some(u), Some(t)) if u.starts_with("https://") || u.starts_with("http://") => Some((u, t)),
            _ => anyhow::bail!("SCIM_URL (http:// or https://) and SCIM_TOKEN must be set together"),
        };
        let identity_plugin_url = env("IDENTITY_PLUGIN_URL");
        if let Some(u) = &identity_plugin_url {
            anyhow::ensure!(
                u.starts_with("http://") || u.starts_with("https://"),
                "IDENTITY_PLUGIN_URL must be an http:// or https:// URL"
            );
        }

        Ok(Config {
            db_host: env_or("DB_HOST", "db"),
            db_port: env_or("DB_PORT", "5432").parse().context("DB_PORT")?,
            db_name: env_or("DB_NAME", "dari"),
            db_user: env_or("DB_USER", "dari"),
            db_password: std::env::var("DB_PASSWORD").unwrap_or_default(),
            secret_key,
            public_url,
            public_origin,
            cookie_secure,
            listen,
            admin_socket: env_path("ADMIN_SOCKET", "/run/dari-admin/admin.sock"),
            admin_origins,
            admin_terminals,
            admin_group_nets,
            admin_host_ips,
            trusted_proxies: env_or("TRUSTED_PROXIES", "caddy")
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            init_token: env("INIT_TOKEN"),
            ldap_base_dn,
            ldap_uri: env_or("LDAP_URI", "ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"),
            ldap_public_uri: env("LDAP_PUBLIC_URI").unwrap_or_else(|| format!("ldaps://{site_domain}")),
            ldap_ca_file: env_path("LDAP_CA_FILE", "/etc/openldap/certs/ca.crt"),
            email: EmailDefaults {
                host: env_or("EMAIL_HOST", ""),
                port: env_or("EMAIL_PORT", "465"),
                user: env_or("EMAIL_HOST_USER", ""),
                password: std::env::var("EMAIL_HOST_PASSWORD").unwrap_or_default(),
                use_ssl: env_or("EMAIL_USE_SSL", "True").eq_ignore_ascii_case("true"),
                from: env_or("DEFAULT_FROM_EMAIL", ""),
                subject_prefix: env_or("EMAIL_SUBJECT_PREFIX", ""),
            },
            wg_subnet,
            wg_port: env_or("WG_PORT", "51820").parse().context("WG_PORT")?,
            home_root: env_path("HOME_ROOT", "/dari-home"),
            skel_dir: env_path("SKEL_DIR", "/etc/skel"),
            qr_dir: env_path("QR_DIR", "/etc/qr"),
            archive_dir: env_path("ARCHIVE_DIR", "/archive"),
            vpn_policy_dir: env_path("VPN_POLICY_DIR", "/vpn_policy"),
            vpn_mgmt_dir: env_path("VPN_MGMT_DIR", "/run/openvpn"),
            vpn_events_dir: env_path("VPN_EVENTS_DIR", "/var/spool/dari-vpn"),
            ovpn_profile: env_path("OVPN_PROFILE", "/etc/ovpn/client.ovpn"),
            identity_plugin_url,
            identity_plugin_token: env("IDENTITY_PLUGIN_TOKEN"),
            scim,
        })
    }

    /// Validation for subcommands that touch the DB / crypto.
    pub fn require_full(&self) -> anyhow::Result<()> {
        if self.secret_key.len() < 32 {
            bail!("SECRET_KEY must be set and at least 32 characters long (openssl rand -base64 48)");
        }
        if !validate::is_valid_base_dn(&self.ldap_base_dn) {
            bail!("LDAP_BASE_DN / LDAP_DOMAIN missing or invalid (e.g. dc=example,dc=org)");
        }
        Ok(())
    }

    pub fn db_options(&self) -> sqlx::postgres::PgConnectOptions {
        sqlx::postgres::PgConnectOptions::new()
            .host(&self.db_host)
            .port(self.db_port)
            .database(&self.db_name)
            .username(&self.db_user)
            .password(&self.db_password)
            .application_name("dari")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_dn() {
        assert_eq!(base_dn_from_domain("example.org"), "dc=example,dc=org");
        assert_eq!(base_dn_from_domain(""), "");
    }

    #[test]
    fn origin() {
        assert_eq!(origin_of("https://dari.example.org/").unwrap(), "https://dari.example.org");
        assert_eq!(origin_of("http://localhost:8080").unwrap(), "http://localhost:8080");
    }
}
