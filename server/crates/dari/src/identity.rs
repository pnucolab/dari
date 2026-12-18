//! Identity plugin: an institution's own HTTP service that checks a student / staff number with
//! the institution's password and returns who that is (`docs/identity-plugin.md`). DARI defines
//! only the interface; each institution writes and runs its own plugin.

use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::validate::single_line;

const MAX_BODY: usize = 64 * 1024;

/// What the plugin returns (and what the registration form shows).
#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct Identity {
    /// student / staff number as the institution writes it
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub department: String,
    #[serde(default)]
    pub position: String,
    /// the institution's own word for it (재학, 휴학, 재직 ...)
    #[serde(default)]
    pub status: String,
    /// currently enrolled / employed
    pub active: bool,
}

pub enum Lookup {
    Found(Identity),
    /// wrong number or password (HTTP 401 / 404 from the plugin)
    Rejected,
}

#[derive(Clone)]
pub struct Plugin {
    client: reqwest::Client,
    url: String,
    token: Option<String>,
}

impl Plugin {
    pub fn new(url: &str, token: Option<String>) -> anyhow::Result<Plugin> {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(crate::site::http::tls_config(&[])?)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(5))
            .user_agent(concat!("dari/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building the identity plugin client")?;
        Ok(Plugin { client, url: url.to_string(), token })
    }

    /// Never logs the password; errors carry no request body or URL.
    pub async fn lookup(&self, id: &str, password: &str) -> anyhow::Result<Lookup> {
        let mut req = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "application/json")
            .body(serde_json::to_vec(&json!({ "id": id, "password": password }))?);
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        let resp = req.send().await.map_err(|e| anyhow!("request failed: {}", e.without_url()))?;
        let status = resp.status().as_u16();
        if status == 401 || status == 404 {
            return Ok(Lookup::Rejected);
        }
        if status != 200 {
            bail!("answered HTTP {status}");
        }
        if resp.content_length().is_some_and(|n| n > MAX_BODY as u64) {
            bail!("answer too large");
        }
        let bytes = resp.bytes().await.map_err(|e| anyhow!("reading the answer: {}", e.without_url()))?;
        if bytes.len() > MAX_BODY {
            bail!("answer too large");
        }
        let raw: Identity = serde_json::from_slice(&bytes).context("answer is not the expected JSON")?;
        clean(raw).map(Lookup::Found)
    }
}

fn field(s: &str, max: usize, what: &str) -> anyhow::Result<String> {
    let s = single_line(s.trim());
    if s.chars().count() > max {
        bail!("{what} longer than {max} characters");
    }
    Ok(s)
}

fn clean(r: Identity) -> anyhow::Result<Identity> {
    let id = field(&r.id, 64, "id")?;
    let name = field(&r.name, 150, "name")?;
    if id.is_empty() || name.is_empty() {
        bail!("answer without id or name");
    }
    Ok(Identity {
        id,
        name,
        department: field(&r.department, 150, "department")?,
        position: field(&r.position, 150, "position")?,
        status: field(&r.status, 50, "status")?,
        active: r.active,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_answers() {
        let ok: Identity = serde_json::from_str(r#"{"id":" 201912345 ","name":"홍길동\n","active":true}"#).unwrap();
        let c = clean(ok).unwrap();
        assert_eq!((c.id.as_str(), c.name.as_str(), c.department.as_str()), ("201912345", "홍길동", ""));
        let no_name: Identity = serde_json::from_str(r#"{"id":"1","name":" ","active":true}"#).unwrap();
        assert!(clean(no_name).is_err());
        assert!(serde_json::from_str::<Identity>(r#"{"id":"1","name":"a"}"#).is_err());
    }
}
