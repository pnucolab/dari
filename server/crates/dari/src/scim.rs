//! SCIM 2.0 client (`SCIM_URL`, `SCIM_TOKEN`): pushes display names to an application that has its
//! own user list (e.g. Zulip), so a name changed here shows there without a new login. Accounts are
//! matched by email. Only the name is written; accounts are never created, deactivated or deleted.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::config::Config;

const MAX_BODY: usize = 4 << 20;
const PAGE: usize = 100;

#[derive(Deserialize)]
struct Page {
    #[serde(rename = "totalResults")]
    total: usize,
    #[serde(rename = "Resources", default)]
    resources: Vec<Remote>,
}

#[derive(Deserialize)]
struct Remote {
    id: String,
    #[serde(rename = "userName")]
    user_name: String,
    #[serde(default)]
    name: RemoteName,
}

#[derive(Default, Deserialize)]
struct RemoteName {
    #[serde(default)]
    formatted: String,
}

struct Api {
    client: reqwest::Client,
    base: String,
    token: String,
}

impl Api {
    async fn send(&self, method: reqwest::Method, path: &str, body: Option<&Value>) -> anyhow::Result<(u16, Vec<u8>)> {
        let mut req = self
            .client
            .request(method, format!("{}/{path}", self.base))
            .bearer_auth(&self.token)
            .header(reqwest::header::ACCEPT, "application/scim+json");
        if let Some(b) = body {
            req = req.header(reqwest::header::CONTENT_TYPE, "application/scim+json").body(serde_json::to_vec(b)?);
        }
        let resp = req.send().await.map_err(|e| anyhow!("SCIM request failed: {}", e.without_url()))?;
        let status = resp.status().as_u16();
        if resp.content_length().is_some_and(|n| n > MAX_BODY as u64) {
            bail!("SCIM answer too large");
        }
        let bytes = resp.bytes().await.map_err(|e| anyhow!("reading the SCIM answer: {}", e.without_url()))?;
        Ok((status, bytes.to_vec()))
    }

    async fn users(&self) -> anyhow::Result<Vec<Remote>> {
        let mut out: Vec<Remote> = Vec::new();
        loop {
            let path = format!("Users?startIndex={}&count={PAGE}", out.len() + 1);
            let (status, body) = self.send(reqwest::Method::GET, &path, None).await?;
            if status != 200 {
                bail!("SCIM user list: HTTP {status}");
            }
            let page: Page = serde_json::from_slice(&body).context("SCIM user list is not the expected JSON")?;
            let n = page.resources.len();
            out.extend(page.resources);
            if n == 0 || out.len() >= page.total {
                return Ok(out);
            }
        }
    }
}

/// `(remote id, new name)` of the remote accounts whose name differs (`ours`: lowercase email -> name).
fn changes<'a>(ours: &'a HashMap<String, String>, remote: &'a [Remote]) -> Vec<(&'a str, &'a str)> {
    remote
        .iter()
        .filter_map(|r| {
            let name = ours.get(&r.user_name.to_lowercase())?.trim();
            (!name.is_empty() && name != r.name.formatted).then_some((r.id.as_str(), name))
        })
        .collect()
}

/// Compare every account and fix the names that differ (job `scim.sync`).
pub async fn sync(pool: &PgPool, cfg: &Config) -> anyhow::Result<()> {
    let Some((base, token)) = &cfg.scim else {
        return Ok(());
    };
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(crate::site::http::tls_config(&[])?)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(5))
        .user_agent(concat!("dari/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("building the SCIM client")?;
    let api = Api { client, base: base.trim_end_matches('/').to_string(), token: token.clone() };
    let remote = api.users().await?;
    let ours: HashMap<String, String> =
        sqlx::query_as::<_, (String, String)>("SELECT lower(email), name FROM users WHERE is_active AND email <> ''")
            .fetch_all(pool)
            .await?
            .into_iter()
            .collect();
    for (id, name) in changes(&ours, &remote) {
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            tracing::warn!("SCIM: unexpected account id, skipped");
            continue;
        }
        let body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "name.formatted", "value": name }],
        });
        match api.send(reqwest::Method::PATCH, &format!("Users/{id}"), Some(&body)).await?.0 {
            200 | 204 => tracing::info!("SCIM: name of account {id} updated"),
            // the application refuses this one value (length, characters): a retry cannot help
            s @ (400 | 404 | 409 | 422) => tracing::warn!("SCIM: name of account {id} refused (HTTP {s})"),
            s => bail!("SCIM name update: HTTP {s}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_changed_names() {
        let page: Page = serde_json::from_value(json!({
            "totalResults": 4,
            "Resources": [
                { "id": "1", "userName": "Alice@x.org", "name": { "formatted": "Old" } },
                { "id": "2", "userName": "bob@x.org", "name": { "formatted": "Bob" } },
                { "id": "3", "userName": "stranger@x.org", "name": { "formatted": "S" } },
                { "id": "4", "userName": "noname@x.org" },
            ],
        }))
        .unwrap();
        let ours: HashMap<String, String> = [("alice@x.org", "Alice"), ("bob@x.org", "Bob"), ("noname@x.org", " ")]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        assert_eq!(changes(&ours, &page.resources), vec![("1", "Alice")]);
    }
}
