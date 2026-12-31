//! `dari-node enroll`: register this server with DARI while installing, without an admin handing
//! out an API key. Works only from an address in one of DARI's enrollment ranges (Admin > Servers).
//! The API key is generated here and written to `/etc/dari/api-key` (0600); DARI gets only its
//! SHA-256. Prints `unchanged` when a valid key is already installed, `enrolled node-<id>` else.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

use anyhow::{Context, bail};
use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;

use crate::config::{self, API_KEY_FILE};
use crate::http::Api;

fn new_key() -> anyhow::Result<String> {
    let mut b = [0u8; 32];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| anyhow::anyhow!("no randomness"))?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hostname() -> anyhow::Result<String> {
    let h = std::fs::read_to_string("/proc/sys/kernel/hostname").context("reading the host name")?;
    Ok(h.trim().to_ascii_lowercase())
}

fn installed_key() -> bool {
    std::fs::read_to_string(API_KEY_FILE)
        .ok()
        .and_then(|k| k.lines().next().map(|l| config::valid_api_key(l.trim())))
        .unwrap_or(false)
}

fn write_key(key: &str) -> anyhow::Result<()> {
    let tmp = format!("{API_KEY_FILE}.tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {tmp}"))?;
    writeln!(f, "{key}")?;
    f.sync_all()?;
    std::fs::rename(&tmp, API_KEY_FILE).with_context(|| format!("installing {API_KEY_FILE}"))?;
    Ok(())
}

pub async fn run() -> anyhow::Result<()> {
    if installed_key() {
        println!("unchanged");
        return Ok(());
    }
    let role = config::detect_role(None)?;
    let cfg = config::load_unkeyed(role)?;
    let key = new_key()?;
    let api = Api::new(&cfg, Duration::from_secs(30))?;
    let body = json!({ "hostname": hostname()?, "key_hash": hex(digest(&SHA256, key.as_bytes()).as_ref()) });
    let resp = api.post("/node/enroll", &body).await?;
    if resp.status != 200 || resp.body.get("success").and_then(|v| v.as_bool()) != Some(true) {
        let code = resp.body.get("error").and_then(|v| v.as_str()).unwrap_or("");
        match code {
            "enroll_not_allowed" => bail!("DARI refused the enrollment: this address is not in an enrollment range (Admin > Servers)"),
            "already_registered" => bail!("a server with this address was registered by an admin: install with its API key"),
            _ => bail!("enrollment failed (HTTP {}{})", resp.status, if code.is_empty() { String::new() } else { format!(", {code}") }),
        }
    }
    write_key(&key)?;
    let id = resp.body.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
    println!("enrolled node-{id}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        let k = new_key().unwrap();
        assert_eq!(k.len(), 43);
        assert!(config::valid_api_key(&k));
        assert_eq!(hex(&[0, 15, 255]), "000fff");
    }
}
