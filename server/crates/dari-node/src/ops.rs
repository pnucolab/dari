//! `dari-node ops`: long-polls `GET /api/node/ops/next?wait=25` and executes node ops
//! (storage: `nfs.*`, `home.*`; compute: `apt.*`), reporting via `POST /api/node/ops/result`.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};

use crate::config::{self, Role};
use crate::fsops;
use crate::home::Homes;
use crate::http::Api;
use crate::{apt, paths};

pub fn failure(msg: impl Into<String>) -> (bool, Value) {
    (
        false,
        json!({"changed": 0, "skipped": 0, "error_count": 1, "errors": [{"path": "", "error": msg.into()}]}),
    )
}

fn role_name(r: Role) -> &'static str {
    match r {
        Role::Compute => "compute",
        Role::Storage => "storage",
    }
}

pub fn run_nfs(
    kind: &str,
    payload: &Value,
    exports_text: &str,
    home_root: Option<String>,
) -> (bool, Value) {
    let job = match fsops::parse_payload(kind, payload, home_root) {
        Ok(j) => j,
        Err(e) => return failure(e),
    };
    // only below a root this node currently exports (defence against a confused/compromised API)
    let root = job.root.to_string_lossy();
    if !config::exported_roots(exports_text)
        .iter()
        .any(|r| *r == root)
    {
        return failure(format!("{root} is not exported by this node"));
    }
    match fsops::run(&job) {
        Ok(o) => (o.error_count == 0, o.to_json()),
        Err(e) => failure(e),
    }
}

fn s<'a>(p: &'a Value, k: &str) -> Result<&'a str, String> {
    p.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {k}"))
}

fn id(p: &Value, k: &str) -> Result<u32, String> {
    p.get(k)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("missing {k}"))
}

pub fn run_home(kind: &str, payload: &Value, local_home_root: Option<String>) -> (bool, Value) {
    let res = (|| -> Result<bool, String> {
        let root = s(payload, "home_root")?;
        if !paths::valid_root(root) {
            return Err("invalid home_root".into());
        }
        if local_home_root.as_deref() != Some(root) {
            return Err(format!("this node does not host the DARI homes at {root}"));
        }
        let homes = Homes::new(PathBuf::from(root));
        let r = match kind {
            "home.provision" => homes.provision(
                s(payload, "username")?,
                id(payload, "uid")?,
                id(payload, "gid")?,
            ),
            "home.rename" => homes.rename(s(payload, "old")?, s(payload, "new")?),
            "home.archive_remove" => homes.archive_remove(s(payload, "username")?),
            "home.transfer" => homes.transfer(
                s(payload, "from")?,
                s(payload, "to")?,
                id(payload, "uid")?,
                id(payload, "gid")?,
            ),
            other => return Err(format!("unsupported op {other}")),
        };
        r.map_err(|e| format!("{e:#}"))
    })();
    match res {
        Ok(changed) => (
            true,
            json!({"changed": u8::from(changed), "skipped": 0, "errors": []}),
        ),
        Err(e) => failure(e),
    }
}

pub async fn execute(role: Role, kind: &str, payload: Value) -> (bool, Value) {
    let kind_owned = kind.to_string();
    match role {
        // one client package serves every role: DARI queues only the ops of the node's roles, and
        // nfs / home ops act only below this node's DARI exports and home root
        _ if kind.starts_with("nfs.") => tokio::task::spawn_blocking(move || {
            let exports = std::fs::read_to_string(config::EXPORTS_FILE).unwrap_or_default();
            run_nfs(&kind_owned, &payload, &exports, config::local_home_root())
        })
        .await
        .unwrap_or_else(|e| failure(format!("executor panicked: {e}"))),
        _ if kind.starts_with("home.") => tokio::task::spawn_blocking(move || {
            run_home(&kind_owned, &payload, config::local_home_root())
        })
        .await
        .unwrap_or_else(|e| failure(format!("executor panicked: {e}"))),
        _ if kind == "apt.install" || kind == "apt.remove" => {
            apt::execute(kind, &payload).await
        }
        _ if kind == "wol.send" => wake(&payload),
        _ => failure(format!(
            "unsupported op kind {kind:?} on a {} node",
            role_name(role)
        )),
    }
}

/// Magic packet (6 x 0xff, then the hardware address 16 times) to UDP port 9 of the network's
/// broadcast address, for each address in `macs`.
pub fn wake(payload: &Value) -> (bool, Value) {
    let Some(bcast) = payload["broadcast"].as_str().and_then(|b| b.parse::<std::net::Ipv4Addr>().ok()) else {
        return failure("invalid broadcast address");
    };
    let macs: Vec<[u8; 6]> = payload["macs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(8)
        .filter_map(|m| {
            let b: Vec<u8> = m.split(':').filter_map(|x| u8::from_str_radix(x, 16).ok()).collect();
            <[u8; 6]>::try_from(b).ok()
        })
        .collect();
    if macs.is_empty() {
        return failure("no hardware address");
    }
    let sock = match std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| s.set_broadcast(true).map(|_| s)) {
        Ok(s) => s,
        Err(e) => return failure(format!("socket: {e}")),
    };
    let mut sent = 0;
    for mac in &macs {
        let mut pkt = vec![0xffu8; 6];
        for _ in 0..16 {
            pkt.extend_from_slice(mac);
        }
        for _ in 0..3 {
            for dst in [bcast, std::net::Ipv4Addr::BROADCAST] {
                if sock.send_to(&pkt, (dst, 9)).is_ok() {
                    sent += 1;
                }
            }
        }
    }
    (sent > 0, serde_json::json!({ "sent": sent }))
}

async fn report(api: &Api, id: i64, ok: bool, result: &Value) {
    let body = json!({"id": id, "ok": ok, "result": result});
    for attempt in 1..=10u64 {
        match api.post("/node/ops/result", &body).await {
            Ok(r) if r.ok() => return,
            Ok(r) => tracing::warn!(
                "op {id}: reporting the result failed: HTTP {} {}",
                r.status,
                r.error_code()
            ),
            Err(e) => tracing::warn!("op {id}: reporting the result failed: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(5 * attempt)).await;
    }
    tracing::error!("op {id}: giving up reporting the result");
}

pub async fn run(role: Role) -> anyhow::Result<()> {
    let cfg = config::load(role)?;
    let api = Api::new(&cfg, Duration::from_secs(60))?;
    tracing::info!("node ops executor started ({} node)", role_name(role));
    let mut backoff = 5u64;
    loop {
        let r = api
            .get_with_timeout(
                "/node/ops/next",
                &[("wait", "25")],
                Some(Duration::from_secs(45)),
            )
            .await;
        let wait = match r {
            Ok(r) if r.status == 204 => 0,
            Ok(r) if r.ok() => {
                let op_id = r.body.get("id").and_then(Value::as_i64);
                let kind = r
                    .body
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let payload = r.body.get("payload").cloned().unwrap_or(Value::Null);
                match op_id {
                    Some(op_id) => {
                        tracing::info!("op {op_id}: {kind}");
                        let (ok, result) = execute(role, &kind, payload).await;
                        if ok {
                            tracing::info!("op {op_id}: done");
                        } else {
                            tracing::warn!("op {op_id}: failed: {result}");
                        }
                        report(&api, op_id, ok, &result).await;
                        backoff = 5;
                        0
                    }
                    None => {
                        // a 200 without an op (e.g. a proxy page): back off instead of spinning
                        tracing::warn!("ops/next: malformed response");
                        backoff
                    }
                }
            }
            Ok(r) if r.status == 404 => 60, // DARI without node ops yet
            Ok(r) => {
                tracing::warn!("ops/next: HTTP {} {}", r.status, r.error_code());
                backoff
            }
            Err(e) => {
                tracing::warn!("ops/next: {e:#}");
                backoff
            }
        };
        if wait > 0 {
            tokio::time::sleep(Duration::from_secs(wait)).await;
            if wait == backoff {
                backoff = (backoff * 2).min(60);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfs_requires_exported_root_and_valid_payload() {
        let p = json!({"op": "chmod", "recursive": false, "rel_root": "/srv/lab", "rel_paths": ["a"],
                       "allowed_gids": [70001], "args": {"mode": "g+w"}, "caller_uid": 70010});
        let (ok, r) = run_nfs("nfs.chmod", &p, "/srv/other 10.0.0.1(rw)\n", None);
        assert!(!ok);
        assert!(
            r["errors"][0]["error"]
                .as_str()
                .unwrap()
                .contains("not exported")
        );
        let bad = json!({"rel_root": "/srv/lab", "rel_paths": ["../x"], "allowed_gids": [70001], "args": {"mode": "g+w"}});
        let (ok, r) = run_nfs("nfs.chmod", &bad, "/srv/lab 10.0.0.1(rw)\n", None);
        assert!(!ok);
        assert!(
            r["errors"][0]["error"]
                .as_str()
                .unwrap()
                .contains("invalid path")
        );
        let setuid = json!({"rel_root": "/srv/lab", "rel_paths": ["x"], "allowed_gids": [70001], "args": {"mode": "4755"}});
        let (_, r) = run_nfs("nfs.chmod", &setuid, "/srv/lab x\n", None);
        assert_eq!(r["errors"][0]["error"], "invalid_mode");
    }

    #[test]
    fn home_requires_local_home_root() {
        let p = json!({"username": "alice", "uid": 70001, "gid": 70001, "home_root": "/dari-home"});
        let (ok, r) = run_home("home.provision", &p, None);
        assert!(!ok);
        assert!(
            r["errors"][0]["error"]
                .as_str()
                .unwrap()
                .contains("does not host")
        );
        let (ok, _) = run_home("home.provision", &p, Some("/other".into()));
        assert!(!ok);
    }
}
