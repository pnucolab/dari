//! `dari-node labd`: the root-side of nfssudo on compute nodes. Socket-activated
//! (`dari-nfssudo.socket`, `/run/dari/nfssudo.sock`, 0666). The caller is identified with
//! SO_PEERCRED (uid, pid) and its session id (`/proc/<pid>/stat` field 6); a DARI grant is cached
//! per (uid, session) for at most 5 minutes. Without a grant the CLI is asked for the password
//! (3 attempts). Paths are made absolute against the caller's cwd (`/proc/<pid>/cwd`) and
//! normalised lexically; DARI maps them to storage servers and decides.

use std::collections::HashMap;
use std::os::fd::FromRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;

use crate::config::{self, Role};
use crate::http::Api;
use crate::nfscmd::{self, Cmd, USAGE};
use crate::paths;
use crate::proto::{self, ToClient, ToDaemon};

const GRANT_MAX: Duration = Duration::from_secs(300);
const PASSWORD_TIMEOUT: Duration = Duration::from_secs(120);
const OP_WAIT: Duration = Duration::from_secs(600);
const MAX_ATTEMPTS: usize = 3;

struct Grant {
    token: String,
    expires: Instant,
}

struct State {
    api: Api,
    grants: Mutex<HashMap<(u32, i32), Grant>>,
}

struct Conn {
    rd: OwnedReadHalf,
    wr: OwnedWriteHalf,
}

impl Conn {
    async fn send(&mut self, m: ToClient) -> anyhow::Result<()> {
        proto::write_frame_async(&mut self.wr, &m)
            .await
            .context("client went away")
    }
    async fn out(&mut self, text: impl Into<String>) -> anyhow::Result<()> {
        let mut text = text.into();
        text.push('\n');
        self.send(ToClient::Out { text }).await
    }
    async fn err(&mut self, text: impl Into<String>) -> anyhow::Result<()> {
        let mut text = text.into();
        text.push('\n');
        self.send(ToClient::Err { text }).await
    }
}

/// Session id = field 6 of `/proc/<pid>/stat` (the comm field may contain spaces and ')').
pub fn parse_stat_session(stat: &str) -> Option<i32> {
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(3)?.parse().ok()
}

fn session_of(pid: i32) -> anyhow::Result<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .context("reading the caller's session")?;
    parse_stat_session(&stat).ok_or_else(|| anyhow!("cannot parse /proc/{pid}/stat"))
}

fn cwd_of(pid: i32) -> anyhow::Result<String> {
    let p = std::fs::read_link(format!("/proc/{pid}/cwd"))
        .context("reading the caller's working directory")?;
    p.to_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("the working directory is not valid UTF-8"))
}

/// User name for the prompt (NSS through getent: the static binary has no NSS of its own).
async fn username_of(uid: u32) -> String {
    let out = tokio::process::Command::new("/usr/bin/getent")
        .arg("passwd")
        .arg(uid.to_string())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .await;
    if let Ok(o) = out
        && o.status.success()
        && let Some(name) = String::from_utf8_lossy(&o.stdout).split(':').next()
        && paths::valid_username(name)
    {
        return name.to_string();
    }
    format!("uid {uid}")
}

fn listener() -> anyhow::Result<UnixListener> {
    let activated = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        == Some(std::process::id())
        && std::env::var("LISTEN_FDS")
            .ok()
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or(0)
            >= 1;
    if activated {
        // SAFETY: systemd passed the listening socket as fd 3 to this very process (LISTEN_PID).
        let l = unsafe { std::os::unix::net::UnixListener::from_raw_fd(3) };
        l.set_nonblocking(true)?;
        return Ok(UnixListener::from_std(l)?);
    }
    // not socket-activated (manual start): bind the socket ourselves
    std::fs::create_dir_all("/run/dari")?;
    let _ = std::fs::remove_file(proto::SOCKET);
    let l = UnixListener::bind(proto::SOCKET).context("binding the nfssudo socket")?;
    rustix::fs::chmod(proto::SOCKET, rustix::fs::Mode::from_raw_mode(0o666))?;
    Ok(l)
}

pub async fn run() -> anyhow::Result<()> {
    let cfg = config::load(Role::Compute)?;
    let api = Api::new(&cfg, Duration::from_secs(30))?;
    let state = Arc::new(State {
        api,
        grants: Mutex::new(HashMap::new()),
    });
    let listener = listener()?;
    tracing::info!("nfssudo daemon ready");
    loop {
        let (stream, _) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            let cred = match stream.peer_cred() {
                Ok(c) => c,
                Err(e) => return tracing::warn!("peer credentials: {e}"),
            };
            let (rd, wr) = stream.into_split();
            let mut conn = Conn { rd, wr };
            let fut = handle(&st, &mut conn, cred.uid(), cred.pid());
            match tokio::time::timeout(Duration::from_secs(1800), fut).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::debug!("nfssudo connection: {e:#}"),
                Err(_) => tracing::debug!("nfssudo connection timed out"),
            }
        });
    }
}

async fn handle(st: &State, conn: &mut Conn, uid: u32, pid: Option<i32>) -> anyhow::Result<()> {
    let req: ToDaemon = tokio::time::timeout(
        Duration::from_secs(10),
        proto::read_frame_async(&mut conn.rd),
    )
    .await??;
    let ToDaemon::Request { argv } = req else {
        return Ok(());
    };
    let code = match process(st, conn, uid, pid, &argv).await {
        Ok(code) => code,
        Err(e) => {
            conn.err(format!("nfssudo: {e:#}")).await?;
            1
        }
    };
    conn.send(ToClient::Exit { code }).await
}

fn message_for(code: &str) -> String {
    match code {
        "not_lab_admin" => "you are not an administrator of any lab".into(),
        "rate_limited" => "too many requests; try again in a minute".into(),
        "not_nfs_path" => {
            "not on a DARI NFS share or home directory available on this server".into()
        }
        "invalid_mode" => {
            "invalid mode (octal at most 2777 or symbolic; setuid/sticky are not allowed)".into()
        }
        "invalid_path" => "invalid path".into(),
        "unknown_user" => "unknown user".into(),
        "unknown_group" => "unknown group".into(),
        "group_not_allowed" => "that group is not a lab you administer (here)".into(),
        "not_lab_member" => "the new owner is not a member of the lab".into(),
        "cannot_remove_root" => "refusing to remove a share root or home directory".into(),
        "too_many_paths" => "too many paths".into(),
        "invalid_api_key" => "this server is not registered with DARI (invalid API key)".into(),
        "" => "DARI request failed".into(),
        other => format!("DARI refused the request ({other})"),
    }
}

async fn process(
    st: &State,
    conn: &mut Conn,
    uid: u32,
    pid: Option<i32>,
    argv: &[String],
) -> anyhow::Result<i32> {
    let cmd = match nfscmd::parse(argv) {
        Ok(c) => c,
        Err(e) => {
            conn.err(format!("nfssudo: {e}\n{USAGE}")).await?;
            return Ok(2);
        }
    };
    if cmd == Cmd::Help {
        conn.out(USAGE).await?;
        return Ok(0);
    }
    if uid == 0 {
        conn.err("nfssudo: run nfssudo as your own user, not as root")
            .await?;
        return Ok(1);
    }
    let pid = pid.ok_or_else(|| anyhow!("cannot identify the calling process"))?;
    let sid = session_of(pid)?;
    let key = (uid, sid);
    match cmd {
        Cmd::Help => Ok(0),
        Cmd::Logout => {
            st.grants.lock().await.remove(&key);
            conn.out("nfssudo: authorisation cleared").await?;
            Ok(0)
        }
        Cmd::Log => {
            let token = match grant(st, conn, uid, key).await? {
                Ok(t) => t,
                Err(code) => return Ok(code),
            };
            let r = st
                .api
                .get("/node/nfssudo/log", &[("token", &token)])
                .await?;
            if !r.ok() {
                conn.err(format!("nfssudo: {}", message_for(r.error_code())))
                    .await?;
                return Ok(1);
            }
            for line in r.body.as_array().into_iter().flatten() {
                let f = |k: &str| {
                    line.get(k)
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                };
                conn.out(format!(
                    "{}  {}  {}",
                    f("created_at"),
                    f("username"),
                    f("content")
                ))
                .await?;
            }
            Ok(0)
        }
        Cmd::Op {
            op,
            recursive,
            args,
            paths: rel,
        } => {
            let needs_cwd = rel.iter().any(|p| !p.starts_with('/'));
            let cwd = if needs_cwd {
                cwd_of(pid)?
            } else {
                String::from("/")
            };
            let mut abs = Vec::with_capacity(rel.len());
            for p in &rel {
                match paths::absolutize(p, &cwd) {
                    Ok(a) => abs.push(a),
                    Err(e) => {
                        conn.err(format!("nfssudo: {p}: {e}")).await?;
                        return Ok(1);
                    }
                }
            }
            for _ in 0..2 {
                let token = match grant(st, conn, uid, key).await? {
                    Ok(t) => t,
                    Err(code) => return Ok(code),
                };
                let body = json!({"token": token, "uid": uid, "op": op, "recursive": recursive, "args": args, "paths": abs});
                let r = st.api.post("/node/nfssudo/op", &body).await?;
                if r.status == 401 {
                    // expired or revoked: ask again
                    st.grants.lock().await.remove(&key);
                    continue;
                }
                if !r.ok() {
                    conn.err(format!("nfssudo: {}", message_for(r.error_code())))
                        .await?;
                    return Ok(1);
                }
                let ids: Vec<i64> = r
                    .body
                    .get("ops")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_i64)
                    .collect();
                return wait_and_report(st, conn, &ids).await;
            }
            conn.err("nfssudo: authorisation failed").await?;
            Ok(1)
        }
    }
}

/// A valid DARI token for (uid, session), asking for the password if needed.
/// `Ok(Err(code))`: a message was shown, exit with `code`.
async fn grant(
    st: &State,
    conn: &mut Conn,
    uid: u32,
    key: (u32, i32),
) -> anyhow::Result<Result<String, i32>> {
    {
        let mut g = st.grants.lock().await;
        let now = Instant::now();
        g.retain(|_, v| v.expires > now);
        if let Some(v) = g.get(&key) {
            return Ok(Ok(v.token.clone()));
        }
    }
    let name = username_of(uid).await;
    for attempt in 1..=MAX_ATTEMPTS {
        conn.send(ToClient::Prompt {
            text: format!("[nfssudo] password for {name}: "),
        })
        .await?;
        let reply: ToDaemon =
            match tokio::time::timeout(PASSWORD_TIMEOUT, proto::read_frame_async(&mut conn.rd))
                .await
            {
                Ok(Ok(m)) => m,
                Ok(Err(e)) => return Err(anyhow!("client went away: {e}")),
                Err(_) => {
                    conn.err("nfssudo: timed out waiting for the password")
                        .await?;
                    return Ok(Err(1));
                }
            };
        let ToDaemon::Password { password } = reply else {
            return Ok(Err(1));
        };
        if password.is_empty() || password.len() > 1024 {
            conn.err("Sorry, try again.").await?;
            continue;
        }
        let r = st
            .api
            .post(
                "/node/nfssudo/auth",
                &json!({"uid": uid, "password": password}),
            )
            .await?;
        if r.ok() {
            let token = r
                .body
                .get("token")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if token.is_empty() || token.len() > 512 {
                return Err(anyhow!("DARI returned no token"));
            }
            let secs = r
                .body
                .get("expires_in")
                .and_then(Value::as_u64)
                .unwrap_or(300);
            let ttl = Duration::from_secs(secs).min(GRANT_MAX);
            st.grants.lock().await.insert(
                key,
                Grant {
                    token: token.clone(),
                    expires: Instant::now() + ttl,
                },
            );
            return Ok(Ok(token));
        }
        match (r.status, r.error_code()) {
            (401, _) => {
                if attempt < MAX_ATTEMPTS {
                    conn.err("Sorry, try again.").await?;
                }
            }
            (_, code) => {
                conn.err(format!("nfssudo: {}", message_for(code))).await?;
                return Ok(Err(1));
            }
        }
    }
    conn.err(format!(
        "nfssudo: {MAX_ATTEMPTS} incorrect password attempts"
    ))
    .await?;
    Ok(Err(1))
}

fn summary(result: &Value) -> (u64, u64, u64, Vec<(String, String)>) {
    let n = |k: &str| result.get(k).and_then(Value::as_u64).unwrap_or(0);
    let errors: Vec<(String, String)> = result
        .get("errors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|e| {
            let f = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            (f("path"), f("error"))
        })
        .collect();
    let count = n("error_count").max(errors.len() as u64);
    (n("changed"), n("skipped"), count, errors)
}

async fn wait_and_report(st: &State, conn: &mut Conn, ids: &[i64]) -> anyhow::Result<i32> {
    if ids.is_empty() {
        conn.out("nothing to do").await?;
        return Ok(0);
    }
    let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    let start = Instant::now();
    let mut told = false;
    let mut delay = Duration::from_millis(300);
    let ops: Vec<Value> = loop {
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(2));
        let r = st.api.get("/node/nfssudo/op", &[("ids", &list)]).await?;
        if !r.ok() {
            conn.err(format!("nfssudo: {}", message_for(r.error_code())))
                .await?;
            return Ok(1);
        }
        let ops: Vec<Value> = r.body.as_array().cloned().unwrap_or_default();
        let finished = |o: &Value| {
            matches!(
                o.get("status").and_then(Value::as_str),
                Some("done" | "failed")
            )
        };
        if ops.len() >= ids.len() && ops.iter().all(finished) {
            break ops;
        }
        if !told && start.elapsed() > Duration::from_secs(10) {
            conn.err("nfssudo: waiting for the storage server…").await?;
            told = true;
        }
        if start.elapsed() > OP_WAIT {
            conn.err(format!(
                "nfssudo: the storage server has not finished yet (op {list}); it will run when the server is back — see 'nfssudo log'"
            ))
            .await?;
            return Ok(3);
        }
    };
    let mut code = 0;
    for o in &ops {
        let id = o.get("id").and_then(Value::as_i64).unwrap_or(0);
        let status = o.get("status").and_then(Value::as_str).unwrap_or("");
        let result = o.get("result").cloned().unwrap_or(Value::Null);
        let prefix = if ops.len() > 1 {
            format!("op {id}: ")
        } else {
            String::new()
        };
        if result.is_null() {
            conn.err(format!("{prefix}failed on the storage server"))
                .await?;
            code = 1;
            continue;
        }
        let (changed, skipped, errs, first) = summary(&result);
        conn.out(format!(
            "{prefix}changed {changed}, skipped {skipped} (not your lab's group), errors {errs}"
        ))
        .await?;
        for (path, e) in first.iter().take(10) {
            conn.err(format!("  {path}: {e}")).await?;
        }
        if errs > 10 {
            conn.err(format!("  … and {} more", errs - 10)).await?;
        }
        if errs > 0 || status != "done" {
            code = 1;
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_session_field() {
        assert_eq!(
            parse_stat_session("1234 (bash) S 1000 1234 1200 34816 1234 4194560 …"),
            Some(1200)
        );
        assert_eq!(parse_stat_session("42 (a) b) c) R 1 2 77 0"), Some(77));
        assert_eq!(parse_stat_session("garbage"), None);
    }

    #[test]
    fn result_summary() {
        let r = json!({"changed": 3, "skipped": 2, "error_count": 60, "errors": [{"path": "a", "error": "x"}]});
        let (c, s, e, first) = summary(&r);
        assert_eq!((c, s, e), (3, 2, 60));
        assert_eq!(first, vec![("a".to_string(), "x".to_string())]);
        let (_, _, e, _) = summary(&json!({"errors": [{"path": "a", "error": "x"}]}));
        assert_eq!(e, 1);
    }
}
