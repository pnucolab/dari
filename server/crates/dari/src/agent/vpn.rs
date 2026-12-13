//! /etc/qr secret files, OpenVPN management `kill`, VPN policy files.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};

use crate::totp;
use crate::validate::is_valid_username;

/// Atomically write `dir/name` (tmp file + rename) with `mode`.
pub fn atomic_write(dir: &Path, name: &str, content: &[u8], mode: u32) -> anyhow::Result<()> {
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        bail!("invalid file name");
    }
    let tmp = dir.join(format!(".{name}.{}.tmp", hex::encode(crate::crypto::random_bytes::<6>())));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    let res = (|| -> anyhow::Result<()> {
        f.write_all(content)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        std::fs::rename(&tmp, dir.join(name))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// `/etc/qr/<user>`: root:root 0400, pam_google_authenticator format.
pub fn write_secret(qr_dir: &Path, username: &str, secret: &str) -> anyhow::Result<()> {
    if !is_valid_username(username) {
        bail!("refusing invalid user name");
    }
    if !totp::is_valid_secret(secret) {
        bail!("invalid TOTP secret");
    }
    atomic_write(qr_dir, username, totp::pam_file(secret).as_bytes(), 0o400)?;
    // the agent runs as root, so the file is root:root; make sure even if the dir is setgid
    let path = qr_dir.join(username);
    rustix::fs::chown(&path, Some(rustix::fs::Uid::ROOT), Some(rustix::fs::Gid::ROOT)).ok();
    Ok(())
}

pub fn delete_secret(qr_dir: &Path, username: &str) -> anyhow::Result<()> {
    if !is_valid_username(username) {
        bail!("refusing invalid user name");
    }
    match std::fs::remove_file(qr_dir.join(username)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// `kill <cn>` on every OpenVPN management socket in `mgmt_dir` (udp.sock, tcp.sock).
pub fn kill_sessions(mgmt_dir: &Path, username: &str) -> anyhow::Result<()> {
    if !is_valid_username(username) {
        bail!("refusing invalid user name");
    }
    for sock in ["udp.sock", "tcp.sock"] {
        let path = mgmt_dir.join(sock);
        if !path.exists() {
            continue;
        }
        match management_kill(&path, username) {
            Ok(r) => tracing::info!("openvpn {sock}: kill {username}: {r}"),
            Err(e) => tracing::warn!("openvpn {sock}: kill {username} failed: {e:#}"),
        }
    }
    Ok(())
}

fn management_kill(path: &Path, cn: &str) -> anyhow::Result<String> {
    let stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    writer.write_all(format!("kill {cn}\n").as_bytes())?;
    let mut line = String::new();
    for _ in 0..50 {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let l = line.trim_end();
        if l.starts_with("SUCCESS:") || l.starts_with("ERROR:") {
            let _ = writer.write_all(b"quit\n");
            return Ok(l.to_string());
        }
    }
    let _ = writer.write_all(b"quit\n");
    Ok("no answer".into())
}

/// `servers` (one IP per line) and `acl` (`username ip` per line).
pub fn policy_content(servers: &[String], acl: &[(String, String)]) -> (String, String) {
    let mut s = String::new();
    for ip in servers {
        if ip.parse::<std::net::IpAddr>().is_ok() {
            s.push_str(ip);
            s.push('\n');
        }
    }
    let mut a = String::new();
    for (u, ip) in acl {
        if is_valid_username(u) && ip.parse::<std::net::IpAddr>().is_ok() {
            a.push_str(&format!("{u} {ip}\n"));
        }
    }
    (s, a)
}

/// `routes`: `<subnet> <gateway>` per line (IPv4 only, re-validated), for `dari site-routes`.
pub fn routes_content(routes: &[crate::api::sites::Route]) -> String {
    let mut s = String::new();
    for r in routes {
        if let (Ok(net), Ok(via)) = (r.subnet.parse::<ipnet::Ipv4Net>(), r.via.parse::<std::net::Ipv4Addr>()) {
            s.push_str(&format!("{} {via}\n", net.trunc()));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_file() {
        let dir = std::env::temp_dir().join(format!("dari-qr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        // chown to root fails as non-root, which is ignored
        write_secret(&dir, "alice", secret).unwrap();
        let p = dir.join("alice");
        let content = std::fs::read_to_string(&p).unwrap();
        assert_eq!(content, totp::pam_file(secret));
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o400);
        assert!(write_secret(&dir, "../x", secret).is_err());
        assert!(write_secret(&dir, "bob", "not a secret").is_err());
        delete_secret(&dir, "alice").unwrap();
        delete_secret(&dir, "alice").unwrap();
        assert!(!p.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_files() {
        let (s, a) = policy_content(
            &["10.0.0.1".into(), "bad".into()],
            &[("alice".into(), "10.0.0.1".into()), ("Bad Name".into(), "10.0.0.2".into())],
        );
        assert_eq!(s, "10.0.0.1\n");
        assert_eq!(a, "alice 10.0.0.1\n");
    }
}
