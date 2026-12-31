//! `dari-node client-cert`: the node's LDAPS client certificate (mutual TLS with the DARI LDAP
//! server). The key pair (ML-DSA-65) is generated here and never leaves the node: only the public
//! key goes to DARI (`POST /api/node/client-cert`), which returns a short-lived certificate signed
//! by its node CA. Renewed when it is missing, does not match the key, or expires within the
//! renewal window. Prints `changed` or `unchanged`.
//!
//! Files: `/etc/dari/client.key` (PKCS#8, 0640 root:nslcd, readable by nslcd and the relay) and
//! `/etc/dari/client.crt` (0644).

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;

use crate::config;
use crate::http::Api;

pub const KEY_FILE: &str = "/etc/dari/client.key";
pub const CERT_FILE: &str = "/etc/dari/client.crt";
/// renew when less than this is left (the server may announce its own window)
const DEFAULT_RENEW_DAYS: i64 = 5;
const KEY_GROUP: &str = "nslcd";

// --- minimal DER reading (our own certificates only) -------------------------------------------

/// (tag, content, rest)
fn read_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&first, mut b) = b.split_first()?;
    let len = if first < 0x80 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        let l = b[..n].iter().fold(0usize, |acc, x| (acc << 8) | *x as usize);
        b = &b[n..];
        l
    };
    if b.len() < len {
        return None;
    }
    Some((tag, &b[..len], &b[len..]))
}

fn parse_time(tag: u8, s: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(s).ok()?;
    let full = match tag {
        0x17 => {
            let yy: i32 = s.get(..2)?.parse().ok()?;
            format!("{}{s}", if yy < 50 { "20" } else { "19" })
        }
        0x18 => s.to_string(),
        _ => return None,
    };
    chrono::NaiveDateTime::parse_from_str(full.trim_end_matches('Z'), "%Y%m%d%H%M%S").ok().map(|t| t.and_utc().timestamp())
}

/// notAfter (unix seconds) and the SubjectPublicKeyInfo (whole TLV) of a certificate.
pub fn cert_info(der: &[u8]) -> Option<(i64, Vec<u8>)> {
    let (0x30, cert, _) = read_tlv(der)? else { return None };
    let (0x30, tbs, _) = read_tlv(cert)? else { return None };
    let mut rest = tbs;
    let (tag, _, r) = read_tlv(rest)?;
    rest = if tag == 0xa0 { r } else { rest }; // version
    let (_, _, r) = read_tlv(rest)?; // serial
    let (_, _, r) = read_tlv(r)?; // signature algorithm
    let (_, _, r) = read_tlv(r)?; // issuer
    let (0x30, validity, r) = read_tlv(r)? else { return None };
    let (_, _, v) = read_tlv(validity)?;
    let (tag, na, _) = read_tlv(v)?;
    let not_after = parse_time(tag, na)?;
    let (_, _, r) = read_tlv(r)?; // subject
    let before = r.len();
    let (0x30, _, after) = read_tlv(r)? else { return None };
    let spki = r[..before - after.len()].to_vec();
    Some((not_after, spki))
}

// --- files ------------------------------------------------------------------------------------

fn group_id(name: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then(|| f.nth(1)?.parse().ok())?
    })
}

/// Write atomically (temporary file + rename) with `mode`, owned by root and `group` if given.
fn write_file(path: &str, data: &[u8], mode: u32, group: Option<u32>) -> anyhow::Result<()> {
    let tmp = format!("{path}.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).with_context(|| format!("creating {tmp}"))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    if let Some(g) = group {
        std::os::unix::fs::chown(&tmp, Some(0), Some(g)).with_context(|| format!("chown {tmp}"))?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path).with_context(|| format!("renaming {tmp}"))?;
    Ok(())
}

fn pem(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// The node key: loaded, or generated on first use. Keeps owner/mode right on every run.
fn load_or_create_key() -> anyhow::Result<PqdsaKeyPair> {
    let group = group_id(KEY_GROUP);
    if Path::new(KEY_FILE).exists() {
        let der = PrivateKeyDer::from_pem_file(KEY_FILE).with_context(|| format!("reading {KEY_FILE}"))?;
        let PrivateKeyDer::Pkcs8(p8) = der else { bail!("{KEY_FILE} is not a PKCS#8 key") };
        let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, p8.secret_pkcs8_der())
            .map_err(|_| anyhow::anyhow!("{KEY_FILE} is not an ML-DSA-65 key"))?;
        if let Some(g) = group {
            let _ = std::os::unix::fs::chown(KEY_FILE, Some(0), Some(g));
        }
        let _ = std::fs::set_permissions(KEY_FILE, std::fs::Permissions::from_mode(0o640));
        return Ok(key);
    }
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| anyhow::anyhow!("generating the key"))?;
    let p8 = key.to_pkcs8v1().map_err(|_| anyhow::anyhow!("encoding the key"))?;
    write_file(KEY_FILE, pem("PRIVATE KEY", p8.as_ref()).as_bytes(), if group.is_some() { 0o640 } else { 0o600 }, group)?;
    Ok(key)
}

fn needs_renewal(spki: &[u8], renew_days: i64) -> bool {
    let Ok(der) = CertificateDer::from_pem_file(CERT_FILE) else { return true };
    let Some((not_after, cert_spki)) = cert_info(der.as_ref()) else { return true };
    cert_spki != spki || not_after - chrono::Utc::now().timestamp() < renew_days * 86400
}

pub async fn run() -> anyhow::Result<()> {
    let key = load_or_create_key()?;
    let spki = key.public_key().as_der().map_err(|_| anyhow::anyhow!("encoding the public key"))?;
    let spki = spki.as_ref().to_vec();
    if !needs_renewal(&spki, DEFAULT_RENEW_DAYS) {
        println!("unchanged");
        return Ok(());
    }
    let role = config::detect_role(None)?;
    let cfg = config::load(role)?;
    let api = Api::new(&cfg, Duration::from_secs(30))?;
    let resp = api.post("/node/client-cert", &json!({ "public_key": B64.encode(&spki) })).await?;
    if !resp.ok() {
        bail!("POST /node/client-cert: HTTP {} {}", resp.status, resp.error_code());
    }
    let cert = resp.body.get("certificate").and_then(|v| v.as_str()).context("no certificate in the response")?;
    let der = CertificateDer::from_pem_slice(cert.as_bytes()).context("certificate is not PEM")?;
    match cert_info(der.as_ref()) {
        Some((_, s)) if s == spki => {}
        _ => bail!("the certificate does not match the node key"),
    }
    write_file(CERT_FILE, cert.as_bytes(), 0o644, None)?;
    println!("changed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(parse_time(0x17, b"270107000000Z"), Some(1799280000));
        assert_eq!(parse_time(0x18, b"20500101000000Z"), Some(2524608000));
        assert_eq!(parse_time(0x17, b"x"), None);
    }

    #[test]
    fn bad_der() {
        assert!(cert_info(&[]).is_none());
        assert!(cert_info(&[0x30, 0x82, 0xff]).is_none());
        assert!(cert_info(&[0x30, 0x00]).is_none());
    }
}
