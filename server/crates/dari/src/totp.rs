//! RFC 6238 TOTP (SHA1 / 30 s / 6 digits, Google Authenticator compatible), base32,
//! the pam_google_authenticator secret-file format and the QR code SVG.

use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u64 = 0;
    let mut bits = 0u32;
    for &b in data {
        buffer = (buffer << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut buffer: u64 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        if c == b'=' || c == b' ' {
            continue;
        }
        let v = ALPHABET.iter().position(|&a| a == c.to_ascii_uppercase())? as u64;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// A secret as stored in /etc/qr files: base32 upper-case, 16..=128 chars.
pub fn is_valid_secret(s: &str) -> bool {
    (16..=128).contains(&s.len()) && s.bytes().all(|c| ALPHABET.contains(&c)) && base32_decode(s).is_some_and(|k| k.len() >= 10)
}

/// New 160-bit secret.
pub fn generate_secret() -> String {
    base32_encode(&crate::crypto::random_bytes::<20>())
}

pub fn hotp(key: &[u8], counter: u64) -> u32 {
    let Ok(mut mac) = <Hmac<Sha1> as KeyInit>::new_from_slice(key) else { return u32::MAX };
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = (u32::from(h[off]) & 0x7f) << 24 | u32::from(h[off + 1]) << 16 | u32::from(h[off + 2]) << 8 | u32::from(h[off + 3]);
    bin % 1_000_000
}

/// Returns the matched time step (±1 window) for a 6-digit code.
pub fn verify(secret_b32: &str, code: &str, unix_time: u64) -> Option<u64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let key = base32_decode(secret_b32)?;
    let step = unix_time / 30;
    let mut found = None;
    // Check all candidates (no early exit) to keep timing independent of which one matched.
    for s in [step.saturating_sub(1), step, step + 1] {
        if subtle::ConstantTimeEq::ct_eq(&hotp(&key, s).to_be_bytes()[..], &want.to_be_bytes()[..]).into() {
            found = Some(s);
        }
    }
    found
}

/// File written to /etc/qr/<user> for pam_google_authenticator.
pub fn pam_file(secret_b32: &str) -> String {
    format!("{secret_b32}\n\" RATE_LIMIT 3 30\n\" WINDOW_SIZE 3\n\" DISALLOW_REUSE\n\" TOTP_AUTH\n")
}

/// First line of an existing secret file.
pub fn parse_pam_file(content: &str) -> Option<String> {
    let first = content.lines().next()?.trim();
    is_valid_secret(first).then(|| first.to_string())
}

/// Default service name (issuer) shown by authenticator apps.
pub const DEFAULT_ISSUER: &str = "DARI";

/// Names shown by authenticator apps: settings `otp_issuer` (service name) and `otp_host`
/// (host name appended to the account, `account@host`; empty = account only).
#[derive(Clone, Debug)]
pub struct OtpNames {
    pub issuer: String,
    pub host: String,
}

impl OtpNames {
    pub async fn load<'e>(ex: impl sqlx::PgExecutor<'e>) -> sqlx::Result<Self> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT key, value FROM settings WHERE key IN ('otp_issuer', 'otp_host')").fetch_all(ex).await?;
        let get = |k: &str| rows.iter().find(|(key, _)| key == k).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
        let issuer = get("otp_issuer");
        Ok(Self { issuer: if issuer.is_empty() { DEFAULT_ISSUER.to_string() } else { issuer }, host: get("otp_host") })
    }
}

/// Service name: one line, 1..=64 characters, no `:` (the label separator).
pub fn is_valid_issuer(s: &str) -> bool {
    let n = s.chars().count();
    (1..=64).contains(&n) && !s.chars().any(|c| c == ':' || c.is_control())
}

/// Host name: letters, digits, `.` and `-`, at most 253 characters (empty allowed: no host).
pub fn is_valid_host(s: &str) -> bool {
    s.len() <= 253 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn enc(s: &str) -> String {
    // path / query component: percent-encode everything but unreserved characters
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>().replace('+', "%20")
}

/// `otpauth://totp/<issuer>:<account>[@<host>]?secret=…&issuer=<issuer>`
pub fn otpauth_uri(names: &OtpNames, account: &str, secret_b32: &str) -> String {
    let account = if names.host.is_empty() { account.to_string() } else { format!("{account}@{}", names.host) };
    let issuer = enc(&names.issuer);
    format!("otpauth://totp/{issuer}:{}?secret={secret_b32}&issuer={issuer}", enc(&account))
}

/// `data:image/svg+xml;base64,...` QR code.
pub fn qr_svg_data_url(text: &str) -> anyhow::Result<String> {
    use qrcodegen::{QrCode, QrCodeEcc};
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).map_err(|e| anyhow::anyhow!("qr: {e:?}"))?;
    let border = 4;
    let size = qr.size() + border * 2;
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                path.push_str(&format!("M{},{}h1v1h-1z", x + border, y + border));
            }
        }
    }
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" width=\"300\" height=\"300\" shape-rendering=\"crispEdges\"><rect width=\"100%\" height=\"100%\" fill=\"#fff\"/><path d=\"{path}\" fill=\"#000\"/></svg>"
    );
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(svg)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_roundtrip() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("MZXW6YTBOI").unwrap(), b"foobar");
        assert_eq!(base32_decode("mzxw6ytboi======").unwrap(), b"foobar");
        assert!(base32_decode("MZ1").is_none());
        let s = generate_secret();
        assert_eq!(s.len(), 32);
        assert!(is_valid_secret(&s));
    }

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B, SHA1 seed "12345678901234567890" (last 6 digits)
        let key = b"12345678901234567890";
        let secret = base32_encode(key);
        assert_eq!(hotp(key, 59 / 30), 287082);
        assert_eq!(hotp(key, 1111111109 / 30), 81804);
        assert_eq!(hotp(key, 1234567890 / 30), 5924);
        assert_eq!(hotp(key, 2000000000 / 30), 279037);
        assert_eq!(verify(&secret, "287082", 59), Some(1));
        assert_eq!(verify(&secret, "287082", 59 + 30), Some(1)); // previous step accepted
        assert_eq!(verify(&secret, "287082", 59 + 90), None);
        assert_eq!(verify(&secret, "081804", 1111111109), Some(1111111109 / 30));
        assert_eq!(verify(&secret, "81804", 1111111109), None);
        assert_eq!(verify(&secret, "abcdef", 59), None);
    }

    #[test]
    fn pam_file_format() {
        let f = pam_file("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        assert_eq!(
            f,
            "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n\" RATE_LIMIT 3 30\n\" WINDOW_SIZE 3\n\" DISALLOW_REUSE\n\" TOTP_AUTH\n"
        );
        assert_eq!(parse_pam_file(&f).as_deref(), Some("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"));
        assert_eq!(parse_pam_file("garbage\n"), None);
    }

    #[test]
    fn qr() {
        let names = OtpNames { issuer: DEFAULT_ISSUER.into(), host: String::new() };
        let uri = otpauth_uri(&names, "alice", "JBSWY3DPEHPK3PXP");
        assert_eq!(uri, "otpauth://totp/DARI:alice?secret=JBSWY3DPEHPK3PXP&issuer=DARI");
        let names = OtpNames { issuer: "My Lab VPN".into(), host: "gate.example.org".into() };
        assert_eq!(
            otpauth_uri(&names, "alice", "JBSWY3DPEHPK3PXP"),
            "otpauth://totp/My%20Lab%20VPN:alice%40gate.example.org?secret=JBSWY3DPEHPK3PXP&issuer=My%20Lab%20VPN"
        );
        assert!(is_valid_issuer("My Lab VPN") && !is_valid_issuer("a:b") && !is_valid_issuer(""));
        assert!(is_valid_host("") && is_valid_host("gate.example.org") && !is_valid_host("a b"));
        assert!(qr_svg_data_url(&otpauth_uri(&names, "alice", "JBSWY3DPEHPK3PXP")).unwrap().starts_with("data:image/svg+xml;base64,"));
    }
}
