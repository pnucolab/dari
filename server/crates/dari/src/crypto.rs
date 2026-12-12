//! Key derivation, secretbox, tokens and password hashing.

use anyhow::{Context, anyhow, bail};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Subkeys derived from SECRET_KEY.
#[derive(Clone)]
pub struct Keys {
    pub secretbox: [u8; 32],
    pub oidc_secretbox: [u8; 32],
}

impl Keys {
    pub fn derive(secret_key: &str) -> Self {
        Keys {
            secretbox: derive_key(secret_key, "secretbox"),
            oidc_secretbox: derive_key(secret_key, "oidc-secretbox"),
        }
    }
}

/// HKDF-SHA256(SECRET_KEY) -> 32-byte subkey for `label`.
pub fn derive_key(secret_key: &str, label: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"dari-v2"), secret_key.as_bytes());
    let mut okm = [0u8; 32];
    // 32 bytes is always a valid HKDF-SHA256 output length.
    if hk.expand(label.as_bytes(), &mut okm).is_err() {
        unreachable!("hkdf output length");
    }
    okm
}

const BOX_VERSION: u8 = 1;

/// XChaCha20-Poly1305: `version(1) || nonce(24) || ciphertext+tag`. `aad` binds the purpose.
pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad key length"))?;
    let mut nonce = [0u8; 24];
    rand::fill(&mut nonce[..]);
    let ct = cipher
        .encrypt(&nonce.into(), Payload { msg: plaintext, aad })
        .map_err(|_| anyhow!("encryption failed"))?;
    let mut out = Vec::with_capacity(1 + 24 + ct.len());
    out.push(BOX_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open(key: &[u8; 32], aad: &[u8], data: &[u8]) -> anyhow::Result<Vec<u8>> {
    if data.len() < 1 + 24 + 16 || data[0] != BOX_VERSION {
        bail!("invalid secretbox");
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad key length"))?;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&data[1..25]);
    cipher
        .decrypt(&nonce.into(), Payload { msg: &data[25..], aad })
        .map_err(|_| anyhow!("decryption failed"))
}

pub fn seal_str(key: &[u8; 32], aad: &[u8], plaintext: &str) -> anyhow::Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(seal(key, aad, plaintext.as_bytes())?))
}

pub fn open_str(key: &[u8; 32], aad: &[u8], data: &str) -> anyhow::Result<String> {
    let raw = URL_SAFE_NO_PAD.decode(data).context("invalid base64")?;
    String::from_utf8(open(key, aad, &raw)?).context("invalid utf-8")
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::fill(&mut b[..]);
    b
}

/// 32 random bytes, base64url without padding (43 chars).
pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// What the DB stores for a bearer token (session, email token, API key).
pub fn token_hash(token: &str) -> Vec<u8> {
    sha256(token.as_bytes()).to_vec()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn argon2() -> Argon2<'static> {
    // OWASP: argon2id m=19456 KiB, t=2, p=1. These params are always valid.
    let params = Params::new(19456, 2, 1, Some(32)).unwrap_or_default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// argon2id PHC string (`$argon2id$v=19$m=19456,t=2,p=1$salt$hash`).
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let hash = argon2()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(hash.to_string())
}

/// LDAP userPassword value for slapd's argon2 module.
pub fn ldap_password_hash(password: &str) -> anyhow::Result<String> {
    Ok(format!("{{ARGON2}}{}", hash_password(password)?))
}

fn verify_argon2(password: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok(),
        Err(_) => false,
    }
}

/// Django `pbkdf2_sha256$<iterations>$<salt>$<base64 hash>`.
pub fn verify_django_pbkdf2(password: &str, encoded: &str) -> bool {
    let mut parts = encoded.splitn(4, '$');
    let (Some(alg), Some(iter), Some(salt), Some(hash)) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if alg != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iterations) = iter.parse::<u32>() else { return false };
    if iterations == 0 || iterations > 10_000_000 {
        return false;
    }
    let Ok(expected) = STANDARD.decode(hash) else { return false };
    if expected.is_empty() || expected.len() > 64 {
        return false;
    }
    let mut out = vec![0u8; expected.len()];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iterations, &mut out);
    ct_eq(&out, &expected)
}

/// Verify a guest password hash (argon2 PHC or legacy Django pbkdf2).
/// Returns (ok, needs_rehash).
pub fn verify_password_hash(password: &str, stored: &str) -> (bool, bool) {
    if stored.starts_with("$argon2") {
        (verify_argon2(password, stored), false)
    } else if stored.starts_with("pbkdf2_sha256$") {
        let ok = verify_django_pbkdf2(password, stored);
        (ok, ok)
    } else {
        (false, false)
    }
}

/// Verify an LDAP `userPassword` value locally ({ARGON2} or {SSHA}).
pub fn verify_ldap_hash(password: &str, stored: &str) -> bool {
    if let Some(phc) = stored.strip_prefix("{ARGON2}") {
        return verify_argon2(password, phc);
    }
    if let Some(b) = stored.strip_prefix("{SSHA}") {
        let Ok(raw) = STANDARD.decode(b.trim()) else { return false };
        if raw.len() <= 20 {
            return false;
        }
        let (digest, salt) = raw.split_at(20);
        let mut h = sha1::Sha1::new();
        h.update(password.as_bytes());
        h.update(salt);
        let calc: [u8; 20] = h.finalize().into();
        return ct_eq(&calc, digest);
    }
    false
}

/// Run a dummy argon2 verification to make "unknown user" take as long as a real check.
pub fn dummy_verify(password: &str) {
    static DUMMY: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| hash_password("dari-dummy-password").unwrap_or_default());
    let _ = verify_argon2(password, &DUMMY);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secretbox_roundtrip_and_aad() {
        let k = derive_key("x".repeat(40).as_str(), "secretbox");
        let ct = seal(&k, b"totp", b"hello").unwrap();
        assert_eq!(open(&k, b"totp", &ct).unwrap(), b"hello");
        assert!(open(&k, b"other", &ct).is_err());
        let k2 = derive_key("x".repeat(40).as_str(), "oidc-secretbox");
        assert_ne!(k, k2);
        assert!(open(&k2, b"totp", &ct).is_err());
        let s = seal_str(&k, b"a", "pw").unwrap();
        assert_eq!(open_str(&k, b"a", &s).unwrap(), "pw");
    }

    #[test]
    fn token_hashing() {
        let t = random_token();
        assert_eq!(t.len(), 43);
        assert_ne!(t, random_token());
        assert_eq!(token_hash(&t), token_hash(&t));
        assert_eq!(token_hash(&t).len(), 32);
        // sha256("abc")
        assert_eq!(
            hex::encode(token_hash("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn django_pbkdf2() {
        let h = "pbkdf2_sha256$1000$abc$ezAwPW/wuspSU83Z4aU2LP5+de/RqK3RFrreZbJFqEM=";
        assert!(verify_django_pbkdf2("secret", h));
        assert!(!verify_django_pbkdf2("Secret", h));
        let h2 = "pbkdf2_sha256$870000$Q2F2bW9yZVNhbHQ$xfrX306dGp6GytXsZpXSXI0ZG7CzYqBo+nbDFKbl/60=";
        assert!(verify_django_pbkdf2("Guest-Password-2024", h2));
        assert_eq!(verify_password_hash("Guest-Password-2024", h2), (true, true));
        assert!(!verify_django_pbkdf2("x", "argon2$foo"));
        assert!(!verify_django_pbkdf2("x", "pbkdf2_sha256$0$a$b"));
    }

    #[test]
    fn argon2_formats() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert_eq!(verify_password_hash("correct horse battery", &h), (true, false));
        assert_eq!(verify_password_hash("wrong", &h), (false, false));
        let l = ldap_password_hash("correct horse battery").unwrap();
        assert!(l.starts_with("{ARGON2}$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify_ldap_hash("correct horse battery", &l));
        assert!(!verify_ldap_hash("nope", &l));
    }

    #[test]
    fn ssha() {
        assert!(verify_ldap_hash("hunter2hunter2", "{SSHA}B1QIWOsFMl/wV9ee3UZZ+TMc73IBAgME"));
        assert!(!verify_ldap_hash("hunter2", "{SSHA}B1QIWOsFMl/wV9ee3UZZ+TMc73IBAgME"));
        assert!(!verify_ldap_hash("x", "{CRYPT}abc"));
    }
}
