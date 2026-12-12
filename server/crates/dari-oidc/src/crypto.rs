//! Small cryptographic helpers: random tokens, hashing, PKCE, secretbox.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Base64url (no padding).
pub fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// `n` bytes from the OS-seeded CSPRNG.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::fill(&mut buf[..]);
    buf
}

/// A new opaque secret (authorization code, access/refresh token, client secret):
/// 32 random bytes, base64url.
pub fn new_token() -> String {
    b64url(&random_bytes::<32>())
}

/// SHA-256 digest.
pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

/// Storage key of an opaque token / code / client secret.
pub fn token_hash(token: &str) -> Vec<u8> {
    sha256(token.as_bytes())
}

/// Constant-time equality of two byte strings (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Compare a presented client secret against its stored SHA-256 hash in constant time.
pub fn verify_secret(presented: &str, stored_hash: &[u8]) -> bool {
    ct_eq(&token_hash(presented), stored_hash)
}

fn is_unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~')
}

/// RFC 7636 §4.1: code_verifier = 43*128 unreserved characters.
pub fn valid_code_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len()) && v.bytes().all(is_unreserved)
}

/// An S256 code_challenge is exactly base64url(SHA-256) = 43 characters of the base64url alphabet.
pub fn valid_s256_challenge(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// PKCE S256 transformation.
pub fn pkce_s256(verifier: &str) -> String {
    b64url(&sha256(verifier.as_bytes()))
}

/// Verify a PKCE code_verifier against the stored S256 challenge (only S256 is supported).
pub fn verify_pkce(verifier: &str, challenge: &str, method: &str) -> bool {
    method == "S256"
        && valid_code_verifier(verifier)
        && ct_eq(pkce_s256(verifier).as_bytes(), challenge.as_bytes())
}

/// OIDC `at_hash`: base64url of the left half of SHA-256(access_token).
pub fn at_hash(access_token: &str) -> String {
    let d = sha256(access_token.as_bytes());
    b64url(&d[..16])
}

/// XChaCha20-Poly1305 encrypt; output = 24-byte nonce || ciphertext+tag.
pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_bytes = random_bytes::<24>();
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail for in-memory buffers");
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    out
}

/// Inverse of [`seal`]. `None` if the key / aad is wrong or the data was tampered with.
pub fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 24 + 16 {
        return None;
    }
    let (nonce_bytes, ct) = sealed.split_at(24);
    let nonce = XNonce::try_from(nonce_bytes).ok()?;
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt(&nonce, Payload { msg: ct, aad }).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256(verifier), challenge);
        assert!(valid_s256_challenge(challenge));
        assert!(verify_pkce(verifier, challenge, "S256"));
        // plain is never accepted, even when verifier == challenge
        assert!(!verify_pkce(challenge, challenge, "plain"));
        assert!(!verify_pkce(verifier, challenge, "plain"));
        // wrong verifier
        assert!(!verify_pkce(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXX",
            challenge,
            "S256"
        ));
    }

    #[test]
    fn pkce_verifier_format() {
        assert!(!valid_code_verifier("short"));
        assert!(!valid_code_verifier(&"a".repeat(129)));
        assert!(valid_code_verifier(&"a".repeat(43)));
        assert!(valid_code_verifier(&"a".repeat(128)));
        assert!(!valid_code_verifier(&format!("{}+", "a".repeat(43))));
        assert!(!valid_s256_challenge(&"a".repeat(42)));
        assert!(!valid_s256_challenge(&format!("{}=", "a".repeat(42))));
    }

    #[test]
    fn tokens_are_random_and_hashed() {
        let a = new_token();
        let b = new_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert_eq!(token_hash(&a).len(), 32);
        assert!(verify_secret(&a, &token_hash(&a)));
        assert!(!verify_secret(&b, &token_hash(&a)));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn secretbox_roundtrip_and_tamper() {
        let key = [7u8; 32];
        let sealed = seal(&key, b"kid1", b"hello");
        assert_eq!(open(&key, b"kid1", &sealed).as_deref(), Some(&b"hello"[..]));
        assert!(open(&key, b"kid2", &sealed).is_none());
        assert!(open(&[8u8; 32], b"kid1", &sealed).is_none());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&key, b"kid1", &bad).is_none());
        assert!(open(&key, b"kid1", &sealed[..10]).is_none());
    }

    #[test]
    fn at_hash_is_left_half() {
        // 16 bytes -> 22 base64url chars
        assert_eq!(at_hash("token").len(), 22);
    }
}
