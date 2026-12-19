//! RS256 signing keys: generation, encrypted storage, JWKS, id_token signing / verification.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::RwLock;

use crate::crypto;
use crate::error::Error;

/// RSA modulus size of generated keys.
pub const RSA_BITS: usize = 3072;
/// Keys are rotated automatically after this age; the previous key stays in the JWKS.
const ROTATE_AFTER_DAYS: i64 = 180;
/// Retired keys stay published in the JWKS for this long (longer than any token lifetime).
const RETIRED_PUBLISH_DAYS: i64 = 30;
/// How long the in-memory key cache is trusted before it is reloaded from the database.
const CACHE_TTL: Duration = Duration::from_secs(600);

/// JWT type of access tokens (RFC 9068), so that one is never taken for an id_token.
pub const ACCESS_TOKEN_TYP: &str = "at+jwt";

const AAD_PREFIX: &[u8] = b"dari-oidc signing key ";

struct ActiveKey {
    kid: String,
    /// PKCS#1 DER (what `jsonwebtoken`'s RustCrypto backend expects).
    encoding: EncodingKey,
}

struct Cache {
    active: ActiveKey,
    /// Published keys (active + recently retired).
    jwks: Value,
    decoding: HashMap<String, DecodingKey>,
    loaded: Instant,
}

/// In-memory view of the `signing_keys` table.
pub struct KeyStore {
    secretbox_key: [u8; 32],
    cache: RwLock<Option<Cache>>,
}

#[derive(sqlx::FromRow)]
struct KeyRow {
    kid: String,
    private_der_enc: Vec<u8>,
    public_jwk: Value,
    created_at: DateTime<Utc>,
    active: bool,
}

/// A freshly generated RSA key, ready to be stored.
pub struct GeneratedKey {
    pub kid: String,
    pub private_pkcs1_der: Vec<u8>,
    pub public_jwk: Value,
}

/// Generate a new RSA key (CPU heavy: call from a blocking thread).
pub fn generate_key(bits: usize) -> Result<GeneratedKey, Error> {
    let mut rng = rand::rng();
    let private = rsa::PrivateKey::new(&mut rng, bits).map_err(Error::internal)?;
    let der = private.to_pkcs1_der().map_err(Error::internal)?;
    let n = crypto::b64url(&private.n_bytes());
    let e = crypto::b64url(&private.e_bytes());
    let kid = jwk_thumbprint(&n, &e);
    let public_jwk = json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": n,
        "e": e,
    });
    Ok(GeneratedKey {
        kid,
        private_pkcs1_der: der.as_bytes().to_vec(),
        public_jwk,
    })
}

/// RFC 7638 JWK SHA-256 thumbprint of an RSA public key (base64url).
pub fn jwk_thumbprint(n: &str, e: &str) -> String {
    // Members in lexicographic order, no whitespace.
    let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    crypto::b64url(&crypto::sha256(canonical.as_bytes()))
}

fn aad(kid: &str) -> Vec<u8> {
    [AAD_PREFIX, kid.as_bytes()].concat()
}

fn decoding_key_from_jwk(jwk: &Value) -> Option<DecodingKey> {
    let n = jwk.get("n")?.as_str()?;
    let e = jwk.get("e")?.as_str()?;
    DecodingKey::from_rsa_components(n, e).ok()
}

impl KeyStore {
    pub fn new(secretbox_key: [u8; 32]) -> Self {
        Self {
            secretbox_key,
            cache: RwLock::new(None),
        }
    }

    /// Make sure an active key exists (generating / rotating if needed) and load the cache.
    pub async fn ensure(&self, pool: &PgPool) -> Result<(), Error> {
        {
            let cache = self.cache.read().await;
            if let Some(c) = cache.as_ref()
                && c.loaded.elapsed() < CACHE_TTL
            {
                return Ok(());
            }
        }
        let mut cache = self.cache.write().await;
        if let Some(c) = cache.as_ref()
            && c.loaded.elapsed() < CACHE_TTL
        {
            return Ok(());
        }
        *cache = Some(self.load(pool).await?);
        Ok(())
    }

    async fn load(&self, pool: &PgPool) -> Result<Cache, Error> {
        let mut rows = Self::published_rows(pool).await?;
        let needs_new = match rows.iter().find(|r| r.active) {
            None => true,
            Some(r) => r.created_at < Utc::now() - chrono::Duration::days(ROTATE_AFTER_DAYS),
        };
        if needs_new {
            self.create_key(pool, false).await?;
            rows = Self::published_rows(pool).await?;
        }
        let mut active_row = rows
            .iter()
            .find(|r| r.active)
            .ok_or_else(|| Error::internal("no active signing key"))?;
        let mut der = crypto::open(
            &self.secretbox_key,
            &aad(&active_row.kid),
            &active_row.private_der_enc,
        );
        if der.is_none() {
            // SECRET_KEY changed: the private key is unusable. Start a new key; the old public
            // key stays published for a while so already issued id_tokens still verify.
            tracing::error!(
                kid = %active_row.kid,
                "cannot decrypt the active OIDC signing key (SECRET_KEY changed?); generating a new one"
            );
            self.create_key(pool, true).await?;
            rows = Self::published_rows(pool).await?;
            active_row = rows
                .iter()
                .find(|r| r.active)
                .ok_or_else(|| Error::internal("no active signing key"))?;
            der = crypto::open(
                &self.secretbox_key,
                &aad(&active_row.kid),
                &active_row.private_der_enc,
            );
        }
        let der = der.ok_or_else(|| Error::internal("cannot decrypt the OIDC signing key"))?;
        let active = ActiveKey {
            kid: active_row.kid.clone(),
            encoding: EncodingKey::from_rsa_der(&der),
        };
        let mut decoding = HashMap::new();
        let mut keys = Vec::new();
        for r in &rows {
            if let Some(dk) = decoding_key_from_jwk(&r.public_jwk) {
                decoding.insert(r.kid.clone(), dk);
                keys.push(r.public_jwk.clone());
            }
        }
        Ok(Cache {
            active,
            jwks: json!({ "keys": keys }),
            decoding,
            loaded: Instant::now(),
        })
    }

    /// Active key first, then retired keys that are still published.
    async fn published_rows(pool: &PgPool) -> Result<Vec<KeyRow>, Error> {
        Ok(sqlx::query_as::<_, KeyRow>(
            "SELECT kid, private_der_enc, public_jwk, created_at, active FROM signing_keys \
             WHERE active OR retired_at > now() - make_interval(days => $1) \
             ORDER BY active DESC, created_at DESC",
        )
        .bind(RETIRED_PUBLISH_DAYS as i32)
        .fetch_all(pool)
        .await?)
    }

    /// Generate and activate a new key. With `force = false` this is a no-op when another
    /// process already created a fresh active key (serialized by an advisory lock).
    async fn create_key(&self, pool: &PgPool, force: bool) -> Result<String, Error> {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('dari-oidc-signing-key'))")
            .execute(&mut *tx)
            .await?;
        if !force {
            let fresh: Option<String> = sqlx::query_scalar(
                "SELECT kid FROM signing_keys WHERE active AND created_at >= now() - make_interval(days => $1)",
            )
            .bind(ROTATE_AFTER_DAYS as i32)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(kid) = fresh {
                tx.commit().await?;
                return Ok(kid);
            }
        }
        tracing::info!("generating a new {RSA_BITS}-bit RSA OIDC signing key");
        let key = tokio::task::spawn_blocking(|| generate_key(RSA_BITS))
            .await
            .map_err(Error::internal)??;
        let enc = crypto::seal(&self.secretbox_key, &aad(&key.kid), &key.private_pkcs1_der);
        sqlx::query("UPDATE signing_keys SET active = false, retired_at = now() WHERE active")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO signing_keys (kid, alg, private_der_enc, public_jwk, active) \
             VALUES ($1, 'RS256', $2, $3, true)",
        )
        .bind(&key.kid)
        .bind(&enc)
        .bind(&key.public_jwk)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::info!(kid = %key.kid, "new OIDC signing key is active");
        Ok(key.kid)
    }

    /// Rotate now: a new key becomes active, the old one stays in the JWKS for 30 days.
    pub async fn rotate(&self, pool: &PgPool) -> Result<String, Error> {
        let kid = self.create_key(pool, true).await?;
        *self.cache.write().await = None;
        self.ensure(pool).await?;
        Ok(kid)
    }

    /// The JWKS document.
    pub async fn jwks(&self, pool: &PgPool) -> Result<Value, Error> {
        self.ensure(pool).await?;
        let cache = self.cache.read().await;
        Ok(cache
            .as_ref()
            .map(|c| c.jwks.clone())
            .unwrap_or_else(|| json!({"keys": []})))
    }

    /// Sign claims as an RS256 JWT of type `typ` (`JWT`, or [`ACCESS_TOKEN_TYP`]) with the
    /// active key.
    pub async fn sign<T: Serialize>(
        &self,
        pool: &PgPool,
        typ: &str,
        claims: &T,
    ) -> Result<String, Error> {
        self.ensure(pool).await?;
        let cache = self.cache.read().await;
        let c = cache
            .as_ref()
            .ok_or_else(|| Error::internal("no signing key"))?;
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(c.active.kid.clone());
        header.typ = Some(typ.into());
        jsonwebtoken::encode(&header, claims, &c.active.encoding).map_err(Error::internal)
    }

    /// Verify an id_token issued by us (signature + issuer; not an access token). Expiry is checked only if
    /// `check_exp`; the audience is left to the caller.
    pub async fn verify<T: DeserializeOwned>(
        &self,
        pool: &PgPool,
        token: &str,
        issuer: &str,
        check_exp: bool,
    ) -> Option<T> {
        self.ensure(pool).await.ok()?;
        let header = jsonwebtoken::decode_header(token).ok()?;
        if header.alg != Algorithm::RS256 || header.typ.as_deref() == Some(ACCESS_TOKEN_TYP) {
            return None;
        }
        let kid = header.kid?;
        let cache = self.cache.read().await;
        let key = cache.as_ref()?.decoding.get(&kid)?;
        let mut v = Validation::new(Algorithm::RS256);
        v.set_issuer(&[issuer]);
        v.validate_aud = false;
        v.validate_exp = check_exp;
        if !check_exp {
            v.required_spec_claims.remove("exp");
        }
        jsonwebtoken::decode::<T>(token, key, &v)
            .ok()
            .map(|d| d.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprint_rfc7638_example() {
        // RFC 7638 §3.1 example key.
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        let e = "AQAB";
        assert_eq!(
            jwk_thumbprint(n, e),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn generated_key_signs_and_verifies_against_jwk() {
        // A smaller key keeps the unit test fast; production uses RSA_BITS.
        let k = generate_key(2048).unwrap();
        assert_eq!(k.public_jwk["kid"], json!(k.kid));
        let enc = EncodingKey::from_rsa_der(&k.private_pkcs1_der);
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(k.kid.clone());
        let claims = json!({"iss": "https://x", "sub": "1", "exp": 4_000_000_000u64});
        let jwt = jsonwebtoken::encode(&header, &claims, &enc).unwrap();
        let dk = decoding_key_from_jwk(&k.public_jwk).unwrap();
        let mut v = Validation::new(Algorithm::RS256);
        v.set_issuer(&["https://x"]);
        v.validate_aud = false;
        let out = jsonwebtoken::decode::<Value>(&jwt, &dk, &v).unwrap();
        assert_eq!(out.claims["sub"], "1");
        // A different key must not verify it.
        let other = generate_key(2048).unwrap();
        let dk2 = decoding_key_from_jwk(&other.public_jwk).unwrap();
        assert!(jsonwebtoken::decode::<Value>(&jwt, &dk2, &v).is_err());
    }
}
