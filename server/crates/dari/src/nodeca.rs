//! Node client certificates for LDAPS (mutual TLS). DARI keeps its own node CA (ML-DSA-65, key and
//! certificate in `settings`) and puts the CA certificate into slapd's `olcTLSCACertificate`, so
//! slapd (TLSVerifyClient allow / demand) accepts only certificates it issued. Every registered
//! server sends the public key of a key pair it generated itself (`POST /api/node/client-cert`)
//! and gets a short-lived certificate (CN=node-<id>) back; node-sync renews it well before it
//! expires. A removed server can no longer renew, and its node entry is gone at once.

use anyhow::{Context, bail};
use aws_lc_rs::digest;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Datelike, Duration, Utc};
use sqlx::PgPool;

use crate::ldap::Ldap;

const SETTING_KEY: &str = "node_ca_key";
const SETTING_CERT: &str = "node_ca_cert";
/// validity of a node certificate; node-sync renews when less than `RENEW_DAYS` are left
pub const CERT_DAYS: i64 = 7;
pub const RENEW_DAYS: i64 = 5;
const CA_YEARS: i32 = 20;
const CA_NAME: &str = "DARI node CA";

/// id-ml-dsa-65 (2.16.840.1.101.3.4.3.18), no parameters (RFC 9881)
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

// --- DER --------------------------------------------------------------------------------------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}

fn oid(o: &[u8]) -> Vec<u8> {
    tlv(0x06, o)
}

/// positive INTEGER from big-endian bytes
fn uint(b: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = b.iter().copied().skip_while(|x| *x == 0).collect();
    if v.is_empty() || v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    tlv(0x02, &v)
}

fn bit_string(b: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(b);
    tlv(0x03, &v)
}

fn alg_ml_dsa_65() -> Vec<u8> {
    seq(&[&oid(OID_ML_DSA_65)])
}

fn name(cn: &str) -> Vec<u8> {
    let o = set(&[&seq(&[&oid(OID_O), &tlv(0x0c, b"DARI")])]);
    let cn = set(&[&seq(&[&oid(OID_CN), &tlv(0x0c, cn.as_bytes())])]);
    seq(&[&o, &cn])
}

/// UTCTime before 2050, GeneralizedTime from then on (RFC 5280 4.1.2.5)
fn time(t: DateTime<Utc>) -> Vec<u8> {
    if t.year() < 2050 {
        tlv(0x17, t.format("%y%m%d%H%M%SZ").to_string().as_bytes())
    } else {
        tlv(0x18, t.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }
}

fn ext(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let crit: &[u8] = if critical { &[0x01, 0x01, 0xff] } else { &[] };
    seq(&[&oid(id), crit, &tlv(0x04, value)])
}

pub fn spki(public_key: &[u8]) -> Vec<u8> {
    seq(&[&alg_ml_dsa_65(), &bit_string(public_key)])
}

/// The raw ML-DSA-65 public key of a SubjectPublicKeyInfo, or None if it is anything else.
pub fn ml_dsa_65_public_key(der: &[u8]) -> Option<&[u8]> {
    if der.len() < ML_DSA_65_PUBLIC_KEY_LEN {
        return None;
    }
    let key = &der[der.len() - ML_DSA_65_PUBLIC_KEY_LEN..];
    (spki(key) == der).then_some(key)
}

fn key_id(public_key: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, public_key).as_ref()[..20].to_vec()
}

fn random_serial() -> Vec<u8> {
    let mut b = crate::crypto::random_bytes::<16>();
    b[0] = (b[0] & 0x7f) | 0x40;
    b.to_vec()
}

pub fn pem(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

struct Tbs<'a> {
    serial: Vec<u8>,
    issuer: &'a str,
    subject: &'a str,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    public_key: &'a [u8],
    issuer_key: &'a [u8],
    ca: bool,
}

fn sign_cert(ca: &PqdsaKeyPair, t: &Tbs) -> anyhow::Result<Vec<u8>> {
    let exts = if t.ca {
        vec![
            ext(OID_BASIC_CONSTRAINTS, true, &seq(&[&[0x01, 0x01, 0xff]])),
            ext(OID_KEY_USAGE, true, &tlv(0x03, &[0x01, 0x06])), // keyCertSign, cRLSign
            ext(OID_SUBJECT_KEY_ID, false, &tlv(0x04, &key_id(t.public_key))),
        ]
    } else {
        vec![
            ext(OID_BASIC_CONSTRAINTS, true, &seq(&[])),
            ext(OID_KEY_USAGE, true, &tlv(0x03, &[0x07, 0x80])), // digitalSignature
            ext(OID_EXT_KEY_USAGE, false, &seq(&[&oid(OID_CLIENT_AUTH)])),
            ext(OID_SUBJECT_KEY_ID, false, &tlv(0x04, &key_id(t.public_key))),
            ext(OID_AUTHORITY_KEY_ID, false, &seq(&[&tlv(0x80, &key_id(t.issuer_key))])),
        ]
    };
    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = seq(&[
        &tlv(0xa0, &uint(&[2])),
        &uint(&t.serial),
        &alg_ml_dsa_65(),
        &name(t.issuer),
        &seq(&[&time(t.not_before), &time(t.not_after)]),
        &name(t.subject),
        &spki(t.public_key),
        &tlv(0xa3, &seq(&ext_refs)),
    ]);
    let mut sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
    let n = ca.sign(&tbs, &mut sig).map_err(|_| anyhow::anyhow!("ML-DSA signing failed"))?;
    sig.truncate(n);
    Ok(seq(&[&tbs, &alg_ml_dsa_65(), &bit_string(&sig)]))
}

// --- CA ---------------------------------------------------------------------------------------

pub struct NodeCa {
    key: PqdsaKeyPair,
    pub cert_der: Vec<u8>,
}

impl NodeCa {
    fn public_key(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }
}

/// The node CA, created on first use (concurrent creators: the first insert wins).
pub async fn load_or_create(pool: &PgPool) -> anyhow::Result<NodeCa> {
    if let Some(ca) = load(pool).await? {
        return Ok(ca);
    }
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| anyhow::anyhow!("ML-DSA key generation"))?;
    let pkcs8 = key.to_pkcs8v1().map_err(|_| anyhow::anyhow!("ML-DSA key encoding"))?;
    let now = Utc::now();
    let public_key = key.public_key().as_ref().to_vec();
    let cert = sign_cert(
        &key,
        &Tbs {
            serial: random_serial(),
            issuer: CA_NAME,
            subject: CA_NAME,
            not_before: now - Duration::hours(1),
            not_after: now.with_year(now.year() + CA_YEARS).unwrap_or(now + Duration::days(365 * 20)),
            public_key: &public_key,
            issuer_key: &public_key,
            ca: true,
        },
    )?;
    let mut tx = pool.begin().await?;
    let inserted = sqlx::query("INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING")
        .bind(SETTING_KEY)
        .bind(B64.encode(pkcs8.as_ref()))
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if inserted == 1 {
        sqlx::query("INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
            .bind(SETTING_CERT)
            .bind(B64.encode(&cert))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        tracing::info!("created the node CA (ML-DSA-65) for LDAP client certificates");
    } else {
        tx.rollback().await?;
    }
    load(pool).await?.context("node CA missing after creation")
}

async fn load(pool: &PgPool) -> anyhow::Result<Option<NodeCa>> {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM settings WHERE key = ANY($1)")
        .bind(vec![SETTING_KEY, SETTING_CERT])
        .fetch_all(pool)
        .await?;
    let get = |k: &str| rows.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
    let (Some(key), Some(cert)) = (get(SETTING_KEY), get(SETTING_CERT)) else { return Ok(None) };
    let key = B64.decode(key.trim()).context("node CA key encoding")?;
    let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &key).map_err(|_| anyhow::anyhow!("node CA key"))?;
    let cert_der = B64.decode(cert.trim()).context("node CA certificate encoding")?;
    Ok(Some(NodeCa { key, cert_der }))
}

/// Make slapd trust the node CA for client certificates (idempotent; part of the ACL job).
pub async fn install(pool: &PgPool, ldap: &Ldap) -> anyhow::Result<()> {
    let ca = load_or_create(pool).await?;
    if ldap.set_tls_client_ca(&ca.cert_der).await? {
        tracing::info!("slapd now trusts the node CA for client certificates");
    }
    Ok(())
}

/// A client certificate for server `id` and its own ML-DSA-65 public key (SubjectPublicKeyInfo).
pub fn issue(ca: &NodeCa, id: i64, spki_der: &[u8]) -> anyhow::Result<(Vec<u8>, DateTime<Utc>)> {
    let Some(public_key) = ml_dsa_65_public_key(spki_der) else {
        bail!("not an ML-DSA-65 public key");
    };
    let now = Utc::now();
    let not_after = now + Duration::days(CERT_DAYS);
    let subject = format!("node-{id}");
    let issuer_key = ca.public_key();
    let cert = sign_cert(
        &ca.key,
        &Tbs {
            serial: random_serial(),
            issuer: CA_NAME,
            subject: &subject,
            not_before: now - Duration::minutes(10),
            not_after,
            public_key,
            issuer_key: &issuer_key,
            ca: false,
        },
    )?;
    Ok((cert, not_after))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ca() -> NodeCa {
        let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let pk = key.public_key().as_ref().to_vec();
        let now = Utc::now();
        let cert_der = sign_cert(
            &key,
            &Tbs { serial: random_serial(), issuer: CA_NAME, subject: CA_NAME, not_before: now, not_after: now + Duration::days(1), public_key: &pk, issuer_key: &pk, ca: true },
        )
        .unwrap();
        NodeCa { key, cert_der }
    }

    #[test]
    fn spki_roundtrip() {
        let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let der = k.public_key().as_der().unwrap();
        assert_eq!(spki(k.public_key().as_ref()), der.as_ref());
        assert_eq!(ml_dsa_65_public_key(der.as_ref()), Some(k.public_key().as_ref()));
        assert!(ml_dsa_65_public_key(&der.as_ref()[1..]).is_none());
        assert!(ml_dsa_65_public_key(&[0u8; 2000]).is_none());
    }

    #[test]
    fn issued_cert_verifies_with_rustls_webpki() {
        let ca = test_ca();
        let node = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let (cert, not_after) = issue(&ca, 7, node.public_key().as_der().unwrap().as_ref()).unwrap();
        assert!(not_after > Utc::now() + Duration::days(6));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from(ca.cert_der.clone())).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        let now = rustls::pki_types::UnixTime::now();
        verifier.verify_client_cert(&rustls::pki_types::CertificateDer::from(cert), &[], now).unwrap();
    }

    #[test]
    fn der_lengths() {
        assert_eq!(tlv(0x04, &[0; 5])[..2], [0x04, 5]);
        assert_eq!(tlv(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
        assert_eq!(tlv(0x04, &[0; 1952])[..4], [0x04, 0x82, 0x07, 0xa0]);
        assert_eq!(uint(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(uint(&[0, 0, 5]), vec![0x02, 0x01, 0x05]);
    }
}
