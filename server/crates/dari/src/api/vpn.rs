//! POST /api/qr, GET /api/vpn/profile

use axum::Json;
use axum::extract::State;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::common;
use crate::crypto;
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::jobs;
use crate::state::Shared;
use crate::totp;
use crate::web::session::{Authed, PreMfa};

pub const AAD_TOTP: &[u8] = b"dari:totp";

/// OTP setup: a new secret; while no code of it was entered yet, a new one replaces it.
pub async fn qr(State(st): State<Shared>, PreMfa(s): PreMfa) -> ApiResult<Json<Value>> {
    let user = &s.user;
    let mut tx = st.pool.begin().await?;
    let secret = totp::generate_secret();
    let enc = crypto::seal(&st.keys.secretbox, AAD_TOTP, secret.as_bytes())?;
    let inserted = sqlx::query(
        "INSERT INTO vpn (user_id, totp_secret_enc) VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET totp_secret_enc = EXCLUDED.totp_secret_enc, totp_last_step = NULL
           WHERE vpn.totp_secret_enc IS NULL OR vpn.totp_confirmed_at IS NULL",
    )
        .bind(user.id)
        .bind(enc)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if inserted == 0 {
        return Err(ApiError::conflict("already_enabled"));
    }
    // Linux username, or the portal username of a guest (`guestN`)
    let name = common::vpn_name(&mut *tx, user.id).await?;
    if name.is_some() {
        jobs::enqueue(&mut *tx, jobs::AGENT, jobs::VPN_WRITE_SECRET, json!({ "user_id": user.id })).await?;
        jobs::policy_sync(&mut *tx).await?;
    }
    if user.is_guest() {
        // make sure the ou=guests entry (VPN password check) exists; best effort, the login and
        // `serve` start also create it
        if let Err(e) = common::sync_guest_ldap(&mut tx, &st.ldap, user.id, None).await {
            tracing::warn!("cannot sync LDAP entry of guest {}: {e:?}", user.username);
        }
    }
    db::add_log(&mut *tx, user.id, "VPN", "OTP enrolled.").await?;
    let account = name.as_deref().unwrap_or(&user.username);
    let names = totp::OtpNames::load(&mut *tx).await?;
    let qr = totp::qr_svg_data_url(&totp::otpauth_uri(&names, account, &secret))?;
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "qr": qr })))
}

pub async fn vpn_profile(State(st): State<Shared>, _s: Authed) -> ApiResult<Response> {
    match tokio::fs::read(&st.cfg.ovpn_profile).await {
        Ok(data) => Ok((
            [
                (CONTENT_TYPE, "application/x-openvpn-profile"),
                (CONTENT_DISPOSITION, "attachment; filename=\"client.ovpn\""),
            ],
            data,
        )
            .into_response()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(ApiError::status(axum::http::StatusCode::NOT_FOUND, "vpn_profile_not_available"))
        }
        Err(e) => Err(ApiError::internal(e)),
    }
}

