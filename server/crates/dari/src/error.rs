//! API error type: always rendered as `{ "error": "<code>" }` (plus optional extra fields).
//! Internal error text is logged, never returned.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

#[derive(Debug)]
pub enum ApiError {
    Code(StatusCode, &'static str),
    /// Code plus extra JSON fields (e.g. `retry_after`, `detail`).
    Extra(StatusCode, &'static str, Map<String, Value>),
    Internal(anyhow::Error),
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn bad(code: &'static str) -> Self {
        ApiError::Code(StatusCode::BAD_REQUEST, code)
    }
    pub fn unauthorized() -> Self {
        ApiError::Code(StatusCode::UNAUTHORIZED, "unauthorized")
    }
    pub fn forbidden() -> Self {
        ApiError::Code(StatusCode::FORBIDDEN, "forbidden")
    }
    pub fn not_found() -> Self {
        ApiError::Code(StatusCode::NOT_FOUND, "not_found")
    }
    pub fn conflict(code: &'static str) -> Self {
        ApiError::Code(StatusCode::CONFLICT, code)
    }
    pub fn rate_limited() -> Self {
        ApiError::Code(StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    }
    pub fn status(status: StatusCode, code: &'static str) -> Self {
        ApiError::Code(status, code)
    }
    pub fn extra(status: StatusCode, code: &'static str, extra: Value) -> Self {
        let map = match extra {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        ApiError::Extra(status, code, map)
    }
    pub fn internal(e: impl Into<anyhow::Error>) -> Self {
        ApiError::Internal(e.into())
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &e {
            match db.code().as_deref() {
                Some("23505") => return ApiError::conflict("already_exists"),
                Some("23503") => return ApiError::conflict("in_use"),
                Some("23514") => return ApiError::bad("invalid_value"),
                _ => {}
            }
        }
        ApiError::Internal(e.into())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::Internal(e)
    }
}

impl From<crate::ldap::LdapErr> for ApiError {
    fn from(e: crate::ldap::LdapErr) -> Self {
        tracing::error!("ldap error: {e}");
        ApiError::Code(StatusCode::BAD_GATEWAY, "ldap_error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Code(status, code) => (status, Json(json!({ "error": code }))).into_response(),
            ApiError::Extra(status, code, mut extra) => {
                extra.insert("error".into(), Value::String(code.into()));
                (status, Json(Value::Object(extra))).into_response()
            }
            ApiError::Internal(e) => {
                tracing::error!("internal error: {e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "internal" }))).into_response()
            }
        }
    }
}

/// `{ "success": true }`
pub fn success() -> Json<Value> {
    Json(json!({ "success": true }))
}
