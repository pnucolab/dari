//! `Params<T>`: handler parameters merged from the query string and a JSON object body (body wins),
//! so both the old query-style calls and the SPA's typed JSON bodies work.
//! The `lenient` helpers accept `5` and `"5"`, `true` and `"true"`, CSV strings and arrays.

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::error::ApiError;

pub struct Params<T>(pub T);

pub fn merge(query: Option<&str>, body: &[u8]) -> Result<Map<String, Value>, ApiError> {
    let mut map = Map::new();
    if let Some(q) = query {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            map.insert(k.into_owned(), Value::String(v.into_owned()));
        }
    }
    let trimmed = body.iter().position(|b| !b.is_ascii_whitespace());
    if trimmed.is_some() {
        match serde_json::from_slice::<Value>(body) {
            Ok(Value::Object(obj)) => {
                for (k, v) in obj {
                    map.insert(k, v);
                }
            }
            Ok(Value::Null) => {}
            _ => return Err(ApiError::bad("invalid_json")),
        }
    }
    Ok(map)
}

impl<S, T> FromRequest<S> for Params<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let query = req.uri().query().map(str::to_owned);
        let body = Bytes::from_request(req, state)
            .await
            .map_err(|_| ApiError::status(axum::http::StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"))?;
        let map = merge(query.as_deref(), &body)?;
        serde_json::from_value::<T>(Value::Object(map))
            .map(Params)
            .map_err(|e| {
                tracing::debug!("invalid params: {e}");
                ApiError::bad("invalid_params")
            })
    }
}

pub mod lenient {
    use serde::de::Error;
    use serde::{Deserialize, Deserializer};
    use serde_json::Value;

    fn to_i64<E: Error>(v: Value) -> Result<Option<i64>, E> {
        match v {
            Value::Null => Ok(None),
            Value::Number(n) => n.as_i64().map(Some).ok_or_else(|| E::custom("not an integer")),
            Value::String(s) => {
                let s = s.trim();
                if s.is_empty() || s == "null" || s == "None" {
                    Ok(None)
                } else {
                    s.parse::<i64>().map(Some).map_err(E::custom)
                }
            }
            _ => Err(E::custom("expected integer")),
        }
    }

    fn to_bool<E: Error>(v: Value) -> Result<Option<bool>, E> {
        match v {
            Value::Null => Ok(None),
            Value::Bool(b) => Ok(Some(b)),
            Value::Number(n) => Ok(Some(n.as_i64() != Some(0))),
            Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "" | "null" | "none" => Ok(None),
                "true" | "1" | "yes" | "on" => Ok(Some(true)),
                "false" | "0" | "no" | "off" => Ok(Some(false)),
                _ => Err(E::custom("expected boolean")),
            },
            _ => Err(E::custom("expected boolean")),
        }
    }

    fn to_string<E: Error>(v: Value) -> Result<Option<String>, E> {
        match v {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s)),
            Value::Number(n) => Ok(Some(n.to_string())),
            Value::Bool(b) => Ok(Some(b.to_string())),
            _ => Err(E::custom("expected string")),
        }
    }

    pub fn opt_i64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
        to_i64(Value::deserialize(d)?)
    }

    pub fn opt_bool<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
        to_bool(Value::deserialize(d)?)
    }

    pub fn opt_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        to_string(Value::deserialize(d)?)
    }

    /// Missing -> `None` (via `#[serde(default)]`), `null`/"" -> `Some(None)`, value -> `Some(Some(v))`.
    pub fn nullable_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
        Ok(Some(to_string(Value::deserialize(d)?)?.filter(|s| !s.trim().is_empty())))
    }

    /// Missing -> `None` (via `#[serde(default)]`), `null`/"" -> `Some(None)`, number -> `Some(Some(n))`.
    pub fn nullable_i64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
        Ok(Some(to_i64(Value::deserialize(d)?)?))
    }

    /// CSV string or array of strings -> trimmed, non-empty items. Missing/null -> None.
    pub fn opt_csv<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
        let v = Value::deserialize(d)?;
        let items: Vec<String> = match v {
            Value::Null => return Ok(None),
            Value::String(s) => s.split(',').map(|x| x.trim().to_string()).collect(),
            Value::Array(a) => a
                .into_iter()
                .map(|x| to_string::<D::Error>(x).map(|s| s.unwrap_or_default().trim().to_string()))
                .collect::<Result<_, _>>()?,
            _ => return Err(D::Error::custom("expected CSV string or array")),
        };
        let mut out: Vec<String> = Vec::new();
        for i in items {
            if !i.is_empty() && !out.contains(&i) {
                out.push(i);
            }
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize, Debug)]
    struct P {
        #[serde(default, deserialize_with = "lenient::opt_i64")]
        pk: Option<i64>,
        #[serde(default, deserialize_with = "lenient::opt_bool")]
        staff: Option<bool>,
        #[serde(default, deserialize_with = "lenient::opt_string")]
        name: Option<String>,
        #[serde(default, deserialize_with = "lenient::opt_csv")]
        members: Option<Vec<String>>,
        #[serde(default, deserialize_with = "lenient::nullable_string")]
        date_expire: Option<Option<String>>,
    }

    fn parse(q: Option<&str>, body: &str) -> P {
        serde_json::from_value(Value::Object(merge(q, body.as_bytes()).unwrap())).unwrap()
    }

    #[test]
    fn query_and_body_merge() {
        let p = parse(Some("pk=5&staff=true&name=q&members=a,b,,a"), "");
        assert_eq!(p.pk, Some(5));
        assert_eq!(p.staff, Some(true));
        assert_eq!(p.name.as_deref(), Some("q"));
        assert_eq!(p.members, Some(vec!["a".to_string(), "b".to_string()]));
        assert_eq!(p.date_expire, None);
        let p = parse(Some("pk=5&name=q"), r#"{"pk": 7, "staff": false, "members": ["x"], "date_expire": null}"#);
        assert_eq!(p.pk, Some(7));
        assert_eq!(p.staff, Some(false));
        assert_eq!(p.name.as_deref(), Some("q"));
        assert_eq!(p.members, Some(vec!["x".to_string()]));
        assert_eq!(p.date_expire, Some(None));
        let p = parse(None, r#"{"date_expire": "2027-01-01"}"#);
        assert_eq!(p.date_expire, Some(Some("2027-01-01".into())));
    }

    #[test]
    fn nullable_ints() {
        #[derive(Deserialize)]
        struct N {
            #[serde(default, deserialize_with = "lenient::nullable_i64")]
            site_pk: Option<Option<i64>>,
        }
        let n = |b: &str| serde_json::from_value::<N>(Value::Object(merge(None, b.as_bytes()).unwrap())).unwrap().site_pk;
        assert_eq!(n("{}"), None);
        assert_eq!(n(r#"{"site_pk": null}"#), Some(None));
        assert_eq!(n(r#"{"site_pk": ""}"#), Some(None));
        assert_eq!(n(r#"{"site_pk": 3}"#), Some(Some(3)));
        assert_eq!(n(r#"{"site_pk": "4"}"#), Some(Some(4)));
    }

    #[test]
    fn invalid_body() {
        assert!(merge(None, b"[1,2]").is_err());
        assert!(merge(None, b"{oops").is_err());
        assert!(merge(None, b"  ").unwrap().is_empty());
    }
}
