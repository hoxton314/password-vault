//! Encoding (api.md §1.3): JSON in and out (`application/json; charset=utf-8`), binary values as
//! base64url without padding (`pvault_core::encoding`), ids as base64url of 16 bytes (the core id types
//! deserialize themselves), times as integer ms.
//!
//! **Request bodies:** use [`ApiJson<T>`] (or [`parse_json`] on bytes you already hold) with
//! `#[serde(deny_unknown_fields)]` on every request struct, so unknown fields → 400 `bad_request`.
//! Errors never echo request data (serde messages can quote values), only line and column.
//! **Query / path:** [`ApiQuery<T>`] and [`ApiPath<T>`] map axum's plain-text rejections to 400 JSON.
//! **Binary fields:** [`B64<N>`] (exact length), [`B64Bytes`] (any length), [`WireKey32`] (a 32-byte
//! secret such as `auth_key`: zeroized, redacted `Debug`).

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::response::{IntoResponse, Response};
use http::request::Parts;
use http::{HeaderValue, StatusCode, header};
use pvault_core::encoding::{decode_b64url, decode_b64url_array, encode_b64url};
use pvault_core::kdf::{AuthKey, RecoveryAuthKey};
use pvault_core::secret::SecretArray;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::json;
use zeroize::Zeroizing;

use crate::error::{ApiError, ApiResult};

/// The JSON content type the server sends.
pub const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// A JSON response with `status`.
pub fn json_response<T: Serialize + ?Sized>(status: StatusCode, body: &T) -> Response {
    match serde_json::to_vec(body) {
        Ok(bytes) => {
            let mut r = Response::new(axum::body::Body::from(bytes));
            *r.status_mut() = status;
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(JSON_CONTENT_TYPE),
            );
            r
        }
        Err(_) => {
            tracing::error!("response serialisation failed");
            let mut r = Response::new(axum::body::Body::from(
                r#"{"error":{"code":"internal","message":"Internal error.","retry_after_s":null,"details":null}}"#,
            ));
            *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(JSON_CONTENT_TYPE),
            );
            r
        }
    }
}

/// Parses a JSON body. Empty or malformed → 400 `bad_request` with `details: {line, column}` only.
pub fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(bytes).map_err(|e| {
        ApiError::bad_request().with_details(json!({
            "line": e.line(),
            "column": e.column(),
            "category": match e.classify() {
                serde_json::error::Category::Io => "io",
                serde_json::error::Category::Syntax => "syntax",
                serde_json::error::Category::Data => "data",
                serde_json::error::Category::Eof => "eof",
            },
        }))
    })
}

/// Whether the request declares a JSON body (`application/json`, any parameters).
pub fn is_json_content_type(headers: &http::HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
}

/// Reads the body as bytes, honouring the route's `DefaultBodyLimit`: over the limit → 413
/// `too_large`, other failures → 400.
pub async fn body_bytes(req: Request) -> ApiResult<Bytes> {
    Bytes::from_request(req, &()).await.map_err(|rej| {
        if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::too_large()
        } else {
            ApiError::bad_request()
        }
    })
}

/// JSON request body / response. As an extractor: requires `Content-Type: application/json`, reads the
/// body within the route's limit, parses with [`parse_json`]. As a response: 200 with the JSON body.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, _: &S) -> Result<Self, Self::Rejection> {
        if !is_json_content_type(req.headers()) {
            return Err(ApiError::bad_request().with_message("Expected an application/json body."));
        }
        let bytes = body_bytes(req).await?;
        parse_json(&bytes).map(ApiJson)
    }
}

impl<T: Serialize> IntoResponse for ApiJson<T> {
    fn into_response(self) -> Response {
        json_response(StatusCode::OK, &self.0)
    }
}

/// Query string, deserialized with `serde_urlencoded` (via axum); rejection → 400 JSON.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApiQuery<T>(pub T);

impl<T, S> FromRequestParts<S> for ApiQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Query::<T>::from_request_parts(parts, s)
            .await
            .map(|q| ApiQuery(q.0))
            .map_err(|_| ApiError::bad_request().with_message("Malformed query string."))
    }
}

/// Path parameters (via axum); rejection → 400 JSON.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApiPath<T>(pub T);

impl<T, S> FromRequestParts<S> for ApiPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Path::<T>::from_request_parts(parts, s)
            .await
            .map(|p| ApiPath(p.0))
            .map_err(|_| ApiError::bad_request().with_message("Malformed path parameter."))
    }
}

// --- base64url field types --------------------------------------------------------------------------

/// Exactly `N` bytes as base64url without padding.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct B64<const N: usize>(pub [u8; N]);

impl<const N: usize> std::fmt::Debug for B64<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "B64<{N}>(…)")
    }
}

impl<const N: usize> Serialize for B64<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_b64url(&self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for B64<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        decode_b64url_array::<N>(&s)
            .map(B64)
            .map_err(|_| serde::de::Error::custom("invalid base64url value"))
    }
}

/// Any number of bytes as base64url without padding. Size limits are the caller's (data-model §5.4),
/// but the body limit already bounds it.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct B64Bytes(pub Vec<u8>);

impl std::fmt::Debug for B64Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "B64Bytes({} B)", self.0.len())
    }
}

impl Serialize for B64Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_b64url(&self.0))
    }
}

impl<'de> Deserialize<'de> for B64Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        decode_b64url(&s)
            .map(B64Bytes)
            .map_err(|_| serde::de::Error::custom("invalid base64url value"))
    }
}

/// A 32-byte secret from the body (`auth_key`, `recovery_auth_key`, …): decoded into zeroizing memory,
/// `Debug` redacted, never serialised. Convert with [`into_auth_key`](Self::into_auth_key) /
/// [`into_recovery_auth_key`](Self::into_recovery_auth_key) and drop it after hashing (api.md §1.5).
pub struct WireKey32(SecretArray<32>);

impl WireKey32 {
    /// As an `AuthKey`.
    pub fn into_auth_key(self) -> AuthKey {
        AuthKey::from_secret(self.0)
    }

    /// As a `RecoveryAuthKey`.
    pub fn into_recovery_auth_key(self) -> RecoveryAuthKey {
        RecoveryAuthKey::from_secret(self.0)
    }

    /// Wraps raw secret bytes (tests).
    pub fn from_secret(s: SecretArray<32>) -> Self {
        Self(s)
    }
}

impl std::fmt::Debug for WireKey32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WireKey32(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for WireKey32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = Zeroizing::new(String::deserialize(d)?);
        let v = Zeroizing::new(
            decode_b64url(&s).map_err(|_| serde::de::Error::custom("invalid base64url value"))?,
        );
        SecretArray::<32>::from_slice(&v)
            .map(WireKey32)
            .map_err(|_| serde::de::Error::custom("wrong key length"))
    }
}

/// An empty request body: zero bytes or `{}` (for device-op routes whose request is "—", e.g.
/// `recover/{id}/cancel`; the signature still covers the exact bytes).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoBody;

impl NoBody {
    /// Accepts `b""` or a JSON object with no fields.
    pub fn parse(bytes: &[u8]) -> ApiResult<Self> {
        if bytes.is_empty() {
            return Ok(NoBody);
        }
        match parse_json::<serde_json::Value>(bytes)? {
            serde_json::Value::Object(m) if m.is_empty() => Ok(NoBody),
            _ => Err(ApiError::bad_request()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Req {
        id: pvault_core::encoding::AccountId,
        c: B64<32>,
        b: B64Bytes,
    }

    #[test]
    fn strict_parsing() {
        let id = "AAAAAAAAAAAAAAAAAAAAAA";
        let c = encode_b64url(&[7u8; 32]);
        let ok = format!(r#"{{"id":"{id}","c":"{c}","b":""}}"#);
        parse_json::<Req>(ok.as_bytes()).unwrap();
        let unknown = format!(r#"{{"id":"{id}","c":"{c}","b":"","x":1}}"#);
        let e = parse_json::<Req>(unknown.as_bytes()).unwrap_err();
        assert_eq!(e.code, "bad_request");
        // never echoes the value
        let secret = "c2VjcmV0c2VjcmV0";
        let bad = format!(r#"{{"id":"{secret}","c":"{c}","b":""}}"#);
        let e = parse_json::<Req>(bad.as_bytes()).unwrap_err();
        assert!(!e.body().to_string().contains(secret));
        let padded = format!(r#"{{"id":"{id}","c":"{c}=","b":""}}"#);
        assert!(parse_json::<Req>(padded.as_bytes()).is_err());
        let short = format!(r#"{{"id":"{id}","c":"AAAA","b":""}}"#);
        assert!(parse_json::<Req>(short.as_bytes()).is_err());
        assert!(parse_json::<Req>(b"").is_err());
    }

    #[test]
    fn wire_key() {
        #[derive(Deserialize)]
        struct K {
            k: WireKey32,
        }
        let k: K =
            serde_json::from_str(&format!(r#"{{"k":"{}"}}"#, encode_b64url(&[1u8; 32]))).unwrap();
        assert_eq!(format!("{:?}", k.k), "WireKey32(<redacted>)");
        assert_eq!(k.k.into_auth_key().expose_secret(), &[1u8; 32]);
        assert!(serde_json::from_str::<K>(r#"{"k":"AAAA"}"#).is_err());
    }

    #[test]
    fn no_body() {
        NoBody::parse(b"").unwrap();
        NoBody::parse(b"{}").unwrap();
        assert!(NoBody::parse(b"{\"a\":1}").is_err());
        assert!(NoBody::parse(b"[]").is_err());
    }
}
