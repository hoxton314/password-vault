//! Request plumbing shared by every flow: the common headers (api.md §1.4–§1.6), the error model
//! (§1.7), idempotency keys and device-op signatures (§1.5).

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroize;

use super::device::{DeviceSigner, sign_op};
use super::error::{ApiError, Error, Result};
use super::transport::{Method, Request, Response, Transport, TransportError};
use super::wire::{self, ChallengeWire};
use super::{Client, ClientConfig};
use crate::device::{OpCode, OpTarget};
use crate::encoding::{encode_b64url, random_uuid_v4};
use crate::rng::OsRng;
use crate::secret::SecretString;

/// One request being built. The body is wiped on drop.
pub(crate) struct Call {
    method: Method,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    idempotent: bool,
}

impl Drop for Call {
    fn drop(&mut self) {
        if let Some(b) = &mut self.body {
            b.zeroize();
        }
    }
}

impl Call {
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            headers: Vec::new(),
            body: None,
            idempotent: false,
        }
    }

    pub fn get(path: impl Into<String>) -> Self {
        Self::new(Method::Get, path)
    }

    pub fn post(path: impl Into<String>) -> Self {
        Self::new(Method::Post, path)
    }

    /// A JSON body.
    pub fn json<B: Serialize>(mut self, body: &B) -> Result<Self> {
        self.body = Some(wire::to_body(body)?);
        Ok(self.header("content-type", "application/json"))
    }

    /// A JSON body from bytes already serialised (a device-op signs these exact bytes).
    pub fn json_bytes(mut self, body: Vec<u8>) -> Self {
        self.body = Some(body);
        self.header("content-type", "application/json")
    }

    /// A raw body (attachment parts).
    pub fn raw(mut self, body: Vec<u8>, content_type: &str) -> Self {
        self.body = Some(body);
        self.header("content-type", content_type)
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Adds a fresh `Idempotency-Key` (22 base64url characters, api.md §1.6). A transport failure
    /// is then retried once with the same key and body.
    pub fn idem(mut self) -> Result<Self> {
        let key = encode_b64url(&random_uuid_v4(&mut OsRng)?);
        self.idempotent = true;
        Ok(self.header("idempotency-key", &key))
    }

    fn to_request(
        &self,
        cfg: &ClientConfig,
        token: Option<&SecretString>,
        hwm: Option<u64>,
    ) -> Request {
        let mut headers = Vec::with_capacity(self.headers.len() + 4);
        headers.push(("pvault-client".to_owned(), cfg.client_header.clone()));
        // api.md §19.1: a build without keyless support says so on every request, so the server
        // never makes the account keyless on its behalf (`409 client_policy`).
        if let Some((name, value)) = crate::policy::COMPILED.client_policy_header() {
            headers.push((name.to_ascii_lowercase(), value.to_owned()));
        }
        if self.method != Method::Get {
            headers.push(("pvault-csrf".to_owned(), "1".to_owned()));
        }
        if let Some(t) = token {
            // Sized up front, so the token is written once and never reallocated (a `format!`
            // would grow the buffer and leave an unwiped copy behind). `Request` wipes its headers.
            let t = t.expose_secret();
            let mut value = String::with_capacity("Bearer ".len() + t.len());
            value.push_str("Bearer ");
            value.push_str(t);
            headers.push(("authorization".to_owned(), value));
        }
        if let Some(h) = hwm {
            headers.push(("pvault-account-hwm".to_owned(), h.to_string()));
        }
        headers.extend(self.headers.iter().cloned());
        Request {
            method: self.method,
            path: self.path.clone(),
            headers,
            body: self.body.clone(),
        }
    }
}

/// Sends `call` and turns a non-2xx answer into [`Error::Api`].
pub(crate) async fn send<T: Transport>(
    transport: &T,
    cfg: &ClientConfig,
    call: Call,
    token: Option<&SecretString>,
    hwm: Option<u64>,
) -> Result<Response> {
    let mut tries = 0;
    let resp = loop {
        tries += 1;
        match transport.send(call.to_request(cfg, token, hwm)).await {
            Ok(r) => break r,
            Err(TransportError::Timeout | TransportError::Io(_))
                if call.idempotent && tries < 2 =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        }
    };
    if (200..300).contains(&resp.status) {
        Ok(resp)
    } else {
        Err(api_error(&resp).into())
    }
}

/// The error object of a non-2xx response (api.md §1.7).
pub(crate) fn api_error(resp: &Response) -> ApiError {
    #[derive(serde::Deserialize)]
    struct Outer {
        error: Inner,
    }
    #[derive(serde::Deserialize)]
    struct Inner {
        code: String,
        #[serde(default)]
        message: String,
        #[serde(default)]
        retry_after_s: Option<u64>,
        #[serde(default)]
        details: serde_json::Value,
    }
    let header_retry = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok());
    match serde_json::from_slice::<Outer>(&resp.body) {
        Ok(o) => ApiError {
            status: resp.status,
            code: o.error.code,
            message: o.error.message,
            retry_after_s: o.error.retry_after_s.or(header_retry),
            details: o.error.details,
        },
        Err(_) => ApiError {
            status: resp.status,
            code: format!("http_{}", resp.status),
            message: String::new(),
            retry_after_s: header_retry,
            details: serde_json::Value::Null,
        },
    }
}

/// Sends and parses a JSON answer.
pub(crate) async fn send_json<T: Transport, R: DeserializeOwned>(
    transport: &T,
    cfg: &ClientConfig,
    call: Call,
    token: Option<&SecretString>,
    what: &'static str,
) -> Result<R> {
    let r = send(transport, cfg, call, token, None).await?;
    wire::parse(&r.body, what)
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    pub(super) fn token(&self) -> Option<&SecretString> {
        self.session.as_ref().and_then(|s| s.token.as_ref())
    }

    /// Sends with the session token and `Pvault-Account-Hwm` (api.md §4.12: revoked devices then get
    /// the chain after their HWM).
    pub(crate) async fn call(&self, call: Call) -> Result<Response> {
        let hwm = self.device.verifier.account.map(|p| p.seq);
        send(&self.transport, &self.config, call, self.token(), hwm).await
    }

    /// The wire request for `call` with the session token and `Pvault-Account-Hwm`, as an owned
    /// [`Request`] (wiped on drop), for a request sent without holding the client
    /// ([`Client::hibp_request`]).
    pub(crate) fn detached_request(&self, call: &Call) -> Request {
        let hwm = self.device.verifier.account.map(|p| p.seq);
        call.to_request(&self.config, self.token(), hwm)
    }

    /// [`call`](Self::call) and parse.
    pub(crate) async fn call_json<R: DeserializeOwned>(
        &self,
        call: Call,
        what: &'static str,
    ) -> Result<R> {
        let r = self.call(call).await?;
        wire::parse(&r.body, what)
    }

    /// `POST /v1/auth/challenge {purpose: op}` (session).
    pub(crate) async fn op_challenge(&self) -> Result<[u8; 32]> {
        #[derive(Serialize)]
        struct B {
            account_id: crate::encoding::AccountId,
            device_id: crate::encoding::DeviceId,
            purpose: &'static str,
        }
        let c: ChallengeWire = self
            .call_json(
                Call::post("/v1/auth/challenge").json(&B {
                    account_id: self.device.account_id,
                    device_id: self.device.device_id,
                    purpose: "op",
                })?,
                "challenge",
            )
            .await?;
        Ok(c.challenge)
    }

    /// A device-op request (api.md §1.5): a fresh `op` challenge, the signature over the exact body
    /// bytes, `Idempotency-Key` (required on every device-op route, §1.6).
    pub(crate) async fn op_call(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
        op: OpCode,
        target: OpTarget,
    ) -> Result<Response> {
        let challenge = self.op_challenge().await?;
        self.op_send(challenge, method, path, body, op, target, None)
            .await
    }

    /// [`op_call`](Self::op_call) with the challenge already fetched (a body that signs over it,
    /// crypto §26.5) and an optional approval-key signature over the same challenge and body
    /// (`Pvault-Approval-Sig`, api.md §19.1). An armed claim ([`Client::claim_action`]) of this op
    /// is consumed here: `action_id` goes into the body before anything is signed.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn op_send(
        &self,
        challenge: [u8; 32],
        method: Method,
        path: &str,
        body: Vec<u8>,
        op: OpCode,
        target: OpTarget,
        approval: Option<&dyn super::keyless::ApprovalSigner>,
    ) -> Result<Response> {
        // An armed claim of this op (crypto §26.3): `action_id` goes into the body before anything
        // is signed, and the claim is dropped only once the server accepted the request, so a
        // failed send can be retried with it.
        let claim = self
            .claim
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(_, o)| *o == op)
            .map(|(id, _)| *id);
        let body = match claim {
            Some(id) => {
                let b = super::keyless::inject_action_id(&body, &id)?;
                let mut old = body;
                zeroize::Zeroize::zeroize(&mut old);
                b
            }
            None => body,
        };
        let sig = sign_op(
            &self.signer,
            op,
            challenge,
            self.device.account_id,
            self.device.device_id,
            target.clone(),
            &body,
        )
        .await?;
        let mut call = Call::new(method, path);
        if let Some(a) = approval {
            let m = crate::device::DeviceApprovalMessage::new(
                op,
                challenge,
                self.device.account_id,
                self.device.device_id,
                target,
                &body,
            )?;
            let asig = a.sign_async(&m.encode()).await?;
            call = call.header(super::keyless::APPROVAL_SIG_HEADER, &encode_b64url(&asig));
        }
        let call = call
            .json_bytes(body)
            .idem()?
            .header("pvault-challenge", &encode_b64url(&challenge))
            .header("pvault-device-sig", &encode_b64url(&sig));
        let r = self.call(call).await?;
        if let Some(id) = claim {
            self.claim
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|(a, _)| *a != id);
        }
        Ok(r)
    }

    /// The session token, or [`Error::NotSignedIn`].
    pub(crate) fn require_session(&self) -> Result<()> {
        if self.session.is_some() {
            Ok(())
        } else {
            Err(Error::NotSignedIn)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_header_is_exact_size() {
        let cfg = ClientConfig::new("linux/0.0.0", std::sync::Arc::new(|| 0));
        let token = SecretString::from_str_copy("pvs1.synthetic-test-token-0123456789abcdef");
        let req = Call::get("/v1/sync").to_request(&cfg, Some(&token), None);
        let (_, v) = req
            .headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap();
        assert_eq!(v.len(), "Bearer ".len() + token.len());
        assert_eq!(v.capacity(), v.len());
    }

    #[test]
    fn error_body_and_retry_after() {
        let r = Response {
            status: 429,
            headers: vec![("Retry-After".into(), "7".into())],
            body: br#"{"error":{"code":"rate_limited","message":"x","retry_after_s":null,"details":null}}"#.to_vec(),
        };
        let e = api_error(&r);
        assert_eq!(e.code, "rate_limited");
        assert_eq!(e.retry_after_s, Some(7));
        let r = Response {
            status: 502,
            headers: vec![],
            body: b"<html>".to_vec(),
        };
        let e = api_error(&r);
        assert_eq!(e.code, "http_502");
        assert_eq!(Error::from(e).code(), "api_error");
    }
}
