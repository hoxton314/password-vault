//! The HIBP range proxy (api.md §7.1, D21) and the vault's `hibp_decoy_key` (CR-9, data-model §2.9).
//!
//! The batches, decoys, parsing and results are in [`crate::health::hibp`]; this file only sends a
//! planned batch and reads or creates the decoy key. No pacing here: the daemon / WASM drivers keep to
//! ≤ 20 requests a minute and retry later on [`hibp_retryable`] errors.

use serde::{Deserialize, Serialize};

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::http::{Call, api_error};
use super::items::{CommitReport, ItemEdit};
use super::sync::{open_details, open_overview};
use super::transport::{Request, Transport, TransportError};
use super::wire;
use crate::encoding::{ItemId, VaultId};
use crate::health::hibp::{HibpPrefix, HibpRanges, MAX_PREFIXES_PER_REQUEST};
use crate::model::{DetailsBody, ItemType, canonical_vault_settings};
use crate::rng::{OsRng, SecureRng};
use crate::secret::SecretKey;

#[derive(Serialize)]
struct RangesReq<'a> {
    prefixes: Vec<&'a str>,
}

#[derive(Deserialize)]
struct RangesResp {
    ranges: std::collections::BTreeMap<String, String>,
}

/// The `POST /v1/hibp/ranges` call for one batch (1–64 prefixes).
fn ranges_call(prefixes: &[HibpPrefix]) -> Result<Call> {
    if prefixes.is_empty() || prefixes.len() > MAX_PREFIXES_PER_REQUEST {
        return Err(Error::Protocol("an HIBP batch holds 1 to 64 prefixes"));
    }
    Call::post("/v1/hibp/ranges").json(&RangesReq {
        prefixes: prefixes.iter().map(HibpPrefix::as_str).collect(),
    })
}

/// The answer as [`HibpRanges`]: every key a valid prefix, every requested prefix present (others are
/// dropped).
fn into_ranges(resp: RangesResp, asked: &[HibpPrefix]) -> Result<HibpRanges> {
    let mut out = HibpRanges::new();
    for (k, body) in resp.ranges {
        let p = HibpPrefix::parse(&k).ok_or(Error::Protocol("hibp ranges"))?;
        if asked.contains(&p) {
            out.insert(p, body);
        }
    }
    if asked.iter().any(|p| !out.contains_key(p)) {
        return Err(Error::Protocol("hibp ranges incomplete"));
    }
    Ok(out)
}

/// Whether an HIBP request failed in a way worth retrying later as is: `502 upstream_unavailable`
/// (api.md §7.1), `429 rate_limited` (wait [`Error::retry_after_s`]), `503 unavailable`, or no
/// response at all (connect, timeout, I/O).
pub fn hibp_retryable(e: &Error) -> bool {
    match e {
        Error::Transport(t) => matches!(
            t,
            TransportError::Connect(_) | TransportError::Timeout | TransportError::Io(_)
        ),
        Error::Api(a) => {
            a.is("upstream_unavailable") || a.is("rate_limited") || a.is("unavailable")
        }
        _ => false,
    }
}

/// One planned HIBP batch taken off the client ([`Client::hibp_request`]): a transport handle, the
/// built request (session token included, wiped on drop) and the prefixes asked. Sending it needs no
/// borrow of the client, so a driver that keeps the client behind a lock (the daemon) can release
/// the lock for the network round trip. Same checks on the answer as [`Client::hibp_ranges`].
pub struct HibpRequest<T> {
    transport: T,
    request: Request,
    asked: Vec<HibpPrefix>,
}

impl<T> core::fmt::Debug for HibpRequest<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HibpRequest")
            .field("prefixes", &self.asked.len())
            .finish_non_exhaustive()
    }
}

impl<T: Transport> HibpRequest<T> {
    /// Sends the batch: the ranges, or the error [`Client::hibp_ranges`] would give (see
    /// [`hibp_retryable`]). Not retried here (the drivers pace and retry).
    pub async fn send(self) -> Result<HibpRanges> {
        let Self {
            transport,
            request,
            asked,
        } = self;
        let resp = transport.send(request).await?;
        if !(200..300).contains(&resp.status) {
            return Err(api_error(&resp).into());
        }
        let r: RangesResp = wire::parse(&resp.body, "hibp ranges")?;
        into_ranges(r, &asked)
    }
}

impl<T: Transport + Clone, S: DeviceSigner> Client<T, S> {
    /// [`hibp_ranges`](Self::hibp_ranges) as an owned [`HibpRequest`]: built now (session token,
    /// batch checks), sent later without the client. Fails like `hibp_ranges` before any network
    /// call (no session, a batch outside 1–64 prefixes).
    pub fn hibp_request(&self, prefixes: &[HibpPrefix]) -> Result<HibpRequest<T>> {
        self.require_session()?;
        let call = ranges_call(prefixes)?;
        Ok(HibpRequest {
            transport: self.transport.clone(),
            request: self.detached_request(&call),
            asked: prefixes.to_vec(),
        })
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// `POST /v1/hibp/ranges {prefixes}` (session; native or extension) for one planned batch
    /// ([`HibpCheck::batches`](crate::health::HibpCheck::batches) or
    /// [`CandidateCheck::batch`](crate::health::CandidateCheck::batch)), never with item ids. Failures:
    /// see [`hibp_retryable`].
    pub async fn hibp_ranges(&self, prefixes: &[HibpPrefix]) -> Result<HibpRanges> {
        self.require_session()?;
        let resp: RangesResp = self
            .call_json(ranges_call(prefixes)?, "hibp ranges")
            .await?;
        into_ranges(resp, prefixes)
    }

    /// The `vault_settings` item of `vault_id`, as [`canonical_vault_settings`] picks it: the lowest
    /// id among those that aren't a conflict copy or trashed (data-model §2.9). `None` if the vault
    /// has none.
    pub(crate) fn settings_item_id(&self, vault_id: &VaultId) -> Result<Option<ItemId>> {
        let v = self.vault(vault_id)?;
        let ty = ItemType::VaultSettings.to_u16();
        let mut items = Vec::new();
        for r in v.records.values().filter(|r| r.item_type == ty) {
            items.push((r.item_id, open_overview(v, r)?.common));
        }
        Ok(canonical_vault_settings(
            items.iter().map(|(id, c)| (*id, c)),
        ))
    }

    /// `hibp_decoy_key` from the `vault_settings` details of `vault_id` (pass the personal vault,
    /// api.md §7.1). `None` when the vault doesn't have one yet: call
    /// [`ensure_hibp_decoy_key`](Self::ensure_hibp_decoy_key).
    pub fn hibp_decoy_key(&self, vault_id: &VaultId) -> Result<Option<SecretKey>> {
        let Some(id) = self.settings_item_id(vault_id)? else {
            return Ok(None);
        };
        let v = self.vault(vault_id)?;
        let r = v.records.get(&id).ok_or(Error::UnknownItem)?;
        match open_details(v, r)?.body {
            DetailsBody::VaultSettings(s) => Ok(s.hibp_decoy_key),
            _ => Ok(None),
        }
    }

    /// Gives the personal vault `vault_id` its `hibp_decoy_key` if it has none (vaults created before
    /// Phase 6): a random 32-byte key in the `vault_settings` details, written in an ordinary commit.
    /// `Ok(None)` when the key already exists; [`Error::HibpDecoyKeyElsewhere`] when another owned
    /// vault already holds one (fail closed: one key per account). Run it once after unlock and
    /// sync, before the first HIBP check; every device then reads the same key. Two devices racing
    /// here end up with one key: the key is set once, so the merge keeps the first-written one and never lets a conflict
    /// copy carry the other (data-model §2.9).
    pub async fn ensure_hibp_decoy_key(
        &mut self,
        vault_id: VaultId,
    ) -> Result<Option<CommitReport>> {
        self.ensure_fresh().await?;
        if self.hibp_decoy_key(&vault_id)?.is_some() {
            return Ok(None);
        }
        // Set once per account (CR-9): never a second key in another vault, whatever its name.
        for other in self.owned_vault_ids()? {
            if other != vault_id && self.hibp_decoy_key(&other)?.is_some() {
                return Err(Error::HibpDecoyKeyElsewhere);
            }
        }
        let item_id = self
            .settings_item_id(&vault_id)?
            .ok_or(Error::UnknownItem)?;
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, mut det) = base.parts()?;
        let DetailsBody::VaultSettings(s) = &mut det.body else {
            return Err(Error::Protocol("vault_settings item has another type"));
        };
        s.hibp_decoy_key = Some(OsRng.secret_array::<32>()?);
        let now = self.config.now();
        ov.common.updated_at = now;
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        Ok(Some(self.commit(vault_id, vec![edit], vec![]).await?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ApiError;
    use std::collections::BTreeMap;

    fn p(s: &str) -> HibpPrefix {
        HibpPrefix::parse(s).unwrap()
    }

    #[test]
    fn request_body() {
        let body = serde_json::to_string(&RangesReq {
            prefixes: vec![p("21BD1").as_str(), p("0A8FE").as_str()],
        })
        .unwrap();
        assert_eq!(body, r#"{"prefixes":["21BD1","0A8FE"]}"#);
        assert!(ranges_call(&[p("21BD1")]).is_ok());
        assert!(ranges_call(&[]).is_err());
        assert!(ranges_call(&vec![p("00000"); 65]).is_err());
        assert!(ranges_call(&vec![p("00000"); 64]).is_ok());
    }

    fn resp(pairs: &[(&str, &str)]) -> RangesResp {
        RangesResp {
            ranges: pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn response_checks() {
        let asked = [p("21BD1"), p("0A8FE")];
        let r = into_ranges(
            resp(&[("21BD1", "A:1"), ("0A8FE", ""), ("FFFFF", "")]),
            &asked,
        )
        .unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[&p("21BD1")], "A:1");
        assert!(into_ranges(resp(&[("21BD1", "")]), &asked).is_err());
        assert!(into_ranges(resp(&[("21bd1", ""), ("0A8FE", "")]), &asked).is_err());
        // The server's JSON shape parses.
        let w: RangesResp = serde_json::from_str(r#"{"ranges":{"21BD1":"X:0\r\n"}}"#).unwrap();
        assert_eq!(w.ranges["21BD1"], "X:0\r\n");
    }

    fn api(status: u16, code: &str) -> Error {
        Error::from(ApiError {
            status,
            code: code.into(),
            message: String::new(),
            retry_after_s: Some(5),
            details: serde_json::Value::Null,
        })
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = Box::pin(f);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        loop {
            if let core::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// A transport answering every request with one fixed response (the detached request's test).
    #[derive(Clone)]
    struct Fixed(u16, &'static str);

    impl Transport for Fixed {
        async fn send(
            &self,
            req: Request,
        ) -> core::result::Result<super::super::transport::Response, TransportError> {
            assert_eq!(req.path, "/v1/hibp/ranges");
            Ok(super::super::transport::Response {
                status: self.0,
                headers: Vec::new(),
                body: self.1.as_bytes().to_vec(),
            })
        }
    }

    fn detached(t: Fixed, asked: &[HibpPrefix]) -> HibpRequest<Fixed> {
        HibpRequest {
            transport: t,
            request: Request {
                method: super::super::transport::Method::Post,
                path: "/v1/hibp/ranges".into(),
                headers: Vec::new(),
                body: None,
            },
            asked: asked.to_vec(),
        }
    }

    #[test]
    fn detached_request_sends_and_checks_like_hibp_ranges() {
        let asked = [p("21BD1")];
        let ok = Fixed(200, r#"{"ranges":{"21BD1":"A:1"}}"#);
        let r = block_on(detached(ok, &asked).send()).unwrap();
        assert_eq!(r[&p("21BD1")], "A:1");
        let short = Fixed(200, r#"{"ranges":{}}"#);
        assert!(block_on(detached(short, &asked).send()).is_err());
        let down = Fixed(502, r#"{"error":{"code":"upstream_unavailable"}}"#);
        let e = block_on(detached(down, &asked).send()).unwrap_err();
        assert!(hibp_retryable(&e));
        assert!(format!("{:?}", detached(Fixed(200, ""), &asked)).contains("prefixes: 1"));
    }

    #[test]
    fn retryable() {
        assert!(hibp_retryable(&api(502, "upstream_unavailable")));
        assert!(hibp_retryable(&api(429, "rate_limited")));
        assert_eq!(api(429, "rate_limited").retry_after_s(), Some(5));
        assert!(hibp_retryable(&Error::Transport(TransportError::Timeout)));
        assert!(!hibp_retryable(&api(400, "bad_request")));
        assert!(!hibp_retryable(&api(403, "native_app_required")));
        assert!(!hibp_retryable(&Error::Protocol("x")));
    }
}
