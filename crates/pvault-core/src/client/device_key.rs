//! D74: an in-place device key upgrade (crypto.md §25, api.md §4.10a). A software (Ed25519) device
//! key is replaced by a hardware P-256 key; the device keeps its id and everything bound to it.

use serde::Serialize;

use super::Client;
use super::device::{DeviceSigner, sign_op};
use super::error::{Error, Result};
use super::http::Call;
use super::transport::{Method, Transport};
use super::wire::{self, DeviceInfo, b64};
use crate::device::{DeviceKeyChangeMessage, DevicePublicKey, OpCode, OpTarget, SignAlg};
use crate::encoding::encode_b64url;

/// The lifetime of an `op` challenge (api.md §4.2): a row-69 request can't be accepted later than
/// this after its challenge was issued.
pub const OP_CHALLENGE_TTL_MS: u64 = 60_000;

/// How long after its `op` challenge arrived a row-69 key replacement without an answer stays
/// undecided (IP-6 review M2, round 4): the challenge's TTL plus a margin for a request the server
/// checked just before the expiry and commits later. Measured on the device clock from when the
/// challenge arrived (the server's `expires_at` is on the server's clock, so it isn't compared).
pub const KEY_SWAP_SETTLE_MS: u64 = OP_CHALLENGE_TTL_MS + 5 * 60_000;

/// Which key the server has for this device after a key replacement whose answer was lost (the
/// review of IP-6, M2): [`Client::device_key_swap_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySwap {
    /// The server has the new key: sign with it, delete the old one.
    Applied,
    /// The server has the old key and the request can no longer be accepted: the new key may be
    /// deleted.
    NotApplied,
    /// The server has the old key, but the request may still be in flight (its challenge window
    /// hasn't passed): keep both keys and ask again later.
    Undecided,
    /// The server names neither key (or no key, or no current device): nothing can be decided
    /// here. Keep both keys; the user may drop the new one (or enrol the phone again).
    Neither,
}

/// The request body of `POST /v1/devices/{id}/key`.
#[derive(Serialize)]
struct Body {
    sign_alg: u8,
    #[serde(with = "b64")]
    sign_pk: Vec<u8>,
    #[serde(with = "b64")]
    key_sig: Vec<u8>,
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// Replaces this device's key with `new` (crypto.md §25, D74): needs the `device_key` step-up
    /// for this device's own id first (an `mp` session). The current key signs the device-op
    /// (`0x0B`), `new` signs the `device-key-change` message over the same challenge. On success the
    /// client signs with `new` from now on, and its [`DeviceState`](super::DeviceState) carries
    /// the new `sign_alg`/`sign_pk` and no software key blob; the caller persists it.
    ///
    /// Only an Ed25519 key moves to a P-256 key ([`Error::DeviceKeyNotUpgradable`] otherwise,
    /// before anything is sent). A lost answer is resent by the transport with the same
    /// `Idempotency-Key` and body (api.md §1.6).
    pub async fn change_device_key(&mut self, new: S) -> Result<DeviceInfo> {
        let old_alg = SignAlg::from_code(self.device.sign_alg)?;
        if old_alg != SignAlg::Ed25519 || new.sign_alg() != SignAlg::P256 {
            return Err(Error::DeviceKeyNotUpgradable);
        }
        let old_key = DevicePublicKey::from_bytes(old_alg, &self.device.sign_pk)?;
        let new_pk = new.public_key();
        let new_key = DevicePublicKey::from_bytes(new.sign_alg(), &new_pk)?;
        self.ensure_fresh().await?;
        let challenge = self.op_challenge().await?;
        let account_id = self.device.account_id;
        let device_id = self.device.device_id;
        let msg = DeviceKeyChangeMessage::new(new_key, challenge, account_id, device_id, old_key);
        let encoded = msg.encode();
        let key_sig = new.sign_async(&encoded).await?;
        // The platform's signature must verify before it is sent (as every P-256 path does).
        msg.verify(&key_sig)?;
        let body = serde_json::to_vec(&Body {
            sign_alg: new.sign_alg().code(),
            sign_pk: new_pk.clone(),
            key_sig: key_sig.to_vec(),
        })
        .map_err(|_| Error::Protocol("device key body"))?;
        let sig = sign_op(
            &self.signer,
            OpCode::DeviceKey,
            challenge,
            account_id,
            device_id,
            OpTarget::Device(device_id),
            &body,
        )
        .await?;
        let call = Call::new(Method::Post, format!("/v1/devices/{device_id}/key"))
            .json_bytes(body)
            .idem()?
            .header("pvault-challenge", &encode_b64url(&challenge))
            .header("pvault-device-sig", &encode_b64url(&sig));
        let r = self.call(call).await?;
        let info: DeviceInfo = wire::parse(&r.body, "device")?;
        self.signer = new;
        self.device.sign_alg = SignAlg::P256.code();
        self.device.sign_pk = new_pk;
        self.device.device_key_blob = None;
        Ok(info)
    }

    /// Row 69 with a key rotation (D92 Q-A; Android): an Android key's attestation carries the
    /// challenge it was made with, so a device whose key has no chain of a current request becomes
    /// attested by replacing that key. `make` gets this request's `op` challenge and returns a
    /// **fresh** P-256 key made with it and that key's evidence (`AndroidKey` with its chain). The
    /// new key signs the `device-key-change` message over the challenge; the current key signs the
    /// device-op over the whole body (the handover, as row 59). On success the client signs with
    /// the new key, its [`DeviceState`](super::DeviceState) carries it (persist it), and the
    /// server has dropped the device's approval key (register a fresh one with row 66).
    ///
    /// When the request fails after it was sent (review M2, round 4): an HTTP error answer (4xx)
    /// means the server refused it (a resend of a committed request replays its stored `200`,
    /// api.md §1.6), so that error is returned and the new key may be deleted. Without such an
    /// answer (timeout, broken connection, a 5xx that may come from a proxy, an unreadable `200`)
    /// the device list decides ([`Self::device_key_swap_state`]): the new key registered =
    /// success as above; the old key once the challenge window has passed (the request hung that
    /// long) = the request's own error; anything else = [`Error::DeviceKeySwapUnknown`] (keep both keys, ask
    /// again with [`Self::key_swap_undecided_until`]). An error before sending leaves the server
    /// untouched.
    pub async fn attest_device_rotating<F, Fut>(&mut self, make: F) -> Result<DeviceInfo>
    where
        F: FnOnce([u8; 32]) -> Fut,
        Fut: core::future::Future<Output = Result<(S, super::Attestation)>>,
    {
        #[derive(Serialize)]
        struct NewKey {
            sign_alg: u8,
            #[serde(with = "b64")]
            sign_pk: Vec<u8>,
            #[serde(with = "b64")]
            key_sig: Vec<u8>,
        }
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: super::wire::SecretB64<'a>,
            attestation: super::Attestation,
            device_key: NewKey,
        }
        let old_alg = SignAlg::from_code(self.device.sign_alg)?;
        let old_key = DevicePublicKey::from_bytes(old_alg, &self.device.sign_pk)?;
        self.ensure_fresh().await?;
        let challenge = self.op_challenge().await?;
        let until = self.config.now().saturating_add(KEY_SWAP_SETTLE_MS);
        self.swap_undecided_until = Some(until);
        let (new, attestation) = make(challenge).await?;
        if new.sign_alg() != SignAlg::P256 {
            return Err(Error::DeviceKeyNotUpgradable);
        }
        let new_pk = new.public_key();
        let new_key = DevicePublicKey::from_bytes(SignAlg::P256, &new_pk)?;
        let account_id = self.device.account_id;
        let device_id = self.device.device_id;
        let msg = DeviceKeyChangeMessage::new(new_key, challenge, account_id, device_id, old_key);
        let key_sig = new.sign_async(&msg.encode()).await?;
        msg.verify(&key_sig)?;
        let body = serde_json::to_vec(&B {
            auth_key: super::wire::SecretB64(self.auth_key()?.expose_secret()),
            attestation,
            device_key: NewKey {
                sign_alg: SignAlg::P256.code(),
                sign_pk: new_pk.clone(),
                key_sig: key_sig.to_vec(),
            },
        })
        .map_err(|_| Error::Protocol("attest body"))?;
        let sent = match self
            .op_send(
                challenge,
                Method::Post,
                &format!("/v1/devices/{device_id}/attest"),
                body,
                OpCode::Attest,
                OpTarget::Device(device_id),
                None,
            )
            .await
        {
            Ok(r) => wire::parse::<DeviceInfo>(&r.body, "attest"),
            Err(e) => Err(e),
        };
        match sent {
            Ok(info) => {
                self.use_device_key(new);
                Ok(info)
            }
            Err(e) if refused(&e) => Err(e),
            Err(e) => match self.device_key_swap_state(&new_pk, until).await {
                Ok((KeySwap::Applied, Some(info))) => {
                    self.use_device_key(new);
                    Ok(info)
                }
                // The window passed while the request hung: the old key is final.
                Ok((KeySwap::NotApplied, _)) => Err(e),
                _ => Err(Error::DeviceKeySwapUnknown),
            },
        }
    }

    /// Which key the server has for this device (`GET /v1/devices`, the `current` entry's
    /// `key_fingerprint`): `new_pk` → [`KeySwap::Applied`] (with the entry); this client's key →
    /// [`KeySwap::NotApplied`] once the device clock has passed `undecided_until` (the
    /// replacement's [`key_swap_undecided_until`](Self::key_swap_undecided_until), persisted with
    /// the pending key), [`KeySwap::Undecided`] before; another key, no fingerprint or no current
    /// entry → [`KeySwap::Neither`]. Only a failed request (the list unreadable) is an error.
    /// Changes nothing locally: after `Applied` call [`adopt_device_key`](Self::adopt_device_key).
    pub async fn device_key_swap_state(
        &self,
        new_pk: &[u8],
        undecided_until: u64,
    ) -> Result<(KeySwap, Option<DeviceInfo>)> {
        let Some(me) = self.devices().await?.into_iter().find(|d| d.current) else {
            return Ok((KeySwap::Neither, None));
        };
        let held = me.key_fingerprint.as_deref();
        let state = if held == Some(&*super::device::key_fingerprint_text(new_pk)) {
            KeySwap::Applied
        } else if held == Some(&*super::device::key_fingerprint_text(&self.device.sign_pk)) {
            if self.config.now() > undecided_until {
                KeySwap::NotApplied
            } else {
                KeySwap::Undecided
            }
        } else {
            KeySwap::Neither
        };
        Ok((state, Some(me)))
    }

    /// When the last row-69 key replacement of this client
    /// ([`attest_device_rotating`](Self::attest_device_rotating)) stops being undecided (device
    /// clock, ms): its challenge's arrival plus [`KEY_SWAP_SETTLE_MS`]. `None` before any, and
    /// again once a replacement took effect (this client signs with the new key). Persist
    /// it with the pending key after an [`Error::DeviceKeySwapUnknown`].
    pub fn key_swap_undecided_until(&self) -> Option<u64> {
        self.swap_undecided_until
    }

    /// Signs with `new` from now on, after the server was seen to hold it (a replacement whose
    /// answer was lost: [`device_key_swap_state`](Self::device_key_swap_state) said
    /// [`KeySwap::Applied`], or a login with `new` was accepted). Only a P-256 key
    /// ([`Error::DeviceKeyNotUpgradable`]). Persist the device state after.
    pub fn adopt_device_key(&mut self, new: S) -> Result<()> {
        if new.sign_alg() != SignAlg::P256 {
            return Err(Error::DeviceKeyNotUpgradable);
        }
        self.use_device_key(new);
        Ok(())
    }

    fn use_device_key(&mut self, new: S) {
        self.device.sign_alg = new.sign_alg().code();
        self.device.sign_pk = new.public_key();
        self.device.device_key_blob = None;
        let old = core::mem::replace(&mut self.signer, new);
        // The old key is dropped here, on purpose: a software key's seed zeroizes on drop
        // (`Ed25519Seed`), a platform key's handle is released (IP-9 review L11).
        drop(old);
        // The replacement is decided: nothing is undecided any more (IP-9 review L11).
        self.swap_undecided_until = None;
    }
}

/// Whether the server answered the request with a refusal (an HTTP 4xx error object): the
/// request was not applied. A 5xx may come from a proxy while the server still works on it.
fn refused(e: &Error) -> bool {
    matches!(e, Error::Api(a) if (400..500).contains(&a.status))
}

#[cfg(test)]
#[path = "device_key_tests.rs"]
mod tests;
