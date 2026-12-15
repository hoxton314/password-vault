//! The D24 gate for `sensitive` items (crypto §10, TM-R37, review P78A-1), implemented once here
//! instead of at every Swift / Kotlin call site.
//!
//! Every call that hands out a secret of a sensitive item (`reveal_field` except `username`,
//! `otp_code`, `fill_credential`, `read_attachment`) and every `update_item` that clears the flag
//! needs a **single-use re-auth proof** for that item and that purpose. Without one it fails with
//! `Locked { code: "reauth_required" }`, so a call site that forgets the gate fails closed.
//!
//! The protocol:
//!
//! 1. The app registers its **sensitive-gate key** once per client
//!    ([`VaultClient::set_sensitive_gate_key`]): a P-256 hardware key separate from the device and
//!    unlock keys, usable only after a biometric check for each signature (iOS: Secure Enclave,
//!    `.biometryCurrentSet`, a fresh `LAContext` per use; Android: Keystore EC key with
//!    `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`, a `CryptoObject` signature).
//! 2. [`VaultClient::sensitive_challenge`] issues a fresh 32 B nonce bound to this device, the item
//!    and the [`SensitivePurpose`]; it returns the exact bytes to sign. One pending challenge per
//!    (item, purpose); a new one replaces the old; it expires after [`CHALLENGE_TTL`].
//! 3. The app answers it with the gate key's ECDSA P-256 / SHA-256 signature
//!    ([`VaultClient::answer_sensitive_challenge`]) or with the master password
//!    ([`VaultClient::answer_sensitive_challenge_with_password`]: Argon2id with the remembered
//!    `KdfParams`, `KEK` compared in constant time with this unlock's). Either way the challenge is
//!    used up, right or wrong.
//! 4. A right answer leaves one **grant** for (item, purpose), valid for [`GRANT_TTL`]. The next
//!    secret call of that purpose on that item consumes it; a second call needs a new proof.
//!
//! Passkeys use the same machinery with [`SensitivePurpose::Passkey`]: a passkey call **consumes** the
//! grant when there is one (UV = 1, and the D24 re-auth of a sensitive login) instead of failing
//! without it (module `passkeys`). A new login has no id yet, so it is proven through a single-use
//! random binding id ([`GateState::new_binding`]). A passkey proof is also bound to the ceremony
//! (review P78D owner note): its challenge comes from `VaultClient::passkey_challenge` and carries
//! the request's `clientDataHash`, and only the passkey call with that hash counts it.
//!
//! Locking (and every unlock) drops pending challenges, grants and bindings; the registered key stays.
//!
//! Honest scope (crypto §10, CR-26): the proof comes from the platform, so this is a policy
//! implemented once, not a security boundary against code in the app process.

use std::time::{Duration, Instant};

use p256::ecdsa::VerifyingKey;
use p256::ecdsa::signature::Verifier as _;
use pvault_core::encoding::{DeviceId, ItemId};
use pvault_core::rng::{OsRng, SecureRng as _};

use crate::error::{PvaultError, Result};
use crate::signer::{normalise_public_key, normalise_signature};

/// How long a challenge may wait for its answer (a biometric prompt, or typing the master password).
pub(crate) const CHALLENGE_TTL: Duration = Duration::from_secs(120);
/// How long a proven grant waits for the call it authorises.
pub(crate) const GRANT_TTL: Duration = Duration::from_secs(30);
/// At most this many pending challenges / unused grants (oldest dropped first).
const MAX_OPEN: usize = 8;
/// How long a new-login passkey binding waits for its create call (challenge + answer + grant).
pub(crate) const BINDING_TTL: Duration = Duration::from_secs(300);
/// Domain tag of the signed challenge.
const TAG: &[u8] = b"pvault-ffi/d24-sensitive-gate/v1";

/// What a D24 proof authorises: exactly one call of this kind on one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum SensitivePurpose {
    /// `reveal_field` (any field but `username`, incl. `history:<n>` and `notes`), `otp_code`,
    /// `read_attachment`: show or copy one value.
    Reveal,
    /// `fill_credential`: hand a login to the platform's AutoFill.
    Fill,
    /// `update_item` with `sensitive = false` on an item that is sensitive now.
    Unprotect,
    /// One passkey call (`passkey_assert`, `passkey_create`) on this login, or on a new-login
    /// binding from [`VaultClient::passkey_new_login_binding`](crate::VaultClient::passkey_new_login_binding):
    /// the WebAuthn **user verification** (UV = 1) of that call, and its D24 re-auth when the login
    /// is sensitive. A `Fill` proof doesn't count (it confirmed handing a password to AutoFill, not
    /// a passkey ceremony).
    Passkey,
}

impl SensitivePurpose {
    fn name(self) -> &'static str {
        match self {
            Self::Reveal => "reveal",
            Self::Fill => "fill",
            Self::Unprotect => "unprotect",
            Self::Passkey => "passkey",
        }
    }
}

struct Pending {
    item: ItemId,
    purpose: SensitivePurpose,
    /// The `clientDataHash` a passkey proof is bound to (`None` for every other purpose).
    context: Option<[u8; 32]>,
    message: Vec<u8>,
    issued: Instant,
}

struct Grant {
    item: ItemId,
    purpose: SensitivePurpose,
    context: Option<[u8; 32]>,
    expires: Instant,
}

/// The gate's state: the registered key, pending challenges, unused grants. No secrets.
pub(crate) struct GateState {
    device_id: DeviceId,
    key: Option<VerifyingKey>,
    pending: Vec<Pending>,
    grants: Vec<Grant>,
    /// New-login passkey bindings handed out and not yet used (id, issued).
    bindings: Vec<(ItemId, Instant)>,
}

pub(crate) fn reauth_required() -> PvaultError {
    PvaultError::locked(
        "reauth_required",
        "this item is sensitive: confirm with biometrics or the master password first",
    )
}

impl GateState {
    pub(crate) fn new(device_id: DeviceId) -> Self {
        Self {
            device_id,
            key: None,
            pending: Vec::new(),
            grants: Vec::new(),
            bindings: Vec::new(),
        }
    }

    /// Lock / unlock: no proof survives it.
    pub(crate) fn clear(&mut self) {
        self.pending.clear();
        self.grants.clear();
        self.bindings.clear();
    }

    pub(crate) fn set_key(&mut self, public_key: &[u8]) -> Result<()> {
        let k = normalise_public_key(public_key)?;
        match &self.key {
            None => {
                self.key = Some(k);
                Ok(())
            }
            Some(old) if *old == k => Ok(()),
            Some(_) => Err(PvaultError::key(
                "gate_key_mismatch",
                "another sensitive-gate key is registered on this client; create a new client",
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// A challenge for `purpose` on `item`. Passkey proofs go through
    /// [`passkey_challenge`](Self::passkey_challenge) (bound to the ceremony): refused here.
    pub(crate) fn challenge(&mut self, item: ItemId, purpose: SensitivePurpose) -> Result<Vec<u8>> {
        if purpose == SensitivePurpose::Passkey {
            return Err(PvaultError::bad(
                "a passkey proof is bound to its request: use passkey_challenge",
            ));
        }
        self.challenge_with(item, purpose, None)
    }

    /// A [`SensitivePurpose::Passkey`] challenge on `item` (a login or a new-login binding) bound
    /// to the ceremony's `clientDataHash`: the hash is part of the signed message and the grant
    /// counts only for the passkey call with that hash.
    pub(crate) fn passkey_challenge(
        &mut self,
        item: ItemId,
        client_data_hash: [u8; 32],
    ) -> Result<Vec<u8>> {
        self.challenge_with(item, SensitivePurpose::Passkey, Some(client_data_hash))
    }

    fn challenge_with(
        &mut self,
        item: ItemId,
        purpose: SensitivePurpose,
        context: Option<[u8; 32]>,
    ) -> Result<Vec<u8>> {
        let nonce: [u8; 32] = OsRng.array().map_err(|_| PvaultError::internal("rng"))?;
        let mut message = Vec::with_capacity(TAG.len() + 96);
        for part in [
            TAG,
            self.device_id.to_b64url().as_bytes(),
            item.to_b64url().as_bytes(),
            purpose.name().as_bytes(),
        ] {
            message.extend_from_slice(part);
            message.push(0);
        }
        if let Some(h) = &context {
            message.extend_from_slice(b"client-data-hash");
            message.push(0);
            message.extend_from_slice(h);
        }
        message.extend_from_slice(&nonce);
        self.pending
            .retain(|p| !(p.item == item && p.purpose == purpose));
        if self.pending.len() >= MAX_OPEN {
            self.pending.remove(0);
        }
        self.pending.push(Pending {
            item,
            purpose,
            context,
            message: message.clone(),
            issued: Instant::now(),
        });
        Ok(message)
    }

    /// Removes and returns the pending challenge for (item, purpose), if it is still fresh: its
    /// message and the context the grant inherits.
    pub(crate) fn take_pending(
        &mut self,
        item: ItemId,
        purpose: SensitivePurpose,
    ) -> Result<(Vec<u8>, Option<[u8; 32]>)> {
        let pos = self
            .pending
            .iter()
            .position(|p| p.item == item && p.purpose == purpose)
            .ok_or_else(no_challenge)?;
        let p = self.pending.remove(pos);
        if p.issued.elapsed() > CHALLENGE_TTL {
            return Err(PvaultError::locked(
                "challenge_expired",
                "the re-auth challenge expired; ask for a new one",
            ));
        }
        Ok((p.message, p.context))
    }

    /// Checks a gate-key signature over the pending challenge (used up either way).
    pub(crate) fn answer_signature(
        &mut self,
        item: ItemId,
        purpose: SensitivePurpose,
        signature: &[u8],
    ) -> Result<()> {
        let (message, context) = self.take_pending(item, purpose)?;
        let key = self.key.ok_or_else(|| {
            PvaultError::key(
                "gate_key_missing",
                "no sensitive-gate key is registered on this client",
            )
        })?;
        let sig = normalise_signature(signature)?;
        key.verify(&message, &sig).map_err(|_| {
            PvaultError::key(
                "bad_signature",
                "the re-auth signature does not verify with the sensitive-gate key",
            )
        })?;
        self.grant(item, purpose, context);
        Ok(())
    }

    pub(crate) fn grant(
        &mut self,
        item: ItemId,
        purpose: SensitivePurpose,
        context: Option<[u8; 32]>,
    ) {
        self.grants
            .retain(|g| !(g.item == item && g.purpose == purpose));
        if self.grants.len() >= MAX_OPEN {
            self.grants.remove(0);
        }
        self.grants.push(Grant {
            item,
            purpose,
            context,
            expires: Instant::now() + GRANT_TTL,
        });
    }

    /// Consumes the unused passkey grant for `item`, if there is a fresh one: `true` = this call
    /// is proven (UV = 1 and the D24 re-auth) **and** the proof was made for this
    /// `client_data_hash`. A grant for another hash is used up without counting (one proof, one
    /// passkey call). Never fails; a missing grant is `false`.
    pub(crate) fn consume_passkey(&mut self, item: ItemId, client_data_hash: &[u8; 32]) -> bool {
        let now = Instant::now();
        self.grants.retain(|g| g.expires > now);
        match self
            .grants
            .iter()
            .position(|g| g.item == item && g.purpose == SensitivePurpose::Passkey)
        {
            Some(pos) => self.grants.remove(pos).context.as_ref() == Some(client_data_hash),
            None => false,
        }
    }

    /// A fresh random id that stands for "a new passkey login" in the gate (its proof is asked
    /// with [`SensitivePurpose::Passkey`] on this id). Random, so it is never an item's id.
    pub(crate) fn new_binding(&mut self) -> Result<ItemId> {
        let id = ItemId::from_bytes(OsRng.array().map_err(|_| PvaultError::internal("rng"))?);
        let now = Instant::now();
        self.bindings
            .retain(|(_, t)| now.duration_since(*t) <= BINDING_TTL);
        if self.bindings.len() >= MAX_OPEN {
            self.bindings.remove(0);
        }
        self.bindings.push((id, now));
        Ok(id)
    }

    /// Uses up a binding from [`new_binding`](Self::new_binding) (`challenge_expired` when it is
    /// unknown, used or too old) and consumes its grant, if any: `true` = proven for this
    /// `client_data_hash`.
    pub(crate) fn take_binding(&mut self, id: ItemId, client_data_hash: &[u8; 32]) -> Result<bool> {
        let pos = self
            .bindings
            .iter()
            .position(|(b, _)| *b == id)
            .ok_or_else(binding_expired)?;
        let (_, issued) = self.bindings.remove(pos);
        if issued.elapsed() > BINDING_TTL {
            self.consume_passkey(id, client_data_hash);
            return Err(binding_expired());
        }
        Ok(self.consume_passkey(id, client_data_hash))
    }

    /// Consumes the grant a call on a sensitive item needs; `Ok` at once when `sensitive` is false.
    pub(crate) fn require(
        &mut self,
        item: ItemId,
        purpose: SensitivePurpose,
        sensitive: bool,
    ) -> Result<()> {
        if !sensitive {
            return Ok(());
        }
        let now = Instant::now();
        self.grants.retain(|g| g.expires > now);
        let pos = self
            .grants
            .iter()
            .position(|g| g.item == item && g.purpose == purpose)
            .ok_or_else(reauth_required)?;
        self.grants.remove(pos);
        Ok(())
    }
}

fn binding_expired() -> PvaultError {
    PvaultError::locked(
        "challenge_expired",
        "the new-login passkey binding is unknown, used or expired; ask for a new one",
    )
}

fn no_challenge() -> PvaultError {
    PvaultError::locked(
        "no_challenge",
        "no pending re-auth challenge for this item and purpose",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    fn sk() -> SigningKey {
        SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap()
    }

    fn pk(k: &SigningKey) -> Vec<u8> {
        k.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    fn sign(k: &SigningKey, m: &[u8]) -> Vec<u8> {
        let s: Signature = k.sign(m);
        s.to_der().as_bytes().to_vec()
    }

    fn ids() -> (ItemId, ItemId) {
        (
            ItemId::from_bytes(OsRng.array().unwrap()),
            ItemId::from_bytes(OsRng.array().unwrap()),
        )
    }

    fn gate() -> GateState {
        GateState::new(DeviceId::from_bytes(OsRng.array().unwrap()))
    }

    #[test]
    fn a_signature_grants_exactly_one_call() {
        let (a, b) = ids();
        let k = sk();
        let mut g = gate();
        g.set_key(&pk(&k)).unwrap();
        // Not sensitive: no proof needed.
        g.require(a, SensitivePurpose::Reveal, false).unwrap();
        assert_eq!(
            g.require(a, SensitivePurpose::Reveal, true)
                .unwrap_err()
                .code(),
            "reauth_required"
        );
        let m = g.challenge(a, SensitivePurpose::Reveal).unwrap();
        g.answer_signature(a, SensitivePurpose::Reveal, &sign(&k, &m))
            .unwrap();
        // Wrong purpose, wrong item: not covered.
        assert!(g.require(a, SensitivePurpose::Fill, true).is_err());
        assert!(g.require(b, SensitivePurpose::Reveal, true).is_err());
        g.require(a, SensitivePurpose::Reveal, true).unwrap();
        // Used up.
        assert!(g.require(a, SensitivePurpose::Reveal, true).is_err());
        // Replaying the same signature: the challenge is gone.
        assert_eq!(
            g.answer_signature(a, SensitivePurpose::Reveal, &sign(&k, &m))
                .unwrap_err()
                .code(),
            "no_challenge"
        );
    }

    #[test]
    fn passkey_grants_and_bindings_are_single_use() {
        let (a, _) = ids();
        let h = [7u8; 32];
        let k = sk();
        let mut g = gate();
        g.set_key(&pk(&k)).unwrap();
        assert!(!g.consume_passkey(a, &h));
        // A Fill proof is not a passkey proof.
        let m = g.challenge(a, SensitivePurpose::Fill).unwrap();
        g.answer_signature(a, SensitivePurpose::Fill, &sign(&k, &m))
            .unwrap();
        assert!(!g.consume_passkey(a, &h));
        // Passkey proofs only through the ceremony-bound challenge.
        assert_eq!(
            g.challenge(a, SensitivePurpose::Passkey)
                .unwrap_err()
                .code(),
            "bad_request"
        );
        let m = g.passkey_challenge(a, h).unwrap();
        assert!(m.windows(7).any(|w| w == b"passkey"));
        assert!(m.windows(32).any(|w| w == h));
        g.answer_signature(a, SensitivePurpose::Passkey, &sign(&k, &m))
            .unwrap();
        assert!(g.consume_passkey(a, &h));
        assert!(!g.consume_passkey(a, &h));
        // Bindings: issued once, used once, with or without a proof.
        let b = g.new_binding().unwrap();
        assert_eq!(
            g.take_binding(a, &h).unwrap_err().code(),
            "challenge_expired"
        );
        let m = g.passkey_challenge(b, h).unwrap();
        g.answer_signature(b, SensitivePurpose::Passkey, &sign(&k, &m))
            .unwrap();
        assert!(g.take_binding(b, &h).unwrap());
        assert_eq!(
            g.take_binding(b, &h).unwrap_err().code(),
            "challenge_expired"
        );
        let c = g.new_binding().unwrap();
        assert!(!g.take_binding(c, &h).unwrap());
        let d = g.new_binding().unwrap();
        g.clear();
        assert!(g.take_binding(d, &h).is_err());
    }

    #[test]
    fn a_passkey_proof_counts_only_for_its_client_data_hash() {
        let (a, _) = ids();
        let k = sk();
        let mut g = gate();
        g.set_key(&pk(&k)).unwrap();
        let m = g.passkey_challenge(a, [1; 32]).unwrap();
        g.answer_signature(a, SensitivePurpose::Passkey, &sign(&k, &m))
            .unwrap();
        // Another ceremony's call uses the grant up without UV.
        assert!(!g.consume_passkey(a, &[2; 32]));
        assert!(!g.consume_passkey(a, &[1; 32]));
        // The hash is part of the signed message: a signature over another hash's challenge fails.
        let m1 = g.passkey_challenge(a, [1; 32]).unwrap();
        let _ = g.passkey_challenge(a, [2; 32]).unwrap();
        assert_eq!(
            g.answer_signature(a, SensitivePurpose::Passkey, &sign(&k, &m1))
                .unwrap_err()
                .code(),
            "bad_signature"
        );
    }

    #[test]
    fn wrong_key_wrong_item_and_unregistered_key_fail() {
        let (a, b) = ids();
        let k = sk();
        let mut g = gate();
        let m = g.challenge(a, SensitivePurpose::Fill).unwrap();
        assert_eq!(
            g.answer_signature(a, SensitivePurpose::Fill, &sign(&k, &m))
                .unwrap_err()
                .code(),
            "gate_key_missing"
        );
        g.set_key(&pk(&k)).unwrap();
        g.set_key(&pk(&k)).unwrap();
        assert_eq!(
            g.set_key(&pk(&sk())).unwrap_err().code(),
            "gate_key_mismatch"
        );
        // Another key's signature.
        let m = g.challenge(a, SensitivePurpose::Fill).unwrap();
        assert_eq!(
            g.answer_signature(a, SensitivePurpose::Fill, &sign(&sk(), &m))
                .unwrap_err()
                .code(),
            "bad_signature"
        );
        // ... and the challenge was used up by the failure.
        assert!(
            g.answer_signature(a, SensitivePurpose::Fill, &sign(&k, &m))
                .is_err()
        );
        // A signature over item a's challenge doesn't answer item b's.
        let ma = g.challenge(a, SensitivePurpose::Fill).unwrap();
        let _mb = g.challenge(b, SensitivePurpose::Fill).unwrap();
        assert_eq!(
            g.answer_signature(b, SensitivePurpose::Fill, &sign(&k, &ma))
                .unwrap_err()
                .code(),
            "bad_signature"
        );
        assert!(g.require(b, SensitivePurpose::Fill, true).is_err());
        // Challenges differ every time and name the purpose.
        let m1 = g.challenge(a, SensitivePurpose::Reveal).unwrap();
        let m2 = g.challenge(a, SensitivePurpose::Reveal).unwrap();
        assert_ne!(m1, m2);
        assert!(m1.windows(6).any(|w| w == b"reveal"));
        // The newer challenge replaced the older one.
        assert!(
            g.answer_signature(a, SensitivePurpose::Reveal, &sign(&k, &m1))
                .is_err()
        );
        g.clear();
        assert!(g.require(a, SensitivePurpose::Reveal, true).is_err());
        assert!(g.has_key());
    }
}
