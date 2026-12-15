//! The paste-root grant (crypto.md §23.2).
//!
//! ```text
//! info  = "pvault/v1/paste-root"\0 ‖ account_id ‖ user_key_epoch u32 ‖ paste_root_epoch u32
//! grant = HPKE base-mode seal of PasteRootKey to UserKP.pk     (suite and checks exactly as §3.3)
//! msg   = "pvault/v1/paste-root-sig"\0 ‖ account_id ‖ user_key_epoch u32 ‖ paste_root_epoch u32
//!         ‖ SHA-256(grant)
//! sig   = Ed25519(UserSignKP of user_key_epoch, msg)          (verify_strict)
//! ```
//!
//! HPKE base mode lets anyone seal to a public key, so the signature is what makes a grant the
//! owner's: [`VerifiedPasteRoot`] exists only through [`verify_paste_root`], which checks it under the
//! `user_ed25519_pk` the **verified** account chain recorded for that epoch, and [`open_paste_root`]
//! takes nothing else.

use sha2::{Digest, Sha256};

use super::{PasteError, ROOT_GRANT_LEN};
use crate::encoding::{AccountId, Encoder, HASH_LEN, KEY_LEN, SIG_LEN, tags};
use crate::keys::{
    UserKemPublicKey, UserKp, UserSignKp, XWING_ENC_LEN, hpke_open_into, hpke_seal_into,
};
use crate::manifest::VerifierState;
use crate::rng::SecureRng;
use crate::sig::Ed25519PublicKey;

crate::secret::secret_key_newtype!(
    /// The account's `PasteRootKey` (32 random bytes, §23.1): wraps every `PasteKey`. Held only by the
    /// account's own user key pair, never by a vault.
    pub struct PasteRootKey(32);
);

/// What a grant is bound to: the HPKE `info` and the signed message both carry it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasteRootContext {
    /// The account.
    pub account_id: AccountId,
    /// The user key epoch whose `UserKP.pk` the grant is sealed to and whose `UserSignKP` signs it.
    pub user_key_epoch: u32,
    /// The root's own epoch (1, +1 on every reset).
    pub paste_root_epoch: u32,
}

impl PasteRootContext {
    fn check(&self) -> Result<(), PasteError> {
        if self.user_key_epoch == 0 || self.paste_root_epoch == 0 {
            return Err(PasteError::InvalidEpoch);
        }
        Ok(())
    }

    /// The HPKE `info`.
    pub fn info(&self) -> Vec<u8> {
        let mut e = Encoder::with_capacity(tags::PASTE_ROOT.len() + 16 + 8);
        e.tag(tags::PASTE_ROOT)
            .id(&self.account_id)
            .u32(self.user_key_epoch)
            .u32(self.paste_root_epoch);
        e.finish()
            .unwrap_or_else(|_| unreachable!("fixed-width fields only"))
    }

    /// The message `UserSignKP` signs for a grant whose SHA-256 is `grant_hash`.
    pub fn sig_message(&self, grant_hash: &[u8; HASH_LEN]) -> Vec<u8> {
        let mut e = Encoder::with_capacity(tags::PASTE_ROOT_SIG.len() + 16 + 8 + HASH_LEN);
        e.tag(tags::PASTE_ROOT_SIG)
            .id(&self.account_id)
            .u32(self.user_key_epoch)
            .u32(self.paste_root_epoch)
            .fixed(grant_hash);
        e.finish()
            .unwrap_or_else(|_| unreachable!("fixed-width fields only"))
    }
}

/// A paste-root grant as stored on the server (`GET /v1/paste-root`, api §18.3). **Untrusted** until
/// [`verify_paste_root`] accepted it.
#[derive(Clone, PartialEq, Eq)]
pub struct PasteRootGrant {
    /// The user key epoch it claims.
    pub user_key_epoch: u32,
    /// The root epoch it claims.
    pub paste_root_epoch: u32,
    grant: Box<[u8; ROOT_GRANT_LEN]>,
    sig: [u8; SIG_LEN],
}

impl PasteRootGrant {
    /// Builds one from the wire fields; refuses wrong lengths (1168 / 64 B).
    pub fn from_parts(
        user_key_epoch: u32,
        paste_root_epoch: u32,
        grant: &[u8],
        sig: &[u8],
    ) -> Result<Self, PasteError> {
        let grant: [u8; ROOT_GRANT_LEN] =
            grant.try_into().map_err(|_| PasteError::GrantMalformed)?;
        let sig: [u8; SIG_LEN] = sig.try_into().map_err(|_| PasteError::GrantMalformed)?;
        Ok(Self {
            user_key_epoch,
            paste_root_epoch,
            grant: Box::new(grant),
            sig,
        })
    }

    /// The grant bytes.
    pub fn grant(&self) -> &[u8; ROOT_GRANT_LEN] {
        &self.grant
    }

    /// The signature.
    pub fn sig(&self) -> &[u8; SIG_LEN] {
        &self.sig
    }

    /// SHA-256 of the grant (what the signature covers).
    pub fn grant_hash(&self) -> [u8; HASH_LEN] {
        Sha256::digest(&self.grant[..]).into()
    }
}

impl core::fmt::Debug for PasteRootGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasteRootGrant")
            .field("user_key_epoch", &self.user_key_epoch)
            .field("paste_root_epoch", &self.paste_root_epoch)
            .finish_non_exhaustive()
    }
}

/// A grant whose signature verified under the verified account chain's key for its epoch
/// (§23.2). Only [`verify_paste_root`] makes one.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPasteRoot {
    account_id: AccountId,
    user_key_epoch: u32,
    paste_root_epoch: u32,
    current_epoch: Option<u32>,
    grant: Box<[u8; ROOT_GRANT_LEN]>,
}

impl VerifiedPasteRoot {
    /// The account.
    pub fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The user key epoch the grant is sealed to.
    pub fn user_key_epoch(&self) -> u32 {
        self.user_key_epoch
    }

    /// The root epoch.
    pub fn paste_root_epoch(&self) -> u32 {
        self.paste_root_epoch
    }

    /// Whether this device can open it: sealed to the current verified user key epoch. A grant of
    /// an older epoch can only be replaced by a reset (§23.2).
    pub fn is_current(&self) -> bool {
        self.current_epoch == Some(self.user_key_epoch)
    }

    /// Raises the device's paste-root epoch HWM to this grant's epoch (§23.5 check 6); never lowers
    /// it. Call it after every successful verification and after a reset, then persist the state.
    pub fn raise_hwm(&self, verifier: &mut VerifierState) {
        if verifier.account_id == self.account_id {
            verifier.paste_root_epoch = Some(
                verifier
                    .paste_root_epoch
                    .map_or(self.paste_root_epoch, |h| h.max(self.paste_root_epoch)),
            );
        }
    }

    fn context(&self) -> PasteRootContext {
        PasteRootContext {
            account_id: self.account_id,
            user_key_epoch: self.user_key_epoch,
            paste_root_epoch: self.paste_root_epoch,
        }
    }
}

impl core::fmt::Debug for VerifiedPasteRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedPasteRoot")
            .field("user_key_epoch", &self.user_key_epoch)
            .field("paste_root_epoch", &self.paste_root_epoch)
            .finish_non_exhaustive()
    }
}

/// Seals `key` to `recipient` (the user's own `UserKP.pk` of `ctx.user_key_epoch`) and signs it with
/// that epoch's `UserSignKP`. Draws one 64 B X-Wing encapsulation seed. Used at creation
/// (`paste_root_epoch = 1`), reset (+1) and user key rotation (same root epoch, new user epoch).
pub fn seal_paste_root<R: SecureRng>(
    key: &PasteRootKey,
    ctx: &PasteRootContext,
    recipient: &UserKemPublicKey,
    signer: &UserSignKp,
    rng: &mut R,
) -> Result<PasteRootGrant, PasteError> {
    ctx.check()?;
    let mut grant = Box::new([0u8; ROOT_GRANT_LEN]);
    let (enc, rest) = grant.split_at_mut(XWING_ENC_LEN);
    let (ct, tag) = rest.split_at_mut(KEY_LEN);
    hpke_seal_into(
        recipient,
        &ctx.info(),
        b"",
        key.expose_secret(),
        enc,
        ct,
        tag,
        rng,
    )?;
    let hash: [u8; HASH_LEN] = Sha256::digest(&grant[..]).into();
    let sig = signer.sign(&ctx.sig_message(&hash));
    Ok(PasteRootGrant {
        user_key_epoch: ctx.user_key_epoch,
        paste_root_epoch: ctx.paste_root_epoch,
        grant,
        sig,
    })
}

/// Verifies a served grant (§23.2): epochs ≥ 1, then the signature with `verify_strict` under
/// `epoch_keys[user_key_epoch]` of `verifier`, which must be this device's state after a verified
/// sync of `account_id`'s chain. A grant for an epoch the chain doesn't know yet is
/// [`PasteError::UnknownUserEpoch`] (sync first). Then the paste-root epoch HWM (§23.5 check 6): a
/// verified grant below `verifier.paste_root_epoch` is [`PasteError::RootRollback`]; seal nothing and
/// open nothing new under any root until a grant at or above the HWM verifies. A device without a HWM
/// trusts its first grant. The caller raises the HWM with [`VerifiedPasteRoot::raise_hwm`].
pub fn verify_paste_root(
    grant: &PasteRootGrant,
    account_id: &AccountId,
    verifier: &VerifierState,
) -> Result<VerifiedPasteRoot, PasteError> {
    if verifier.account_id != *account_id {
        return Err(PasteError::WrongAccount);
    }
    let ctx = PasteRootContext {
        account_id: *account_id,
        user_key_epoch: grant.user_key_epoch,
        paste_root_epoch: grant.paste_root_epoch,
    };
    ctx.check()?;
    let pk = verifier
        .epoch_keys
        .get(&grant.user_key_epoch)
        .ok_or(PasteError::UnknownUserEpoch)?;
    let pk = Ed25519PublicKey::from_bytes(pk).map_err(|_| PasteError::RootSignatureInvalid)?;
    pk.verify(&ctx.sig_message(&grant.grant_hash()), &grant.sig)
        .map_err(|_| PasteError::RootSignatureInvalid)?;
    if verifier
        .paste_root_epoch
        .is_some_and(|hwm| grant.paste_root_epoch < hwm)
    {
        return Err(PasteError::RootRollback);
    }
    Ok(VerifiedPasteRoot {
        account_id: *account_id,
        user_key_epoch: grant.user_key_epoch,
        paste_root_epoch: grant.paste_root_epoch,
        current_epoch: verifier.current_epoch,
        grant: grant.grant.clone(),
    })
}

/// Opens a verified grant with the current epoch's `UserKP` (§23.2): refuses a grant of another user
/// epoch ([`PasteError::RootStaleEpoch`]), then the §3.3 small-order check on the ephemeral X25519
/// part, then decapsulates.
pub fn open_paste_root(
    verified: &VerifiedPasteRoot,
    recipient: &UserKp,
) -> Result<PasteRootKey, PasteError> {
    if !verified.is_current() {
        return Err(PasteError::RootStaleEpoch);
    }
    let ctx = verified.context();
    ctx.check()?;
    let (enc, rest) = verified.grant.split_at(XWING_ENC_LEN);
    let (ct, tag) = rest.split_at(KEY_LEN);
    let mut key = crate::secret::SecretKey::zeroed();
    hpke_open_into(
        recipient,
        enc,
        &ctx.info(),
        b"",
        ct,
        tag,
        key.expose_secret_mut(),
    )?;
    Ok(PasteRootKey::from_secret(key))
}

/// How far a reset may move the root epoch above the stored one (api.md §18.3).
pub const MAX_ROOT_EPOCH_JUMP: u32 = 65_536;

/// The epoch of a new root (crypto.md §23.2 "Reset", §23.5 check 6): `max(stored, hwm) + 1`, where
/// `stored` is the server's current epoch (`None` = no grant) and `hwm` this device's paste-root HWM.
/// Refuses ([`PasteError::EpochOutOfRange`]) an epoch the server won't take: `u32::MAX`, or more than
/// [`MAX_ROOT_EPOCH_JUMP`] above the stored one.
pub fn next_root_epoch(stored: Option<u32>, hwm: Option<u32>) -> Result<u32, PasteError> {
    let base = stored.unwrap_or(0).max(hwm.unwrap_or(0));
    let next = base
        .checked_add(1)
        .filter(|n| *n != u32::MAX)
        .ok_or(PasteError::EpochOutOfRange)?;
    if let Some(s) = stored
        && u64::from(next) > u64::from(s) + u64::from(MAX_ROOT_EPOCH_JUMP)
    {
        return Err(PasteError::EpochOutOfRange);
    }
    Ok(next)
}
