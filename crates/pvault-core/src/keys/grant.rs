//! `VaultKey` grants: HPKE base mode to a member's `UserKP.pk`, crypto.md §3.3.

use hpke::aead::{AeadTag, ChaCha20Poly1305};
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::KeysError;
use super::user_kp::{
    UserKemPublicKey, UserKp, XWING_ENC_LEN, XWING_ENC_X25519_AT, x25519_is_small_order,
};
use crate::encoding::{AEAD_TAG_LEN, AccountId, Encoder, HASH_LEN, KEY_LEN, VaultId, tags};
use crate::manifest::VerifiedGrant;
use crate::rng::SecureRng;

type Aead = ChaCha20Poly1305;
type Kdf = HkdfSha256;

/// HPKE KEM id of X-Wing, as `hpke` 0.15 exports it and draft-connolly-cfrg-xwing-kem-10 §7 registers
/// it ("25722 = 25519 + 203"). Pinned by the KATs in `tests/vectors/hpke.json`.
pub const GRANT_KEM_ID: u16 = 0x647a;
/// HPKE KDF id: HKDF-SHA256 (RFC 9180 §7.2).
pub const GRANT_KDF_ID: u16 = 0x0001;
/// HPKE AEAD id: ChaCha20Poly1305 (RFC 9180 §7.3).
pub const GRANT_AEAD_ID: u16 = 0x0003;

// The suite the code uses is the suite the spec names.
const _: () = assert!(<XWing as Kem>::KEM_ID == GRANT_KEM_ID);
const _: () = assert!(<Kdf as hpke::kdf::Kdf>::KDF_ID == GRANT_KDF_ID);
const _: () = assert!(<Aead as hpke::aead::Aead>::AEAD_ID == GRANT_AEAD_ID);

/// Grant length: `enc (1120) ‖ ct (32) ‖ tag (16)`.
pub const GRANT_LEN: usize = XWING_ENC_LEN + KEY_LEN + AEAD_TAG_LEN;

crate::secret::secret_key_newtype!(
    /// `VaultKey`: random per vault, wraps the vault's `ItemKey`s (crypto.md §2.1, §4.1). Reaches a
    /// member only as an HPKE grant ([`seal_vault_key_grant`]).
    pub struct VaultKey(32);
);

/// What a grant is bound to, through the HPKE `info`:
/// `"pvault/v1/vault-key"\0 ‖ vault_id ‖ recipient_account_id ‖ vault_key_epoch u32`. The `aad` is
/// empty (crypto.md §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantContext {
    /// The vault.
    pub vault_id: VaultId,
    /// The member the grant is for.
    pub recipient_account_id: AccountId,
    /// Which `VaultKey` of the vault, from 1 (0 is refused, `invalid_epoch`).
    pub vault_key_epoch: u32,
}

impl GrantContext {
    /// `vault_key_epoch` starts at 1; writers must not use 0 (crypto.md §3.3).
    fn check(&self) -> Result<(), KeysError> {
        if self.vault_key_epoch == 0 {
            return Err(KeysError::InvalidEpoch);
        }
        Ok(())
    }

    /// The HPKE `info` bytes.
    pub fn info(&self) -> Vec<u8> {
        let mut e = Encoder::with_capacity(tags::VAULT_KEY.len() + 16 + 16 + 4);
        e.tag(tags::VAULT_KEY)
            .id(&self.vault_id)
            .id(&self.recipient_account_id)
            .u32(self.vault_key_epoch);
        // Only fixed-width fields: encoding can't fail.
        e.finish()
            .unwrap_or_else(|_| unreachable!("fixed-width fields only"))
    }
}

/// A sealed grant, 1168 B: `enc ‖ ct ‖ tag`. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultKeyGrant(Box<[u8; GRANT_LEN]>);

impl VaultKeyGrant {
    /// Wraps grant bytes from the wire; checks only the length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeysError> {
        let arr: [u8; GRANT_LEN] = bytes.try_into().map_err(|_| KeysError::GrantMalformed)?;
        Ok(Self(Box::new(arr)))
    }

    /// The 1168 bytes.
    pub fn as_bytes(&self) -> &[u8; GRANT_LEN] {
        &self.0
    }

    /// `grant_hash = SHA-256(grant)`, the value an `AccountManifest` commits to (crypto.md §3.3,
    /// §5.1).
    pub fn hash(&self) -> [u8; HASH_LEN] {
        Sha256::digest(&self.0[..]).into()
    }
}

impl core::fmt::Debug for VaultKeyGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VaultKeyGrant(sha256=")?;
        for b in &self.hash()[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

/// Wraps `vault_key` to `recipient` (HPKE base mode, single-shot seal, crypto.md §3.3).
///
/// Draw order: one 64 B X-Wing encapsulation seed (draft §5.4.1 `eseed`: ML-KEM part, then X25519
/// part), drawn inside `hpke`.
pub fn seal_vault_key_grant<R: SecureRng>(
    vault_key: &VaultKey,
    recipient: &UserKemPublicKey,
    ctx: &GrantContext,
    rng: &mut R,
) -> Result<VaultKeyGrant, KeysError> {
    ctx.check()?;
    let mut out = Box::new([0u8; GRANT_LEN]);
    let (enc, rest) = out.split_at_mut(XWING_ENC_LEN);
    let (ct, tag) = rest.split_at_mut(KEY_LEN);
    seal_into(
        recipient,
        &ctx.info(),
        b"",
        vault_key.expose_secret(),
        enc,
        ct,
        tag,
        rng,
    )?;
    Ok(VaultKeyGrant(out))
}

/// Opens a grant and returns the `VaultKey`.
///
/// `verified` is the vault's entry in the **verified** account head
/// ([`SyncOutcome::grant`](crate::manifest::SyncOutcome::grant)); only manifest verification makes one,
/// so the expected hash can't be one the caller computed from the served grant. Checked in this order
/// (crypto.md §3.3): `SHA-256(grant)` = its `grant_hash` (`grant_hash_mismatch`), then `ctx` names the
/// same vault and `vault_key_epoch` (`grant_context_mismatch`), `vault_key_epoch` ≥ 1
/// (`invalid_epoch`), the length, and only then decapsulation. A client must not use a `VaultKey`
/// whose grant isn't committed to by a verified manifest, because base mode doesn't authenticate the
/// sender and a malicious server could otherwise wrap a key of its choosing.
pub fn open_vault_key_grant(
    grant: &[u8],
    verified: &VerifiedGrant,
    recipient: &UserKp,
    ctx: &GrantContext,
) -> Result<VaultKey, KeysError> {
    let actual: [u8; HASH_LEN] = Sha256::digest(grant).into();
    if actual != *verified.grant_hash() {
        return Err(KeysError::GrantHashMismatch);
    }
    if ctx.vault_id != *verified.vault_id() || ctx.vault_key_epoch != verified.vault_key_epoch() {
        return Err(KeysError::GrantContextMismatch);
    }
    ctx.check()?;
    if grant.len() != GRANT_LEN {
        return Err(KeysError::GrantMalformed);
    }
    let (enc, rest) = grant.split_at(XWING_ENC_LEN);
    let (ct, tag) = rest.split_at(KEY_LEN);
    let mut key = VaultKey::from_secret(crate::secret::SecretArray::zeroed());
    open_into(
        recipient,
        enc,
        &ctx.info(),
        b"",
        ct,
        tag,
        key.0.expose_secret_mut(),
    )?;
    Ok(key)
}

// --- the HPKE calls (shared by grants and the KAT hooks) --------------------------------------------

/// SealBase (RFC 9180 §6.1): encrypts `pt` into `ct_out`, writes `enc` and the tag. Output buffers
/// must have the exact lengths. On error nothing is returned and the outputs must be discarded.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_into<R: SecureRng>(
    recipient: &UserKemPublicKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    enc_out: &mut [u8],
    ct_out: &mut [u8],
    tag_out: &mut [u8],
    rng: &mut R,
) -> Result<(), KeysError> {
    if enc_out.len() != XWING_ENC_LEN || ct_out.len() != pt.len() || tag_out.len() != AEAD_TAG_LEN {
        return Err(KeysError::SealFailed);
    }
    // The bridge's contract: only the closure's return value is guarded, so the closure owns its
    // buffer (a zeroizing copy of the plaintext, ciphertext once sealed) and returns everything.
    let sealed = rng.with_crypto_rng(|crng| {
        let mut buf = Zeroizing::new(pt.to_vec());
        hpke::single_shot_seal_inout_detached_with_rng::<Aead, Kdf, XWing>(
            &OpModeS::Base,
            recipient.hpke(),
            info,
            buf.as_mut_slice().into(),
            aad,
            crng,
        )
        .map(|(enc, tag)| (enc, buf, tag))
    })?;
    let (enc, ct, tag) = sealed.map_err(|_| KeysError::SealFailed)?;
    enc.write_exact(enc_out);
    ct_out.copy_from_slice(&ct);
    tag.write_exact(tag_out);
    Ok(())
}

/// OpenBase (RFC 9180 §6.1): checks `enc`, then decrypts `ct` into `pt_out` (same length). On error
/// `pt_out` holds no plaintext (it is wiped).
pub(crate) fn open_into(
    recipient: &UserKp,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8],
    pt_out: &mut [u8],
) -> Result<(), KeysError> {
    if enc.len() != XWING_ENC_LEN || tag.len() != AEAD_TAG_LEN || pt_out.len() != ct.len() {
        return Err(KeysError::GrantMalformed);
    }
    // crypto.md §3.3 "Small-order X25519 points": X-Wing (draft-connolly-cfrg-xwing-kem-10 §5.5) has
    // no all-zero check and `hpke` 0.15 doesn't make one, so a small-order X25519 ephemeral key is
    // refused here, before decapsulation. Honest senders never produce one (ct_X is a multiple of the
    // base point).
    if x25519_is_small_order(&enc[XWING_ENC_X25519_AT..]) {
        return Err(KeysError::X25519LowOrder);
    }
    let enc =
        <XWing as Kem>::EncappedKey::from_bytes(enc).map_err(|_| KeysError::GrantMalformed)?;
    let tag = AeadTag::<Aead>::from_bytes(tag).map_err(|_| KeysError::GrantMalformed)?;
    let sk = recipient.hpke_private_key();
    pt_out.copy_from_slice(ct);
    let res = hpke::single_shot_open_inout_detached::<Aead, Kdf, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        (&mut *pt_out).into(),
        aad,
        &tag,
    );
    if res.is_err() {
        zeroize::Zeroize::zeroize(pt_out);
        return Err(KeysError::GrantOpenFailed);
    }
    Ok(())
}

/// Raw HPKE hooks over the exact grant suite, for the RFC/draft known-answer tests (any `info`, `aad`
/// and plaintext). Only under `cfg(test)` or the `test-vectors` feature; not part of the API.
#[cfg(any(test, feature = "test-vectors"))]
pub mod kat {
    use super::*;
    use crate::secret::SecretBytes;

    /// SealBase; returns `(enc, ct ‖ tag)`.
    pub fn hpke_seal<R: SecureRng>(
        recipient: &UserKemPublicKey,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
        rng: &mut R,
    ) -> Result<(Vec<u8>, Vec<u8>), KeysError> {
        let mut enc = vec![0u8; XWING_ENC_LEN];
        let mut ct = vec![0u8; pt.len() + AEAD_TAG_LEN];
        let (c, t) = ct.split_at_mut(pt.len());
        seal_into(recipient, info, aad, pt, &mut enc, c, t, rng)?;
        Ok((enc, ct))
    }

    /// OpenBase on `ct ‖ tag`.
    pub fn hpke_open(
        recipient: &UserKp,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ct_and_tag: &[u8],
    ) -> Result<SecretBytes, KeysError> {
        let n = ct_and_tag
            .len()
            .checked_sub(AEAD_TAG_LEN)
            .ok_or(KeysError::GrantMalformed)?;
        let (ct, tag) = ct_and_tag.split_at(n);
        let mut pt = SecretBytes::zeroed(n);
        open_into(recipient, enc, info, aad, ct, tag, pt.expose_secret_mut())?;
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{FixedRng, OsRng};
    use crate::secret::SecretArray;

    fn ctx() -> GrantContext {
        GrantContext {
            vault_id: VaultId::from_bytes([1; 16]),
            recipient_account_id: AccountId::from_bytes([2; 16]),
            vault_key_epoch: 1,
        }
    }

    #[test]
    fn round_trip_with_os_rng() {
        let kp = UserKp::from_seed(OsRng.secret_array().unwrap());
        let vk = VaultKey::random(&mut OsRng).unwrap();
        let g = seal_vault_key_grant(&vk, kp.public_key(), &ctx(), &mut OsRng).unwrap();
        assert_eq!(g.as_bytes().len(), 1168);
        let entry = VerifiedGrant::for_test_vectors(ctx().vault_id, 1, g.hash());
        let back = open_vault_key_grant(g.as_bytes(), &entry, &kp, &ctx()).unwrap();
        assert_eq!(back, vk);
        assert_eq!(VaultKeyGrant::from_bytes(g.as_bytes()).unwrap(), g);
        assert!(format!("{g:?}").starts_with("VaultKeyGrant(sha256="));
        assert_eq!(format!("{vk:?}"), "VaultKey([REDACTED])");
    }

    #[test]
    fn info_layout() {
        let mut want = b"pvault/v1/vault-key\0".to_vec();
        want.extend([1; 16]);
        want.extend([2; 16]);
        want.extend([0, 0, 0, 1]);
        assert_eq!(ctx().info(), want);
    }

    #[test]
    fn rng_failure_gives_no_grant() {
        let kp = UserKp::from_seed(SecretArray::from_array([5; 32]));
        let vk = VaultKey::from_secret(SecretArray::from_array([6; 32]));
        let mut rng = FixedRng::new([vec![0; 63]]);
        assert!(matches!(
            seal_vault_key_grant(&vk, kp.public_key(), &ctx(), &mut rng),
            Err(KeysError::Rng(_))
        ));
    }

    #[test]
    fn suite_ids() {
        assert_eq!(GRANT_KEM_ID, 25722);
        assert_eq!(GRANT_LEN, 1168);
    }
}
