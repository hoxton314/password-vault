//! Item encryption (crypto.md §4): the `ItemKey` wrap, the overview and details parts, and the
//! plaintext framing and padding.
//!
//! An item record (crypto.md §4.1) carries `wrapped_item_key` (the item's [`ItemKey`] sealed by the
//! vault's `VaultKey`) and two AEAD blobs, `overview` and `details`, both sealed by the `ItemKey`. This
//! module produces and opens those three fields. The part payloads are opaque bytes here (the model
//! module serialises them as CBOR, data-model.md §1.1).
//!
//! - [`wrap_item_key`] / [`unwrap_item_key`]: XChaCha20-Poly1305 under `VaultKey`, AD
//!   `"pvault/v1/item-key"\0 ‖ vault_id ‖ item_id ‖ vault_key_epoch u32` ([`item_key_ad`]).
//! - [`seal_part`] / [`open_part`]: XChaCha20-Poly1305 under `ItemKey`, AD
//!   `tag ‖ fmt u8 ‖ vault_id ‖ item_id ‖ item_type u16 ‖ revision u64` ([`part_ad`]), where the tag
//!   is `"pvault/v1/item/overview"\0` or `"pvault/v1/item/details"\0`.
//! - [`seal_item`]: all three fields of a record in one call. [`SealedItem::record`] gives the view
//!   the manifest hashes ([`ItemRecordRef`](crate::manifest::ItemRecordRef), crypto.md §5.1).
//!
//! The `VaultKey` is [`keys::VaultKey`](crate::keys::VaultKey), as opened from the vault's grant.
//!
//! Every blob is `nonce (24) ‖ ciphertext ‖ tag (16)` (crypto.md §1.1) with a fresh random nonce from
//! the RNG passed in (§4.3). The plaintext of a part is `len u32 ‖ payload ‖ 0x00…` padded to the next
//! multiple of 256 B, at least 256 B (§4.2, [`padded_len`]).
//!
//! **Key commitment (§4.5).** XChaCha20-Poly1305 is not key-committing, and the spec accepts that:
//! `VaultKey` and `ItemKey` are random, never attacker-chosen while there is one user. Nothing here adds
//! a commitment; a later sharing design (§3.3, CR-24) brings its own.
//!
//! **Not covered here (§4.1, §5):** the AD binds ids, type and revision, so a blob can't move to another
//! item, vault, type or part, but serving an *older valid revision* of the same item is only caught by
//! the signed manifests (§5).

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::encoding::{
    AEAD_TAG_LEN, Encoder, FMT_V1, ItemId, KEY_LEN, NONCE_LEN, VaultId, split_aead_blob, tags,
};
use crate::keys::VaultKey;
use crate::rng::{RngError, SecureRng};
use crate::secret::{SecretBytes, SecretKey};

crate::secret::secret_key_newtype!(
    /// `ItemKey` (crypto.md §2.1): random per item, wrapped by the vault's `VaultKey`, and the key of
    /// the item's overview and details parts. Reused across revisions; replaced only by a full vault
    /// key rotation.
    pub struct ItemKey(32);
);

/// Length of `wrapped_item_key`: `nonce (24) ‖ ct (32) ‖ tag (16)` (crypto.md §4.1).
pub const WRAPPED_ITEM_KEY_LEN: usize = NONCE_LEN + KEY_LEN + AEAD_TAG_LEN;

/// Part plaintexts are padded to a multiple of this many bytes (crypto.md §4.2).
pub const PAD_BLOCK: usize = 256;

/// Length of the `len u32` prefix in a part plaintext (crypto.md §4.2).
pub const LEN_PREFIX: usize = 4;

/// Largest payload a part can carry: the padded plaintext must fit in a `u32` (and in a 32-bit
/// `usize`, for `wasm32`). Real limits are far lower and set by the server (api.md).
pub const MAX_PAYLOAD_LEN: usize = (u32::MAX as usize & !(PAD_BLOCK - 1)) - LEN_PREFIX;

/// Which of the two item parts (crypto.md §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    /// What lists, search, the matcher and platform indexes need. AD tag `pvault/v1/item/overview`.
    Overview,
    /// Everything secret. AD tag `pvault/v1/item/details`.
    Details,
}

impl Part {
    /// The domain tag that starts this part's AD.
    pub const fn tag(self) -> tags::DomainTag {
        match self {
            Part::Overview => tags::ITEM_OVERVIEW,
            Part::Details => tags::ITEM_DETAILS,
        }
    }
}

/// The public record fields the AD binds (crypto.md §4.1). `fmt` is always [`FMT_V1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ItemContext {
    /// The vault the item lives in.
    pub vault_id: VaultId,
    /// The item.
    pub item_id: ItemId,
    /// `item_type` (data-model.md §2.1); visible to the server (§4.4).
    pub item_type: u16,
    /// Record revision: starts at 1, +1 on every new record for the item.
    pub revision: u64,
    /// Which `VaultKey` epoch wraps the `ItemKey`: starts at 1, 0 is refused (crypto.md §3.3).
    pub vault_key_epoch: u32,
}

impl ItemContext {
    fn check(&self) -> Result<(), EnvelopeError> {
        if self.revision == 0 {
            return Err(EnvelopeError::InvalidRevision);
        }
        self.check_epoch()
    }

    /// `vault_key_epoch` starts at 1; writers must not use 0 (crypto.md §3.3).
    fn check_epoch(&self) -> Result<(), EnvelopeError> {
        if self.vault_key_epoch == 0 {
            return Err(EnvelopeError::InvalidVaultKeyEpoch);
        }
        Ok(())
    }
}

/// The three encrypted fields of an item record (crypto.md §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedItem {
    /// `ItemKey` sealed by `VaultKey`.
    pub wrapped_item_key: [u8; WRAPPED_ITEM_KEY_LEN],
    /// The overview part blob.
    pub overview: Vec<u8>,
    /// The details part blob.
    pub details: Vec<u8>,
}

impl SealedItem {
    /// The record as the manifest hashes it (crypto.md §4.1, §5.1): these three fields plus the public
    /// fields of `ctx`, which must be the context the item was sealed for.
    pub fn record<'a>(&'a self, ctx: &ItemContext) -> crate::manifest::ItemRecordRef<'a> {
        crate::manifest::ItemRecordRef {
            vault_id: ctx.vault_id,
            item_id: ctx.item_id,
            item_type: ctx.item_type,
            revision: ctx.revision,
            vault_key_epoch: ctx.vault_key_epoch,
            wrapped_item_key: &self.wrapped_item_key,
            overview: &self.overview,
            details: &self.details,
        }
    }
}

/// An item envelope operation failed. Nothing was released.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    /// The RNG failed (crypto.md §12).
    #[error(transparent)]
    Rng(#[from] RngError),
    /// `revision` is 0; revisions start at 1 (crypto.md §4.1).
    #[error("item revision must be at least 1")]
    InvalidRevision,
    /// `vault_key_epoch` is 0; vault key epochs start at 1 (crypto.md §3.3).
    #[error("vault_key_epoch must be at least 1")]
    InvalidVaultKeyEpoch,
    /// The payload is larger than [`MAX_PAYLOAD_LEN`].
    #[error("part payload too large")]
    PayloadTooLarge,
    /// `wrapped_item_key` isn't 72 bytes.
    #[error("wrapped item key has the wrong length")]
    WrappedKeyLength,
    /// The blob is shorter than nonce + tag.
    #[error("blob truncated")]
    Truncated,
    /// Authentication failed: wrong key, or a blob moved to another item, vault, type, part, revision
    /// or epoch, or modified.
    #[error("decryption failed")]
    DecryptFailed,
    /// The decrypted `len` prefix is larger than the plaintext allows (crypto.md §4.2).
    #[error("part length prefix out of range")]
    BadFrameLength,
    /// A padding byte isn't zero, or the plaintext isn't the minimal multiple of 256 B (§4.2).
    #[error("bad part padding")]
    BadPadding,
}

impl EnvelopeError {
    /// A stable short code, as used in the test vectors' `"error"` field.
    pub const fn code(&self) -> &'static str {
        match self {
            EnvelopeError::Rng(_) => "rng",
            EnvelopeError::InvalidRevision => "invalid_revision",
            EnvelopeError::InvalidVaultKeyEpoch => "invalid_vault_key_epoch",
            EnvelopeError::PayloadTooLarge => "payload_too_large",
            EnvelopeError::WrappedKeyLength => "wrapped_key_length",
            EnvelopeError::Truncated => "truncated",
            EnvelopeError::DecryptFailed => "decrypt_failed",
            EnvelopeError::BadFrameLength => "bad_frame_length",
            EnvelopeError::BadPadding => "bad_padding",
        }
    }
}

/// The AD of `wrapped_item_key`: `"pvault/v1/item-key"\0 ‖ vault_id ‖ item_id ‖ vault_key_epoch u32`
/// (crypto.md §4.1).
pub fn item_key_ad(vault_id: &VaultId, item_id: &ItemId, vault_key_epoch: u32) -> Vec<u8> {
    let mut e = Encoder::with_capacity(tags::ITEM_KEY.len() + 36);
    e.tag(tags::ITEM_KEY)
        .id(vault_id)
        .id(item_id)
        .u32(vault_key_epoch);
    // Only fixed-width fields: encoding can't fail. Fail closed rather than fall back to an empty
    // AD if that ever changed (audit run 1, hardening).
    e.finish()
        .unwrap_or_else(|_| unreachable!("fixed-size fields only"))
}

/// The AD of a part: `tag ‖ fmt u8 ‖ vault_id ‖ item_id ‖ item_type u16 ‖ revision u64`
/// (crypto.md §4.1). `vault_key_epoch` isn't part of it.
pub fn part_ad(part: Part, ctx: &ItemContext) -> Vec<u8> {
    let mut e = Encoder::with_capacity(part.tag().len() + 43);
    e.tag(part.tag())
        .u8(FMT_V1)
        .id(&ctx.vault_id)
        .id(&ctx.item_id)
        .u16(ctx.item_type)
        .u64(ctx.revision);
    // Fixed-width fields only; never an empty AD (audit run 1, hardening).
    e.finish()
        .unwrap_or_else(|_| unreachable!("fixed-size fields only"))
}

/// Length of the padded plaintext for a payload of `payload_len` bytes: `4 + payload_len` rounded up
/// to a multiple of 256, at least 256 (crypto.md §4.2). The part blob is this + 40 bytes.
pub const fn padded_len(payload_len: usize) -> Result<usize, EnvelopeError> {
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    // Can't overflow: payload_len + 4 + 255 ≤ u32::MAX ≤ usize::MAX given the bound above.
    let framed = payload_len + LEN_PREFIX;
    let rounded = framed.div_ceil(PAD_BLOCK) * PAD_BLOCK;
    Ok(if rounded < PAD_BLOCK {
        PAD_BLOCK
    } else {
        rounded
    })
}

fn cipher(key: &[u8; KEY_LEN]) -> XChaCha20Poly1305 {
    // The cipher zeroizes its key copy on drop (`chacha20poly1305` feature `zeroize`).
    XChaCha20Poly1305::new(key.into())
}

/// A fresh `ItemKey` for a new item. Draws 32 B.
pub fn generate_item_key<R: SecureRng>(rng: &mut R) -> Result<ItemKey, EnvelopeError> {
    Ok(ItemKey::random(rng)?)
}

/// Seals `item_key` under `vault_key` for the record described by `ctx` (its `vault_id`, `item_id`
/// and `vault_key_epoch`; crypto.md §4.1). Draws one 24 B nonce. Use it at item creation and when a
/// vault key rotation re-wraps the key.
pub fn wrap_item_key<R: SecureRng>(
    vault_key: &VaultKey,
    ctx: &ItemContext,
    item_key: &ItemKey,
    rng: &mut R,
) -> Result<[u8; WRAPPED_ITEM_KEY_LEN], EnvelopeError> {
    ctx.check_epoch()?;
    let ad = item_key_ad(&ctx.vault_id, &ctx.item_id, ctx.vault_key_epoch);
    wrap_key_with_ad(
        vault_key.expose_secret(),
        &ad,
        item_key.expose_secret(),
        rng,
    )
}

/// Wraps a 32 B `key` under `wrapping_key` with `ad`: `nonce (24) ‖ ct (32) ‖ tag (16)`, one fresh
/// nonce from `rng` (§4.1, §4.3). Shared by the `ItemKey` wrap and the `PasteKey` wrap (§23.3).
pub(crate) fn wrap_key_with_ad<R: SecureRng>(
    wrapping_key: &[u8; KEY_LEN],
    ad: &[u8],
    key: &[u8; KEY_LEN],
    rng: &mut R,
) -> Result<[u8; WRAPPED_ITEM_KEY_LEN], EnvelopeError> {
    let nonce: [u8; NONCE_LEN] = rng.array()?;
    // The key is copied into `out` and encrypted in place there, so no other plaintext copy exists.
    let mut out = Zeroizing::new([0u8; WRAPPED_ITEM_KEY_LEN]);
    out[..NONCE_LEN].copy_from_slice(&nonce);
    let (body, tag_out) = out[NONCE_LEN..].split_at_mut(KEY_LEN);
    body.copy_from_slice(key);
    let tag = cipher(wrapping_key)
        .encrypt_inout_detached(&XNonce::from(nonce), ad, body.into())
        // The AEAD's only encryption error is "message too long".
        .map_err(|_| EnvelopeError::PayloadTooLarge)?;
    tag_out.copy_from_slice(&tag);
    Ok(*out)
}

/// Opens `wrapped_item_key` with `vault_key`. Fails with [`EnvelopeError::DecryptFailed`] if the blob
/// was wrapped for another vault, item or epoch, or under another key.
pub fn unwrap_item_key(
    vault_key: &VaultKey,
    ctx: &ItemContext,
    wrapped: &[u8],
) -> Result<ItemKey, EnvelopeError> {
    ctx.check_epoch()?;
    let ad = item_key_ad(&ctx.vault_id, &ctx.item_id, ctx.vault_key_epoch);
    unwrap_key_with_ad(vault_key.expose_secret(), &ad, wrapped).map(ItemKey::from_secret)
}

/// Opens a key wrapped by [`wrap_key_with_ad`]: checks the 72 B length, then authenticates with `ad`.
pub(crate) fn unwrap_key_with_ad(
    wrapping_key: &[u8; KEY_LEN],
    ad: &[u8],
    wrapped: &[u8],
) -> Result<SecretKey, EnvelopeError> {
    if wrapped.len() != WRAPPED_ITEM_KEY_LEN {
        return Err(EnvelopeError::WrappedKeyLength);
    }
    let (nonce, ct_tag) = split_aead_blob(wrapped).map_err(|_| EnvelopeError::Truncated)?;
    let (ct, tag) = ct_tag.split_at(KEY_LEN);
    let mut key = SecretKey::zeroed();
    key.expose_secret_mut().copy_from_slice(ct);
    let tag = Tag::try_from(tag).map_err(|_| EnvelopeError::Truncated)?;
    cipher(wrapping_key)
        .decrypt_inout_detached(
            &XNonce::from(*nonce),
            ad,
            key.expose_secret_mut().as_mut_slice().into(),
            &tag,
        )
        .map_err(|_| EnvelopeError::DecryptFailed)?;
    Ok(key)
}

/// Seals one part: frames and pads `payload` (crypto.md §4.2), then encrypts it under `item_key` with
/// the part's AD. Draws one 24 B nonce. Returns `nonce ‖ ciphertext ‖ tag`, `padded_len + 40` bytes.
pub fn seal_part<R: SecureRng>(
    item_key: &ItemKey,
    part: Part,
    ctx: &ItemContext,
    payload: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, EnvelopeError> {
    ctx.check()?;
    seal_framed(item_key.expose_secret(), &part_ad(part, ctx), payload, rng)
}

/// Frames and pads `payload` (§4.2), then seals it under `key` with `ad`: `nonce ‖ AEAD(len u32 ‖
/// payload ‖ zero padding) ‖ tag`, one fresh nonce. Shared by item parts and the paste body (§23.3).
pub(crate) fn seal_framed<R: SecureRng>(
    key: &[u8; KEY_LEN],
    ad: &[u8],
    payload: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, EnvelopeError> {
    let total = padded_len(payload.len())?;
    let nonce: [u8; NONCE_LEN] = rng.array()?;

    // Frame straight into the output buffer and encrypt in place: the only plaintext copy is the one
    // that becomes ciphertext. Pre-sized, so it never reallocates; wiped if anything fails.
    let mut out = Zeroizing::new(Vec::with_capacity(NONCE_LEN + total + AEAD_TAG_LEN));
    out.extend_from_slice(&nonce);
    // `padded_len` bounds payload.len() below u32::MAX.
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(NONCE_LEN + total, 0);
    let tag = cipher(key)
        .encrypt_inout_detached(&XNonce::from(nonce), ad, (&mut out[NONCE_LEN..]).into())
        .map_err(|_| EnvelopeError::PayloadTooLarge)?;
    out.extend_from_slice(&tag);
    // Now ciphertext only: move it out of the wiping wrapper without copying.
    Ok(core::mem::take(&mut *out))
}

/// Opens one part and returns its payload (the framing and padding stripped and checked).
///
/// Checks, in order: blob length, AEAD under the part's AD ([`EnvelopeError::DecryptFailed`]), the
/// `len` prefix ([`EnvelopeError::BadFrameLength`]), then that the plaintext is exactly
/// [`padded_len`]`(len)` bytes and every padding byte is zero ([`EnvelopeError::BadPadding`]).
pub fn open_part(
    item_key: &ItemKey,
    part: Part,
    ctx: &ItemContext,
    blob: &[u8],
) -> Result<SecretBytes, EnvelopeError> {
    ctx.check()?;
    open_framed(item_key.expose_secret(), &part_ad(part, ctx), blob)
}

/// Opens a blob sealed by [`seal_framed`] with `ad` and checks its framing and padding (§4.2), in the
/// order of [`open_part`].
pub(crate) fn open_framed(
    key: &[u8; KEY_LEN],
    ad: &[u8],
    blob: &[u8],
) -> Result<SecretBytes, EnvelopeError> {
    let (nonce, ct_tag) = split_aead_blob(blob).map_err(|_| EnvelopeError::Truncated)?;
    let (ct, tag) = ct_tag.split_at(ct_tag.len() - AEAD_TAG_LEN);
    let tag = Tag::try_from(tag).map_err(|_| EnvelopeError::Truncated)?;

    let mut buf = Zeroizing::new(ct.to_vec());
    cipher(key)
        .decrypt_inout_detached(&XNonce::from(*nonce), ad, buf.as_mut_slice().into(), &tag)
        .map_err(|_| EnvelopeError::DecryptFailed)?;
    let payload = unframe(&buf)?;
    Ok(SecretBytes::from_slice(payload))
}

/// Checks the framing of a decrypted part plaintext and returns the payload slice (crypto.md §4.2).
fn unframe(plain: &[u8]) -> Result<&[u8], EnvelopeError> {
    let total = plain.len();
    let Some((len_bytes, rest)) = plain.split_first_chunk::<LEN_PREFIX>() else {
        return Err(EnvelopeError::BadFrameLength);
    };
    let len = u32::from_be_bytes(*len_bytes) as usize;
    // The spec's check: len ≤ total − 4.
    if len > rest.len() {
        return Err(EnvelopeError::BadFrameLength);
    }
    // Stricter than "multiple of 256, all padding zero": the size must be the one `seal_part` produces,
    // so every payload has exactly one valid plaintext.
    if !matches!(padded_len(len), Ok(t) if t == total) {
        return Err(EnvelopeError::BadPadding);
    }
    let (payload, padding) = rest.split_at(len);
    // Not secret-dependent in a way that matters: the padding is public length information.
    if padding.iter().any(|&b| b != 0) {
        return Err(EnvelopeError::BadPadding);
    }
    Ok(payload)
}

/// Seals a whole item record: `wrapped_item_key`, then `overview`, then `details` (the field order of
/// crypto.md §4.1). Draws three 24 B nonces in that order. The `item_key` is the caller's: a fresh one
/// from [`generate_item_key`] for a new item, the existing one for an edit (it's reused across
/// revisions).
pub fn seal_item<R: SecureRng>(
    vault_key: &VaultKey,
    ctx: &ItemContext,
    item_key: &ItemKey,
    overview: &[u8],
    details: &[u8],
    rng: &mut R,
) -> Result<SealedItem, EnvelopeError> {
    ctx.check()?;
    // Size checks before any draw, so a failing call draws nothing.
    padded_len(overview.len())?;
    padded_len(details.len())?;
    let wrapped_item_key = wrap_item_key(vault_key, ctx, item_key, rng)?;
    let overview = seal_part(item_key, Part::Overview, ctx, overview, rng)?;
    let details = seal_part(item_key, Part::Details, ctx, details, rng)?;
    Ok(SealedItem {
        wrapped_item_key,
        overview,
        details,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{FixedRng, OsRng};

    fn ctx() -> ItemContext {
        ItemContext {
            vault_id: VaultId::from_bytes([0x11; 16]),
            item_id: ItemId::from_bytes([0x22; 16]),
            item_type: 1,
            revision: 1,
            vault_key_epoch: 1,
        }
    }

    #[test]
    fn sealed_item_record_is_what_the_manifest_hashes() {
        let vk = VaultKey::from_secret(SecretKey::from_array([5; 32]));
        let c = ItemContext {
            vault_key_epoch: 3,
            revision: 4,
            ..ctx()
        };
        let ik = generate_item_key(&mut OsRng).unwrap();
        let sealed = seal_item(&vk, &c, &ik, b"ov", b"det", &mut OsRng).unwrap();
        let r = sealed.record(&c);
        assert_eq!(
            (
                r.vault_id,
                r.item_id,
                r.item_type,
                r.revision,
                r.vault_key_epoch
            ),
            (c.vault_id, c.item_id, c.item_type, 4, 3)
        );
        assert_eq!(r.wrapped_item_key, &sealed.wrapped_item_key);
        assert_eq!(
            (r.overview, r.details),
            (&sealed.overview[..], &sealed.details[..])
        );
        let h = crate::manifest::record_hash(&r).unwrap();
        let other = crate::manifest::record_hash(&sealed.record(&ItemContext { revision: 5, ..c }))
            .unwrap();
        assert_ne!(h, other);
    }

    #[test]
    fn padded_len_buckets() {
        assert_eq!(padded_len(0), Ok(256));
        assert_eq!(padded_len(252), Ok(256));
        assert_eq!(padded_len(253), Ok(512));
        assert_eq!(padded_len(508), Ok(512));
        assert_eq!(padded_len(509), Ok(768));
        assert_eq!(padded_len(MAX_PAYLOAD_LEN), Ok(0xFFFF_FF00));
        assert_eq!(
            padded_len(MAX_PAYLOAD_LEN + 1),
            Err(EnvelopeError::PayloadTooLarge)
        );
    }

    #[test]
    fn ad_layouts() {
        let c = ctx();
        let ad = item_key_ad(&c.vault_id, &c.item_id, 7);
        assert_eq!(ad.len(), 19 + 32 + 4);
        assert!(ad.starts_with(b"pvault/v1/item-key\0"));
        assert_eq!(&ad[ad.len() - 4..], &[0, 0, 0, 7]);
        let o = part_ad(Part::Overview, &c);
        let d = part_ad(Part::Details, &c);
        assert_eq!(o.len(), 24 + 1 + 32 + 2 + 8);
        assert_eq!(d.len(), 23 + 1 + 32 + 2 + 8);
        assert!(o.starts_with(b"pvault/v1/item/overview\0\x01"));
        assert!(d.starts_with(b"pvault/v1/item/details\0\x01"));
    }

    #[test]
    fn roundtrip_and_sizes() {
        let vk = VaultKey::from_secret(SecretKey::from_array([5; 32]));
        let c = ctx();
        let ik = generate_item_key(&mut OsRng).unwrap();
        for n in [0usize, 1, 252, 253, 1000] {
            let payload = vec![0xab; n];
            let s = seal_item(&vk, &c, &ik, &payload, b"secret", &mut OsRng).unwrap();
            assert_eq!(s.overview.len(), padded_len(n).unwrap() + 40);
            let k = unwrap_item_key(&vk, &c, &s.wrapped_item_key).unwrap();
            assert!(k == ik);
            let p = open_part(&k, Part::Overview, &c, &s.overview).unwrap();
            assert_eq!(p.expose_secret(), payload.as_slice());
            let p = open_part(&k, Part::Details, &c, &s.details).unwrap();
            assert_eq!(p.expose_secret(), b"secret");
        }
    }

    #[test]
    fn bindings() {
        let vk = VaultKey::from_secret(SecretKey::from_array([5; 32]));
        let c = ctx();
        let ik = ItemKey::from_secret(SecretKey::from_array([6; 32]));
        let s = seal_item(&vk, &c, &ik, b"o", b"d", &mut OsRng).unwrap();
        let fail = |r: Result<SecretBytes, EnvelopeError>| {
            assert_eq!(r.unwrap_err(), EnvelopeError::DecryptFailed)
        };
        fail(open_part(&ik, Part::Details, &c, &s.overview));
        for other in [
            ItemContext { revision: 2, ..c },
            ItemContext { item_type: 2, ..c },
            ItemContext {
                item_id: ItemId::from_bytes([0x23; 16]),
                ..c
            },
            ItemContext {
                vault_id: VaultId::from_bytes([0x12; 16]),
                ..c
            },
        ] {
            fail(open_part(&ik, Part::Overview, &other, &s.overview));
        }
        // The epoch binds the wrap, not the parts.
        let e1 = ItemContext {
            vault_key_epoch: 2,
            ..c
        };
        assert!(open_part(&ik, Part::Overview, &e1, &s.overview).is_ok());
        assert_eq!(
            unwrap_item_key(&vk, &e1, &s.wrapped_item_key).unwrap_err(),
            EnvelopeError::DecryptFailed
        );
        assert_eq!(
            unwrap_item_key(&vk, &c, &s.wrapped_item_key[..71]).unwrap_err(),
            EnvelopeError::WrappedKeyLength
        );
        assert_eq!(
            open_part(&ik, Part::Overview, &c, &s.overview[..39]).unwrap_err(),
            EnvelopeError::Truncated
        );
    }

    #[test]
    fn revision_zero_is_refused_before_drawing() {
        let c = ItemContext {
            revision: 0,
            ..ctx()
        };
        let ik = ItemKey::from_secret(SecretKey::from_array([6; 32]));
        let mut rng = FixedRng::strict(Vec::<Vec<u8>>::new());
        assert_eq!(
            seal_part(&ik, Part::Overview, &c, b"", &mut rng).unwrap_err(),
            EnvelopeError::InvalidRevision
        );
        assert_eq!(
            open_part(&ik, Part::Overview, &c, &[0; 296]).unwrap_err(),
            EnvelopeError::InvalidRevision
        );
    }

    #[test]
    fn vault_key_epoch_zero_is_refused_before_drawing() {
        // crypto.md §3.3: vault_key_epoch starts at 1; writers must not use 0.
        let c = ItemContext {
            vault_key_epoch: 0,
            ..ctx()
        };
        let vk = VaultKey::from_secret(SecretKey::from_array([5; 32]));
        let ik = ItemKey::from_secret(SecretKey::from_array([6; 32]));
        let mut rng = FixedRng::strict(Vec::<Vec<u8>>::new());
        let e = EnvelopeError::InvalidVaultKeyEpoch;
        assert_eq!(wrap_item_key(&vk, &c, &ik, &mut rng).unwrap_err(), e);
        assert_eq!(unwrap_item_key(&vk, &c, &[0; 72]).unwrap_err(), e);
        assert_eq!(
            seal_part(&ik, Part::Overview, &c, b"", &mut rng).unwrap_err(),
            e
        );
        assert_eq!(
            open_part(&ik, Part::Overview, &c, &[0; 296]).unwrap_err(),
            e
        );
        assert_eq!(seal_item(&vk, &c, &ik, b"", b"", &mut rng).unwrap_err(), e);
    }

    #[test]
    fn unframe_rules() {
        let mut p = vec![0u8; 256];
        p[3] = 3;
        p[4..7].copy_from_slice(b"abc");
        assert_eq!(unframe(&p), Ok(&b"abc"[..]));
        // len = total − 4 is allowed.
        let mut full = vec![0x61u8; 256];
        full[..4].copy_from_slice(&252u32.to_be_bytes());
        assert_eq!(unframe(&full).unwrap().len(), 252);
        // len > total − 4.
        full[..4].copy_from_slice(&253u32.to_be_bytes());
        assert_eq!(unframe(&full), Err(EnvelopeError::BadFrameLength));
        // A nonzero padding byte.
        let mut bad = p.clone();
        bad[255] = 1;
        assert_eq!(unframe(&bad), Err(EnvelopeError::BadPadding));
        // Not the minimal size, not a multiple of 256, too short.
        let mut long = p.clone();
        long.resize(512, 0);
        assert_eq!(unframe(&long), Err(EnvelopeError::BadPadding));
        assert_eq!(unframe(&p[..255]), Err(EnvelopeError::BadPadding));
        assert_eq!(unframe(&p[..3]), Err(EnvelopeError::BadFrameLength));
        assert_eq!(unframe(&[]), Err(EnvelopeError::BadFrameLength));
    }

    #[test]
    fn debug_is_redacted() {
        let ik = ItemKey::from_secret(SecretKey::from_array([0x41; 32]));
        assert_eq!(format!("{ik:?}"), "ItemKey([REDACTED])");
    }
}
