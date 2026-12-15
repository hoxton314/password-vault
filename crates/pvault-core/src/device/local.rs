//! The device-local `KEK` blob (crypto.md §8.3, D6), the boot marker (api.md §4.6) and the no-TPM
//! Linux device-key blob (crypto.md §8.1).
//!
//! ```text
//! local_blob = XChaCha20-Poly1305(LocalWrapKey, nonce, plaintext = KEK,
//!    AD = "pvault/v1/local-unlock"\0 ‖ account_id ‖ device_id ‖ user_key_epoch u32
//!         ‖ SHA-256(KdfParams) ‖ boot_id (16) ‖ not_after_ms u64)
//! stored  = local_blob ‖ platform_wrap(LocalWrapKey) ‖ boot_id ‖ not_after_ms
//!
//! device.key = XChaCha20-Poly1305(KEK, nonce, seed, AD = "pvault/v1/device-key"\0 ‖ account_id ‖ device_id)
//! ```
//!
//! The core seals `KEK` itself; the platform only wraps the 32 B `LocalWrapKey` with its
//! `DeviceUnlockKey` (Secure Enclave, Keystore, TPM). `local_blob` has a fixed length (72 B), and the
//! trailer `boot_id ‖ not_after_ms` is 24 B, so `platform_wrap` is everything in between.

use super::DeviceError;
use super::aead::{SEALED_32_LEN, open_32, seal_32};
use crate::encoding::{AccountId, DeviceId, Encoder, EncodingError, HASH_LEN, tags};
use crate::kdf::{KdfParams, Kek};
use crate::rng::SecureRng;
use crate::sig::Ed25519Seed;

/// Length of a boot id (crypto.md §8.3: iOS `kern.bootsessionuuid`, Linux
/// `/proc/sys/kernel/random/boot_id` as 16 raw bytes, Android `BOOT_COUNT` as a zero-padded u32).
pub const BOOT_ID_LEN: usize = 16;
/// The `boot_id` of a **persistent** local blob (D64: "Require the master password after a
/// restart" turned off on this device): bound in the AD in place of a real boot id, so a persistent
/// blob and a boot-bound one can't stand in for each other. Its 7th byte (`:`, version nibble 3)
/// can never appear in a kernel `boot_id` (a random v4 UUID).
pub const PERSISTENT_BOOT_ID: [u8; BOOT_ID_LEN] = *b"pvault:persist:1";

/// Length of the boot marker sent to the server (api.md §4.6).
pub const BOOT_MARKER_LEN: usize = 16;
/// Length of `local_blob`: nonce (24) + sealed `KEK` (32) + tag (16).
pub const LOCAL_BLOB_LEN: usize = SEALED_32_LEN;
/// Length of the no-TPM device-key blob: nonce (24) + sealed seed (32) + tag (16).
pub const DEVICE_KEY_BLOB_LEN: usize = SEALED_32_LEN;
/// Length of the `boot_id ‖ not_after_ms` trailer of `stored`.
const TRAILER_LEN: usize = BOOT_ID_LEN + 8;

crate::secret::secret_key_newtype!(
    /// `LocalWrapKey` (crypto.md §8.3): random per `MP` entry, seals `KEK` locally, itself wrapped by
    /// the platform's `DeviceUnlockKey`. Zeroized on drop.
    pub struct LocalWrapKey(32);
);

/// What the local blob is bound to besides its own `boot_id` and `not_after_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalUnlockContext {
    /// The account.
    pub account_id: AccountId,
    /// This device.
    pub device_id: DeviceId,
    /// The user-key epoch the `KEK` unlocked (crypto.md §5.4).
    pub user_key_epoch: u32,
    /// The `KdfParams` record the `KEK` was derived with; the AD carries the SHA-256 of its canonical
    /// 29 B encoding (crypto.md §2.2).
    pub kdf_params: KdfParams,
}

/// The AD of `local_blob` (crypto.md §8.3).
pub fn local_unlock_ad(
    ctx: &LocalUnlockContext,
    boot_id: &[u8; BOOT_ID_LEN],
    not_after_ms: u64,
) -> Vec<u8> {
    let mut kdf_hash = Encoder::sha256();
    kdf_hash.fixed(&ctx.kdf_params.to_bytes());
    let kdf_hash = kdf_hash
        .finish()
        .unwrap_or_else(|_| unreachable!("fixed() never fails"));
    let mut e = Encoder::with_capacity(tags::LOCAL_UNLOCK.len() + 16 + 16 + 4 + HASH_LEN + 16 + 8);
    e.tag(tags::LOCAL_UNLOCK)
        .id(&ctx.account_id)
        .id(&ctx.device_id)
        .u32(ctx.user_key_epoch)
        .fixed(&kdf_hash)
        .fixed(boot_id)
        .u64(not_after_ms);
    e.finish()
        .unwrap_or_else(|_| unreachable!("fixed-size fields only"))
}

/// Seals `KEK` for quick unlock. Draws, in order: a fresh `LocalWrapKey` (32 B), then the nonce
/// (24 B). Returns the key, for the platform to wrap with its `DeviceUnlockKey`, and `local_blob`.
/// Then call [`encode_stored_local_unlock`] with the platform's wrap. Run this at every `MP` entry
/// (crypto.md §8.3); `not_after_ms` is the local copy of the D22 limit (last `MP` login + 14 days by
/// default).
pub fn seal_local_unlock<R: SecureRng>(
    rng: &mut R,
    kek: &Kek,
    ctx: &LocalUnlockContext,
    boot_id: &[u8; BOOT_ID_LEN],
    not_after_ms: u64,
) -> Result<(LocalWrapKey, [u8; LOCAL_BLOB_LEN]), DeviceError> {
    let wrap_key = LocalWrapKey::random(rng)?;
    let nonce = rng.array()?;
    let ad = local_unlock_ad(ctx, boot_id, not_after_ms);
    let blob = seal_32(&wrap_key.0, &nonce, kek.as_secret(), &ad)?;
    Ok((wrap_key, blob))
}

/// `stored = local_blob ‖ platform_wrap(LocalWrapKey) ‖ boot_id ‖ not_after_ms` (crypto.md §8.3).
/// `platform_wrap` must not be empty.
pub fn encode_stored_local_unlock(
    local_blob: &[u8; LOCAL_BLOB_LEN],
    platform_wrap: &[u8],
    boot_id: &[u8; BOOT_ID_LEN],
    not_after_ms: u64,
) -> Result<Vec<u8>, DeviceError> {
    if platform_wrap.is_empty() {
        return Err(DeviceError::InvalidField("platform_wrap"));
    }
    let mut e = Encoder::with_capacity(LOCAL_BLOB_LEN + platform_wrap.len() + TRAILER_LEN);
    e.fixed(local_blob)
        .fixed(platform_wrap)
        .fixed(boot_id)
        .u64(not_after_ms);
    Ok(e.finish()?)
}

/// A parsed `stored` record that passed the policy checks (same boot, not expired). Borrowed from the
/// stored bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredLocalUnlock<'a> {
    local_blob: &'a [u8; LOCAL_BLOB_LEN],
    platform_wrap: &'a [u8],
    boot_id: [u8; BOOT_ID_LEN],
    not_after_ms: u64,
}

impl<'a> StoredLocalUnlock<'a> {
    /// Parses `stored` and applies the two policy checks of crypto.md §8.3 **before** anything is
    /// unwrapped: the blob's `boot_id` must equal `current_boot_id`
    /// ([`StaleBootId`](DeviceError::StaleBootId)) and `now_ms` must not be past `not_after_ms`
    /// ([`Expired`](DeviceError::Expired); valid up to and including `not_after_ms`). On either error
    /// the caller deletes the blob unread. These are policy, not crypto: a rooted device controls both
    /// inputs; the server's 14-day check is the real one.
    pub fn parse(
        stored: &'a [u8],
        current_boot_id: &[u8; BOOT_ID_LEN],
        now_ms: u64,
    ) -> Result<Self, DeviceError> {
        if stored.len() <= LOCAL_BLOB_LEN + TRAILER_LEN {
            return Err(DeviceError::Malformed(EncodingError::Truncated {
                needed: LOCAL_BLOB_LEN + TRAILER_LEN + 1 - stored.len(),
            }));
        }
        let (local_blob, rest) = stored.split_at(LOCAL_BLOB_LEN);
        let (platform_wrap, trailer) = rest.split_at(rest.len() - TRAILER_LEN);
        let local_blob: &[u8; LOCAL_BLOB_LEN] = local_blob
            .try_into()
            .unwrap_or_else(|_| unreachable!("split at LOCAL_BLOB_LEN"));
        let mut boot_id = [0u8; BOOT_ID_LEN];
        boot_id.copy_from_slice(&trailer[..BOOT_ID_LEN]);
        let mut not_after = [0u8; 8];
        not_after.copy_from_slice(&trailer[BOOT_ID_LEN..]);
        let not_after_ms = u64::from_be_bytes(not_after);

        if boot_id != *current_boot_id {
            return Err(DeviceError::StaleBootId);
        }
        if now_ms > not_after_ms {
            return Err(DeviceError::Expired);
        }
        Ok(Self {
            local_blob,
            platform_wrap,
            boot_id,
            not_after_ms,
        })
    }

    /// The platform's wrap of `LocalWrapKey`, to unwrap with `DeviceUnlockKey`.
    pub fn platform_wrap(&self) -> &'a [u8] {
        self.platform_wrap
    }

    /// The `boot_id` the blob is bound to.
    pub fn boot_id(&self) -> &[u8; BOOT_ID_LEN] {
        &self.boot_id
    }

    /// The `not_after_ms` the blob is bound to.
    pub fn not_after_ms(&self) -> u64 {
        self.not_after_ms
    }

    /// Opens `local_blob` with the unwrapped `LocalWrapKey` and returns `KEK`. The AD is rebuilt from
    /// `ctx` and the trailer's `boot_id` / `not_after_ms`, so a trailer edited to dodge the policy
    /// checks fails here ([`DecryptFailed`](DeviceError::DecryptFailed)), as does any other context
    /// (account, device, epoch, `KdfParams`).
    pub fn open(
        &self,
        local_wrap_key: &LocalWrapKey,
        ctx: &LocalUnlockContext,
    ) -> Result<Kek, DeviceError> {
        let ad = local_unlock_ad(ctx, &self.boot_id, self.not_after_ms);
        open_32(&local_wrap_key.0, self.local_blob, &ad).map(Kek::from_secret)
    }
}

/// `boot_marker` (api.md §4.6): the first 16 bytes of `SHA-256(boot_id ‖ device_id)`. Sent beside the
/// signature, not signed (crypto.md §8.1).
pub fn boot_marker(boot_id: &[u8; BOOT_ID_LEN], device_id: &DeviceId) -> [u8; BOOT_MARKER_LEN] {
    let mut e = Encoder::sha256();
    e.fixed(boot_id).id(device_id);
    let digest = e
        .finish()
        .unwrap_or_else(|_| unreachable!("fixed-size fields only"));
    let mut out = [0u8; BOOT_MARKER_LEN];
    out.copy_from_slice(&digest[..BOOT_MARKER_LEN]);
    out
}

// ---------------------------------------------------------------------------------------------------

/// The AD of the no-TPM device-key blob (crypto.md §8.1).
pub fn device_key_ad(account_id: &AccountId, device_id: &DeviceId) -> Vec<u8> {
    let mut e = Encoder::with_capacity(tags::DEVICE_KEY.len() + 32);
    e.tag(tags::DEVICE_KEY).id(account_id).id(device_id);
    e.finish()
        .unwrap_or_else(|_| unreachable!("fixed-size fields only"))
}

/// Wraps an Ed25519 `DeviceSignKP` seed with `KEK` for `~/.local/share/pvault/device.key` (Linux
/// without a TPM, crypto.md §8.1). Draws the nonce (24 B). `KEK` here is the account's `KEK`
/// (crypto.md §2.4), so after an `MP` change the blob stops opening and the device enrols again.
pub fn wrap_device_key<R: SecureRng>(
    rng: &mut R,
    kek: &Kek,
    seed: &Ed25519Seed,
    account_id: &AccountId,
    device_id: &DeviceId,
) -> Result<[u8; DEVICE_KEY_BLOB_LEN], DeviceError> {
    let nonce = rng.array()?;
    let ad = device_key_ad(account_id, device_id);
    seal_32(kek.as_secret(), &nonce, seed.as_secret(), &ad)
}

/// Opens a blob made by [`wrap_device_key`].
pub fn unwrap_device_key(
    kek: &Kek,
    blob: &[u8],
    account_id: &AccountId,
    device_id: &DeviceId,
) -> Result<Ed25519Seed, DeviceError> {
    let ad = device_key_ad(account_id, device_id);
    open_32(kek.as_secret(), blob, &ad).map(Ed25519Seed::from_secret)
}
