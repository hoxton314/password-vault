//! The paste record and header (crypto.md §23.3, api.md §18.2).
//!
//! ```text
//! record           = fmt (0x01) ‖ wrapped_paste_key (72) ‖ body
//! PasteKey wrap AD = "pvault/v1/paste-key"\0 ‖ account_id ‖ paste_id ‖ paste_root_epoch u32
//! body AD          = "pvault/v1/paste/body"\0 ‖ fmt u8 ‖ account_id ‖ paste_id ‖ sender_device_id
//!                    ‖ client_created_at u64 ‖ flags u8 ‖ target_device_id (16 B, zeros = none)
//! flags            = bit 0: one-time; bits 1–7 zero (refused otherwise)
//! ```
//!
//! The AD values travel in the [`PasteHeader`]; a reader rebuilds the AD from the header
//! ([`PasteAd::from_header`]), so a server that changes the sender, the time, the one-time flag or the
//! target makes decryption fail. `expires_at` and `pinned` are deliberately not bound (§23.3).

use serde::{Deserialize, Serialize};

use super::body::{PasteBody, PasteContent, decode_paste_body, encode_paste_body};
use super::root::PasteRootKey;
use super::{
    MAX_BODY_PAYLOAD, MAX_RECORD_LEN, MIN_RECORD_LEN, PASTE_FMT, PasteError, WRAPPED_PASTE_KEY_LEN,
};
use crate::encoding::{AccountId, DeviceId, Encoder, tags};
use crate::envelope::{open_framed, seal_framed, unwrap_key_with_ad, wrap_key_with_ad};
use crate::rng::SecureRng;
use crate::secret::SecretBytes;

crate::encoding::define_id!(
    /// A paste id: client-generated UUIDv4, 16 bytes (data-model §18.2).
    PasteId
);

crate::secret::secret_key_newtype!(
    /// The per-paste key (32 random bytes, never reused, §23.3); wrapped under the [`PasteRootKey`].
    pub struct PasteKey(32);
);

/// Flag bit 0: one-time ("burn after read").
pub const FLAG_ONE_TIME: u8 = 0x01;

/// The paste header on the wire (api.md §18.2). Times are ms since the Unix epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteHeader {
    /// The paste.
    pub paste_id: PasteId,
    /// The creating session's device (bound in the body AD).
    pub sender_device_id: DeviceId,
    /// "Send to &lt;device&gt;"; `None` = every device (bound in the body AD).
    #[serde(default)]
    pub target_device_id: Option<DeviceId>,
    /// The root epoch the paste key is wrapped under.
    pub paste_root_epoch: u32,
    /// The sender's clock at creation (bound in the body AD).
    pub client_created_at: u64,
    /// Server time at completion; `None` while uploading.
    #[serde(default)]
    pub created_at: Option<u64>,
    /// `None` = never expires (D72 P8). Not bound: mutable server metadata.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// One-time (bound in the body AD as flag bit 0).
    pub burn: bool,
    /// Pinned. Not bound: mutable server metadata.
    pub pinned: bool,
    /// Record length in bytes.
    pub record_size: u64,
    /// Blob length in bytes; `None` = no file.
    #[serde(default)]
    pub blob_size: Option<u64>,
    /// Set in take answers: the one-time paste is already taken.
    #[serde(default)]
    pub taken: bool,
}

/// Everything the two ADs of a record bind (§23.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasteAd {
    /// The account.
    pub account_id: AccountId,
    /// The paste.
    pub paste_id: PasteId,
    /// The root epoch (key wrap AD).
    pub paste_root_epoch: u32,
    /// The sender device.
    pub sender_device_id: DeviceId,
    /// The sender's clock at creation.
    pub client_created_at: u64,
    /// Bit 0 = one-time; any other bit is refused.
    pub flags: u8,
    /// The target device, `None` = all.
    pub target_device_id: Option<DeviceId>,
}

impl PasteAd {
    /// The AD a reader rebuilds from a served header.
    pub fn from_header(account_id: AccountId, h: &PasteHeader) -> Self {
        Self {
            account_id,
            paste_id: h.paste_id,
            paste_root_epoch: h.paste_root_epoch,
            sender_device_id: h.sender_device_id,
            client_created_at: h.client_created_at,
            flags: if h.burn { FLAG_ONE_TIME } else { 0 },
            target_device_id: h.target_device_id,
        }
    }

    fn check(&self) -> Result<(), PasteError> {
        if self.flags & !FLAG_ONE_TIME != 0 {
            return Err(PasteError::BadFlags);
        }
        if self.paste_root_epoch == 0 {
            return Err(PasteError::InvalidEpoch);
        }
        Ok(())
    }

    /// Whether the one-time flag is set.
    pub fn one_time(&self) -> bool {
        self.flags & FLAG_ONE_TIME != 0
    }

    /// `PasteKey` wrap AD.
    pub fn key_wrap_ad(&self) -> Vec<u8> {
        let mut e = Encoder::with_capacity(tags::PASTE_KEY.len() + 36);
        e.tag(tags::PASTE_KEY)
            .id(&self.account_id)
            .id(&self.paste_id)
            .u32(self.paste_root_epoch);
        e.finish()
            .unwrap_or_else(|_| unreachable!("fixed-width fields only"))
    }

    /// Body AD.
    pub fn body_ad(&self) -> Vec<u8> {
        let target = self.target_device_id.map_or([0u8; 16], |d| *d.as_bytes());
        let mut e = Encoder::with_capacity(tags::PASTE_BODY.len() + 1 + 48 + 8 + 1 + 16);
        e.tag(tags::PASTE_BODY)
            .u8(PASTE_FMT)
            .id(&self.account_id)
            .id(&self.paste_id)
            .id(&self.sender_device_id)
            .u64(self.client_created_at)
            .u8(self.flags)
            .fixed(&target);
        e.finish()
            .unwrap_or_else(|_| unreachable!("fixed-width fields only"))
    }
}

/// Seals a record around an encoded body `payload`: draws the `PasteKey` (32 B), the wrap nonce
/// (24 B) and the body nonce (24 B), in that order.
pub fn seal_paste_record<R: SecureRng>(
    root: &PasteRootKey,
    ad: &PasteAd,
    payload: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, PasteError> {
    ad.check()?;
    if payload.len() > MAX_BODY_PAYLOAD {
        return Err(PasteError::BodyTooLarge);
    }
    let key = PasteKey::random(rng)?;
    let wrapped = wrap_key_with_ad(
        root.expose_secret(),
        &ad.key_wrap_ad(),
        key.expose_secret(),
        rng,
    )?;
    let body = seal_framed(key.expose_secret(), &ad.body_ad(), payload, rng)?;
    let mut out = Vec::with_capacity(1 + WRAPPED_PASTE_KEY_LEN + body.len());
    out.push(PASTE_FMT);
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a record and returns the body payload (framing and padding checked, §4.2): flags and epoch,
/// length, format byte, key unwrap, body under the rebuilt AD, then the payload limit.
pub fn open_paste_record(
    root: &PasteRootKey,
    ad: &PasteAd,
    record: &[u8],
) -> Result<SecretBytes, PasteError> {
    ad.check()?;
    if record.len() < MIN_RECORD_LEN || record.len() > MAX_RECORD_LEN {
        return Err(PasteError::RecordMalformed);
    }
    if record[0] != PASTE_FMT {
        return Err(PasteError::UnsupportedFormat(record[0]));
    }
    let (wrapped, body) = record[1..].split_at(WRAPPED_PASTE_KEY_LEN);
    let key = PasteKey::from_secret(unwrap_key_with_ad(
        root.expose_secret(),
        &ad.key_wrap_ad(),
        wrapped,
    )?);
    let payload = open_framed(key.expose_secret(), &ad.body_ad(), body)?;
    if payload.len() > MAX_BODY_PAYLOAD {
        return Err(PasteError::BodyTooLarge);
    }
    Ok(payload)
}

/// Encodes and seals a body ([`encode_paste_body`] + [`seal_paste_record`]).
pub fn seal_paste<R: SecureRng>(
    root: &PasteRootKey,
    ad: &PasteAd,
    body: &PasteBody,
    rng: &mut R,
) -> Result<Vec<u8>, PasteError> {
    let payload = encode_paste_body(body)?;
    seal_paste_record(root, ad, payload.expose_secret(), rng)
}

/// Opens and decodes a record with the §23.5 check 3 rules: the record opens under the rebuilt AD, the
/// body follows data-model §18.1, and a `kind = "file"` body comes with a blob (`has_blob`, from the
/// header's `blob_size`).
pub fn open_paste(
    root: &PasteRootKey,
    ad: &PasteAd,
    record: &[u8],
    has_blob: bool,
) -> Result<PasteBody, PasteError> {
    let payload = open_paste_record(root, ad, record)?;
    let body = decode_paste_body(payload.expose_secret())?;
    if matches!(body.content, PasteContent::File(_)) && !has_blob {
        return Err(PasteError::FileWithoutBlob);
    }
    Ok(body)
}
