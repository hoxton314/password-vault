//! Rename records (audit run 1, C3; persisted across locks by orchestrator decision 2026-11-23).
//!
//! When a connection that isn't the owner (or the paired browser extension, which D65 trusts for
//! fills but not as the owner: a copied pairing key is its accepted risk) renames an item, the
//! title it had before is recorded, and every approval prompt names the item by that title with a
//! warning (`Vault::prompt_title`). The record stays until the **owner** changes that item's title
//! or acknowledges the warning in the desktop app ([`pvault_native::ipc::Request::AcknowledgeRename`]);
//! a lock doesn't end it, or a requester could rename and wait for the next lock. Records of items
//! that no longer exist are dropped.
//!
//! # The file
//!
//! `~/.local/share/pvault/rename-records.bin`, device-local, never synced:
//!
//! ```text
//! "PVRN" ‖ 0x01 ‖ nonce (24) ‖ XChaCha20-Poly1305(key, nonce, JSON, AD = "PVRN" ‖ 0x01)
//! key = HKDF-SHA-256(salt = "pvault/v1/rename-records", IKM = KEK, info = account_id ‖ device_id)
//! ```
//!
//! The same construction as the D63 keyring-apps file (`keyring_keep.rs`). Item titles are vault
//! data, so the file is encrypted, not only tagged. A file that doesn't open (edited, damaged, or
//! sealed under an older `KEK`) counts as empty and is logged. An MP change on this device seals it
//! again under the new `KEK`. Residual: same-uid code can delete the file (or put back an older
//! copy), which drops warnings; it can't add or forge one.

use std::collections::BTreeMap;

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use pvault_core::encoding::ItemId;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The file in the data dir.
pub(crate) const FILE: &str = "rename-records.bin";
const MAGIC: &[u8; 4] = b"PVRN";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const KDF_SALT: &[u8] = b"pvault/v1/rename-records";
/// Records kept at most (a requester renaming thousands of items gains nothing by it).
const MAX_RECORDS: usize = 10_000;

/// Who renamed an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum By {
    /// A daemon connection that isn't the owner (or the trusted panel).
    AnotherApp,
    /// The paired browser extension (D65).
    BrowserExtension,
}

impl By {
    /// For prompts and the desktop notice.
    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::AnotherApp => "another app",
            Self::BrowserExtension => "the browser extension",
        }
    }
}

/// One record: the title before the first such rename, and who made it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Note {
    pub before: String,
    pub by: By,
}

/// The records by item id.
pub(crate) type Notes = BTreeMap<ItemId, Note>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    v: u32,
    /// Item id (base64url) → record.
    items: BTreeMap<String, Note>,
}

/// The key the file is sealed with. Wiped on drop.
pub(crate) struct FileKey(Zeroizing<[u8; 32]>);

impl FileKey {
    /// `HKDF-SHA-256(salt, IKM = kek, info = account_id ‖ device_id)`.
    pub(crate) fn derive(kek: &[u8; 32], info: &[u8]) -> Self {
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(KDF_SALT), kek)
            .expand(info, &mut out[..])
            .unwrap_or_else(|_| unreachable!("32 B is a valid HKDF-SHA-256 output"));
        Self(out)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(&self.0[..])
            .unwrap_or_else(|_| unreachable!("XChaCha20-Poly1305 takes a 32 B key"))
    }
}

fn ad() -> Vec<u8> {
    let mut ad = MAGIC.to_vec();
    ad.push(VERSION);
    ad
}

/// The sealed file for `notes` (`None`: no randomness or not encodable; logged by the caller).
pub(crate) fn seal(key: &FileKey, notes: &Notes) -> Option<Vec<u8>> {
    let c = Contents {
        v: 1,
        items: notes
            .iter()
            .take(MAX_RECORDS)
            .map(|(id, n)| (id.to_b64url(), n.clone()))
            .collect(),
    };
    let plain = Zeroizing::new(serde_json::to_vec(&c).ok()?);
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).ok()?;
    let ad = ad();
    let mut out = ad.clone();
    out.extend_from_slice(&nonce);
    let start = out.len();
    out.extend_from_slice(&plain);
    let tag = key
        .cipher()
        .encrypt_inout_detached(&XNonce::from(nonce), &ad, (&mut out[start..]).into())
        .ok()?;
    out.extend_from_slice(&tag);
    Some(out)
}

/// The records in `bytes` (`None`: not this format, edited, damaged or another key).
pub(crate) fn open(key: &FileKey, bytes: &[u8]) -> Option<Notes> {
    let head = MAGIC.len() + 1;
    if bytes.len() < head + NONCE_LEN + TAG_LEN || bytes[..head] != ad()[..] {
        return None;
    }
    let nonce = XNonce::try_from(&bytes[head..head + NONCE_LEN]).ok()?;
    let (ct, tag) = bytes[head + NONCE_LEN..].split_at(bytes.len() - head - NONCE_LEN - TAG_LEN);
    let tag = Tag::try_from(tag).ok()?;
    let mut plain = Zeroizing::new(ct.to_vec());
    key.cipher()
        .decrypt_inout_detached(&nonce, &bytes[..head], (&mut plain[..]).into(), &tag)
        .ok()?;
    let c: Contents = serde_json::from_slice(&plain).ok()?;
    if c.v != 1 {
        return None;
    }
    Some(
        c.items
            .into_iter()
            .filter_map(|(id, n)| Some((ItemId::from_b64url(&id).ok()?, n)))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_refusals() {
        let key = FileKey::derive(&[7; 32], b"account-device");
        let mut notes = Notes::new();
        notes.insert(
            ItemId::from_bytes([1; 16]),
            Note {
                before: "Dummy bank".into(),
                by: By::AnotherApp,
            },
        );
        let sealed = seal(&key, &notes).unwrap();
        assert!(!sealed.windows(10).any(|w| w == b"Dummy bank"), "encrypted");
        assert_eq!(open(&key, &sealed), Some(notes));
        // Another KEK, another account/device, or an edited byte: doesn't open.
        assert!(open(&FileKey::derive(&[8; 32], b"account-device"), &sealed).is_none());
        assert!(open(&FileKey::derive(&[7; 32], b"other"), &sealed).is_none());
        let mut edited = sealed.clone();
        let n = edited.len() - 20;
        edited[n] ^= 1;
        assert!(open(&key, &edited).is_none());
        assert!(open(&key, b"PVRN").is_none());
    }
}
