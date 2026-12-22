//! `KEK`-tagged data files (D94, IP-9 review H1/M3): local state the daemon must not take from
//! same-uid code.
//!
//! A tagged file is one line `pvault-tag v1 <64 hex>` followed by the body. The tag is
//!
//! ```text
//! key = HKDF-SHA-256(salt = "pvault/v1/linux-local-tags", IKM = KEK, info = account_id ‖ device_id)
//! tag = HMAC-SHA-256(key, file name ‖ 0x00 ‖ body)
//! ```
//!
//! The `KEK` is only in RAM while the vault is unlocked, so a process of the same user can read,
//! delete or replay these files, but can't write one the daemon accepts. A file whose tag doesn't
//! verify (edited, planted, from before D94, or tagged under an older `KEK` after a master-password
//! change on another device) is **refused**: the caller treats it as absent and logs only the
//! file name and a reason code. A master-password change on this device tags the files again under
//! the new `KEK` ([`Store::retag`]).
//!
//! Why not a `DeviceSignKP` signature alone (`approval-keys.bin` has one and is tagged too): on a TPM device the device key has
//! an empty `authValue` (crypto §8.1), so same-uid code that can open the TPM can sign with it.
//! Keyless devices always have a TPM device key (crypto §26.2).
//!
//! The key lives in the unlocked vault's copy of the [`Store`] ([`Store::with_tag_key`]) and is
//! dropped when the vault is wiped.

use std::sync::{Arc, Mutex};

use super::store::{Store, StoreError};

/// D94 (H1): this device's approval key's public key (65 B SEC1, hex), pinned when the server
/// registered it (crypto §26.5, §26.7).
pub(crate) const APPROVAL_PIN: &str = "approval-key.pin";

/// The files kept under a tag ([`Store::retag`] moves them to a new `KEK`).
pub(crate) const TAGGED_FILES: &[&str] = &[
    APPROVAL_PIN,
    super::trusted_keys::TRUSTED_KEYS,
    super::keyless::KEY_ADD_PENDING,
    super::store::APPROVAL_KEYS,
    super::rescue_copy::CONF_FILE,
];

/// The tag key: pvault-core's ([`pvault_core::device::local_tags`], the scheme above).
pub(crate) use pvault_core::device::local_tags::TagKey;

/// The shared slot of a [`Store`] copy's tag key.
#[derive(Debug, Clone, Default)]
pub(crate) struct TagCell(Arc<Mutex<Option<Arc<TagKey>>>>);

impl TagCell {
    fn get(&self) -> Option<Arc<TagKey>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set(&self, key: Option<TagKey>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = key.map(Arc::new);
    }
}

/// A tagged file, as read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Tagged {
    /// No such file.
    Absent,
    /// The body; its tag verified.
    Valid(Vec<u8>),
    /// There, but refused (a reason code, never content).
    Refused(&'static str),
    /// The vault is locked (no key to check with).
    Locked,
}

fn check(key: &TagKey, name: &str, raw: &[u8]) -> Tagged {
    match key.open(name, raw) {
        Ok(body) => Tagged::Valid(body),
        Err(why) => Tagged::Refused(why),
    }
}

impl Store {
    /// A copy of this store whose tagged files use `key` (the unlocked vault's; other copies
    /// keep none).
    pub(crate) fn with_tag_key(&self, key: TagKey) -> Self {
        let mut s = self.clone();
        s.tags = TagCell::default();
        s.tags.set(Some(key));
        s
    }

    /// Forgets the tag key (the vault was wiped) or replaces it.
    pub(crate) fn set_tag_key(&self, key: Option<TagKey>) {
        self.tags.set(key);
    }

    /// Reads the tagged file `name` (a data-dir file).
    pub(crate) fn load_tagged(&self, name: &str) -> Result<Tagged, StoreError> {
        let Some(raw) = self.load_data_file(name)? else {
            return Ok(Tagged::Absent);
        };
        Ok(match self.tags.get() {
            Some(key) => check(&key, name, &raw),
            None => Tagged::Locked,
        })
    }

    /// Writes the tagged file `name`. Refused (`Ok(false)`) while locked.
    pub(crate) fn save_tagged(&self, name: &str, body: &[u8]) -> Result<bool, StoreError> {
        let Some(key) = self.tags.get() else {
            return Ok(false);
        };
        self.save_data_file(name, &key.seal(name, body))?;
        Ok(true)
    }

    /// The pinned approval key ([`APPROVAL_PIN`]), if there is a genuine one. A refused file is
    /// logged (reason only) and counts as none.
    pub(crate) fn pinned_approval_key(&self) -> Option<[u8; 65]> {
        match self.load_tagged(APPROVAL_PIN) {
            Ok(Tagged::Valid(body)) => {
                let mut pk = [0u8; 65];
                match hex::decode_to_slice(body.trim_ascii(), &mut pk) {
                    Ok(()) => Some(pk),
                    Err(_) => {
                        tracing::warn!(reason = "malformed", "the approval key pin is refused");
                        None
                    }
                }
            }
            Ok(Tagged::Refused(why)) => {
                tracing::warn!(reason = why, "the approval key pin is refused");
                None
            }
            Ok(Tagged::Absent | Tagged::Locked) => None,
            Err(e) => {
                tracing::warn!(error = %e, "the approval key pin wasn't read");
                None
            }
        }
    }

    /// Pins `pk` as this device's approval key (the server registered it). Whether it was saved.
    pub(crate) fn pin_approval_key(&self, pk: &[u8; 65]) -> bool {
        match self.save_tagged(APPROVAL_PIN, hex::encode(pk).as_bytes()) {
            Ok(true) => true,
            Ok(false) => {
                tracing::warn!("the approval key wasn't pinned: the vault is locked");
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "the approval key wasn't pinned");
                false
            }
        }
    }

    /// After a master-password change on this device: every tagged file that verifies under the
    /// current key is written again under `new` (which becomes this copy's key). A file that
    /// doesn't verify stays as it is (refused under either key).
    pub(crate) fn retag(&self, new: TagKey) {
        let bodies: Vec<(&str, Vec<u8>)> = TAGGED_FILES
            .iter()
            .filter_map(|name| match self.load_tagged(name) {
                Ok(Tagged::Valid(b)) => Some((*name, b)),
                _ => None,
            })
            .collect();
        self.tags.set(Some(new));
        for (name, body) in bodies {
            match self.save_tagged(name, &body) {
                Ok(true) => {}
                Ok(false) => tracing::warn!(file = name, "tagged file not re-tagged: locked"),
                Err(e) => tracing::warn!(file = name, error = %e, "tagged file not re-tagged"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> TagKey {
        TagKey::derive_raw(&[b; 32], &[1; 16], &[2; 16])
    }

    #[test]
    fn tagged_files_verify_only_under_their_key_and_name() {
        let tmp = tempfile::tempdir().unwrap();
        let plain = Store::new(tmp.path().join("data"), tmp.path().join("run"));
        let s = plain.with_tag_key(key(7));
        assert_eq!(s.load_tagged(APPROVAL_PIN).unwrap(), Tagged::Absent);
        assert!(s.save_tagged(APPROVAL_PIN, b"body").unwrap());
        assert_eq!(
            s.load_tagged(APPROVAL_PIN).unwrap(),
            Tagged::Valid(b"body".to_vec())
        );
        // The plain copy has no key: locked, and it can't write one.
        assert_eq!(plain.load_tagged(APPROVAL_PIN).unwrap(), Tagged::Locked);
        assert!(!plain.save_tagged(APPROVAL_PIN, b"x").unwrap());
        // Another KEK, an edited body, another file name, an untagged file: refused.
        let other = plain.with_tag_key(key(8));
        assert_eq!(
            other.load_tagged(APPROVAL_PIN).unwrap(),
            Tagged::Refused("bad_tag")
        );
        let raw = plain.load_data_file(APPROVAL_PIN).unwrap().unwrap();
        let mut edited = raw.clone();
        *edited.last_mut().unwrap() ^= 1;
        plain.save_data_file(APPROVAL_PIN, &edited).unwrap();
        assert_eq!(
            s.load_tagged(APPROVAL_PIN).unwrap(),
            Tagged::Refused("bad_tag")
        );
        plain.save_data_file(TAGGED_FILES[1], &raw).unwrap();
        assert_eq!(
            s.load_tagged(TAGGED_FILES[1]).unwrap(),
            Tagged::Refused("bad_tag")
        );
        plain.save_data_file(APPROVAL_PIN, b"{}").unwrap();
        assert_eq!(
            s.load_tagged(APPROVAL_PIN).unwrap(),
            Tagged::Refused("not_tagged")
        );
        // Wiped: locked again.
        s.set_tag_key(None);
        assert_eq!(s.load_tagged(APPROVAL_PIN).unwrap(), Tagged::Locked);
    }

    #[test]
    fn retag_moves_only_genuine_files_to_the_new_key() {
        let tmp = tempfile::tempdir().unwrap();
        let plain = Store::new(tmp.path().join("data"), tmp.path().join("run"));
        let s = plain.with_tag_key(key(1));
        s.save_tagged(APPROVAL_PIN, b"pin").unwrap();
        plain
            .save_data_file(TAGGED_FILES[1], b"pvault-tag v1 00\n{}")
            .unwrap();
        s.retag(key(2));
        assert_eq!(
            s.load_tagged(APPROVAL_PIN).unwrap(),
            Tagged::Valid(b"pin".to_vec())
        );
        assert!(matches!(
            s.load_tagged(TAGGED_FILES[1]).unwrap(),
            Tagged::Refused(_)
        ));
        let old = plain.with_tag_key(key(1));
        assert_eq!(
            old.load_tagged(APPROVAL_PIN).unwrap(),
            Tagged::Refused("bad_tag")
        );
    }
}
