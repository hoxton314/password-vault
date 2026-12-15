//! Device state that platforms persist between runs, and the one version policy every such record
//! follows (D31; crypto.md §14 OPEN-15).
//!
//! Records: [`VerifierState`](crate::manifest::VerifierState) (HWMs, `epoch_keys`, transitions,
//! checkpoints, `last_restore`) and [`RememberedKdf`](crate::kdf::RememberedKdf) (`account_id` and the
//! last `KdfParams`). Both protect against a malicious server only as long as the device keeps them, so
//! losing or silently resetting one is a security event, not a cache miss.
//!
//! **Policy.** Each record carries a version number, written first.
//!
//! - **Same version**: decoded strictly. Unknown fields are refused ([`PersistError::Malformed`]). A
//!   writer that adds a field must bump the version; dropping an unknown field could drop a protection
//!   (e.g. `last_restore`, which blocks restore replays).
//! - **Newer version** (the record was written by a newer app, then the app was downgraded or an old
//!   build restored a newer backup): [`PersistError::NewerVersion`]. The platform keeps the stored
//!   bytes untouched, refuses to sync or unlock with this account, and tells the user to update the
//!   app. It must **not** replace the record with a fresh one: that would make the device a fresh
//!   device (crypto.md §5.3) and drop its rollback protection.
//! - **Older version**: migrated on decode by the reader that introduced the newer one.
//!   `manifest::VerifierState` is at version 3 and migrates versions 1 and 2 (its new fields start
//!   as `None`).
//! - **Version 0, or no version**: [`PersistError::Malformed`].

/// A persisted record couldn't be loaded. [`code`](Self::code) gives the stable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PersistError {
    /// Written by a newer version of the core. Keep the bytes, refuse to proceed, ask for an update.
    #[error("persisted state has version {found}; this version of the app reads up to {supported}")]
    NewerVersion {
        /// The record's version.
        found: u32,
        /// The newest version this core reads.
        supported: u32,
    },
    /// Not a record of this kind: bad encoding, missing or zero version, unknown field, wrong length.
    #[error("persisted state is malformed: {0}")]
    Malformed(&'static str),
}

impl PersistError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NewerVersion { .. } => "state_newer_version",
            Self::Malformed(_) => "state_malformed",
        }
    }
}

/// Applies the version policy to a record's version number: `Ok` for `supported`, the errors above
/// otherwise. (Migration of older versions is the caller's, once one exists.)
pub(crate) fn check_version(found: u32, supported: u32) -> Result<(), PersistError> {
    match found {
        0 => Err(PersistError::Malformed("version 0")),
        v if v > supported => Err(PersistError::NewerVersion {
            found: v,
            supported,
        }),
        v if v < supported => Err(PersistError::Malformed("unsupported older version")),
        _ => Ok(()),
    }
}
