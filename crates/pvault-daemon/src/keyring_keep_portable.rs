//! D63 ("keyring until reboot") on platforms without the Secret Service (Windows, Phase 9): there
//! is no Keyring to keep open, so this is the same API as `keyring_keep.rs` on Linux with nothing
//! behind it. `daemon.rs` calls it unchanged: the Keyring is never held, the switch is unknown and
//! can't be set, there are no remembered apps, and no file is ever written.
// Added at the integration of phase3-design (D63) and phase9-windows (2026-11-17): D63 landed after
// the Windows branch forked. Fold into one module if Windows ever gets a keyring.

use pvault_native::ipc::{LockReason, RememberedAppView};

/// The file's name in the data directory (never written on this platform).
pub const KEYRING_APPS_FILE: &str = "keyring-apps.bin";

/// The key the file would be sealed with. Holds nothing here.
pub struct KeepKey(());

impl KeepKey {
    /// Same signature as on Linux; nothing is derived (no file to seal).
    pub fn derive(_kek: &[u8; 32], _account_id: &[u8], _device_id: &[u8]) -> Self {
        Self(())
    }
}

impl std::fmt::Debug for KeepKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeepKey([REDACTED])")
    }
}

/// Why the switch couldn't be set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// There is no Keyring on this platform.
    #[error("there is no keyring on this platform")]
    Unsupported,
}

/// What [`KeyringKeep::forget`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Forgot {
    /// No remembered app has that id (there are none here).
    Unknown,
    /// Never returned on this platform; kept so callers match the Linux API.
    Done(Option<Vec<u8>>),
}

/// See the [module docs](self). One per daemon.
#[derive(Debug, Default)]
pub struct KeyringKeep;

impl KeyringKeep {
    /// Nothing loaded, nothing open.
    pub fn new() -> Self {
        Self
    }

    /// Always 0: nothing is ever opened.
    pub fn open_epoch(&self) -> u64 {
        0
    }

    /// Nothing to load; nothing to save.
    pub fn unlocked(
        &self,
        _epoch: u64,
        _key: Option<KeepKey>,
        _file: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        None
    }

    /// The switch is unknown (there is no Keyring).
    pub fn enabled(&self) -> Option<bool> {
        None
    }

    /// Refused: there is no Keyring.
    pub fn set_enabled(&self, _on: bool) -> Result<Vec<u8>, FileError> {
        Err(FileError::Unsupported)
    }

    /// Nothing to re-seal.
    pub fn rekey(&self, _key: KeepKey) -> Option<Vec<u8>> {
        None
    }

    /// Nothing stays open.
    pub fn vault_locked(&self, _reason: LockReason) -> (bool, Option<Vec<u8>>) {
        (false, None)
    }

    /// Nothing was open.
    pub fn close(&self) -> bool {
        false
    }

    /// Nothing to forget.
    pub fn reset(&self) {}

    /// Never held.
    pub fn is_held(&self) -> bool {
        false
    }

    /// No remembered apps.
    pub fn list(&self) -> Option<Vec<RememberedAppView>> {
        Some(Vec::new())
    }

    /// No remembered apps.
    pub fn forget(&self, _id: &str) -> Forgot {
        Forgot::Unknown
    }
}
