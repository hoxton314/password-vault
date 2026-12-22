//! What the backend keeps on disk:
//!
//! | File | Where | What |
//! |---|---|---|
//! | `device-state.bin` | `~/.local/share/pvault/` (0700) | core's [`DeviceState`] (non-secret, plus the `KEK`-wrapped software key) |
//! | `quick-unlock.bin` | `$XDG_RUNTIME_DIR/pvault/` (tmpfs, 0700) | the crypto §8.3 `stored` record; gone at logout and reboot |
//! | `quick-unlock.pins` | next to it (0600) | wrong PINs in a row (P3A-10), a decimal number; reset only by a right PIN |
//! | `quick-unlock.persist` | `~/.local/share/pvault/` (0600) | D64 only ("Require the master password after a restart" off): the persistent record, `boot_marker (16) ‖ stored`, `stored` bound to `PERSISTENT_BOOT_ID` instead of a boot; `boot_marker` is the one the server stored at the master-password login it was sealed after |
//! | `quick-unlock.persist.pins` | next to it | its wrong-PIN count (survives reboots) |
//! | `quick-unlock.persistent` | `~/.local/share/pvault/` | D64: the setting is off, `v2 <generation> <hex tag>` (HMAC under the `KEK` over the generation, `backend::quick_setting_mac`); used only if the tag verifies and the generation isn't below the one recorded in the vault (`quick_anchor`) |
//! | `lock-policy` | `~/.local/share/pvault/` | the lock policy set in Settings (D22 "adjustable"): `v2 <generation> <idle_min> <mp_days> <on_screen_lock 0/1> <on_suspend 0/1> <clipboard_s> <hex tag>`, the tag an HMAC under the `KEK` over the generation and the values (`backend::lock_policy_mac`), the generation anchored in the vault (`quick_anchor::Record::LockPolicy`). Applied at the first unlock after a start once both check out; otherwise the start-up policy (`config.toml`, only tighter than D22, or the D22 defaults) |
//! | `quick-unlock.enabled` | `~/.local/share/pvault/` | quick unlock is turned on on this device: `v1 <hex tag>`, the tag an HMAC-SHA-256 under the `KEK` over this account and device (`backend::quick_flag_mac`). Its presence shows the PIN field at a master-password unlock after a reboot; a seal from it needs the tag to verify under this unlock's `KEK` (a forged or stale file is deleted instead). No secret |
//! | `device-key.tpm` | `~/.local/share/pvault/` | the TPM key blob (`tpm` feature) |
//! | `approval-keys.bin` | `~/.local/share/pvault/` | the local approval keys (public keys + ids, signed by the device key and `KEK`-tagged; crypto §8.4) |
//! | `keyring-index` | `~/.local/share/pvault/` | the Secret Service's locked index (item ids + attribute hashes) |
//! | `keyring-apps.bin` | `~/.local/share/pvault/` | D63: the "keyring until reboot" switch and the remembered apps, sealed under a key from the `KEK` (`keyring_keep`) |
//! | `rescue-copy.age`, `rescue-copy.identity` | `~/.local/share/pvault/` | D119: this computer's own copy of the vault, `age`-encrypted, and the identity file of the YubiKeys that open it (no secret); read by `pvault rescue` |
//! | `rescue-copy.conf` | next to them | D119: the copy's `age` recipients, and the heads, hash and time of the last one; `KEK`-tagged like the files below (`rescue_copy`) |
//! | `approval-key.pin`, `trusted-keys.json`, `key-add.pending` | `~/.local/share/pvault/` | D94: the approval key's pinned public key, the D88 trusted key set and a keyless key add's registration, each behind a `pvault-tag v1 <hex tag>` line, the tag an HMAC under a key from the `KEK` (`local_tags`); a file whose tag doesn't verify is refused |
//!
//! Writes are atomic (temp file 0600 in the same directory, `fsync`, `rename`, `fsync` of the
//! directory), so a crash leaves the old or the new file, never half of one.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use pvault_core::client::DeviceState;

const DEVICE_STATE: &str = "device-state.bin";
const QUICK_UNLOCK: &str = "quick-unlock.bin";
const QUICK_UNLOCK_PINS: &str = "quick-unlock.pins";
/// The persisted "quick unlock is on" flag ([`Store::quick_unlock_flag`]).
pub const QUICK_UNLOCK_ENABLED: &str = "quick-unlock.enabled";
/// The persisted lock policy ([`Store::load_lock_policy`]).
pub const LOCK_POLICY: &str = "lock-policy";
/// D64: the persistent record (data dir).
pub const QUICK_UNLOCK_PERSIST: &str = "quick-unlock.persist";
/// D64: its wrong-PIN count.
pub const QUICK_UNLOCK_PERSIST_PINS: &str = "quick-unlock.persist.pins";
/// D64: "Require the master password after a restart" is off (a tag under the `KEK`).
pub const QUICK_UNLOCK_PERSISTENT: &str = "quick-unlock.persistent";
/// `SHA-256(sign_pk)` of a device key the server refused quick unlock for (`not_supported`).
pub const QUICK_UNLOCK_SERVER_REFUSED: &str = "quick-unlock.server-refused";

/// Where a quick-unlock record lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickKind {
    /// Bound to this boot, in `$XDG_RUNTIME_DIR` (D22, the default).
    Boot,
    /// D64: survives reboots, in the data dir, until the master password is due.
    Persistent,
}

/// The backend's files.
#[derive(Debug, Clone)]
pub struct Store {
    data_dir: PathBuf,
    runtime_dir: PathBuf,
    /// D94: the key of the `KEK`-tagged files ([`super::local_tags`]), only in the unlocked
    /// vault's copy of the store (empty everywhere else, and again once the vault is wiped).
    pub(super) tags: super::local_tags::TagCell,
}

/// Why the store failed. Names paths, never contents.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// I/O.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// The device state doesn't parse (a newer version, or damage).
    #[error("{path}: device state unreadable ({code})")]
    Corrupt {
        /// The file.
        path: PathBuf,
        /// The core's code.
        code: &'static str,
    },
}

impl Store {
    /// The store under `data_dir` (`~/.local/share/pvault`) and `runtime_dir`
    /// (`$XDG_RUNTIME_DIR/pvault`). Both are created 0700 on first write.
    pub fn new(data_dir: impl Into<PathBuf>, runtime_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            runtime_dir: runtime_dir.into(),
            tags: super::local_tags::TagCell::default(),
        }
    }

    fn device_path(&self) -> PathBuf {
        self.data_dir.join(DEVICE_STATE)
    }

    fn quick_path(&self) -> PathBuf {
        self.runtime_dir.join(QUICK_UNLOCK)
    }

    /// The stored device state, if any.
    pub fn load_device(&self) -> Result<Option<DeviceState>, StoreError> {
        let path = self.device_path();
        match read(&path)? {
            None => Ok(None),
            Some(bytes) => DeviceState::decode(&bytes)
                .map(Some)
                .map_err(|e| StoreError::Corrupt {
                    path,
                    code: e.code(),
                }),
        }
    }

    /// Saves the device state (after every sign-in and sync, core's rule).
    pub fn save_device(&self, state: &DeviceState) -> Result<(), StoreError> {
        ensure_dir(&self.data_dir)?;
        write_atomic(&self.device_path(), &state.encode())
    }

    /// Deletes the device state (this device signed out or was revoked).
    pub fn delete_device(&self) -> Result<(), StoreError> {
        remove(&self.device_path())
    }

    /// A file in the data dir (e.g. the TPM key blob), if it exists.
    pub fn load_data_file(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        read(&self.data_dir.join(name))
    }

    /// The path of a data-dir file.
    pub(crate) fn data_path(&self, name: &str) -> PathBuf {
        self.data_dir.join(name)
    }

    /// Whether a data-dir file is there.
    pub(crate) fn has_data_file(&self, name: &str) -> bool {
        self.data_path(name).exists()
    }

    /// Writes a file in the data dir (atomic, 0600).
    pub fn save_data_file(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        ensure_dir(&self.data_dir)?;
        write_atomic(&self.data_dir.join(name), bytes)
    }

    /// Deletes a file in the data dir (a missing one is fine).
    pub fn remove_data_file(&self, name: &str) -> Result<(), StoreError> {
        let path = self.data_dir.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(StoreError::Io { path, source }),
        }
    }

    /// The persisted lock policy's line (`v1 …`), unverified.
    pub fn load_lock_policy(&self) -> Option<String> {
        let b = read(&self.data_dir.join(LOCK_POLICY)).ok()??;
        String::from_utf8(b).ok()
    }

    /// Saves the lock policy's line (atomic, 0600), or deletes it (`None`).
    pub fn save_lock_policy(&self, line: Option<&str>) -> Result<(), StoreError> {
        let path = self.data_dir.join(LOCK_POLICY);
        match line {
            Some(l) => {
                ensure_dir(&self.data_dir)?;
                write_atomic(&path, l.as_bytes())
            }
            None => remove(&path),
        }
    }

    /// Whether the "quick unlock is on" flag is there (survives reboots; the record doesn't). Not
    /// verified: it only makes a master-password unlock offer the PIN field; a seal checks its tag
    /// ([`Store::quick_unlock_flag_tag`]).
    pub fn quick_unlock_flag(&self) -> bool {
        self.quick_unlock_flag_tag().is_some()
    }

    /// The flag's tag (`v1 <64 hex>`), if the file is there and well formed.
    pub fn quick_unlock_flag_tag(&self) -> Option<[u8; 32]> {
        self.read_tag(QUICK_UNLOCK_ENABLED)
    }

    /// Writes the flag with `tag` (`Some`), or deletes it (`None`).
    pub fn set_quick_unlock_flag(&self, tag: Option<&[u8; 32]>) -> Result<(), StoreError> {
        self.write_tag(QUICK_UNLOCK_ENABLED, tag)
    }

    /// D64: the "survives restarts" setting (`generation`, tag), if the file is there and well
    /// formed. Not verified here (no `KEK` while locked).
    pub fn quick_persistent(&self) -> Option<(u64, [u8; 32])> {
        let b = read(&self.data_dir.join(QUICK_UNLOCK_PERSISTENT)).ok()??;
        let rest = std::str::from_utf8(&b).ok()?.trim().strip_prefix("v2 ")?;
        let (g, hex) = rest.split_once(' ')?;
        let g = g.parse().ok()?;
        let mut tag = [0u8; 32];
        hex::decode_to_slice(hex, &mut tag).ok()?;
        Some((g, tag))
    }

    /// D64: writes the setting (`Some((generation, tag))`: PIN after restarts) or deletes it.
    pub fn set_quick_persistent(&self, v: Option<(u64, &[u8; 32])>) -> Result<(), StoreError> {
        let path = self.data_dir.join(QUICK_UNLOCK_PERSISTENT);
        match v {
            Some((g, t)) => {
                ensure_dir(&self.data_dir)?;
                write_atomic(&path, format!("v2 {g} {}\n", hex::encode(t)).as_bytes())
            }
            None => remove(&path),
        }
    }

    fn read_tag(&self, name: &str) -> Option<[u8; 32]> {
        let b = read(&self.data_dir.join(name)).ok()??;
        let hex = std::str::from_utf8(&b).ok()?.trim().strip_prefix("v1 ")?;
        let mut tag = [0u8; 32];
        hex::decode_to_slice(hex, &mut tag).ok()?;
        Some(tag)
    }

    fn write_tag(&self, name: &str, tag: Option<&[u8; 32]>) -> Result<(), StoreError> {
        let path = self.data_dir.join(name);
        match tag {
            Some(t) => {
                ensure_dir(&self.data_dir)?;
                write_atomic(&path, format!("v1 {}\n", hex::encode(t)).as_bytes())
            }
            None => remove(&path),
        }
    }

    fn pins_path(&self, kind: QuickKind) -> PathBuf {
        match kind {
            QuickKind::Boot => self.runtime_dir.join(QUICK_UNLOCK_PINS),
            QuickKind::Persistent => self.data_dir.join(QUICK_UNLOCK_PERSIST_PINS),
        }
    }

    /// The quick-unlock record of `kind` (`stored`, crypto §8.3), if any.
    pub fn load_quick(&self, kind: QuickKind) -> Result<Option<Vec<u8>>, StoreError> {
        match kind {
            QuickKind::Boot => read(&self.quick_path()),
            QuickKind::Persistent => Ok(read(&self.data_dir.join(QUICK_UNLOCK_PERSIST))?
                .and_then(|b| (b.len() > 16).then(|| b[16..].to_vec()))),
        }
    }

    /// D64: the `boot_marker` the persistent record was sealed with (the master-password login's).
    pub fn load_quick_marker(&self) -> Option<[u8; 16]> {
        let b = read(&self.data_dir.join(QUICK_UNLOCK_PERSIST)).ok()??;
        b.get(..16)?.try_into().ok()
    }

    /// Saves the record of `kind` (a persistent one with the login's `boot_marker`).
    pub fn save_quick(
        &self,
        kind: QuickKind,
        stored: &[u8],
        marker: &[u8; 16],
    ) -> Result<(), StoreError> {
        match kind {
            QuickKind::Boot => {
                ensure_dir(&self.runtime_dir)?;
                write_atomic(&self.quick_path(), stored)
            }
            QuickKind::Persistent => {
                ensure_dir(&self.data_dir)?;
                let mut b = Vec::with_capacity(16 + stored.len());
                b.extend_from_slice(marker);
                b.extend_from_slice(stored);
                write_atomic(&self.data_dir.join(QUICK_UNLOCK_PERSIST), &b)
            }
        }
    }

    /// Deletes the record of `kind` and its wrong-PIN count.
    pub fn delete_quick_kind(&self, kind: QuickKind) -> Result<(), StoreError> {
        match kind {
            QuickKind::Boot => remove(&self.quick_path())?,
            QuickKind::Persistent => remove(&self.data_dir.join(QUICK_UNLOCK_PERSIST))?,
        }
        remove(&self.pins_path(kind))
    }

    /// Deletes every quick-unlock record (both kinds) and their wrong-PIN counts.
    pub fn delete_quick(&self) -> Result<(), StoreError> {
        let a = self.delete_quick_kind(QuickKind::Boot);
        self.delete_quick_kind(QuickKind::Persistent)?;
        a
    }

    /// The wrong-PIN count of the record of `kind`; `None` if missing or unreadable.
    pub fn load_wrong_pins(&self, kind: QuickKind) -> Option<u32> {
        let b = read(&self.pins_path(kind)).ok()??;
        std::str::from_utf8(&b).ok()?.trim().parse().ok()
    }

    /// Saves the wrong-PIN count of `kind` (atomic, 0600).
    pub fn save_wrong_pins(&self, kind: QuickKind, n: u32) -> Result<(), StoreError> {
        match kind {
            QuickKind::Boot => ensure_dir(&self.runtime_dir)?,
            QuickKind::Persistent => ensure_dir(&self.data_dir)?,
        }
        write_atomic(&self.pins_path(kind), n.to_string().as_bytes())
    }

    /// The local wipe after a sign-out (data-model §7), beyond the device state and the
    /// quick-unlock record: the TPM key blob and the Secret Service's locked index. Best effort;
    /// failures are logged.
    pub fn delete_local_extras(&self) {
        for name in LOCAL_EXTRAS {
            if let Err(e) = remove(&self.data_dir.join(name)) {
                tracing::warn!(error = %e, "sign-out: could not delete a local file");
            }
        }
    }
}

/// Files [`Store::delete_local_extras`] removes from the data dir.
pub const LOCAL_EXTRAS: &[&str] = &[
    "device-key.tpm",
    KEYRING_INDEX,
    KEYRING_INDEX_KEY,
    APPROVAL_KEYS,
    crate::keyring_keep::KEYRING_APPS_FILE,
    QUICK_UNLOCK_ENABLED,
    QUICK_UNLOCK_PERSIST,
    QUICK_UNLOCK_PERSIST_PINS,
    QUICK_UNLOCK_PERSISTENT,
    LOCK_POLICY,
    // D74: a staged key upgrade (crypto §25) and the server's refusal note (owner 2026-11-24).
    "device-key.upgrade",
    QUICK_UNLOCK_SERVER_REFUSED,
    // IP-4: the TPM approval key (crypto §26.5).
    "approval-key.tpm",
    "approval-key.pending",
    "approval-pin-note.shown",
    // D90: this device has one PIN for quick unlock and approvals (crypto §26.5.1).
    super::one_pin::ONE_PIN,
    super::one_pin::PIN_CHANGE,
    "key-add.pending",
    // D88: the keys this device trusts (chain of trust, crypto §8.2).
    super::trusted_keys::TRUSTED_KEYS,
    // D94: the approval key's public key, pinned under the `KEK`.
    super::local_tags::APPROVAL_PIN,
    // D119: this computer's own copy of the vault.
    pvault_native::rescue_copy::COPY_FILE,
    pvault_native::rescue_copy::IDENTITY_FILE,
    super::rescue_copy::CONF_FILE,
];

/// This device's local approval keys (crypto.md §8.4), signed by the device key.
pub const APPROVAL_KEYS: &str = "approval-keys.bin";

/// The Secret Service's locked index (`secret_service::Config::index_path`).
pub const KEYRING_INDEX: &str = "keyring-index";

/// The index's per-install key, next to it (`secret_service::index`).
pub const KEYRING_INDEX_KEY: &str = "keyring-index.key";

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn ensure_dir(dir: &Path) -> Result<(), StoreError> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent).map_err(io_err(parent))?;
    }
    pvault_native::paths::ensure_private_dir(dir).map_err(|e| StoreError::Io {
        path: dir.to_path_buf(),
        source: io::Error::other(e.to_string()),
    })
}

fn read(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(path)(e)),
    }
}

fn remove(path: &Path) -> Result<(), StoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(path)(e)),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".tmp-{}", std::process::id()));
    let tmp = dir.join(tmp_name);
    let _ = fs::remove_file(&tmp);
    let result = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        private_file(&mut opts);
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(io_err(path))
}

/// Mode 0600, never through a symlink.
#[cfg(unix)]
fn private_file(opts: &mut OpenOptions) {
    opts.mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
}

/// Windows: `create_new` (CREATE_NEW) already refuses an existing name, a symlink included; the
/// file inherits the private directory's ACL (`%LOCALAPPDATA%`).
// TODO(phase9 feature): an explicit owner-only DACL through pvault-win.
#[cfg(not(unix))]
fn private_file(_opts: &mut OpenOptions) {}

/// Makes the rename durable.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// Windows can't open a directory with `File::open` (it needs `FILE_FLAG_BACKUP_SEMANTICS`); NTFS
/// journals the rename's metadata.
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn atomic_private_files() {
        let tmp = tempfile::tempdir().unwrap();
        let s = Store::new(tmp.path().join("data"), tmp.path().join("run"));
        let b = QuickKind::Boot;
        let m = [7u8; 16];
        assert!(s.load_quick(b).unwrap().is_none());
        s.save_quick(b, b"one", &m).unwrap();
        s.save_quick(b, b"two", &m).unwrap();
        assert_eq!(s.load_quick(b).unwrap().unwrap(), b"two");
        let md = fs::metadata(s.quick_path()).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        let dmd = fs::metadata(tmp.path().join("run")).unwrap();
        assert_eq!(dmd.permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::read_dir(tmp.path().join("run")).unwrap().count(), 1);
        assert_eq!(s.load_wrong_pins(b), None);
        s.save_wrong_pins(b, 3).unwrap();
        assert_eq!(s.load_wrong_pins(b), Some(3));
        s.delete_quick().unwrap();
        assert_eq!(s.load_wrong_pins(b), None);
        s.delete_quick().unwrap();
        // D64: the persistent record lives in the data dir, with the login's marker in front.
        let p = QuickKind::Persistent;
        s.save_quick(p, b"stored", &m).unwrap();
        assert_eq!(s.load_quick(p).unwrap().unwrap(), b"stored");
        assert_eq!(s.load_quick_marker(), Some(m));
        assert!(s.load_quick(b).unwrap().is_none(), "not the boot one");
        s.save_wrong_pins(p, 2).unwrap();
        assert_eq!(s.load_wrong_pins(p), Some(2));
        s.delete_quick_kind(p).unwrap();
        assert!(s.load_quick(p).unwrap().is_none() && s.load_wrong_pins(p).is_none());
        assert!(s.load_device().unwrap().is_none());
        fs::create_dir_all(tmp.path().join("data")).unwrap();
        fs::write(s.device_path(), b"garbage").unwrap();
        assert!(matches!(s.load_device(), Err(StoreError::Corrupt { .. })));
    }
}
