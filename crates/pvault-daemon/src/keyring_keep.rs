//! D63, "keyring stays unlocked until reboot" (owner 2026-11-17): the switch, the Keyring kept
//! open while the vault is locked, and the apps remembered across reboots.
//!
//! # What is kept open
//!
//! Only the Keyring vault (the Secret Service's collection). With the switch on, the daemon keeps
//! a [`KeyringSnapshot`] of it up to date while the vault is unlocked (labels, attributes and the
//! decrypted secrets of the Keyring items only; rebuilt after each unlock and each change). When
//! the vault locks for the idle timer, the screen lock, suspend or the MP age, the snapshot and the
//! store key stay and everything else is dropped exactly as before (core's client with every key,
//! the owner connection, prompts, the ssh-agent's cache). An explicit Lock (tray, window, CLI), a
//! sign-out (this device's, or the desktop's: [`LockReason::LoggedOut`] from logind), a revoked
//! session or the daemon stopping close it too. Nothing survives a daemon
//! restart: after a restart (and so after a reboot) nothing is open until the first unlock.
//!
//! SPEC-DEVIATION (D63 widens TM-R19 for the Keyring vault): TM-R19 has a lock zeroize every
//! decrypted item; with the switch on, the Keyring items stay in RAM until reboot or an explicit
//! Lock. The minimum was taken: no vault key, user key, session token or other vault stays. As a
//! consequence, **the kept Keyring is read-only**: a commit needs the session, the user's signing
//! key and the vault key, so writes (and new approvals, whose touch needs the unlocked vault)
//! wait for the owner to unlock, like a locked keyring does. Changes synced from other devices
//! show after the next unlock.
//!
//! # Remembered apps
//!
//! An app approved with a touch (D46/D62) is remembered for the items and access kinds it was
//! approved for; items it creates are its own (read, change, delete). Later it gets them with no
//! touch, across reboots, until the owner removes it. A new item, a new access kind, a create, or
//! an exe whose hash changed (TM-R21) still asks. Who counts as an app: [`CallerInfo::remember_identity`](crate::secret_service::caller::CallerInfo::remember_identity)
//! (never interpreters or user-writable exes). Access given without a touch (D62 follow-on) is not
//! remembered. With the switch off, the list is kept but not used, and nothing new is added.
//!
//! # The file
//!
//! `~/.local/share/pvault/keyring-apps.bin`, device-local, never synced. It holds the switch and
//! the remembered apps (programs, exe hashes, vault item ids, times; no labels, no secrets):
//!
//! ```text
//! "PVKA" ‖ 0x01 ‖ nonce (24) ‖ XChaCha20-Poly1305(key, nonce, JSON, AD = "PVKA" ‖ 0x01)
//! key = HKDF-SHA-256(salt = "pvault/v1/linux-keyring-apps", IKM = KEK, info = account_id ‖ device_id)
//! ```
//!
//! The `KEK` is only in RAM while unlocked, so a same-uid process can't add an app or turn the
//! switch on by editing the file (it can delete it, which turns the switch off and forgets every
//! app: fail closed). A file that doesn't open (edited, damaged, or sealed under an older `KEK`
//! after an MP change on another device) counts as empty: switch off, no apps. An MP change on this
//! device seals the file again under the new `KEK`.
//!
//! # Rollback (a same-uid process restores an older copy of the file)
//!
//! An older copy is sealed under the same `KEK`, so the seal alone can't tell it from the current
//! one: restored, it would turn the switch back on without the MP, or bring back a forgotten app.
//! So the file carries a **generation** (`g`), bumped by every security-relevant change: the switch
//! on or off, an app added or forgotten, items or access kinds added to an app, a fail-closed reset.
//! "Last used" times don't bump it. The highest generation is recorded where same-uid code can't
//! roll it back: a **per-device record in the Keyring vault** (a secure note titled
//! [`anchor_title`], written by [`crate::bridge`]). The vault is signed with the user's key and
//! versioned by the server (TM-R4's rollback detection covers it), and it is unlocked whenever the
//! file is opened, so it is the simplest place that needs no new storage. The daemon also keeps the
//! highest generation it saw in RAM, so a rollback while it runs is caught at the next unlock
//! without the vault.
//!
//! A file whose generation is lower than the record (or the RAM floor), or a record that doesn't
//! parse, **fails closed**: switch off, every app forgotten, logged (no contents), and a new file
//! with a higher generation is saved and recorded. Until the record was checked after a daemon
//! start, no remembered app is used and the Keyring isn't kept open. A record is written after the
//! change (file first, then the record), so a crash in between leaves file ≥ record (accepted); a
//! record that can't be written (server unreachable) is retried at every snapshot rebuild.
//!
//! A change while the vault is locked (Forget while only the Keyring is kept) applies in RAM at
//! once and to the file at once (the file key is kept with the Keyring); the record follows at the
//! next unlock. With neither (the Keyring closed), it applies in RAM and is merged into the file at
//! the next unlock. (Today Forget needs the owner connection, which a lock drops, so this is
//! defensive.)
//!
//! # Races
//!
//! The keep has its own **open epoch**, bumped by every vault lock, close, reset and switch-off.
//! An unlock or a snapshot rebuild takes the epoch before it starts and is ignored if it moved, so
//! a late one can never put a key or secrets back after the Keyring closed.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use pvault_native::ipc::{LockReason, RememberedAppView};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::secret_service::caller::RememberIdentity;
use crate::secret_service::{Access, ItemMeta, KeyringSecret};
use crate::ssh_agent::text::clean;

/// The file's name in the data directory.
pub const KEYRING_APPS_FILE: &str = "keyring-apps.bin";

const MAGIC: &[u8; 4] = b"PVKA";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const KDF_SALT: &[u8] = b"pvault/v1/linux-keyring-apps";
/// Most apps kept (a flood of approvals can't grow the file without bound).
const MAX_APPS: usize = 256;
/// Most items per app.
const MAX_ITEMS_PER_APP: usize = 4096;

const READ: u8 = 1;
const WRITE: u8 = 2;
const DELETE: u8 = 4;

fn bits(access: Access) -> u8 {
    match access {
        Access::Read => READ,
        Access::Write => WRITE,
        Access::Delete => DELETE,
        // The app created the item: it is its own.
        Access::Create => READ | WRITE | DELETE,
    }
}

/// The key the file is sealed with (derived from the unlock's `KEK`). Wiped on drop.
pub struct KeepKey(Zeroizing<[u8; 32]>);

impl KeepKey {
    /// `HKDF-SHA-256(salt, IKM = kek, info = account_id ‖ device_id)`.
    pub fn derive(kek: &[u8; 32], account_id: &[u8], device_id: &[u8]) -> Self {
        let mut info = Vec::with_capacity(account_id.len() + device_id.len());
        info.extend_from_slice(account_id);
        info.extend_from_slice(device_id);
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(KDF_SALT), kek)
            .expand(&info, &mut out[..])
            .unwrap_or_else(|_| unreachable!("32 B is a valid HKDF-SHA-256 output"));
        Self(out)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(&self.0[..])
            .unwrap_or_else(|_| unreachable!("XChaCha20-Poly1305 takes a 32 B key"))
    }

    fn clone_key(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl std::fmt::Debug for KeepKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeepKey([REDACTED])")
    }
}

/// Why the file didn't open. Never holds contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// Not this format or version.
    #[error("not a keyring-apps file of a known version")]
    Format,
    /// The tag didn't verify: edited, damaged, or another key.
    #[error("the file did not verify (edited, damaged, or sealed under another key)")]
    Verify,
    /// It verified but doesn't parse.
    #[error("the file's contents don't parse")]
    Contents,
    /// No randomness for the nonce.
    #[error("no randomness")]
    Random,
}

/// One remembered app, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppRecord {
    /// SHA-256 of the exe, hex.
    exe_sha256: String,
    first_ms: u64,
    last_ms: u64,
    /// Store item id (hex vault item id) → access bits.
    items: BTreeMap<String, u8>,
}

/// The file's plaintext.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    v: u32,
    /// The generation: bumped by every security-relevant change (see "Rollback").
    #[serde(default)]
    g: u64,
    keyring_until_reboot: bool,
    /// Program → record.
    apps: BTreeMap<String, AppRecord>,
}

fn seal(key: &KeepKey, c: &Contents) -> Result<Vec<u8>, FileError> {
    let plain = Zeroizing::new(serde_json::to_vec(c).map_err(|_| FileError::Contents)?);
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| FileError::Random)?;
    let mut ad = MAGIC.to_vec();
    ad.push(VERSION);
    let mut out = ad.clone();
    out.extend_from_slice(&nonce);
    let start = out.len();
    out.extend_from_slice(&plain);
    let tag = key
        .cipher()
        .encrypt_inout_detached(&XNonce::from(nonce), &ad, (&mut out[start..]).into())
        .map_err(|_| FileError::Contents)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

fn open(key: &KeepKey, bytes: &[u8]) -> Result<Contents, FileError> {
    let head = MAGIC.len() + 1;
    if bytes.len() < head + NONCE_LEN + TAG_LEN
        || &bytes[..MAGIC.len()] != MAGIC
        || bytes[MAGIC.len()] != VERSION
    {
        return Err(FileError::Format);
    }
    let ad = &bytes[..head];
    let nonce = XNonce::try_from(&bytes[head..head + NONCE_LEN]).map_err(|_| FileError::Format)?;
    let (ct, tag) = bytes[head + NONCE_LEN..].split_at(bytes.len() - head - NONCE_LEN - TAG_LEN);
    let tag = Tag::try_from(tag).map_err(|_| FileError::Format)?;
    let mut plain = Zeroizing::new(ct.to_vec());
    key.cipher()
        .decrypt_inout_detached(&nonce, ad, (&mut plain[..]).into(), &tag)
        .map_err(|_| FileError::Verify)?;
    let c: Contents = serde_json::from_slice(&plain).map_err(|_| FileError::Contents)?;
    if c.v != 1 {
        return Err(FileError::Contents);
    }
    Ok(c)
}

/// One Keyring item as kept: its metadata (store id) and, with the switch on, its secret.
pub struct SnapshotItem {
    /// Label, attributes, times; `id` is the store id.
    pub meta: ItemMeta,
    /// The secret (`None` while the switch is off: only labels are kept then, for the list of
    /// remembered apps).
    pub secret: Option<KeyringSecret>,
}

/// The Keyring vault as last seen unlocked. Its secrets wipe on drop ([`KeyringSecret`]).
#[derive(Default)]
pub struct KeyringSnapshot {
    /// Every Keyring item (trash excluded).
    pub items: Vec<SnapshotItem>,
}

impl KeyringSnapshot {
    /// Whether every item has its secret.
    fn complete(&self) -> bool {
        self.items.iter().all(|i| i.secret.is_some())
    }
}

#[derive(Default)]
struct State {
    /// The file was read with this unlock's key (since the daemon started).
    loaded: bool,
    contents: Contents,
    /// While unlocked, or while the Keyring is kept open.
    key: Option<KeepKey>,
    snapshot: Option<Arc<KeyringSnapshot>>,
    /// The vault is locked and the Keyring stays open.
    held: bool,
    /// `last_ms` moved since the last save.
    dirty: bool,
    /// The open epoch (see "Races"): never goes back, also across [`KeyringKeep::reset`].
    epoch: u64,
    /// The highest generation this daemon saw (RAM only; never goes back while it runs).
    floor: u64,
    /// The highest generation this daemon itself made (a file at or below it whose record is
    /// missing is ours, waiting for the record write; review 6).
    own_g: u64,
    /// The generation known to be recorded in the vault (by a check or our own write).
    anchored: Option<u64>,
    /// The loaded generation was checked against the vault's record: remembered apps may be used.
    verified: bool,
    /// Apps forgotten while there was no key: merged into the file at the next unlock.
    pending_forget: Vec<String>,
}

impl State {
    /// A security-relevant change: a new generation.
    fn bump(&mut self) {
        self.contents.g = self.contents.g.max(self.floor) + 1;
        self.floor = self.contents.g;
        self.own_g = self.contents.g;
    }

    /// Fail closed: switch off, every app forgotten, a new generation (above `at_least`).
    fn fail_closed(&mut self, at_least: u64) {
        self.contents = Contents {
            v: 1,
            g: self.contents.g.max(at_least),
            ..Contents::default()
        };
        self.bump();
        KeyringKeep::drop_secrets(self);
        self.held = false;
        self.epoch += 1;
    }

    fn sealed(&self) -> Option<Vec<u8>> {
        self.key.as_ref().and_then(|k| seal(k, &self.contents).ok())
    }
}

/// What [`KeyringKeep::forget`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Forgot {
    /// No remembered app has that id.
    Unknown,
    /// Forgotten in RAM; the file to save (`None`: no key now, it is saved at the next unlock).
    Done(Option<Vec<u8>>),
}

/// Called with the program of a forgotten app (the Secret Service drops that app's live grants).
pub type ForgetHook = Arc<dyn Fn(&str) + Send + Sync>;

/// See the [module docs](self). One per daemon.
#[derive(Default)]
pub struct KeyringKeep {
    st: Mutex<State>,
    refresh: tokio::sync::Mutex<()>,
    on_forget: std::sync::OnceLock<ForgetHook>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The IPC id of a remembered app: the first 8 bytes of SHA-256(program), hex.
fn app_id(program: &str) -> String {
    hex::encode(&Sha256::digest(program.as_bytes())[..8])
}

/// A program as shown: the exe's file name, or the Flatpak app id
/// (`flatpak:<app id>:<exe path>`, [`RememberIdentity::program`]).
fn app_name(program: &str) -> String {
    let name = match program.strip_prefix("flatpak:") {
        Some(rest) => rest.split(':').next().unwrap_or(rest),
        None => program.rsplit('/').next().unwrap_or(program),
    };
    clean(name, 80)
}

/// The title of this device's generation record in the Keyring vault (a secure note; see
/// "Rollback"). `device_id` = this device's id.
pub fn anchor_title(device_id: &[u8]) -> String {
    let short = &device_id[..device_id.len().min(8)];
    format!(
        "pvault: remembered keyring apps, device {} (kept by the daemon, D63; don't edit)",
        hex::encode(short)
    )
}

/// The record's body for generation `g`.
pub fn anchor_body(g: u64) -> String {
    format!("generation {g}\n")
}

/// Parses a record's body (`None`: not a record of ours).
pub fn parse_anchor(body: &str) -> Option<u64> {
    body.lines()
        .next()?
        .strip_prefix("generation ")?
        .trim()
        .parse()
        .ok()
}

impl KeyringKeep {
    /// Nothing loaded, nothing open.
    pub fn new() -> Self {
        Self::default()
    }

    /// The open epoch: take it before an unlock's or a rebuild's async work, hand it back to
    /// [`unlocked`](Self::unlocked) / [`set_snapshot`](Self::set_snapshot) /
    /// [`anchor_checked`](Self::anchor_checked), which ignore it if it moved.
    pub fn open_epoch(&self) -> u64 {
        lock(&self.st).epoch
    }

    /// Installs the hook told about forgotten apps (once; the Secret Service's).
    pub fn set_on_forget(&self, hook: ForgetHook) {
        let _ = self.on_forget.set(hook);
    }

    /// The vault unlocked (or an account was created): `key` = this unlock's file key (`None`
    /// when the backend can't make one: the feature is then off), `file` = the file's bytes, if
    /// any. A file that doesn't open, or is older than one this daemon saw, counts as empty (fail
    /// closed). Ignored if the epoch moved since `epoch` was taken (a lock meanwhile). Returns the
    /// file to save, if it changed (a fail-closed reset, apps forgotten while there was no key).
    pub fn unlocked(
        &self,
        epoch: u64,
        key: Option<KeepKey>,
        file: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        let mut st = lock(&self.st);
        if st.epoch != epoch {
            tracing::debug!("keyring: an unlock raced a lock; the keep stays closed");
            return None;
        }
        st.held = false;
        let Some(key) = key else {
            let keep = State {
                epoch: st.epoch + 1,
                floor: st.floor,
                anchored: st.anchored,
                pending_forget: std::mem::take(&mut st.pending_forget),
                ..State::default()
            };
            *st = keep;
            return None;
        };
        let mut save = false;
        let contents = match file.map(|b| open(&key, b)) {
            None => Contents {
                v: 1,
                ..Contents::default()
            },
            Some(Ok(c)) => c,
            Some(Err(e)) => {
                tracing::warn!(error = %e, "keyring-apps file rejected: the switch is off and no app is remembered until set again");
                Contents {
                    v: 1,
                    ..Contents::default()
                }
            }
        };
        st.contents = contents;
        st.key = Some(key);
        st.loaded = true;
        st.dirty = false;
        if st.contents.g < st.floor {
            tracing::warn!(
                "keyring-apps file is older than one this daemon saw (rolled back?): the switch is \
                 off and every remembered app is forgotten"
            );
            let floor = st.floor;
            st.fail_closed(floor);
            save = true;
        }
        st.floor = st.floor.max(st.contents.g);
        // Our own record covers it when this daemon checked or wrote it (nobody else writes it).
        st.verified = st.anchored.is_some_and(|r| st.contents.g >= r);
        let pending = std::mem::take(&mut st.pending_forget);
        if pending.iter().any(|p| st.contents.apps.contains_key(p)) {
            for p in &pending {
                st.contents.apps.remove(p);
            }
            st.bump();
            save = true;
        }
        if !st.contents.keyring_until_reboot {
            Self::drop_secrets(&mut st);
        }
        if save { st.sealed() } else { None }
    }

    /// The vault's record of this device's generation was read (`Ok(None)`: there is none,
    /// `Err(())`: there is one that doesn't parse). A loaded generation below it fails closed.
    /// Ignored if the epoch moved. Returns the file to save after a fail-closed reset.
    #[allow(clippy::result_unit_err)]
    pub fn anchor_checked(&self, epoch: u64, recorded: Result<Option<u64>, ()>) -> Option<Vec<u8>> {
        let mut st = lock(&self.st);
        if st.epoch != epoch || !st.loaded || st.key.is_none() {
            return None;
        }
        match recorded {
            // No record, but the file has had a change (g > 0) that this daemon didn't make: the
            // record was removed (fail closed; review 6). A file written first is recorded right
            // after, so this isn't a normal state.
            Ok(None) if st.contents.g > 0 && st.contents.g > st.own_g => {
                tracing::warn!(
                    "keyring-apps record missing from the vault for a changed file: the switch is \
                     off and every remembered app is forgotten"
                );
                st.anchored = Some(0);
                st.fail_closed(0);
                st.verified = true;
                st.sealed()
            }
            Ok(r) if st.contents.g >= r.unwrap_or(0) => {
                st.anchored = Some(st.anchored.unwrap_or(0).max(r.unwrap_or(0)));
                st.verified = true;
                None
            }
            Ok(r) => {
                let r = r.unwrap_or(0);
                tracing::warn!(
                    "keyring-apps file is older than this device's record in the vault (rolled \
                     back?): the switch is off and every remembered app is forgotten"
                );
                st.anchored = Some(r);
                st.fail_closed(r);
                st.verified = true;
                st.sealed()
            }
            Err(()) => {
                tracing::warn!(
                    "keyring-apps record in the vault doesn't parse: the switch is off and every \
                     remembered app is forgotten"
                );
                st.anchored = Some(0);
                st.fail_closed(0);
                st.verified = true;
                st.sealed()
            }
        }
    }

    /// The loaded file's generation (tests).
    #[cfg(test)]
    fn generation(&self) -> u64 {
        lock(&self.st).contents.g
    }

    /// The generation to record in the vault, if the record is behind the file.
    pub fn anchor_due(&self) -> Option<u64> {
        let st = lock(&self.st);
        (st.loaded && st.verified && st.anchored.is_none_or(|r| r < st.contents.g))
            .then_some(st.contents.g)
    }

    /// The vault now records generation `g`.
    pub fn anchor_written(&self, g: u64) {
        let mut st = lock(&self.st);
        st.anchored = Some(st.anchored.unwrap_or(0).max(g));
    }

    /// The switch, once known (after the first unlock since the daemon started).
    pub fn enabled(&self) -> Option<bool> {
        let st = lock(&self.st);
        st.loaded.then_some(st.contents.keyring_until_reboot)
    }

    /// Whether snapshots should carry secrets (the switch is on).
    pub fn wants_secrets(&self) -> bool {
        let st = lock(&self.st);
        st.loaded && st.contents.keyring_until_reboot
    }

    /// Sets the switch (needs the key: call while unlocked). Returns the file to save. Off: the
    /// snapshot's secrets go at once; the remembered apps stay, unused.
    pub fn set_enabled(&self, on: bool) -> Result<Vec<u8>, FileError> {
        let mut st = lock(&self.st);
        let key = st.key.as_ref().ok_or(FileError::Verify)?.clone_key();
        let mut next = st.contents.clone();
        next.keyring_until_reboot = on;
        next.g = next.g.max(st.floor) + 1;
        let bytes = seal(&key, &next)?;
        st.floor = next.g;
        st.own_g = next.g;
        st.contents = next;
        st.dirty = false;
        if !on {
            Self::drop_secrets(&mut st);
            st.held = false;
            // A rebuild that started with the switch on must not put secrets back.
            st.epoch += 1;
        }
        Ok(bytes)
    }

    /// A new key for the file (the MP changed on this device). Returns the file to save.
    pub fn rekey(&self, key: KeepKey) -> Option<Vec<u8>> {
        let mut st = lock(&self.st);
        if !st.loaded || st.key.is_none() {
            return None;
        }
        let bytes = seal(&key, &st.contents).ok()?;
        st.key = Some(key);
        st.dirty = false;
        Some(bytes)
    }

    fn drop_secrets(st: &mut State) {
        if let Some(s) = st.snapshot.take() {
            // Keep the labels (for the list of remembered apps); the secrets wipe as they drop.
            let items = match Arc::try_unwrap(s) {
                Ok(s) => s.items,
                Err(shared) => shared
                    .items
                    .iter()
                    .map(|i| SnapshotItem {
                        meta: i.meta.clone(),
                        secret: None,
                    })
                    .collect(),
            };
            st.snapshot = Some(Arc::new(KeyringSnapshot {
                items: items
                    .into_iter()
                    .map(|i| SnapshotItem {
                        meta: i.meta,
                        secret: None,
                    })
                    .collect(),
            }));
        }
    }

    /// The vault locked for `reason`. With the switch on, a checked generation and a complete
    /// snapshot, the idle timer, the screen lock, suspend and the MP age keep the Keyring open;
    /// anything else closes it. Returns whether it stays open, and the file to save (the "last
    /// used" times).
    pub fn vault_locked(&self, reason: LockReason) -> (bool, Option<Vec<u8>>) {
        let mut st = lock(&self.st);
        let keeps = matches!(
            reason,
            LockReason::Idle
                | LockReason::ScreenLocked
                | LockReason::Suspend
                | LockReason::MpExpired
        );
        let save = if st.dirty { st.sealed() } else { None };
        st.dirty = false;
        // Every lock moves the epoch: no unlock or rebuild that started before it lands.
        st.epoch += 1;
        let open = keeps
            && st.loaded
            && st.verified
            && st.contents.keyring_until_reboot
            && st.key.is_some()
            && st.snapshot.as_ref().is_some_and(|s| s.complete());
        if open {
            st.held = true;
        } else {
            Self::close_locked(&mut st);
        }
        (open, save)
    }

    fn close_locked(st: &mut State) {
        st.held = false;
        st.key = None;
        st.snapshot = None;
        st.epoch += 1;
    }

    /// Closes the Keyring (explicit Lock while it was kept open). Returns whether it was open.
    pub fn close(&self) -> bool {
        let mut st = lock(&self.st);
        let was = st.held;
        Self::close_locked(&mut st);
        was
    }

    /// This device's account is gone: everything is forgotten in RAM.
    pub fn reset(&self) {
        let mut st = lock(&self.st);
        let epoch = st.epoch + 1;
        *st = State {
            epoch,
            ..State::default()
        };
    }

    /// Whether the vault is locked and the Keyring stays open.
    pub fn is_held(&self) -> bool {
        lock(&self.st).held
    }

    /// The snapshot (secrets only while the switch is on).
    pub fn snapshot(&self) -> Option<Arc<KeyringSnapshot>> {
        lock(&self.st).snapshot.clone()
    }

    /// Replaces the snapshot (built from the unlocked vault since `epoch` was taken). Ignored if
    /// the epoch moved (a lock, a close, the switch turned off meanwhile), while the Keyring is
    /// kept open (the vault is locked then; a late refresh must not replace what is kept), with no
    /// key (closed) and before the file was loaded. Secrets are dropped if the switch is off.
    pub fn set_snapshot(&self, epoch: u64, snapshot: KeyringSnapshot) {
        let mut st = lock(&self.st);
        if st.epoch != epoch || st.held || !st.loaded || st.key.is_none() {
            return;
        }
        st.snapshot = Some(Arc::new(snapshot));
        if !st.contents.keyring_until_reboot {
            Self::drop_secrets(&mut st);
        }
    }

    /// Serialises snapshot rebuilds.
    pub async fn refresh_turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.refresh.lock().await
    }

    /// Whether `who` is remembered for `access` to `store_id` (switch on, generation checked,
    /// same exe hash). Marks the app used.
    pub fn allows(&self, who: &RememberIdentity, access: Access, store_id: &str, now: u64) -> bool {
        let mut st = lock(&self.st);
        if !st.loaded
            || !st.verified
            || !st.contents.keyring_until_reboot
            || access == Access::Create
        {
            return false;
        }
        let hash = hex::encode(who.exe_sha256);
        let ok = st.contents.apps.get(&who.program).is_some_and(|a| {
            a.exe_sha256 == hash && a.items.get(store_id).is_some_and(|b| b & bits(access) != 0)
        });
        if ok
            && let Some(a) = st.contents.apps.get_mut(&who.program)
            && now > a.last_ms
        {
            a.last_ms = now;
            st.dirty = true;
        }
        ok
    }

    /// Remembers that a touch approved `access` to `store_ids` for `who` (switch on). A changed exe
    /// hash starts the app over (TM-R21: re-approve when the exe changes). Returns the file to
    /// save; the generation moves only if something new was remembered.
    pub fn remember(
        &self,
        who: &RememberIdentity,
        access: Access,
        store_ids: &[String],
        now: u64,
    ) -> Option<Vec<u8>> {
        let mut st = lock(&self.st);
        if !st.loaded || !st.contents.keyring_until_reboot || store_ids.is_empty() {
            return None;
        }
        let hash = hex::encode(who.exe_sha256);
        if !st.contents.apps.contains_key(&who.program) && st.contents.apps.len() >= MAX_APPS {
            tracing::warn!("keyring: too many remembered apps; this one is not remembered");
            return None;
        }
        let mut changed = !st.contents.apps.contains_key(&who.program);
        let app = st
            .contents
            .apps
            .entry(who.program.clone())
            .or_insert_with(|| AppRecord {
                exe_sha256: hash.clone(),
                first_ms: now,
                last_ms: now,
                items: BTreeMap::new(),
            });
        if app.exe_sha256 != hash {
            app.exe_sha256 = hash;
            app.items.clear();
            app.first_ms = now;
            changed = true;
        }
        app.last_ms = app.last_ms.max(now);
        for id in store_ids {
            if app.items.len() >= MAX_ITEMS_PER_APP && !app.items.contains_key(id) {
                break;
            }
            let b = app.items.entry(id.clone()).or_default();
            if *b | bits(access) != *b {
                *b |= bits(access);
                changed = true;
            }
        }
        if changed {
            tracing::info!(app = %app_name(&who.program), access = access.verb(), count = store_ids.len(), "keyring: app remembered (D63)");
            st.bump();
        }
        let bytes = st.sealed()?;
        st.dirty = false;
        Some(bytes)
    }

    /// The remembered apps, most recently used first, with item labels from the snapshot.
    /// `None` before the file was loaded.
    pub fn list(&self) -> Option<Vec<RememberedAppView>> {
        let st = lock(&self.st);
        if !st.loaded {
            return None;
        }
        let labels: BTreeMap<&str, &str> = st
            .snapshot
            .as_ref()
            .map(|s| {
                s.items
                    .iter()
                    .map(|i| (i.meta.id.as_str(), i.meta.label.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        let mut out: Vec<RememberedAppView> = st
            .contents
            .apps
            .iter()
            .map(|(program, a)| RememberedAppView {
                id: app_id(program),
                name: app_name(program),
                program: clean(program, 200),
                items: a
                    .items
                    .keys()
                    .filter_map(|id| labels.get(id.as_str()).map(|l| clean(l, 80)))
                    .collect(),
                item_count: u32::try_from(a.items.len()).unwrap_or(u32::MAX),
                first_approved_ms: a.first_ms,
                last_used_ms: a.last_ms,
            })
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.last_used_ms));
        Some(out)
    }

    /// Forgets the app with IPC id `id`, in RAM at once, and drops its live grants (the
    /// [`set_on_forget`](Self::set_on_forget) hook). Without a key the file follows at the next
    /// unlock.
    pub fn forget(&self, id: &str) -> Forgot {
        let (program, out) = {
            let mut st = lock(&self.st);
            let Some(program) = st.contents.apps.keys().find(|p| app_id(p) == id).cloned() else {
                return Forgot::Unknown;
            };
            st.contents.apps.remove(&program);
            st.bump();
            st.dirty = false;
            let bytes = st.sealed();
            if bytes.is_none() {
                st.pending_forget.push(program.clone());
            }
            (program, Forgot::Done(bytes))
        };
        tracing::info!(app = %app_name(&program), "keyring: remembered app removed");
        if let Some(h) = self.on_forget.get() {
            h(&program);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_service::ItemId;
    use pvault_core::secret::SecretBytes;

    fn key(b: u8) -> KeepKey {
        KeepKey::derive(&[b; 32], &[1; 16], &[2; 16])
    }

    fn who(program: &str, hash: u8) -> RememberIdentity {
        RememberIdentity {
            program: program.into(),
            exe_sha256: [hash; 32],
        }
    }

    fn snap(ids: &[&str], secrets: bool) -> KeyringSnapshot {
        KeyringSnapshot {
            items: ids
                .iter()
                .map(|id| SnapshotItem {
                    meta: ItemMeta {
                        id: ItemId::new(*id).unwrap(),
                        label: format!("Label {id}"),
                        attributes: BTreeMap::new(),
                        created: 0,
                        modified: 0,
                    },
                    secret: secrets.then(|| KeyringSecret {
                        value: SecretBytes::from_vec(b"synthetic".to_vec()),
                        content_type: "text/plain".into(),
                    }),
                })
                .collect(),
        }
    }

    /// An unlock as the daemon does it (the epoch taken first), then the vault's record checked
    /// with no record there (a fresh device).
    /// An unlock whose vault records the file's own generation (none for a fresh device).
    fn unlock(k: &KeyringKeep, key: Option<KeepKey>, file: Option<&[u8]>) {
        let _ = k.unlocked(k.open_epoch(), key, file);
        let g = k.generation();
        let _ = k.anchor_checked(k.open_epoch(), Ok((g > 0).then_some(g)));
    }

    fn set_snap(k: &KeyringKeep, s: KeyringSnapshot) {
        k.set_snapshot(k.open_epoch(), s);
    }

    /// Unlocked with the switch on and one remembered app; returns the file.
    fn enabled_keep() -> (KeyringKeep, Vec<u8>) {
        let k = KeyringKeep::new();
        unlock(&k, Some(key(9)), None);
        assert_eq!(k.enabled(), Some(false));
        k.set_enabled(true).unwrap();
        let file = k
            .remember(&who("/usr/bin/tool", 1), Access::Read, &["aa".into()], 10)
            .unwrap();
        (k, file)
    }

    #[test]
    fn file_round_trip_and_tamper_fails_closed() {
        let (_, file) = enabled_keep();
        assert!(!file.windows(4).any(|w| w == b"tool"), "sealed, not plain");
        let k = KeyringKeep::new();
        assert_eq!(k.enabled(), None, "unknown before an unlock");
        unlock(&k, Some(key(9)), Some(&file));
        assert_eq!(k.enabled(), Some(true));
        assert!(k.allows(&who("/usr/bin/tool", 1), Access::Read, "aa", 20));

        // Every single-byte change is rejected: the switch is off and nothing is remembered.
        for i in [0, 4, 6, file.len() / 2, file.len() - 1] {
            let mut bad = file.clone();
            bad[i] ^= 0x40;
            let k = KeyringKeep::new();
            unlock(&k, Some(key(9)), Some(&bad));
            assert_eq!(k.enabled(), Some(false), "byte {i}");
            assert!(!k.allows(&who("/usr/bin/tool", 1), Access::Read, "aa", 20));
            assert!(k.list().unwrap().is_empty());
        }
        // Another key (an MP changed elsewhere, or a file made by someone else): rejected too.
        let k = KeyringKeep::new();
        unlock(&k, Some(key(8)), Some(&file));
        assert_eq!(k.enabled(), Some(false));
        assert!(open(&key(8), &file).is_err());
        // A file someone wrote without the key doesn't parse as ours.
        let forged = seal(
            &key(7),
            &Contents {
                v: 1,
                keyring_until_reboot: true,
                ..Contents::default()
            },
        )
        .unwrap();
        assert_eq!(open(&key(9), &forged).unwrap_err(), FileError::Verify);
    }

    #[test]
    fn remembered_access_kinds_items_and_exe_hash() {
        let (k, _) = enabled_keep();
        let t = who("/usr/bin/tool", 1);
        assert!(k.allows(&t, Access::Read, "aa", 11));
        assert!(!k.allows(&t, Access::Write, "aa", 11), "read only");
        assert!(!k.allows(&t, Access::Read, "bb", 11), "a new item asks");
        assert!(!k.allows(&who("/usr/bin/other", 1), Access::Read, "aa", 11));
        assert!(
            !k.allows(&who("/usr/bin/tool", 2), Access::Read, "aa", 11),
            "exe changed"
        );
        // Created items are the app's own.
        k.remember(&t, Access::Create, &["cc".into()], 12).unwrap();
        for a in [Access::Read, Access::Write, Access::Delete] {
            assert!(k.allows(&t, a, "cc", 13));
        }
        assert!(!k.allows(&t, Access::Create, "cc", 13));
        // An approval of the updated exe starts it over.
        k.remember(&who("/usr/bin/tool", 2), Access::Read, &["bb".into()], 14)
            .unwrap();
        assert!(!k.allows(&who("/usr/bin/tool", 2), Access::Read, "aa", 15));
        assert!(k.allows(&who("/usr/bin/tool", 2), Access::Read, "bb", 15));
    }

    #[test]
    fn switch_off_keeps_apps_unused_and_adds_none() {
        let (k, _) = enabled_keep();
        let t = who("/usr/bin/tool", 1);
        let file = k.set_enabled(false).unwrap();
        assert!(!k.allows(&t, Access::Read, "aa", 20));
        assert!(k.remember(&t, Access::Read, &["bb".into()], 20).is_none());
        assert_eq!(k.list().unwrap().len(), 1, "kept");
        let k2 = KeyringKeep::new();
        unlock(&k2, Some(key(9)), Some(&file));
        assert_eq!(k2.enabled(), Some(false));
        k2.set_enabled(true).unwrap();
        assert!(k2.allows(&t, Access::Read, "aa", 21), "used again once on");
    }

    #[test]
    fn locks_that_keep_it_open_and_ones_that_close_it() {
        for (reason, keeps) in [
            (LockReason::Idle, true),
            (LockReason::ScreenLocked, true),
            (LockReason::Suspend, true),
            (LockReason::MpExpired, true),
            (LockReason::User, false),
            (LockReason::Shutdown, false),
            (LockReason::SessionEnded, false),
            (LockReason::LoggedOut, false),
        ] {
            let (k, _) = enabled_keep();
            set_snap(&k, snap(&["aa"], true));
            assert_eq!(k.vault_locked(reason).0, keeps, "{reason:?}");
            assert_eq!(k.is_held(), keeps);
            assert_eq!(k.snapshot().is_some(), keeps);
            if keeps {
                // A late refresh doesn't replace what is kept.
                set_snap(&k, snap(&["zz"], true));
                assert_eq!(k.snapshot().unwrap().items[0].meta.id.as_str(), "aa");
                assert!(k.close());
                assert!(!k.is_held() && k.snapshot().is_none());
            }
        }
        // Switch off, or no complete snapshot: closed.
        let k = KeyringKeep::new();
        unlock(&k, Some(key(9)), None);
        set_snap(&k, snap(&["aa"], false));
        assert!(!k.vault_locked(LockReason::Idle).0);
        let (k, _) = enabled_keep();
        set_snap(&k, snap(&["aa"], false));
        assert!(!k.vault_locked(LockReason::Idle).0);
        let (k, _) = enabled_keep();
        assert!(!k.vault_locked(LockReason::Idle).0, "no snapshot yet");
    }

    #[test]
    fn turning_off_drops_the_secrets_at_once() {
        let (k, _) = enabled_keep();
        set_snap(&k, snap(&["aa"], true));
        k.set_enabled(false).unwrap();
        let s = k.snapshot().unwrap();
        assert!(s.items.iter().all(|i| i.secret.is_none()));
        assert_eq!(
            s.items[0].meta.label, "Label aa",
            "labels stay for the list"
        );
    }

    #[test]
    fn list_and_forget() {
        let (k, _) = enabled_keep();
        set_snap(&k, snap(&["aa"], true));
        k.remember(
            &who("/usr/bin/other", 3),
            Access::Read,
            &["aa".into(), "gone".into()],
            30,
        )
        .unwrap();
        let l = k.list().unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].program, "/usr/bin/other", "most recent first");
        assert_eq!(l[0].name, "other");
        assert_eq!(l[0].items, vec!["Label aa".to_owned()]);
        assert_eq!(l[0].item_count, 2);
        assert_eq!(l[1].first_approved_ms, 10);
        let id = l[0].id.clone();
        let Forgot::Done(Some(file)) = k.forget(&id) else {
            panic!()
        };
        assert_eq!(k.forget(&id), Forgot::Unknown);
        assert!(!k.allows(&who("/usr/bin/other", 3), Access::Read, "aa", 31));
        let k2 = KeyringKeep::new();
        unlock(&k2, Some(key(9)), Some(&file));
        assert_eq!(k2.list().unwrap().len(), 1);
    }

    #[test]
    fn rekey_after_an_mp_change() {
        let (k, _) = enabled_keep();
        let file = k.rekey(key(5)).unwrap();
        let k2 = KeyringKeep::new();
        unlock(&k2, Some(key(5)), Some(&file));
        assert_eq!(k2.enabled(), Some(true));
        assert_eq!(k2.list().unwrap().len(), 1);
    }

    #[test]
    fn without_a_key_the_feature_is_off() {
        let k = KeyringKeep::new();
        unlock(&k, None, None);
        assert_eq!(k.enabled(), None);
        assert!(k.set_enabled(true).is_err());
        assert!(k.list().is_none());
    }

    // Review R1 (D63 rollback): an older sealed file (same KEK) restored by a same-uid process
    // must not turn the switch back on without the MP, nor bring back a forgotten app.
    #[test]
    fn rollback_to_an_older_file_fails_closed() {
        let (k, old) = enabled_keep(); // switch on, /usr/bin/tool remembered
        let id = k.list().unwrap()[0].id.clone();
        assert!(matches!(k.forget(&id), Forgot::Done(Some(_))));
        let _now = k.set_enabled(false).unwrap(); // the owner's current file: off, no apps
        let recorded = k.anchor_due().expect("the vault's record is behind");
        k.anchor_written(recorded);
        // Attacker restores `old`; next boot (a new daemon): the vault's record is newer.
        let k2 = KeyringKeep::new();
        assert!(
            k2.unlocked(k2.open_epoch(), Some(key(9)), Some(&old))
                .is_none()
        );
        assert!(
            !k2.allows(&who("/usr/bin/tool", 1), Access::Read, "aa", 99),
            "nothing is used before the record was checked"
        );
        let fixed = k2
            .anchor_checked(k2.open_epoch(), Ok(Some(recorded)))
            .expect("a new file is saved");
        assert_eq!(
            k2.enabled(),
            Some(false),
            "rollback re-enabled the switch without the MP"
        );
        assert!(
            !k2.allows(&who("/usr/bin/tool", 1), Access::Read, "aa", 99),
            "forgotten app is back"
        );
        assert!(k2.list().unwrap().is_empty());
        // The new file is above the record, and the record follows it.
        let g = k2.anchor_due().unwrap();
        assert!(g > recorded);
        let k3 = KeyringKeep::new();
        k3.unlocked(k3.open_epoch(), Some(key(9)), Some(&fixed));
        assert!(k3.anchor_checked(k3.open_epoch(), Ok(Some(g))).is_none());
        assert_eq!(k3.enabled(), Some(false));
        // A record that doesn't parse fails closed too.
        let k4 = KeyringKeep::new();
        k4.unlocked(k4.open_epoch(), Some(key(9)), Some(&old));
        assert!(k4.anchor_checked(k4.open_epoch(), Err(())).is_some());
        assert_eq!(k4.enabled(), Some(false));
    }

    // While the daemon runs, a rollback is caught at the next unlock without the vault.
    // Review 6: the record removed from the vault (it was ordinary vault data) must not let an
    // older file through: a changed file (g > 0) with no record, not made by this daemon run,
    // fails closed. Our own file whose record write is still due passes.
    #[test]
    fn missing_record_for_a_changed_file_fails_closed() {
        let (_, old) = enabled_keep();
        let k = KeyringKeep::new();
        k.unlocked(k.open_epoch(), Some(key(9)), Some(&old));
        assert!(k.anchor_checked(k.open_epoch(), Ok(None)).is_some());
        assert_eq!(
            k.enabled(),
            Some(false),
            "a missing record re-enabled the switch"
        );
        assert!(k.list().unwrap().is_empty());
        // This daemon's own change, its record not written yet: still fine.
        let (k2, _) = enabled_keep();
        assert!(k2.anchor_checked(k2.open_epoch(), Ok(None)).is_none());
        assert_eq!(k2.enabled(), Some(true));
        // A fresh device (no file yet, g = 0) with no record: fine.
        let k3 = KeyringKeep::new();
        k3.unlocked(k3.open_epoch(), Some(key(9)), None);
        assert!(k3.anchor_checked(k3.open_epoch(), Ok(None)).is_none());
    }

    #[test]
    fn rollback_within_one_daemon_run_fails_closed() {
        let (k, old) = enabled_keep();
        k.set_enabled(false).unwrap();
        k.vault_locked(LockReason::User);
        let save = k.unlocked(k.open_epoch(), Some(key(9)), Some(&old));
        assert!(save.is_some(), "a new file replaces the old one");
        assert_eq!(k.enabled(), Some(false));
        assert!(k.list().unwrap().is_empty());
    }

    #[test]
    fn only_security_changes_move_the_generation() {
        let (k, _) = enabled_keep();
        k.anchor_written(k.anchor_due().unwrap());
        let t = who("/usr/bin/tool", 1);
        assert!(k.allows(&t, Access::Read, "aa", 50));
        let saved = k.vault_locked(LockReason::User).1.expect("last used saved");
        assert!(
            k.unlocked(k.open_epoch(), Some(key(9)), Some(&saved))
                .is_none()
        );
        assert_eq!(k.anchor_due(), None, "last-used times don't move it");
        let (k, _) = enabled_keep();
        k.anchor_written(k.anchor_due().unwrap());
        k.remember(&t, Access::Read, &["aa".into()], 60).unwrap();
        assert_eq!(k.anchor_due(), None, "nothing new remembered");
        k.remember(&t, Access::Write, &["aa".into()], 61).unwrap();
        assert!(k.anchor_due().is_some(), "a new access kind");
    }

    // Review R3: a snapshot refresh that finishes after an explicit Lock (close) must not be
    // installed, so no decrypted Keyring secret sits in RAM after the Lock (TM-R19).
    #[test]
    fn snapshot_set_after_close_is_dropped() {
        let (k, _) = enabled_keep();
        set_snap(&k, snap(&["aa"], true));
        // refresh_keep took the epoch (and checked `daemon.vault()`) before the lock…
        let e = k.open_epoch();
        assert!(!k.vault_locked(LockReason::User).0);
        // …then calls set_snapshot.
        k.set_snapshot(e, snap(&["aa"], true));
        assert!(
            k.snapshot().is_none(),
            "secrets kept after an explicit Lock"
        );
        // Same after the switch is turned off: no secrets come back.
        let (k, _) = enabled_keep();
        let e = k.open_epoch();
        k.set_enabled(false).unwrap();
        k.set_snapshot(e, snap(&["aa"], true));
        assert!(
            k.snapshot()
                .is_none_or(|s| s.items.iter().all(|i| i.secret.is_none()))
        );
        // And an unlock whose key arrives after a lock doesn't open the keep again.
        let (k, _) = enabled_keep();
        let e = k.open_epoch();
        k.close();
        assert!(k.unlocked(e, Some(key(9)), None).is_none());
        assert!(k.set_enabled(true).is_err(), "no key was put back");
    }

    #[test]
    fn forget_without_a_key_applies_now_and_reaches_the_file_at_the_unlock() {
        let (k, file) = enabled_keep();
        let id = k.list().unwrap()[0].id.clone();
        k.close();
        assert_eq!(k.forget(&id), Forgot::Done(None));
        assert!(!k.allows(&who("/usr/bin/tool", 1), Access::Read, "aa", 99));
        let save = k.unlocked(k.open_epoch(), Some(key(9)), Some(&file));
        let save = save.expect("merged and saved");
        assert!(k.list().unwrap().is_empty());
        let k2 = KeyringKeep::new();
        unlock(&k2, Some(key(9)), Some(&save));
        assert!(k2.list().unwrap().is_empty());
    }

    #[test]
    fn forget_tells_the_hook() {
        let (k, _) = enabled_keep();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        k.set_on_forget(Arc::new(move |p| lock(&s).push(p.to_owned())));
        let id = k.list().unwrap()[0].id.clone();
        k.forget(&id);
        assert_eq!(*lock(&seen), vec!["/usr/bin/tool".to_owned()]);
    }

    #[test]
    fn anchor_record_round_trip() {
        assert_eq!(parse_anchor(&anchor_body(42)), Some(42));
        assert_eq!(parse_anchor("generation x"), None);
        assert_eq!(parse_anchor(""), None);
        assert!(anchor_title(&[0xab; 16]).contains("abababababababab"));
        assert_eq!(
            app_name("flatpak:org.example.Tool:/app/bin/tool"),
            "org.example.Tool"
        );
    }
}
