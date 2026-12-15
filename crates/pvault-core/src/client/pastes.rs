//! Pastes (D72): the paste-root grant (api.md §18.3, crypto §23.2), sending (create, parts, complete;
//! resumable), reading (list, get, take, blob), changing (pin, lifetime, delete), "Save to vault", the
//! vault-secret match (crypto §23.7) and the socket's auth message (api §18.5).
//!
//! State lives in RAM only ([`PasteSession`]): the opened root, the last list, the opened records,
//! the ids taken or deleted in this session and the match set. [`Client::lock`] (and every other way
//! the unlock ends) drops all of it.
//!
//! Order of use: [`Client::ensure_paste_root`] once per unlock (it verifies the stored grant against
//! the verified account chain, or creates one), then the rest.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::Client;
use super::attachments::PART_SIZE;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::http::Call;
use super::items::ItemEdit;
use super::sync::open_details;
use super::transport::{Method, Transport};
use super::wire::{UploadWire, b64, b64_arr};
use crate::encoding::{DeviceId, VaultId};
use crate::keys::UserKeyBundle;
use crate::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, Overview, OverviewBody, SecureNoteDetails,
};
use crate::paste::{
    DEFAULT_MAX_FILE_BYTES, FileKey, MAX_FILE_BYTES_CEILING, MAX_LIFETIME_MS, MIN_LIFETIME_MS,
    MatchSet, MatchSetBuilder, PasteAd, PasteBody, PasteContent, PasteError, PasteFile,
    PasteFileContext, PasteHeader, PasteId, PasteRootContext, PasteRootGrant, PasteRootKey,
    PasteSource, SECRET_LIFETIME_MS, VerifiedPasteRoot, collect_match_values, decode_paste_body,
    decrypt_paste_file, encode_paste_body, encrypt_paste_file, is_expired, next_root_epoch,
    open_paste, open_paste_root, seal_paste_record, seal_paste_root, sort_headers,
    verify_paste_root, ws_auth_message,
};
use crate::rng::OsRng;
use crate::secret::{SecretBytes, SecretString};

// --- wire -----------------------------------------------------------------------------------------

/// `GET/PUT /v1/paste-root` and the `paste_root` field of `rotate-keys` (api §18.3).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteRootWire {
    /// The user key epoch the grant is sealed to.
    pub user_key_epoch: u32,
    /// The root epoch.
    pub paste_root_epoch: u32,
    /// The 1168 B grant.
    #[serde(with = "b64")]
    pub grant: Vec<u8>,
    /// The 64 B signature.
    #[serde(with = "b64")]
    pub sig: Vec<u8>,
}

impl core::fmt::Debug for PasteRootWire {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasteRootWire")
            .field("user_key_epoch", &self.user_key_epoch)
            .field("paste_root_epoch", &self.paste_root_epoch)
            .finish_non_exhaustive()
    }
}

impl From<&PasteRootGrant> for PasteRootWire {
    fn from(g: &PasteRootGrant) -> Self {
        Self {
            user_key_epoch: g.user_key_epoch,
            paste_root_epoch: g.paste_root_epoch,
            grant: g.grant().to_vec(),
            sig: g.sig().to_vec(),
        }
    }
}

impl PasteRootWire {
    fn grant(&self) -> core::result::Result<PasteRootGrant, PasteError> {
        PasteRootGrant::from_parts(
            self.user_key_epoch,
            self.paste_root_epoch,
            &self.grant,
            &self.sig,
        )
    }
}

#[derive(Deserialize)]
struct ListWire {
    seq: u64,
    pastes: Vec<PasteHeader>,
}

#[derive(Deserialize)]
struct HeaderWire {
    header: PasteHeader,
}

#[derive(Deserialize)]
struct WithRecordWire {
    header: PasteHeader,
    #[serde(with = "b64")]
    record: Vec<u8>,
}

#[derive(Deserialize)]
struct CreatedWire {
    header: PasteHeader,
    #[serde(default)]
    received: Option<u64>,
}

// --- public types ---------------------------------------------------------------------------------

/// The state of the account's paste root, as this device sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteRootStatus {
    /// No grant exists yet; [`Client::ensure_paste_root`] creates one.
    Missing,
    /// Verified and open in this session.
    Ready {
        /// The root epoch.
        paste_root_epoch: u32,
        /// The user key epoch it is sealed to.
        user_key_epoch: u32,
    },
    /// Verified, but sealed to an older user key epoch this device can't open (a rotation that
    /// didn't re-grant it): pastes are unavailable until [`Client::reset_paste_root`].
    NeedsReset {
        /// The root epoch.
        paste_root_epoch: u32,
        /// The user key epoch it is sealed to.
        user_key_epoch: u32,
    },
}

/// What a new paste holds.
pub enum DraftContent {
    /// Text, sent as typed or copied.
    Text(SecretString),
    /// One file (images are files with an image MIME type).
    File {
        /// File name.
        name: String,
        /// MIME type (a hint).
        mime: String,
        /// The bytes.
        bytes: SecretBytes,
        /// Image width, informational.
        width: Option<u64>,
        /// Image height, informational.
        height: Option<u64>,
    },
}

impl core::fmt::Debug for DraftContent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Text(t) => f.debug_struct("Text").field("len", &t.len()).finish(),
            Self::File { bytes, .. } => f.debug_struct("File").field("len", &bytes.len()).finish(),
        }
    }
}

/// A paste to send ([`Client::prepare_paste`]). The composer's defaults (paste.md §2, §9) are the
/// caller's: lifetime 7 days, all devices, Secret off, one-time off. `Debug` shows sizes and flags
/// only.
pub struct PasteDraft {
    /// Text or file.
    pub content: DraftContent,
    /// Secret (D72 P5).
    pub secret: bool,
    /// One-time.
    pub once: bool,
    /// Pinned.
    pub pinned: bool,
    /// Lifetime in ms from now; `None` = never expires. 60 s – 366 days.
    pub lifetime_ms: Option<u64>,
    /// Target device; `None` = all my devices.
    pub target: Option<DeviceId>,
    /// Optional label.
    pub title: Option<String>,
    /// Where it came from.
    pub source: Option<PasteSource>,
    /// "Send this page".
    pub page_url: Option<String>,
    /// Apply auto-Secret (paste.md §4): a text that matches a vault secret is marked Secret.
    pub auto_secret: bool,
    /// Whether the user picked the lifetime. If not, an auto-Secret match also makes the paste
    /// one-time with a 10 min lifetime (paste.md §4).
    pub lifetime_chosen: bool,
    /// The server's `paste_max_file_bytes` (`GET /v1/meta`); `None` = the default 100 MiB.
    pub max_file_bytes: Option<u64>,
}

impl core::fmt::Debug for PasteDraft {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasteDraft")
            .field("content", &self.content)
            .field("secret", &self.secret)
            .field("once", &self.once)
            .field("pinned", &self.pinned)
            .field("lifetime_ms", &self.lifetime_ms)
            .field("targeted", &self.target.is_some())
            .field("title_len", &self.title.as_ref().map(String::len))
            .field("page_url_len", &self.page_url.as_ref().map(String::len))
            .field("auto_secret", &self.auto_secret)
            .finish_non_exhaustive()
    }
}

impl PasteDraft {
    /// A draft with the per-device defaults of paste.md §9: lifetime 7 days (not chosen by the user),
    /// all devices, Secret off, one-time off, not pinned, no auto-Secret.
    pub fn new(content: DraftContent) -> Self {
        Self {
            content,
            secret: false,
            once: false,
            pinned: false,
            lifetime_ms: Some(crate::paste::DEFAULT_LIFETIME_MS),
            target: None,
            title: None,
            source: None,
            page_url: None,
            auto_secret: false,
            lifetime_chosen: false,
            max_file_bytes: None,
        }
    }
}

/// A sealed paste, ready to upload ([`Client::upload_paste`]); keep it until the upload succeeded
/// (uploads resume). It holds the encoded body (plaintext, in a zeroizing buffer): **drop it on lock**
/// like every other paste plaintext. `Debug` shows the id and sizes only.
pub struct PreparedPaste {
    /// The new paste's id.
    pub paste_id: PasteId,
    /// Whether auto-Secret marked it Secret (the composer says why, paste.md §4).
    pub auto_secret_applied: bool,
    paste_root_epoch: u32,
    target: Option<DeviceId>,
    client_created_at: u64,
    lifetime_ms: Option<u64>,
    /// Fixed at the first upload attempt (`now + lifetime`), so a resume repeats identical fields.
    expires_at: OnceLock<Option<u64>>,
    burn: bool,
    pinned: bool,
    record: Vec<u8>,
    blob: Option<(Vec<u8>, [u8; 32])>,
    payload: SecretBytes,
}

impl core::fmt::Debug for PreparedPaste {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedPaste")
            .field("paste_id", &self.paste_id)
            .field("record_len", &self.record.len())
            .field("blob_len", &self.blob.as_ref().map(|b| b.0.len()))
            .finish_non_exhaustive()
    }
}

impl PreparedPaste {
    /// Whether it is one-time.
    pub fn one_time(&self) -> bool {
        self.burn
    }

    /// Its lifetime (ms), `None` = never expires. `expires_at` is computed from it when the upload
    /// starts, not when the paste was prepared.
    pub fn lifetime_ms(&self) -> Option<u64> {
        self.lifetime_ms
    }

    /// The `expires_at` sent with the first upload attempt; `None` before it (or `Some(None)` for a
    /// paste that never expires).
    pub fn expires_at(&self) -> Option<Option<u64>> {
        self.expires_at.get().copied()
    }

    /// §23.5 check 7 for the sender's own paste: a header the server answers must carry exactly the
    /// fields this paste was sealed with.
    fn check_own(&self, h: &PasteHeader, device: DeviceId) -> core::result::Result<(), PasteError> {
        if h.paste_id != self.paste_id {
            return Err(PasteError::IdMismatch);
        }
        if h.sender_device_id != device
            || h.target_device_id != self.target
            || h.client_created_at != self.client_created_at
            || h.burn != self.burn
            || h.paste_root_epoch != self.paste_root_epoch
        {
            return Err(PasteError::HeaderChanged);
        }
        Ok(())
    }
}

/// One step of an upload ([`Client::upload_paste_step`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadStep {
    /// Parts went up; more are missing.
    Sent {
        /// Blob bytes the server has now.
        sent: u64,
        /// The blob's length.
        total: u64,
    },
    /// Complete: the header (the paste shows in this device's list).
    Done(PasteHeader),
}

/// An opened paste: its header and decrypted body, in RAM until lock. `Debug` shows ids and sizes.
pub struct PastePlain {
    /// The header (taken pastes carry `taken: true`).
    pub header: PasteHeader,
    /// The decrypted body.
    pub body: PasteBody,
}

impl core::fmt::Debug for PastePlain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PastePlain")
            .field("paste_id", &self.header.paste_id)
            .field("record_size", &self.header.record_size)
            .field("blob_size", &self.header.blob_size)
            .field("body", &self.body)
            .finish()
    }
}

/// One list entry's state on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteState {
    /// Not fetched yet ([`Client::open_paste`]; one-time pastes only by [`Client::take_paste`]).
    NotOpened,
    /// Opened: [`Client::cached_paste`] has it.
    Opened,
    /// Can't be read here (another root epoch, a record or body that fails the checks): shown as
    /// "unreadable paste", never partially. The code says why.
    Unreadable(&'static str),
}

/// One entry of [`PasteList`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasteListEntry {
    /// The header.
    pub header: PasteHeader,
    /// Opened, not opened, or unreadable.
    pub state: PasteState,
}

/// The live pastes, in list order (pinned first, then newest first), merged with what this session
/// opened and took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasteList {
    /// The account's paste sequence at the list.
    pub seq: u64,
    /// The entries.
    pub entries: Vec<PasteListEntry>,
}

impl PasteList {
    /// Entries a client fetches after a list (paste.md §3): not opened yet, readable, not one-time.
    pub fn to_fetch(&self) -> Vec<PasteId> {
        self.entries
            .iter()
            .filter(|e| e.state == PasteState::NotOpened && !e.header.burn)
            .map(|e| e.header.paste_id)
            .collect()
    }
}

/// The `secure_note` parts "Save to vault" writes for a text paste.
fn note_parts(p: &PastePlain, now: u64, device: DeviceId) -> Result<(Overview, Details)> {
    let text = p.body.text_value().ok_or(PasteError::NotText)?;
    let mut common = CommonOverview::new(p.body.title.clone().unwrap_or_default(), now);
    common.sensitive = p.body.secret;
    common.updated_by = Some(device);
    let ov = Overview::new(common, OverviewBody::SecureNote);
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::SecureNote(SecureNoteDetails {
            body: SecretString::from_str_copy(text),
        }),
    );
    Ok((ov, det))
}

// --- session state --------------------------------------------------------------------------------

struct OpenRoot {
    verified: VerifiedPasteRoot,
    key: PasteRootKey,
}

/// Vault state the match set was built from: (vault, key epoch, head seq) of every vault.
type VaultFingerprint = Vec<(VaultId, u32, u64)>;

/// Everything pastes keep in RAM for one unlock; dropped (and wiped) on lock.
#[derive(Default)]
pub(crate) struct PasteSession {
    root: Option<OpenRoot>,
    seq: Option<u64>,
    headers: BTreeMap<PasteId, PasteHeader>,
    opened: BTreeMap<PasteId, PastePlain>,
    unreadable: BTreeMap<PasteId, &'static str>,
    gone: BTreeSet<PasteId>,
    matcher: Option<(MatchSet, VaultFingerprint)>,
}

impl PasteSession {
    #[cfg(test)]
    pub(crate) fn root_is_open(&self) -> bool {
        self.root.is_some()
    }

    /// Merges a served header into an opened paste (§23.5 check 7): `None` (no longer listed) drops
    /// it; a change of a bound field drops its plaintext and marks it unreadable. Returns whether the
    /// paste is still opened.
    fn merge_opened(&mut self, id: &PasteId, served: Option<&PasteHeader>) -> bool {
        let Some(p) = self.opened.get_mut(id) else {
            return false;
        };
        match served.map(|h| merge_header(&p.header, h)) {
            Some(Ok(h)) => {
                p.header = h;
                true
            }
            Some(Err(e)) => {
                self.opened.remove(id);
                self.unreadable.insert(*id, e.code());
                false
            }
            None => {
                self.opened.remove(id);
                false
            }
        }
    }
}

/// §23.5 check 7: from a served header only `expires_at`, `pinned` and the server's `created_at` and
/// sizes are taken; any change of a field bound in the AD is [`PasteError::HeaderChanged`]. `taken`
/// stays what this session knows.
fn merge_header(
    cached: &PasteHeader,
    served: &PasteHeader,
) -> core::result::Result<PasteHeader, PasteError> {
    if served.paste_id != cached.paste_id {
        return Err(PasteError::IdMismatch);
    }
    if served.sender_device_id != cached.sender_device_id
        || served.target_device_id != cached.target_device_id
        || served.client_created_at != cached.client_created_at
        || served.burn != cached.burn
        || served.paste_root_epoch != cached.paste_root_epoch
    {
        return Err(PasteError::HeaderChanged);
    }
    Ok(PasteHeader {
        expires_at: served.expires_at,
        pinned: served.pinned,
        created_at: served.created_at,
        record_size: served.record_size,
        blob_size: served.blob_size,
        ..cached.clone()
    })
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    // --- root (§23.2, api §18.3) ------------------------------------------------------------------

    /// `GET /v1/paste-root`, verified against the verified account chain (sync first) and opened when
    /// it is sealed to the current user key epoch. A grant whose signature doesn't verify is an error
    /// (never opened, never written under). A verified grant below this device's paste-root epoch HWM
    /// is [`PasteError::RootRollback`] (crypto §23.5 check 6): the root is closed, nothing is sealed or
    /// opened, the vault stays unlocked; raise the `rollback_detected` alert
    /// ([`Error::is_rollback_detected`]). Every successful verification raises the HWM in
    /// [`device_state`](Self::device_state): persist it afterwards.
    pub async fn paste_root_status(&mut self) -> Result<PasteRootStatus> {
        self.account()?;
        self.ensure_fresh().await?;
        let wire = match self
            .call_json::<PasteRootWire>(Call::get("/v1/paste-root"), "paste root")
            .await
        {
            Err(e) if e.is_api("not_found") => {
                self.paste.root = None;
                return Ok(PasteRootStatus::Missing);
            }
            other => other?,
        };
        self.accept_root(&wire)
    }

    fn accept_root(&mut self, wire: &PasteRootWire) -> Result<PasteRootStatus> {
        let verified = match wire
            .grant()
            .and_then(|g| verify_paste_root(&g, &self.device.account_id, &self.device.verifier))
        {
            Ok(v) => v,
            Err(e) => {
                // Fail closed: nothing is sealed or opened under any root until a good grant verifies.
                self.paste.root = None;
                return Err(e.into());
            }
        };
        verified.raise_hwm(&mut self.device.verifier);
        let (paste_root_epoch, user_key_epoch) =
            (verified.paste_root_epoch(), verified.user_key_epoch());
        if !verified.is_current() {
            self.paste.root = None;
            return Ok(PasteRootStatus::NeedsReset {
                paste_root_epoch,
                user_key_epoch,
            });
        }
        let key = open_paste_root(&verified, self.account()?.bundle.user_kp())?;
        self.set_root(verified, key);
        Ok(PasteRootStatus::Ready {
            paste_root_epoch,
            user_key_epoch,
        })
    }

    fn set_root(&mut self, verified: VerifiedPasteRoot, key: PasteRootKey) {
        let reset = self
            .paste
            .root
            .as_ref()
            .is_some_and(|r| r.verified.paste_root_epoch() != verified.paste_root_epoch());
        if reset {
            // Pastes of the old root are gone on the server and can't be read under the new one.
            self.paste.opened.clear();
            self.paste.headers.clear();
            self.paste.unreadable.clear();
        }
        self.paste.root = Some(OpenRoot { verified, key });
    }

    /// Makes sure a verified, open paste root exists (crypto §23.2): fetch + verify + open, or, when
    /// none exists, create one (`paste_root_epoch = 1`). A concurrent creation that wins (`409
    /// paste_root_exists`) is fetched and used instead. Returns the root epoch. A root sealed to an
    /// older user key epoch is [`PasteError::RootStaleEpoch`]: only [`reset_paste_root`](Self::reset_paste_root)
    /// helps.
    pub async fn ensure_paste_root(&mut self) -> Result<u32> {
        if let Some(r) = &self.paste.root {
            return Ok(r.verified.paste_root_epoch());
        }
        match self.paste_root_status().await? {
            PasteRootStatus::Ready {
                paste_root_epoch, ..
            } => Ok(paste_root_epoch),
            PasteRootStatus::NeedsReset { .. } => Err(PasteError::RootStaleEpoch.into()),
            PasteRootStatus::Missing => {
                // 1 on a device without a HWM; above the HWM otherwise (a server that lost its root
                // is a restore, crypto §23.5 check 6).
                let first = next_root_epoch(None, self.device.verifier.paste_root_epoch)?;
                match self.put_new_root(first).await {
                    Err(e) if e.is_api("paste_root_exists") => {
                        match self.paste_root_status().await? {
                            PasteRootStatus::Ready {
                                paste_root_epoch, ..
                            } => Ok(paste_root_epoch),
                            PasteRootStatus::NeedsReset { .. } => {
                                Err(PasteError::RootStaleEpoch.into())
                            }
                            // Still none: the server refused this epoch for a creation.
                            PasteRootStatus::Missing => Err(e),
                        }
                    }
                    other => other,
                }
            }
        }
    }

    /// Reset (crypto §23.2): a new `PasteRootKey` at `max(stored epoch, this device's HWM) + 1`
    /// ([`next_root_epoch`]); the server deletes every paste of older root epochs. Works from a
    /// [`PasteRootStatus::NeedsReset`] state and from a [`PasteError::RootRollback`] (a restored
    /// server whose root is below the HWM): the stored grant is never opened, only its epoch read.
    /// An epoch the server would refuse (more than 65 536 above the stored one, or `u32::MAX`) is
    /// [`PasteError::EpochOutOfRange`] before anything is sent. Returns the new root epoch.
    pub async fn reset_paste_root(&mut self) -> Result<u32> {
        self.account()?;
        self.ensure_fresh().await?;
        let stored = match self
            .call_json::<PasteRootWire>(Call::get("/v1/paste-root"), "paste root")
            .await
        {
            Err(e) if e.is_api("not_found") => None,
            other => Some(other?.paste_root_epoch),
        };
        let next = next_root_epoch(stored, self.device.verifier.paste_root_epoch)?;
        let epoch = self.put_new_root(next).await?;
        self.paste.opened.clear();
        self.paste.headers.clear();
        self.paste.unreadable.clear();
        self.paste.seq = None;
        Ok(epoch)
    }

    /// Draws a root key, seals and signs it for `paste_root_epoch` under the current user keys, `PUT`s
    /// it and keeps it open.
    async fn put_new_root(&mut self, paste_root_epoch: u32) -> Result<u32> {
        // Never seal below the HWM (§23.5 check 6): a missing or older stored root is a rollback.
        if self
            .device
            .verifier
            .paste_root_epoch
            .is_some_and(|hwm| paste_root_epoch < hwm)
        {
            self.paste.root = None;
            return Err(PasteError::RootRollback.into());
        }
        self.ensure_fresh().await?;
        let a = self.account()?;
        let key = PasteRootKey::random(&mut OsRng)?;
        let ctx = PasteRootContext {
            account_id: self.device.account_id,
            user_key_epoch: a.user_key_epoch,
            paste_root_epoch,
        };
        let grant = seal_paste_root(
            &key,
            &ctx,
            a.bundle.user_kp().public_key(),
            a.bundle.user_sign_kp(),
            &mut OsRng,
        )?;
        let wire = PasteRootWire::from(&grant);
        self.call(
            Call::new(Method::Put, "/v1/paste-root")
                .json(&wire)?
                .idem()?,
        )
        .await?;
        // Our own grant, checked like a served one: it must verify against the verified chain.
        let verified = verify_paste_root(&grant, &self.device.account_id, &self.device.verifier)?;
        if !verified.is_current() {
            return Err(PasteError::RootStaleEpoch.into());
        }
        verified.raise_hwm(&mut self.device.verifier);
        self.set_root(verified, key);
        Ok(paste_root_epoch)
    }

    /// Right before a rotation is built (api §18.3 rule): re-fetches and verifies the stored grant, so
    /// the rotation carries the root the server holds now. Any error leaves the field out.
    pub(crate) async fn refresh_paste_root_for_rotation(&mut self) {
        if !matches!(
            self.paste_root_status().await,
            Ok(PasteRootStatus::Ready { .. })
        ) {
            self.paste.root = None;
        }
    }

    /// The `paste_root` field of `POST /v1/account/rotate-keys` (api §18.3): the **same** root key
    /// re-sealed to the next user key pair and signed by it, same root epoch. `None` when no root is
    /// open or anything fails (the field is then left out; the rotation never fails over it).
    pub(crate) fn paste_root_for_rotation(
        &self,
        next: &UserKeyBundle,
        next_user_key_epoch: u32,
    ) -> Option<PasteRootWire> {
        let r = self.paste.root.as_ref()?;
        let ctx = PasteRootContext {
            account_id: self.device.account_id,
            user_key_epoch: next_user_key_epoch,
            paste_root_epoch: r.verified.paste_root_epoch(),
        };
        seal_paste_root(
            &r.key,
            &ctx,
            next.user_kp().public_key(),
            next.user_sign_kp(),
            &mut OsRng,
        )
        .ok()
        .map(|g| PasteRootWire::from(&g))
    }

    /// After a committed rotation: the stored grant is now for the new epoch; drop the open root so
    /// the next use verifies the re-grant (the key, and so every opened paste, stays the same).
    pub(crate) fn paste_after_rotation(&mut self) {
        self.paste.root = None;
        self.paste.matcher = None;
    }

    pub(crate) fn drop_paste_state(&mut self) {
        self.paste = PasteSession::default();
    }

    fn root(&self) -> core::result::Result<&OpenRoot, PasteError> {
        self.paste.root.as_ref().ok_or(PasteError::NoRoot)
    }

    // --- sending ----------------------------------------------------------------------------------

    /// Seals a paste (record and, for a file, the blob) under the open root. Applies auto-Secret when
    /// the draft asks for it (crypto §23.7). Refuses a file above the server's limit before encrypting
    /// it.
    pub fn prepare_paste(&mut self, draft: PasteDraft) -> Result<PreparedPaste> {
        let PasteDraft {
            content,
            mut secret,
            mut once,
            pinned,
            mut lifetime_ms,
            target,
            title,
            source,
            page_url,
            auto_secret,
            lifetime_chosen,
            max_file_bytes,
        } = draft;
        self.root()?;
        let mut auto_secret_applied = false;
        if auto_secret
            && !secret
            && let DraftContent::Text(t) = &content
            && self.matches_vault_secret(t.expose_secret())?
        {
            secret = true;
            auto_secret_applied = true;
            if !lifetime_chosen {
                once = true;
                lifetime_ms = Some(SECRET_LIFETIME_MS);
            }
        }
        if lifetime_ms.is_some_and(|l| !(MIN_LIFETIME_MS..=MAX_LIFETIME_MS).contains(&l)) {
            return Err(PasteError::InvalidLifetime.into());
        }
        let account_id = self.device.account_id;
        let paste_id = PasteId::random(&mut OsRng)?;
        let mut blob = None;
        let content = match content {
            DraftContent::Text(t) => PasteContent::Text(t),
            DraftContent::File {
                name,
                mime,
                bytes,
                width,
                height,
            } => {
                let limit = max_file_bytes
                    .unwrap_or(DEFAULT_MAX_FILE_BYTES)
                    .min(MAX_FILE_BYTES_CEILING);
                if bytes.len() as u64 > limit {
                    return Err(PasteError::FileTooLarge.into());
                }
                let key = FileKey::random(&mut OsRng)?;
                let ctx = PasteFileContext {
                    account_id,
                    paste_id,
                };
                let (b, summary) =
                    encrypt_paste_file(&key, &ctx, bytes.expose_secret(), &mut OsRng)?;
                blob = Some((b, summary.blob_hash));
                PasteContent::File(PasteFile {
                    name,
                    mime,
                    size: summary.plaintext_len,
                    chunk_size: u64::from(summary.chunk_size),
                    blob_hash: summary.blob_hash,
                    key,
                    width,
                    height,
                    extra: Default::default(),
                })
            }
        };
        let body = PasteBody {
            content,
            secret,
            source,
            page_url,
            title,
            ..PasteBody::text(SecretString::from_str_copy(""), secret)
        };
        let payload = encode_paste_body(&body)?;
        let now = self.config.now();
        let root = self.root()?;
        let ad = PasteAd {
            account_id,
            paste_id,
            paste_root_epoch: root.verified.paste_root_epoch(),
            sender_device_id: self.device.device_id,
            client_created_at: now,
            flags: if once { crate::paste::FLAG_ONE_TIME } else { 0 },
            target_device_id: target,
        };
        let record = seal_paste_record(&root.key, &ad, payload.expose_secret(), &mut OsRng)?;
        Ok(PreparedPaste {
            paste_id,
            auto_secret_applied,
            paste_root_epoch: ad.paste_root_epoch,
            target,
            client_created_at: now,
            lifetime_ms,
            expires_at: OnceLock::new(),
            burn: once,
            pinned,
            record,
            blob,
            payload,
        })
    }

    /// Uploads a prepared paste (api §18.4): create (a repeat answers with what the server already
    /// has), the missing 8 MiB parts, complete. Returns the complete header; the paste then shows in
    /// this device's list at once. After a failure, call it again with the same [`PreparedPaste`]:
    /// only what the server lacks is sent. `409 paste_root_epoch` means another device reset the root:
    /// call [`paste_root_status`](Self::paste_root_status) and prepare the paste again.
    pub async fn upload_paste(&mut self, p: &PreparedPaste) -> Result<PasteHeader> {
        loop {
            if let UploadStep::Done(h) = self.upload_paste_step(p, usize::MAX).await? {
                return Ok(h);
            }
        }
    }

    /// One step of [`upload_paste`](Self::upload_paste): the create (a repeat answers with what the
    /// server already has), then at most `max_parts` of the missing 8 MiB parts, then the complete
    /// once nothing is missing. A client that must not hold its session for a whole file (the browser
    /// binding's one-call-at-a-time session) calls it with `max_parts = 1` until it is
    /// [`UploadStep::Done`]; other calls may run between the steps.
    pub async fn upload_paste_step(
        &mut self,
        p: &PreparedPaste,
        max_parts: usize,
    ) -> Result<UploadStep> {
        #[derive(Serialize)]
        struct Create<'a> {
            paste_id: PasteId,
            paste_root_epoch: u32,
            #[serde(skip_serializing_if = "Option::is_none")]
            target_device_id: Option<DeviceId>,
            client_created_at: u64,
            expires_at: Option<u64>,
            burn: bool,
            pinned: bool,
            #[serde(with = "b64")]
            record: &'a [u8],
            #[serde(skip_serializing_if = "Option::is_none")]
            blob_size: Option<u64>,
        }
        #[derive(Serialize)]
        struct Complete {
            #[serde(with = "b64_arr")]
            blob_hash: [u8; 32],
        }
        self.ensure_fresh().await?;
        let id = p.paste_id;
        let device = self.device.device_id;
        let now = self.config.now();
        let expires_at = *p
            .expires_at
            .get_or_init(|| p.lifetime_ms.map(|l| now.saturating_add(l)));
        let created: CreatedWire = self
            .call_json(
                Call::post("/v1/pastes")
                    .json(&Create {
                        paste_id: id,
                        paste_root_epoch: p.paste_root_epoch,
                        target_device_id: p.target,
                        client_created_at: p.client_created_at,
                        expires_at,
                        burn: p.burn,
                        pinned: p.pinned,
                        record: &p.record,
                        blob_size: p.blob.as_ref().map(|b| b.0.len() as u64),
                    })?
                    .idem()?,
                "paste create",
            )
            .await?;
        p.check_own(&created.header, device)?;
        let header = match (&p.blob, created.header.created_at) {
            (None, _) | (Some(_), Some(_)) => created.header,
            (Some((blob, hash)), None) => {
                let received = usize::try_from(created.received.unwrap_or(0))
                    .map_err(|_| Error::Protocol("received"))?;
                if received % PART_SIZE != 0 && received != blob.len() {
                    return Err(Error::Protocol("received is not at a part boundary"));
                }
                let first = if received >= blob.len() {
                    usize::MAX
                } else {
                    received / PART_SIZE
                };
                let parts = blob.len().div_ceil(PART_SIZE);
                let mut sent_to = first;
                for (n, part) in blob
                    .chunks(PART_SIZE)
                    .enumerate()
                    .skip(first)
                    .take(max_parts)
                {
                    self.ensure_fresh().await?;
                    let _: UploadWire = self
                        .call_json(
                            Call::new(Method::Put, format!("/v1/pastes/{id}/parts/{n}"))
                                .raw(part.to_vec(), "application/octet-stream"),
                            "paste part",
                        )
                        .await?;
                    sent_to = n + 1;
                }
                if first != usize::MAX && sent_to < parts {
                    return Ok(UploadStep::Sent {
                        sent: (sent_to * PART_SIZE) as u64,
                        total: blob.len() as u64,
                    });
                }
                let done: HeaderWire = self
                    .call_json(
                        Call::post(format!("/v1/pastes/{id}/complete"))
                            .json(&Complete { blob_hash: *hash })?,
                        "paste complete",
                    )
                    .await?;
                done.header
            }
        };
        p.check_own(&header, device)?;
        let mut header = header;
        header.taken = false;
        let body = decode_paste_body(p.payload.expose_secret())?;
        self.paste.headers.insert(id, header.clone());
        self.paste.opened.insert(
            id,
            PastePlain {
                header: header.clone(),
                body,
            },
        );
        Ok(UploadStep::Done(header))
    }

    // --- reading ----------------------------------------------------------------------------------

    /// `GET /v1/pastes`, with the §23.5 checks: pastes taken or deleted in this session and pastes
    /// expired by the device clock (+ 2 min) are left out; pastes of another root epoch are listed as
    /// unreadable. Merged with what this session opened (and the one-time pastes it took), sorted.
    pub async fn list_pastes(&mut self) -> Result<PasteList> {
        let root_epoch = self.root()?.verified.paste_root_epoch();
        self.ensure_fresh().await?;
        let w: ListWire = self.call_json(Call::get("/v1/pastes"), "pastes").await?;
        let now = self.config.now();
        let s = &mut self.paste;
        let mut headers = BTreeMap::new();
        for mut h in w.pastes {
            // `taken` comes only from a take answer (§23.5 check 7).
            h.taken = false;
            if s.gone.contains(&h.paste_id) || is_expired(&h, now) {
                continue;
            }
            if h.paste_root_epoch != root_epoch {
                s.unreadable
                    .insert(h.paste_id, PasteError::RootEpochMismatch.code());
            }
            headers.insert(h.paste_id, h);
        }
        // Opened pastes take only the unbound metadata from the server (§23.5 check 7); ones it no
        // longer lists are dropped, except the one-time pastes this session took (gone on the server
        // by design).
        let ids: Vec<PasteId> = s.opened.keys().copied().collect();
        for id in ids {
            if s.opened.get(&id).is_some_and(|p| p.header.taken) {
                continue;
            }
            s.merge_opened(&id, headers.get(&id));
        }
        s.unreadable.retain(|id, _| headers.contains_key(id));
        s.headers = headers;
        s.seq = Some(w.seq);
        let mut all: Vec<PasteHeader> = s
            .headers
            .values()
            .map(|h| {
                s.opened
                    .get(&h.paste_id)
                    .map_or_else(|| h.clone(), |p| p.header.clone())
            })
            .collect();
        all.extend(
            s.opened
                .values()
                .filter(|p| p.header.taken)
                .map(|p| p.header.clone()),
        );
        sort_headers(&mut all);
        let entries = all
            .into_iter()
            .map(|header| {
                let id = header.paste_id;
                let state = if let Some(code) = s.unreadable.get(&id) {
                    PasteState::Unreadable(code)
                } else if s.opened.contains_key(&id) {
                    PasteState::Opened
                } else {
                    PasteState::NotOpened
                };
                PasteListEntry { header, state }
            })
            .collect();
        Ok(PasteList {
            seq: w.seq,
            entries,
        })
    }

    /// The account's paste `seq` at the last list (compare with a socket nudge's).
    pub fn paste_seq(&self) -> Option<u64> {
        self.paste.seq
    }

    /// An opened paste from this session's RAM cache.
    pub fn cached_paste(&self, paste_id: &PasteId) -> Option<&PastePlain> {
        self.paste.opened.get(paste_id)
    }

    /// Checks a served header and opens its record under the open root (§23.5 checks 2–4).
    fn open_served(&mut self, header: PasteHeader, record: &[u8]) -> Result<()> {
        let id = header.paste_id;
        let opened = {
            let root = self.root()?;
            if header.paste_root_epoch == root.verified.paste_root_epoch() {
                let ad = PasteAd::from_header(self.device.account_id, &header);
                open_paste(&root.key, &ad, record, header.blob_size.is_some())
            } else {
                Err(PasteError::RootEpochMismatch)
            }
        };
        match opened {
            Ok(body) => {
                self.paste.unreadable.remove(&id);
                self.paste.opened.insert(id, PastePlain { header, body });
                Ok(())
            }
            Err(e) => {
                self.paste.unreadable.insert(id, e.code());
                Err(e.into())
            }
        }
    }

    /// Fetches and opens one paste (`GET /v1/pastes/{id}`), or returns it from the cache. One-time
    /// pastes are [`PasteError::OneTime`]: take them.
    pub async fn open_paste(&mut self, paste_id: PasteId) -> Result<&PastePlain> {
        if self.paste.gone.contains(&paste_id) && !self.paste.opened.contains_key(&paste_id) {
            return Err(PasteError::Gone.into());
        }
        if self.paste.opened.contains_key(&paste_id) {
            return self.cached(&paste_id);
        }
        if self.paste.headers.get(&paste_id).is_some_and(|h| h.burn) {
            return Err(PasteError::OneTime.into());
        }
        self.root()?;
        self.ensure_fresh().await?;
        let w: WithRecordWire = match self
            .call_json(Call::get(format!("/v1/pastes/{paste_id}")), "paste")
            .await
        {
            Err(e) if e.is_api("paste_one_time") => return Err(PasteError::OneTime.into()),
            other => other?,
        };
        if w.header.paste_id != paste_id {
            return Err(PasteError::IdMismatch.into());
        }
        if is_expired(&w.header, self.config.now()) {
            return Err(PasteError::Expired.into());
        }
        if w.header.burn {
            return Err(PasteError::OneTime.into());
        }
        let mut header = w.header;
        header.taken = false;
        self.open_served(header, &w.record)?;
        self.cached(&paste_id)
    }

    fn cached(&self, paste_id: &PasteId) -> Result<&PastePlain> {
        self.paste
            .opened
            .get(paste_id)
            .ok_or_else(|| PasteError::UnknownPaste.into())
    }

    /// Takes a one-time paste (`POST /v1/pastes/{id}/take`): the server deletes it as it answers; the
    /// plaintext stays in this session's cache (and list) until lock or [`delete_paste`](Self::delete_paste).
    pub async fn take_paste(&mut self, paste_id: PasteId) -> Result<&PastePlain> {
        if self
            .paste
            .opened
            .get(&paste_id)
            .is_some_and(|p| p.header.taken)
        {
            return self.cached(&paste_id);
        }
        if self.paste.gone.contains(&paste_id) {
            return Err(PasteError::Gone.into());
        }
        let now = self.config.now();
        if self
            .paste
            .headers
            .get(&paste_id)
            .is_some_and(|h| is_expired(h, now))
        {
            return Err(PasteError::Expired.into());
        }
        self.root()?;
        self.ensure_fresh().await?;
        let w: WithRecordWire = self
            .call_json(Call::post(format!("/v1/pastes/{paste_id}/take")), "take")
            .await?;
        if w.header.paste_id != paste_id {
            return Err(PasteError::IdMismatch.into());
        }
        // `taken: true` is accepted only from a take answer for a one-time paste (§23.5 check 7).
        if !w.header.burn {
            return Err(PasteError::NotOneTime.into());
        }
        // Gone on the server whatever happens next: never list or open it again (§23.5 check 4).
        self.paste.gone.insert(paste_id);
        self.paste.headers.remove(&paste_id);
        if is_expired(&w.header, self.config.now()) {
            return Err(PasteError::Expired.into());
        }
        let mut header = w.header;
        header.taken = true;
        self.open_served(header, &w.record)?;
        self.cached(&paste_id)
    }

    /// Downloads and decrypts an opened file paste's blob (`GET /v1/pastes/{id}/blob`): canonical
    /// length, every chunk, nothing after the last, the body's `blob_hash` and size (§23.5 check 3).
    pub async fn download_paste_file(&mut self, paste_id: PasteId) -> Result<SecretBytes> {
        let expected = self.paste_blob_size(&paste_id)?;
        self.ensure_fresh().await?;
        let r = self
            .call(Call::get(format!("/v1/pastes/{paste_id}/blob")))
            .await?;
        if r.body.len() as u64 != expected {
            return Err(crate::attachment::AttachmentError::SizeMismatch.into());
        }
        self.decrypt_paste_blob(&paste_id, &r.body)
    }

    /// The blob length of an opened, unexpired file paste (what [`fetch_paste_blob_range`](Self::fetch_paste_blob_range) reads up to).
    pub fn paste_blob_size(&self, paste_id: &PasteId) -> Result<u64> {
        let p = self.cached(paste_id)?;
        if p.body.file_value().is_none() {
            return Err(PasteError::NotFile.into());
        }
        if is_expired(&p.header, self.config.now()) {
            return Err(PasteError::Expired.into());
        }
        Ok(p.header.blob_size.ok_or(PasteError::FileWithoutBlob)?)
    }

    /// Bytes `[from, from + len)` of an opened file paste's blob (`GET …/blob` with `Range`), still
    /// encrypted: for a client that must not hold its session for a whole download. Collect every
    /// range, then [`decrypt_paste_blob`](Self::decrypt_paste_blob) checks all of it. The answer must
    /// be exactly the bytes asked for (a `206` with them, or a `200` when that is the whole blob).
    pub async fn fetch_paste_blob_range(
        &mut self,
        paste_id: PasteId,
        from: u64,
        len: u64,
    ) -> Result<Vec<u8>> {
        let total = self.paste_blob_size(&paste_id)?;
        let end = from.checked_add(len).filter(|e| *e <= total && len > 0);
        let Some(end) = end else {
            return Err(Error::Protocol("range outside the blob"));
        };
        self.ensure_fresh().await?;
        let mut r = self
            .call(
                Call::get(format!("/v1/pastes/{paste_id}/blob"))
                    .header("range", &format!("bytes={from}-{}", end - 1)),
            )
            .await?;
        let whole = from == 0 && end == total;
        if !(r.status == 206 || (r.status == 200 && whole)) || r.body.len() as u64 != len {
            return Err(crate::attachment::AttachmentError::SizeMismatch.into());
        }
        Ok(std::mem::take(&mut r.body))
    }

    /// Decrypts a whole blob of an opened file paste, with every check of
    /// [`download_paste_file`](Self::download_paste_file) (canonical length, every chunk, the body's
    /// `blob_hash` and size).
    pub fn decrypt_paste_blob(&self, paste_id: &PasteId, blob: &[u8]) -> Result<SecretBytes> {
        if blob.len() as u64 != self.paste_blob_size(paste_id)? {
            return Err(crate::attachment::AttachmentError::SizeMismatch.into());
        }
        let p = self.cached(paste_id)?;
        let file = p.body.file_value().ok_or(PasteError::NotFile)?;
        let ctx = PasteFileContext {
            account_id: self.device.account_id,
            paste_id: *paste_id,
        };
        Ok(decrypt_paste_file(&ctx, file, blob)?)
    }

    // --- changing ---------------------------------------------------------------------------------

    /// An update answer: unbound metadata only for an opened paste (§23.5 check 7).
    fn updated(
        &mut self,
        mut header: PasteHeader,
    ) -> core::result::Result<PasteHeader, PasteError> {
        header.taken = false;
        let id = header.paste_id;
        self.paste.headers.insert(id, header.clone());
        if self.paste.opened.contains_key(&id) && !self.paste.merge_opened(&id, Some(&header)) {
            return Err(PasteError::HeaderChanged);
        }
        Ok(header)
    }

    async fn patch(&mut self, paste_id: PasteId, body: Vec<u8>) -> Result<PasteHeader> {
        self.ensure_fresh().await?;
        let w: HeaderWire = self
            .call_json(
                Call::new(Method::Patch, format!("/v1/pastes/{paste_id}")).json_bytes(body),
                "paste update",
            )
            .await?;
        if w.header.paste_id != paste_id {
            return Err(PasteError::IdMismatch.into());
        }
        Ok(self.updated(w.header)?)
    }

    /// Pins or unpins (`PATCH /v1/pastes/{id} {pinned}`).
    pub async fn set_paste_pinned(
        &mut self,
        paste_id: PasteId,
        pinned: bool,
    ) -> Result<PasteHeader> {
        #[derive(Serialize)]
        struct B {
            pinned: bool,
        }
        let body = super::wire::to_body(&B { pinned })?;
        self.patch(paste_id, body).await
    }

    /// Changes the lifetime (`PATCH /v1/pastes/{id} {expires_at}`): `Some(ms)` from now (60 s – 366
    /// days), `None` = never expires ("Keep forever").
    pub async fn set_paste_expiry(
        &mut self,
        paste_id: PasteId,
        lifetime_ms: Option<u64>,
    ) -> Result<PasteHeader> {
        #[derive(Serialize)]
        struct B {
            expires_at: Option<u64>,
        }
        if lifetime_ms.is_some_and(|l| !(MIN_LIFETIME_MS..=MAX_LIFETIME_MS).contains(&l)) {
            return Err(PasteError::InvalidLifetime.into());
        }
        let now = self.config.now();
        let body = super::wire::to_body(&B {
            expires_at: lifetime_ms.map(|l| now.saturating_add(l)),
        })?;
        self.patch(paste_id, body).await
    }

    /// Deletes a paste (`DELETE /v1/pastes/{id}`) and forgets it here. A one-time paste this session
    /// took is already gone on the server; it is only dropped from RAM.
    pub async fn delete_paste(&mut self, paste_id: PasteId) -> Result<()> {
        let taken = self
            .paste
            .opened
            .get(&paste_id)
            .is_some_and(|p| p.header.taken);
        if !taken {
            self.ensure_fresh().await?;
            self.call(Call::new(Method::Delete, format!("/v1/pastes/{paste_id}")))
                .await?;
        }
        self.paste.gone.insert(paste_id);
        self.paste.headers.remove(&paste_id);
        self.paste.opened.remove(&paste_id);
        self.paste.unreadable.remove(&paste_id);
        Ok(())
    }

    /// "Save to vault" (paste.md §5.1): a new `secure_note` in `vault_id` with the paste's title (empty
    /// when it has none) and text; a Secret paste keeps the `sensitive` flag (D24). Commit the result
    /// with [`commit`](Self::commit).
    pub fn paste_to_note(&self, paste_id: &PasteId, vault_id: VaultId) -> Result<ItemEdit> {
        self.vault(&vault_id)?;
        let p = self.cached(paste_id)?;
        let (ov, det) = note_parts(p, self.config.now(), self.device.device_id)?;
        ItemEdit::new_item(vault_id, &ov, &det)
    }

    // --- matching (§23.7) -------------------------------------------------------------------------

    fn vault_fingerprint(&self) -> Result<VaultFingerprint> {
        Ok(self
            .account()?
            .vaults
            .iter()
            .map(|(id, v)| (*id, v.key_epoch, v.head.body().seq))
            .collect())
    }

    /// Whether `text` equals a vault secret after normalisation (crypto §23.7). The first call after an
    /// unlock builds the match set (decrypting every item's details once); a sync or commit that
    /// changed items makes it stale, and the next call rebuilds it under a new `MatchKey`.
    pub fn matches_vault_secret(&mut self, text: &str) -> Result<bool> {
        let fp = self.vault_fingerprint()?;
        let fresh = self
            .paste
            .matcher
            .as_ref()
            .is_some_and(|(_, built)| *built == fp);
        if !fresh {
            self.paste.matcher = None;
            let mut b = MatchSetBuilder::new(&mut OsRng)?;
            for v in self.account()?.vaults.values() {
                for r in v.records.values() {
                    // A hint: an item that doesn't open or decode just contributes nothing.
                    if let Ok(d) = open_details(v, r) {
                        collect_match_values(&d, &mut b);
                    }
                }
            }
            self.paste.matcher = Some((b.finish(), fp));
        }
        Ok(self
            .paste
            .matcher
            .as_ref()
            .is_some_and(|(m, _)| m.matches(text)))
    }

    /// Whether the match set is built and current (for tests and diagnostics).
    pub fn vault_match_set_ready(&self) -> bool {
        match (&self.paste.matcher, self.vault_fingerprint()) {
            (Some((_, built)), Ok(fp)) => *built == fp,
            _ => false,
        }
    }

    // --- devices (api §18.5a) ---------------------------------------------------------------------

    /// `GET /v1/paste-devices` (api.md §18.5a, every role): the account's non-revoked devices as paste
    /// targets and sender names, `{device_id, name, platform}` each.
    pub async fn paste_devices(&self) -> Result<Vec<super::wire::PasteDevice>> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct W {
            devices: Vec<super::wire::PasteDevice>,
        }
        let w: W = self
            .call_json(Call::get("/v1/paste-devices"), "paste devices")
            .await?;
        Ok(w.devices)
    }

    // --- socket (api §18.5) -----------------------------------------------------------------------

    /// The bearer client's `{"t":"auth","token":…}` message for the current session token (send it
    /// first on a new socket and again after every refresh). A `web` session has no token (its cookie
    /// authenticates the upgrade): [`Error::NotSignedIn`].
    pub fn paste_ws_auth_message(&self) -> Result<Zeroizing<String>> {
        let token = self
            .session
            .as_ref()
            .and_then(|s| s.token.as_ref())
            .ok_or(Error::NotSignedIn)?;
        Ok(ws_auth_message(token.expose_secret()))
    }
}

#[cfg(test)]
#[path = "pastes_tests.rs"]
mod tests;
