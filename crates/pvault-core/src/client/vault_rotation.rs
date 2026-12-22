//! Vault key rotation (crypto §9, api.md §4.15): **light** (a new `VaultKey`, every `ItemKey`
//! re-wrapped) and **full** (also a new `ItemKey` per item, and optionally every attachment
//! re-encrypted under a new `AttachmentKey`), on its own (kind 0x00 `rotate-keys`) or together with a
//! user-key rotation (kind 0x01, [`Client::commit_rotation_with`]).
//!
//! Every record gets `revision + 1` and both parts are re-sealed: the part AD binds the revision
//! (§4.1), so a record can't keep its old parts at a new revision. A light rotation re-seals them under
//! the **same** `ItemKey`; a full one under a fresh one. Parts are re-sealed from their decrypted
//! payload bytes as they are, never decoded through the model (data-model §1.2 rule 7), so items this
//! reader can't write rotate too. Only the attachment step decodes `details`, to swap the references;
//! an item whose details this reader can't re-encode keeps its attachments.
//!
//! The rotation is one `rotate-keys` transaction: nothing is half-applied on the server. On a
//! concurrent commit (`409`) the client syncs and rebuilds the whole rotation from the new head, at
//! most [`ROTATION_RETRIES`] times.
//!
//! Items whose attachments a full rotation had to leave under their old `AttachmentKey`s are named
//! ([`SkippedAttachments`], crypto §24 G11) and can be retried later with
//! [`Client::retry_rotation_attachments`]: an ordinary signed item put at `revision + 1` under the
//! current keys, no step-up (the rotation itself is done).

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::http::Call;
use super::items::{ItemPlain, MAX_PUTS_PER_COMMIT, Put};
use super::state::{Record, VaultView};
use super::transport::{Method, Transport};
use super::wire::{self, HeadWire, PutWire, SecretB64, VaultCommitWire, b64, b64_arr, to_body};
use crate::attachment::{AttachmentContext, encrypt_attachment, generate_attachment_key};
use crate::device::{OpCode, OpTarget};
use crate::encoding::{AccountId, AttachmentId, DeviceId, ItemId, VaultId};
use crate::envelope::{
    ItemContext, Part, generate_item_key, open_part, seal_item, unwrap_item_key,
};
use crate::keys::{
    GrantContext, UserKemPublicKey, UserSignKp, VaultKey, VaultKeyGrant, seal_vault_key_grant,
};
use crate::manifest::{
    AccountManifestBody, BundleBlobs, VaultManifest, VaultManifestBody, sign_account_manifest,
    sign_vault_manifest,
};
use crate::model::{AttachmentRef, ItemType, decode_details, encode_details};
use crate::rng::OsRng;
use crate::secret::SecretBytes;

/// Puts per vault a rotation may carry (api.md §4.15; ordinary commits stay at 200).
pub const ROTATION_MAX_PUTS_PER_VAULT: usize = 20_000;

/// The largest `rotate-keys` body the server takes (api.md §4.15).
pub const ROTATION_MAX_BODY: usize = 256 << 20;

/// How often a rotation is rebuilt after a concurrent commit (`409`) before it gives up.
pub const ROTATION_RETRIES: u32 = 3;

/// What a rotation does to the vault keys (crypto §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKeyRotation {
    /// Keep every `VaultKey` (a user-key rotation alone re-seals the same keys to the new user key).
    Keep,
    /// Light: a new `VaultKey` (`vault_key_epoch + 1`); every `ItemKey` kept and re-wrapped. Hygiene
    /// only: whoever held the old `VaultKey` already unwrapped the old `ItemKey`s.
    Light,
    /// Full (compromise): a new `VaultKey` and a new `ItemKey` for every item; with `attachments`,
    /// every attachment is also downloaded and re-encrypted under a new `AttachmentKey` (slow).
    Full {
        /// Re-encrypt attachments too.
        attachments: bool,
    },
}

impl VaultKeyRotation {
    fn new_vault_key(self) -> bool {
        !matches!(self, Self::Keep)
    }

    fn new_item_keys(self) -> bool {
        matches!(self, Self::Full { .. })
    }

    fn attachments(self) -> bool {
        matches!(self, Self::Full { attachments: true })
    }
}

/// Where a running rotation is, for a progress display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RotationProgress {
    /// Attachments re-encrypted and uploaded so far, of `total`.
    Attachments {
        /// Done.
        done: usize,
        /// Total.
        total: usize,
    },
    /// Items re-sealed so far, of `total` (all vaults).
    Items {
        /// Done.
        done: usize,
        /// Total.
        total: usize,
    },
    /// Sending the commit (try `attempt`, from 1).
    Committing {
        /// Try number.
        attempt: u32,
    },
    /// Syncing after the commit.
    Syncing,
}

/// A progress callback.
pub type ProgressFn<'a> = dyn FnMut(RotationProgress) + Send + 'a;

/// A committed vault key rotation ([`Client::rotate_vault_keys`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeysRotated {
    /// The new account head.
    pub head: HeadWire,
    /// Vaults rotated, with their new `vault_key_epoch`.
    pub vaults: Vec<(VaultId, u32)>,
    /// Items re-sealed.
    pub items: usize,
    /// Attachments re-encrypted.
    pub attachments: usize,
    /// Items whose attachments were left as they were (details this reader can't re-encode, or a
    /// file that couldn't be read): `skipped_items.len()`.
    pub attachments_skipped: usize,
    /// Those items, named (crypto §24 G11).
    pub skipped_items: Vec<SkippedAttachments>,
    /// How many times the rotation was rebuilt after a concurrent commit.
    pub retries: u32,
}

/// An item whose attachments a rotation left under their old `AttachmentKey`s (crypto §24 G4/G11).
/// The `AttachmentKey`s live inside the item's details, which the rotation re-sealed under the new
/// keys, so nothing else keeps an old key alive: re-encrypting the files
/// ([`Client::retry_rotation_attachments`]) is all that is left to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedAttachments {
    /// The vault.
    pub vault_id: VaultId,
    /// The item.
    pub item_id: ItemId,
    /// The attachments' file names (empty when the details can't be decoded by this reader).
    pub attachment_names: Vec<String>,
}

/// What [`Client::retry_rotation_attachments`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentsRetried {
    /// Items written with their attachments re-encrypted.
    pub items: usize,
    /// Attachments re-encrypted.
    pub attachments: usize,
    /// Items still left under their old attachment keys.
    pub skipped_items: Vec<SkippedAttachments>,
    /// How many times it was rebuilt after a concurrent commit.
    pub retries: u32,
}

/// The new details of an item whose attachments were re-encrypted, valid only for the record
/// revision it was made from.
pub(crate) struct Replacement {
    revision: u64,
    details: SecretBytes,
    attachment_ids: Vec<AttachmentId>,
}

/// Re-encrypted attachments, per item.
#[derive(Default)]
pub(crate) struct Replacements {
    items: BTreeMap<(VaultId, ItemId), Replacement>,
    pub(crate) attachments: usize,
    pub(crate) skipped: Vec<SkippedAttachments>,
}

/// Attachments re-encrypted ahead of a rotation ([`Client::prepare_rotation_attachments`]).
pub struct RotationAttachments(pub(crate) Replacements);

impl RotationAttachments {
    /// Attachments re-encrypted and uploaded.
    pub fn count(&self) -> usize {
        self.0.attachments
    }

    /// Items that keep their attachments (unreadable here, or details this reader can't write).
    pub fn skipped(&self) -> usize {
        self.0.skipped.len()
    }

    /// Those items, named (crypto §24 G11).
    pub fn skipped_items(&self) -> &[SkippedAttachments] {
        &self.0.skipped
    }
}

impl core::fmt::Debug for RotationAttachments {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RotationAttachments")
            .field("items", &self.0.items.len())
            .field("attachments", &self.0.attachments)
            .field("skipped", &self.0.skipped.len())
            .finish()
    }
}

/// Whether a download failure means "this file can't be read" (gone, or failing its checks)
/// rather than "the server or network is down".
fn unreadable(e: &Error) -> bool {
    e.is_api("not_found") || matches!(e, Error::Core(_))
}

/// Who the rotated vaults are for and who signs them.
pub(crate) struct Target<'a> {
    pub account_id: AccountId,
    pub kem_pk: &'a UserKemPublicKey,
    pub sign: &'a UserSignKp,
    pub signer_epoch: u32,
    pub device_id: DeviceId,
    pub now: u64,
}

/// One vault's part of a rotation: the grant, the signed manifest and the re-sealed records.
pub(crate) struct VaultPlan {
    pub vault_id: VaultId,
    pub base_seq: u64,
    pub key_epoch: u32,
    pub grant: VaultKeyGrant,
    pub manifest: VaultManifest,
    pub puts: Vec<(Record, Option<Vec<AttachmentId>>)>,
}

/// Builds one vault's rotation (pure: no network). `Keep` re-seals the same key to `target` and
/// signs the successor manifest; `Light`/`Full` also draw a new `VaultKey` at `vault_key_epoch + 1`
/// and re-seal every record at `revision + 1`.
pub(crate) fn plan_vault(
    v: &VaultView,
    mode: VaultKeyRotation,
    replaced: &Replacements,
    target: &Target<'_>,
    progress: &mut dyn FnMut(),
) -> Result<VaultPlan> {
    let vault_id = v.head.body().vault_id;
    let (new_key, key_epoch) = if mode.new_vault_key() {
        if v.records.len() > ROTATION_MAX_PUTS_PER_VAULT {
            return Err(Error::RotationTooLarge);
        }
        let epoch = v
            .key_epoch
            .checked_add(1)
            .ok_or(Error::Protocol("vault_key_epoch overflow"))?;
        (Some(VaultKey::random(&mut OsRng)?), epoch)
    } else {
        (None, v.key_epoch)
    };
    let key = new_key.as_ref().unwrap_or(&v.key);
    let grant = seal_vault_key_grant(
        key,
        target.kem_pk,
        &GrantContext {
            vault_id,
            recipient_account_id: target.account_id,
            vault_key_epoch: key_epoch,
        },
        &mut OsRng,
    )?;
    let mut puts = Vec::new();
    if let Some(nk) = &new_key {
        puts.reserve(v.records.len());
        for r in v.records.values() {
            let rep = replaced
                .items
                .get(&(vault_id, r.item_id))
                .filter(|x| x.revision == r.revision);
            let record = reseal(v, r, nk, key_epoch, mode, rep.map(|x| &x.details))?;
            puts.push((record, rep.map(|x| x.attachment_ids.clone())));
            progress();
        }
    }
    let mut body = VaultManifestBody::successor(&v.head, target.device_id, target.now);
    body.vault_key_epoch = key_epoch;
    body.signer_epoch = target.signer_epoch;
    if new_key.is_some() {
        body.items = super::items::entries(puts.iter().map(|(r, _)| r))?;
    }
    let manifest = sign_vault_manifest(&body, target.sign)?;
    Ok(VaultPlan {
        vault_id,
        base_seq: v.head.body().seq,
        key_epoch,
        grant,
        manifest,
        puts,
    })
}

/// Re-seals one record under `new_key` at `new_epoch`, `revision + 1`: the same `ItemKey` (light)
/// or a fresh one (full); `details` replaces the decrypted details when attachments were swapped.
fn reseal(
    v: &VaultView,
    r: &Record,
    new_key: &VaultKey,
    new_epoch: u32,
    mode: VaultKeyRotation,
    details: Option<&SecretBytes>,
) -> Result<Record> {
    let old = r.context();
    let old_ik = unwrap_item_key(&v.key, &old, &r.wrapped_item_key)?;
    let overview = open_part(&old_ik, Part::Overview, &old, &r.overview)?;
    let old_details;
    let details = match details {
        Some(d) => d,
        None => {
            old_details = open_part(&old_ik, Part::Details, &old, &r.details)?;
            &old_details
        }
    };
    let ik = if mode.new_item_keys() {
        generate_item_key(&mut OsRng)?
    } else {
        old_ik
    };
    let ctx = ItemContext {
        revision: r
            .revision
            .checked_add(1)
            .ok_or(Error::Protocol("revision overflow"))?,
        vault_key_epoch: new_epoch,
        ..old
    };
    let sealed = seal_item(
        new_key,
        &ctx,
        &ik,
        overview.expose_secret(),
        details.expose_secret(),
        &mut OsRng,
    )?;
    Ok(Record {
        vault_id: ctx.vault_id,
        item_id: ctx.item_id,
        item_type: ctx.item_type,
        revision: ctx.revision,
        vault_key_epoch: new_epoch,
        wrapped_item_key: sealed.wrapped_item_key,
        overview: sealed.overview,
        details: sealed.details,
    })
}

#[derive(Serialize)]
struct VaultWire<'a> {
    vault_id: VaultId,
    base_seq: u64,
    #[serde(with = "b64")]
    manifest: &'a [u8],
    #[serde(with = "b64")]
    grant: &'a [u8],
    puts: Vec<PutWire<'a>>,
}

impl<'a> VaultWire<'a> {
    fn of(p: &'a VaultPlan) -> Self {
        Self {
            vault_id: p.vault_id,
            base_seq: p.base_seq,
            manifest: p.manifest.bytes(),
            grant: p.grant.as_bytes(),
            puts: p
                .puts
                .iter()
                .map(|(r, ids)| PutWire {
                    record: r,
                    attachment_ids: ids.as_deref(),
                })
                .collect(),
        }
    }
}

/// The `vaults` array of a `rotate-keys` body.
pub(crate) fn vaults_wire(plans: &[VaultPlan]) -> Vec<impl Serialize + '_> {
    plans.iter().map(VaultWire::of).collect()
}

/// Whether a `rotate-keys` answer is a concurrent commit the rotation can be rebuilt after.
pub(crate) fn is_conflict(e: &Error) -> bool {
    e.is_api("manifest_conflict") || e.is_api("item_conflict") || e.is_api("item_deleted")
}

/// Refuses a body the server would refuse as too large (api.md §4.15).
pub(crate) fn check_body(bytes: &[u8]) -> Result<()> {
    if bytes.len() > ROTATION_MAX_BODY {
        Err(Error::RotationTooLarge)
    } else {
        Ok(())
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// Vaults a rotation covers: every vault in the verified head this account may write.
    pub(crate) fn rotatable_vaults(&self) -> Result<Vec<VaultId>> {
        let a = self.account()?;
        Ok(a.vaults
            .iter()
            .filter(|(_, v)| v.role == "owner" || v.role == "write")
            .map(|(id, _)| *id)
            .collect())
    }

    /// Re-encrypts every attachment of every item in `vaults` under a new `AttachmentKey` and a new
    /// `attachment_id` (crypto §6), uploads them (api.md §6: before the commit that links them), and
    /// returns the swapped details per item. Items already done at the same revision are kept.
    ///
    /// An item whose details this reader can't re-encode, or one of whose attachments can't be read
    /// (gone from the server, or failing its hash or authentication), keeps its attachments as they
    /// are and is counted in `skipped`: one broken file must not block a compromise response. A
    /// transport or server failure still aborts. Details are decrypted one item at a time, right
    /// before that item's files, and dropped (wiped) after.
    pub(crate) async fn reencrypt_attachments(
        &mut self,
        vaults: &[VaultId],
        done: Replacements,
        progress: &mut ProgressFn<'_>,
    ) -> Result<Replacements> {
        self.reencrypt_attachments_of(vaults, None, done, progress)
            .await
    }

    /// [`reencrypt_attachments`](Self::reencrypt_attachments) limited to `only` (all items of
    /// `vaults` when `None`).
    async fn reencrypt_attachments_of(
        &mut self,
        vaults: &[VaultId],
        only: Option<&BTreeSet<(VaultId, ItemId)>>,
        mut done: Replacements,
        progress: &mut ProgressFn<'_>,
    ) -> Result<Replacements> {
        // First pass: which items, from the records in RAM (verified by the last sync). Only ids,
        // revisions and counts are kept.
        let mut todo = Vec::new();
        let mut total = 0usize;
        done.skipped.clear();
        for id in vaults {
            let v = self.vault(id)?;
            for r in v.records.values() {
                if only.is_some_and(|o| !o.contains(&(*id, r.item_id))) {
                    continue;
                }
                if done
                    .items
                    .get(&(*id, r.item_id))
                    .is_some_and(|x| x.revision == r.revision)
                {
                    continue;
                }
                done.items.remove(&(*id, r.item_id));
                match self.attachment_details(id, r)? {
                    Some(det) if det.common.attachments.is_empty() => {}
                    Some(det) => {
                        total += det.common.attachments.len();
                        todo.push((*id, r.item_id, r.revision));
                    }
                    None => done.skipped.push(SkippedAttachments {
                        vault_id: *id,
                        item_id: r.item_id,
                        attachment_names: Vec::new(),
                    }),
                }
            }
        }
        let mut n = 0usize;
        progress(RotationProgress::Attachments { done: n, total });
        for (vault_id, item_id, revision) in todo {
            let r = self
                .vault(&vault_id)?
                .records
                .get(&item_id)
                .filter(|r| r.revision == revision)
                .ok_or(Error::UnknownItem)?
                .clone();
            let Some(mut det) = self.attachment_details(&vault_id, &r)? else {
                done.skipped.push(SkippedAttachments {
                    vault_id,
                    item_id,
                    attachment_names: Vec::new(),
                });
                continue;
            };
            let old = core::mem::take(&mut det.common.attachments);
            let names: Vec<String> = old.iter().map(|a| a.name.clone()).collect();
            let count = old.len();
            let mut ids = Vec::with_capacity(count);
            let mut broken = false;
            for a in old {
                let plain = match self.download_attachment(vault_id, item_id, &a).await {
                    Ok(p) => p,
                    Err(e) if unreadable(&e) => {
                        broken = true;
                        break;
                    }
                    Err(e) => return Err(e),
                };
                let attachment_id = AttachmentId::random(&mut OsRng)?;
                let key = generate_attachment_key(&mut OsRng)?;
                let (blob, summary) = encrypt_attachment(
                    &key,
                    &AttachmentContext {
                        vault_id,
                        item_id,
                        attachment_id,
                    },
                    plain.expose_secret(),
                    &mut OsRng,
                )?;
                drop(plain);
                let up = super::UploadedAttachment::new(
                    vault_id,
                    item_id,
                    AttachmentRef {
                        attachment_id,
                        name: a.name,
                        mime: a.mime,
                        size: summary.plaintext_len,
                        chunk_size: u64::from(summary.chunk_size),
                        blob_hash: summary.blob_hash,
                        key,
                        added_at: a.added_at,
                        extra: a.extra,
                    },
                    blob,
                );
                self.upload_attachment(&up).await?;
                det.common.attachments.push(up.into_reference());
                ids.push(attachment_id);
                n += 1;
                progress(RotationProgress::Attachments { done: n, total });
            }
            if broken {
                // The item keeps its attachments as they are; what was uploaded for it is never
                // linked and the server's GC removes it.
                done.skipped.push(SkippedAttachments {
                    vault_id,
                    item_id,
                    attachment_names: names,
                });
                n = n.saturating_sub(ids.len()) + count;
                progress(RotationProgress::Attachments { done: n, total });
                continue;
            }
            done.attachments += count;
            done.items.insert(
                (vault_id, item_id),
                Replacement {
                    revision,
                    details: encode_details(&det)?,
                    attachment_ids: ids,
                },
            );
        }
        Ok(done)
    }

    /// The decoded details of a record when they can be written back by this reader (`None`: a
    /// part that needs a newer reader, or one that doesn't decode).
    fn attachment_details(
        &self,
        vault_id: &VaultId,
        r: &Record,
    ) -> Result<Option<crate::model::Details>> {
        let v = self.vault(vault_id)?;
        let raw = super::sync::open_record(v, r, Part::Details)?;
        let Ok(det) = decode_details(ItemType::from_u16(r.item_type), raw.expose_secret()) else {
            return Ok(None);
        };
        Ok(encode_details(&det).is_ok().then_some(det))
    }

    /// Re-encrypts and uploads every attachment for a full rotation with attachments **before**
    /// the step-up (the slow part: a step-up lasts 5 minutes, api.md §4.9). Hand the result to
    /// [`rotate_vault_keys`](Self::rotate_vault_keys) or
    /// [`commit_rotation_with`](Self::commit_rotation_with), which then redo only items that
    /// changed meanwhile. Syncs first. Uploads that end up unused are removed by the server's GC.
    pub async fn prepare_rotation_attachments(
        &mut self,
        progress: &mut ProgressFn<'_>,
    ) -> Result<RotationAttachments> {
        self.ensure_fresh().await?;
        self.sync().await?;
        let vaults = self.rotatable_vaults()?;
        let done = self
            .reencrypt_attachments(&vaults, Replacements::default(), progress)
            .await?;
        Ok(RotationAttachments(done))
    }

    /// Builds the per-vault plans of a rotation against the current verified head.
    pub(crate) fn plan_vaults(
        &self,
        vaults: &[VaultId],
        mode: VaultKeyRotation,
        replaced: &Replacements,
        target: &Target<'_>,
        progress: &mut ProgressFn<'_>,
    ) -> Result<Vec<VaultPlan>> {
        let a = self.account()?;
        let total = if mode.new_vault_key() {
            vaults
                .iter()
                .filter_map(|id| a.vaults.get(id))
                .map(|v| v.records.len())
                .sum()
        } else {
            0
        };
        let mut done = 0usize;
        let mut plans = Vec::with_capacity(vaults.len());
        for id in vaults {
            let v = a.vaults.get(id).ok_or(Error::UnknownVault)?;
            // A vault this account can only read keeps its key (a kind 0x01 still re-grants it).
            let mode = if v.role == "owner" || v.role == "write" {
                mode
            } else {
                VaultKeyRotation::Keep
            };
            plans.push(plan_vault(v, mode, replaced, target, &mut || {
                done += 1;
                if done.is_multiple_of(64) || done == total {
                    progress(RotationProgress::Items { done, total });
                }
            })?);
        }
        Ok(plans)
    }

    /// Rotates the vault keys of every vault this account may write (crypto §9; api.md §4.15 kind
    /// 0x00): light or full, one `POST /v1/account/rotate-keys` + device-op `0x09` after the
    /// `rotate_keys` step-up (do it after [`prepare_rotation_attachments`](Self::prepare_rotation_attachments)
    /// when re-encrypting attachments, so it can't expire meanwhile). User keys, bundles and the kit don't change. On a concurrent commit it
    /// syncs and rebuilds, at most [`ROTATION_RETRIES`] times. Syncs after the commit.
    ///
    /// `Keep` is refused (nothing to rotate); use [`commit_rotation_with`](Self::commit_rotation_with)
    /// for a user-key rotation.
    pub async fn rotate_vault_keys(
        &mut self,
        mode: VaultKeyRotation,
        prepared: Option<RotationAttachments>,
        progress: &mut ProgressFn<'_>,
    ) -> Result<VaultKeysRotated> {
        #[derive(Serialize)]
        struct B<'a, V: Serialize> {
            auth_key: SecretB64<'a>,
            base_seq: u64,
            #[serde(with = "b64")]
            account_manifest: &'a [u8],
            vaults: Vec<V>,
        }
        #[derive(serde::Deserialize)]
        struct R {
            head_seq: u64,
            #[serde(with = "b64_arr")]
            head_hash: [u8; 32],
        }
        if mode == VaultKeyRotation::Keep {
            return Err(Error::Protocol("nothing to rotate"));
        }
        self.ensure_fresh().await?;
        // The rotation starts from the newest verified state.
        self.sync().await?;
        let mut replaced = prepared.map(|p| p.0).unwrap_or_default();
        let mut retries = 0;
        loop {
            let vaults = self.rotatable_vaults()?;
            if vaults.is_empty() {
                return Err(Error::UnknownVault);
            }
            if mode.attachments() {
                replaced = self
                    .reencrypt_attachments(&vaults, replaced, progress)
                    .await?;
            }
            self.ensure_fresh().await?;
            let a = self.account()?;
            let pks = a.bundle.public_keys();
            let target = Target {
                account_id: self.device.account_id,
                kem_pk: &pks.kem,
                sign: a.bundle.user_sign_kp(),
                signer_epoch: a.user_key_epoch,
                device_id: self.device.device_id,
                now: self.config.now(),
            };
            let plans = self.plan_vaults(&vaults, mode, &replaced, &target, progress)?;
            let mut body: AccountManifestBody = self.next_account_body()?;
            for p in &plans {
                let e = body
                    .vaults
                    .iter_mut()
                    .find(|e| e.vault_id == p.vault_id)
                    .ok_or(Error::UnknownVault)?;
                e.vault_key_epoch = p.key_epoch;
                e.grant_hash = p.grant.hash();
                e.checkpoint = Some(p.manifest.point());
            }
            let m = sign_account_manifest(
                &body,
                a.bundle.user_sign_kp(),
                &BundleBlobs {
                    bundle_kek: &a.bundle_kek,
                    bundle_recovery: &a.bundle_recovery,
                },
            )?;
            let bytes = to_body(&B {
                auth_key: SecretB64(self.auth_key()?.expose_secret()),
                base_seq: a.head.body().seq,
                account_manifest: m.bytes(),
                vaults: vaults_wire(&plans),
            })?;
            check_body(&bytes)?;
            let items = plans.iter().map(|p| p.puts.len()).sum();
            let rotated: Vec<(VaultId, u32)> =
                plans.iter().map(|p| (p.vault_id, p.key_epoch)).collect();
            drop(plans);
            progress(RotationProgress::Committing {
                attempt: retries + 1,
            });
            let res = self
                .op_call(
                    Method::Post,
                    "/v1/account/rotate-keys",
                    bytes,
                    OpCode::RotateKeys,
                    OpTarget::None,
                )
                .await;
            match res {
                Ok(r) => {
                    let h: R = wire::parse(&r.body, "rotate keys")?;
                    if h.head_seq != m.body().seq || h.head_hash != *m.hash() {
                        return Err(Error::Protocol("rotation head differs from the manifest"));
                    }
                    progress(RotationProgress::Syncing);
                    self.sync().await?;
                    return Ok(VaultKeysRotated {
                        head: HeadWire {
                            head_seq: h.head_seq,
                            head_hash: h.head_hash,
                        },
                        vaults: rotated,
                        items,
                        attachments: replaced.attachments,
                        attachments_skipped: replaced.skipped.len(),
                        skipped_items: replaced.skipped,
                        retries,
                    });
                }
                Err(e) if is_conflict(&e) && retries < ROTATION_RETRIES => {
                    retries += 1;
                    self.sync().await?;
                }
                Err(e) if is_conflict(&e) => return Err(Error::ConflictRetriesExhausted),
                Err(e) => return Err(e),
            }
        }
    }

    /// "Retry these" (crypto §24 G11): re-runs G4 for just `items`, after a full rotation left their
    /// attachments under the old `AttachmentKey`s. Each file is downloaded and verified,
    /// re-encrypted under a new `AttachmentKey` with a new `attachment_id` and uploaded; then each
    /// item is written as an ordinary signed put at `revision + 1` under the vault's current keys
    /// (no step-up and no `rotate-keys` commit: the rotation is done). An item that changed
    /// meanwhile is redone from the new head (G5: sync and rebuild, at most [`ROTATION_RETRIES`]
    /// times, then [`Error::ConflictRetriesExhausted`]); one gone meanwhile is dropped. Items still
    /// unreadable come back in [`AttachmentsRetried::skipped_items`]. Uploads that end up unused
    /// are removed by the server's GC.
    pub async fn retry_rotation_attachments(
        &mut self,
        items: &[(VaultId, ItemId)],
        progress: &mut ProgressFn<'_>,
    ) -> Result<AttachmentsRetried> {
        self.ensure_fresh().await?;
        self.sync().await?;
        let writable = self.rotatable_vaults()?;
        let mut pending: BTreeSet<(VaultId, ItemId)> = items
            .iter()
            .copied()
            .filter(|(v, _)| writable.contains(v))
            .collect();
        let vaults: Vec<VaultId> = pending
            .iter()
            .map(|(v, _)| *v)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut replaced = Replacements::default();
        let mut out = AttachmentsRetried {
            items: 0,
            attachments: 0,
            skipped_items: Vec::new(),
            retries: 0,
        };
        loop {
            replaced = self
                .reencrypt_attachments_of(&vaults, Some(&pending), replaced, progress)
                .await?;
            let mut conflict = false;
            'vaults: for vault_id in &vaults {
                while let Some((puts, stale)) = self.retry_puts(*vault_id, &pending, &replaced)? {
                    if stale {
                        conflict = true;
                        break 'vaults;
                    }
                    match self.commit_retry_puts(*vault_id, puts).await {
                        Ok(written) => {
                            for item_id in written {
                                pending.remove(&(*vault_id, item_id));
                                if let Some(r) = replaced.items.remove(&(*vault_id, item_id)) {
                                    out.items += 1;
                                    out.attachments += r.attachment_ids.len();
                                }
                            }
                        }
                        Err(e) if is_conflict(&e) => {
                            conflict = true;
                            break 'vaults;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            if !conflict {
                out.skipped_items = replaced.skipped;
                return Ok(out);
            }
            if out.retries >= ROTATION_RETRIES {
                return Err(Error::ConflictRetriesExhausted);
            }
            out.retries += 1;
            self.sync().await?;
        }
    }

    /// The next batch of retry puts for `vault_id` (at most [`MAX_PUTS_PER_COMMIT`]): `None` when
    /// none is left; `stale` when a replacement was made from an older revision than the head's.
    fn retry_puts(
        &self,
        vault_id: VaultId,
        pending: &BTreeSet<(VaultId, ItemId)>,
        replaced: &Replacements,
    ) -> Result<Option<(Vec<Put>, bool)>> {
        let v = self.vault(&vault_id)?;
        let mut puts = Vec::new();
        for ((vid, item_id), rep) in &replaced.items {
            if *vid != vault_id || !pending.contains(&(*vid, *item_id)) {
                continue;
            }
            let Some(cur) = v.records.get(item_id) else {
                continue;
            };
            if cur.revision != rep.revision {
                return Ok(Some((Vec::new(), true)));
            }
            let plain = ItemPlain {
                item_type: ItemType::from_u16(cur.item_type),
                overview: super::sync::open_record(v, cur, Part::Overview)?
                    .expose_secret()
                    .to_vec(),
                details: rep.details.clone_secret(),
            };
            puts.push(self.put(
                v,
                *item_id,
                cur.revision + 1,
                &plain,
                Some(rep.attachment_ids.clone()),
            )?);
            if puts.len() == MAX_PUTS_PER_COMMIT {
                break;
            }
        }
        Ok((!puts.is_empty()).then_some((puts, false)))
    }

    /// One strict vault commit of retry puts (no merge: a conflict goes back to the caller, which
    /// rebuilds from the new head). Syncs after it; returns the items written.
    async fn commit_retry_puts(
        &mut self,
        vault_id: VaultId,
        puts: Vec<Put>,
    ) -> Result<Vec<ItemId>> {
        let (m, base_seq) = self.next_vault_manifest(vault_id, &puts, &[])?;
        let body = to_body(&VaultCommitWire {
            action_id: None,
            params_hash: None,
            base_seq,
            manifest: m.bytes(),
            puts: puts
                .iter()
                .map(|p| PutWire {
                    record: &p.record,
                    attachment_ids: p.attachment_ids.as_deref(),
                })
                .collect(),
            deletes: &[],
        })?;
        let r = self
            .call(
                Call::post(format!("/v1/vaults/{vault_id}/commit"))
                    .json_bytes(body)
                    .idem()?,
            )
            .await?;
        let h: HeadWire = wire::parse(&r.body, "commit")?;
        if h.head_seq != m.body().seq || h.head_hash != *m.hash() {
            return Err(Error::Protocol("commit head differs from the manifest"));
        }
        let written = puts.iter().map(|p| p.record.item_id).collect();
        drop(puts);
        self.sync().await?;
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{UserKeyBundle, open_vault_key_grant};
    use crate::manifest::VerifiedGrant;
    use crate::secret::SecretBytes;

    struct Fixture {
        bundle: UserKeyBundle,
        account_id: AccountId,
        view: VaultView,
        plain: BTreeMap<ItemId, (Vec<u8>, Vec<u8>)>,
    }

    fn fixture(n: usize) -> Fixture {
        let bundle = UserKeyBundle::generate(&mut OsRng).unwrap();
        let account_id = AccountId::random(&mut OsRng).unwrap();
        let vault_id = VaultId::random(&mut OsRng).unwrap();
        let key = VaultKey::random(&mut OsRng).unwrap();
        let mut records = BTreeMap::new();
        let mut plain = BTreeMap::new();
        for i in 0..n {
            let id = ItemId::random(&mut OsRng).unwrap();
            let ov = format!("overview {i}").into_bytes();
            let det = vec![i as u8; 300 + i];
            let p = super::super::ItemPlain {
                item_type: ItemType::from_u16(1),
                overview: ov.clone(),
                details: SecretBytes::from_slice(&det),
            };
            let r = super::super::items::seal_plain(&key, 1, vault_id, id, 3, &p).unwrap();
            records.insert(id, r);
            plain.insert(id, (ov, det));
        }
        let head = sign_vault_manifest(
            &VaultManifestBody {
                vault_id,
                seq: 7,
                prev_hash: [9; 32],
                vault_key_epoch: 1,
                signer_epoch: 1,
                writer_device_id: DeviceId::from_bytes([1; 16]),
                created_at_ms: 1,
                items: super::super::items::entries(records.values()).unwrap(),
            },
            bundle.user_sign_kp(),
        )
        .unwrap();
        Fixture {
            view: VaultView {
                key,
                key_epoch: 1,
                role: "owner".into(),
                grant: Vec::new(),
                head,
                records,
            },
            bundle,
            account_id,
            plain,
        }
    }

    fn plan(f: &Fixture, mode: VaultKeyRotation) -> VaultPlan {
        let pks = f.bundle.public_keys();
        plan_vault(
            &f.view,
            mode,
            &Replacements::default(),
            &Target {
                account_id: f.account_id,
                kem_pk: &pks.kem,
                sign: f.bundle.user_sign_kp(),
                signer_epoch: 1,
                device_id: DeviceId::from_bytes([2; 16]),
                now: 2,
            },
            &mut || {},
        )
        .unwrap()
    }

    /// Opens a plan's grant the way a syncing client does (from the account entry it signs).
    fn open_grant(f: &Fixture, p: &VaultPlan) -> VaultKey {
        open_vault_key_grant(
            p.grant.as_bytes(),
            &VerifiedGrant::for_test_vectors(p.vault_id, p.key_epoch, p.grant.hash()),
            f.bundle.user_kp(),
            &GrantContext {
                vault_id: p.vault_id,
                recipient_account_id: f.account_id,
                vault_key_epoch: p.key_epoch,
            },
        )
        .unwrap()
    }

    fn view_after(f: &Fixture, p: &VaultPlan) -> VaultView {
        VaultView {
            key: open_grant(f, p),
            key_epoch: p.key_epoch,
            role: "owner".into(),
            grant: p.grant.as_bytes().to_vec(),
            head: p.manifest.clone(),
            records: p.puts.iter().map(|(r, _)| (r.item_id, r.clone())).collect(),
        }
    }

    fn item_key(v: &VaultView, r: &Record) -> [u8; 32] {
        *unwrap_item_key(&v.key, &r.context(), &r.wrapped_item_key)
            .unwrap()
            .expose_secret()
    }

    fn check_common(f: &Fixture, p: &VaultPlan) -> VaultView {
        assert_eq!(p.key_epoch, 2);
        assert_eq!(p.puts.len(), f.view.records.len());
        let b = p.manifest.body();
        assert_eq!(b.seq, 8);
        assert_eq!(b.prev_hash, *f.view.head.hash());
        assert_eq!(b.vault_key_epoch, 2);
        assert_eq!(b.items.len(), p.puts.len());
        let after = view_after(f, p);
        for (r, ids) in &p.puts {
            assert!(ids.is_none(), "attachments untouched");
            let old = &f.view.records[&r.item_id];
            assert_eq!(r.revision, old.revision + 1);
            assert_eq!(r.vault_key_epoch, 2);
            // The manifest pins the new record.
            let e = b.items.iter().find(|e| e.item_id == r.item_id).unwrap();
            assert_eq!((e.revision, e.record_hash), (r.revision, r.hash().unwrap()));
            // Payloads are the same bytes.
            let (ov, det) = &f.plain[&r.item_id];
            let o = super::super::sync::open_record(&after, r, Part::Overview).unwrap();
            let d = super::super::sync::open_record(&after, r, Part::Details).unwrap();
            assert_eq!(o.expose_secret(), &ov[..]);
            assert_eq!(d.expose_secret(), &det[..]);
            // The old VaultKey opens nothing of the rotated record, at either epoch.
            assert!(unwrap_item_key(&f.view.key, &r.context(), &r.wrapped_item_key).is_err());
            let mut at_old = r.context();
            at_old.vault_key_epoch = 1;
            assert!(unwrap_item_key(&f.view.key, &at_old, &r.wrapped_item_key).is_err());
        }
        assert_ne!(after.key.expose_secret(), f.view.key.expose_secret());
        after
    }

    #[test]
    fn light_rotation_keeps_item_keys_and_rewraps_them() {
        let f = fixture(5);
        let p = plan(&f, VaultKeyRotation::Light);
        let after = check_common(&f, &p);
        for (r, _) in &p.puts {
            let old = &f.view.records[&r.item_id];
            assert_eq!(item_key(&after, r), item_key(&f.view, old));
            assert_ne!(r.overview, old.overview, "re-sealed at revision + 1");
        }
    }

    #[test]
    fn full_rotation_replaces_every_item_key() {
        let f = fixture(5);
        let p = plan(&f, VaultKeyRotation::Full { attachments: false });
        let after = check_common(&f, &p);
        for (r, _) in &p.puts {
            let old = &f.view.records[&r.item_id];
            let old_ik =
                unwrap_item_key(&f.view.key, &old.context(), &old.wrapped_item_key).unwrap();
            assert_ne!(item_key(&after, r), *old_ik.expose_secret());
            // A holder of the old ItemKey opens neither new part.
            assert!(open_part(&old_ik, Part::Overview, &r.context(), &r.overview).is_err());
            assert!(open_part(&old_ik, Part::Details, &r.context(), &r.details).is_err());
        }
    }

    #[test]
    fn items_written_after_a_rotation_dont_open_with_the_old_key() {
        let f = fixture(1);
        let p = plan(&f, VaultKeyRotation::Light);
        let after = view_after(&f, &p);
        let p2 = super::super::ItemPlain {
            item_type: ItemType::from_u16(1),
            overview: b"new".to_vec(),
            details: SecretBytes::from_slice(b"secret"),
        };
        let id = ItemId::random(&mut OsRng).unwrap();
        let r = super::super::items::seal_plain(&after.key, 2, p.vault_id, id, 1, &p2).unwrap();
        assert!(super::super::sync::open_record(&after, &r, Part::Details).is_ok());
        assert!(unwrap_item_key(&f.view.key, &r.context(), &r.wrapped_item_key).is_err());
    }

    #[test]
    fn keep_reseals_the_same_key_without_puts() {
        let f = fixture(3);
        let p = plan(&f, VaultKeyRotation::Keep);
        assert_eq!(p.key_epoch, 1);
        assert!(p.puts.is_empty());
        assert_eq!(p.manifest.body().items, f.view.head.body().items);
        assert_eq!(
            open_grant(&f, &p).expose_secret(),
            f.view.key.expose_secret()
        );
    }

    #[test]
    fn attachment_replacement_applies_only_at_its_revision() {
        let f = fixture(2);
        let mut ids = f.view.records.keys();
        let (a, b) = (*ids.next().unwrap(), *ids.next().unwrap());
        let vid = f.view.head.body().vault_id;
        let new_att = AttachmentId::random(&mut OsRng).unwrap();
        let mut rep = Replacements::default();
        rep.items.insert(
            (vid, a),
            Replacement {
                revision: 3,
                details: SecretBytes::from_slice(b"swapped"),
                attachment_ids: vec![new_att],
            },
        );
        // Made from an older revision: ignored.
        rep.items.insert(
            (vid, b),
            Replacement {
                revision: 2,
                details: SecretBytes::from_slice(b"stale"),
                attachment_ids: vec![],
            },
        );
        let pks = f.bundle.public_keys();
        let p = plan_vault(
            &f.view,
            VaultKeyRotation::Full { attachments: true },
            &rep,
            &Target {
                account_id: f.account_id,
                kem_pk: &pks.kem,
                sign: f.bundle.user_sign_kp(),
                signer_epoch: 1,
                device_id: DeviceId::from_bytes([2; 16]),
                now: 2,
            },
            &mut || {},
        )
        .unwrap();
        let after = view_after(&f, &p);
        for (r, att) in &p.puts {
            let d = super::super::sync::open_record(&after, r, Part::Details).unwrap();
            if r.item_id == a {
                assert_eq!(d.expose_secret(), b"swapped");
                assert_eq!(att.as_deref(), Some(&[new_att][..]));
            } else {
                assert_eq!(d.expose_secret(), &f.plain[&b].1[..]);
                assert!(att.is_none());
            }
        }
    }
}
