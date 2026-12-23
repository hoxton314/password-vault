//! Sync and verification (api.md §5.2, crypto §5.1): `/v1/sync`, every vault's manifests from its
//! HWM and its item delta, all checked by [`verify_sync`] before anything is used; then the bundle,
//! the grants (only through the verified head) and the overviews are opened.

use std::collections::BTreeMap;

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::http::Call;
use super::state::{AccountView, HeadSummary, Record, SyncReport, VaultView};
use super::transport::Transport;
use super::wire::{ItemsWire, ManifestsWire, RecoveryBanner, SyncWire};
use crate::encoding::{AccountId, ItemId, VaultId, encode_b64url};
use crate::envelope::{Part, open_part, unwrap_item_key};
use crate::kdf::{KdfParams, check_prelogin, confirm_after_unlock};
use crate::keys::{BundleKekAd, GrantContext, UserKeyBundle, open_vault_key_grant};
use crate::manifest::{
    AccountManifest, AccountManifestKind, HeadKeys, ItemRecordRef, SyncInput, SyncOutcome,
    VaultManifest, VaultSyncInput, VerifierState, vault_reanchor_point, verify_account_chain,
    verify_sync,
};
use crate::model::{Details, ItemType, Overview, decode_details, decode_overview};

/// What a sync reads per vault.
pub(crate) enum Mode {
    /// Manifests after this device's vault HWM, items since it.
    Delta,
    /// Everything (a fresh read; `prepare_restore`'s input).
    Full,
    /// Manifests after each vault's restore checkpoint, every item (api.md §5.2a).
    AfterRestore(BTreeMap<VaultId, u64>),
}

/// One vault as read.
pub(crate) struct Fetched1 {
    pub id: VaultId,
    pub role: String,
    pub grant: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub head: Vec<u8>,
    pub records: BTreeMap<ItemId, Record>,
}

/// One sync as read (nothing verified yet).
pub(crate) struct Fetched {
    pub chain: Vec<Vec<u8>>,
    pub head: Vec<u8>,
    pub user_key_epoch: u32,
    pub bundle_kek: Vec<u8>,
    pub bundle_recovery: Vec<u8>,
    pub vaults: Vec<Fetched1>,
    pub state: super::wire::AccountState,
    pub mp_max_age_s: i64,
    pub recovery: Option<RecoveryBanner>,
    pub events: Vec<super::wire::AccountEvent>,
    pub security_key_count: u64,
    pub backup: Option<super::wire::BackupTimes>,
}

/// One sync as read by [`Client::sync_read`], not verified yet (sealed records and manifests only).
pub struct SyncRead {
    f: Fetched,
    torn: u32,
}

/// How often a sync is read again when a vault key rotation landed in the middle of it.
const TORN_EPOCH_RETRIES: u32 = 2;

impl Fetched {
    /// Whether some vault's served head names another `vault_key_epoch` than the served account
    /// head's entry for it (a rotation between the reads). Anything that doesn't decode is left to
    /// verification.
    pub(crate) fn epoch_torn(&self) -> bool {
        let Ok(a) = AccountManifest::decode(&self.head) else {
            return false;
        };
        self.vaults.iter().any(|v| {
            let Ok(h) = VaultManifest::decode(&v.head) else {
                return false;
            };
            a.body()
                .vaults
                .iter()
                .find(|e| e.vault_id == v.id)
                .is_some_and(|e| e.vault_key_epoch != h.body().vault_key_epoch)
        })
    }

    /// Runs `f` on the core [`SyncInput`] of what was read.
    pub fn with_input<R>(
        &self,
        public_keys: HeadKeys<'_>,
        kdf: Option<&KdfParams>,
        now_ms: u64,
        f: impl FnOnce(&SyncInput<'_>) -> R,
    ) -> R {
        let chain: Vec<&[u8]> = self.chain.iter().map(Vec::as_slice).collect();
        let chains: Vec<Vec<&[u8]>> = self
            .vaults
            .iter()
            .map(|v| v.chain.iter().map(Vec::as_slice).collect())
            .collect();
        let records: Vec<Vec<ItemRecordRef<'_>>> = self
            .vaults
            .iter()
            .map(|v| v.records.values().map(Record::as_ref).collect())
            .collect();
        let vaults: Vec<VaultSyncInput<'_>> = self
            .vaults
            .iter()
            .enumerate()
            .map(|(i, v)| VaultSyncInput {
                vault_id: v.id,
                grant: &v.grant,
                chain: &chains[i],
                head: &v.head,
                records: &records[i],
            })
            .collect();
        f(&SyncInput {
            account_chain: &chain,
            account_head: &self.head,
            bundle_kek: &self.bundle_kek,
            bundle_recovery: &self.bundle_recovery,
            public_keys,
            kdf_params: kdf,
            vaults: &vaults,
            now_ms,
        })
    }
}

/// Decrypts and decodes one part of a record with the vault key.
pub(crate) fn open_record(
    v: &VaultView,
    r: &Record,
    part: Part,
) -> Result<crate::secret::SecretBytes> {
    let ctx = r.context();
    let ik = unwrap_item_key(&v.key, &ctx, &r.wrapped_item_key)?;
    let blob = match part {
        Part::Overview => &r.overview,
        Part::Details => &r.details,
    };
    Ok(open_part(&ik, part, &ctx, blob)?)
}

/// The decoded overview of a record.
pub(crate) fn open_overview(v: &VaultView, r: &Record) -> Result<Overview> {
    let pt = open_record(v, r, Part::Overview)?;
    Ok(decode_overview(
        ItemType::from_u16(r.item_type),
        pt.expose_secret(),
    )?)
}

/// The decoded details of a record.
pub(crate) fn open_details(v: &VaultView, r: &Record) -> Result<Details> {
    let pt = open_record(v, r, Part::Details)?;
    Ok(decode_details(
        ItemType::from_u16(r.item_type),
        pt.expose_secret(),
    )?)
}

/// Opens each vault read, only through the verified head's entry for it, and decrypts every overview.
pub(crate) fn open_vaults(
    account_id: AccountId,
    bundle: &UserKeyBundle,
    fetched: Vec<Fetched1>,
    out: &SyncOutcome,
) -> Result<BTreeMap<VaultId, VaultView>> {
    let mut vaults = BTreeMap::new();
    for v in fetched {
        let verified = out
            .grant(&v.id)
            .ok_or(Error::Protocol("vault not in head"))?;
        let key = open_vault_key_grant(
            &v.grant,
            &verified,
            bundle.user_kp(),
            &GrantContext {
                vault_id: v.id,
                recipient_account_id: account_id,
                vault_key_epoch: verified.vault_key_epoch(),
            },
        )?;
        let head: VaultManifest = out
            .vault_heads
            .get(&v.id)
            .cloned()
            .ok_or(Error::Protocol("vault head missing"))?;
        // §5.7: the vault head and the account entry name the same vault key epoch (a torn
        // read was already read again by `sync`).
        if head.body().vault_key_epoch != verified.vault_key_epoch() {
            return Err(crate::manifest::ManifestError::VaultEpochMismatch.into());
        }
        let view = VaultView {
            key,
            key_epoch: verified.vault_key_epoch(),
            role: v.role,
            grant: v.grant,
            head,
            records: v.records,
        };
        for r in view.records.values() {
            open_overview(&view, r)?;
        }
        vaults.insert(v.id, view);
    }
    Ok(vaults)
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// Syncs and verifies (api.md §5.2, crypto §5.1): on success the vaults are open in RAM and the
    /// new HWMs, epoch keys and remembered `KdfParams` are in [`device_state`](Self::device_state)
    /// (persist it). On any verification error nothing changes; the client should lock and alert
    /// (`rollback`, `fork`, … are core codes). A `rollback` against a server with `restore_pending`
    /// (see [`meta`](Self::meta)) is the restore case: [`prepare_restore`](Self::prepare_restore).
    pub async fn sync(&mut self) -> Result<SyncReport> {
        self.require_session()?;
        let mut torn = 0;
        let f = loop {
            self.ensure_fresh().await?;
            let f = self.read_once().await?;
            if torn < TORN_EPOCH_RETRIES && f.epoch_torn() {
                torn += 1;
                continue;
            }
            break f;
        };
        self.apply_read(f, torn)
    }

    /// The network half of [`sync`](Self::sync) on its own: everything it reads, nothing verified
    /// and nothing changed. It takes `&self`, so a caller may drop it half-way (a time limit on a
    /// background sync) and this client is exactly as before. Call
    /// [`ensure_fresh`](Self::ensure_fresh) first: a token refresh does change the session, so it
    /// isn't part of this. Hand the result to [`sync_apply`](Self::sync_apply).
    pub async fn sync_read(&self) -> Result<SyncRead> {
        self.require_session()?;
        let mut torn = 0;
        loop {
            let f = self.read_once().await?;
            if torn < TORN_EPOCH_RETRIES && f.epoch_torn() {
                torn += 1;
                continue;
            }
            return Ok(SyncRead { f, torn });
        }
    }

    /// The other half: verifies what [`sync_read`](Self::sync_read) read and takes it, with the
    /// same checks and results as [`sync`](Self::sync). No network. The read must be of this client
    /// with no write or sync in between (one guard over both), or verification refuses it.
    pub fn sync_apply(&mut self, read: SyncRead) -> Result<SyncReport> {
        self.apply_read(read.f, read.torn)
    }

    /// One read of `/v1/sync` and every vault.
    ///
    /// A vault key rotation that landed between `/v1/sync` and a vault's reads leaves the grant on
    /// the old epoch and the records on the new one ([`Fetched::epoch_torn`]): the callers read
    /// again rather than hand verification a torn read (a hint only; verification still decides).
    async fn read_once(&self) -> Result<Fetched> {
        let j = self.sync_root(false).await?;
        // A restore (kind 0x02) in the served chain resets each vault HWM to its checkpoint
        // (crypto §5.5): the vault chain is read after that checkpoint, every item in full.
        let restore = j
            .account
            .chain
            .iter()
            .filter_map(|m| AccountManifest::decode(m).ok())
            .rfind(|m| m.body().kind == AccountManifestKind::Restore);
        let mode = match restore {
            Some(r) => Mode::AfterRestore(
                r.body()
                    .vaults
                    .iter()
                    .filter_map(|v| v.checkpoint.map(|c| (v.vault_id, c.seq)))
                    .collect(),
            ),
            None => Mode::Delta,
        };
        self.fetch(j, &mode).await
    }

    /// Verifies one read and takes it; on any error nothing changes.
    fn apply_read(&mut self, f: Fetched, torn: u32) -> Result<SyncReport> {
        let bundle = self.open_bundle(&f)?;
        let pks = bundle.public_keys();
        let kdf = self.keys()?.kdf;
        let now = self.config.now();
        let state = self.device.verifier.clone();
        let out = f.with_input(HeadKeys::from(&pks), Some(&kdf), now, |i| {
            verify_sync(&state, i)
        })?;
        let mut report = self.accept(f, bundle, out)?;
        report.torn_retries = torn;
        Ok(report)
    }

    /// `GET /v1/sync` from this device's account HWM, or from seq 1 (`full`, a fresh read).
    pub(crate) async fn sync_root(&self, full: bool) -> Result<SyncWire> {
        let hwm = if full {
            None
        } else {
            self.device.verifier.account
        };
        let mut path = format!("/v1/sync?account_after={}", hwm.map_or(0, |p| p.seq));
        if let Some(p) = hwm {
            path.push_str(&format!("&account_after_hash={}", encode_b64url(&p.hash)));
        }
        path.push_str(&format!("&events_after={}", self.device.events_after));
        self.call_json(Call::get(path), "sync").await
    }

    /// Everything one sync reads: per vault the manifests and items `mode` asks for.
    pub(crate) async fn fetch(&self, j: SyncWire, mode: &Mode) -> Result<Fetched> {
        let state = &self.device.verifier;
        // A vault with no HWM can only be verified from seq 1 or from the newest checkpoint of the
        // verified account chain (crypto §5.6/§5.7): a pre-pass of the core's account-chain check
        // gives the anchors; `verify_sync` repeats it and decides.
        let verified_account = {
            let refs: Vec<&[u8]> = j.account.chain.iter().map(Vec::as_slice).collect();
            verify_account_chain(state, &refs, &j.account.head)
                .ok()
                .map(|o| o.state)
        };
        let anchors: BTreeMap<VaultId, u64> = verified_account
            .as_ref()
            .map(|s| {
                s.vaults
                    .iter()
                    .filter_map(|(id, vs)| vs.checkpoint.map(|c| (*id, c.seq)))
                    .collect()
            })
            .unwrap_or_default();
        let mut vaults = Vec::with_capacity(j.vaults.len());
        for v in j.vaults {
            let id = v.vault_id;
            let hwm_now = state.vaults.get(&id).and_then(|s| s.hwm);
            // An item delta needs the records it applies to: without them in RAM (a fresh unlock)
            // the items are read in full, the manifests still from the HWM.
            let cached = self
                .account
                .as_ref()
                .is_some_and(|a| a.vaults.contains_key(&id));
            let (mut hwm, mut since) = match (mode, hwm_now) {
                (Mode::Delta, Some(p)) => (p.seq, if cached { p.seq } else { 0 }),
                (Mode::Delta, None) => (anchors.get(&id).copied().unwrap_or(0), 0),
                (Mode::Full, _) => (0, 0),
                // A vault made after the restore isn't in it: it starts where any vault without an
                // HWM does, at its newest checkpoint (retention may have pruned below that).
                (Mode::AfterRestore(cps), _) => {
                    let at = cps.get(&id).or_else(|| anchors.get(&id));
                    (at.copied().unwrap_or(0), 0)
                }
            };
            // A delta cursor the server can't serve (410) means a full fetch; verification decides.
            // api.md §5.2 step 4: a commit landing between the reads moves the head; read the
            // vault again (a few times) rather than hand verification a torn read.
            let mut moved = 0;
            // Crypto §5.6: a manifests 410 below this device's HWM is first retried from the
            // account chain's checkpoint, when the device may re-anchor on it automatically (it
            // last verified the vault more than the retention window ago); verification then
            // reports the re-anchor. Only once; otherwise (and as before) from seq 1, which
            // verification refuses unless the server still has it (audit run 1, hardening: the
            // automatic re-anchor never happened).
            let mut reanchor_tried = false;
            let (chain, records, head) = 'vault: loop {
                let mut chain: Vec<Vec<u8>> = Vec::new();
                let mut page: Option<String> = None;
                loop {
                    let mut p = format!("/v1/vaults/{id}/manifests?after={hwm}");
                    if let Some(pg) = &page {
                        p.push_str(&format!("&page={pg}"));
                    }
                    let m: ManifestsWire = match self.call_json(Call::get(p), "manifests").await {
                        Err(e) if e.is_api("cursor_expired") && hwm > 0 => {
                            let point = (!reanchor_tried)
                                .then(|| {
                                    let st = verified_account.as_ref().unwrap_or(state);
                                    vault_reanchor_point(st, &id, self.config.now()).ok()
                                })
                                .flatten()
                                .filter(|&cp| cp > hwm);
                            reanchor_tried = true;
                            (hwm, since) = (point.unwrap_or(0), 0);
                            continue 'vault;
                        }
                        other => other?,
                    };
                    chain.extend(m.manifests);
                    match m.next_page {
                        Some(n) => page = Some(n),
                        None => break,
                    }
                }
                let mut records = match self.account.as_ref().and_then(|a| a.vaults.get(&id)) {
                    Some(view) if since > 0 => view.records.clone(),
                    _ => BTreeMap::new(),
                };
                let chain_end = match chain.last() {
                    Some(m) => VaultManifest::decode(m)?.body().seq,
                    None => hwm,
                };
                let mut first_head: Option<u64> = None;
                let mut torn = false;
                let mut page: Option<String> = None;
                loop {
                    let mut p = format!("/v1/vaults/{id}/items?since={since}");
                    if let Some(pg) = &page {
                        p.push_str(&format!("&page={pg}"));
                    }
                    let it: ItemsWire = match self.call_json(Call::get(p), "items").await {
                        Err(e) if e.is_api("cursor_expired") && since > 0 => {
                            (hwm, since) = (0, 0);
                            continue 'vault;
                        }
                        other => other?,
                    };
                    torn |= *first_head.get_or_insert(it.head_seq) != it.head_seq;
                    for rec in it.items {
                        if rec.vault_id != id {
                            return Err(Error::Protocol("item of another vault"));
                        }
                        records.insert(rec.item_id, rec);
                    }
                    for d in it.deleted {
                        records.remove(&d);
                    }
                    match it.next_page {
                        Some(n) => page = Some(n),
                        None if (torn || chain_end != it.head_seq) && moved < 3 => {
                            moved += 1;
                            continue 'vault;
                        }
                        None => break 'vault (chain, records, it.head),
                    }
                }
            };
            vaults.push(Fetched1 {
                id,
                role: v.role,
                grant: v.grant,
                chain,
                head,
                records,
            });
        }
        let a = j.account;
        if a.account_id != self.device.account_id {
            return Err(Error::Protocol("sync of another account"));
        }
        Ok(Fetched {
            chain: a.chain,
            head: a.head,
            user_key_epoch: a.user_key_epoch,
            bundle_kek: a.bundle_kek,
            bundle_recovery: a.bundle_recovery,
            vaults,
            state: a.state,
            mp_max_age_s: a.mp_max_age_s,
            recovery: a.recovery,
            events: j.events,
            security_key_count: j.security_key_count,
            backup: j.backup,
        })
    }

    /// Opens `bundle_kek` with this unlock's `KEK` (the AD binds the epoch and the `KdfParams`;
    /// `verify_sync` then checks the head commits to the same blob).
    pub(crate) fn open_bundle(&self, f: &Fetched) -> Result<UserKeyBundle> {
        let k = self.keys()?;
        Ok(UserKeyBundle::open_kek(
            &f.bundle_kek,
            &k.kek,
            &BundleKekAd {
                account_id: self.device.account_id,
                user_key_epoch: f.user_key_epoch,
                kdf_params: k.kdf,
            },
        )?)
    }

    /// Takes a verified sync: the `KdfParams` confirmed against the head (crypto §2.3), each grant
    /// opened only through the verified head's entry, every overview decrypted.
    pub(crate) fn accept(
        &mut self,
        f: Fetched,
        bundle: UserKeyBundle,
        out: SyncOutcome,
    ) -> Result<SyncReport> {
        let account_id = self.device.account_id;
        let remembered = self.device.remembered()?;
        let kdf = self.keys()?.kdf;
        let used = check_prelogin(&account_id, &kdf.to_bytes(), None)?.params;
        let head_params = KdfParams::from_bytes(&out.account_head.body().kdf_params)?;
        let since: Vec<KdfParams> = out
            .verified_account
            .iter()
            .map(|m| KdfParams::from_bytes(&m.body().kdf_params))
            .collect::<core::result::Result<_, _>>()?;
        let new_remembered =
            confirm_after_unlock(&used, &head_params, remembered.as_ref(), &since)?;
        let kdf_changed = remembered
            .as_ref()
            .is_some_and(|r| r.params != new_remembered.params);
        let vaults = open_vaults(account_id, &bundle, f.vaults, &out)?;
        let report = SyncReport {
            account_seq: out.account_head.body().seq,
            chain_events: out.events.clone(),
            account_events: f.events.clone(),
            recovery: f.recovery.clone(),
            account_state: f.state,
            kdf_changed,
            torn_retries: 0,
        };
        if let Some(last) = f.events.iter().map(|e| e.id).max() {
            self.device.events_after = self.device.events_after.max(last);
        }
        // Crypto §5.3 (D105 (h)): the head accepted with no remembered chain state.
        if self.device.verifier.account.is_none() && self.first_head.is_none() {
            self.first_head = Some(HeadSummary::of(&out.account_head));
        }
        self.device.verifier = out.state;
        self.device.remembered_kdf = Some(new_remembered.to_bytes().to_vec());
        self.account = Some(AccountView {
            bundle,
            head: out.account_head,
            bundle_kek: f.bundle_kek,
            bundle_recovery: f.bundle_recovery,
            user_key_epoch: f.user_key_epoch,
            state: f.state,
            mp_max_age_s: f.mp_max_age_s,
            recovery: f.recovery,
            security_key_count: f.security_key_count,
            backup: f.backup,
            vaults,
        });
        if let Some(s) = &mut self.session {
            s.account_state = f.state;
        }
        Ok(report)
    }

    /// The verifier state this device holds (for a restore check).
    pub(crate) fn verifier(&self) -> &VerifierState {
        &self.device.verifier
    }

    /// The vaults of the verified head.
    pub fn vault_ids(&self) -> Vec<VaultId> {
        self.account
            .as_ref()
            .map(|a| a.vaults.keys().copied().collect())
            .unwrap_or_default()
    }

    /// A vault as verified.
    pub fn vault(&self, vault_id: &VaultId) -> Result<&VaultView> {
        self.account()?
            .vaults
            .get(vault_id)
            .ok_or(Error::UnknownVault)
    }

    /// A pending or claimed recovery from the last sync (show the cancel banner).
    pub fn recovery_banner(&self) -> Option<&RecoveryBanner> {
        self.account.as_ref().and_then(|a| a.recovery.as_ref())
    }

    /// The account policy "MP again after N seconds" (D22) from the last sync.
    pub fn mp_max_age_s(&self) -> Option<i64> {
        self.account.as_ref().map(|a| a.mp_max_age_s)
    }

    /// The account state of the last sync (`needs_security_keys` after a recovery).
    pub fn account_state(&self) -> Option<super::AccountState> {
        self.account.as_ref().map(|a| a.state)
    }

    /// Registered security keys, per the last sync.
    pub fn security_key_count(&self) -> Option<u64> {
        self.account.as_ref().map(|a| a.security_key_count)
    }

    /// When the server's data was last backed up, per the last sync (D123). `None` before the first
    /// sync and from a server that doesn't say; a field that is `None` means that server has not
    /// recorded such a backup yet.
    pub fn backup_times(&self) -> Option<super::BackupTimes> {
        self.account.as_ref().and_then(|a| a.backup)
    }
}
