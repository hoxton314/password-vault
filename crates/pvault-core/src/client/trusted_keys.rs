//! The device-local trusted key set and the signed key list's writes (D88 chain of trust; crypto
//! §8.2, orchestrator decision 2026-11-26, owner to confirm). Moved here from `pvault-daemon` (D92
//! Q-B) so the Linux daemon and other clients share the rules (D93: Android writes no trust from it);
//! the caller only stores the set.
//!
//! The signed key list in the account policy names every key's public key, but the record is
//! written by a device the server relays for. A key proves a later event (a keyed `policy`
//! loosening, a downgrade) only if **this device** has reason to trust its public key:
//! - it registered the key itself (sign-up, a key add, a keyless key add it started), or
//! - it confirmed the key with one assertion (the backfill), or
//! - the entry's `evidence` is a `key_add` evidence event whose step-up was made by a key this
//!   device already trusts, bound to that registration ([`crate::policy::keys::key_add_evidence`]),
//!   or
//! - (keyless builds) the entry's `evidence` is an applied `key_add` action for that credential.
//!
//! What it has trusted is kept by a [`TrustedKeyStore`] (credential id → COSE public key, the JSON
//! of [`TRUSTED_KEYS`]), so a record that later names another public key for the same id isn't
//! trusted. Learned entries are added to the set, so their events are fetched once.

use std::collections::{BTreeMap, HashMap};

use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::transport::{MaybeSend, MaybeSync, Transport};
use super::{Action, ActionState, Client};
use crate::device::local_tags::{Refusal, TagKey};
use crate::encoding::{decode_b64url, encode_b64url};
use crate::policy::{AccountPolicy, KeyEntry};

/// The file name the daemon keeps the set in (`{"<credential id>": "<COSE public key>"}`,
/// base64url, in its data dir). Other clients may use any storage.
pub const TRUSTED_KEYS: &str = "trusted-keys.json";

/// Where a device keeps its trusted set: the bytes of [`TRUSTED_KEYS`]' JSON.
pub trait TrustedKeyStore: MaybeSend + MaybeSync {
    /// The stored set: `Ok(None)` when there is none yet (the seed runs then); `Err` when it can't
    /// be read now (nothing is seeded or written).
    fn read(&self) -> core::result::Result<Option<Vec<u8>>, String>;
    /// Replaces the stored set.
    fn write(&self, bytes: &[u8]) -> core::result::Result<(), String>;
}

/// A trusted set kept in memory only, for a client without a store of its own (Android, D93: it
/// writes no trust). It starts empty, so [`Client::trusted_entries`] seeds it with this device's own
/// entries and learns from there for the one call; nothing outlives it.
#[derive(Debug, Default)]
pub struct MemoryTrustedKeyStore(std::sync::Mutex<Option<Vec<u8>>>);

impl TrustedKeyStore for MemoryTrustedKeyStore {
    fn read(&self) -> core::result::Result<Option<Vec<u8>>, String> {
        self.0
            .lock()
            .map(|g| g.clone())
            .map_err(|_| "trusted set lock poisoned".to_owned())
    }

    fn write(&self, bytes: &[u8]) -> core::result::Result<(), String> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| "trusted set lock poisoned".to_owned())?;
        *g = Some(bytes.to_vec());
        Ok(())
    }
}

/// Raw storage for a [`TaggedTrustedKeyStore`]: the bytes as stored, tag included (a platform file,
/// app storage). The core checks them; the storage only keeps them.
pub trait TrustedSetBytes: MaybeSend + MaybeSync {
    /// The stored bytes: `Ok(None)` when nothing is stored; `Err` when they can't be read now.
    fn load(&self) -> core::result::Result<Option<Vec<u8>>, String>;
    /// Replaces the stored bytes.
    fn save(&self, bytes: &[u8]) -> core::result::Result<(), String>;
}

/// A trusted set kept by the platform as a `KEK`-tagged file ([`crate::device::local_tags`], the
/// scheme the Linux daemon uses for its `trusted-keys.json`, bound to the name [`TRUSTED_KEYS`]), so
/// other code that can write the platform's storage can't plant keys in it (IP-9 review M3, D94).
/// Stored bytes whose tag doesn't verify (edited, planted, or tagged under an older `KEK` after a
/// master-password change on another device) are refused: the set counts as absent, so it is seeded
/// again from this device's own entries of its vetted record and written under this `KEK`. Nothing
/// is trusted on first sight.
pub struct TaggedTrustedKeyStore<'a> {
    bytes: &'a dyn TrustedSetBytes,
    key: TagKey,
    refused: std::sync::Mutex<Option<Refusal>>,
}

impl<'a> TaggedTrustedKeyStore<'a> {
    /// The set in `bytes`, checked and written under `key` (from this unlock's `KEK`, account and
    /// device).
    pub fn new(bytes: &'a dyn TrustedSetBytes, key: TagKey) -> Self {
        Self {
            bytes,
            key,
            refused: std::sync::Mutex::new(None),
        }
    }

    /// Why stored bytes were last refused (a reason code for the log, never content), if they were.
    pub fn refused(&self) -> Option<Refusal> {
        *self.refused.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl TrustedKeyStore for TaggedTrustedKeyStore<'_> {
    fn read(&self) -> core::result::Result<Option<Vec<u8>>, String> {
        let Some(raw) = self.bytes.load()? else {
            return Ok(None);
        };
        match self.key.open(TRUSTED_KEYS, &raw) {
            Ok(body) => Ok(Some(body)),
            Err(why) => {
                *self.refused.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
                Ok(None)
            }
        }
    }

    fn write(&self, bytes: &[u8]) -> core::result::Result<(), String> {
        self.bytes.save(&self.key.seal(TRUSTED_KEYS, bytes))
    }
}

/// After a master-password change on this device: the stored set, if it verifies under `old`, is
/// written again under `new`. Bytes that don't verify are left as they are (refused under either
/// key, so the set is seeded again). Whether a set was moved.
pub fn retag_trusted(
    bytes: &dyn TrustedSetBytes,
    old: &TagKey,
    new: &TagKey,
) -> core::result::Result<bool, String> {
    let Some(raw) = bytes.load()? else {
        return Ok(false);
    };
    let Ok(body) = old.open(TRUSTED_KEYS, &raw) else {
        return Ok(false);
    };
    bytes.save(&new.seal(TRUSTED_KEYS, &body))?;
    Ok(true)
}

/// What [`Client::key_removal_proofs`] proved about the stored record's key removals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemovalProofs {
    /// The removed keys whose `removed_evidence` verified.
    pub keys: std::collections::BTreeSet<Vec<u8>>,
    /// The key among them whose evidence is the downgrade made by that key itself (D97 review F4):
    /// it also proves `security_mode` → keyless under the downgrade's binding
    /// ([`AccountPolicy::check_loosening_full`]).
    pub downgraded: Option<Vec<u8>>,
    /// `GET /v1/security-keys` listed no key: asked only when the stored record switches to
    /// keyless and this device skipped the record before it
    /// ([`switches_keyless_over_a_gap`](crate::policy::AccountPolicy::switches_keyless_over_a_gap)).
    /// `false` (not asked, a failed call, or a key listed) keeps such a switch out (D101, review
    /// M2).
    pub server_lists_no_key: bool,
}

/// The keys this device trusts: credential id → COSE public key. An unreadable or broken store
/// trusts nothing.
pub fn load_trusted(store: &dyn TrustedKeyStore) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let Ok(Some(raw)) = store.read() else {
        return BTreeMap::new();
    };
    parse_trusted(&raw)
}

/// The set from its JSON (a broken file trusts nothing).
pub fn parse_trusted(raw: &[u8]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let Ok(map) = serde_json::from_slice::<BTreeMap<String, String>>(raw) else {
        return BTreeMap::new();
    };
    map.into_iter()
        .filter_map(|(k, v)| Some((decode_b64url(&k).ok()?, decode_b64url(&v).ok()?)))
        .collect()
}

/// Adds keys to the trusted set (an id already there keeps its first public key).
pub fn add_trusted(
    store: &dyn TrustedKeyStore,
    keys: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
) {
    let mut all = load_trusted(store);
    let before = all.len();
    for (id, pk) in keys {
        all.entry(id).or_insert(pk);
    }
    if all.len() == before {
        return;
    }
    write_trusted(store, &all);
}

/// The entries `me` added itself: the seed.
pub fn own_entries(
    list: &BTreeMap<Vec<u8>, KeyEntry>,
    me: &[u8; 16],
) -> BTreeMap<Vec<u8>, Vec<u8>> {
    list.iter()
        .filter(|(_, e)| &e.added_by == me)
        .map(|(id, e)| (id.clone(), e.public_key.clone()))
        .collect()
}

fn write_trusted(store: &dyn TrustedKeyStore, all: &BTreeMap<Vec<u8>, Vec<u8>>) {
    let out: BTreeMap<String, String> = all
        .iter()
        .map(|(k, v)| (encode_b64url(k), encode_b64url(v)))
        .collect();
    // A failed write leaves the set as it was: what wasn't recorded is trusted again later only
    // through its evidence or a touch (the store reports its own errors).
    if let Ok(bytes) = serde_json::to_vec(&out) {
        let _ = store.write(&bytes);
    }
}

/// The key list an incoming record's evidence is checked against: the remembered (vetted)
/// entries as they are (an incoming record can't bring a removed key back, and a record that marks
/// its own signer removed, the downgrade, is still checked against that key), plus the entries only
/// the incoming record holds, which may join through their evidence.
pub fn vetting_list(
    remembered: &BTreeMap<Vec<u8>, KeyEntry>,
    incoming: &BTreeMap<Vec<u8>, KeyEntry>,
) -> BTreeMap<Vec<u8>, KeyEntry> {
    let mut list = remembered.clone();
    for (id, e) in incoming {
        list.entry(id.clone()).or_insert_with(|| e.clone());
    }
    list
}

/// Whether `a` is the applied keyless `key_add` (action id `ev`) for credential `id` with exactly
/// `e`'s public key (`summary.public_key_sha256`, orchestrator decision (C) 2026-11-26): a writer
/// can't list the applied credential id under another key.
pub fn action_vouches(a: &Action, ev: &[u8; 16], id: &[u8], e: &KeyEntry) -> bool {
    let Some(pk_hash) = crate::policy::keys::public_key_sha256(&e.public_key) else {
        return false;
    };
    a.action_id.as_bytes() == ev
        && a.kind_name == "key_add"
        && a.target.as_deref() == Some(id)
        && a.summary
            .get("public_key_sha256")
            .and_then(serde_json::Value::as_str)
            == Some(encode_b64url(&pk_hash).as_str())
        && matches!(a.state, ActionState::Applied | ActionState::Finished)
}

/// Whether two COSE keys are the same public key (by curve point: the encodings of an
/// authenticator and of the server's rebuild may differ).
pub fn same_key(a: &[u8], b: &[u8]) -> bool {
    match (
        crate::policy::keys::cose_es256_sec1(a),
        crate::policy::keys::cose_es256_sec1(b),
    ) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// `(credential id, AAGUID, COSE public key)` of each registration response this device holds;
/// one whose public key can't be read is skipped (it is confirmed later with a touch).
pub fn registered_keys(credentials: &[serde_json::Value]) -> Vec<(Vec<u8>, [u8; 16], Vec<u8>)> {
    let mut found = Vec::new();
    for c in credentials {
        if let Some(k) = crate::policy::keys::registration_key(c) {
            found.push(k);
        }
    }
    found
}

/// Adds `found` to a signed key list as entries `me` added at `now_ms`, with `evidence` (the bound
/// key add's `key_add` event or the keyless `key_add` action). An id the list already holds keeps
/// its entry (D97 review F5): rewriting it would be a rewritten key list (and un-remove a removed
/// key), which no device writes.
pub fn insert_registered(
    keys: &mut BTreeMap<Vec<u8>, KeyEntry>,
    found: Vec<(Vec<u8>, [u8; 16], Vec<u8>)>,
    me: [u8; 16],
    now_ms: u64,
    evidence: Option<[u8; 16]>,
) {
    for (id, aaguid, cose) in found {
        keys.entry(id).or_insert(KeyEntry {
            public_key: cose,
            aaguid,
            added_at_ms: now_ms,
            added_by: me,
            removed_at_ms: None,
            evidence,
            removed_evidence: None,
        });
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// Once, on a device without a trusted set yet (one that predates the chain of trust, or a fresh
    /// enrolment): the entries of its remembered record that **this device** added (keys it
    /// registered or backfilled itself; orchestrator decision (B) 2026-11-26, owner to confirm).
    /// Nothing is taken from the server's list or another device's entries: those need a touch here.
    pub fn seed_trusted_if_missing(&self, store: &dyn TrustedKeyStore) {
        if !matches!(store.read(), Ok(None)) {
            return;
        }
        let me = *self.device_state().device_id.as_bytes();
        // A read error seeds nothing and writes nothing: the seed is tried again next time.
        let Ok(p) = self.remembered_account_policy() else {
            return;
        };
        let list = p.map(|p| p.security_keys).unwrap_or_default();
        write_trusted(store, &own_entries(&list, &me));
    }

    /// [`add_trusted`] on a device whose set is seeded first, so a key added before the first
    /// vetting doesn't stand in for the seed.
    pub fn add_trusted_seeded(
        &self,
        store: &dyn TrustedKeyStore,
        keys: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
    ) {
        self.seed_trusted_if_missing(store);
        add_trusted(store, keys);
    }

    /// The active entries of `list` this device trusts (see the module docs), learning entries
    /// whose evidence chains back to a trusted key. Lookups that fail leave an entry untrusted.
    pub async fn trusted_entries(
        &mut self,
        store: &dyn TrustedKeyStore,
        list: &BTreeMap<Vec<u8>, KeyEntry>,
    ) -> BTreeMap<Vec<u8>, KeyEntry> {
        self.seed_trusted_if_missing(store);
        let local = load_trusted(store);
        let active = |e: &KeyEntry| e.removed_at_ms.is_none();
        let mut trusted: BTreeMap<Vec<u8>, KeyEntry> = list
            .iter()
            .filter(|(id, e)| {
                active(e) && local.get(*id).is_some_and(|pk| same_key(pk, &e.public_key))
            })
            .map(|(id, e)| (id.clone(), e.clone()))
            .collect();
        let account_id = self.device_state().account_id;
        let origins = crate::policy::keys::native_registration_origins(super::RP_ID);
        let mut events: HashMap<[u8; 16], Option<super::AccountEventDetail>> = HashMap::new();
        let mut actions: Option<Vec<Action>> = None;
        // The keyless action path (server-attested, unsigned) only while the vetted record says the
        // account is keyless, where the server's delayed actions are the trust model anyway; on a
        // keyed account only signed `key_add` evidence chains (review IP-4 3rd #1).
        let keyless_account = self
            .remembered_account_policy()
            .ok()
            .flatten()
            .is_some_and(|p| p.security_mode == Some(crate::policy::SecurityMode::Keyless));
        let mut learned = Vec::new();
        loop {
            let mut progress = false;
            for (id, e) in list {
                if !active(e) || trusted.contains_key(id) {
                    continue;
                }
                // An id this device trusts under another public key: never replaced.
                if local.get(id).is_some_and(|pk| !same_key(pk, &e.public_key)) {
                    continue;
                }
                let Some(ev) = e.evidence else {
                    continue;
                };
                let mut ok = false;
                if crate::policy::COMPILED.allow_keyless && keyless_account {
                    if actions.is_none() {
                        actions = Some(Box::pin(self.actions(false)).await.unwrap_or_default());
                    }
                    ok = actions
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .any(|a| action_vouches(a, &ev, id, e));
                }
                if !ok {
                    if let std::collections::hash_map::Entry::Vacant(slot) = events.entry(ev) {
                        slot.insert(Box::pin(self.account_event(&ev)).await.ok());
                    }
                    if let Some(Some(event)) = events.get(&ev) {
                        ok = crate::policy::keys::key_add_evidence(
                            &trusted,
                            id,
                            e,
                            event,
                            super::RP_ID,
                            &origins,
                            &account_id,
                        )
                        .is_some();
                    }
                }
                if ok {
                    trusted.insert(id.clone(), e.clone());
                    learned.push((id.clone(), e.public_key.clone()));
                    progress = true;
                }
            }
            if !progress {
                break;
            }
        }
        if !learned.is_empty() {
            add_trusted(store, learned);
        }
        trusted
    }

    /// The loosening evidence for the stored account policy, for
    /// [`vet_account_policy`](Client::vet_account_policy) (install-policy §5, D88; moved here from
    /// the Linux daemon by IP-9 review M2 so every client resolves it the same way). `None` when
    /// there is nothing to look up or nothing checks out:
    /// - the stored record is the remembered one and reverts nothing: nothing to look up (a record
    ///   whose loosening was reverted is checked again, its evidence may be checkable now);
    /// - no `loosened_by_action`: no evidence;
    /// - a delayed action (keyless builds only, and only while the **remembered** record says the
    ///   account is keyless, where the server's delayed actions are the trust model): its kind,
    ///   state and the `summary.params_hash` fixed at start (IP-4 Q3);
    /// - else an account event (a keyed `policy` step-up or the keyless downgrade): its step-up
    ///   verified under a key this device trusts ([`trusted_entries`](Self::trusted_entries) of
    ///   the remembered entries plus the ones only the incoming record holds,
    ///   [`vetting_list`]), made by a device of the account that is a native app
    ///   ([`Platform::is_native_name`](super::Platform::is_native_name): an unknown platform is
    ///   not), [`crate::policy::keys::event_evidence`].
    ///
    /// `store` is this device's trusted set ([`MemoryTrustedKeyStore`] for a client that keeps
    /// none: it then trusts only the entries this device added itself).
    pub async fn policy_evidence(
        &mut self,
        store: &dyn TrustedKeyStore,
    ) -> Option<crate::policy::LooseningEvidence> {
        let record = match self.account_policy_raw() {
            Ok(Some(Ok(p))) => p,
            _ => return None,
        };
        let remembered = self.device_state().remembered_policy().ok().flatten();
        if remembered.as_ref().is_some_and(|r| {
            r.hash == record.record_hash() && record.loosened_from(&r.values).is_empty()
        }) {
            return None;
        }
        let id = record.loosened_by_action?;
        let keyless_account = remembered
            .as_ref()
            .is_some_and(|r| r.values.security_mode == Some(crate::policy::SecurityMode::Keyless));
        if crate::policy::COMPILED.allow_keyless
            && keyless_account
            && let Ok(actions) = Box::pin(self.actions(false)).await
            && let Some(a) = actions.iter().find(|a| *a.action_id.as_bytes() == id)
        {
            let params_hash = a
                .summary
                .get("params_hash")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| crate::encoding::decode_b64url_array::<32>(s).ok());
            return Some(crate::policy::LooseningEvidence::Action {
                action_id: id,
                kind: a.kind_name.clone(),
                state: serde_json::to_value(a.state)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default(),
                params_hash,
            });
        }
        // An account event, checked against the keys this device trusts (D88 chain of trust). The
        // remembered (vetted) entries decide the state of every key they hold: an incoming record
        // can't bring a removed key back, and a record that marks its own signer removed (the
        // downgrade) is still checked against that key. Entries only the incoming record holds
        // may join through their evidence.
        let mut trusted = remembered?.values;
        let list = vetting_list(&trusted.security_keys, &record.security_keys);
        trusted.security_keys = Box::pin(self.trusted_entries(store, &list)).await;
        let event = Box::pin(self.account_event(&id)).await.ok()?;
        let native = match event.device_id {
            Some(d) => self.devices().await.ok().is_some_and(|list| {
                list.iter()
                    .any(|x| x.device_id == d && super::Platform::is_native_name(&x.platform))
            }),
            None => false,
        };
        let account_id = self.device_state().account_id;
        crate::policy::keys::event_evidence(
            &trusted,
            &record,
            &event,
            native,
            super::RP_ID,
            &account_id,
        )
    }

    /// The key removals of the stored account policy this device can prove, for
    /// [`vet_account_policy_with`](Client::vet_account_policy_with) (data-model §20.1
    /// `removed_evidence`; IP-9 weakness 3, D97): every key the stored record newly marks removed
    /// (active in the remembered record, or not listed there; D97 review F1) whose entry names an account event that
    /// [`crate::policy::keys::removal_evidence`] accepts, checked against the keys this device
    /// trusts (the remembered entries decide each key's state, as in
    /// [`policy_evidence`](Self::policy_evidence)) and made by a native device of the account.
    /// Empty when there is nothing to prove or nothing checks out (each removal then alerts).
    pub async fn key_removal_evidence(
        &mut self,
        store: &dyn TrustedKeyStore,
    ) -> std::collections::BTreeSet<Vec<u8>> {
        Box::pin(self.key_removal_proofs(store)).await.keys
    }

    /// [`key_removal_evidence`](Self::key_removal_evidence), also naming the key whose proof is the
    /// downgrade event made by that key itself (D97 review F4), for
    /// [`vet_account_policy_proofs`](Client::vet_account_policy_proofs).
    pub async fn key_removal_proofs(&mut self, store: &dyn TrustedKeyStore) -> RemovalProofs {
        let mut out = RemovalProofs::default();
        let record = match self.account_policy_raw() {
            Ok(Some(Ok(p))) => p,
            _ => return out,
        };
        let Some(remembered) = self.device_state().remembered_policy().ok().flatten() else {
            return out;
        };
        // D101 (review M2): over a gap, a keyless switch also needs the server's key list empty.
        if record.switches_keyless_over_a_gap(&remembered) {
            out.server_lists_no_key = self.security_keys().await.is_ok_and(|l| l.is_empty());
        }
        // Also entries added and removed in revisions this device skipped: a downgrade record
        // needs those proven too (D97 review F1).
        let removed = record.keys_newly_removed_from(&remembered.values);
        if removed.is_empty() {
            return out;
        }
        let mut trusted = remembered.values;
        let list = vetting_list(&trusted.security_keys, &record.security_keys);
        trusted.security_keys = Box::pin(self.trusted_entries(store, &list)).await;
        let mut devices: Option<Vec<super::DeviceInfo>> = None;
        for id in removed {
            let Some(ev) = record
                .security_keys
                .get(&id)
                .and_then(|e| e.removed_evidence)
            else {
                continue;
            };
            match Box::pin(self.removal_event_verifies(&trusted, &id, &ev, &mut devices)).await {
                Some(kind) if kind == crate::policy::KEYLESS_DOWNGRADE_EVENT => {
                    out.downgraded = Some(id.clone());
                    out.keys.insert(id);
                }
                Some(_) => {
                    out.keys.insert(id);
                }
                None => {}
            }
        }
        out
    }

    /// Whether the account event `ev` proves the removal of `id`
    /// ([`crate::policy::keys::removal_evidence`]) against `trusted`, made by a native device of
    /// the account (`devices`: the device list, fetched once): the event's kind when it does. A
    /// failed lookup proves nothing.
    async fn removal_event_verifies(
        &mut self,
        trusted: &AccountPolicy,
        id: &[u8],
        ev: &[u8; 16],
        devices: &mut Option<Vec<super::DeviceInfo>>,
    ) -> Option<String> {
        let Ok(event) = Box::pin(self.account_event(ev)).await else {
            return None;
        };
        if event.event_id != *ev {
            return None;
        }
        if devices.is_none() {
            *devices = Some(self.devices().await.unwrap_or_default());
        }
        let native = event.device_id.is_some_and(|d| {
            devices
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|x| x.device_id == d && super::Platform::is_native_name(&x.platform))
        });
        let account_id = self.device_state().account_id;
        crate::policy::keys::removal_evidence(
            trusted,
            id,
            &event,
            native,
            super::RP_ID,
            &account_id,
        )
        .then_some(event.kind)
    }

    /// For the backfill (D97 review F2): the removal evidence of keys the signed list still holds
    /// as active but the server no longer lists (`gone`), so the device that marks them removed
    /// can write each entry's `removed_evidence` (data-model §20.1) instead of leaving every other
    /// device an unproven removal. For each key it looks up the account's `key_remove` events for
    /// that credential ([`account_events_for`](Self::account_events_for)), newest first, and takes
    /// the first that verifies against the keys this device trusts in its vetted record
    /// ([`trusted_entries`](Self::trusted_entries)), made by a native device of the account. A key
    /// with none is left out (it is then marked removed without proof, and alerts).
    pub async fn find_removal_evidence(
        &mut self,
        store: &dyn TrustedKeyStore,
        gone: &[Vec<u8>],
    ) -> BTreeMap<Vec<u8>, [u8; 16]> {
        let mut out = BTreeMap::new();
        if gone.is_empty() {
            return out;
        }
        let Ok(mut trusted) = self.vetted_account_policy() else {
            return out;
        };
        let list = trusted.security_keys.clone();
        trusted.security_keys = Box::pin(self.trusted_entries(store, &list)).await;
        let mut devices: Option<Vec<super::DeviceInfo>> = None;
        for id in gone {
            let Ok(ids) =
                Box::pin(self.account_events_for(crate::policy::KEY_REMOVE_EVENT, id)).await
            else {
                continue;
            };
            for ev in ids {
                if Box::pin(self.removal_event_verifies(&trusted, id, &ev, &mut devices))
                    .await
                    .is_some()
                {
                    out.insert(id.clone(), ev);
                    break;
                }
            }
        }
        out
    }

    /// The signed account policy a key-list write starts from: the remembered (vetted) record,
    /// else the stored one, else the defaults.
    pub fn vetted_account_policy(&self) -> Result<AccountPolicy> {
        if let Some(r) = self.remembered_account_policy().ok().flatten() {
            return Ok(r);
        }
        match self.account_policy_raw()? {
            Some(Ok(p)) => Ok(p),
            Some(Err(_)) => Err(Error::Protocol("the stored account policy is unreadable")),
            None => Ok(AccountPolicy::default()),
        }
    }

    /// Changes the signed key list (D88) with `f(keys, this device's id)` and writes the next
    /// record when it changed (`Ok(false)`: nothing to write). The caller syncs first, so the write isn't
    /// against a stale copy; persist the device state after.
    pub async fn update_key_list(
        &mut self,
        f: impl FnOnce(&mut BTreeMap<Vec<u8>, KeyEntry>, [u8; 16]),
    ) -> Result<bool> {
        let mut next = self.vetted_account_policy()?;
        let me = *self.device_state().device_id.as_bytes();
        let before = next.security_keys.clone();
        f(&mut next.security_keys, me);
        if next.security_keys == before {
            return Ok(false);
        }
        Box::pin(self.write_account_policy(&next)).await?;
        Ok(true)
    }

    /// D88: records keys this device just registered (their registrations' COSE public keys): they
    /// join this device's trusted set, then the signed key list as entries it added at `now_ms`
    /// with `evidence`, which other devices check before they trust the keys. The caller syncs first and persists
    /// the device state after.
    pub async fn record_registered_keys(
        &mut self,
        store: &dyn TrustedKeyStore,
        credentials: &[serde_json::Value],
        evidence: Option<[u8; 16]>,
        now_ms: u64,
    ) -> Result<bool> {
        let found = registered_keys(credentials);
        if found.is_empty() {
            return Ok(false);
        }
        // This device registered them: it trusts them (D88 chain of trust).
        self.add_trusted_seeded(
            store,
            found.iter().map(|(id, _, cose)| (id.clone(), cose.clone())),
        );
        Box::pin(self.update_key_list(|keys, me| {
            insert_registered(keys, found, me, now_ms, evidence);
        }))
        .await
    }
}

#[cfg(test)]
#[path = "trusted_keys_tests.rs"]
mod tests;
