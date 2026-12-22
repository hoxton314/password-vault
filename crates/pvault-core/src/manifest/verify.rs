//! The read rule of crypto.md §5.1 with §5.4 (epochs), §5.5 (restore) and §5.6 (chain unavailable),
//! as pure functions over a [`VerifierState`] and the served bytes. Nothing is mutated in place: each
//! function returns the new state, which the platform persists only once the whole sync verified.

use std::collections::{BTreeMap, BTreeSet};

use super::account::{
    AccountManifest, AccountManifestBody, AccountManifestKind, AccountVaultEntry,
};
use super::record::{ItemRecordRef, record_hash};
use super::restore::ReanchorEvent;
use super::sig::verify;
use super::state::{ChainPoint, RestoreNotice, VaultVerifierState, VerifierState};
use super::vault::VaultManifest;
use super::{ManifestError, VAULT_RETENTION_MS, sha256};
use crate::encoding::{AccountId, EncodingError, VaultId};
use crate::kdf::KdfParams;
use crate::keys::{UserPublicKeys, XWING_PK_LEN};
use crate::sig::Ed25519PublicKey;

/// Something the user should be told about after a verified sync (§5.4, §5.5, §5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainEvent {
    /// A kind 0x01 transition moved the account to `new_epoch` at `seq`.
    KeyTransition {
        /// Seq of the transition manifest.
        seq: u64,
        /// The epoch it moved into.
        new_epoch: u32,
    },
    /// A kind 0x02 restore was verified. Also stored in [`VerifierState::restore_notice`] for the
    /// persistent alert ("account restored from backup by &lt;device&gt; on &lt;date&gt;").
    Restore(RestoreNotice),
    /// A vault chain was re-anchored on a checkpoint (automatic, §5.6) or by the owner (manual).
    VaultReanchored(ReanchorEvent),
    /// **Warning the UI must show** (with the vault, `from_seq`, `to_seq`; not a dismissable info
    /// line): an automatic re-anchor skipped this device's own verified vault HWM (`from_seq` ≥ 1)
    /// without proving that the new chain extends it. That is legitimate after more than
    /// [`VAULT_RETENTION_MS`] offline (the server pruned the chain), but a server that forked the vault
    /// would look the same, and changes this device made after the fork point would be gone (§5.6).
    /// The user should compare the vault on another device (OPEN-6). Always follows the
    /// [`ChainEvent::VaultReanchored`] event for the same re-anchor.
    VaultForkSuspect(ReanchorEvent),
}

/// A vault's entry in a **verified** account head (§3.3): `vault_id`, `vault_key_epoch` and the
/// `grant_hash` the head commits to. [`open_vault_key_grant`](crate::keys::open_vault_key_grant)
/// requires one, so a `VaultKey` can only come from a grant a verified manifest vouches for.
///
/// Only verification makes one ([`SyncOutcome::grant`], [`AccountChainOutcome::grant`]); there is no
/// public constructor, so a caller can't pass a hash it computed from the served grant itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedGrant {
    vault_id: VaultId,
    vault_key_epoch: u32,
    grant_hash: [u8; 32],
}

impl VerifiedGrant {
    fn from_entry(e: &AccountVaultEntry) -> Self {
        Self {
            vault_id: e.vault_id,
            vault_key_epoch: e.vault_key_epoch,
            grant_hash: e.grant_hash,
        }
    }

    fn all(head: &AccountManifest) -> BTreeMap<VaultId, Self> {
        head.body()
            .vaults
            .iter()
            .map(|e| (e.vault_id, Self::from_entry(e)))
            .collect()
    }

    /// The vault.
    pub fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// The vault's current `vault_key_epoch` (≥ 1).
    pub fn vault_key_epoch(&self) -> u32 {
        self.vault_key_epoch
    }

    /// `grant_hash = SHA-256(grant)` as the verified head lists it.
    pub fn grant_hash(&self) -> &[u8; 32] {
        &self.grant_hash
    }

    /// Test vectors only (feature `test-vectors`): an entry from given values, to drive the grant KATs
    /// without a manifest. Never available in release builds.
    #[cfg(any(test, feature = "test-vectors"))]
    #[doc(hidden)]
    pub fn for_test_vectors(vault_id: VaultId, vault_key_epoch: u32, grant_hash: [u8; 32]) -> Self {
        Self {
            vault_id,
            vault_key_epoch,
            grant_hash,
        }
    }
}

/// Result of [`verify_account_chain`].
#[derive(Debug, Clone)]
pub struct AccountChainOutcome {
    /// The state after the chain: account HWM at the head, epochs and checkpoints learned, vault
    /// entries for exactly the vaults the head lists (vault HWMs unchanged until their chains verify).
    pub state: VerifierState,
    /// The verified head.
    pub head: AccountManifest,
    /// Every manifest verified in this call, in chain order (e.g. for the §2.3 "signed change to
    /// exactly this record" check).
    pub verified: Vec<AccountManifest>,
    /// Transitions and restores seen.
    pub events: Vec<ChainEvent>,
    /// The head's grant entries, captured at verification (private, so they can't be swapped).
    grants: BTreeMap<VaultId, VerifiedGrant>,
}

impl AccountChainOutcome {
    /// The verified head's grant entry for `vault_id`, if it lists the vault (§3.3).
    pub fn grant(&self, vault_id: &VaultId) -> Option<VerifiedGrant> {
        self.grants.get(vault_id).copied()
    }
}

/// Result of [`verify_vault_chain`].
#[derive(Debug, Clone)]
pub struct VaultChainOutcome {
    /// The vault's new verifier state (HWM at the head).
    pub state: VaultVerifierState,
    /// The verified head (its item list is what [`check_vault_items`] checks).
    pub head: VaultManifest,
    /// Set when the chain was re-anchored on an account-chain checkpoint (§5.6).
    pub reanchored: Option<ReanchorEvent>,
    /// The re-anchor skipped a vault HWM this device had verified: show
    /// [`ChainEvent::VaultForkSuspect`] (only ever set together with `reanchored`).
    pub fork_suspect: bool,
}

/// The two user public keys a head must list (§3.1): `user_kem_pk ‖ user_ed25519_pk`. Make it from the
/// keys recomputed out of the decrypted bundle (`From<&UserPublicKeys>`); the KEM key is compared as
/// bytes, so it isn't parsed again here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadKeys<'a> {
    /// `UserKP.pk` (X-Wing, 1216 B).
    pub user_kem_pk: &'a [u8; XWING_PK_LEN],
    /// `UserSignKP.pk`.
    pub user_ed25519_pk: Ed25519PublicKey,
}

impl<'a> From<&'a UserPublicKeys> for HeadKeys<'a> {
    fn from(k: &'a UserPublicKeys) -> Self {
        Self {
            user_kem_pk: k.kem.as_bytes(),
            user_ed25519_pk: k.sign,
        }
    }
}

/// What the head must be bound to (§5.1 rule 1, §3.1, §2.3, api.md §5.2 step 1). Blobs that weren't
/// served in this flow are `None` (e.g. a kit recovery checks `bundle_recovery` only).
#[derive(Debug, Clone, Copy)]
pub struct HeadBinding<'a> {
    /// `bundle_kek` as served.
    pub bundle_kek: Option<&'a [u8]>,
    /// `bundle_recovery` as served.
    pub bundle_recovery: Option<&'a [u8]>,
    /// Both public keys, recomputed from the decrypted bundle
    /// ([`UserKeyBundle::public_keys`](crate::keys::UserKeyBundle::public_keys), then `.into()`).
    pub public_keys: HeadKeys<'a>,
    /// The `KdfParams` record used to log in, if this was an `MP` login.
    pub kdf_params: Option<&'a KdfParams>,
}

/// One vault of a sync (api.md §5.2): its grant, its chain from the HWM, its head and every item
/// record the device holds for it after applying the delta.
#[derive(Debug, Clone, Copy)]
pub struct VaultSyncInput<'a> {
    /// The vault.
    pub vault_id: VaultId,
    /// This user's HPKE grant as served.
    pub grant: &'a [u8],
    /// `GET /v1/vaults/{id}/manifests?after=` (ascending), possibly empty.
    pub chain: &'a [&'a [u8]],
    /// The served `VaultManifest` head.
    pub head: &'a [u8],
    /// Every item record of the vault as the device will keep it.
    pub records: &'a [ItemRecordRef<'a>],
}

/// Everything one sync serves (api.md §5.2) plus what the device derived from the bundle.
#[derive(Debug, Clone, Copy)]
pub struct SyncInput<'a> {
    /// `account.chain`: every account manifest after the HWM, ascending.
    pub account_chain: &'a [&'a [u8]],
    /// `account.head`.
    pub account_head: &'a [u8],
    /// `account.bundle_kek`.
    pub bundle_kek: &'a [u8],
    /// `account.bundle_recovery`.
    pub bundle_recovery: &'a [u8],
    /// Both public keys, recomputed from the decrypted `bundle_kek`.
    pub public_keys: HeadKeys<'a>,
    /// The `KdfParams` used to log in (`None` for a quick unlock that didn't run Argon2id).
    pub kdf_params: Option<&'a KdfParams>,
    /// Every vault the server listed (`vaults[]`), each with its chain and items.
    pub vaults: &'a [VaultSyncInput<'a>],
    /// This device's clock, ms since the Unix epoch. **Never** a server-supplied time (`Date` header,
    /// response field): it decides whether the §5.6 automatic re-anchor is allowed
    /// ([`VAULT_RETENTION_MS`]) and is stored as each vault's
    /// [`last_verified_ms`](super::VaultVerifierState::last_verified_ms).
    pub now_ms: u64,
}

/// Result of [`verify_sync`].
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    /// The state to persist (all HWMs raised to the verified heads).
    pub state: VerifierState,
    /// The verified account head.
    pub account_head: AccountManifest,
    /// Account manifests verified in this sync, in order.
    pub verified_account: Vec<AccountManifest>,
    /// The verified vault heads.
    pub vault_heads: BTreeMap<VaultId, VaultManifest>,
    /// Everything the UI should report.
    pub events: Vec<ChainEvent>,
    /// The verified head's grant entries (private, see [`AccountChainOutcome`]).
    grants: BTreeMap<VaultId, VerifiedGrant>,
}

impl SyncOutcome {
    /// The verified head's grant entry for `vault_id`, if it lists the vault: what
    /// [`open_vault_key_grant`](crate::keys::open_vault_key_grant) needs (§3.3).
    pub fn grant(&self, vault_id: &VaultId) -> Option<VerifiedGrant> {
        self.grants.get(vault_id).copied()
    }
}

// --- whole sync -------------------------------------------------------------------------------------

/// The full read rule (§5.1 rules 1–4, api.md §5.2 steps 1–5): the account chain from the HWM, the
/// head's bundle hashes, public keys and `KdfParams`, the vault list, each grant hash, each vault chain
/// from its HWM, and every item. Returns the state to persist; on any error nothing changes.
pub fn verify_sync(
    state: &VerifierState,
    input: &SyncInput<'_>,
) -> Result<SyncOutcome, ManifestError> {
    let account = verify_account_chain(state, input.account_chain, input.account_head)?;
    verify_state(account, input, |state, v| {
        verify_vault_chain(state, &v.vault_id, v.chain, v.head, input.now_ms)
    })
}

/// Verifies an account of which only the newest manifests are at hand (a device's own rescue copy,
/// `rescue.md` §7): the same checks as [`verify_sync`] on the account head, the bundles, the grants, the
/// vault heads and the items, without the chains behind the heads (`account_chain` and each `chain`
/// aren't read).
///
/// The signatures are checked with the key in the decrypted bundle, and every manifest must be of the
/// current epoch. A vault head older than the checkpoint in the account head is `rollback`. **Not
/// shown:** that a head descends from the checkpoint, and which keys came before. The caller must have
/// verified these heads against its own HWMs when it kept them; for anything a server serves, use
/// [`verify_sync`].
pub fn verify_heads(
    account_id: AccountId,
    input: &SyncInput<'_>,
) -> Result<SyncOutcome, ManifestError> {
    let account = verify_account_head(account_id, input.account_head)?;
    verify_state(account, input, |state, v| {
        verify_vault_head(state, &v.vault_id, v.head, input.now_ms)
    })
}

/// The signature of an account head by the key it names; [`verify_state`] compares that key with the
/// bundle's.
fn verify_account_head(
    account_id: AccountId,
    head: &[u8],
) -> Result<AccountChainOutcome, ManifestError> {
    let head = AccountManifest::decode(head)?;
    let b = head.body();
    if b.account_id != account_id {
        return Err(ManifestError::WrongChain);
    }
    if !verify(&b.user_ed25519_pk, head.signed_body(), head.sig()) {
        return Err(ManifestError::BadSignature);
    }
    let mut state = VerifierState::new(account_id);
    learn_epoch_key(&mut state, b.user_key_epoch, &b.user_ed25519_pk)?;
    state.current_epoch = Some(b.user_key_epoch);
    state.account = Some(head.point());
    state.recovery_gen = Some(b.recovery_gen);
    state.vaults = b
        .vaults
        .iter()
        .map(|v| {
            let vs = VaultVerifierState {
                checkpoint: v.checkpoint,
                ..VaultVerifierState::default()
            };
            (v.vault_id, vs)
        })
        .collect();
    Ok(AccountChainOutcome {
        state,
        grants: VerifiedGrant::all(&head),
        head,
        verified: Vec::new(),
        events: Vec::new(),
    })
}

/// One vault head without its chain ([`verify_heads`]).
fn verify_vault_head(
    state: &VerifierState,
    vault_id: &VaultId,
    head: &[u8],
    now_ms: u64,
) -> Result<VaultChainOutcome, ManifestError> {
    let vs = state
        .vaults
        .get(vault_id)
        .ok_or(ManifestError::VaultUnlisted)?;
    let head = VaultManifest::decode(head)?;
    if head.body().vault_id != *vault_id {
        return Err(ManifestError::WrongChain);
    }
    // No transition is known here, so an older epoch's signature is refused.
    check_vault_manifest(state, vault_id, &head, None)?;
    if let Some(cp) = vs.checkpoint {
        if head.body().seq < cp.seq {
            return Err(ManifestError::Rollback);
        }
        if head.body().seq == cp.seq && *head.hash() != cp.hash {
            return Err(ManifestError::CheckpointMismatch);
        }
    }
    Ok(VaultChainOutcome {
        state: VaultVerifierState {
            hwm: Some(head.point()),
            signer_epoch: Some(head.body().signer_epoch),
            checkpoint: vs.checkpoint,
            last_verified_ms: Some(now_ms),
        },
        head,
        reanchored: None,
        fork_suspect: false,
    })
}

/// Everything after the account head's own signature: the bundles, keys and `KdfParams` it is bound to,
/// the vault list, and per vault the grant, the manifests (`check_vault`) and every item.
fn verify_state(
    account: AccountChainOutcome,
    input: &SyncInput<'_>,
    check_vault: impl Fn(
        &VerifierState,
        &VaultSyncInput<'_>,
    ) -> Result<VaultChainOutcome, ManifestError>,
) -> Result<SyncOutcome, ManifestError> {
    check_account_head(
        &account.head,
        &HeadBinding {
            bundle_kek: Some(input.bundle_kek),
            bundle_recovery: Some(input.bundle_recovery),
            public_keys: input.public_keys,
            kdf_params: input.kdf_params,
        },
    )?;

    // api.md §5.2 step 2: the served vault list is exactly the head's.
    let mut served = BTreeMap::new();
    for v in input.vaults {
        if account.head.body().vault(&v.vault_id).is_none() {
            return Err(ManifestError::VaultUnlisted);
        }
        if served.insert(v.vault_id, v).is_some() {
            return Err(ManifestError::Encoding(EncodingError::Duplicate));
        }
    }
    if account
        .head
        .body()
        .vaults
        .iter()
        .any(|v| !served.contains_key(&v.vault_id))
    {
        return Err(ManifestError::VaultMissing);
    }

    let mut new_state = account.state.clone();
    let mut events = account.events;
    let mut vault_heads = BTreeMap::new();
    for (vault_id, v) in served {
        check_grant(&account.head, &vault_id, v.grant)?;
        let out = check_vault(&account.state, v)?;
        check_vault_items(&out.head, v.records)?;
        if let Some(r) = out.reanchored {
            events.push(ChainEvent::VaultReanchored(r));
            if out.fork_suspect {
                events.push(ChainEvent::VaultForkSuspect(r));
            }
        }
        new_state.vaults.insert(vault_id, out.state);
        vault_heads.insert(vault_id, out.head);
    }
    Ok(SyncOutcome {
        state: new_state,
        grants: account.grants,
        account_head: account.head,
        verified_account: account.verified,
        vault_heads,
        events,
    })
}

// --- account chain ----------------------------------------------------------------------------------

/// §5.1 rule 1: verifies `chain` (every account manifest after the HWM, ascending) up to `head`, with
/// kind 0x01 transitions (§5.4) and kind 0x02 restores (§5.5).
///
/// - Fresh device (no HWM): the chain must start at seq 1, kind 0x00, epoch 1; its key is taken on
///   trust (§5.3) and every later manifest is checked against it.
/// - A chain that doesn't link to the HWM is accepted only if its first manifest is a restore signed
///   by the current epoch's key with `abandoned_seq ≥ HWM.seq` (§5.5 step 3). Otherwise: `rollback`
///   (served seq at or below the HWM), `fork` (seq HWM + 1 with another `prev_hash`, or the HWM seq with
///   another hash), `chain_gap` (a later seq). The account chain is never re-anchored (§5.6).
pub fn verify_account_chain(
    state: &VerifierState,
    chain: &[&[u8]],
    head: &[u8],
) -> Result<AccountChainOutcome, ManifestError> {
    let head = AccountManifest::decode(head)?;
    if head.body().account_id != state.account_id {
        return Err(ManifestError::WrongChain);
    }
    let decoded = chain
        .iter()
        .map(|b| AccountManifest::decode(b))
        .collect::<Result<Vec<_>, _>>()?;

    let mut st = state.clone();
    let mut cps: BTreeMap<VaultId, ChainPoint> = st
        .vaults
        .iter()
        .filter_map(|(id, v)| v.checkpoint.map(|c| (*id, c)))
        .collect();
    let mut events = Vec::new();
    let mut verified = Vec::with_capacity(decoded.len());
    let mut prev = st.account;
    let mut rest = decoded.into_iter().peekable();

    match rest.peek() {
        None => match st.account {
            Some(h) if h == head.point() => {}
            Some(h) => return Err(classify_head(Some(h), head.body().seq)),
            None => return Err(ManifestError::ChainGap),
        },
        Some(first) => {
            if first.body().account_id != st.account_id {
                return Err(ManifestError::WrongChain);
            }
            if !links(st.account, first.body().seq, &first.body().prev_hash) {
                if first.body().kind == AccountManifestKind::Restore && st.account.is_some() {
                    let restore = rest.next().ok_or(ManifestError::ChainGap)?;
                    accept_restore_regression(&mut st, &mut cps, &restore, &mut events)?;
                    prev = Some(restore.point());
                    verified.push(restore);
                } else {
                    return Err(classify(st.account, first.body().seq));
                }
            }
        }
    }

    // Each vault's `vault_key_epoch` along the served chain never decreases (§5.7). A restore starts
    // over: the restored state may predate a rotation.
    let mut vault_epochs: BTreeMap<VaultId, u32> = BTreeMap::new();
    for m in rest {
        if m.body().account_id != st.account_id {
            return Err(ManifestError::WrongChain);
        }
        if !links(prev, m.body().seq, &m.body().prev_hash) {
            return Err(classify(prev, m.body().seq));
        }
        if m.body().kind == AccountManifestKind::Restore {
            vault_epochs.clear();
        }
        for e in &m.body().vaults {
            if vault_epochs
                .insert(e.vault_id, e.vault_key_epoch)
                .is_some_and(|p| e.vault_key_epoch < p)
            {
                return Err(ManifestError::VaultKeyEpochDecreased);
            }
        }
        apply_account_manifest(&mut st, &mut cps, &m, &mut events)?;
        prev = Some(m.point());
        verified.push(m);
    }

    if prev != Some(head.point()) {
        return Err(ManifestError::HeadMismatch);
    }
    if st.current_epoch != Some(head.body().user_key_epoch) {
        // Unreachable when the rules above hold; checked so a bug can't skip an epoch rule.
        return Err(ManifestError::EpochMismatch);
    }
    st.account = Some(head.point());
    // The head is the last manifest verified (or the HWM itself): its generation is the new baseline.
    st.recovery_gen = Some(head.body().recovery_gen);
    st.vaults = head
        .body()
        .vaults
        .iter()
        .map(|v| {
            let old = st.vaults.get(&v.vault_id).cloned().unwrap_or_default();
            (
                v.vault_id,
                VaultVerifierState {
                    checkpoint: cps.get(&v.vault_id).copied(),
                    ..old
                },
            )
        })
        .collect();
    Ok(AccountChainOutcome {
        state: st,
        grants: VerifiedGrant::all(&head),
        head,
        verified,
        events,
    })
}

/// Does a manifest at `seq` with `prev_hash` extend `from` (`None` = before seq 1)?
fn links(from: Option<ChainPoint>, seq: u64, prev_hash: &[u8; 32]) -> bool {
    match from {
        None => seq == 1, // seq 1 has a zero prev_hash (checked when decoding)
        Some(p) => p.seq.checked_add(1) == Some(seq) && *prev_hash == p.hash,
    }
}

/// Why a manifest at `seq` doesn't extend `from`.
fn classify(from: Option<ChainPoint>, seq: u64) -> ManifestError {
    match from {
        None => ManifestError::ChainGap,
        Some(p) if seq <= p.seq => ManifestError::Rollback,
        Some(p) if p.seq.checked_add(1) == Some(seq) => ManifestError::Fork,
        Some(_) => ManifestError::ChainGap,
    }
}

/// Why a served head with no chain isn't the HWM.
fn classify_head(hwm: Option<ChainPoint>, head_seq: u64) -> ManifestError {
    match hwm {
        None => ManifestError::ChainGap,
        Some(h) if head_seq < h.seq => ManifestError::Rollback,
        Some(h) if head_seq == h.seq => ManifestError::Fork,
        Some(_) => ManifestError::ChainGap,
    }
}

/// Verifies one linked account manifest and applies it to the working state.
fn apply_account_manifest(
    st: &mut VerifierState,
    cps: &mut BTreeMap<VaultId, ChainPoint>,
    m: &AccountManifest,
    events: &mut Vec<ChainEvent>,
) -> Result<(), ManifestError> {
    let b = m.body();
    match b.kind {
        AccountManifestKind::Normal => match st.current_epoch {
            None => {
                // Genesis (§5.3): trust the first key, but only for a sign-up manifest.
                if b.seq != 1 || b.user_key_epoch != 1 {
                    return Err(ManifestError::EpochMismatch);
                }
                if !verify(&b.user_ed25519_pk, m.signed_body(), m.sig()) {
                    return Err(ManifestError::BadSignature);
                }
                learn_epoch_key(st, 1, &b.user_ed25519_pk)?;
                st.current_epoch = Some(1);
            }
            Some(cur) => {
                if b.user_key_epoch < cur {
                    return Err(ManifestError::StaleEpoch);
                }
                if b.user_key_epoch > cur {
                    return Err(ManifestError::EpochMismatch);
                }
                let key = *st.epoch_keys.get(&cur).ok_or(ManifestError::UnknownEpoch)?;
                if b.user_ed25519_pk != key {
                    return Err(ManifestError::KeyMismatch);
                }
                if !verify(&key, m.signed_body(), m.sig()) {
                    return Err(ManifestError::BadSignature);
                }
            }
        },
        AccountManifestKind::KeyTransition => {
            let cur = st.current_epoch.ok_or(ManifestError::EpochMismatch)?;
            let next = cur.checked_add(1).ok_or(ManifestError::EpochMismatch)?;
            if b.user_key_epoch > next {
                return Err(ManifestError::EpochJump);
            }
            if b.user_key_epoch != next {
                return Err(ManifestError::EpochMismatch);
            }
            b.check_checkpoints_complete()?;
            let old = *st.epoch_keys.get(&cur).ok_or(ManifestError::UnknownEpoch)?;
            if b.user_ed25519_pk == old {
                return Err(ManifestError::KeyMismatch);
            }
            let sig_prev = m.sig_prev().ok_or(ManifestError::BadPrevSignature)?;
            if !verify(&old, m.signed_body(), sig_prev) {
                return Err(ManifestError::BadPrevSignature);
            }
            if !verify(&b.user_ed25519_pk, m.signed_body(), m.sig()) {
                return Err(ManifestError::BadSignature);
            }
            learn_epoch_key(st, next, &b.user_ed25519_pk)?;
            st.current_epoch = Some(next);
            let recorded = b
                .vaults
                .iter()
                .filter_map(|v| v.checkpoint.map(|c| (v.vault_id, c)))
                .collect();
            st.transitions.insert(next, recorded);
            events.push(ChainEvent::KeyTransition {
                seq: b.seq,
                new_epoch: next,
            });
        }
        AccountManifestKind::Restore => {
            // A restore that links to this device's history (the device was behind the backup
            // point): verified like any manifest of the current epoch, nothing regresses at the
            // account level, but vault HWMs follow the restored heads.
            check_restore_signature(st, m)?;
            b.check_checkpoints_complete()?;
            advance_recovery_gen(st, b)?;
            apply_restore(st, cps, m, false, events);
            return Ok(());
        }
    }
    advance_recovery_gen(st, b)?;
    for v in &b.vaults {
        if let Some(cp) = v.checkpoint {
            merge_checkpoint(st, cps, v.vault_id, cp)?;
        }
    }
    Ok(())
}

/// §3.3, §5.4, §9: `recovery_gen` never decreases along the chain, and a kind 0x01 transition sets it
/// to exactly the previous one + 1 (every user key rotation makes a new `RecoveryKey`, CR-3). Kind
/// 0x00 may keep it or raise it (kit regeneration, recovery). Unknown baseline (fresh device, migrated
/// state): nothing to compare, the manifest sets it.
fn advance_recovery_gen(
    st: &mut VerifierState,
    b: &AccountManifestBody,
) -> Result<(), ManifestError> {
    if let Some(prev) = st.recovery_gen {
        if b.recovery_gen < prev {
            return Err(ManifestError::RecoveryGenDecreased);
        }
        if b.kind == AccountManifestKind::KeyTransition
            && prev.checked_add(1) != Some(b.recovery_gen)
        {
            return Err(ManifestError::RecoveryGenNotBumped);
        }
    }
    st.recovery_gen = Some(b.recovery_gen);
    Ok(())
}

/// `epoch_keys[epoch] := key`, never overwriting a different key (never shrunk, never changed).
fn learn_epoch_key(
    st: &mut VerifierState,
    epoch: u32,
    key: &[u8; 32],
) -> Result<(), ManifestError> {
    match st.epoch_keys.get(&epoch) {
        Some(k) if k != key => Err(ManifestError::EpochKeyConflict),
        _ => {
            st.epoch_keys.insert(epoch, *key);
            Ok(())
        }
    }
}

/// Keeps the newest checkpoint per vault; two signed checkpoints at one seq must agree, and one at the
/// vault HWM's seq must name the HWM.
fn merge_checkpoint(
    st: &VerifierState,
    cps: &mut BTreeMap<VaultId, ChainPoint>,
    vault_id: VaultId,
    cp: ChainPoint,
) -> Result<(), ManifestError> {
    if let Some(h) = st.vaults.get(&vault_id).and_then(|v| v.hwm)
        && h.seq == cp.seq
        && h.hash != cp.hash
    {
        return Err(ManifestError::CheckpointMismatch);
    }
    match cps.get(&vault_id) {
        Some(old) if old.seq > cp.seq => {}
        Some(old) if old.seq == cp.seq && old.hash != cp.hash => {
            return Err(ManifestError::CheckpointMismatch);
        }
        _ => {
            cps.insert(vault_id, cp);
        }
    }
    Ok(())
}

/// A restore must be signed by the key of the epoch this device knows as current, and name that key
/// (§5.5 steps 2–3).
fn check_restore_signature(st: &VerifierState, m: &AccountManifest) -> Result<(), ManifestError> {
    let b = m.body();
    let cur = st.current_epoch.ok_or(ManifestError::RestoreUnknownEpoch)?;
    let key = st
        .epoch_keys
        .get(&cur)
        .ok_or(ManifestError::RestoreUnknownEpoch)?;
    if b.user_key_epoch != cur || b.user_ed25519_pk != *key {
        return Err(ManifestError::RestoreUnknownEpoch);
    }
    if !verify(key, m.signed_body(), m.sig()) {
        return Err(ManifestError::BadSignature);
    }
    Ok(())
}

/// §5.5 step 3: accept a regression through `r`, the first manifest of a chain that doesn't link to
/// this device's HWM.
fn accept_restore_regression(
    st: &mut VerifierState,
    cps: &mut BTreeMap<VaultId, ChainPoint>,
    r: &AccountManifest,
    events: &mut Vec<ChainEvent>,
) -> Result<(), ManifestError> {
    let hwm = st.account.ok_or(ManifestError::RestoreUnknownEpoch)?;
    check_restore_signature(st, r)?;
    r.body().check_checkpoints_complete()?;
    let abandoned = r
        .body()
        .abandoned
        .ok_or(ManifestError::Malformed("restore without abandoned_seq"))?;
    if abandoned.seq < hwm.seq {
        return Err(ManifestError::RestoreBelowHwm);
    }
    if abandoned.seq == hwm.seq && abandoned.hash != hwm.hash {
        // It abandoned a different state at this device's seq: the two histories forked.
        return Err(ManifestError::Fork);
    }
    if let Some(last) = st.last_restore
        && r.body().seq <= last.seq
    {
        // A restore this device already passed, or one older than it: replaying it would roll the
        // device back to a state it has already moved past.
        return Err(ManifestError::RestoreReplayed);
    }
    apply_restore(st, cps, r, true, events);
    Ok(())
}

/// Resets the vault HWMs and checkpoints to the restore manifest's checkpoints and records the alert.
/// `regressed` (the account HWM went back) is also set when a vault HWM this device held is dropped:
/// above the restore's checkpoint, at its seq with another hash, or for a vault the restore no longer
/// lists.
/// The restore is the new anchor for `recovery_gen` too (a backup may predate a kit regeneration), and
/// each vault's `last_verified_ms` starts unknown until its chain verifies from the new HWM.
fn apply_restore(
    st: &mut VerifierState,
    cps: &mut BTreeMap<VaultId, ChainPoint>,
    r: &AccountManifest,
    regressed: bool,
    events: &mut Vec<ChainEvent>,
) {
    let b = r.body();
    // Did this device see vault changes the restore drops? (A vault-only commit after the backup
    // moves no account seq, so a linked restore can still lose changes, §5.5.)
    let vault_dropped = st.vaults.iter().any(|(id, old)| {
        let new = b.vault(id).and_then(|v| v.checkpoint);
        match (old.hwm, new) {
            (Some(h), Some(c)) => h.seq > c.seq || (h.seq == c.seq && h.hash != c.hash),
            (Some(_), None) => true,
            (None, _) => false,
        }
    });
    let regressed = regressed || vault_dropped;
    cps.clear();
    st.vaults.clear();
    for v in &b.vaults {
        if let Some(cp) = v.checkpoint {
            cps.insert(v.vault_id, cp);
            st.vaults.insert(
                v.vault_id,
                VaultVerifierState {
                    hwm: Some(cp),
                    signer_epoch: None,
                    checkpoint: Some(cp),
                    last_verified_ms: None,
                },
            );
        }
    }
    st.last_restore = Some(r.point());
    st.recovery_gen = Some(b.recovery_gen);
    let notice = RestoreNotice {
        seq: b.seq,
        writer_device_id: b.writer_device_id,
        created_at_ms: b.created_at_ms,
        regressed,
    };
    st.restore_notice = Some(notice);
    events.push(ChainEvent::Restore(notice));
}

/// §5.1 rule 1, last sentence, and api.md §5.2 step 1: the head commits to the served bundles, to
/// the keys derived from the decrypted bundle, and to the `KdfParams` used to log in.
pub fn check_account_head(
    head: &AccountManifest,
    binding: &HeadBinding<'_>,
) -> Result<(), ManifestError> {
    let b = head.body();
    if let Some(blob) = binding.bundle_kek
        && sha256(blob) != b.bundle_kek_hash
    {
        return Err(ManifestError::BundleHashMismatch);
    }
    if let Some(blob) = binding.bundle_recovery
        && sha256(blob) != b.bundle_recovery_hash
    {
        return Err(ManifestError::BundleHashMismatch);
    }
    if *binding.public_keys.user_kem_pk != *b.user_kem_pk
        || binding.public_keys.user_ed25519_pk.to_bytes() != b.user_ed25519_pk
    {
        return Err(ManifestError::HeadKeyMismatch);
    }
    if let Some(kdf) = binding.kdf_params
        && kdf.to_bytes() != b.kdf_params
    {
        return Err(ManifestError::KdfMismatch);
    }
    Ok(())
}

/// §3.3: a `VaultKey` grant may be used only if its SHA-256 is the `grant_hash` the verified account
/// head lists for that vault.
pub fn check_grant(
    head: &AccountManifest,
    vault_id: &VaultId,
    grant: &[u8],
) -> Result<(), ManifestError> {
    let entry = head
        .body()
        .vault(vault_id)
        .ok_or(ManifestError::VaultUnlisted)?;
    if sha256(grant) != entry.grant_hash {
        return Err(ManifestError::GrantHashMismatch);
    }
    Ok(())
}

// --- vault chains -----------------------------------------------------------------------------------

/// §5.1 rule 2 and §5.6: verifies a vault chain from its HWM (or, automatically, from the newest
/// account-chain checkpoint above the HWM) to `head`. `state` must be the state after the account
/// chain verified (it supplies the current epoch, `epoch_keys`, transitions and checkpoints). `now_ms`
/// is the device clock (see [`SyncInput::now_ms`]); it becomes the vault's `last_verified_ms`.
///
/// Every manifest: linked (`seq + 1`, `prev_hash`), right `vault_id`, `signer_epoch` known, not newer
/// than current and never decreasing, an old epoch only below the checkpoint its transition recorded
/// for this vault, and a valid signature by `epoch_keys[signer_epoch]`. The chain must pass through
/// every signed checkpoint above the anchor (the newest checkpoint and each transition's).
///
/// **Automatic re-anchor (§5.6, security fix).** Starting from the checkpoint instead of the HWM is
/// allowed when this device has no HWM for the vault, or when its `last_verified_ms` is more than
/// [`VAULT_RETENTION_MS`] before `now_ms` (an honest server may have pruned the chain). Otherwise a
/// chain served from the checkpoint is `chain_unavailable`: an honest server still holds the chain
/// from the HWM, and skipping it would let a server hide a fork (and this device's own writes after
/// the fork point) behind a checkpoint that another device's account write put on the other branch.
/// A re-anchor that skips an existing HWM sets [`VaultChainOutcome::fork_suspect`].
pub fn verify_vault_chain(
    state: &VerifierState,
    vault_id: &VaultId,
    chain: &[&[u8]],
    head: &[u8],
    now_ms: u64,
) -> Result<VaultChainOutcome, ManifestError> {
    let vs = state
        .vaults
        .get(vault_id)
        .ok_or(ManifestError::VaultUnlisted)?;
    let head = VaultManifest::decode(head)?;
    if head.body().vault_id != *vault_id {
        return Err(ManifestError::WrongChain);
    }
    let decoded = chain
        .iter()
        .map(|b| VaultManifest::decode(b))
        .collect::<Result<Vec<_>, _>>()?;

    let pins = pins(state, vs, vault_id);
    let hwm = vs.hwm;
    if let Some(h) = hwm
        && pins.iter().any(|p| p.seq == h.seq && p.hash != h.hash)
    {
        return Err(ManifestError::CheckpointMismatch);
    }
    // §5.6: the newest checkpoint, if it is above the HWM, is the only other anchor, and only outside
    // the retention window.
    let reanchor = vs.checkpoint.filter(|c| hwm.is_none_or(|h| c.seq > h.seq));
    let allowed = auto_reanchor_allowed(vs, now_ms);

    let reanchored_to = |cp: ChainPoint| ReanchorEvent {
        vault_id: *vault_id,
        from_seq: hwm.map_or(0, |h| h.seq),
        to_seq: cp.seq,
        manual: false,
    };

    let mut reanchored = None;
    let (mut prev, mut prev_epoch) = match decoded.first() {
        Some(m0) => {
            let (seq, prev_hash) = (m0.body().seq, &m0.body().prev_hash);
            if links(hwm, seq, prev_hash) {
                (hwm, hwm.and(vs.signer_epoch))
            } else if let Some(cp) = reanchor
                && cp.seq.checked_add(1) == Some(seq)
            {
                if !allowed {
                    return Err(ManifestError::ChainUnavailable);
                }
                if *prev_hash != cp.hash {
                    return Err(ManifestError::CheckpointMismatch);
                }
                reanchored = Some(reanchored_to(cp));
                (Some(cp), None)
            } else {
                return Err(classify(hwm, seq));
            }
        }
        None => {
            // No new manifests: the head is the HWM, or the checkpoint we re-anchor on.
            if hwm == Some(head.point()) {
                check_vault_manifest(state, vault_id, &head, vs.signer_epoch)?;
            } else if reanchor == Some(head.point()) {
                if !allowed {
                    return Err(ManifestError::ChainUnavailable);
                }
                check_vault_manifest(state, vault_id, &head, None)?;
                reanchored = Some(reanchored_to(head.point()));
            } else {
                return Err(classify_head(hwm, head.body().seq));
            }
            (Some(head.point()), Some(head.body().signer_epoch))
        }
    };

    let mut prev_key_epoch: Option<u32> = None;
    for m in &decoded {
        if m.body().vault_id != *vault_id {
            return Err(ManifestError::WrongChain);
        }
        if !links(prev, m.body().seq, &m.body().prev_hash) {
            return Err(classify(prev, m.body().seq));
        }
        check_vault_manifest(state, vault_id, m, prev_epoch)?;
        // §5.7: the vault key epoch never decreases along the served chain.
        if prev_key_epoch.is_some_and(|p| m.body().vault_key_epoch < p) {
            return Err(ManifestError::VaultKeyEpochDecreased);
        }
        prev_key_epoch = Some(m.body().vault_key_epoch);
        if pins
            .iter()
            .any(|p| p.seq == m.body().seq && p.hash != *m.hash())
        {
            return Err(ManifestError::CheckpointMismatch);
        }
        prev = Some(m.point());
        prev_epoch = Some(m.body().signer_epoch);
    }

    if prev != Some(head.point()) {
        return Err(ManifestError::HeadMismatch);
    }
    if pins
        .iter()
        .any(|p| p.seq == head.body().seq && p.hash != *head.hash())
    {
        return Err(ManifestError::CheckpointMismatch);
    }
    // Rule 2: the chain must reach every checkpoint the account chain vouches for.
    if pins.iter().any(|p| p.seq > head.body().seq) {
        return Err(ManifestError::Rollback);
    }
    Ok(VaultChainOutcome {
        state: VaultVerifierState {
            hwm: Some(head.point()),
            signer_epoch: Some(head.body().signer_epoch),
            checkpoint: vs.checkpoint,
            last_verified_ms: Some(now_ms),
        },
        head,
        fork_suspect: reanchored.is_some() && hwm.is_some(),
        reanchored,
    })
}

/// §5.6: may this vault re-anchor on a checkpoint automatically? Yes without a HWM (nothing of this
/// device's own to lose; the §5.3 fresh-device residual applies). With one, only if this device last
/// verified the vault more than [`VAULT_RETENTION_MS`] ago by its own clock; unknown or in the future
/// (clock moved back) fails closed.
fn auto_reanchor_allowed(vs: &VaultVerifierState, now_ms: u64) -> bool {
    match (vs.hwm, vs.last_verified_ms) {
        (None, _) => true,
        (Some(_), Some(t)) => now_ms
            .checked_sub(t)
            .is_some_and(|d| d > VAULT_RETENTION_MS),
        (Some(_), None) => false,
    }
}

/// Signed points of this vault's chain: the newest checkpoint and every transition's checkpoint.
pub(super) fn pins(
    state: &VerifierState,
    vs: &VaultVerifierState,
    vault_id: &VaultId,
) -> Vec<ChainPoint> {
    vs.checkpoint
        .into_iter()
        .chain(
            state
                .transitions
                .values()
                .filter_map(|t| t.get(vault_id).copied()),
        )
        .collect()
}

/// Epoch rules and signature of one vault manifest (§5.1 rule 2, §5.4).
pub(super) fn check_vault_manifest(
    state: &VerifierState,
    vault_id: &VaultId,
    m: &VaultManifest,
    prev_epoch: Option<u32>,
) -> Result<(), ManifestError> {
    let cur = state.current_epoch.ok_or(ManifestError::UnknownEpoch)?;
    let e = m.body().signer_epoch;
    if e > cur {
        return Err(ManifestError::UnknownEpoch);
    }
    let key = state
        .epoch_keys
        .get(&e)
        .ok_or(ManifestError::UnknownEpoch)?;
    if prev_epoch.is_some_and(|p| e < p) {
        return Err(ManifestError::EpochDecreased);
    }
    if e < cur {
        // crypto.md §5.1 rule 2: strictly below the checkpoint the transition into e + 1 recorded;
        // §5.4 step 1 makes the checkpoint manifest itself new-key-signed.
        let bound = e
            .checked_add(1)
            .and_then(|n| state.transitions.get(&n))
            .and_then(|t| t.get(vault_id));
        match bound {
            Some(cp) if m.body().seq < cp.seq => {}
            _ => return Err(ManifestError::StaleEpoch),
        }
    }
    if !verify(key, m.signed_body(), m.sig()) {
        return Err(ManifestError::BadSignature);
    }
    Ok(())
}

/// After a vault manifests request failed (410 or a missing link, §5.6): the `after` seq to refetch
/// from, i.e. the newest account-chain checkpoint at or above the vault HWM. `chain_unavailable`
/// (fail closed; only the manual re-anchor is left) when there is no such checkpoint, or when this
/// device verified the vault within [`VAULT_RETENTION_MS`] of `now_ms` (an honest server doesn't 410
/// it then; see [`verify_vault_chain`]).
pub fn vault_reanchor_point(
    state: &VerifierState,
    vault_id: &VaultId,
    now_ms: u64,
) -> Result<u64, ManifestError> {
    let vs = state
        .vaults
        .get(vault_id)
        .ok_or(ManifestError::VaultUnlisted)?;
    match vs.checkpoint {
        Some(cp) if vs.hwm.is_none_or(|h| cp.seq >= h.seq) && auto_reanchor_allowed(vs, now_ms) => {
            Ok(cp.seq)
        }
        _ => Err(ManifestError::ChainUnavailable),
    }
}

// --- items ------------------------------------------------------------------------------------------

/// §5.1 rules 3–4: the records are exactly the head's items, each at the listed revision and hashing
/// to the listed `record_hash`. Missing = error, not skipped; unlisted = error.
pub fn check_vault_items(
    head: &VaultManifest,
    records: &[ItemRecordRef<'_>],
) -> Result<(), ManifestError> {
    let mut seen = BTreeSet::new();
    for r in records {
        if r.vault_id != head.body().vault_id {
            return Err(ManifestError::ItemVaultMismatch);
        }
        if !seen.insert(r.item_id) {
            return Err(ManifestError::DuplicateItem);
        }
        let entry = head
            .body()
            .item(&r.item_id)
            .ok_or(ManifestError::ItemUnlisted)?;
        if r.revision != entry.revision {
            return Err(ManifestError::ItemRevisionMismatch);
        }
        if record_hash(r)? != entry.record_hash {
            return Err(ManifestError::ItemHashMismatch);
        }
    }
    if seen.len() != head.body().items.len() {
        return Err(ManifestError::ItemMissing);
    }
    Ok(())
}
