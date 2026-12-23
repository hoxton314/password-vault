//! What a client keeps: the **persisted device state** ([`DeviceState`], non-secret except the
//! `KEK`-wrapped key blob) and the **unlocked state in RAM** (session token, keys, bundle, vault keys,
//! records). Locking drops the RAM part (crypto §11); the device state stays.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::device::Platform;
use super::error::{Error, Result};
use super::wire::{AccountEvent, AccountState, RecoveryBanner, SessionKind, b64, b64_arr, b64_opt};
use crate::device::{SessionId, SignAlg};
use crate::encoding::{AccountId, DeviceId, ItemId, VaultId};
use crate::envelope::ItemContext;
use crate::kdf::{AuthKey, KdfParams, Kek, RememberedKdf};
use crate::keys::{UserKeyBundle, VaultKey};
use crate::manifest::{AccountManifest, ItemRecordRef, VaultManifest, VerifierState, record_hash};
use crate::persist::{PersistError, check_version};
use crate::secret::SecretString;

/// Version of the persisted [`DeviceState`] (crate::persist policy).
pub const DEVICE_STATE_VERSION: u32 = 1;

/// Everything a device persists for one account on one server (D31, data-model §7). Plain data: the
/// platform stores [`encode`](Self::encode) and passes it back. Losing it makes a fresh device; a
/// record from a newer app is refused, never replaced ([`crate::persist`]).
///
/// Persist it after every successful sign-in and sync (the client changes [`verifier`](Self::verifier)
/// and the remembered `KdfParams` only after a whole sync verified).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceState {
    /// Record version, [`DEVICE_STATE_VERSION`].
    pub version: u32,
    /// The username as typed at sign-in (normalised by the server).
    pub username: String,
    /// The account.
    pub account_id: AccountId,
    /// This device's id.
    pub device_id: DeviceId,
    /// This device's platform.
    pub platform: Platform,
    /// The name it enrolled with.
    pub device_name: String,
    /// `sign_alg` code of `DeviceSignKP` (crypto §8.1).
    pub sign_alg: u8,
    /// `DeviceSignKP` public key.
    #[serde(with = "b64")]
    pub sign_pk: Vec<u8>,
    /// The remembered `KdfParams` record ([`RememberedKdf::to_bytes`]); `None` until the first
    /// verified unlock.
    #[serde(with = "b64_opt")]
    pub remembered_kdf: Option<Vec<u8>>,
    /// HWMs, epoch keys, checkpoints, `last_restore` (crypto §5.1).
    pub verifier: VerifierState,
    /// The `KEK`-wrapped Ed25519 seed (crypto §8.1, Linux without TPM); `None` for hardware keys.
    #[serde(with = "b64_opt")]
    pub device_key_blob: Option<Vec<u8>>,
    /// The account-event cursor (`events_after` of `/v1/sync`).
    pub events_after: u64,
    /// The last signed account policy this device accepted
    /// ([`crate::policy::RememberedPolicy::to_bytes`]; orchestrator decision 2026-11-25, IP-1 Q3):
    /// non-secret, next to the HWMs. Absent until the account has a record (so a state without one
    /// encodes exactly as before).
    #[serde(default, with = "b64_opt", skip_serializing_if = "Option::is_none")]
    pub remembered_policy: Option<Vec<u8>>,
}

impl DeviceState {
    /// A new state for a device that just enrolled (or signed up, or recovered).
    pub fn new(
        username: &str,
        account_id: AccountId,
        device_id: DeviceId,
        platform: Platform,
        device_name: &str,
        sign_alg: SignAlg,
        sign_pk: Vec<u8>,
    ) -> Self {
        Self {
            version: DEVICE_STATE_VERSION,
            username: username.to_owned(),
            account_id,
            device_id,
            platform,
            device_name: device_name.to_owned(),
            sign_alg: sign_alg.code(),
            sign_pk,
            remembered_kdf: None,
            verifier: VerifierState::new(account_id),
            device_key_blob: None,
            events_after: 0,
            remembered_policy: None,
        }
    }

    /// The remembered account policy, if any.
    pub fn remembered_policy(&self) -> Result<Option<crate::policy::RememberedPolicy>> {
        self.remembered_policy
            .as_deref()
            .map(crate::policy::RememberedPolicy::from_bytes)
            .transpose()
            .map_err(Error::from)
    }

    /// The remembered `KdfParams` record, if any.
    pub fn remembered(&self) -> Result<Option<RememberedKdf>> {
        self.remembered_kdf
            .as_deref()
            .map(RememberedKdf::from_bytes)
            .transpose()
            .map_err(Error::from)
    }

    /// The persisted form: CBOR with `version` first.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)
            .unwrap_or_else(|_| unreachable!("in-memory CBOR serialisation"));
        out
    }

    /// Loads the persisted form under the [`crate::persist`] policy (newer version refused, unknown
    /// fields refused). The nested [`VerifierState`] is checked by its own policy too.
    pub fn decode(bytes: &[u8]) -> core::result::Result<Self, PersistError> {
        let value: ciborium::Value = ciborium::from_reader(bytes)
            .map_err(|_| PersistError::Malformed("device state is not CBOR"))?;
        let map = value
            .as_map()
            .ok_or(PersistError::Malformed("device state"))?;
        let field = |name: &str| {
            map.iter()
                .find(|(k, _)| k.as_text() == Some(name))
                .map(|(_, v)| v)
        };
        let version = field("version")
            .and_then(|v| v.as_integer())
            .and_then(|i| u32::try_from(i).ok())
            .ok_or(PersistError::Malformed("device state has no version"))?;
        check_version(version, DEVICE_STATE_VERSION)?;
        // The verifier state has its own version (and may need migration): decode it by its policy.
        let verifier = field("verifier").ok_or(PersistError::Malformed("device state fields"))?;
        let mut vbytes = Vec::new();
        ciborium::into_writer(verifier, &mut vbytes)
            .map_err(|_| PersistError::Malformed("verifier state"))?;
        let verifier = VerifierState::decode(&vbytes)?;
        let mut rest = map.clone();
        rest.retain(|(k, _)| k.as_text() != Some("verifier"));
        let mut s: DeviceStateNoVerifier = ciborium::Value::Map(rest)
            .deserialized()
            .map_err(|_| PersistError::Malformed("device state fields"))?;
        if let Some(r) = &s.remembered_kdf {
            RememberedKdf::from_bytes(r)?;
        }
        if let Some(r) = &s.remembered_policy {
            crate::policy::RememberedPolicy::from_bytes(r)?;
        }
        Ok(Self {
            version: s.version,
            username: core::mem::take(&mut s.username),
            account_id: s.account_id,
            device_id: s.device_id,
            platform: s.platform,
            device_name: core::mem::take(&mut s.device_name),
            sign_alg: s.sign_alg,
            sign_pk: core::mem::take(&mut s.sign_pk),
            remembered_kdf: s.remembered_kdf.take(),
            verifier,
            device_key_blob: s.device_key_blob.take(),
            events_after: s.events_after,
            remembered_policy: s.remembered_policy.take(),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceStateNoVerifier {
    version: u32,
    username: String,
    account_id: AccountId,
    device_id: DeviceId,
    platform: Platform,
    device_name: String,
    sign_alg: u8,
    #[serde(with = "b64")]
    sign_pk: Vec<u8>,
    #[serde(with = "b64_opt")]
    remembered_kdf: Option<Vec<u8>>,
    #[serde(with = "b64_opt")]
    device_key_blob: Option<Vec<u8>>,
    events_after: u64,
    #[serde(default, with = "b64_opt")]
    remembered_policy: Option<Vec<u8>>,
}

// --- RAM state ------------------------------------------------------------------------------------

/// The current session (api.md §2 `session`). The token is a bearer credential for 5 minutes.
pub(crate) struct SessionToken {
    pub session_id: SessionId,
    /// `None` for a `web` session (cookie).
    pub token: Option<SecretString>,
    pub kind: SessionKind,
    pub token_expires_at: i64,
    pub absolute_expires_at: i64,
    pub next_challenge: [u8; 32],
    pub account_state: AccountState,
}

/// What the UI may know about the session (no token).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSummary {
    /// Id.
    pub session_id: SessionId,
    /// Kind.
    pub kind: SessionKind,
    /// When the token needs a refresh (ms).
    pub token_expires_at: i64,
    /// When the session ends (ms): `MP` needed again after that.
    pub absolute_expires_at: i64,
    /// Account state.
    pub account_state: AccountState,
}

/// The keys of the unlock: `KEK` (from the `MP` or the quick-unlock blob), the `KdfParams` it came
/// from, and the `AuthKey` when the `MP` was entered in this unlock.
pub(crate) struct UnlockKeys {
    pub kdf: KdfParams,
    pub kek: Kek,
    pub auth_key: Option<AuthKey>,
}

/// An item record as served (crypto §4.1, api.md §1.3 `ItemRecord`): ciphertext only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Vault.
    pub vault_id: VaultId,
    /// Item.
    pub item_id: ItemId,
    /// Item type (data-model §2.1).
    pub item_type: u16,
    /// Revision (1 for a new item, +1 per write).
    pub revision: u64,
    /// Vault key epoch it is wrapped under.
    pub vault_key_epoch: u32,
    /// `wrapped_item_key` (72 B).
    #[serde(with = "b64_arr")]
    pub wrapped_item_key: [u8; 72],
    /// Overview ciphertext.
    #[serde(with = "b64")]
    pub overview: Vec<u8>,
    /// Details ciphertext.
    #[serde(with = "b64")]
    pub details: Vec<u8>,
}

impl Record {
    /// The borrowed form the manifest functions take.
    pub fn as_ref(&self) -> ItemRecordRef<'_> {
        ItemRecordRef {
            vault_id: self.vault_id,
            item_id: self.item_id,
            item_type: self.item_type,
            revision: self.revision,
            vault_key_epoch: self.vault_key_epoch,
            wrapped_item_key: &self.wrapped_item_key,
            overview: &self.overview,
            details: &self.details,
        }
    }

    /// `record_hash` (crypto §5.1).
    pub fn hash(&self) -> Result<[u8; 32]> {
        Ok(record_hash(&self.as_ref())?)
    }

    /// The envelope context.
    pub fn context(&self) -> ItemContext {
        ItemContext {
            vault_id: self.vault_id,
            item_id: self.item_id,
            item_type: self.item_type,
            revision: self.revision,
            vault_key_epoch: self.vault_key_epoch,
        }
    }
}

/// One vault as this device verified it.
pub struct VaultView {
    pub(crate) key: VaultKey,
    /// Vault key epoch.
    pub key_epoch: u32,
    /// The caller's role (`owner`, `write`, `read`).
    pub role: String,
    /// The caller's grant, as served (its hash is in the account head).
    pub(crate) grant: Vec<u8>,
    /// The verified head.
    pub head: VaultManifest,
    /// Every live record, verified against the head.
    pub records: BTreeMap<ItemId, Record>,
}

impl core::fmt::Debug for VaultView {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VaultView")
            .field("key_epoch", &self.key_epoch)
            .field("role", &self.role)
            .field("head_seq", &self.head.body().seq)
            .field("records", &self.records.len())
            .finish_non_exhaustive()
    }
}

/// The verified account as of the last sync.
pub(crate) struct AccountView {
    pub bundle: UserKeyBundle,
    pub head: AccountManifest,
    pub bundle_kek: Vec<u8>,
    pub bundle_recovery: Vec<u8>,
    pub user_key_epoch: u32,
    pub state: AccountState,
    pub mp_max_age_s: i64,
    pub recovery: Option<RecoveryBanner>,
    pub security_key_count: u64,
    pub backup: Option<super::wire::BackupTimes>,
    pub vaults: BTreeMap<VaultId, VaultView>,
}

/// An account head as a UI shows it (crypto §5.3): the four fields a person can check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadSummary {
    /// The head's `seq`.
    pub seq: u64,
    /// The head's `created_at_ms` (its writer's clock).
    pub created_at_ms: u64,
    /// The device that wrote the head.
    pub writer_device_id: DeviceId,
    /// The head's `user_key_epoch`.
    pub user_key_epoch: u32,
}

impl HeadSummary {
    pub(crate) fn of(head: &AccountManifest) -> Self {
        let b = head.body();
        Self {
            seq: b.seq,
            created_at_ms: b.created_at_ms,
            writer_device_id: b.writer_device_id,
            user_key_epoch: b.user_key_epoch,
        }
    }
}

/// What one sync reported.
#[derive(Debug, Clone, PartialEq)]
pub struct SyncReport {
    /// The verified account head seq.
    pub account_seq: u64,
    /// Chain events the UI must show (key transitions, restores, re-anchors, **fork-suspect
    /// warnings**).
    pub chain_events: Vec<crate::manifest::ChainEvent>,
    /// Account events after the cursor (device enrolled, recovery started, …).
    pub account_events: Vec<AccountEvent>,
    /// A pending or claimed recovery: show the banner with **Cancel recovery**.
    pub recovery: Option<RecoveryBanner>,
    /// Account state.
    pub account_state: AccountState,
    /// `MP` record changed since this device last unlocked (crypto §2.3 notice).
    pub kdf_changed: bool,
    /// How often this sync was read again because a vault key rotation landed in the middle of
    /// it (crypto §9; log the count, never anything read).
    pub torn_retries: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DeviceState {
        let mut s = DeviceState::new(
            "owner",
            AccountId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            Platform::Linux,
            "Laptop",
            SignAlg::Ed25519,
            vec![9; 32],
        );
        s.device_key_blob = Some(vec![5; 72]);
        s.events_after = 4;
        s
    }

    #[test]
    fn device_state_round_trip() {
        let s = sample();
        assert_eq!(DeviceState::decode(&s.encode()).unwrap(), s);
    }

    #[test]
    fn device_state_version_policy() {
        let mut s = sample();
        s.version = 2;
        assert_eq!(
            DeviceState::decode(&s.encode()).unwrap_err(),
            PersistError::NewerVersion {
                found: 2,
                supported: 1
            }
        );
        // An unknown field is refused.
        let s = sample();
        let mut v: ciborium::Value = ciborium::from_reader(&s.encode()[..]).unwrap();
        if let ciborium::Value::Map(m) = &mut v {
            m.push((
                ciborium::Value::Text("new".into()),
                ciborium::Value::Bool(true),
            ));
        }
        let mut bytes = Vec::new();
        ciborium::into_writer(&v, &mut bytes).unwrap();
        assert!(matches!(
            DeviceState::decode(&bytes),
            Err(PersistError::Malformed(_))
        ));
    }
}
