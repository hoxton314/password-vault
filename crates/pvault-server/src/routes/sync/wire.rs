//! Request and response bodies of the sync routes (api.md §1.3, §4.13–§4.15, §5). Every request struct
//! is `deny_unknown_fields`; binary values are base64url (`B64`, `B64Bytes`), ids the core id types.

use pvault_core::encoding::{AttachmentId, ItemId, VaultId};
use pvault_core::envelope::WRAPPED_ITEM_KEY_LEN;
use serde::{Deserialize, Deserializer, Serialize};

use crate::http::encoding::{B64, B64Bytes, WireKey32};

/// Length of a vault-key grant (crypto §3.3: `enc (1120) ‖ ct (32) ‖ tag (16)`).
pub const GRANT_LEN: usize = 1168;
/// Length of a `UserKeyBundle` copy (crypto §3.2).
pub const BUNDLE_LEN: usize = 105;
/// Length of the canonical `KdfParams` record (crypto §2.2).
pub const KDF_PARAMS_LEN: usize = pvault_core::kdf::KDF_PARAMS_LEN;

/// `ItemRecord` (api.md §1.3), as a client sends it. `fmt` is implied (`0x01`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemRecordIn {
    /// Vault.
    pub vault_id: VaultId,
    /// Item.
    pub item_id: ItemId,
    /// Registry type (data-model §2.1).
    pub item_type: u16,
    /// Client-set revision, from 1.
    pub revision: u64,
    /// Which `VaultKey` wrapped the item key.
    pub vault_key_epoch: u32,
    /// `nonce ‖ ct(32) ‖ tag`.
    pub wrapped_item_key: B64<WRAPPED_ITEM_KEY_LEN>,
    /// Overview part (ciphertext).
    pub overview: B64Bytes,
    /// Details part (ciphertext).
    pub details: B64Bytes,
}

/// `attachment_ids` of a put (api.md §5.3 step 7). **Absent** = the item's attachments stay as they
/// are (a rotation step, an older client, a `rotate-keys` re-put); **a list**, `[]` included = exactly
/// these after the commit, the item's other ones become `orphan`. `null` is refused like any other
/// non-list.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AttachmentIds(pub Option<Vec<AttachmentId>>);

impl AttachmentIds {
    /// The listed ids, if the field was sent.
    pub fn listed(&self) -> Option<&[AttachmentId]> {
        self.0.as_deref()
    }

    /// The listed ids (none if the field was absent).
    pub fn iter(&self) -> impl Iterator<Item = &AttachmentId> {
        self.0.iter().flatten()
    }

    /// Absent or `[]`.
    pub fn is_empty(&self) -> bool {
        self.0.as_ref().is_none_or(Vec::is_empty)
    }
}

impl<'de> Deserialize<'de> for AttachmentIds {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Vec::<AttachmentId>::deserialize(d).map(|v| Self(Some(v)))
    }
}

/// One put of a commit (api.md §5.3).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutIn {
    /// The new record.
    pub record: ItemRecordIn,
    /// Attachments the item references after this commit; absent = unchanged.
    #[serde(default)]
    pub attachment_ids: AttachmentIds,
}

/// `POST /v1/vaults/{vault_id}/commit` (api.md §5.3).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultCommitBody {
    /// The head the client built on.
    pub base_seq: u64,
    /// `VaultManifest` seq `base_seq + 1`, full signed bytes.
    pub manifest: B64Bytes,
    /// New or changed records (≤ 200).
    #[serde(default)]
    pub puts: Vec<PutIn>,
    /// Purged items.
    #[serde(default)]
    pub deletes: Vec<ItemId>,
    /// Keyless `policy` claim (api.md §19.1 row 26, orchestrator decision 2026-11-25): the `ready`
    /// `policy` action this write of the `vault_settings` item finishes.
    #[serde(default)]
    pub action_id: Option<B64<16>>,
    /// With `action_id`: the client's own SHA-256 of the written `account_policy` record without
    /// `loosened_by_action` (data-model §20.1); must equal the action's.
    #[serde(default)]
    pub params_hash: Option<B64<32>>,
}

/// One new vault in `account/commit`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultCreateIn {
    /// New vault id (client-generated, never used before).
    pub vault_id: VaultId,
    /// The caller's HPKE grant (1168 B).
    pub grant: B64<GRANT_LEN>,
    /// `VaultManifest` seq 1.
    pub vault_manifest: B64Bytes,
    /// The vault's first items (must include its `vault_settings` item).
    #[serde(default)]
    pub puts: Vec<PutIn>,
}

/// `POST /v1/account/commit` (api.md §5.3, §5.2a).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountCommitBody {
    /// The account head the client built on.
    pub base_seq: u64,
    /// `AccountManifest` seq `base_seq + 1` (kind 0x00, or 0x02 under §5.2a).
    pub account_manifest: B64Bytes,
    /// Vaults to create.
    #[serde(default)]
    pub vault_creates: Vec<VaultCreateIn>,
    /// Vaults to delete.
    #[serde(default)]
    pub vault_deletes: Vec<VaultId>,
    /// `AuthKey`, required for a kind 0x02 restore (api.md §8 row 27) and refused otherwise.
    #[serde(default)]
    pub auth_key: Option<WireKey32>,
}

/// `POST /v1/account/password` (api.md §4.14).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordBody {
    /// The current `AuthKey`.
    pub current_auth_key: WireKey32,
    /// The new `KdfParams` record (29 B).
    pub kdf_params: B64<KDF_PARAMS_LEN>,
    /// The new `AuthKey`.
    pub auth_key: WireKey32,
    /// `bundle_kek` under the new `KEK`.
    pub bundle_kek: B64<BUNDLE_LEN>,
    /// `AccountManifest` head + 1 with the new `kdf_params`.
    pub account_manifest: B64Bytes,
}

/// `POST /v1/account/recovery-kit` (api.md §4.13).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKitBody {
    /// The current `AuthKey`.
    pub auth_key: WireKey32,
    /// The new kit's `RecoveryAuthKey`.
    pub recovery_auth_key: WireKey32,
    /// `bundle_recovery` under the new `RecoveryWrapKey`.
    pub bundle_recovery: B64<BUNDLE_LEN>,
    /// `AccountManifest` head + 1 with `recovery_gen + 1`.
    pub account_manifest: B64Bytes,
}

/// `POST /v1/account/policy` (api.md §4.15).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBody {
    /// The current `AuthKey`.
    pub auth_key: WireKey32,
    /// D22 "MP again after N days", seconds, 1 h – 30 d (required on keyed accounts).
    #[serde(default)]
    pub mp_max_age_s: Option<i64>,
    /// Keyless accounts (api.md §19.1 row 26): the delay, seconds.
    #[serde(default)]
    pub action_delay_s: Option<i64>,
    /// Keyless accounts: starts the `policy` claim action for a loosened signed `account_policy`
    /// record, fixing the record's hash (data-model §20.1). Alone with `auth_key`.
    #[serde(default)]
    pub params_hash: Option<B64<32>>,
}

/// One vault of `account/rotate-keys`: the `vaults/{id}/commit` shape plus the new grant.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateVaultIn {
    /// Vault.
    pub vault_id: VaultId,
    /// The vault head the client built on.
    pub base_seq: u64,
    /// `VaultManifest` seq `base_seq + 1`, signed by the (new) current epoch key.
    pub manifest: B64Bytes,
    /// The caller's new HPKE grant (1168 B).
    pub grant: B64<GRANT_LEN>,
    /// Re-wrapped / re-encrypted records (each `revision + 1`).
    #[serde(default)]
    pub puts: Vec<PutIn>,
    /// Purged items.
    #[serde(default)]
    pub deletes: Vec<ItemId>,
}

/// `POST /v1/account/rotate-keys` (api.md §4.15): the union of `account/commit` and one vault commit
/// per vault.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateKeysBody {
    /// The current `AuthKey`.
    pub auth_key: WireKey32,
    /// The account head the client built on.
    pub base_seq: u64,
    /// `AccountManifest` head + 1: kind 0x01 for a user-key rotation, 0x00 for a vault-key rotation only.
    pub account_manifest: B64Bytes,
    /// New `bundle_kek` (user-key rotation only).
    #[serde(default)]
    pub bundle_kek: Option<B64<BUNDLE_LEN>>,
    /// New `bundle_recovery` (user-key rotation only; every rotation makes a new kit).
    #[serde(default)]
    pub bundle_recovery: Option<B64<BUNDLE_LEN>>,
    /// The new kit's `RecoveryAuthKey` (user-key rotation only).
    #[serde(default)]
    pub recovery_auth_key: Option<WireKey32>,
    /// Per-vault commits.
    pub vaults: Vec<RotateVaultIn>,
    /// The paste root re-sealed to the new user key (api.md §18.3), as `PUT /v1/paste-root`'s body.
    /// Kept as raw JSON: [`crate::routes::pastes::root::apply_rotation_paste_root`] reads it, and a
    /// malformed one never fails the rotation.
    #[serde(default)]
    pub paste_root: Option<serde_json::Value>,
}

/// `ItemRecord` as served.
#[derive(Debug, Serialize)]
pub struct ItemRecordOut {
    /// Vault.
    pub vault_id: VaultId,
    /// Item.
    pub item_id: ItemId,
    /// Registry type.
    pub item_type: u16,
    /// Revision.
    pub revision: u64,
    /// Vault key epoch.
    pub vault_key_epoch: u32,
    /// Wrapped item key.
    pub wrapped_item_key: B64Bytes,
    /// Overview part.
    pub overview: B64Bytes,
    /// Details part.
    pub details: B64Bytes,
}

/// Query of `GET /v1/sync`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncQuery {
    /// The client's account HWM seq (0 or absent = everything).
    #[serde(default)]
    pub account_after: u64,
    /// The client's account HWM hash.
    #[serde(default)]
    pub account_after_hash: Option<String>,
    /// The last account event the client saw.
    #[serde(default)]
    pub events_after: i64,
}

/// Query of `GET /v1/vaults/{vault_id}/items`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemsQuery {
    /// Delta cursor (0 = full fetch).
    #[serde(default)]
    pub since: u64,
    /// Page cursor from `next_page`.
    #[serde(default)]
    pub page: Option<String>,
}

/// Query of `GET /v1/vaults/{vault_id}/manifests`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestsQuery {
    /// The client's vault HWM seq.
    #[serde(default)]
    pub after: u64,
    /// Page cursor from `next_page` (the same `after` is sent with it).
    #[serde(default)]
    pub page: Option<String>,
}

/// Path `{vault_id}`.
#[derive(Debug, Deserialize)]
pub struct VaultPath {
    /// Vault.
    pub vault_id: VaultId,
}
