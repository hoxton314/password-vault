//! Device-side verifier state (crypto.md §5.1 "High-water mark", D31, data-model.md §7).
//!
//! Non-secret. Each device persists one [`VerifierState`] per `(server_origin, username)` (the key the
//! remembered `KdfParams` record uses, crypto.md §2.3) and replaces it with the state a successful
//! verification returns. Clearing it makes a fresh device (§5.3).
//!
//! Persisted form: [`VerifierState::encode`] / [`VerifierState::decode`] (CBOR), or any serde format.
//! Both carry a `version` ([`VERIFIER_STATE_VERSION`]) and follow the [`crate::persist`] policy: a
//! state written by a newer core is refused, never replaced (crypto.md §14 OPEN-15).
//!
//! Versions: 1 (first), 2 (adds [`VaultVerifierState::last_verified_ms`] and
//! [`VerifierState::recovery_gen`], crypto.md §5.6, §5.7), 3 (adds
//! [`VerifierState::paste_root_epoch`], the paste-root epoch HWM of crypto.md §23.5 check 6).
//! [`VerifierState::decode`] migrates version 1 and 2 records: the new fields start unknown (`None`),
//! which is the fail-closed value for the version 2 fields (no automatic vault re-anchor until the
//! vault verified once more; no `recovery_gen` comparison for the first manifest after the HWM) and
//! "no paste-root HWM yet" for the version 3 one (the next verified grant is trusted on first sight,
//! as on a fresh device).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::encoding::{AccountId, DeviceId, VaultId};
use crate::persist::{PersistError, check_version};

/// Version of the persisted [`VerifierState`]. Bump it whenever a field is added or changes meaning.
pub const VERIFIER_STATE_VERSION: u32 = 3;

/// A position in a chain: `seq` and the manifest hash `SHA-256(manifest)` at that seq. Used for HWMs,
/// checkpoints and `abandoned_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainPoint {
    /// Manifest seq, ≥ 1.
    pub seq: u64,
    /// `SHA-256(manifest)` (body and every signature).
    #[serde(with = "b64_32")]
    pub hash: [u8; 32],
}

/// What a device remembers about one vault chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultVerifierState {
    /// The vault HWM; `None` until the first verified vault head.
    pub hwm: Option<ChainPoint>,
    /// `signer_epoch` of the HWM manifest, when this device verified it (not after a checkpoint
    /// re-anchor, where only the hash is known). Used for "`signer_epoch` never decreases".
    pub signer_epoch: Option<u32>,
    /// The newest checkpoint for this vault in the verified account chain (§5.1 "Checkpoints"). A
    /// vault chain must pass through it if it is above the HWM, and §5.6 re-anchors on it.
    pub checkpoint: Option<ChainPoint>,
    /// The device clock (`now_ms`, ms since the Unix epoch) of the last sync that verified this vault's
    /// chain, or of a manual re-anchor. `None` = unknown (never verified, reset by a restore, or
    /// migrated from version 1). §5.6: the automatic checkpoint re-anchor of an existing HWM is allowed
    /// only once this is older than [`VAULT_RETENTION_MS`](super::VAULT_RETENTION_MS).
    pub last_verified_ms: Option<u64>,
}

/// Shown persistently after a restore was accepted, until the user acknowledges it (§5.5 step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreNotice {
    /// Seq of the kind 0x02 manifest.
    pub seq: u64,
    /// Device that signed it ("restored by &lt;device&gt;").
    pub writer_device_id: DeviceId,
    /// Its `created_at_ms` ("on &lt;date&gt;").
    pub created_at_ms: u64,
    /// `true` when this device had seen changes the restore dropped: its account HWM went backwards,
    /// or a vault HWM did (a vault-only commit after the backup, even under a linked restore).
    pub regressed: bool,
}

/// Everything a device remembers to verify the next sync of one account (D31). Plain data: the
/// platform stores it (serde) and passes it back; this crate never does I/O.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierState {
    /// Record version, [`VERIFIER_STATE_VERSION`]. Serde refuses any other value; use
    /// [`decode`](Self::decode) to tell "newer" from "malformed".
    #[serde(deserialize_with = "deserialize_version")]
    pub version: u32,
    /// The remembered `account_id` (crypto.md §2.3). Every manifest must carry it.
    pub account_id: AccountId,
    /// Account-chain HWM; `None` on a fresh device.
    pub account: Option<ChainPoint>,
    /// `user_key_epoch` of the account HWM manifest; `None` on a fresh device.
    pub current_epoch: Option<u32>,
    /// `recovery_gen` of the account HWM manifest; `None` on a fresh device (or migrated from
    /// version 1 until the next verified head). It never decreases along the chain (§3.3, §5.7).
    pub recovery_gen: Option<u32>,
    /// `epoch_keys`: `user_key_epoch → user_ed25519_pk` for every epoch verified, never shrunk.
    #[serde(with = "b64_32_map")]
    pub epoch_keys: BTreeMap<u32, [u8; 32]>,
    /// Checkpoints each key transition recorded, by the epoch it moved **into** (§5.4: they bound
    /// which old-epoch vault manifests are still accepted).
    pub transitions: BTreeMap<u32, BTreeMap<VaultId, ChainPoint>>,
    /// Per vault listed in the verified account head.
    pub vaults: BTreeMap<VaultId, VaultVerifierState>,
    /// The newest restore (kind 0x02) manifest this device verified; an older or equal restore is
    /// never accepted again as a regression.
    pub last_restore: Option<ChainPoint>,
    /// Pending restore alert (§5.5 step 3); the platform clears it when the user acknowledges.
    pub restore_notice: Option<RestoreNotice>,
    /// The highest `paste_root_epoch` this device verified for the account (crypto.md §23.5 check 6);
    /// `None` = none yet (fresh device, or migrated from version 1 or 2). A verified paste-root grant
    /// below it is refused (`paste_root_rollback`).
    pub paste_root_epoch: Option<u32>,
}

impl VerifierState {
    /// A fresh device for `account_id`: no HWM, no epoch keys (§5.3 residual risk applies).
    pub fn new(account_id: AccountId) -> Self {
        Self {
            version: VERIFIER_STATE_VERSION,
            account_id,
            account: None,
            current_epoch: None,
            recovery_gen: None,
            epoch_keys: BTreeMap::new(),
            transitions: BTreeMap::new(),
            vaults: BTreeMap::new(),
            last_restore: None,
            restore_notice: None,
            paste_root_epoch: None,
        }
    }

    /// The key of the current epoch, if any.
    pub fn current_key(&self) -> Option<&[u8; 32]> {
        self.current_epoch.and_then(|e| self.epoch_keys.get(&e))
    }

    /// The persisted form: a CBOR map with `version` first.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // Serialising plain data into a Vec can't fail.
        ciborium::into_writer(self, &mut out)
            .unwrap_or_else(|_| unreachable!("in-memory CBOR serialisation"));
        out
    }

    /// Loads the persisted form under the [`crate::persist`] policy. The version is read before
    /// anything else, so a state from a newer core is [`PersistError::NewerVersion`] even when it has
    /// fields this core doesn't know; then the record is decoded strictly (unknown fields refused). A
    /// version 1 or 2 record is migrated (see the module docs); persist the result as version 3.
    pub fn decode(bytes: &[u8]) -> Result<Self, PersistError> {
        let value: ciborium::Value = ciborium::from_reader(bytes)
            .map_err(|_| PersistError::Malformed("verifier state is not CBOR"))?;
        let version = value
            .as_map()
            .and_then(|m| {
                m.iter()
                    .find(|(k, _)| k.as_text() == Some("version"))
                    .map(|(_, v)| v)
            })
            .and_then(|v| v.as_integer())
            .and_then(|i| u32::try_from(i).ok())
            .ok_or(PersistError::Malformed("verifier state has no version"))?;
        if version == 1 {
            return value
                .deserialized::<v1::VerifierStateV1>()
                .map(v1::VerifierStateV1::migrate)
                .map_err(|_| PersistError::Malformed("verifier state fields"));
        }
        if version == 2 {
            return value
                .deserialized::<v2::VerifierStateV2>()
                .map(v2::VerifierStateV2::migrate)
                .map_err(|_| PersistError::Malformed("verifier state fields"));
        }
        check_version(version, VERIFIER_STATE_VERSION)?;
        value
            .deserialized()
            .map_err(|_| PersistError::Malformed("verifier state fields"))
    }
}

/// The version 1 record, read only to migrate it (strict: unknown fields refused).
mod v1 {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    use super::{
        ChainPoint, RestoreNotice, VERIFIER_STATE_VERSION, VaultVerifierState, VerifierState,
    };
    use crate::encoding::{AccountId, VaultId};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct VaultVerifierStateV1 {
        hwm: Option<ChainPoint>,
        signer_epoch: Option<u32>,
        checkpoint: Option<ChainPoint>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct VerifierStateV1 {
        #[allow(dead_code)] // checked to be 1 before this struct is decoded
        version: u32,
        account_id: AccountId,
        account: Option<ChainPoint>,
        current_epoch: Option<u32>,
        #[serde(with = "super::b64_32_map")]
        epoch_keys: BTreeMap<u32, [u8; 32]>,
        transitions: BTreeMap<u32, BTreeMap<VaultId, ChainPoint>>,
        vaults: BTreeMap<VaultId, VaultVerifierStateV1>,
        last_restore: Option<ChainPoint>,
        restore_notice: Option<RestoreNotice>,
    }

    impl VerifierStateV1 {
        pub(super) fn migrate(self) -> VerifierState {
            VerifierState {
                version: VERIFIER_STATE_VERSION,
                account_id: self.account_id,
                account: self.account,
                current_epoch: self.current_epoch,
                recovery_gen: None,
                epoch_keys: self.epoch_keys,
                transitions: self.transitions,
                vaults: self
                    .vaults
                    .into_iter()
                    .map(|(id, v)| {
                        (
                            id,
                            VaultVerifierState {
                                hwm: v.hwm,
                                signer_epoch: v.signer_epoch,
                                checkpoint: v.checkpoint,
                                last_verified_ms: None,
                            },
                        )
                    })
                    .collect(),
                last_restore: self.last_restore,
                restore_notice: self.restore_notice,
                paste_root_epoch: None,
            }
        }
    }
}

/// The version 2 record, read only to migrate it (strict: unknown fields refused).
mod v2 {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    use super::{
        ChainPoint, RestoreNotice, VERIFIER_STATE_VERSION, VaultVerifierState, VerifierState,
    };
    use crate::encoding::{AccountId, VaultId};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct VerifierStateV2 {
        #[allow(dead_code)] // checked to be 2 before this struct is decoded
        version: u32,
        account_id: AccountId,
        account: Option<ChainPoint>,
        current_epoch: Option<u32>,
        recovery_gen: Option<u32>,
        #[serde(with = "super::b64_32_map")]
        epoch_keys: BTreeMap<u32, [u8; 32]>,
        transitions: BTreeMap<u32, BTreeMap<VaultId, ChainPoint>>,
        vaults: BTreeMap<VaultId, VaultVerifierState>,
        last_restore: Option<ChainPoint>,
        restore_notice: Option<RestoreNotice>,
    }

    impl VerifierStateV2 {
        pub(super) fn migrate(self) -> VerifierState {
            VerifierState {
                version: VERIFIER_STATE_VERSION,
                account_id: self.account_id,
                account: self.account,
                current_epoch: self.current_epoch,
                recovery_gen: self.recovery_gen,
                epoch_keys: self.epoch_keys,
                transitions: self.transitions,
                vaults: self.vaults,
                last_restore: self.last_restore,
                restore_notice: self.restore_notice,
                paste_root_epoch: None,
            }
        }
    }
}

fn deserialize_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let v = u32::deserialize(d)?;
    check_version(v, VERIFIER_STATE_VERSION).map_err(serde::de::Error::custom)?;
    Ok(v)
}

/// `[u8; 32]` as base64url without padding (the wire form, crypto.md §1.1).
mod b64_32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    use crate::encoding::{decode_b64url_array, encode_b64url};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_b64url(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        decode_b64url_array::<32>(&s).map_err(D::Error::custom)
    }
}

/// `BTreeMap<u32, [u8; 32]>` with base64url values.
mod b64_32_map {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serializer, de::Error, ser::SerializeMap};

    use crate::encoding::{decode_b64url_array, encode_b64url};

    pub fn serialize<S: Serializer>(m: &BTreeMap<u32, [u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(m.len()))?;
        for (k, v) in m {
            map.serialize_entry(k, &encode_b64url(v))?;
        }
        map.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<u32, [u8; 32]>, D::Error> {
        let raw = BTreeMap::<u32, String>::deserialize(d)?;
        raw.into_iter()
            .map(|(k, v)| {
                decode_b64url_array::<32>(&v)
                    .map(|a| (k, a))
                    .map_err(D::Error::custom)
            })
            .collect()
    }
}
