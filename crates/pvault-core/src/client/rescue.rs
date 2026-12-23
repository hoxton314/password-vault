//! The rescue reader (D119): opens an account from a server backup or from a device's own copy,
//! without the server.
//!
//! The caller (`pvault-rescue`) reads the rows of the backup's database into a [`RescueSnapshot`];
//! nothing in it is trusted. [`RescueSnapshot::unlock`] opens the user key bundle with the `MP` or the
//! recovery kit, then [`RescueSnapshot::open`] runs the same checks as a fresh device's first sync
//! (crypto §5.1, [`verify_sync`]): the whole account chain, the head bound to that bundle, every grant,
//! vault chain and item record. What comes out is read-only and lives in RAM; there is no transport,
//! no device key and nothing to write with.
//!
//! **What the checks can't say:** a backup has no counterpart of a device's HWM, so an old copy, or an
//! old copy passed off as a new one, verifies. [`RescuedAccount::last_change_ms`] is the newest
//! signed time in the copy; show it.
//!
//! **A device's own copy.** [`Client::rescue_snapshot`] takes the account as this device has it open,
//! verified against its HWMs, and opens it once with the code above, so a copy is only made of what this
//! device accepted and is known to open. It holds the present state only: the newest manifests, not the
//! chains behind them ([`verify_heads`]). [`RescueCopy`] is its file format; the caller encrypts it
//! before it reaches a disk.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::state::{Record, VaultView};
use super::sync::{Fetched, Fetched1, open_details, open_overview, open_vaults};
use super::transport::Transport;
use super::wire::{AccountState, b64, b64_list};
use crate::encoding::{AccountId, ItemId, VaultId};
use crate::kdf::{KdfParams, RecoveryKey, check_prelogin, derive_auth_key_and_kek};
use crate::keys::{BundleKekAd, BundleRecoveryAd, UserKeyBundle};
use crate::manifest::{
    HeadKeys, VaultManifest, VerifierState, verify_account_chain, verify_heads, verify_sync,
};
use crate::model::{Details, Overview, OverviewBody, canonical_vault_settings};
use crate::persist::{PersistError, check_version};
use crate::secret::SecretString;

/// One vault of a backup, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RescueVault {
    /// Vault.
    pub id: VaultId,
    /// The account's role.
    pub role: String,
    /// The account's grant.
    #[serde(with = "b64")]
    pub grant: Vec<u8>,
    /// Every stored manifest, ascending; the last one is the head. The server prunes old ones, so it
    /// may start after seq 1. With [`RescueSnapshot::heads_only`], the head alone.
    #[serde(with = "b64_list")]
    pub manifests: Vec<Vec<u8>>,
    /// Every live item.
    pub records: Vec<Record>,
}

/// One account of a backup, as stored. Ciphertext and signed manifests; nothing is verified yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RescueSnapshot {
    /// The account name.
    pub username: String,
    /// The account.
    pub account_id: AccountId,
    /// Stored `KdfParams` (checked before Argon2id runs).
    #[serde(with = "b64")]
    pub kdf_params: Vec<u8>,
    /// Stored user key epoch.
    pub user_key_epoch: u32,
    /// Stored recovery generation.
    pub recovery_gen: u32,
    /// The bundle under the `KEK`.
    #[serde(with = "b64")]
    pub bundle_kek: Vec<u8>,
    /// The bundle under the recovery kit.
    #[serde(with = "b64")]
    pub bundle_recovery: Vec<u8>,
    /// Every account manifest, ascending from seq 1; the last one is the head. With
    /// [`heads_only`](Self::heads_only), the head alone.
    #[serde(with = "b64_list")]
    pub manifests: Vec<Vec<u8>>,
    /// The vaults the account has a grant for.
    pub vaults: Vec<RescueVault>,
    /// A device's own copy: no chains, checked by [`verify_heads`]. Says how the snapshot was read, never
    /// what the copy claims: a server backup without its chains is refused.
    #[serde(skip)]
    pub heads_only: bool,
}

/// The first bytes of an encoded [`RescueCopy`].
pub const RESCUE_COPY_MAGIC: &[u8] = b"pvault rescue copy\n";

/// The largest encoded [`RescueCopy`] that is written or read (attachments aren't in it).
pub const RESCUE_COPY_MAX_BYTES: usize = 256 << 20;

/// Version of the encoded [`RescueCopy`].
const RESCUE_COPY_VERSION: u32 = 1;

/// A device's own copy of one account, as written to a file (inside the file's encryption). Like a
/// server backup it holds ciphertext and signed manifests, and nothing in it is trusted when read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RescueCopy {
    /// When the copy was made (ms, the device's clock; not signed).
    pub made_at_ms: u64,
    /// The account.
    pub snapshot: RescueSnapshot,
}

#[derive(Serialize)]
struct CopyRef<'a> {
    version: u32,
    made_at_ms: u64,
    snapshot: &'a RescueSnapshot,
}

#[derive(Deserialize)]
struct CopyVersion {
    version: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyOwned {
    #[serde(rename = "version")]
    _version: u32,
    made_at_ms: u64,
    snapshot: RescueSnapshot,
}

impl RescueCopy {
    /// [`RESCUE_COPY_MAGIC`], then CBOR with `version` first.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = RESCUE_COPY_MAGIC.to_vec();
        ciborium::into_writer(
            &CopyRef {
                version: RESCUE_COPY_VERSION,
                made_at_ms: self.made_at_ms,
                snapshot: &self.snapshot,
            },
            &mut out,
        )
        .unwrap_or_else(|_| unreachable!("in-memory CBOR serialisation"));
        out
    }

    /// Reads an encoded copy under the [`crate::persist`] policy: a newer version, an unknown field
    /// or trailing bytes are refused. The content is checked by [`RescueSnapshot::open`].
    pub fn decode(bytes: &[u8]) -> core::result::Result<Self, PersistError> {
        let body = bytes
            .strip_prefix(RESCUE_COPY_MAGIC)
            .ok_or(PersistError::Malformed("not a rescue copy"))?;
        // Twice through the bytes rather than once into a generic tree: a tree of a hostile file takes
        // many times the file's size.
        let v: CopyVersion = ciborium::from_reader(body)
            .map_err(|_| PersistError::Malformed("rescue copy has no version"))?;
        check_version(v.version, RESCUE_COPY_VERSION)?;
        let mut rest = body;
        let c: CopyOwned = ciborium::from_reader(&mut rest)
            .map_err(|_| PersistError::Malformed("rescue copy fields"))?;
        if !rest.is_empty() {
            return Err(PersistError::Malformed("bytes after the rescue copy"));
        }
        Ok(Self {
            made_at_ms: c.made_at_ms,
            snapshot: RescueSnapshot {
                heads_only: true,
                ..c.snapshot
            },
        })
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The account as of this device's last [`sync`](Self::sync) and its own writes since, for its own
    /// [`RescueCopy`]: the newest manifests and every item, without earlier states. Nothing is read
    /// from the server; what is in RAM was verified against the HWMs. It is opened once here with this
    /// unlock's keys, by the code that reads a copy.
    pub fn rescue_snapshot(&self) -> Result<RescueSnapshot> {
        self.require_session()?;
        let a = self.account()?;
        let keys = self.keys()?;
        let head = a.head.body();
        let snapshot = RescueSnapshot {
            username: self.device.username.clone(),
            account_id: self.device.account_id,
            kdf_params: head.kdf_params.to_vec(),
            user_key_epoch: a.user_key_epoch,
            recovery_gen: head.recovery_gen,
            bundle_kek: a.bundle_kek.clone(),
            bundle_recovery: a.bundle_recovery.clone(),
            manifests: vec![a.head.bytes().to_vec()],
            vaults: a
                .vaults
                .iter()
                .map(|(id, v)| RescueVault {
                    id: *id,
                    role: v.role.clone(),
                    grant: v.grant.clone(),
                    manifests: vec![v.head.bytes().to_vec()],
                    records: v.records.values().cloned().collect(),
                })
                .collect(),
            heads_only: true,
        };
        let bundle = UserKeyBundle::open_kek(
            &a.bundle_kek,
            &keys.kek,
            &BundleKekAd {
                account_id: self.device.account_id,
                user_key_epoch: a.user_key_epoch,
                kdf_params: keys.kdf,
            },
        )?;
        let key = RescueKey {
            bundle,
            kdf: Some(keys.kdf),
        };
        snapshot.clone().open(key, self.config.now())?;
        Ok(snapshot)
    }
}

/// What opens a backup.
pub enum RescueFactor<'a> {
    /// The master password at the time of the backup.
    MasterPassword(&'a SecretString),
    /// The recovery kit as printed, of the kit generation in the backup.
    Kit(&'a str),
}

/// The opened user key bundle, for [`RescueSnapshot::open`].
pub struct RescueKey {
    bundle: UserKeyBundle,
    /// Set when the `MP` opened it: the head must name these parameters.
    kdf: Option<KdfParams>,
}

impl core::fmt::Debug for RescueKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RescueKey(..)")
    }
}

impl RescueSnapshot {
    /// Opens the user key bundle. Runs Argon2id for the `MP` (seconds; use a blocking thread), after
    /// the checks every pre-login runs on the stored `KdfParams`. A wrong `MP` or kit, or a damaged
    /// bundle, is `bundle_open_failed`; a mistyped kit is a `recovery_*` code.
    pub fn unlock(&self, factor: &RescueFactor<'_>) -> Result<RescueKey> {
        match factor {
            RescueFactor::MasterPassword(mp) => {
                let params = check_prelogin(&self.account_id, &self.kdf_params, None)?.params;
                let (_, kek) = derive_auth_key_and_kek(mp, &params)?;
                let kdf = *params.params();
                let bundle = UserKeyBundle::open_kek(
                    &self.bundle_kek,
                    &kek,
                    &BundleKekAd {
                        account_id: self.account_id,
                        user_key_epoch: self.user_key_epoch,
                        kdf_params: kdf,
                    },
                )?;
                Ok(RescueKey {
                    bundle,
                    kdf: Some(kdf),
                })
            }
            RescueFactor::Kit(typed) => {
                let kit = RecoveryKey::parse_printed(typed)?;
                let bundle = UserKeyBundle::open_recovery(
                    &self.bundle_recovery,
                    &kit.wrap_key(&self.account_id, self.recovery_gen),
                    &BundleRecoveryAd {
                        account_id: self.account_id,
                        user_key_epoch: self.user_key_epoch,
                        recovery_gen: self.recovery_gen,
                    },
                )?;
                Ok(RescueKey { bundle, kdf: None })
            }
        }
    }

    /// Verifies everything as a fresh device would ([`verify_sync`]; a device's own copy:
    /// [`verify_heads`]) and opens the vaults. All or nothing: one record that doesn't match its
    /// manifest refuses the copy.
    pub fn open(self, key: RescueKey, now_ms: u64) -> Result<RescuedAccount> {
        let state = VerifierState::new(self.account_id);
        let heads_only = self.heads_only;
        let anchors = if heads_only {
            if self.manifests.len() != 1 || self.vaults.iter().any(|v| v.manifests.len() != 1) {
                return Err(Error::Protocol("a device's copy has one manifest each"));
            }
            BTreeMap::new()
        } else {
            self.anchors(&state)?
        };
        let mut vaults = Vec::with_capacity(self.vaults.len());
        for v in self.vaults {
            let after = anchors.get(&v.id).copied().unwrap_or(0);
            let head = v
                .manifests
                .last()
                .cloned()
                .ok_or(Error::Protocol("vault without manifests"))?;
            let mut chain = Vec::new();
            for m in v.manifests {
                if VaultManifest::decode(&m)?.body().seq > after {
                    chain.push(m);
                }
            }
            let mut records = BTreeMap::new();
            for r in v.records {
                if r.vault_id != v.id {
                    return Err(Error::Protocol("item of another vault"));
                }
                if records.insert(r.item_id, r).is_some() {
                    return Err(Error::Protocol("item stored twice"));
                }
            }
            vaults.push(Fetched1 {
                id: v.id,
                role: v.role,
                grant: v.grant,
                chain,
                head,
                records,
            });
        }
        let head = self
            .manifests
            .last()
            .cloned()
            .ok_or(Error::Protocol("account without manifests"))?;
        let fetched = Fetched {
            chain: self.manifests,
            head,
            user_key_epoch: self.user_key_epoch,
            bundle_kek: self.bundle_kek,
            bundle_recovery: self.bundle_recovery,
            vaults,
            // Server-side facts a reader has no use for.
            state: AccountState::Active,
            mp_max_age_s: 0,
            recovery: None,
            events: Vec::new(),
            security_key_count: 0,
            backup: None,
        };
        let pks = key.bundle.public_keys();
        let out = fetched.with_input(HeadKeys::from(&pks), key.kdf.as_ref(), now_ms, |i| {
            if heads_only {
                verify_heads(self.account_id, i)
            } else {
                verify_sync(&state, i)
            }
        })?;
        let vaults = open_vaults(self.account_id, &key.bundle, fetched.vaults, &out)?;
        let last_change_ms = out
            .vault_heads
            .values()
            .map(|h| h.body().created_at_ms)
            .chain([out.account_head.body().created_at_ms])
            .max()
            .unwrap_or(0);
        Ok(RescuedAccount {
            username: self.username,
            account_id: self.account_id,
            last_change_ms,
            vaults,
        })
    }

    /// Where each vault's chain starts for a device that has seen nothing, from the verified account
    /// chain: the checkpoint of the newest restore for the vaults it lists (crypto §5.5; the chain
    /// check makes it their HWM), else the vault's newest checkpoint (§5.6). Vaults without either
    /// start at seq 1.
    fn anchors(&self, state: &VerifierState) -> Result<BTreeMap<VaultId, u64>> {
        let refs: Vec<&[u8]> = self.manifests.iter().map(Vec::as_slice).collect();
        let head = *refs
            .last()
            .ok_or(Error::Protocol("account without manifests"))?;
        let verified = verify_account_chain(state, &refs, head)?;
        Ok(verified
            .state
            .vaults
            .iter()
            .filter_map(|(id, v)| v.hwm.or(v.checkpoint).map(|c| (*id, c.seq)))
            .collect())
    }
}

/// An account opened from a backup: read-only, in RAM.
#[derive(Debug)]
pub struct RescuedAccount {
    username: String,
    account_id: AccountId,
    last_change_ms: u64,
    vaults: BTreeMap<VaultId, VaultView>,
}

impl RescuedAccount {
    /// The account name (from the backup's database, not signed).
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The account.
    pub fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The newest time in the signed heads (ms, the writing device's clock): the last change this
    /// copy holds. A newer copy may exist.
    pub fn last_change_ms(&self) -> u64 {
        self.last_change_ms
    }

    /// The vaults.
    pub fn vault_ids(&self) -> impl Iterator<Item = VaultId> + '_ {
        self.vaults.keys().copied()
    }

    /// The vault's name: the title of its canonical `vault_settings` item, if it has one.
    pub fn vault_name(&self, vault_id: &VaultId) -> Result<Option<String>> {
        let mut settings: Vec<_> = self
            .overviews(vault_id)?
            .into_iter()
            .filter(|(_, _, ov)| matches!(ov.body, OverviewBody::VaultSettings(_)))
            .map(|(id, _, ov)| (id, ov.common))
            .collect();
        let id = canonical_vault_settings(settings.iter().map(|(id, c)| (*id, c)));
        let at = settings.iter().position(|(i, _)| Some(*i) == id);
        Ok(at.map(|i| settings.swap_remove(i).1.title))
    }

    /// Every item's id, revision and overview.
    pub fn overviews(&self, vault_id: &VaultId) -> Result<Vec<(ItemId, u64, Overview)>> {
        let v = self.vaults.get(vault_id).ok_or(Error::UnknownVault)?;
        v.records
            .values()
            .map(|r| Ok((r.item_id, r.revision, open_overview(v, r)?)))
            .collect()
    }

    /// One item, both parts (details decrypted on demand).
    pub fn item(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<(Overview, Details)> {
        let v = self.vaults.get(vault_id).ok_or(Error::UnknownVault)?;
        let r = v.records.get(item_id).ok_or(Error::UnknownItem)?;
        Ok((open_overview(v, r)?, open_details(v, r)?))
    }
}

#[cfg(test)]
mod tests {
    use ciborium::Value;

    use super::*;

    fn copy() -> RescueCopy {
        let vault = VaultId::from_bytes([2; 16]);
        RescueCopy {
            made_at_ms: 1_790_000_000_000,
            snapshot: RescueSnapshot {
                username: "owner".into(),
                account_id: AccountId::from_bytes([1; 16]),
                kdf_params: vec![3; 5],
                user_key_epoch: 4,
                recovery_gen: 5,
                bundle_kek: vec![6; 7],
                bundle_recovery: vec![8; 9],
                heads_only: true,
                manifests: vec![vec![10; 11]],
                vaults: vec![RescueVault {
                    id: vault,
                    role: "owner".into(),
                    grant: vec![12; 13],
                    manifests: vec![vec![14; 15]],
                    records: vec![Record {
                        vault_id: vault,
                        item_id: ItemId::from_bytes([16; 16]),
                        item_type: 1,
                        revision: 17,
                        vault_key_epoch: 18,
                        wrapped_item_key: [19; 72],
                        overview: vec![20; 21],
                        details: vec![22; 23],
                    }],
                }],
            },
        }
    }

    /// The encoded copy after `change` to its top-level map.
    fn changed(change: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
        let b = copy().encode();
        let mut v: Value = ciborium::from_reader(&b[RESCUE_COPY_MAGIC.len()..]).unwrap();
        change(v.as_map_mut().unwrap());
        let mut out = RESCUE_COPY_MAGIC.to_vec();
        ciborium::into_writer(&v, &mut out).unwrap();
        out
    }

    #[test]
    fn a_copy_reads_back() {
        assert_eq!(RescueCopy::decode(&copy().encode()).unwrap(), copy());
        // The helper below changes nothing by itself.
        assert_eq!(changed(|_| ()), copy().encode());
    }

    #[test]
    fn a_newer_copy_says_so_whatever_else_is_in_it() {
        let b = changed(|m| {
            m[0].1 = Value::from(2);
            m.push(("later".into(), Value::from(1)));
            m[2].1 = Value::from("not a snapshot");
        });
        assert_eq!(
            RescueCopy::decode(&b),
            Err(PersistError::NewerVersion {
                found: 2,
                supported: 1
            })
        );
    }

    #[test]
    fn malformed_copies_are_refused() {
        let good = copy().encode();
        let malformed = |b: &[u8], what: &str| {
            assert!(
                matches!(RescueCopy::decode(b), Err(PersistError::Malformed(_))),
                "{what}"
            );
        };
        malformed(&good[1..], "magic");
        malformed(b"", "empty");
        malformed(&[&good[..], &[0]].concat(), "trailing byte");
        for n in RESCUE_COPY_MAGIC.len()..good.len() {
            malformed(&good[..n], "cut short");
        }
        malformed(&changed(|m| m[0].1 = Value::from(0)), "version 0");
        malformed(&changed(|m| drop(m.remove(0))), "no version");
        malformed(&changed(|m| drop(m.remove(2))), "no snapshot");
        malformed(
            &changed(|m| m.push(("more".into(), Value::Null))),
            "unknown field",
        );
        malformed(
            &changed(|m| {
                let snapshot = m[2].1.as_map_mut().unwrap();
                snapshot.push(("more".into(), Value::Null));
            }),
            "unknown field in the snapshot",
        );
        // 2^20 + 1 empty manifests: a small file, not a chain.
        let mut many = copy();
        many.snapshot.manifests = vec![vec![]; (1 << 20) + 1];
        malformed(&many.encode(), "too many manifests");
        // An array that claims to be huge: an error, not an allocation.
        let mut huge = RESCUE_COPY_MAGIC.to_vec();
        huge.extend([0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        malformed(&huge, "a map of 2^64 entries");
    }
}
