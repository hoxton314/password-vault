//! `VaultManifest` (crypto.md §5.1): encoding, decoding and signing.

use super::account::check_common;
use super::state::ChainPoint;
use super::{ManifestError, sha256};
use crate::encoding::{Decoder, DeviceId, Encoder, FMT_V1, ItemId, SIG_LEN, VaultId, tags};
use crate::keys::UserSignKp;

/// [`check_common`] plus `vault_key_epoch` ≥ 1 (§3.3: writers must not use 0).
fn check_vault_common(
    seq: u64,
    prev_hash: &[u8; 32],
    signer_epoch: u32,
    vault_key_epoch: u32,
) -> Result<(), ManifestError> {
    check_common(seq, prev_hash, signer_epoch)?;
    if vault_key_epoch == 0 {
        return Err(ManifestError::Malformed("vault_key_epoch 0"));
    }
    Ok(())
}

/// Encoded size of one item entry: `item_id ‖ revision ‖ record_hash`.
const ITEM_ENTRY_LEN: usize = 16 + 8 + 32;

/// One item in a `VaultManifest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultItemEntry {
    /// `item_id`; the list is sorted by it, unique.
    pub item_id: ItemId,
    /// The item's current `revision`.
    pub revision: u64,
    /// [`record_hash`](super::record_hash) of that revision's record.
    pub record_hash: [u8; 32],
}

/// The signed part of a `VaultManifest` (crypto.md §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultManifestBody {
    /// `vault_id`.
    pub vault_id: VaultId,
    /// `seq`, from 1.
    pub seq: u64,
    /// `SHA-256` of the previous vault manifest; zeros for seq 1.
    pub prev_hash: [u8; 32],
    /// Current `vault_key_epoch`, from 1 (§3.3).
    pub vault_key_epoch: u32,
    /// The `user_key_epoch` whose key signs this manifest.
    pub signer_epoch: u32,
    /// Informational: which device wrote it.
    pub writer_device_id: DeviceId,
    /// Informational: when (ms since the Unix epoch, writer's clock).
    pub created_at_ms: u64,
    /// Items, sorted ascending by `item_id`, unique. Deletion = absent.
    pub items: Vec<VaultItemEntry>,
}

impl VaultManifestBody {
    /// The signed message: `"pvault/v1/vault-manifest"\0 ‖ fmt ‖ vault_id ‖ … ‖ item list`. Refuses an
    /// unsorted or duplicate item list.
    pub fn encode(&self) -> Result<Vec<u8>, ManifestError> {
        check_vault_common(
            self.seq,
            &self.prev_hash,
            self.signer_epoch,
            self.vault_key_epoch,
        )?;
        let mut e = Encoder::with_capacity(
            tags::VAULT_MANIFEST.len() + 100 + self.items.len() * ITEM_ENTRY_LEN,
        );
        e.tag(tags::VAULT_MANIFEST)
            .u8(FMT_V1)
            .id(&self.vault_id)
            .u64(self.seq)
            .fixed(&self.prev_hash)
            .u32(self.vault_key_epoch)
            .u32(self.signer_epoch)
            .id(&self.writer_device_id)
            .u64(self.created_at_ms)
            .list(
                &self.items,
                |i| i.item_id,
                |e, i| {
                    e.id(&i.item_id).u64(i.revision).fixed(&i.record_hash);
                },
            );
        Ok(e.finish()?)
    }

    /// The entry for `item_id`, if listed.
    pub fn item(&self, item_id: &ItemId) -> Option<&VaultItemEntry> {
        self.items
            .binary_search_by(|i| i.item_id.cmp(item_id))
            .ok()
            .map(|i| &self.items[i])
    }

    /// A successor of `prev`: same items and epochs, `seq + 1`, `prev_hash` chained. The caller
    /// applies its puts and deletes and sets `signer_epoch` to the current epoch.
    pub fn successor(prev: &VaultManifest, writer_device_id: DeviceId, created_at_ms: u64) -> Self {
        let mut next = prev.body().clone();
        next.seq = prev.body().seq.saturating_add(1);
        next.prev_hash = *prev.hash();
        next.writer_device_id = writer_device_id;
        next.created_at_ms = created_at_ms;
        next
    }

    fn decode_body(d: &mut Decoder<'_>) -> Result<Self, ManifestError> {
        d.tag(tags::VAULT_MANIFEST)?;
        d.fmt_v1()?;
        let vault_id: VaultId = d.id()?;
        let seq = d.u64()?;
        let prev_hash = d.array::<32>()?;
        let vault_key_epoch = d.u32()?;
        let signer_epoch = d.u32()?;
        let writer_device_id: DeviceId = d.id()?;
        let created_at_ms = d.u64()?;
        let items = d.list(
            ITEM_ENTRY_LEN,
            |d| {
                Ok(VaultItemEntry {
                    item_id: d.id()?,
                    revision: d.u64()?,
                    record_hash: d.array::<32>()?,
                })
            },
            |i| i.item_id,
        )?;
        check_vault_common(seq, &prev_hash, signer_epoch, vault_key_epoch)?;
        Ok(Self {
            vault_id,
            seq,
            prev_hash,
            vault_key_epoch,
            signer_epoch,
            writer_device_id,
            created_at_ms,
            items,
        })
    }
}

/// A parsed `VaultManifest`: `body ‖ sig`. Parsing checks the encoding only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultManifest {
    body: VaultManifestBody,
    bytes: Vec<u8>,
    body_len: usize,
    sig: [u8; SIG_LEN],
    hash: [u8; 32],
}

impl VaultManifest {
    /// Parses served bytes; trailing bytes are refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        let mut d = Decoder::new(bytes);
        let body = VaultManifestBody::decode_body(&mut d)?;
        let body_len = d.position();
        let sig = d.array::<SIG_LEN>()?;
        d.finish()?;
        Ok(Self {
            body,
            bytes: bytes.to_vec(),
            body_len,
            sig,
            hash: sha256(bytes),
        })
    }

    /// The parsed body.
    pub fn body(&self) -> &VaultManifestBody {
        &self.body
    }

    /// The whole manifest as served.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The signed message (the encoded body, starting with the domain tag).
    pub fn signed_body(&self) -> &[u8] {
        &self.bytes[..self.body_len]
    }

    /// `sig`, by the `user_ed25519_pk` of `signer_epoch`.
    pub fn sig(&self) -> &[u8; SIG_LEN] {
        &self.sig
    }

    /// `SHA-256(manifest)`.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// This manifest as a chain position.
    pub fn point(&self) -> ChainPoint {
        ChainPoint {
            seq: self.body.seq,
            hash: self.hash,
        }
    }
}

/// Signs a vault manifest with the `UserSignKP` of `body.signer_epoch` (the caller passes the current
/// epoch's key pair; the server and every verifier check the epoch, §5.1 rule 2).
pub fn sign_vault_manifest(
    body: &VaultManifestBody,
    key: &UserSignKp,
) -> Result<VaultManifest, ManifestError> {
    let signed = body.encode()?;
    let sig = key.sign(&signed);
    let body_len = signed.len();
    let mut bytes = signed;
    bytes.extend_from_slice(&sig);
    let hash = sha256(&bytes);
    Ok(VaultManifest {
        body: body.clone(),
        bytes,
        body_len,
        sig,
        hash,
    })
}
