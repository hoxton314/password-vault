//! `record_hash` (crypto.md §5.1) over the item record fields of §4.1.

use super::ManifestError;
use crate::encoding::{Encoder, FMT_V1, ItemId, VaultId, tags};
use crate::envelope::WRAPPED_ITEM_KEY_LEN;

/// The fields of one item record (crypto.md §4.1), borrowed. `fmt` is always `0x01` and isn't a field
/// here. The envelope module produces records; this is the view the manifest needs to hash one. Make it
/// from a freshly sealed item with [`SealedItem::record`](crate::envelope::SealedItem::record), or from
/// the fields of a record as served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemRecordRef<'a> {
    /// `vault_id`.
    pub vault_id: VaultId,
    /// `item_id`.
    pub item_id: ItemId,
    /// `item_type` (registry in data-model.md).
    pub item_type: u16,
    /// `revision`, from 1.
    pub revision: u64,
    /// Which `VaultKey` epoch wrapped `wrapped_item_key`.
    pub vault_key_epoch: u32,
    /// `nonce ‖ ct(32) ‖ tag`, 72 B.
    pub wrapped_item_key: &'a [u8; WRAPPED_ITEM_KEY_LEN],
    /// The overview part's AEAD blob.
    pub overview: &'a [u8],
    /// The details part's AEAD blob.
    pub details: &'a [u8],
}

/// `record_hash = SHA-256("pvault/v1/item-record"\0 ‖ fmt ‖ vault_id ‖ item_id ‖ item_type u16 ‖
/// revision u64 ‖ vault_key_epoch u32 ‖ wrapped_item_key (72) ‖ overview (u32 len ‖ bytes) ‖
/// details (u32 len ‖ bytes))` (crypto.md §5.1, field order of §4.1).
///
/// `wrapped_item_key` has a fixed length in §4.1, so it carries no length prefix; only the two
/// variable parts do. Fails only if a part is longer than `u32::MAX`.
pub fn record_hash(record: &ItemRecordRef<'_>) -> Result<[u8; 32], ManifestError> {
    let mut e = Encoder::sha256();
    e.tag(tags::ITEM_RECORD)
        .u8(FMT_V1)
        .id(&record.vault_id)
        .id(&record.item_id)
        .u16(record.item_type)
        .u64(record.revision)
        .u32(record.vault_key_epoch)
        .fixed(record.wrapped_item_key)
        .var(record.overview)
        .var(record.details);
    Ok(e.finish()?)
}
