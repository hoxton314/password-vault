//! Fields common to every item (data-model.md §2.3), tags (§4.3), and the model's own id types.

use ciborium::Value;
use unicode_normalization::{UnicodeNormalization, is_nfc};

use super::cbor::{self, Extra, Fields, MapW, ZVal};
use super::enums::FieldKind;
use super::{
    Ctx, MAX_ATTACHMENT_SIZE, MAX_TAG_CHARS, MAX_TAGS, MAX_TITLE_CHARS, ModelError, Ms, invalid,
};
use crate::attachment::{
    AttachmentContext, AttachmentDecryptor, AttachmentError, AttachmentKey, AttachmentSummary,
    decrypt_attachment,
};
use crate::encoding::{AttachmentId, DeviceId, ItemId, VaultId};
use crate::secret::{SecretBytes, SecretString};

type Result<T> = core::result::Result<T, ModelError>;

crate::encoding::define_id!(
    /// Custom field id (data-model.md §1.3, §2.3); unique within an item.
    CustomFieldId
);

// SPEC-DEVIATION: data-model.md §1.1 "Strings are … NFC-normalised by the core on write": applied to
// display text only (titles, tags, notes, note bodies, labels, attachment names). Credentials and other
// values filled into sites are written byte for byte; NFC could change a password (module docs).
/// NFC form of display text, sized up front so a long note isn't copied by buffer growth.
pub(crate) fn nfc(s: &str) -> String {
    if is_nfc(s) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len().saturating_mul(3));
    out.extend(s.nfc());
    out
}

/// The key two tags are compared by (data-model.md §4.3): NFC, then each scalar upper-cased and then
/// lower-cased, then NFC again.
///
/// SPEC-DEVIATION: data-model.md §4.3: "Unicode default case folding". std has no case-folding table
/// and no crate in the dependency set provides one, so this uses `lower(upper(c))` per scalar, which
/// agrees with full default case folding on the cases that matter for tags (ß/SS, ς/σ/Σ, ſ, Kelvin
/// sign, ligatures). Two tags it fails to equate are merely both kept. Exact folding needs a crate such
/// as `caseless`.
pub fn casefold_tag(tag: &str) -> String {
    let folded: String = tag
        .nfc()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    nfc(&folded)
}

fn tags_valid_stored(tags: &[String]) -> Result<()> {
    if tags.len() > MAX_TAGS {
        return Err(invalid("tags", "more than 32 tags"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for t in tags {
        let n = t.chars().count();
        if n == 0 || n > MAX_TAG_CHARS {
            return Err(invalid("tags", "tag length not 1-64"));
        }
        if t.trim() != t || !is_nfc(t) {
            return Err(invalid("tags", "tag not trimmed NFC"));
        }
        if !seen.insert(casefold_tag(t)) {
            return Err(invalid("tags", "duplicate tag"));
        }
    }
    Ok(())
}

/// Tags as the core stores them (§4.3): NFC, trimmed, empty ones dropped, case-insensitive duplicates
/// dropped (first kept). Fails if one is longer than 64 chars or more than 32 remain.
pub(crate) fn normalise_tags(tags: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for t in tags {
        let t = nfc(t.trim());
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > MAX_TAG_CHARS {
            return Err(invalid("tags", "tag longer than 64 chars"));
        }
        if seen.insert(casefold_tag(&t)) {
            out.push(t);
        }
    }
    if out.len() > MAX_TAGS {
        return Err(invalid("tags", "more than 32 tags"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------

/// `CommonOverview` (data-model.md §2.3, flags §3.1). `v` / `min_reader` live in
/// [`PartVersion`](super::PartVersion).
#[derive(Clone, Debug, PartialEq)]
pub struct CommonOverview {
    /// ≤ 256 chars; for a folder its name, for `vault_settings` the vault name.
    pub title: String,
    /// The folder item this item is in (§4.2).
    pub folder_id: Option<ItemId>,
    /// Free tags (§4.3).
    pub tags: Vec<String>,
    /// Sort/filter only.
    pub favourite: bool,
    /// D24/D36: details only with a fresh re-auth proof (crypto.md §10). A UI policy, not encryption.
    pub sensitive: bool,
    /// Present = archived: hidden, never filled, excluded from health.
    pub archived_at: Option<Ms>,
    /// Present = in trash; trash wins over archive for display.
    pub trashed_at: Option<Ms>,
    /// Client clock, shown to the user.
    pub created_at: Ms,
    /// Client clock, shown to the user.
    pub updated_at: Ms,
    /// Device that last wrote, informational.
    pub updated_by: Option<DeviceId>,
    /// Set on a sync conflict copy (api.md §5.5): the item this is a copy of.
    pub conflict_of: Option<ItemId>,
    /// Mirror of the details' attachment count, for list badges.
    pub attachment_count: Option<u64>,
}

impl CommonOverview {
    /// A new item's common fields; `now` is the caller's clock.
    pub fn new(title: impl Into<String>, now: Ms) -> Self {
        Self {
            title: title.into(),
            folder_id: None,
            tags: Vec::new(),
            favourite: false,
            sensitive: false,
            archived_at: None,
            trashed_at: None,
            created_at: now,
            updated_at: now,
            updated_by: None,
            conflict_of: None,
            attachment_count: None,
        }
    }

    /// In trash.
    pub fn is_trashed(&self) -> bool {
        self.trashed_at.is_some()
    }

    /// Archived.
    pub fn is_archived(&self) -> bool {
        self.archived_at.is_some()
    }

    /// Whether the item's details need a fresh re-auth proof before use (D24, D36). Copy, reveal, fill
    /// and export all count as use.
    pub fn details_need_reauth(&self) -> bool {
        self.sensitive
    }

    /// Archived or trashed items are never offered for autofill or passkeys and are excluded from
    /// health (§3.1).
    pub fn hidden_from_fill(&self) -> bool {
        self.is_archived() || self.is_trashed()
    }

    /// Whether a trashed item is due for purge: `now > trashed_at + retention_days` (§3.1).
    pub fn purge_due(&self, now: Ms, retention_days: u64) -> bool {
        match self.trashed_at {
            Some(t) if t < self.created_at => false,
            Some(t) => now > t.saturating_add(retention_days.saturating_mul(86_400_000)),
            None => false,
        }
    }

    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        let title = f.req("title", ZVal::text)?;
        if ctx.strict && title.chars().count() > MAX_TITLE_CHARS {
            return Err(invalid("title", "longer than 256 chars"));
        }
        let folder_id = f.opt("folder_id", ZVal::id)?;
        let tags = f.list("tags", ZVal::text)?;
        if ctx.strict {
            tags_valid_stored(&tags)?;
        }
        Ok(Self {
            title,
            folder_id,
            tags,
            favourite: f.opt("favourite", ZVal::boolean)?.unwrap_or(false),
            sensitive: f.opt("sensitive", ZVal::boolean)?.unwrap_or(false),
            archived_at: f.opt("archived_at", ZVal::uint)?,
            trashed_at: f.opt("trashed_at", ZVal::uint)?,
            created_at: f.req("created_at", ZVal::uint)?,
            updated_at: f.req("updated_at", ZVal::uint)?,
            updated_by: f.opt("updated_by", ZVal::id)?,
            conflict_of: f.opt("conflict_of", ZVal::id)?,
            attachment_count: f.opt("attachment_count", ZVal::uint)?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        let title = nfc(&self.title);
        if title.chars().count() > MAX_TITLE_CHARS {
            return Err(invalid("title", "longer than 256 chars"));
        }
        w.put("title", Value::Text(title));
        w.put_opt("folder_id", self.folder_id.as_ref().map(cbor::id));
        let tags = normalise_tags(&self.tags)?;
        w.put_list("tags", tags.into_iter().map(Value::Text).collect());
        if self.favourite {
            w.put("favourite", Value::Bool(true));
        }
        if self.sensitive {
            w.put("sensitive", Value::Bool(true));
        }
        w.put_opt("archived_at", self.archived_at.map(cbor::uint));
        w.put_opt("trashed_at", self.trashed_at.map(cbor::uint));
        w.put("created_at", cbor::uint(self.created_at));
        w.put("updated_at", cbor::uint(self.updated_at));
        w.put_opt("updated_by", self.updated_by.as_ref().map(cbor::id));
        w.put_opt("conflict_of", self.conflict_of.as_ref().map(cbor::id));
        w.put_opt("attachment_count", self.attachment_count.map(cbor::uint));
        Ok(())
    }
}

/// `CommonDetails` (data-model.md §2.3).
#[derive(Debug, Default, PartialEq)]
pub struct CommonDetails {
    /// Plain text, never rendered as HTML (TM-R6).
    pub notes: Option<SecretString>,
    /// Custom fields; ids unique within the item.
    pub custom_fields: Vec<CustomField>,
    /// Attachments (crypto.md §6).
    pub attachments: Vec<AttachmentRef>,
}

impl CommonDetails {
    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        let notes = f.opt("notes", ZVal::secret_text)?;
        let custom_fields = f.list("custom_fields", CustomField::read)?;
        let attachments = f.list("attachments", |z| AttachmentRef::read(z, ctx))?;
        let out = Self {
            notes,
            custom_fields,
            attachments,
        };
        if ctx.strict {
            out.check_unique()?;
        }
        Ok(out)
    }

    fn check_unique(&self) -> Result<()> {
        let mut ids = std::collections::BTreeSet::new();
        if !self.custom_fields.iter().all(|c| ids.insert(c.id)) {
            return Err(invalid("custom_fields", "duplicate id"));
        }
        let mut ids = std::collections::BTreeSet::new();
        if !self.attachments.iter().all(|a| ids.insert(a.attachment_id)) {
            return Err(invalid("attachments", "duplicate attachment_id"));
        }
        Ok(())
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        self.check_unique()?;
        w.put_opt(
            "notes",
            self.notes
                .as_ref()
                .map(|n| Value::Text(nfc(n.expose_secret()))),
        );
        w.put_list(
            "custom_fields",
            self.custom_fields.iter().map(CustomField::value).collect(),
        );
        let attachments = self
            .attachments
            .iter()
            .map(AttachmentRef::value)
            .collect::<Result<Vec<_>>>()?;
        w.put_list("attachments", attachments);
        Ok(())
    }
}

/// `CustomField` (data-model.md §2.3). Every kind lives in details.
#[derive(Debug, PartialEq)]
pub struct CustomField {
    /// Unique within the item.
    pub id: CustomFieldId,
    /// Display label (NFC on write).
    pub label: String,
    /// Kind; unknown kinds are masked.
    pub kind: FieldKind,
    /// The value, written byte for byte.
    pub value: SecretString,
    /// Unknown keys.
    pub extra: Extra,
}

impl CustomField {
    fn read(z: ZVal) -> Result<Self> {
        let mut f = z.fields()?;
        Ok(Self {
            id: f.req("id", ZVal::id)?,
            label: f.req("label", ZVal::text)?,
            kind: f.req("kind", FieldKind::read)?,
            value: f.req("value", ZVal::secret_text)?,
            extra: f.finish(),
        })
    }

    fn value(&self) -> Value {
        let mut w = MapW::new();
        w.put("id", cbor::id(&self.id));
        w.put("label", Value::Text(nfc(&self.label)));
        w.put("kind", self.kind.value());
        w.put("value", cbor::text(self.value.expose_secret()));
        w.finish(&self.extra)
    }
}

/// `AttachmentRef` (data-model.md §2.3, crypto.md §6).
#[derive(Debug, PartialEq)]
pub struct AttachmentRef {
    /// The blob's id.
    pub attachment_id: AttachmentId,
    /// File name (NFC on write).
    pub name: String,
    /// MIME type.
    pub mime: String,
    /// Plaintext bytes, at most [`MAX_ATTACHMENT_SIZE`].
    pub size: u64,
    /// STREAM chunk size, 65536 in v1; never 0.
    pub chunk_size: u64,
    /// SHA-256 of the whole blob.
    pub blob_hash: [u8; 32],
    /// The `AttachmentKey`.
    pub key: AttachmentKey,
    /// When it was added.
    pub added_at: Ms,
    /// Unknown keys.
    pub extra: Extra,
}

impl AttachmentRef {
    /// The reference for a file just encrypted with [`encrypt_attachment`](crate::attachment::encrypt_attachment)
    /// or an [`AttachmentEncryptor`](crate::attachment::AttachmentEncryptor): size, chunk size and
    /// blob hash come from its [`AttachmentSummary`]. Fails if the file is over
    /// [`MAX_ATTACHMENT_SIZE`].
    pub fn from_summary(
        attachment_id: AttachmentId,
        name: impl Into<String>,
        mime: impl Into<String>,
        key: AttachmentKey,
        summary: &AttachmentSummary,
        added_at: Ms,
    ) -> Result<Self> {
        if summary.plaintext_len > MAX_ATTACHMENT_SIZE {
            return Err(invalid("size", "over 256 MiB"));
        }
        Ok(Self {
            attachment_id,
            name: name.into(),
            mime: mime.into(),
            size: summary.plaintext_len,
            chunk_size: u64::from(summary.chunk_size),
            blob_hash: summary.blob_hash,
            key,
            added_at,
            extra: Extra::default(),
        })
    }

    /// What the blob is bound to (crypto.md §6): this file in item `item_id` of vault `vault_id`.
    pub fn context(&self, vault_id: VaultId, item_id: ItemId) -> AttachmentContext {
        AttachmentContext {
            vault_id,
            item_id,
            attachment_id: self.attachment_id,
        }
    }

    /// `chunk_size` as the decryptor takes it; a value that doesn't fit `u32` is refused there like
    /// any other unsupported size.
    fn chunk_size_u32(&self) -> u32 {
        u32::try_from(self.chunk_size).unwrap_or(u32::MAX)
    }

    /// A streaming decryptor for this file's blob ([`AttachmentDecryptor`]); finish it with
    /// [`blob_hash`](Self::blob_hash).
    pub fn decryptor(
        &self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> core::result::Result<AttachmentDecryptor, AttachmentError> {
        AttachmentDecryptor::new(
            &self.key,
            &self.context(vault_id, item_id),
            self.chunk_size_u32(),
        )
    }

    /// Decrypts the whole blob in memory, checking it against `blob_hash` and `size`. Nothing is
    /// returned unless the whole file verifies.
    pub fn decrypt(
        &self,
        vault_id: VaultId,
        item_id: ItemId,
        blob: &[u8],
    ) -> core::result::Result<SecretBytes, AttachmentError> {
        let out = decrypt_attachment(
            &self.key,
            &self.context(vault_id, item_id),
            self.chunk_size_u32(),
            blob,
            &self.blob_hash,
        )?;
        if out.len() as u64 != self.size {
            return Err(AttachmentError::SizeMismatch);
        }
        Ok(out)
    }

    fn read(z: ZVal, ctx: Ctx) -> Result<Self> {
        let mut f = z.fields()?;
        let out = Self {
            attachment_id: f.req("attachment_id", ZVal::id)?,
            name: f.req("name", ZVal::text)?,
            mime: f.req("mime", ZVal::text)?,
            size: f.req("size", ZVal::uint)?,
            chunk_size: f.req("chunk_size", ZVal::uint)?,
            blob_hash: f.req("blob_hash", ZVal::fixed::<32>)?,
            key: AttachmentKey::from_secret(f.req("key", ZVal::secret_array::<32>)?),
            added_at: f.req("added_at", ZVal::uint)?,
            extra: f.finish(),
        };
        if out.chunk_size == 0 {
            return Err(invalid("chunk_size", "zero"));
        }
        if ctx.strict && out.size > MAX_ATTACHMENT_SIZE {
            return Err(invalid("size", "over 256 MiB"));
        }
        Ok(out)
    }

    fn value(&self) -> Result<Value> {
        if self.chunk_size == 0 {
            return Err(invalid("chunk_size", "zero"));
        }
        if self.size > MAX_ATTACHMENT_SIZE {
            return Err(invalid("size", "over 256 MiB"));
        }
        let mut w = MapW::new();
        w.put("attachment_id", cbor::id(&self.attachment_id));
        w.put("name", Value::Text(nfc(&self.name)));
        w.put("mime", cbor::text(&self.mime));
        w.put("size", cbor::uint(self.size));
        w.put("chunk_size", cbor::uint(self.chunk_size));
        w.put("blob_hash", cbor::bytes(&self.blob_hash));
        w.put("key", cbor::bytes(self.key.expose_secret()));
        w.put("added_at", cbor::uint(self.added_at));
        Ok(w.finish(&self.extra))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_normalisation() {
        let tags = [
            " Work ".to_owned(),
            "work".to_owned(),
            "".to_owned(),
            "   ".to_owned(),
            "Stra\u{df}e".to_owned(),
            "STRASSE".to_owned(),
            "e\u{301}".to_owned(), // NFD é
        ];
        let out = normalise_tags(&tags).unwrap();
        assert_eq!(out, ["Work", "Stra\u{df}e", "\u{e9}"]);
        tags_valid_stored(&out).unwrap();
        assert!(tags_valid_stored(&["a".into(), "A".into()]).is_err());
        assert!(tags_valid_stored(&[" a".into()]).is_err());
        assert!(tags_valid_stored(&["e\u{301}".into()]).is_err());
        assert!(tags_valid_stored(&["".into()]).is_err());
        assert!(normalise_tags(&["x".repeat(65)]).is_err());
        let many: Vec<String> = (0..33).map(|i| format!("t{i}")).collect();
        assert!(normalise_tags(&many).is_err());
        assert!(tags_valid_stored(&many).is_err());
        assert_eq!(casefold_tag("\u{3a3}"), casefold_tag("\u{3c2}"));
        assert_eq!(casefold_tag("\u{212a}"), casefold_tag("k"));
    }

    #[test]
    fn attachment_ref_round_trips_through_the_attachment_module() {
        use crate::attachment::{encrypt_attachment, generate_attachment_key};
        use crate::rng::OsRng;
        let (vault, item) = (VaultId::from_bytes([1; 16]), ItemId::from_bytes([2; 16]));
        let id = AttachmentId::from_bytes([3; 16]);
        let key = generate_attachment_key(&mut OsRng).unwrap();
        let file = vec![0x5a; 70_000];
        let ctx = AttachmentContext {
            vault_id: vault,
            item_id: item,
            attachment_id: id,
        };
        let (blob, summary) = encrypt_attachment(&key, &ctx, &file, &mut OsRng).unwrap();
        let r =
            AttachmentRef::from_summary(id, "a.bin", "application/octet-stream", key, &summary, 5)
                .unwrap();
        assert_eq!(r.size, 70_000);
        assert_eq!(r.chunk_size, super::super::ATTACHMENT_CHUNK_SIZE);
        assert_eq!(r.context(vault, item), ctx);
        assert_eq!(
            r.decrypt(vault, item, &blob).unwrap().expose_secret(),
            &file[..]
        );
        // Bound to its item: another item id fails authentication.
        assert_eq!(
            r.decrypt(vault, ItemId::from_bytes([9; 16]), &blob)
                .unwrap_err(),
            AttachmentError::DecryptFailed
        );
        let mut wrong_size = r;
        wrong_size.size = 1;
        assert_eq!(
            wrong_size.decrypt(vault, item, &blob).unwrap_err(),
            AttachmentError::SizeMismatch
        );
        let mut dec = wrong_size.decryptor(vault, item).unwrap();
        let mut n = 0;
        dec.update(&blob, |c| n += c.len()).unwrap();
        dec.finish(&wrong_size.blob_hash, |c| n += c.len()).unwrap();
        assert_eq!(n, 70_000);
    }

    #[test]
    fn purge_due() {
        let mut c = CommonOverview::new("x", 0);
        assert!(!c.purge_due(u64::MAX, 30));
        c.trashed_at = Some(1_000);
        let day = 86_400_000;
        assert!(!c.purge_due(1_000 + 30 * day, 30));
        assert!(c.purge_due(1_000 + 30 * day + 1, 30));
        c.trashed_at = Some(u64::MAX - 5);
        assert!(!c.purge_due(u64::MAX, 365));
        // Trashed "before it was made": the clock of the device that did it was wrong.
        c.created_at = 2_000;
        c.trashed_at = Some(1_999);
        assert!(!c.purge_due(2_000 + 400 * day, 30));
        c.trashed_at = Some(2_000);
        assert!(c.purge_due(2_000 + 400 * day, 30));
    }
}
