//! Whole parts: [`Overview`] and [`Details`], and the encode/decode entry points.

use super::cbor::{self, Extra, Fields, MapW, ZVal};
use super::common::{CommonDetails, CommonOverview};
use super::kinds::{
    CardDetails, CardOverview, FolderOverview, IdentityDetails, IdentityOverview,
    KeyringSecretDetails, KeyringSecretOverview, RotationLogDetails, RotationLogOverview,
    SecureNoteDetails, SshKeyDetails, SshKeyOverview, VaultSettingsDetails, VaultSettingsOverview,
};
use super::login::{LoginDetails, LoginOverview};
use super::recipe::{FormRecipeDetails, FormRecipeOverview};
use super::{
    Ctx, ItemType, MAX_DETAILS_PAYLOAD, MAX_OVERVIEW_PAYLOAD, ModelError, Part, SCHEMA_VERSION,
    invalid,
};
use crate::secret::SecretBytes;

type Result<T> = core::result::Result<T, ModelError>;

/// `v` and `min_reader` of one part (data-model.md §1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartVersion {
    /// Schema version of the part; v1 = 1. Never 0.
    pub v: u64,
    /// Lowest reader version that may **use** the item; absent = `v`.
    pub min_reader: Option<u64>,
}

impl Default for PartVersion {
    fn default() -> Self {
        Self::CURRENT
    }
}

impl PartVersion {
    /// What this writer emits for a new part: `v = 1`, no `min_reader`.
    pub const CURRENT: Self = Self {
        v: SCHEMA_VERSION,
        min_reader: None,
    };

    /// `min_reader`, or `v` when absent.
    pub fn effective_min_reader(&self) -> u64 {
        self.min_reader.unwrap_or(self.v)
    }

    /// §1.2 rule 3: if this is above [`SCHEMA_VERSION`], the item is shown read-only ("Update Password
    /// Vault to edit"), never offered for autofill or passkey assertions, and never deleted by sync.
    pub fn needs_newer_reader(&self) -> bool {
        self.effective_min_reader() > SCHEMA_VERSION
    }

    fn read(f: &mut Fields) -> Result<Self> {
        let v = f.req("v", ZVal::uint)?;
        if v == 0 {
            return Err(ModelError::UnsupportedVersion);
        }
        Ok(Self {
            v,
            min_reader: f.opt("min_reader", ZVal::uint)?,
        })
    }

    fn write(&self, w: &mut MapW) -> Result<()> {
        if self.v == 0 {
            return Err(ModelError::UnsupportedVersion);
        }
        if self.needs_newer_reader() {
            return Err(ModelError::ReadOnly);
        }
        w.put("v", cbor::uint(self.v));
        w.put_opt("min_reader", self.min_reader.map(cbor::uint));
        Ok(())
    }

    fn ctx(&self) -> Ctx {
        Ctx {
            strict: self.v <= SCHEMA_VERSION,
        }
    }
}

/// The type-specific fields of an overview.
#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)] // logins are the common case; boxing would only add a hop
pub enum OverviewBody {
    /// §2.4.
    Login(LoginOverview),
    /// §2.5: common fields only.
    SecureNote,
    /// §2.6.
    Card(CardOverview),
    /// §2.7.
    Identity(IdentityOverview),
    /// §2.8.
    SshKey(SshKeyOverview),
    /// §2.10: Secret Service item (D8).
    KeyringSecret(KeyringSecretOverview),
    /// §22.2: a custom form recipe (F5).
    FormRecipe(FormRecipeOverview),
    /// §2.9.
    Folder(FolderOverview),
    /// §2.9.
    VaultSettings(VaultSettingsOverview),
    /// §2.9, reserved (D50).
    RotationLog(RotationLogOverview),
    /// An unknown item type: everything beyond the common fields is in [`Overview::extra`].
    Unknown(u16),
}

impl OverviewBody {
    /// The item type this body belongs to.
    pub fn item_type(&self) -> ItemType {
        match self {
            Self::Login(_) => ItemType::Login,
            Self::SecureNote => ItemType::SecureNote,
            Self::Card(_) => ItemType::Card,
            Self::Identity(_) => ItemType::Identity,
            Self::SshKey(_) => ItemType::SshKey,
            Self::KeyringSecret(_) => ItemType::KeyringSecret,
            Self::FormRecipe(_) => ItemType::FormRecipe,
            Self::Folder(_) => ItemType::Folder,
            Self::VaultSettings(_) => ItemType::VaultSettings,
            Self::RotationLog(_) => ItemType::RotationLog,
            Self::Unknown(t) => ItemType::Unknown(*t),
        }
    }
}

/// A decoded overview part.
#[derive(Clone, Debug, PartialEq)]
pub struct Overview {
    /// `v` / `min_reader`.
    pub version: PartVersion,
    /// Common fields and flags.
    pub common: CommonOverview,
    /// Type-specific fields.
    pub body: OverviewBody,
    /// Unknown top-level keys, written back unchanged.
    pub extra: Extra,
}

impl Overview {
    /// A new part at the current schema version.
    pub fn new(common: CommonOverview, body: OverviewBody) -> Self {
        Self {
            version: PartVersion::CURRENT,
            common,
            body,
            extra: Extra::default(),
        }
    }

    /// The item type (for the record and its AEAD associated data).
    pub fn item_type(&self) -> ItemType {
        self.body.item_type()
    }

    /// Whether the item may be offered for autofill or passkey assertions at all: a known `login`, not
    /// archived or trashed, not needing a newer reader (§1.2 rules 3–4, §3.1). The matcher still decides
    /// per URL ([`ItemUrls::from_overview`](crate::matcher::ItemUrls::from_overview) checks this). The
    /// two parts carry their own versions, so the fill path also checks
    /// [`Details::fill_eligible`] once the details part is decrypted, before using its secret.
    pub fn fill_eligible(&self) -> bool {
        matches!(self.body, OverviewBody::Login(_))
            && !self.common.hidden_from_fill()
            && !self.version.needs_newer_reader()
    }

    /// Whether the user may edit the item here (§1.2 rules 3–4).
    pub fn editable(&self) -> bool {
        self.item_type().is_known() && !self.version.needs_newer_reader()
    }
}

/// The type-specific fields of a details part.
#[derive(Debug, PartialEq)]
#[allow(clippy::large_enum_variant)] // as for `OverviewBody`
pub enum DetailsBody {
    /// §2.4.
    Login(LoginDetails),
    /// §2.5.
    SecureNote(SecureNoteDetails),
    /// §2.6.
    Card(CardDetails),
    /// §2.7.
    Identity(IdentityDetails),
    /// §2.8.
    SshKey(SshKeyDetails),
    /// §2.10: Secret Service item (D8).
    KeyringSecret(KeyringSecretDetails),
    /// §22.2: a custom form recipe (F5).
    FormRecipe(FormRecipeDetails),
    /// §2.9: common details only.
    Folder,
    /// §2.9.
    VaultSettings(VaultSettingsDetails),
    /// §2.9, reserved (D50).
    RotationLog(RotationLogDetails),
    /// An unknown item type: everything beyond the common fields is in [`Details::extra`].
    Unknown(u16),
}

impl DetailsBody {
    /// The item type this body belongs to.
    pub fn item_type(&self) -> ItemType {
        match self {
            Self::Login(_) => ItemType::Login,
            Self::SecureNote(_) => ItemType::SecureNote,
            Self::Card(_) => ItemType::Card,
            Self::Identity(_) => ItemType::Identity,
            Self::SshKey(_) => ItemType::SshKey,
            Self::KeyringSecret(_) => ItemType::KeyringSecret,
            Self::FormRecipe(_) => ItemType::FormRecipe,
            Self::Folder => ItemType::Folder,
            Self::VaultSettings(_) => ItemType::VaultSettings,
            Self::RotationLog(_) => ItemType::RotationLog,
            Self::Unknown(t) => ItemType::Unknown(*t),
        }
    }
}

/// A decoded details part. Holds secrets: no `Clone`, redacted `Debug` on every secret field.
#[derive(Debug, PartialEq)]
pub struct Details {
    /// `v` / `min_reader`.
    pub version: PartVersion,
    /// Notes, custom fields, attachments.
    pub common: CommonDetails,
    /// Type-specific fields.
    pub body: DetailsBody,
    /// Unknown top-level keys, written back unchanged (wiped on drop).
    pub extra: Extra,
}

impl Details {
    /// A new part at the current schema version.
    pub fn new(common: CommonDetails, body: DetailsBody) -> Self {
        Self {
            version: PartVersion::CURRENT,
            common,
            body,
            extra: Extra::default(),
        }
    }

    /// The item type.
    pub fn item_type(&self) -> ItemType {
        self.body.item_type()
    }

    /// §1.2 rules 3–4 for the details part: a known `login` whose details part doesn't need a newer
    /// reader. A client fills (or asserts a passkey) only if both this and
    /// [`Overview::fill_eligible`] hold: an item whose details part needs a newer reader is never
    /// filled, even though its overview was offered.
    pub fn fill_eligible(&self) -> bool {
        matches!(self.body, DetailsBody::Login(_)) && !self.version.needs_newer_reader()
    }
}

// ---------------------------------------------------------------------------------------------------

fn check_len(part: Part, len: usize) -> Result<()> {
    let max = match part {
        Part::Overview => MAX_OVERVIEW_PAYLOAD,
        Part::Details => MAX_DETAILS_PAYLOAD,
    };
    if len > max {
        return Err(ModelError::TooLarge { part, len, max });
    }
    Ok(())
}

/// Decodes an overview payload (the CBOR inside crypto.md §4.2 framing) of an item of `item_type`.
/// Never panics on any input.
pub fn decode_overview(item_type: ItemType, payload: &[u8]) -> Result<Overview> {
    check_len(Part::Overview, payload.len())?;
    let mut f = cbor::decode_value(payload)?.fields()?;
    let version = PartVersion::read(&mut f)?;
    let ctx = version.ctx();
    let common = CommonOverview::read(&mut f, ctx)?;
    let body = match item_type.canonical() {
        ItemType::Login => OverviewBody::Login(LoginOverview::read(&mut f)?),
        ItemType::SecureNote => OverviewBody::SecureNote,
        ItemType::Card => OverviewBody::Card(CardOverview::read(&mut f)?),
        ItemType::Identity => OverviewBody::Identity(IdentityOverview::read(&mut f, ctx)?),
        ItemType::SshKey => OverviewBody::SshKey(SshKeyOverview::read(&mut f)?),
        ItemType::KeyringSecret => {
            OverviewBody::KeyringSecret(KeyringSecretOverview::read(&mut f, ctx)?)
        }
        ItemType::FormRecipe => OverviewBody::FormRecipe(FormRecipeOverview::read(&mut f, ctx)?),
        ItemType::Folder => OverviewBody::Folder(FolderOverview::read(&mut f)?),
        ItemType::VaultSettings => {
            OverviewBody::VaultSettings(VaultSettingsOverview::read(&mut f, ctx)?)
        }
        ItemType::RotationLog => OverviewBody::RotationLog(RotationLogOverview::read(&mut f)?),
        ItemType::Unknown(t) => OverviewBody::Unknown(t),
    };
    Ok(Overview {
        version,
        common,
        body,
        extra: f.finish(),
    })
}

/// Decodes a details payload of an item of `item_type`. Never panics on any input.
pub fn decode_details(item_type: ItemType, payload: &[u8]) -> Result<Details> {
    check_len(Part::Details, payload.len())?;
    let mut f = cbor::decode_value(payload)?.fields()?;
    let version = PartVersion::read(&mut f)?;
    let ctx = version.ctx();
    let common = CommonDetails::read(&mut f, ctx)?;
    let body = match item_type.canonical() {
        ItemType::Login => DetailsBody::Login(LoginDetails::read(&mut f, ctx)?),
        ItemType::SecureNote => DetailsBody::SecureNote(SecureNoteDetails::read(&mut f)?),
        ItemType::Card => DetailsBody::Card(CardDetails::read(&mut f)?),
        ItemType::Identity => DetailsBody::Identity(IdentityDetails::read(&mut f, ctx)?),
        ItemType::SshKey => DetailsBody::SshKey(SshKeyDetails::read(&mut f)?),
        ItemType::KeyringSecret => {
            DetailsBody::KeyringSecret(KeyringSecretDetails::read(&mut f, ctx)?)
        }
        ItemType::FormRecipe => DetailsBody::FormRecipe(FormRecipeDetails::read(&mut f, ctx)?),
        ItemType::Folder => DetailsBody::Folder,
        ItemType::VaultSettings => DetailsBody::VaultSettings(VaultSettingsDetails::read(&mut f)?),
        ItemType::RotationLog => DetailsBody::RotationLog(RotationLogDetails::read(&mut f)?),
        ItemType::Unknown(t) => DetailsBody::Unknown(t),
    };
    Ok(Details {
        version,
        common,
        body,
        extra: f.finish(),
    })
}

/// Encodes an overview to its CBOR payload: known fields in spec order, then the unknown keys. Applies
/// the write-side normalisation (NFC display text, tags). Fails on a part that needs a newer reader
/// ([`ModelError::ReadOnly`]), on a broken field limit, or if the result is over
/// [`MAX_OVERVIEW_PAYLOAD`].
pub fn encode_overview(ov: &Overview) -> Result<Vec<u8>> {
    let mut w = MapW::new();
    ov.version.write(&mut w)?;
    ov.common.write(&mut w)?;
    match &ov.body {
        OverviewBody::Login(b) => b.write(&mut w)?,
        OverviewBody::SecureNote => {}
        OverviewBody::Card(b) => b.write(&mut w)?,
        OverviewBody::Identity(b) => b.write(&mut w)?,
        OverviewBody::SshKey(b) => b.write(&mut w),
        OverviewBody::KeyringSecret(b) => b.write(&mut w)?,
        OverviewBody::FormRecipe(b) => b.write(&mut w)?,
        OverviewBody::Folder(b) => b.write(&mut w),
        OverviewBody::VaultSettings(b) => {
            if ov.common.trashed_at.is_some() {
                return Err(invalid("trashed_at", "vault_settings is never trashed"));
            }
            b.write(&mut w)?
        }
        OverviewBody::RotationLog(b) => b.write(&mut w)?,
        OverviewBody::Unknown(_) => return Err(ModelError::ReadOnly),
    }
    let value = ZVal::new(w.finish(&ov.extra), "payload");
    check_duplicate_extra(&value)?;
    let out = cbor::encode_value(&value.0)?;
    check_len(Part::Overview, out.len())?;
    Ok(out)
}

/// Encodes a details part to its CBOR payload (see [`encode_overview`]); the result holds secrets.
pub fn encode_details(d: &Details) -> Result<SecretBytes> {
    let mut w = MapW::new();
    d.version.write(&mut w)?;
    d.common.write(&mut w)?;
    match &d.body {
        DetailsBody::Login(b) => b.write(&mut w)?,
        DetailsBody::SecureNote(b) => b.write(&mut w),
        DetailsBody::Card(b) => b.write(&mut w),
        DetailsBody::Identity(b) => b.write(&mut w)?,
        DetailsBody::SshKey(b) => b.write(&mut w),
        DetailsBody::KeyringSecret(b) => b.write(&mut w)?,
        DetailsBody::FormRecipe(b) => b.write(&mut w)?,
        DetailsBody::Folder => {}
        DetailsBody::VaultSettings(b) => b.write(&mut w),
        DetailsBody::RotationLog(b) => b.write(&mut w),
        DetailsBody::Unknown(_) => return Err(ModelError::ReadOnly),
    }
    let value = ZVal::new(w.finish(&d.extra), "payload");
    check_duplicate_extra(&value)?;
    let out = SecretBytes::from_vec(cbor::encode_value(&value.0)?);
    check_len(Part::Details, out.len())?;
    Ok(out)
}

/// An [`Extra`] key that collides with a known field (possible only if built by hand) or a nested
/// duplicate would produce a payload every reader rejects; refuse to write it.
fn check_duplicate_extra(v: &ZVal) -> Result<()> {
    cbor::check_duplicates(&v.0)
}
