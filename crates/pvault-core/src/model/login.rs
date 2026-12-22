//! `login` (data-model.md §2.4): URL entries (url-matching.md §3), allowed frame origins (D49), OTP,
//! passkeys, password history.

use ciborium::Value;

use super::cbor::{self, Extra, Fields, MapW, RawElement, ZVal};
use super::enums::{HistoryReason, HistoryVia, OtpAlg, OtpKind, SourceKind, WebMode};
use super::rotation::{RotationDetails, RotationOverview};
use super::{Ctx, MAX_HISTORY, ModelError, Ms, invalid};
use crate::secret::{SecretBytes, SecretString};

type Result<T> = core::result::Result<T, ModelError>;

/// A URL entry (url-matching.md §3), encoded as a map tagged by `k`.
#[derive(Clone, Debug, PartialEq)]
pub enum UrlEntry {
    /// `k: "web"`.
    Web(WebEntry),
    /// `k: "android_app"`.
    AndroidApp(AndroidAppEntry),
    /// An entry of an unknown kind, or one whose structure doesn't decode (a missing field, a wrong
    /// type, a certificate digest that isn't 32 bytes). Kept verbatim and **inert**: it never matches
    /// and never produces a sibling.
    Raw(RawElement),
}

/// `WebEntry`: a web URL rule.
#[derive(Clone, Debug, PartialEq)]
pub struct WebEntry {
    /// As typed or imported, not normalised (for `regex`, the pattern).
    pub value: String,
    /// Match mode, default `host` (D7).
    pub mode: WebMode,
    /// Unknown keys.
    pub extra: Extra,
}

/// `AndroidAppEntry`: an Android app rule.
#[derive(Clone, Debug, PartialEq)]
pub struct AndroidAppEntry {
    /// Application id (grammar checked by the matcher).
    pub package: String,
    /// Pinned SHA-256 digests of the signing certificate; may be empty.
    pub cert_sha256: Vec<[u8; 32]>,
    /// Unknown keys.
    pub extra: Extra,
}

impl UrlEntry {
    /// A `host`-mode web entry (the default, D7; what importers create).
    pub fn web(value: impl Into<String>) -> Self {
        Self::Web(WebEntry {
            value: value.into(),
            mode: WebMode::Host,
            extra: Extra::default(),
        })
    }

    /// Whether the entry may match at all: false for [`Raw`](Self::Raw) entries and web entries with
    /// an unknown mode. (Value validity is the matcher's call.)
    pub fn may_match(&self) -> bool {
        match self {
            Self::Web(w) => w.mode.is_known(),
            Self::AndroidApp(_) => true,
            Self::Raw(_) => false,
        }
    }

    fn read(z: ZVal) -> UrlEntry {
        let raw = z.0.clone();
        match Self::read_typed(z) {
            Ok(Some(e)) => e,
            _ => Self::Raw(RawElement::new(raw)),
        }
    }

    fn read_typed(z: ZVal) -> Result<Option<UrlEntry>> {
        let mut f = z.fields()?;
        let k = f.req("k", ZVal::text)?;
        Ok(match k.as_str() {
            "web" => Some(Self::Web(WebEntry {
                value: f.req("value", ZVal::text)?,
                mode: f.opt("mode", WebMode::read)?.unwrap_or(WebMode::Host),
                extra: f.finish(),
            })),
            "android_app" => Some(Self::AndroidApp(AndroidAppEntry {
                package: f.req("package", ZVal::text)?,
                cert_sha256: f.list("cert_sha256", ZVal::fixed::<32>)?,
                extra: f.finish(),
            })),
            _ => None,
        })
    }

    fn value(&self) -> Value {
        match self {
            Self::Web(e) => {
                let mut w = MapW::new();
                w.put("k", cbor::text("web"));
                w.put("value", cbor::text(&e.value));
                w.put("mode", e.mode.value());
                w.finish(&e.extra)
            }
            Self::AndroidApp(e) => {
                let mut w = MapW::new();
                w.put("k", cbor::text("android_app"));
                w.put("package", cbor::text(&e.package));
                w.put_list(
                    "cert_sha256",
                    e.cert_sha256.iter().map(|d| cbor::bytes(d)).collect(),
                );
                w.finish(&e.extra)
            }
            Self::Raw(r) => r.value().clone(),
        }
    }
}

/// One element of `allowed_frame_origins` (D49, url-matching.md §3).
#[derive(Clone, Debug, PartialEq)]
pub enum FrameOriginEntry {
    /// A structurally valid element. Whether `origin` / `top` are themselves valid (http(s) origin, no
    /// path, parseable domain) is checked by the matcher, which treats an invalid one as inert.
    Valid(AllowedFrameOrigin),
    /// A malformed element, kept verbatim, shown with an error, **inert** (never allows a fill).
    Raw(RawElement),
}

/// `AllowedFrameOrigin`: fill allowed into this exact frame origin when the top page is under `top`.
#[derive(Clone, Debug, PartialEq)]
pub struct AllowedFrameOrigin {
    /// Serialized origin `scheme://host[:port]`, stored after url-matching §4 normalisation.
    pub origin: String,
    /// Registrable domain of the top-level page (exact host if it has none).
    pub top: String,
    /// Unknown keys.
    pub extra: Extra,
}

impl FrameOriginEntry {
    fn read(z: ZVal) -> FrameOriginEntry {
        let raw = z.0.clone();
        let typed = (|| -> Result<AllowedFrameOrigin> {
            let mut f = z.fields()?;
            Ok(AllowedFrameOrigin {
                origin: f.req("origin", ZVal::text)?,
                top: f.req("top", ZVal::text)?,
                extra: f.finish(),
            })
        })();
        match typed {
            Ok(a) => Self::Valid(a),
            Err(_) => Self::Raw(RawElement::new(raw)),
        }
    }

    fn value(&self) -> Value {
        match self {
            Self::Valid(a) => {
                let mut w = MapW::new();
                w.put("origin", cbor::text(&a.origin));
                w.put("top", cbor::text(&a.top));
                w.finish(&a.extra)
            }
            Self::Raw(r) => r.value().clone(),
        }
    }
}

/// `source`: import provenance (rotation-agent.md §1.5). No file name.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportSource {
    /// `edge`, `apple`, or another importer.
    pub kind: SourceKind,
    /// When imported.
    pub imported_at: Ms,
    /// Unknown keys.
    pub extra: Extra,
}

impl ImportSource {
    fn read(z: ZVal) -> Result<Self> {
        let mut f = z.fields()?;
        Ok(Self {
            kind: f.req("kind", SourceKind::read)?,
            imported_at: f.req("imported_at", ZVal::uint)?,
            extra: f.finish(),
        })
    }

    fn value(&self) -> Value {
        let mut w = MapW::new();
        w.put("kind", self.kind.value());
        w.put("imported_at", cbor::uint(self.imported_at));
        w.finish(&self.extra)
    }
}

/// `PasskeyRef` (overview): what passkey discovery and the iOS identity store need; no key material.
#[derive(Clone, Debug, PartialEq)]
pub struct PasskeyRef {
    /// Joins to [`PasskeySecret::credential_id`].
    pub credential_id: Vec<u8>,
    /// Relying party id.
    pub rp_id: String,
    /// WebAuthn user handle.
    pub user_handle: Vec<u8>,
    /// User name.
    pub user_name: String,
    /// Display name.
    pub user_display_name: Option<String>,
    /// When created.
    pub created_at: Ms,
    /// The owner's own name for this passkey (data-model §21.1), at most [`MAX_PASSKEY_LABEL_CHARS`]
    /// characters; never the relying party's `user_name`.
    pub label: Option<String>,
    /// Unknown keys.
    pub extra: Extra,
}

/// Longest `PasskeyRef.label`, in characters (data-model §21.1).
pub const MAX_PASSKEY_LABEL_CHARS: usize = 128;

impl PasskeyRef {
    fn read(z: ZVal) -> Result<Self> {
        let mut f = z.fields()?;
        Ok(Self {
            credential_id: f.req("credential_id", ZVal::bytes)?,
            rp_id: f.req("rp_id", ZVal::text)?,
            user_handle: f.req("user_handle", ZVal::bytes)?,
            user_name: f.req("user_name", ZVal::text)?,
            user_display_name: f.opt("user_display_name", ZVal::text)?,
            created_at: f.req("created_at", ZVal::uint)?,
            label: f.opt("label", ZVal::text)?,
            extra: f.finish(),
        })
    }

    fn value(&self) -> Value {
        let mut w = MapW::new();
        w.put("credential_id", cbor::bytes(&self.credential_id));
        w.put("rp_id", cbor::text(&self.rp_id));
        w.put("user_handle", cbor::bytes(&self.user_handle));
        w.put("user_name", cbor::text(&self.user_name));
        w.put_opt(
            "user_display_name",
            self.user_display_name.as_deref().map(cbor::text),
        );
        w.put("created_at", cbor::uint(self.created_at));
        w.put_opt("label", self.label.as_deref().map(cbor::text));
        w.finish(&self.extra)
    }
}

/// `PasskeySecret` (details).
#[derive(Debug, PartialEq)]
pub struct PasskeySecret {
    /// Joins to [`PasskeyRef::credential_id`].
    pub credential_id: Vec<u8>,
    /// COSE algorithm: -7 ES256 (default), -8 EdDSA.
    pub alg: i64,
    /// PKCS#8 DER.
    pub private_key: SecretBytes,
    /// Always 0 for a synced credential.
    pub sign_count: u64,
    /// Always `true` (synced credential).
    pub backup_eligible: bool,
    /// Always `true` (synced credential).
    pub backup_state: bool,
    /// Last assertion.
    pub last_used_at: Option<Ms>,
    /// Unknown keys.
    pub extra: Extra,
}

/// COSE ES256, the default passkey algorithm.
pub(crate) const COSE_ES256: i64 = -7;

impl PasskeySecret {
    fn read(z: ZVal) -> Result<Self> {
        let mut f = z.fields()?;
        Ok(Self {
            credential_id: f.req("credential_id", ZVal::bytes)?,
            alg: f.opt("alg", ZVal::int)?.unwrap_or(COSE_ES256),
            private_key: f.req("private_key", ZVal::secret_bytes)?,
            sign_count: f.opt("sign_count", ZVal::uint)?.unwrap_or(0),
            backup_eligible: f.opt("backup_eligible", ZVal::boolean)?.unwrap_or(true),
            backup_state: f.opt("backup_state", ZVal::boolean)?.unwrap_or(true),
            last_used_at: f.opt("last_used_at", ZVal::uint)?,
            extra: f.finish(),
        })
    }

    fn value(&self) -> Value {
        let mut w = MapW::new();
        w.put("credential_id", cbor::bytes(&self.credential_id));
        w.put("alg", cbor::int(self.alg));
        w.put("private_key", cbor::bytes(self.private_key.expose_secret()));
        w.put("sign_count", cbor::uint(self.sign_count));
        w.put("backup_eligible", Value::Bool(self.backup_eligible));
        w.put("backup_state", Value::Bool(self.backup_state));
        w.put_opt("last_used_at", self.last_used_at.map(cbor::uint));
        w.finish(&self.extra)
    }
}

/// `Otp` (details): TOTP/HOTP parameters.
#[derive(Debug, PartialEq)]
pub struct Otp {
    /// TOTP or HOTP.
    pub kind: OtpKind,
    /// Decoded base32 secret from `otpauth://`.
    pub secret: SecretBytes,
    /// HMAC algorithm, default SHA-1.
    pub alg: OtpAlg,
    /// 6, 7 or 8 (default 6). Any other value is kept and hides the code.
    pub digits: u64,
    /// TOTP step in seconds (default 30). 0 is kept and hides the code.
    pub period: Option<u64>,
    /// HOTP counter; merged by max() on conflict (api.md §5.5).
    pub counter: Option<u64>,
    /// Issuer.
    pub issuer: Option<String>,
    /// Account label.
    pub label: Option<String>,
    /// Unknown keys.
    pub extra: Extra,
}

impl Otp {
    /// Default TOTP period.
    pub const DEFAULT_PERIOD: u64 = 30;
    /// Default digits.
    pub const DEFAULT_DIGITS: u64 = 6;

    /// Whether a code may be shown: known kind and algorithm, 6–8 digits, a non-zero period. Otherwise
    /// the code is hidden (data-model.md §1.2 rule 2).
    pub fn is_usable(&self) -> bool {
        self.kind.is_known()
            && self.alg.is_known()
            && (6..=8).contains(&self.digits)
            && self.period != Some(0)
    }

    /// The TOTP period to use.
    pub fn period_or_default(&self) -> u64 {
        self.period.unwrap_or(Self::DEFAULT_PERIOD)
    }

    fn read(z: ZVal) -> Result<Self> {
        let mut f = z.fields()?;
        Ok(Self {
            kind: f.req("kind", OtpKind::read)?,
            secret: f.req("secret", ZVal::secret_bytes)?,
            alg: f.opt("alg", OtpAlg::read)?.unwrap_or(OtpAlg::Sha1),
            digits: f.opt("digits", ZVal::uint)?.unwrap_or(Self::DEFAULT_DIGITS),
            period: f.opt("period", ZVal::uint)?,
            counter: f.opt("counter", ZVal::uint)?,
            issuer: f.opt("issuer", ZVal::text)?,
            label: f.opt("label", ZVal::text)?,
            extra: f.finish(),
        })
    }

    fn value(&self) -> Value {
        let mut w = MapW::new();
        w.put("kind", self.kind.value());
        w.put("secret", cbor::bytes(self.secret.expose_secret()));
        w.put("alg", self.alg.value());
        w.put("digits", cbor::uint(self.digits));
        w.put_opt("period", self.period.map(cbor::uint));
        w.put_opt("counter", self.counter.map(cbor::uint));
        w.put_opt("issuer", self.issuer.as_deref().map(cbor::text));
        w.put_opt("label", self.label.as_deref().map(cbor::text));
        w.finish(&self.extra)
    }
}

/// `HistoryEntry` (details): a retired password.
#[derive(Debug, PartialEq)]
pub struct HistoryEntry {
    /// The old password.
    pub password: SecretString,
    /// When it was retired.
    pub retired_at: Ms,
    /// Why.
    pub reason: HistoryReason,
    /// Who.
    pub via: Option<HistoryVia>,
    /// Unknown keys.
    pub extra: Extra,
}

impl HistoryEntry {
    fn read(z: ZVal) -> Result<Self> {
        let mut f = z.fields()?;
        Ok(Self {
            password: f.req("password", ZVal::secret_text)?,
            retired_at: f.req("retired_at", ZVal::uint)?,
            reason: f.req("reason", HistoryReason::read)?,
            via: f.opt("via", HistoryVia::read)?,
            extra: f.finish(),
        })
    }

    fn value(&self) -> Value {
        let mut w = MapW::new();
        w.put("password", cbor::text(self.password.expose_secret()));
        w.put("retired_at", cbor::uint(self.retired_at));
        w.put("reason", self.reason.value());
        w.put_opt("via", self.via.as_ref().map(HistoryVia::value));
        w.finish(&self.extra)
    }
}

/// `ItemIcon` (data-model §2.4, §17): the site's favicon in the stored format of [`crate::icon`].
/// Cosmetic: never used for matching or any decision, never shown on a security surface.
#[derive(Clone, Debug, PartialEq)]
pub struct ItemIcon {
    /// The stored PNG: at most [`MAX_STORED_BYTES`](crate::icon::MAX_STORED_BYTES), 64×64 8-bit
    /// RGBA, written by [`normalize_png`](crate::icon::normalize_png) (or a legacy 32×32 one of at
    /// most 4 KiB, written before 2026-11-19: still read, replaced at the next matching fill).
    /// Clients draw the pixels of [`decode_stored`](crate::icon::decode_stored), never these bytes.
    pub png: Vec<u8>,
    /// The page host the icon came from (url-matching §4 form). Display and the refresh rule only.
    pub host: String,
    /// When it was captured (device clock): the 30-day refresh rule.
    pub captured_at: Ms,
    /// Unknown keys.
    pub extra: Extra,
}

/// The `icon` of a login overview.
#[derive(Clone, Debug, PartialEq)]
pub enum StoredIcon {
    /// A structurally valid icon ([`crate::icon::stored_header_ok`], a host of at most
    /// [`MAX_HOST_LEN`](crate::icon::MAX_HOST_LEN) bytes). Its pixels may still fail
    /// [`decode_stored`](crate::icon::decode_stored); then no icon is shown.
    Valid(ItemIcon),
    /// Anything else under the key (another shape, oversized or not a 64×64 / legacy 32×32 RGBA
    /// PNG). Shown as no icon and written back byte for byte: an invalid icon never fails the item.
    Raw(RawElement),
}

impl ItemIcon {
    fn well_formed(&self) -> bool {
        crate::icon::stored_header_ok(&self.png)
            && !self.host.is_empty()
            && self.host.len() <= crate::icon::MAX_HOST_LEN
    }
}

impl StoredIcon {
    /// The icon, when it is [`StoredIcon::Valid`].
    pub fn valid(&self) -> Option<&ItemIcon> {
        match self {
            Self::Valid(i) => Some(i),
            Self::Raw(_) => None,
        }
    }

    fn read(z: ZVal) -> StoredIcon {
        let raw = z.0.clone();
        let typed = (|| -> Result<ItemIcon> {
            let mut f = z.fields()?;
            Ok(ItemIcon {
                png: f.req("png", ZVal::bytes)?,
                host: f.req("host", ZVal::text)?,
                captured_at: f.req("captured_at", ZVal::uint)?,
                extra: f.finish(),
            })
        })();
        match typed {
            Ok(i) if i.well_formed() => Self::Valid(i),
            _ => Self::Raw(RawElement::new(raw)),
        }
    }

    fn value(&self) -> Result<Value> {
        match self {
            Self::Valid(i) => {
                // Writers enforce the limits (§1.2 rule 6).
                if !i.well_formed() {
                    return Err(invalid("icon", "not a stored icon"));
                }
                let mut w = MapW::new();
                w.put("png", cbor::bytes(&i.png));
                w.put("host", cbor::text(&i.host));
                w.put("captured_at", cbor::uint(i.captured_at));
                Ok(w.finish(&i.extra))
            }
            Self::Raw(r) => Ok(r.value().clone()),
        }
    }
}

crate::encoding::define_id!(
    /// A field correction's id (data-model.md §2.4, form-fill.md §10); unique within an item.
    CorrectionId
);

/// Longest `FieldCorrection.host`, in bytes.
pub const MAX_CORRECTION_HOST: usize = 255;

/// One element of `field_corrections` (form-fill.md §10, D68 F2).
#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)] // valid elements are the common case; boxing would only add a hop
pub enum FieldCorrectionEntry {
    /// A structurally valid correction within the limits. Its `kind` may still be unknown (inert).
    Valid(FieldCorrection),
    /// A malformed or over-limit element, kept verbatim, **inert**.
    Raw(RawElement),
}

/// `FieldCorrection`: on frames of `host`, the field `field` is `kind` for this item.
#[derive(Clone, Debug, PartialEq)]
pub struct FieldCorrection {
    /// List identity (api.md §5.5 merge).
    pub id: CorrectionId,
    /// The url-matching §4 host of the frame it was taught in; applies only there.
    pub host: String,
    /// Which field.
    pub field: crate::formfill::FieldAnchor,
    /// Unknown keys of the anchor map.
    pub field_extra: Extra,
    /// [`CorrectionKind`](crate::formfill::CorrectionKind) wire name; unknown = inert.
    pub kind: String,
    /// When taught.
    pub created_at: Ms,
    /// Unknown keys.
    pub extra: Extra,
}

impl FieldCorrection {
    /// Whether every limit of data-model §2.4 holds.
    pub fn well_formed(&self) -> bool {
        !self.host.is_empty()
            && self.host.len() <= MAX_CORRECTION_HOST
            && self.field.is_valid()
            && !self.kind.is_empty()
            && self.kind.chars().count() <= crate::formfill::MAX_ANCHOR_TYPE
    }
}

impl FieldCorrectionEntry {
    /// The correction, when it is [`FieldCorrectionEntry::Valid`].
    pub fn valid(&self) -> Option<&FieldCorrection> {
        match self {
            Self::Valid(c) => Some(c),
            Self::Raw(_) => None,
        }
    }

    fn read(z: ZVal) -> FieldCorrectionEntry {
        let raw = z.0.clone();
        let typed = (|| -> Result<FieldCorrection> {
            let mut f = z.fields()?;
            let id = f.req("id", ZVal::id)?;
            let host = f.req("host", ZVal::text)?;
            let (field, field_extra) = f.req("field", read_anchor)?;
            Ok(FieldCorrection {
                id,
                host,
                field,
                field_extra,
                kind: f.req("kind", ZVal::text)?,
                created_at: f.req("created_at", ZVal::uint)?,
                extra: f.finish(),
            })
        })();
        match typed {
            Ok(c) if c.well_formed() => Self::Valid(c),
            _ => Self::Raw(RawElement::new(raw)),
        }
    }

    fn value(&self) -> Result<Value> {
        match self {
            Self::Valid(c) => {
                if !c.well_formed() {
                    return Err(invalid("field_corrections", "not a field correction"));
                }
                let mut w = MapW::new();
                w.put("id", cbor::id(&c.id));
                w.put("host", cbor::text(&c.host));
                w.put("field", anchor_value(&c.field, &c.field_extra));
                w.put("kind", cbor::text(&c.kind));
                w.put("created_at", cbor::uint(c.created_at));
                Ok(w.finish(&c.extra))
            }
            Self::Raw(r) => Ok(r.value().clone()),
        }
    }
}

/// The CBOR map of an anchor (form-fill.md §10.1).
pub(super) fn anchor_value(a: &crate::formfill::FieldAnchor, extra: &Extra) -> Value {
    let mut fw = MapW::new();
    fw.put("label", cbor::text(&a.label));
    fw.put("ordinal", cbor::uint(u64::from(a.ordinal)));
    fw.put("count", cbor::uint(u64::from(a.count)));
    fw.put("input_type", cbor::text(&a.input_type));
    fw.put("intent", cbor::text(&a.intent));
    if !a.name.is_empty() {
        fw.put("name", cbor::text(&a.name));
    }
    if !a.id.is_empty() {
        fw.put("id", cbor::text(&a.id));
    }
    fw.finish(extra)
}

pub(super) fn read_anchor(z: ZVal) -> Result<(crate::formfill::FieldAnchor, Extra)> {
    let mut f = z.fields()?;
    let small = |z: ZVal| -> Result<u32> {
        u32::try_from(z.uint()?).map_err(|_| invalid("field", "out of range"))
    };
    let a = crate::formfill::FieldAnchor {
        label: f.req("label", ZVal::text)?,
        ordinal: f.req("ordinal", small)?,
        count: f.req("count", small)?,
        input_type: f.req("input_type", ZVal::text)?,
        intent: f.req("intent", ZVal::text)?,
        name: f.opt("name", ZVal::text)?.unwrap_or_default(),
        id: f.opt("id", ZVal::text)?.unwrap_or_default(),
    };
    Ok((a, f.finish()))
}

// ---------------------------------------------------------------------------------------------------

/// `LoginOverview` minus the common fields (data-model.md §2.4).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LoginOverview {
    /// Ordered URL entries.
    pub urls: Vec<UrlEntry>,
    /// Username (written byte for byte).
    pub username: Option<String>,
    /// Whether details hold a password.
    pub has_password: bool,
    /// When the password last changed (health: password age).
    pub password_updated_at: Option<Ms>,
    /// Mirror of `details.otp.kind`.
    pub otp_kind: Option<OtpKind>,
    /// Public passkey parts.
    pub passkeys: Vec<PasskeyRef>,
    /// Rotation queue fields (§3.2).
    pub rotation: Option<RotationOverview>,
    /// Import provenance.
    pub source: Option<ImportSource>,
    /// D49: absent or empty = copy-only in every cross-origin frame. Only widens where a password may
    /// be filled, so it needs no `min_reader`. Written only from the native editor or the extension's
    /// confirm sheet (url-matching.md §7.1); never by a page or the web viewer.
    pub allowed_frame_origins: Vec<FrameOriginEntry>,
    /// The site's favicon (§17): written only through [`crate::icon`]'s rules (the extension's
    /// fill/save path, or removed in a native editor); never by the web viewer.
    pub icon: Option<StoredIcon>,
    /// "Teach this field" (form-fill.md §10, D68 F2): at most
    /// [`MAX_CORRECTIONS`](crate::formfill::MAX_CORRECTIONS), ids unique. Only routes the item's own
    /// values between fields on the taught host, so it needs no `min_reader`. Written only through the
    /// core's teach rules (the extension); native editors may remove; never the web viewer.
    pub field_corrections: Vec<FieldCorrectionEntry>,
}

impl LoginOverview {
    /// The stored icon when it is structurally valid ([`StoredIcon::Valid`]); draw
    /// [`decode_stored`](crate::icon::decode_stored) of its `png`, which may still refuse it.
    pub fn valid_icon(&self) -> Option<&ItemIcon> {
        self.icon.as_ref().and_then(StoredIcon::valid)
    }

    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        Ok(Self {
            urls: f.list("urls", |z| Ok(UrlEntry::read(z)))?,
            username: f.opt("username", ZVal::text)?,
            has_password: f.req("has_password", ZVal::boolean)?,
            password_updated_at: f.opt("password_updated_at", ZVal::uint)?,
            otp_kind: f.opt("otp_kind", OtpKind::read)?,
            passkeys: f.list("passkeys", PasskeyRef::read)?,
            rotation: f.opt("rotation", RotationOverview::read)?,
            source: f.opt("source", ImportSource::read)?,
            allowed_frame_origins: f
                .list("allowed_frame_origins", |z| Ok(FrameOriginEntry::read(z)))?,
            icon: f.opt("icon", |z| Ok(StoredIcon::read(z)))?,
            field_corrections: f
                .list("field_corrections", |z| Ok(FieldCorrectionEntry::read(z)))?,
        })
    }

    /// The structurally valid corrections.
    pub fn corrections(&self) -> impl Iterator<Item = &FieldCorrection> {
        self.field_corrections
            .iter()
            .filter_map(FieldCorrectionEntry::valid)
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        w.put_list("urls", self.urls.iter().map(UrlEntry::value).collect());
        w.put_opt("username", self.username.as_deref().map(cbor::text));
        w.put("has_password", Value::Bool(self.has_password));
        w.put_opt(
            "password_updated_at",
            self.password_updated_at.map(cbor::uint),
        );
        w.put_opt("otp_kind", self.otp_kind.as_ref().map(OtpKind::value));
        w.put_list(
            "passkeys",
            self.passkeys.iter().map(PasskeyRef::value).collect(),
        );
        w.put_opt(
            "rotation",
            self.rotation.as_ref().map(RotationOverview::value),
        );
        w.put_opt("source", self.source.as_ref().map(ImportSource::value));
        w.put_list(
            "allowed_frame_origins",
            self.allowed_frame_origins
                .iter()
                .map(FrameOriginEntry::value)
                .collect(),
        );
        w.put_opt(
            "icon",
            self.icon.as_ref().map(StoredIcon::value).transpose()?,
        );
        // The ≤ 32 cap is the teach rule's (`formfill::teach::taught`), not the encoder's: a merge of
        // two devices' additions may pass it, and refusing here would turn that into a conflict copy
        // of the whole login. Duplicate ids can't come from a merge (it is by id).
        w.put_list(
            "field_corrections",
            self.field_corrections
                .iter()
                .map(FieldCorrectionEntry::value)
                .collect::<Result<Vec<_>>>()?,
        );
        Ok(())
    }
}

/// `LoginDetails` minus the common fields (data-model.md §2.4).
#[derive(Debug, Default, PartialEq)]
pub struct LoginDetails {
    /// The password.
    pub password: Option<SecretString>,
    /// TOTP/HOTP.
    pub otp: Option<Otp>,
    /// Passkey private parts; same `credential_id` set as the overview's `passkeys`.
    pub passkey_secrets: Vec<PasskeySecret>,
    /// Retired passwords, newest first, at most [`MAX_HISTORY`] (oldest dropped on write).
    pub history: Vec<HistoryEntry>,
    /// Rotation candidate and attempts (§3.2).
    pub rotation_secret: Option<RotationDetails>,
}

impl LoginDetails {
    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        let out = Self {
            password: f.opt("password", ZVal::secret_text)?,
            otp: f.opt("otp", Otp::read)?,
            passkey_secrets: f.list("passkey_secrets", PasskeySecret::read)?,
            history: f.list("history", HistoryEntry::read)?,
            rotation_secret: f.opt("rotation_secret", |z| RotationDetails::read(z, ctx))?,
        };
        if ctx.strict && out.history.len() > MAX_HISTORY {
            return Err(invalid("history", "more than 100 entries"));
        }
        Ok(out)
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        w.put_opt(
            "password",
            self.password
                .as_ref()
                .map(|p| cbor::text(p.expose_secret())),
        );
        w.put_opt("otp", self.otp.as_ref().map(Otp::value));
        w.put_list(
            "passkey_secrets",
            self.passkey_secrets
                .iter()
                .map(PasskeySecret::value)
                .collect(),
        );
        // Newest first: the cap drops the oldest, at the end.
        w.put_list(
            "history",
            self.history
                .iter()
                .take(MAX_HISTORY)
                .map(HistoryEntry::value)
                .collect(),
        );
        w.put_opt(
            "rotation_secret",
            self.rotation_secret.as_ref().map(RotationDetails::value),
        );
        Ok(())
    }
}
