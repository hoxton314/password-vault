//! The item types other than `login` (data-model.md §2.5–§2.10).

use ciborium::Value;

use super::cbor::{self, Extra, Fields, MapW, RawElement, ZVal};
use super::common::nfc;
use super::enums::ConfirmMode;
use super::login::MAX_CORRECTION_HOST;
use super::{
    Ctx, DEFAULT_TRASH_RETENTION_DAYS, KEYRING_DEFAULT_CONTENT_TYPE,
    MAX_KEYRING_ATTRIBUTE_NAME_CHARS, MAX_KEYRING_ATTRIBUTE_VALUE_CHARS, MAX_KEYRING_ATTRIBUTES,
    MAX_KEYRING_CONTENT_TYPE_CHARS, ModelError, Ms, TRASH_RETENTION_DAYS, invalid,
};
use crate::secret::{SecretBytes, SecretKey, SecretString};

type Result<T> = core::result::Result<T, ModelError>;

fn put_secret(w: &mut MapW, key: &'static str, v: &Option<SecretString>) {
    w.put_opt(key, v.as_ref().map(|s| cbor::text(s.expose_secret())));
}

// --- secure_note (§2.5) ----------------------------------------------------------------------------

/// `secure_note` details: the body. The overview has the common fields only.
#[derive(Debug, PartialEq)]
pub struct SecureNoteDetails {
    /// Markdown source, shown as text or a strict Markdown subset rendered to DOM nodes, never
    /// `innerHTML`. NFC on write.
    pub body: SecretString,
}

impl SecureNoteDetails {
    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        Ok(Self {
            body: f.req("body", ZVal::secret_text)?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) {
        w.put("body", Value::Text(nfc(self.body.expose_secret())));
    }
}

// --- card (§2.6) -----------------------------------------------------------------------------------

/// `card` overview: what the list and the "expires soon" health line need.
#[derive(Clone, Debug, PartialEq)]
pub struct CardOverview {
    /// `"visa"`, `"mastercard"`, `"amex"`, … or any text.
    pub brand: String,
    /// Last four digits of the number.
    pub last4: String,
    /// Name on the card.
    pub cardholder: Option<String>,
    /// 1–12.
    pub exp_month: Option<u8>,
    /// Expiry year.
    pub exp_year: Option<u64>,
}

impl CardOverview {
    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        let exp_month = f.opt("exp_month", ZVal::uint)?;
        let exp_month = match exp_month {
            None => None,
            Some(m @ 1..=12) => Some(m as u8),
            Some(_) => return Err(invalid("exp_month", "not 1-12")),
        };
        Ok(Self {
            brand: f.req("brand", ZVal::text)?,
            last4: f.req("last4", ZVal::text)?,
            cardholder: f.opt("cardholder", ZVal::text)?,
            exp_month,
            exp_year: f.opt("exp_year", ZVal::uint)?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        if matches!(self.exp_month, Some(m) if !(1..=12).contains(&m)) {
            return Err(invalid("exp_month", "not 1-12"));
        }
        w.put("brand", cbor::text(&self.brand));
        w.put("last4", cbor::text(&self.last4));
        w.put_opt("cardholder", self.cardholder.as_deref().map(cbor::text));
        w.put_opt("exp_month", self.exp_month.map(|m| cbor::uint(m.into())));
        w.put_opt("exp_year", self.exp_year.map(cbor::uint));
        Ok(())
    }
}

/// `card` details. Filled and saved per form-fill.md §12 (D69, D70); `pin` and `valid_from` never.
#[derive(Debug, PartialEq)]
pub struct CardDetails {
    /// Card number.
    pub number: SecretString,
    /// CVV.
    pub cvv: Option<SecretString>,
    /// PIN.
    pub pin: Option<SecretString>,
    /// "Valid from" as printed.
    pub valid_from: Option<String>,
}

impl CardDetails {
    /// The last four digits of `number` (ASCII digits only, separators skipped), for
    /// [`CardOverview::last4`].
    pub fn last4(&self) -> String {
        let digits: Vec<char> = self
            .number
            .expose_secret()
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        digits[digits.len().saturating_sub(4)..].iter().collect()
    }

    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        Ok(Self {
            number: f.req("number", ZVal::secret_text)?,
            cvv: f.opt("cvv", ZVal::secret_text)?,
            pin: f.opt("pin", ZVal::secret_text)?,
            valid_from: f.opt("valid_from", ZVal::text)?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) {
        w.put("number", cbor::text(self.number.expose_secret()));
        put_secret(w, "cvv", &self.cvv);
        put_secret(w, "pin", &self.pin);
        w.put_opt("valid_from", self.valid_from.as_deref().map(cbor::text));
    }
}

// --- identity (§2.7) -------------------------------------------------------------------------------

fn site_ok(site: Option<&str>) -> bool {
    site.is_none_or(|s| !s.is_empty() && s.len() <= MAX_CORRECTION_HOST)
}

/// `identity` overview: the user's form fill template (D122).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IdentityOverview {
    /// Display name.
    pub display_name: Option<String>,
    /// Primary email.
    pub email: Option<String>,
    /// The url-matching §4 host it fills on (D122); `None` = everywhere.
    pub site: Option<String>,
}

impl IdentityOverview {
    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        let out = Self {
            display_name: f.opt("display_name", ZVal::text)?,
            email: f.opt("email", ZVal::text)?,
            site: f.opt("site", ZVal::text)?,
        };
        if ctx.strict && !site_ok(out.site.as_deref()) {
            return Err(invalid("site", "not a host"));
        }
        Ok(out)
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        if !site_ok(self.site.as_deref()) {
            return Err(invalid("site", "not a host"));
        }
        w.put_opt("display_name", self.display_name.as_deref().map(cbor::text));
        w.put_opt("email", self.email.as_deref().map(cbor::text));
        w.put_opt("site", self.site.as_deref().map(cbor::text));
        Ok(())
    }
}

/// Postal address.
#[derive(Debug, PartialEq)]
pub struct Address {
    /// Line 1.
    pub line1: SecretString,
    /// Line 2.
    pub line2: Option<SecretString>,
    /// City.
    pub city: SecretString,
    /// Region / state.
    pub region: Option<SecretString>,
    /// Postal code.
    pub postal_code: SecretString,
    /// ISO 3166-1 alpha-2, two upper-case ASCII letters (upper-cased on write).
    pub country: String,
    /// Unknown keys.
    pub extra: Extra,
}

fn country_ok(c: &str) -> bool {
    c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())
}

impl Address {
    fn read(z: ZVal, ctx: Ctx) -> Result<Self> {
        let mut f = z.fields()?;
        let out = Self {
            line1: f.req("line1", ZVal::secret_text)?,
            line2: f.opt("line2", ZVal::secret_text)?,
            city: f.req("city", ZVal::secret_text)?,
            region: f.opt("region", ZVal::secret_text)?,
            postal_code: f.req("postal_code", ZVal::secret_text)?,
            country: f.req("country", ZVal::text)?,
            extra: f.finish(),
        };
        if ctx.strict && !country_ok(&out.country) {
            return Err(invalid("country", "not ISO 3166-1 alpha-2"));
        }
        Ok(out)
    }

    fn value(&self) -> Result<Value> {
        let country = self.country.to_ascii_uppercase();
        if !country_ok(&country) {
            return Err(invalid("country", "not ISO 3166-1 alpha-2"));
        }
        let mut w = MapW::new();
        w.put("line1", cbor::text(self.line1.expose_secret()));
        put_secret(&mut w, "line2", &self.line2);
        w.put("city", cbor::text(self.city.expose_secret()));
        put_secret(&mut w, "region", &self.region);
        w.put("postal_code", cbor::text(self.postal_code.expose_secret()));
        w.put("country", Value::Text(country));
        Ok(w.finish(&self.extra))
    }
}

/// `identity` details. Every field optional.
#[derive(Debug, Default, PartialEq)]
pub struct IdentityDetails {
    /// Honorific.
    pub honorific: Option<SecretString>,
    /// Given name.
    pub given_name: Option<SecretString>,
    /// Middle name.
    pub middle_name: Option<SecretString>,
    /// Family name.
    pub family_name: Option<SecretString>,
    /// ISO 8601 date, as text.
    pub birth_date: Option<SecretString>,
    /// Email addresses.
    pub emails: Vec<SecretString>,
    /// Phone numbers.
    pub phones: Vec<SecretString>,
    /// Postal address.
    pub address: Option<Address>,
    /// Company.
    pub company: Option<SecretString>,
    /// National id number.
    pub national_id: Option<SecretString>,
    /// Passport number.
    pub passport_no: Option<SecretString>,
    /// Driving licence number.
    pub licence_no: Option<SecretString>,
}

impl IdentityDetails {
    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        Ok(Self {
            honorific: f.opt("honorific", ZVal::secret_text)?,
            given_name: f.opt("given_name", ZVal::secret_text)?,
            middle_name: f.opt("middle_name", ZVal::secret_text)?,
            family_name: f.opt("family_name", ZVal::secret_text)?,
            birth_date: f.opt("birth_date", ZVal::secret_text)?,
            emails: f.list("emails", ZVal::secret_text)?,
            phones: f.list("phones", ZVal::secret_text)?,
            address: f.opt("address", |z| Address::read(z, ctx))?,
            company: f.opt("company", ZVal::secret_text)?,
            national_id: f.opt("national_id", ZVal::secret_text)?,
            passport_no: f.opt("passport_no", ZVal::secret_text)?,
            licence_no: f.opt("licence_no", ZVal::secret_text)?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        put_secret(w, "honorific", &self.honorific);
        put_secret(w, "given_name", &self.given_name);
        put_secret(w, "middle_name", &self.middle_name);
        put_secret(w, "family_name", &self.family_name);
        put_secret(w, "birth_date", &self.birth_date);
        let list = |v: &[SecretString]| v.iter().map(|s| cbor::text(s.expose_secret())).collect();
        w.put_list("emails", list(&self.emails));
        w.put_list("phones", list(&self.phones));
        w.put_opt(
            "address",
            self.address.as_ref().map(Address::value).transpose()?,
        );
        put_secret(w, "company", &self.company);
        put_secret(w, "national_id", &self.national_id);
        put_secret(w, "passport_no", &self.passport_no);
        put_secret(w, "licence_no", &self.licence_no);
        Ok(())
    }
}

// --- ssh_key (§2.8) --------------------------------------------------------------------------------

/// `AgentPolicy` (TM-R22): in the overview so the daemon can answer `REQUEST_IDENTITIES` and decide
/// whether to prompt without decrypting private keys. Absent fields read as the defaults.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentPolicy {
    /// Listed by the ssh-agent (default `true`).
    pub expose: bool,
    /// Confirmation policy (default `each_use`; unknown = `each_use`).
    pub confirm: ConfirmMode,
    /// Allow `session-bind`'d forwarded use (default `false`).
    pub allow_forwarded: bool,
    /// Unknown keys.
    pub extra: Extra,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            expose: true,
            confirm: ConfirmMode::EachUse,
            allow_forwarded: false,
            extra: Extra::default(),
        }
    }
}

/// `ssh_key` overview.
#[derive(Clone, Debug, PartialEq)]
pub struct SshKeyOverview {
    /// `"ssh-ed25519"`, `"ecdsa-sha2-nistp256"`, `"ssh-rsa"`, `"sk-ssh-ed25519@openssh.com"`, …
    pub key_type: String,
    /// OpenSSH one-line public key.
    pub public_key: String,
    /// `SHA256:…`.
    pub fingerprint: String,
    /// Comment.
    pub comment: Option<String>,
    /// ssh-agent policy.
    pub agent: AgentPolicy,
}

impl SshKeyOverview {
    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        Ok(Self {
            key_type: f.req("key_type", ZVal::text)?,
            public_key: f.req("public_key", ZVal::text)?,
            fingerprint: f.req("fingerprint", ZVal::text)?,
            comment: f.opt("comment", ZVal::text)?,
            agent: f.req("agent", |z| {
                let mut f = z.fields()?;
                let d = AgentPolicy::default();
                Ok(AgentPolicy {
                    expose: f.opt("expose", ZVal::boolean)?.unwrap_or(d.expose),
                    confirm: f.opt("confirm", ConfirmMode::read)?.unwrap_or(d.confirm),
                    allow_forwarded: f
                        .opt("allow_forwarded", ZVal::boolean)?
                        .unwrap_or(d.allow_forwarded),
                    extra: f.finish(),
                })
            })?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) {
        w.put("key_type", cbor::text(&self.key_type));
        w.put("public_key", cbor::text(&self.public_key));
        w.put("fingerprint", cbor::text(&self.fingerprint));
        w.put_opt("comment", self.comment.as_deref().map(cbor::text));
        let a = &self.agent;
        let mut aw = MapW::new();
        aw.put("expose", Value::Bool(a.expose));
        aw.put("confirm", a.confirm.value());
        aw.put("allow_forwarded", Value::Bool(a.allow_forwarded));
        w.put("agent", aw.finish(&a.extra));
    }
}

/// `ssh_key` details.
#[derive(Debug, PartialEq)]
pub struct SshKeyDetails {
    /// OpenSSH private-key file bytes, unencrypted inside the vault.
    pub private_key: SecretBytes,
    /// Only if the stored key is itself encrypted.
    pub passphrase: Option<SecretString>,
}

impl SshKeyDetails {
    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        Ok(Self {
            private_key: f.req("private_key", ZVal::secret_bytes)?,
            passphrase: f.opt("passphrase", ZVal::secret_text)?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) {
        w.put("private_key", cbor::bytes(self.private_key.expose_secret()));
        put_secret(w, "passphrase", &self.passphrase);
    }
}

// --- keyring_secret (§2.10) -------------------------------------------------------------------------

/// `keyring_secret` overview: one Secret Service item (D8). The label is the common `title`; the
/// Secret Service `Created` / `Modified` times are the common `created_at` / `updated_at`, which the
/// caller sets (the gnome-keyring import keeps the source times).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct KeyringSecretOverview {
    /// Secret Service lookup attributes, name → value, case-sensitive. Metadata, not secrets (D20):
    /// they are in the overview so lookups need no details decryption. Written sorted by name, byte
    /// for byte (no NFC: other programs match on them exactly).
    pub attributes: std::collections::BTreeMap<String, String>,
}

fn keyring_attributes_valid(attrs: &std::collections::BTreeMap<String, String>) -> Result<()> {
    if attrs.len() > MAX_KEYRING_ATTRIBUTES {
        return Err(invalid("attributes", "more than 64 attributes"));
    }
    for (k, v) in attrs {
        if k.chars().count() > MAX_KEYRING_ATTRIBUTE_NAME_CHARS {
            return Err(invalid("attributes", "name longer than 256 chars"));
        }
        if v.chars().count() > MAX_KEYRING_ATTRIBUTE_VALUE_CHARS {
            return Err(invalid("attributes", "value longer than 1024 chars"));
        }
    }
    Ok(())
}

impl KeyringSecretOverview {
    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        let attributes = f.req("attributes", |z| {
            let mut out = std::collections::BTreeMap::new();
            for (k, v) in z.fields()?.finish().into_entries() {
                let v = ZVal::new(v, "attributes").text()?;
                // Duplicate keys were already refused by the structural check.
                out.insert(k, v);
            }
            Ok(out)
        })?;
        if ctx.strict {
            keyring_attributes_valid(&attributes)?;
        }
        Ok(Self { attributes })
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        keyring_attributes_valid(&self.attributes)?;
        w.put(
            "attributes",
            Value::Map(
                self.attributes
                    .iter()
                    .map(|(k, v)| (cbor::text(k), cbor::text(v)))
                    .collect(),
            ),
        );
        Ok(())
    }
}

/// `keyring_secret` details.
#[derive(Debug, PartialEq)]
pub struct KeyringSecretDetails {
    /// The secret value: any bytes, not only UTF-8.
    pub secret: SecretBytes,
    /// The Secret Service content type (default [`KEYRING_DEFAULT_CONTENT_TYPE`], `"text/plain"`;
    /// absent reads as the default, and the default is not written).
    pub content_type: String,
}

impl KeyringSecretDetails {
    /// A `text/plain` secret.
    pub fn new(secret: SecretBytes) -> Self {
        Self {
            secret,
            content_type: KEYRING_DEFAULT_CONTENT_TYPE.to_owned(),
        }
    }

    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        let out = Self {
            secret: f.req("secret", ZVal::secret_bytes)?,
            content_type: f
                .opt("content_type", ZVal::text)?
                .unwrap_or_else(|| KEYRING_DEFAULT_CONTENT_TYPE.to_owned()),
        };
        if ctx.strict && out.content_type.chars().count() > MAX_KEYRING_CONTENT_TYPE_CHARS {
            return Err(invalid("content_type", "longer than 256 chars"));
        }
        Ok(out)
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        if self.content_type.chars().count() > MAX_KEYRING_CONTENT_TYPE_CHARS {
            return Err(invalid("content_type", "longer than 256 chars"));
        }
        w.put("secret", cbor::bytes(self.secret.expose_secret()));
        if self.content_type != KEYRING_DEFAULT_CONTENT_TYPE {
            w.put("content_type", cbor::text(&self.content_type));
        }
        Ok(())
    }
}

// --- folder (§2.9, §4.2) ---------------------------------------------------------------------------

/// `folder` overview: the name is the common `title`. Details are the common details only.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FolderOverview {
    /// Parent folder (cycles are broken by [`effective_folder_parents`](super::effective_folder_parents)).
    pub parent_id: Option<crate::encoding::ItemId>,
    /// Sort key.
    pub sort: Option<i64>,
}

impl FolderOverview {
    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        Ok(Self {
            parent_id: f.opt("parent_id", ZVal::id)?,
            sort: f.opt("sort", ZVal::int)?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) {
        w.put_opt("parent_id", self.parent_id.as_ref().map(cbor::id));
        w.put_opt("sort", self.sort.map(cbor::int));
    }
}

// --- vault_settings (§2.9, §4.1) -------------------------------------------------------------------

/// Rotation-queue settings (rotation-agent.md §2.8).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct QueueSettings {
    /// Items per day.
    pub daily_goal: u64,
    /// Deferred: used only if agent mode is built (D50).
    pub agent_categories: Vec<String>,
    /// Unknown keys.
    pub extra: Extra,
}

/// `vault_settings` overview: the vault name is the common `title`. One per vault, never trashed.
#[derive(Clone, Debug, PartialEq)]
pub struct VaultSettingsOverview {
    /// Icon.
    pub icon: Option<String>,
    /// 1–365, default 30.
    pub trash_retention_days: u64,
    /// Queue settings.
    pub rotation: Option<QueueSettings>,
    /// Display mirror of the server-side D22 values (§5.2); shape not fixed by the spec, kept as
    /// decoded.
    pub account_policy_hint: Option<Value>,
    /// The account's UI theme (personal vault only, data-model §2.9), kept verbatim whatever its CBOR
    /// type (a value that isn't text never fails the decode): read it through
    /// [`VaultSettingsOverview::theme_text`] and [`crate::theme::Theme::parse`], which maps a missing,
    /// non-text or unknown value to the default.
    pub theme: Option<Value>,
    /// D73 (data-model §19.1): whose Keyring vault this is, kept verbatim (`{device: id}` or
    /// `"shared"`; any other value is kept and read as [`KeyringBinding::Other`]). Set once: a
    /// merge never changes it. Read it through [`VaultSettingsOverview::keyring_binding`].
    pub keyring: Option<Value>,
    /// The signed account policy (personal vault only, data-model §20.1, install-policy §5), kept
    /// verbatim: read it through [`crate::policy::AccountPolicy::from_value`].
    pub account_policy: Option<Value>,
    /// D115: hosts on which no client offers to save a new login (personal vault only, data-model
    /// §22.1), kept verbatim whatever its CBOR type. Read it through
    /// [`VaultSettingsOverview::never_save_hosts`]. Once written it stays, also when empty.
    pub never_save: Option<Value>,
}

/// Most hosts in `vault_settings.never_save` (data-model §22.1).
pub const MAX_NEVER_SAVE: usize = 500;
/// Longest host there, in characters.
const MAX_NEVER_SAVE_HOST: usize = 253;

/// What a `vault_settings` `keyring` value says (D73, data-model §19.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringBinding {
    /// `{device: id}`: that device's own Keyring vault.
    Device(crate::encoding::DeviceId),
    /// `"shared"`: the shared Keyring vault.
    Shared,
    /// Any other value: a Keyring vault of no device (never exposed).
    Other,
}

impl KeyringBinding {
    /// The CBOR value written for this binding (`Other` has none of its own: `None`).
    pub fn to_value(self) -> Option<Value> {
        match self {
            Self::Device(d) => Some(Value::Map(vec![(
                Value::Text("device".into()),
                cbor::id(&d),
            )])),
            Self::Shared => Some(Value::Text("shared".into())),
            Self::Other => None,
        }
    }

    /// Parses a kept value.
    pub fn from_value(v: &Value) -> Self {
        match v {
            Value::Text(t) if t == "shared" => Self::Shared,
            Value::Map(m) if m.len() == 1 => match &m[0] {
                (Value::Text(k), Value::Bytes(b)) if k == "device" => {
                    <[u8; 16]>::try_from(b.as_slice()).map_or(Self::Other, |a| {
                        Self::Device(crate::encoding::DeviceId::from_bytes(a))
                    })
                }
                _ => Self::Other,
            },
            _ => Self::Other,
        }
    }
}

impl Default for VaultSettingsOverview {
    fn default() -> Self {
        Self {
            icon: None,
            trash_retention_days: DEFAULT_TRASH_RETENTION_DAYS,
            rotation: None,
            account_policy_hint: None,
            theme: None,
            keyring: None,
            account_policy: None,
            never_save: None,
        }
    }
}

impl VaultSettingsOverview {
    /// The D73 binding, if the vault has a `keyring` value.
    pub fn keyring_binding(&self) -> Option<KeyringBinding> {
        self.keyring.as_ref().map(KeyringBinding::from_value)
    }

    /// The `theme` value when it is text (`None` when absent or of another CBOR type).
    pub fn theme_text(&self) -> Option<&str> {
        match &self.theme {
            Some(Value::Text(t)) => Some(t),
            _ => None,
        }
    }

    /// The [`never_save`](Self::never_save) hosts. A value that isn't a list and entries that aren't
    /// text or are too long read as absent.
    pub fn never_save_hosts(&self) -> Vec<&str> {
        let Some(Value::Array(a)) = &self.never_save else {
            return Vec::new();
        };
        a.iter()
            .filter_map(Value::as_text)
            .filter(|h| !h.is_empty() && h.chars().count() <= MAX_NEVER_SAVE_HOST)
            .collect()
    }

    /// Puts `host` on the list (`on`) or takes it off. `Ok(false)` = the list already said so;
    /// `Err` = it already holds [`MAX_NEVER_SAVE`] hosts. The list is written sorted, without
    /// duplicates.
    pub(crate) fn set_never_save(
        &mut self,
        host: &str,
        on: bool,
    ) -> core::result::Result<bool, ()> {
        let mut hosts: std::collections::BTreeSet<String> = self
            .never_save_hosts()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let changed = if on {
            if !hosts.contains(host) && hosts.len() >= MAX_NEVER_SAVE {
                return Err(());
            }
            hosts.insert(host.to_owned())
        } else {
            hosts.remove(host)
        };
        if changed {
            self.never_save = Some(Value::Array(hosts.into_iter().map(Value::Text).collect()));
        }
        Ok(changed)
    }

    /// The retention to apply, clamped into 1–365 (a newer part might hold a value outside it).
    pub fn effective_retention_days(&self) -> u64 {
        self.trash_retention_days
            .clamp(*TRASH_RETENTION_DAYS.start(), *TRASH_RETENTION_DAYS.end())
    }

    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        let out = Self {
            icon: f.opt("icon", ZVal::text)?,
            trash_retention_days: f
                .opt("trash_retention_days", ZVal::uint)?
                .unwrap_or(DEFAULT_TRASH_RETENTION_DAYS),
            rotation: f.opt("rotation", |z| {
                let mut f = z.fields()?;
                Ok(QueueSettings {
                    daily_goal: f.req("daily_goal", ZVal::uint)?,
                    agent_categories: f.list("agent_categories", ZVal::text)?,
                    extra: f.finish(),
                })
            })?,
            account_policy_hint: f.opt("account_policy_hint", |z| Ok(z.take()))?,
            theme: f.opt("theme", |z| Ok(z.take()))?,
            keyring: f.opt("keyring", |z| Ok(z.take()))?,
            account_policy: f.opt("account_policy", |z| Ok(z.take()))?,
            never_save: f.opt("never_save", |z| Ok(z.take()))?,
        };
        if ctx.strict && !TRASH_RETENTION_DAYS.contains(&out.trash_retention_days) {
            return Err(invalid("trash_retention_days", "not 1-365"));
        }
        Ok(out)
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        if !TRASH_RETENTION_DAYS.contains(&self.trash_retention_days) {
            return Err(invalid("trash_retention_days", "not 1-365"));
        }
        w.put_opt("icon", self.icon.as_deref().map(cbor::text));
        w.put(
            "trash_retention_days",
            cbor::uint(self.trash_retention_days),
        );
        w.put_opt(
            "rotation",
            self.rotation.as_ref().map(|q| {
                let mut qw = MapW::new();
                qw.put("daily_goal", cbor::uint(q.daily_goal));
                qw.put_list(
                    "agent_categories",
                    q.agent_categories.iter().map(|c| cbor::text(c)).collect(),
                );
                qw.finish(&q.extra)
            }),
        );
        w.put_opt("account_policy_hint", self.account_policy_hint.clone());
        w.put_opt("theme", self.theme.clone());
        w.put_opt("keyring", self.keyring.clone());
        w.put_opt("account_policy", self.account_policy.clone());
        w.put_opt("never_save", self.never_save.clone());
        Ok(())
    }
}

/// `vault_settings` details.
#[derive(Debug, Default, PartialEq)]
pub struct VaultSettingsDetails {
    /// Personal vault only: key for deterministic HIBP decoys (api.md §7.1, CR-9).
    pub hibp_decoy_key: Option<SecretKey>,
}

impl VaultSettingsDetails {
    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        Ok(Self {
            hibp_decoy_key: f.opt("hibp_decoy_key", ZVal::secret_array::<32>)?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) {
        w.put_opt(
            "hibp_decoy_key",
            self.hibp_decoy_key
                .as_ref()
                .map(|k| cbor::bytes(k.expose_secret())),
        );
    }
}

// --- rotation_log (§2.9; reserved until an agent exists, D50) --------------------------------------

/// `rotation_log` overview. Reserved (D50): decoded so it round-trips, never created in v1.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RotationLogOverview {
    /// Session start.
    pub started_at: Ms,
    /// Session end (absent while running).
    pub ended_at: Option<Ms>,
    /// Items touched.
    pub item_count: u64,
    /// Outcome → count, in decoded order.
    pub outcome_counts: Vec<(String, u64)>,
}

impl RotationLogOverview {
    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        Ok(Self {
            started_at: f.req("started_at", ZVal::uint)?,
            ended_at: f.opt("ended_at", ZVal::uint)?,
            item_count: f.req("item_count", ZVal::uint)?,
            outcome_counts: f.req("outcome_counts", |z| {
                z.fields()?
                    .finish()
                    .into_entries()
                    .into_iter()
                    .map(|(k, v)| ZVal::new(v, "outcome_counts").uint().map(|n| (k, n)))
                    .collect()
            })?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        if !self.outcome_counts.iter().all(|(k, _)| seen.insert(k)) {
            return Err(invalid("outcome_counts", "duplicate outcome"));
        }
        w.put("started_at", cbor::uint(self.started_at));
        w.put_opt("ended_at", self.ended_at.map(cbor::uint));
        w.put("item_count", cbor::uint(self.item_count));
        w.put(
            "outcome_counts",
            Value::Map(
                self.outcome_counts
                    .iter()
                    .map(|(k, n)| (cbor::text(k), cbor::uint(*n)))
                    .collect(),
            ),
        );
        Ok(())
    }
}

/// `rotation_log` details: the M9 audit entries (rotation-agent.md §4.5), kept as decoded maps until
/// agent mode defines their types (D50).
#[derive(Debug, Default, PartialEq)]
pub struct RotationLogDetails {
    /// Entries, each a map.
    pub entries: Vec<RawElement>,
}

impl RotationLogDetails {
    pub(crate) fn read(f: &mut Fields) -> Result<Self> {
        let entries = f.req("entries", |z| {
            z.array()?
                .into_iter()
                .map(|e| {
                    if e.is_map() {
                        Ok(RawElement::new(e.take()))
                    } else {
                        Err(ModelError::NotAMap { field: "entries" })
                    }
                })
                .collect()
        })?;
        Ok(Self { entries })
    }

    pub(crate) fn write(&self, w: &mut MapW) {
        w.put(
            "entries",
            Value::Array(self.entries.iter().map(|e| e.value().clone()).collect()),
        );
    }
}
