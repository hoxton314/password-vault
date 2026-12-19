//! Phase AP payloads (api.md §22, D111): the all-codes list, the `otpauth-migration://` import
//! preview, and an item's passkeys, for [`Request::OtpList`](super::Request::OtpList),
//! [`Request::MigrationPreview`](super::Request::MigrationPreview) and
//! [`Request::PasskeyList`](super::Request::PasskeyList).
//!
//! **Codes, never seeds** (AP-D1, TM-R61): no view here carries a stored seed or key; the only
//! secret is a current TOTP code ([`OtpListEntryView::code`]). The migration payloads a request
//! sends hold seeds the owner scanned; they travel in [`SecretField`] and the preview answers with
//! issuer and account names only. Ids are the core's base64url strings; times are ms since the
//! Unix epoch.

use serde::{Deserialize, Serialize};

use super::SecretField;

/// TOTP or HOTP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtpKindView {
    /// Time-based (RFC 6238).
    #[default]
    Totp,
    /// Counter-based (RFC 4226): the code comes from [`Request::OtpHotpNext`](super::Request::OtpHotpNext).
    Hotp,
    /// A kind from a newer peer (no code).
    #[serde(other)]
    Unknown,
}

/// One row of the all-codes list (api §22 `OtpList`, audit C7).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct OtpListEntryView {
    /// Item id.
    pub item: String,
    /// Vault id.
    #[serde(default)]
    pub vault: String,
    /// The login's title.
    pub title: String,
    /// The OTP's issuer (absent for a sensitive login, whose details aren't opened).
    #[serde(default)]
    pub issuer: Option<String>,
    /// The OTP's account label (absent for a sensitive login).
    #[serde(default)]
    pub label: Option<String>,
    /// TOTP or HOTP.
    pub kind: OtpKindView,
    /// Code length (absent for a sensitive login).
    #[serde(default)]
    pub digits: Option<u32>,
    /// TOTP period in seconds (absent for HOTP and a sensitive login).
    #[serde(default)]
    pub period: Option<u32>,
    /// The login is sensitive (D24): no code here; [`Request::Otp`](super::Request::Otp) asks for
    /// the re-auth.
    #[serde(default)]
    pub sensitive: bool,
    /// The current TOTP code: absent for HOTP, a sensitive login, or settings that make no code.
    #[serde(default)]
    pub code: Option<SecretField>,
    /// Seconds until `code` changes.
    #[serde(default)]
    pub remaining: Option<u32>,
}

/// Where one migration entry goes (core `MigrationTarget`), as a code string so a newer daemon's
/// value reaches an older client: `new_login`, `add_to`, `conflict`, `already_present`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationTargetView {
    /// `new_login` | `add_to` | `conflict` | `already_present`.
    pub action: String,
    /// The existing login (`add_to`, `conflict`, `already_present`).
    #[serde(default)]
    pub item: Option<String>,
    /// That login's title, for the preview.
    #[serde(default)]
    pub item_title: Option<String>,
    /// The title a new login gets (`new_login`, and `conflict` resolved as
    /// [`MigrationChoiceView::NewLogin`]).
    #[serde(default)]
    pub new_title: Option<String>,
    /// A conflict's current choice.
    #[serde(default)]
    pub choice: MigrationChoiceView,
}

/// What the owner picked for a `conflict` row (core `MigrationChoice`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MigrationChoiceView {
    /// Leave the login as it is; the entry isn't imported (the default).
    #[default]
    Skip,
    /// Import the entry as a new login.
    NewLogin,
    /// A value from a newer peer (refused).
    #[serde(other)]
    Unknown,
}

/// One importable entry: issuer, account and kind, never the seed (data-model §21.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRowView {
    /// Index for [`MigrationRowChoice::row`].
    pub index: u32,
    /// Which payload (index into the request's `payloads`).
    pub payload: u32,
    /// Which entry in that payload.
    pub entry: u32,
    /// The service.
    #[serde(default)]
    pub issuer: Option<String>,
    /// The account name.
    #[serde(default)]
    pub account: Option<String>,
    /// TOTP or HOTP.
    pub kind: OtpKindView,
    /// Where it goes.
    pub target: MigrationTargetView,
}

/// An entry that isn't imported (refused per entry with a reason code: `md5`,
/// `unknown_algorithm`, `unknown_digits`, `unknown_type`, `secret_length`, `bad_counter`,
/// `duplicate_in_import`; a newer core's code passes through unchanged). `qr_too_complex` is the
/// desktop's own QR decode refusal and never reaches the daemon (TM-R63).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRefusedView {
    /// Which payload.
    pub payload: u32,
    /// Which entry in it.
    pub entry: u32,
    /// The service.
    #[serde(default)]
    pub issuer: Option<String>,
    /// The account name.
    #[serde(default)]
    pub account: Option<String>,
    /// The reason code.
    pub reason: String,
}

/// An incomplete multi-QR export (audit C4: the preview warns before an import).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationMissingView {
    /// `batch_id`.
    pub batch_id: i32,
    /// `batch_size`.
    pub batch_size: u32,
    /// The `batch_index` values not scanned (0-based; show them 1-based).
    pub missing: Vec<u32>,
}

/// A payload that didn't parse at all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPayloadErrorView {
    /// Index into the request's `payloads`.
    pub payload: u32,
    /// The core's code (`migration_malformed`, `migration_bad_encoding`, …).
    pub code: String,
}

/// The `otpauth-migration://` import preview (api §22 `MigrationPreview`, data-model §21.4).
/// Nothing is written until [`Request::MigrationApply`](super::Request::MigrationApply).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlanView {
    /// Plan id for [`Request::MigrationApply`](super::Request::MigrationApply).
    pub plan_id: u64,
    /// The target vault.
    pub vault: String,
    /// Importable entries.
    pub rows: Vec<MigrationRowView>,
    /// Refused entries.
    #[serde(default)]
    pub refused: Vec<MigrationRefusedView>,
    /// Incomplete multi-QR exports (non-empty: warn and list the missing parts).
    #[serde(default)]
    pub missing_parts: Vec<MigrationMissingView>,
    /// Payloads that didn't parse.
    #[serde(default)]
    pub payload_errors: Vec<MigrationPayloadErrorView>,
    /// Payloads skipped as a repeat of a part already read.
    #[serde(default)]
    pub repeated_payloads: Vec<u32>,
}

/// One choice for [`Request::MigrationApply`](super::Request::MigrationApply): a `conflict` row's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRowChoice {
    /// [`MigrationRowView::index`].
    pub row: u32,
    /// The choice.
    pub choice: MigrationChoiceView,
}

/// One passkey of a login (api §22 `PasskeyList`): metadata only, no key material.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyView {
    /// The credential id, base64url (what [`Request::PasskeyRename`](super::Request::PasskeyRename)
    /// and [`Request::PasskeyDelete`](super::Request::PasskeyDelete) name).
    pub credential_id_b64: String,
    /// The site (relying party id).
    pub rp_id: String,
    /// The relying party's user name.
    pub user_name: String,
    /// The relying party's display name.
    #[serde(default)]
    pub user_display_name: Option<String>,
    /// The owner's own name for it (data-model §21.1).
    #[serde(default)]
    pub label: Option<String>,
    /// Created, ms.
    pub created_at: u64,
    /// Last used (UTC day, ms; data-model §21.2).
    #[serde(default)]
    pub last_used_at: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round<T: Serialize + for<'de> Deserialize<'de>>(v: &T) -> T {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(v, &mut buf).unwrap();
        ciborium::de::from_reader(buf.as_slice()).unwrap()
    }

    #[test]
    fn views_round_trip_and_unknown_values_fall_back() {
        let p = MigrationPlanView {
            plan_id: 7,
            vault: "v".into(),
            rows: vec![MigrationRowView {
                index: 0,
                payload: 1,
                entry: 2,
                issuer: Some("Example".into()),
                account: Some("alice@example.com".into()),
                kind: OtpKindView::Hotp,
                target: MigrationTargetView {
                    action: "conflict".into(),
                    item: Some("i".into()),
                    item_title: Some("Example".into()),
                    new_title: Some("Example".into()),
                    choice: MigrationChoiceView::NewLogin,
                },
            }],
            missing_parts: vec![MigrationMissingView {
                batch_id: -3,
                batch_size: 2,
                missing: vec![1],
            }],
            ..Default::default()
        };
        assert_eq!(round(&p), p);
        let k = PasskeyView {
            credential_id_b64: "AQ".into(),
            rp_id: "pk.test".into(),
            user_name: "alex".into(),
            created_at: 5,
            ..Default::default()
        };
        assert_eq!(round(&k), k);
        let e = OtpListEntryView {
            item: "i".into(),
            code: Some(SecretField::from_str_copy("123456")),
            ..Default::default()
        };
        let back = round(&e);
        assert_eq!(back.code.unwrap().expose_str(), Some("123456"));
        // A newer peer's enum value.
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&"Steam", &mut buf).unwrap();
        let k: OtpKindView = ciborium::de::from_reader(buf.as_slice()).unwrap();
        assert_eq!(k, OtpKindView::Unknown);
        let c: MigrationChoiceView = ciborium::de::from_reader(buf.as_slice()).unwrap();
        assert_eq!(c, MigrationChoiceView::Unknown);
    }
}
