//! Plain records and enums shared by the flows. Ids cross as base64url strings (as on the wire);
//! byte fields (`credential_id`, `recovery_id`) as bytes. None of these carries a secret.

use pvault_core::client::{
    AccountEvent, Ceremony as CoreCeremony, CeremonyAnswer as CoreAnswer, CeremonyStatus,
    DeviceInfo as CoreDevice, Meta, RecoveryBanner, RegisteredKey, SecurityKey,
};
use pvault_core::device::StepUpPurpose as CorePurpose;
use pvault_core::manifest::ChainEvent;
use pvault_native::ipc;

use crate::error::{PvaultError, Result};

// --- server ---------------------------------------------------------------------------------------

/// `GET /v1/meta` (api.md §7.3).
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct ServerMeta {
    /// The server's version.
    pub server_version: String,
    /// The RP ID (`vault.example.com`).
    pub rp_id: String,
    /// Sign-up still possible.
    pub signup_open: bool,
    /// The server was restored from a backup and waits for an acknowledgement (api.md §5.2a).
    pub restore_pending: bool,
    /// Server time (ms): the app can warn about a wrong device clock.
    pub server_time_ms: i64,
    /// `min_client` as JSON (the oldest app versions the server accepts).
    pub min_client_json: String,
}

impl From<Meta> for ServerMeta {
    fn from(m: Meta) -> Self {
        Self {
            server_version: m.server_version,
            rp_id: m.rp_id,
            signup_open: m.signup_open,
            restore_pending: m.restore_pending.is_some_and(|v| !v.is_null()),
            server_time_ms: m.server_time,
            min_client_json: m.min_client.to_string(),
        }
    }
}

// --- ceremonies (api.md §4.5) -----------------------------------------------------------------------

/// A WebAuthn ceremony to run: iOS passes `options_json` (the WebAuthn options in their JSON form)
/// to `ASAuthorizationSecurityKeyPublicKeyCredentialProvider`; Android opens `handoff_url` in an
/// Auth Tab / Custom Tab. Pass it back unchanged.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Ceremony {
    /// Id (single use, 5 min).
    pub ceremony_id: String,
    /// `signup_register`, `enrol`, `key_add`, `stepup`, `login`.
    pub kind: String,
    /// The step-up purpose, for `stepup`.
    pub purpose: Option<String>,
    /// `publicKey` creation or request options, JSON (base64url binary fields).
    pub options_json: String,
    /// When it expires (ms).
    pub expires_at_ms: i64,
    /// The `/ceremony#id=…` page for the handoff (Android).
    pub handoff_url: Option<String>,
}

impl From<&CoreCeremony> for Ceremony {
    fn from(c: &CoreCeremony) -> Self {
        Self {
            ceremony_id: c.ceremony_id.clone(),
            kind: c.kind.clone(),
            purpose: c.purpose.clone(),
            options_json: c.options.to_string(),
            expires_at_ms: c.expires_at,
            handoff_url: c.handoff_url.clone(),
        }
    }
}

impl Ceremony {
    pub(crate) fn core(&self) -> Result<CoreCeremony> {
        Ok(CoreCeremony {
            ceremony_id: self.ceremony_id.clone(),
            kind: self.kind.clone(),
            purpose: self.purpose.clone(),
            options: serde_json::from_str(&self.options_json)
                .map_err(|_| PvaultError::bad("options_json is not JSON"))?,
            expires_at: self.expires_at_ms,
            handoff_url: self.handoff_url.clone(),
        })
    }
}

/// A WebAuthn credential in its `toJSON()` form (`PublicKeyCredential` as JSON).
pub(crate) fn credential(json: &str) -> Result<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(json)
        .map_err(|_| PvaultError::ceremony("bad_credential_json", "the credential is not JSON"))?;
    if !v.is_object() {
        return Err(PvaultError::ceremony(
            "bad_credential_json",
            "the credential is not a JSON object",
        ));
    }
    Ok(v)
}

/// A security key the server registered (api.md §4.5 "Who answered a registration"): show `model`
/// and `credential_fingerprint`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RegisteredKeyInfo {
    /// Credential id.
    pub credential_id: Vec<u8>,
    /// `"1a2b 3c4d 5e6f 7a8b"` (first 8 bytes of SHA-256 of the id).
    pub credential_fingerprint: String,
    /// AAGUID.
    pub aaguid: String,
    /// Model name from the allowlist (`YubiKey 5 Series with NFC`).
    pub model: String,
}

impl From<RegisteredKey> for RegisteredKeyInfo {
    fn from(k: RegisteredKey) -> Self {
        Self {
            credential_id: k.credential_id,
            credential_fingerprint: k.credential_fingerprint,
            aaguid: k.aaguid,
            model: k.model,
        }
    }
}

/// The answer to a posted ceremony.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CeremonyResult {
    /// Satisfied.
    pub satisfied: bool,
    /// For a registration: the key that answered.
    pub registered: Option<RegisteredKeyInfo>,
}

impl From<CoreAnswer> for CeremonyResult {
    fn from(a: CoreAnswer) -> Self {
        Self {
            satisfied: a.satisfied,
            registered: a.registered.map(Into::into),
        }
    }
}

/// `GET /v1/ceremonies/{id}`: what the server shows for a ceremony. On Android, after the handoff
/// page answered, show `registered.model` and `registered.credential_fingerprint` (registrations)
/// or `fingerprint` (enrolment: this device's key) and let the user confirm they match the page.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CeremonyStatusInfo {
    /// Kind.
    pub kind: String,
    /// Satisfied.
    pub satisfied: bool,
    /// The device being enrolled (`enrol`).
    pub device_name: Option<String>,
    /// Its key fingerprint (`enrol`).
    pub fingerprint: Option<String>,
    /// The key that answered a satisfied registration.
    pub registered: Option<RegisteredKeyInfo>,
}

impl From<CeremonyStatus> for CeremonyStatusInfo {
    fn from(s: CeremonyStatus) -> Self {
        Self {
            kind: s.kind,
            satisfied: s.satisfied,
            device_name: s.device_name,
            fingerprint: s.fingerprint,
            registered: s.registered.map(Into::into),
        }
    }
}

/// Step-up purposes (api.md §4.9). The operation that needs one says which.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum StepUpPurpose {
    /// Add a security key.
    KeyAdd,
    /// Remove a security key (target: its credential id; answered by **another** key).
    KeyRemove,
    /// Regenerate the recovery kit.
    KitRegen,
    /// Rotate the user keys.
    RotateKeys,
    /// Revoke another device (target: its device id bytes).
    Revoke,
    /// Cancel a recovery (target: the recovery id).
    RecoverCancel,
    /// Change the account policy.
    Policy,
    /// Change the master password.
    MpChange,
    /// Acknowledge a server restore.
    Restore,
    /// Re-anchor.
    Reanchor,
    /// Export.
    Export,
    /// Register or replace this device's approval key on a keyed account (target: its own device
    /// id bytes; crypto §26.5, api row 66).
    ApprovalKey,
}

impl StepUpPurpose {
    pub(crate) fn core(self) -> CorePurpose {
        match self {
            Self::KeyAdd => CorePurpose::KeyAdd,
            Self::KeyRemove => CorePurpose::KeyRemove,
            Self::KitRegen => CorePurpose::KitRegen,
            Self::RotateKeys => CorePurpose::RotateKeys,
            Self::Revoke => CorePurpose::Revoke,
            Self::RecoverCancel => CorePurpose::RecoverCancel,
            Self::Policy => CorePurpose::Policy,
            Self::MpChange => CorePurpose::MpChange,
            Self::Restore => CorePurpose::Restore,
            Self::Reanchor => CorePurpose::Reanchor,
            Self::Export => CorePurpose::Export,
            Self::ApprovalKey => CorePurpose::ApprovalKey,
        }
    }
}

// --- account --------------------------------------------------------------------------------------

/// A device of the account (`GET /v1/devices`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceInfo {
    /// Id (base64url).
    pub device_id: String,
    /// Name.
    pub name: String,
    /// Platform.
    pub platform: String,
    /// Enrolled (ms).
    pub enrolled_at_ms: i64,
    /// Last seen (ms).
    pub last_seen_at_ms: Option<i64>,
    /// Tailscale node it was last seen from.
    pub last_seen_node: Option<String>,
    /// Last `MP` login (ms).
    pub last_mp_login_at_ms: Option<i64>,
    /// Quick unlock possible.
    pub quick_unlock: bool,
    /// Revoked (ms).
    pub revoked_at_ms: Option<i64>,
    /// Why.
    pub revoke_reason: Option<String>,
    /// This device.
    pub current: bool,
    /// Its keys passed platform attestation (crypto §26.11). An Android phone without it attests
    /// with [`VaultClient::attest_device_rotating`](crate::client::VaultClient) (D92 Q-A).
    pub attested: bool,
    /// The server holds an approval key for the device (crypto §26.5): sent only with the replies
    /// that carry the device's keyless facts (rows 66 and 69); `None` in the device list and from
    /// an older server, so `None` means "not known", not "no key".
    pub approval_key: Option<bool>,
    /// SHA-256 of the approval key the server holds for the device, sent with `approval_key`
    /// (D99); compare with the local key's before trusting it as the registered one.
    pub approval_pk_sha256: Option<Vec<u8>>,
}

impl From<CoreDevice> for DeviceInfo {
    fn from(d: CoreDevice) -> Self {
        Self {
            device_id: d.device_id.to_b64url(),
            name: d.name,
            platform: d.platform,
            enrolled_at_ms: d.enrolled_at,
            last_seen_at_ms: d.last_seen_at,
            last_seen_node: d.last_seen_node,
            last_mp_login_at_ms: d.last_mp_login_at,
            quick_unlock: d.quick_unlock,
            revoked_at_ms: d.revoked_at,
            revoke_reason: d.revoke_reason,
            current: d.current,
            attested: d.attested.unwrap_or(false),
            approval_key: d.approval_key,
            approval_pk_sha256: d.approval_pk_sha256,
        }
    }
}

/// A security key of the account (`GET /v1/security-keys`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityKeyInfo {
    /// Credential id.
    pub credential_id: Vec<u8>,
    /// `"1a2b 3c4d 5e6f 7a8b"`.
    pub credential_fingerprint: String,
    /// Nickname.
    pub nickname: String,
    /// AAGUID.
    pub aaguid: String,
    /// Model.
    pub model: String,
    /// Added (ms).
    pub created_at_ms: i64,
    /// Last used (ms).
    pub last_used_at_ms: Option<i64>,
    /// FIDO certification level of the model (`L1` … `L3plus`, api.md §20.4).
    pub cert_level: Option<String>,
    /// The MDS BLOB number it was checked against.
    pub mds_no: Option<u64>,
    /// A later compromise / `REVOKED` status of the model: show a banner (api.md §20.3).
    pub flag: Option<String>,
}

impl From<SecurityKey> for SecurityKeyInfo {
    fn from(k: SecurityKey) -> Self {
        Self {
            credential_id: k.credential_id,
            credential_fingerprint: k.credential_fingerprint,
            nickname: k.nickname,
            aaguid: k.aaguid,
            model: k.model,
            created_at_ms: k.created_at,
            last_used_at_ms: k.last_used_at,
            cert_level: k.cert_level,
            mds_no: k.mds_no,
            flag: k.flag,
        }
    }
}

/// A pending or claimed recovery of the account: show a banner with **Cancel recovery**
/// (api.md §4.12).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RecoveryBannerInfo {
    /// Recovery id (the `recover_cancel` step-up target).
    pub recovery_id: Vec<u8>,
    /// `pending`, `claimed`, …
    pub state: String,
    /// Started (ms).
    pub started_at_ms: i64,
    /// Earliest claim (ms).
    pub not_before_ms: i64,
    /// Latest claim (ms).
    pub claim_until_ms: i64,
    /// Node it was started from.
    pub node_name: Option<String>,
    /// Device name it was started with.
    pub device_name: Option<String>,
    /// Its platform.
    pub platform: Option<String>,
}

impl From<&RecoveryBanner> for RecoveryBannerInfo {
    fn from(b: &RecoveryBanner) -> Self {
        Self {
            recovery_id: b.recovery_id.to_vec(),
            state: b.state.clone(),
            started_at_ms: b.started_at,
            not_before_ms: b.not_before,
            claim_until_ms: b.claim_until,
            node_name: b.node_name.clone(),
            device_name: b.device_name.clone(),
            platform: b.platform.clone(),
        }
    }
}

/// An account event (device enrolled, key added, recovery started, …).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountEventInfo {
    /// Id.
    pub id: u64,
    /// When (ms).
    pub ts_ms: i64,
    /// Kind.
    pub kind: String,
    /// Details, JSON (no secrets).
    pub detail_json: String,
}

impl From<&AccountEvent> for AccountEventInfo {
    fn from(e: &AccountEvent) -> Self {
        Self {
            id: e.id,
            ts_ms: e.ts,
            kind: e.kind.clone(),
            detail_json: e.detail.to_string(),
        }
    }
}

/// A chain event a sync reports (crypto §5): key transitions, restores, re-anchors and, above all,
/// **fork-suspect warnings** (`vault_fork_suspect`), which the UI must show.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChainEventInfo {
    /// `key_transition`, `restore`, `vault_reanchored`, `vault_fork_suspect`.
    pub kind: String,
    /// The vault (re-anchor / fork suspect).
    pub vault_id: Option<String>,
    /// The seq it happened at (key transition, restore: the restored head; re-anchor: the new seq).
    pub seq: u64,
    /// Re-anchor / fork suspect: the seq it moved from.
    pub from_seq: Option<u64>,
    /// Key transition: the new user-key epoch.
    pub new_epoch: Option<u32>,
    /// Restore: whether the restored state is behind what this device saw.
    pub regressed: bool,
}

impl From<&ChainEvent> for ChainEventInfo {
    fn from(e: &ChainEvent) -> Self {
        let base = |kind: &str, seq| Self {
            kind: kind.to_owned(),
            vault_id: None,
            seq,
            from_seq: None,
            new_epoch: None,
            regressed: false,
        };
        match e {
            ChainEvent::KeyTransition { seq, new_epoch } => Self {
                new_epoch: Some(*new_epoch),
                ..base("key_transition", *seq)
            },
            ChainEvent::Restore(r) => Self {
                regressed: r.regressed,
                ..base("restore", r.seq)
            },
            ChainEvent::VaultReanchored(r) | ChainEvent::VaultForkSuspect(r) => Self {
                vault_id: Some(r.vault_id.to_b64url()),
                from_seq: Some(r.from_seq),
                ..base(
                    if matches!(e, ChainEvent::VaultForkSuspect(_)) {
                        "vault_fork_suspect"
                    } else {
                        "vault_reanchored"
                    },
                    r.to_seq,
                )
            },
        }
    }
}

// --- items ----------------------------------------------------------------------------------------

/// A vault.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultInfo {
    /// Id (base64url).
    pub vault_id: String,
    /// Name (from its `vault_settings` item).
    pub name: String,
    /// Role (`owner`, `write`, `read`).
    pub role: String,
    /// Items not in the trash.
    pub item_count: u32,
}

/// Which items [`crate::VaultClient::items`] lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct ItemFilter {
    /// Only this vault.
    #[uniffi(default = None)]
    pub vault_id: Option<String>,
    /// Search text (title, subtitle, URLs, tags; case-insensitive).
    #[uniffi(default = None)]
    pub query: Option<String>,
    /// Include trashed items.
    #[uniffi(default = false)]
    pub include_trashed: bool,
}

impl From<ItemFilter> for ipc::ItemFilter {
    fn from(f: ItemFilter) -> Self {
        Self {
            vault: f.vault_id,
            query: f.query,
            include_trashed: f.include_trashed,
        }
    }
}

/// A login URL entry with its match rule (url-matching §3).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UrlRule {
    /// The URL as typed (`regex`: the pattern; Android: the package name).
    pub value: String,
    /// `host` (default, D7), `host+port`, `domain`, `prefix`, `regex`, `never`, or `android_app`.
    pub mode: String,
    /// `android_app` only: pinned signing-certificate SHA-256 digests, hex.
    pub cert_sha256: Vec<String>,
}

impl From<ipc::UrlEntryView> for UrlRule {
    fn from(u: ipc::UrlEntryView) -> Self {
        Self {
            value: u.value,
            mode: u.mode,
            cert_sha256: u.cert_sha256,
        }
    }
}

impl From<UrlRule> for ipc::UrlEntryView {
    fn from(u: UrlRule) -> Self {
        Self {
            value: u.value,
            mode: u.mode,
            cert_sha256: u.cert_sha256,
        }
    }
}

/// An item in a list: no secrets, everything a list row, search or the AutoFill picker shows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemSummary {
    /// Id (base64url).
    pub item_id: String,
    /// Vault id.
    pub vault_id: String,
    /// `login`, `secure_note`, `card`, `identity`, `ssh_key`, `keyring_secret`, `unknown`.
    pub kind: String,
    /// Title.
    pub title: String,
    /// Username / `brand •••• last4` / display name / key fingerprint.
    pub subtitle: Option<String>,
    /// A login's web URLs.
    pub urls: Vec<String>,
    /// URL entries with their rules (logins).
    pub url_rules: Vec<UrlRule>,
    /// Favourite.
    pub favorite: bool,
    /// In the trash.
    pub trashed: bool,
    /// Archived.
    pub archived: bool,
    /// Revision (pass to [`crate::VaultClient::update_item`]).
    pub revision: u64,
    /// D24: reveal and fill need biometrics or the master password again.
    pub sensitive: bool,
    /// Tags.
    pub tags: Vec<String>,
    /// Flagged for rotation.
    pub needs_rotation: bool,
    /// A conflict copy of this item (show it in "Conflicts").
    pub conflict_of: Option<String>,
    /// `totp` / `hotp` when the login has a one-time code.
    pub otp_kind: Option<String>,
    /// Last change (ms).
    pub updated_ms: i64,
    /// Attachments.
    pub attachment_count: u32,
    /// A login's icon key (data-model §17; hex SHA-256 of the stored icon), or `None`. Fetch the
    /// pixels once per key with [`crate::VaultClient::item_icon`] and keep them in memory only.
    /// Lists and the item header only, never on a security surface; the title and host stay next to
    /// it.
    pub icon_key: Option<String>,
}

impl From<ipc::ItemSummary> for ItemSummary {
    fn from(s: ipc::ItemSummary) -> Self {
        Self {
            item_id: s.id,
            vault_id: s.vault,
            kind: s.kind,
            title: s.title,
            subtitle: s.subtitle,
            urls: s.urls,
            url_rules: s.url_entries.into_iter().map(Into::into).collect(),
            favorite: s.favorite,
            trashed: s.trashed,
            archived: s.archived,
            revision: s.revision,
            sensitive: s.sensitive,
            tags: s.tags,
            needs_rotation: s.needs_rotation,
            conflict_of: s.conflict_of,
            otp_kind: s.otp_kind,
            updated_ms: s.updated_ms,
            attachment_count: s.attachment_count,
            // The IPC shape has no icon; [`crate::client_items`] fills it from the overview.
            icon_key: None,
        }
    }
}

/// A field of an item. Concealed fields have no value here: reveal them one at a time with
/// [`crate::VaultClient::reveal_field`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemField {
    /// Field id (stable across platforms: `username`, `password`, `otp`, `number`, `cf:<id>`, …).
    pub field_id: String,
    /// Label.
    pub label: String,
    /// Display kind (`text`, `hidden`, `otp`, `email`, `phone`, `attribute`, …).
    pub kind: String,
    /// Concealed (no value here).
    pub concealed: bool,
    /// The value of a field that isn't concealed.
    pub value: Option<String>,
}

impl From<ipc::FieldView> for ItemField {
    fn from(f: ipc::FieldView) -> Self {
        Self {
            field_id: f.id,
            label: f.label,
            kind: f.kind,
            concealed: f.concealed,
            value: f.value,
        }
    }
}

/// An attachment (no key).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttachmentInfo {
    /// Id.
    pub attachment_id: String,
    /// File name.
    pub name: String,
    /// Size (bytes).
    pub size: u64,
    /// MIME type.
    pub mime: Option<String>,
    /// Added (ms).
    pub added_ms: i64,
}

impl From<ipc::AttachmentView> for AttachmentInfo {
    fn from(a: ipc::AttachmentView) -> Self {
        Self {
            attachment_id: a.id,
            name: a.name,
            size: a.size,
            mime: a.mime,
            added_ms: a.added_ms,
        }
    }
}

/// One item opened: the summary, its fields (concealed values left out) and attachments.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemDetail {
    /// Summary.
    pub summary: ItemSummary,
    /// Fields.
    pub fields: Vec<ItemField>,
    /// Attachments.
    pub attachments: Vec<AttachmentInfo>,
}

/// One entry of a login's password history (no password; reveal `history:<index>`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasswordHistoryEntry {
    /// 0 = newest. Reveal with the field id `history:<index>`.
    pub index: u32,
    /// Replaced (ms).
    pub retired_ms: i64,
    /// `edited`, `rotated`, `imported_conflict`, `sync_conflict`, …
    pub reason: String,
    /// `manual`, `agent`, `import`.
    pub via: Option<String>,
}

impl From<ipc::HistoryEntryView> for PasswordHistoryEntry {
    fn from(h: ipc::HistoryEntryView) -> Self {
        Self {
            index: h.index,
            retired_ms: h.retired_ms,
            reason: h.reason,
            via: h.via,
        }
    }
}

/// A field of an [`ItemDraft`]. Values are secrets: the library moves them into zeroizing memory
/// at once.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FieldDraft {
    /// Existing field id (edit) or `None` (new; then `kind` names a built-in field of the item's
    /// type, or anything else makes a custom field).
    pub field_id: Option<String>,
    /// Label.
    pub label: String,
    /// Field kind (the built-in name: `username`, `password`, `otp` (set from an `otpauth://` URI;
    /// never revealed, codes only, D112), `number`, …; a custom field: `text`, `hidden`,
    /// `custom_<kind>`).
    pub kind: String,
    /// Value (ignored with `keep`).
    pub value: String,
    /// Edit only: keep the stored value of `field_id` (so editing never needs a reveal).
    pub keep: bool,
}

/// A new or edited item. The draft lists the whole item: a field left out is deleted, a field with
/// `keep` keeps its stored value. The rules are the Linux desktop's (`ipc::ItemDraft`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemDraft {
    /// Item type: `login`, `secure_note`, `card`, `identity`, `ssh_key`, `keyring_secret`.
    pub kind: String,
    /// Title.
    pub title: String,
    /// Fields.
    pub fields: Vec<FieldDraft>,
    /// URL entries with rules (logins). A new URL takes `host` (D7) when `mode` is empty.
    pub url_rules: Vec<UrlRule>,
    /// Notes (ignored with `keep_notes`).
    pub notes: Option<String>,
    /// Edit only: keep the stored notes.
    pub keep_notes: bool,
    /// Favourite.
    pub favorite: bool,
    /// Tags (`None` = keep / none).
    pub tags: Option<Vec<String>>,
    /// D24 sensitive flag (`None` = keep / off).
    pub sensitive: Option<bool>,
}

impl From<ItemDraft> for ipc::ItemDraft {
    fn from(d: ItemDraft) -> Self {
        Self {
            kind: d.kind,
            title: d.title,
            fields: d
                .fields
                .into_iter()
                .map(|f| ipc::FieldDraft {
                    id: f.field_id,
                    label: f.label,
                    kind: f.kind,
                    value: secret_field(f.value),
                    keep: f.keep,
                })
                .collect(),
            urls: Vec::new(),
            notes: d.notes.map(secret_field),
            favorite: d.favorite,
            keep_notes: d.keep_notes,
            url_entries: Some(d.url_rules.into_iter().map(Into::into).collect()),
            tags: d.tags,
            sensitive: d.sensitive,
            // Kept as stored: the mobile editor doesn't edit D49 allowances (D65 field).
            allowed_frame_origins: None,
        }
    }
}

/// A value from the app into a zeroizing field; the `String` UniFFI made is wiped.
pub(crate) fn secret_field(s: String) -> ipc::SecretField {
    let s = zeroize::Zeroizing::new(s);
    ipc::SecretField::from_str_copy(&s)
}

/// A secret from the app as the core's zeroizing string.
pub(crate) fn secret_string(s: String) -> pvault_core::secret::SecretString {
    pvault_core::secret::SecretString::from_string(s)
}

/// Parses a base64url id.
pub(crate) fn parse_id<T>(
    s: &str,
    what: &str,
    f: impl FnOnce(&str) -> core::result::Result<T, pvault_core::encoding::EncodingError>,
) -> Result<T> {
    f(s).map_err(|_| PvaultError::invalid("bad_id", format!("{what} is not a valid id")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceremony_round_trip() {
        let c = CoreCeremony {
            ceremony_id: "abc".into(),
            kind: "stepup".into(),
            purpose: Some("mp_change".into()),
            options: serde_json::json!({ "challenge": "AAAA" }),
            expires_at: 5,
            handoff_url: None,
        };
        let f = Ceremony::from(&c);
        let back = f.core().unwrap();
        assert_eq!(back.options, c.options);
        assert_eq!(back.ceremony_id, "abc");
        assert!(credential("[1]").is_err());
        assert!(credential("{").is_err());
    }
}
