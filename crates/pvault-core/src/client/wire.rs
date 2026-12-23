//! Typed wire objects (api.md §1.3, §2, §3–§7). Requests are built from these and serialised with
//! `serde_json`; responses are parsed into them. Unknown response fields are ignored (forward
//! compatibility); request structs carry exactly the fields the server accepts (it parses with
//! `deny_unknown_fields`).
//!
//! Binary values are base64url without padding. Secret request fields (`auth_key`,
//! `recovery_auth_key`) are written through a zeroizing buffer.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::error::{Error, Result};
use crate::encoding::{AccountId, AttachmentId, DeviceId, ItemId, VaultId, encode_b64url};

// --- base64url helpers ------------------------------------------------------------------------------

/// `Vec<u8>` ↔ base64url string.
pub(crate) mod b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::encoding::{decode_b64url, encode_b64url};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_b64url(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        decode_b64url(&s).map_err(|_| serde::de::Error::custom("bad base64url"))
    }
}

/// `[u8; N]` ↔ base64url string.
pub(crate) mod b64_arr {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::encoding::{decode_b64url_array, encode_b64url};

    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_b64url(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        decode_b64url_array::<N>(&s).map_err(|_| serde::de::Error::custom("bad base64url length"))
    }
}

/// `Option<Vec<u8>>` ↔ base64url string or absent/null.
pub(crate) mod b64_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::encoding::{decode_b64url, encode_b64url};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_str(&encode_b64url(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| decode_b64url(&s).map_err(|_| serde::de::Error::custom("bad base64url")))
            .transpose()
    }
}

/// Array of base64url strings ↔ `Vec<Vec<u8>>`.
pub(crate) mod b64_list {
    use serde::de::{Error as _, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    use crate::encoding::{decode_b64url, encode_b64url};

    pub fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|b| encode_b64url(b)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        d.deserialize_seq(List)
    }

    /// Far above any manifest chain. Many empty entries would take 24 bytes of memory for each byte
    /// of input.
    const MAX: usize = 1 << 20;

    struct List;

    impl<'de> Visitor<'de> for List {
        type Value = Vec<Vec<u8>>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("an array of base64url strings")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(s) = seq.next_element::<String>()? {
                if out.len() == MAX {
                    return Err(A::Error::custom("too many entries"));
                }
                out.push(decode_b64url(&s).map_err(|_| A::Error::custom("bad base64url"))?);
            }
            Ok(out)
        }
    }
}

/// A secret byte string written as base64url through a buffer that is wiped afterwards.
pub(crate) struct SecretB64<'a>(pub &'a [u8]);

impl Serialize for SecretB64<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        let text = zeroize::Zeroizing::new(encode_b64url(self.0));
        s.serialize_str(&text)
    }
}

/// Serialises a request body. The buffer is pre-sized, so a body with secrets isn't reallocated
/// (and copied) while it grows; the transport wipes it on drop.
pub(crate) fn to_body<B: Serialize>(body: &B) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(16 * 1024);
    serde_json::to_writer(&mut out, body).map_err(|_| Error::Protocol("request serialisation"))?;
    Ok(out)
}

/// Parses a JSON response body.
pub(crate) fn parse<R: DeserializeOwned>(body: &[u8], what: &'static str) -> Result<R> {
    serde_json::from_slice(body).map_err(|_| Error::Protocol(what))
}

// --- common objects (api.md §2) -------------------------------------------------------------------

/// Session kinds (api.md §4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// `MP` login, enrolment, sign-up, recovery finish.
    Mp,
    /// Quick unlock (§4.6).
    Unlock,
    /// Web viewer (cookie).
    Web,
    /// Recovery claim (§4.12).
    Recovery,
}

/// Account state (api.md §4.7, §4.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountState {
    /// Normal.
    Active,
    /// After a recovery, until two security keys are registered.
    NeedsSecurityKeys,
}

/// A secret string field of a response (the session token), wiped on drop. serde_json hands a
/// string without escapes over as a borrowed `&str`, so the only copy is this exact-size `String`;
/// a string with escapes passes through serde_json's scratch buffer first, which we don't own.
pub(crate) struct WireSecret(zeroize::Zeroizing<String>);

impl core::ops::Deref for WireSecret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for WireSecret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        String::deserialize(d).map(|s| Self(zeroize::Zeroizing::new(s)))
    }
}

/// The `session` object (api.md §2).
#[derive(Deserialize)]
pub(crate) struct SessionWire {
    pub session_id: String,
    #[serde(default)]
    pub token: Option<WireSecret>,
    pub kind: SessionKind,
    pub token_expires_at: i64,
    pub absolute_expires_at: i64,
    #[serde(with = "b64_arr")]
    pub next_challenge: [u8; 32],
    pub account_state: AccountState,
}

/// `{ "session": … }` plus whatever else the endpoint returns.
#[derive(Deserialize)]
pub(crate) struct WithSession {
    pub session: SessionWire,
}

/// The `device` object sent at sign-up, enrolment and recovery (api.md §2).
#[derive(Debug, Clone, Serialize)]
pub struct DeviceWire {
    /// Client-generated id.
    pub device_id: DeviceId,
    /// User-visible name (1–64 characters).
    pub name: String,
    /// `devices.platform`.
    pub platform: String,
    /// crypto §8.1: 1 = Ed25519, 2 = P-256.
    pub sign_alg: u8,
    /// `DeviceSignKP` public key.
    #[serde(with = "b64")]
    pub sign_pk: Vec<u8>,
}

/// A WebAuthn ceremony (api.md §2): the options go to the CTAP layer or `navigator.credentials`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Ceremony {
    /// Id (base64url, 16 B). Not a bearer credential (§4.5), but kept out of logs.
    pub ceremony_id: String,
    /// `signup_register`, `enrol`, `login`, `stepup`, `key_add`.
    pub kind: String,
    /// Step-up purpose, if any.
    #[serde(default)]
    pub purpose: Option<String>,
    /// `PublicKeyCredential{Creation,Request}Options` JSON (WebAuthn L3 `toJSON` form).
    pub options: Value,
    /// Expiry (ms).
    pub expires_at: i64,
    /// The handoff page (Android, iOS fallback).
    #[serde(default)]
    pub handoff_url: Option<String>,
}

/// The key that answered a registration (api.md §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RegisteredKey {
    /// Credential id.
    #[serde(with = "b64")]
    pub credential_id: Vec<u8>,
    /// First 8 bytes of `SHA-256(credential_id)`, `"1a2b 3c4d 5e6f 7a8b"`.
    pub credential_fingerprint: String,
    /// AAGUID (hyphenated).
    pub aaguid: String,
    /// Model name from the allowlist.
    pub model: String,
}

/// `POST /v1/ceremonies/{id}` response.
#[derive(Debug, Clone, Deserialize)]
pub struct CeremonyAnswer {
    /// Always `true` on success.
    pub satisfied: bool,
    /// Registrations: the key that answered.
    #[serde(default)]
    pub registered: Option<RegisteredKey>,
    /// Sign-up: keys registered so far.
    #[serde(default)]
    pub registered_count: Option<u64>,
    /// Sign-up: the next registration ceremony (`None` once the sign-up expired).
    #[serde(default)]
    pub next: Option<Ceremony>,
}

/// `GET /v1/ceremonies/{id}` response.
#[derive(Debug, Clone, Deserialize)]
pub struct CeremonyStatus {
    /// Kind.
    pub kind: String,
    /// The enrolling device's name, if any.
    #[serde(default)]
    pub device_name: Option<String>,
    /// Its fingerprint (`"1a2b 3c4d 5e6f 7a8b"`).
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// Satisfied yet.
    pub satisfied: bool,
    /// A satisfied registration: the key that answered.
    #[serde(default)]
    pub registered: Option<RegisteredKey>,
    /// A satisfied `key_add` registration as the key answered, given only to the session that
    /// started the ceremony (D92 Q-B): the bound key add's chain of trust is checked from it when
    /// the registration ran elsewhere (the Android handoff page; crypto §8.2).
    #[serde(default)]
    pub registration: Option<RegistrationData>,
}

/// A WebAuthn registration's public data (`GET /v1/ceremonies/{id}` `registration`).
#[derive(Debug, Clone, Deserialize)]
pub struct RegistrationData {
    /// `clientDataJSON`.
    #[serde(with = "b64")]
    pub client_data_json: Vec<u8>,
    /// `attestationObject`.
    #[serde(with = "b64")]
    pub attestation_object: Vec<u8>,
}

// --- meta, prelogin, challenge ------------------------------------------------------------------

/// `GET /v1/meta` (api.md §7.3).
#[derive(Debug, Clone, Deserialize)]
pub struct Meta {
    /// Server version.
    pub server_version: String,
    /// RP ID.
    pub rp_id: String,
    /// Sign-up possible.
    pub signup_open: bool,
    /// Set while a restore from backup is unacknowledged (§5.2a): `{restored_at, backup_ts}`.
    #[serde(default)]
    pub restore_pending: Option<Value>,
    /// Server time (ms).
    pub server_time: i64,
    /// `min_client` per platform.
    #[serde(default)]
    pub min_client: Value,
    /// The server's paste file limit, plaintext bytes (api.md §18.4); `None` from a server without
    /// pastes.
    #[serde(default)]
    pub paste_max_file_bytes: Option<u64>,
    /// The install policy's paste lifetime cap in seconds (api.md §18.4, install-policy option 30,
    /// D90): `None` = `never` (or a server before D90), when "never" is offered; otherwise "never"
    /// and longer choices aren't (the server refuses them).
    #[serde(default)]
    pub paste_max_lifetime_s: Option<u64>,
    /// The install policy's server values (install-policy.md §4); `None` from a server before IP-2.
    /// Unsigned: [`crate::policy::effective`] uses them only where they are stricter.
    #[serde(default)]
    pub policy: Option<crate::policy::ServerPolicy>,
    /// The FIDO metadata status (api.md §20.4).
    #[serde(default)]
    pub mds: Option<crate::policy::MdsStatus>,
}

#[derive(Deserialize)]
pub(crate) struct PreloginWire {
    pub account_id: AccountId,
    #[serde(with = "b64")]
    pub kdf_params: Vec<u8>,
}

#[derive(Deserialize)]
pub(crate) struct ChallengeWire {
    #[serde(with = "b64_arr")]
    pub challenge: [u8; 32],
    #[serde(default)]
    pub ceremony: Option<Ceremony>,
}

// --- sync (api.md §5.2) -------------------------------------------------------------------------

/// A pending or claimed recovery as `/v1/sync` shows it (api.md §4.12): every client shows a banner
/// with **Cancel recovery**.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RecoveryBanner {
    /// The recovery id (the cancel target).
    #[serde(with = "b64_arr")]
    pub recovery_id: [u8; 16],
    /// `pending` or `claimed`.
    pub state: String,
    /// Start (ms).
    pub started_at: i64,
    /// Earliest claim (ms).
    pub not_before: i64,
    /// Latest claim (ms).
    pub claim_until: i64,
    /// The starting node.
    #[serde(default)]
    pub node_name: Option<String>,
    /// The recovering device's name.
    #[serde(default)]
    pub device_name: Option<String>,
    /// Its platform.
    #[serde(default)]
    pub platform: Option<String>,
}

/// One account event (api.md §5.2 `events`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct AccountEvent {
    /// Event id (the `events_after` cursor).
    pub id: u64,
    /// Time (ms).
    pub ts: i64,
    /// Kind (`device_enrolled`, `recovery_started`, `reanchor`, …).
    pub kind: String,
    /// Kind-specific details.
    #[serde(default)]
    pub detail: Value,
}

#[derive(Deserialize)]
pub(crate) struct SyncAccountWire {
    pub account_id: AccountId,
    pub state: AccountState,
    pub user_key_epoch: u32,
    #[serde(with = "b64")]
    pub bundle_kek: Vec<u8>,
    #[serde(with = "b64")]
    pub bundle_recovery: Vec<u8>,
    pub mp_max_age_s: i64,
    #[serde(with = "b64")]
    pub head: Vec<u8>,
    #[serde(with = "b64_list")]
    pub chain: Vec<Vec<u8>>,
    #[serde(default)]
    pub recovery: Option<RecoveryBanner>,
}

#[derive(Deserialize)]
pub(crate) struct SyncVaultWire {
    pub vault_id: VaultId,
    pub role: String,
    #[serde(with = "b64")]
    pub grant: Vec<u8>,
}

/// When the server's data was last backed up (api.md §5.2, D123), server times in ms. `None` in a
/// field: the server has not recorded one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub struct BackupTimes {
    /// The last snapshot that passed its checks.
    #[serde(default)]
    pub last_ok_ms: Option<i64>,
    /// The last snapshot that also got its encrypted copy.
    #[serde(default)]
    pub last_encrypted_ms: Option<i64>,
}

#[derive(Deserialize)]
pub(crate) struct SyncWire {
    pub account: SyncAccountWire,
    pub vaults: Vec<SyncVaultWire>,
    #[serde(default)]
    pub events: Vec<AccountEvent>,
    #[serde(default)]
    pub security_key_count: u64,
    /// Absent from servers before D123.
    #[serde(default)]
    pub backup: Option<BackupTimes>,
}

#[derive(Deserialize)]
pub(crate) struct ItemsWire {
    pub head_seq: u64,
    #[serde(with = "b64")]
    pub head: Vec<u8>,
    pub items: Vec<super::Record>,
    #[serde(default)]
    pub deleted: Vec<ItemId>,
    #[serde(default)]
    pub next_page: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ManifestsWire {
    #[serde(with = "b64_list")]
    pub manifests: Vec<Vec<u8>>,
    #[serde(default)]
    pub next_page: Option<String>,
}

/// `{head_seq, head_hash}` of a write (api.md §5.3, §4.13, §4.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct HeadWire {
    /// New head seq.
    pub head_seq: u64,
    /// Its hash.
    #[serde(with = "b64_arr")]
    pub head_hash: [u8; 32],
}

// --- writes ---------------------------------------------------------------------------------------

#[derive(Serialize)]
pub(crate) struct PutWire<'a> {
    pub record: &'a super::Record,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_ids: Option<&'a [AttachmentId]>,
}

#[derive(Serialize)]
pub(crate) struct VaultCommitWire<'a> {
    /// A finished-by-claim keyless `policy` action whose `params_hash` this write must match (IP-4
    /// Q3; checked by the server only when the write loosens a keyless account's policy).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_id: Option<crate::encoding::ActionId>,
    /// The record hash the claim declares (sent with `action_id`; the server compares it with the
    /// hash the action fixed at start, `409 action_params_mismatch`).
    #[serde(skip_serializing_if = "Option::is_none", with = "b64_arr_opt")]
    pub params_hash: Option<[u8; 32]>,
    pub base_seq: u64,
    #[serde(with = "b64")]
    pub manifest: &'a [u8],
    pub puts: Vec<PutWire<'a>>,
    pub deletes: &'a [ItemId],
}

#[derive(Serialize)]
pub(crate) struct VaultCreateWire<'a> {
    pub vault_id: VaultId,
    #[serde(with = "b64")]
    pub grant: &'a [u8],
    #[serde(with = "b64")]
    pub vault_manifest: &'a [u8],
    pub puts: Vec<PutWire<'a>>,
}

#[derive(Serialize)]
pub(crate) struct AccountCommitWire<'a> {
    pub base_seq: u64,
    #[serde(with = "b64")]
    pub account_manifest: &'a [u8],
    pub vault_creates: Vec<VaultCreateWire<'a>>,
    pub vault_deletes: &'a [VaultId],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<SecretB64<'a>>,
}

// --- devices, keys, session -----------------------------------------------------------------------

/// A device as `GET /v1/paste-devices` lists it (api.md §18.5a; orchestrator 2026-11-23, D72 P6): a
/// paste target or sender name. Exactly these three fields; unknown ones are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasteDevice {
    /// Id.
    pub device_id: DeviceId,
    /// Name (display only).
    pub name: String,
    /// Platform (`linux`, `extension`, `web`, …).
    pub platform: String,
}

/// A device as `GET /v1/devices` lists it (api.md §4.10).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct DeviceInfo {
    /// Id.
    pub device_id: DeviceId,
    /// Name.
    pub name: String,
    /// Platform.
    pub platform: String,
    /// Enrolled (ms).
    pub enrolled_at: i64,
    /// Last request (ms).
    #[serde(default)]
    pub last_seen_at: Option<i64>,
    /// Last node's StableID.
    #[serde(default)]
    pub last_seen_node: Option<String>,
    /// Last `MP` login (ms); `None` after an `MP` change elsewhere.
    #[serde(default)]
    pub last_mp_login_at: Option<i64>,
    /// Quick unlock allowed.
    pub quick_unlock: bool,
    /// Revoked (ms).
    #[serde(default)]
    pub revoked_at: Option<i64>,
    /// `user`, `recovery`, `self`.
    #[serde(default)]
    pub revoke_reason: Option<String>,
    /// The calling device.
    pub current: bool,
    // Added for D74 (additive; `None` from an older server).
    /// The device key's algorithm: `1` Ed25519 (a software key), `2` P-256 (hardware).
    #[serde(default)]
    pub sign_alg: Option<u8>,
    /// The device key's fingerprint, `"1a2b 3c4d 5e6f 7a8b"` (api.md §4.4).
    #[serde(default)]
    pub key_fingerprint: Option<String>,
    /// The device's keys passed platform attestation (crypto §26.11; `None` from an older server).
    #[serde(default)]
    pub attested: Option<bool>,
    /// The server holds an approval key (`ApprovalSignKP`, crypto §26.5) for the device. Only the
    /// replies that carry the device's keyless facts send it (rows 66 and 69, the server's
    /// `device_json_ext`); `None` elsewhere (`GET /v1/devices`) and from an older server.
    #[serde(default)]
    pub approval_key: Option<bool>,
    /// SHA-256 of the approval key the server holds for the device (its 65-byte public key; D99,
    /// crypto §26.5.1), sent with `approval_key` by the same replies; `None` elsewhere, from an
    /// older server, or when the device has none. Compare with
    /// [`registered_approval_key_is`](Self::registered_approval_key_is).
    #[serde(default, with = "b64_opt")]
    pub approval_pk_sha256: Option<Vec<u8>>,
}

impl DeviceInfo {
    /// Whether this reply names `pk` (a 65-byte SEC1 public key) as the device's registered approval
    /// key: `approval_pk_sha256` is present and equals SHA-256 of `pk` (D99). Absent, or another
    /// key's hash, is `false`: a key is never trusted on first use (crypto §26.5.1).
    #[must_use]
    pub fn registered_approval_key_is(&self, pk: &[u8; 65]) -> bool {
        use sha2::{Digest, Sha256};
        self.approval_pk_sha256
            .as_deref()
            .is_some_and(|h| h == Sha256::digest(pk).as_slice())
    }
}

/// A registered security key (api.md §4.11).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SecurityKey {
    /// Credential id.
    #[serde(with = "b64")]
    pub credential_id: Vec<u8>,
    /// `"1a2b 3c4d 5e6f 7a8b"`.
    pub credential_fingerprint: String,
    /// Nickname.
    pub nickname: String,
    /// AAGUID.
    pub aaguid: String,
    /// Model.
    pub model: String,
    /// Created (ms).
    pub created_at: i64,
    /// Last assertion (ms).
    #[serde(default)]
    pub last_used_at: Option<i64>,
    /// Origin of the registration.
    #[serde(default)]
    pub created_origin: Option<String>,
    /// The highest FIDO certification level of the model (`L1` … `L3plus`, api.md §20.4).
    #[serde(default)]
    pub cert_level: Option<String>,
    /// The MDS BLOB `no` the key was checked against.
    #[serde(default)]
    pub mds_no: Option<u64>,
    /// A later compromise or `REVOKED` status of the model (api.md §20.3): the client shows a
    /// banner on the key list. `None`: no flag.
    #[serde(default)]
    pub flag: Option<String>,
    /// The credential's COSE public key (D88): a device proves it with one assertion before it
    /// writes the key into the signed record (the backfill). `None` from a server before IP-2.
    #[serde(default, with = "b64_opt")]
    pub public_key: Option<Vec<u8>>,
    /// A bound key add's evidence event (D88 chain of trust; only in `security-keys/finish`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
}

/// `GET /v1/session` (api.md §4.10).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SessionInfo {
    /// Kind.
    pub kind: SessionKind,
    /// Account.
    pub account_id: AccountId,
    /// Device.
    pub device_id: DeviceId,
    /// Platform.
    pub platform: String,
    /// Client role (`native`, `extension`, `web`).
    pub role: String,
    /// Token expiry (ms).
    pub token_expires_at: i64,
    /// Absolute expiry (ms).
    pub absolute_expires_at: i64,
    /// Account state.
    pub account_state: AccountState,
    /// A live step-up: `{purpose, expires_at}`.
    #[serde(default)]
    pub stepup: Option<Value>,
    /// The account's install-policy values (install-policy.md §3.1, crypto §26.3.1): mode,
    /// `below_key_count`, … Unsigned; see [`crate::policy::effective`].
    #[serde(flatten)]
    pub policy: crate::policy::ServerAccount,
}

/// The answer to a recovery start (api.md §4.12, `202`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStarted {
    /// Id.
    #[serde(with = "b64_arr")]
    pub recovery_id: [u8; 16],
    /// Earliest claim (ms).
    pub not_before: i64,
    /// Latest claim (ms).
    pub claim_until: i64,
}

#[derive(Deserialize)]
pub(crate) struct ClaimWire {
    pub session: SessionWire,
    #[serde(with = "b64")]
    pub bundle_recovery: Vec<u8>,
    pub recovery_gen: u32,
    pub user_key_epoch: u32,
    pub head_seq: u64,
    #[serde(with = "b64_list")]
    pub chain: Vec<Vec<u8>>,
    #[serde(with = "b64_arr")]
    pub challenge: [u8; 32],
    pub claim_until: i64,
}

/// `POST /v1/vaults/{id}/attachments` and part responses (api.md §6).
#[derive(Deserialize)]
pub(crate) struct UploadWire {
    pub received: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_session_and_ignores_unknown_fields() {
        let j = serde_json::json!({ "session": {
            "session_id": "AAAAAAAAAAAAAAAAAAAAAA", "token": "pvs1.x.y", "kind": "mp",
            "token_expires_at": 1, "absolute_expires_at": 2,
            "next_challenge": encode_b64url(&[7u8; 32]), "account_state": "needs_security_keys",
            "future_field": true } });
        let w: WithSession = parse(&serde_json::to_vec(&j).unwrap(), "s").unwrap();
        assert_eq!(w.session.kind, SessionKind::Mp);
        assert_eq!(w.session.next_challenge, [7; 32]);
        assert_eq!(w.session.account_state, AccountState::NeedsSecurityKeys);
        assert_eq!(w.session.token.as_deref(), Some("pvs1.x.y"));
        // A wrong-length challenge is a protocol error, not a panic.
        let bad = serde_json::json!({ "session": {
            "session_id": "x", "kind": "mp", "token_expires_at": 1, "absolute_expires_at": 2,
            "next_challenge": "AAAA", "account_state": "active" } });
        assert!(parse::<WithSession>(&serde_json::to_vec(&bad).unwrap(), "s").is_err());
    }

    #[test]
    fn sync_backup_times_are_optional() {
        let sync = |backup: Option<Value>| {
            let mut j = serde_json::json!({
                "account": {
                    "account_id": AccountId::from_bytes([1; 16]), "state": "active",
                    "user_key_epoch": 1, "bundle_kek": "", "bundle_recovery": "", "mp_max_age_s": 1,
                    "head": "", "chain": [] },
                "vaults": [] });
            if let Some(b) = backup {
                j["backup"] = b;
            }
            parse::<SyncWire>(&serde_json::to_vec(&j).unwrap(), "s")
                .unwrap()
                .backup
        };
        // A server before D123 says nothing.
        assert_eq!(sync(None), None);
        assert_eq!(
            sync(Some(
                serde_json::json!({ "last_ok_ms": null, "last_encrypted_ms": null })
            )),
            Some(BackupTimes::default())
        );
        assert_eq!(
            sync(Some(
                serde_json::json!({ "last_ok_ms": 20, "last_encrypted_ms": 10, "later": 1 })
            )),
            Some(BackupTimes {
                last_ok_ms: Some(20),
                last_encrypted_ms: Some(10),
            })
        );
    }

    #[test]
    fn secret_fields_serialise_as_base64url() {
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
        }
        let body = to_body(&B {
            auth_key: SecretB64(&[0xff; 3]),
        })
        .unwrap();
        assert_eq!(body, br#"{"auth_key":"____"}"#);
    }

    #[test]
    fn ceremony_answer_shapes() {
        let j = serde_json::json!({ "satisfied": true, "registered": {
            "credential_id": "AQID", "credential_fingerprint": "0000 0000 0000 0000",
            "aaguid": "x", "model": "YubiKey 5" }, "registered_count": 1, "next": null });
        let a: CeremonyAnswer = parse(&serde_json::to_vec(&j).unwrap(), "c").unwrap();
        assert_eq!(a.registered.unwrap().credential_id, vec![1, 2, 3]);
        assert!(a.next.is_none());
    }
}

/// `Option<[u8; N]>` as base64url (or absent).
pub(crate) mod b64_arr_opt {
    use serde::Serializer;

    pub fn serialize<S: Serializer, const N: usize>(
        v: &Option<[u8; N]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_str(&crate::encoding::encode_b64url(b)),
            None => s.serialize_none(),
        }
    }
}
