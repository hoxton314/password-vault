//! Keyless mode on the client (crypto.md §26, api.md §19, D76/D83): approvals of new devices and
//! web sign-ins with a typed code, delayed actions (start, claim, cancel), approval keys, platform
//! attestation evidence, and the keyless branches of sign-up, enrolment and recovery (in
//! [`super::setup`]).
//!
//! The server enforces every rule here; the client shows banners and countdowns and decides nothing
//! (crypto §26.9). What the client does decide: a build without keyless support
//! ([`crate::policy::CompiledPolicy::allow_keyless`]) refuses to sign up, recover or act into keyless
//! mode, and a keyless registration needs a hardware (`P-256`) device key (§26.2).
//!
//! Wire names not fixed by the spec (attestation evidence fields, the start body of a claim kind)
//! are listed as "choice made, to confirm" in internal development note.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::device::{DeviceSigner, SignFuture};
use super::error::{Error, Result};
use super::http::Call;
use super::transport::{MaybeSend, MaybeSync, Method, Transport};
use super::wire::{self, DeviceInfo, SecretB64, b64, b64_arr, b64_opt, to_body};
use super::{Client, ClientConfig};
use crate::device::{
    ApprovalCode, ApprovalKeyMessage, DevicePublicKey, OpCode, OpTarget, P256PublicKey, SignAlg,
};
use crate::encoding::{AccountId, ActionId, ApprovalId, DeviceId, VaultId, encode_b64url};

// ---------------------------------------------------------------------------------------------------
// Approval keys (crypto §26.5)

/// The device's `ApprovalSignKP`: a hardware P-256 key whose **every use** needs a fresh local user
/// check (TPM PIN, Secure Enclave with a fresh `LAContext`, Android Keystore with timeout 0). The
/// platform implements it; the core builds the messages it signs.
pub trait ApprovalSigner: MaybeSend + MaybeSync {
    /// The public key, 65 B uncompressed SEC1.
    fn public_key(&self) -> [u8; 65];
    /// Signs `message` (64 B IEEE P1363 `r ‖ s`, low-S). This is the per-use local check: the
    /// platform prompts here.
    fn sign_async<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a>;
}

impl<T: ApprovalSigner + ?Sized> ApprovalSigner for &T {
    fn public_key(&self) -> [u8; 65] {
        (**self).public_key()
    }
    fn sign_async<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        (**self).sign_async(message)
    }
}

/// How an approval, a deny-free confirmation or an action cancel is confirmed (crypto §26.4–§26.5):
/// with the approval key's signature, or, on a device without one, with the `AuthKey` of an `MP`
/// entry ([`Error::MasterPasswordRequired`] after a quick unlock). A click alone never approves.
pub enum Confirm<'a> {
    /// The approval key signs the `device-approval` message (header `Pvault-Approval-Sig`).
    ApprovalKey(&'a dyn ApprovalSigner),
    /// `auth_key` in the body.
    MasterPassword,
}

/// The header carrying the approval-key signature (api.md §19.1).
pub const APPROVAL_SIG_HEADER: &str = "pvault-approval-sig";

// ---------------------------------------------------------------------------------------------------
// Delayed actions (api.md §19.2)

/// A delayed-action kind (crypto §26.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionKind {
    /// MP or `KdfParams` change (claim).
    MpChange,
    /// Kit regeneration (claim).
    KitRegen,
    /// User / vault key rotation (claim).
    RotateKeys,
    /// Restore manifest (claim).
    Restore,
    /// Manual vault re-anchor (claim).
    Reanchor,
    /// Revoking another device (auto).
    Revoke,
    /// Adding a security key, the upgrade to keyed mode (auto).
    KeyAdd,
    /// Device-key change (auto).
    DeviceKey,
    /// Approval-key registration or replacement (auto).
    ApprovalKey,
    /// Lowering `action_delay_s` (auto).
    DelayLower,
    /// Raising `mp_max_age_s` (auto) or loosening the signed account policy (claim).
    Policy,
}

impl ActionKind {
    /// Every kind.
    pub const ALL: [ActionKind; 11] = [
        Self::MpChange,
        Self::KitRegen,
        Self::RotateKeys,
        Self::Restore,
        Self::Reanchor,
        Self::Revoke,
        Self::KeyAdd,
        Self::DeviceKey,
        Self::ApprovalKey,
        Self::DelayLower,
        Self::Policy,
    ];

    /// The API name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MpChange => "mp_change",
            Self::KitRegen => "kit_regen",
            Self::RotateKeys => "rotate_keys",
            Self::Restore => "restore",
            Self::Reanchor => "reanchor",
            Self::Revoke => "revoke",
            Self::KeyAdd => "key_add",
            Self::DeviceKey => "device_key",
            Self::ApprovalKey => "approval_key",
            Self::DelayLower => "delay_lower",
            Self::Policy => "policy",
        }
    }

    /// Parses the API name.
    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == s)
    }

    /// Whether the initiator finishes it (claim) rather than the server applying it (auto). A
    /// `policy` action is a claim when it loosens the signed record and auto when it raises
    /// `mp_max_age_s`: the server's `claim_until` tells them apart ([`Action::is_claim`]).
    pub const fn is_claim(self) -> bool {
        matches!(
            self,
            Self::MpChange | Self::KitRegen | Self::RotateKeys | Self::Restore | Self::Reanchor
        )
    }

    /// The device-op of the operation's own endpoint (crypto §8.1).
    pub const fn op_code(self) -> OpCode {
        match self {
            Self::MpChange => OpCode::AccountPassword,
            Self::KitRegen => OpCode::RecoveryKit,
            Self::RotateKeys => OpCode::RotateKeys,
            Self::Restore => OpCode::AccountCommit,
            Self::Reanchor => OpCode::Reanchor,
            Self::Revoke => OpCode::RevokeDevice,
            Self::KeyAdd => OpCode::SecurityKeyFinish,
            Self::DeviceKey => OpCode::DeviceKey,
            Self::ApprovalKey => OpCode::ApprovalKey,
            Self::DelayLower | Self::Policy => OpCode::AccountPolicy,
        }
    }
}

/// `state` of an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionState {
    /// Waiting for `not_before`; can be cancelled.
    Pending,
    /// Claim kind past `not_before`: the initiator may finish it until `claim_until`.
    Ready,
    /// Auto kind applied.
    Applied,
    /// Claim kind finished.
    Finished,
    /// Cancelled.
    Cancelled,
    /// Ended by a recovery, an `MP` change, a revoke or a senior start (crypto §26.3).
    Superseded,
    /// Not claimed in time.
    Expired,
    /// A state this core doesn't know.
    #[serde(other)]
    Unknown,
}

/// A device as an action names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionDevice {
    /// Id.
    pub device_id: DeviceId,
    /// Name.
    pub name: String,
    /// Platform.
    pub platform: String,
}

/// A delayed action (api.md §19.2). Every enrolled device shows a banner for each open one, with
/// **Cancel**.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    /// Id.
    pub action_id: ActionId,
    /// Kind (API name; [`Action::kind`]).
    #[serde(rename = "kind")]
    pub kind_name: String,
    /// The device-op target (device id, credential id, vault id) or none.
    #[serde(default, with = "b64_opt")]
    pub target: Option<Vec<u8>>,
    /// State.
    pub state: ActionState,
    /// Started (ms).
    pub started_at: i64,
    /// Earliest effect (ms).
    pub not_before: i64,
    /// Claim kinds: the end of the claim window (ms).
    #[serde(default)]
    pub claim_until: Option<i64>,
    /// The initiating device.
    pub started_by: ActionDevice,
    /// Per kind: device name, key model and fingerprint, new delay, new MP age… (display only).
    #[serde(default)]
    pub summary: Value,
    /// Ended (ms).
    #[serde(default)]
    pub ended_at: Option<i64>,
    /// The device that ended it (cancel).
    #[serde(default)]
    pub ended_by_device: Option<DeviceId>,
    /// Why it ended (api.md §19.2, D89): `cancelled`, `key_added`, `superseded`, `target_gone`,
    /// `expired`, `frozen`, `applied`, `finished`; display only (unknown words are shown as the state).
    #[serde(default)]
    pub end_reason: Option<String>,
}

impl Action {
    /// The kind, if this core knows it.
    pub fn kind(&self) -> Option<ActionKind> {
        ActionKind::from_name(&self.kind_name)
    }

    /// Still open: `pending` or `ready` (a banner with Cancel).
    pub fn is_open(&self) -> bool {
        matches!(self.state, ActionState::Pending | ActionState::Ready)
    }

    /// Whether the initiator finishes it ([`ActionKind::is_claim`], or a `policy` action with a claim
    /// window).
    pub fn is_claim(&self) -> bool {
        self.kind().is_some_and(ActionKind::is_claim) || self.claim_until.is_some()
    }
}

/// Whether device `a` is senior to device `b` (crypto §26.3.2), from the account's device list
/// (`GET /v1/devices`), exactly as the server decides it: `a` is not revoked, is a native app (role
/// `native`: a known platform other than the extension and the web viewer,
/// [`Platform::is_native_name`](super::Platform::is_native_name); an unknown platform is not), has a
/// P-256 hardware key, and was enrolled strictly before `b`. Unknown devices (and a device list from
/// a server without `sign_alg`) are never senior.
pub fn is_senior(devices: &[DeviceInfo], a: &DeviceId, b: &DeviceId) -> bool {
    let (Some(da), Some(db)) = (
        devices.iter().find(|d| d.device_id == *a),
        devices.iter().find(|d| d.device_id == *b),
    ) else {
        return false;
    };
    da.revoked_at.is_none()
        && super::Platform::is_native_name(&da.platform)
        && da.sign_alg == Some(SignAlg::P256.code())
        && da.enrolled_at < db.enrolled_at
}

/// Whether `me` is frozen (crypto §26.3.2, D89 item 2): the target of an open `revoke` started by a
/// device senior to it. A frozen device can't approve, cancel, start or finish anything.
pub fn frozen_here(actions: &[Action], devices: &[DeviceInfo], me: &DeviceId) -> bool {
    actions.iter().any(|a| {
        a.is_open()
            && a.kind() == Some(ActionKind::Revoke)
            && a.target.as_deref() == Some(me.as_bytes().as_slice())
            && is_senior(devices, &a.started_by.device_id, me)
    })
}

/// Whether `me` may cancel `action` (api.md §19.2 "Cancel", crypto §26.3.2): it is open, `me` is
/// not frozen, and `me` is its initiator or senior to the initiator, also when the action targets
/// `me` (D89 item 1). The server also requires `me` to be an approver (native, P-256, attested);
/// this side can't see the attestation, so a `true` here can still be refused.
pub fn may_cancel(
    action: &Action,
    actions: &[Action],
    devices: &[DeviceInfo],
    me: &DeviceId,
) -> bool {
    action.is_open()
        && !frozen_here(actions, devices, me)
        && (action.started_by.device_id == *me
            || is_senior(devices, me, &action.started_by.device_id))
}

/// How long an ended action stays a notice (D89): 7 days.
pub const ENDED_NOTICE_MS: i64 = 7 * 24 * 3_600_000;

/// The ended actions worth a notice (D89), of `list` (`GET /v1/actions` with ended ones): cancelled
/// because a security key was added (`end_reason` `key_added`), and `me`'s own claims that expired
/// because `me` was frozen (`frozen`), ended within [`ENDED_NOTICE_MS`] before `now_ms`.
pub fn ended_notices<'a>(list: &'a [Action], me: &DeviceId, now_ms: i64) -> Vec<&'a Action> {
    list.iter()
        .filter(|a| !a.is_open())
        // Server times: an end in the future (clock skew) counts as just now; no overflow either
        // way (IP-9 review L9).
        .filter(|a| {
            a.ended_at
                .is_some_and(|t| now_ms.saturating_sub(t) <= ENDED_NOTICE_MS)
        })
        .filter(|a| match a.end_reason.as_deref() {
            Some("key_added") => true,
            Some("frozen") => a.started_by.device_id == *me,
            _ => false,
        })
        .collect()
}

#[derive(Deserialize)]
struct ActionWrap {
    action: Action,
}

/// The outcome of a call that is a delayed action on a keyless account and immediate otherwise.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome<T> {
    /// Applied at once (`200`, or a raise / tightening).
    Applied(T),
    /// Started as a delayed action (`202 {action}`).
    Started(Box<Action>),
}

// ---------------------------------------------------------------------------------------------------
// Approvals (api.md §19.3)

/// `state` of an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// Waiting for the owner to type the code on an enrolled device.
    Waiting,
    /// Approved: the new side may finish.
    Approved,
    /// Denied (a deny, or 3 wrong codes).
    Denied,
    /// Not approved within 10 minutes.
    Expired,
    /// Finished (the session or device exists).
    Used,
    /// A state this core doesn't know.
    #[serde(other)]
    Unknown,
}

/// The requesting device, as approvers see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDevice {
    /// Name.
    pub name: String,
    /// Platform.
    pub platform: String,
    /// §4.4 fingerprint of its key, `"1a2b 3c4d 5e6f 7a8b"`: the owner compares it with the new side.
    pub fingerprint: String,
}

/// A pending approval as an approving device sees it (never the code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// Id.
    pub approval_id: ApprovalId,
    /// `enrol` or `web_login`.
    pub kind: String,
    /// The requesting device.
    pub device: ApprovalDevice,
    /// The requesting peer: node name (gate `tailscale`) or source address.
    pub peer: String,
    /// Created (ms).
    pub created_at: i64,
    /// Expires (ms).
    pub expires_at: i64,
    /// State.
    pub state: ApprovalState,
    /// This (the approving) device's own peer as the server saw the listing request, shown next to
    /// [`Self::peer`] (IP-9 weakness 4, D97). `None` from a server before D97.
    #[serde(default)]
    pub viewer_peer: Option<String>,
    /// The request came from the same node (gate `tailscale`) or address (gate `none`) as this
    /// device's listing request.
    #[serde(default)]
    pub same_peer: Option<bool>,
    /// The request came from the enrolment or last-seen node of another live device of the
    /// account.
    #[serde(default)]
    pub peer_known: Option<bool>,
}

/// How the requesting peer compares with the account's devices (IP-9 weakness 4, D97; crypto
/// §26.4 "Peer comparison").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerMatch {
    /// The same node or address as the approving device.
    Same,
    /// A node another live device of the account was enrolled on or last seen on.
    Known,
    /// A node no device of the account has used: a new device on a new node, or a live relay.
    Unknown,
    /// The server did not say (before D97): treated like [`PeerMatch::Unknown`].
    NotReported,
}

impl Approval {
    /// The comparison of the requesting peer with the account's devices.
    pub fn peer_match(&self) -> PeerMatch {
        match (self.same_peer, self.peer_known) {
            (Some(true), _) => PeerMatch::Same,
            (_, Some(true)) => PeerMatch::Known,
            (Some(false), Some(false)) => PeerMatch::Unknown,
            _ => PeerMatch::NotReported,
        }
    }

    /// The extra warning the approval screen (and the PIN prompt) shows, if any: always unless the
    /// request came from the approver's own node or another device's.
    pub fn peer_warning(&self) -> Option<&'static str> {
        match self.peer_match() {
            PeerMatch::Same | PeerMatch::Known => None,
            PeerMatch::Unknown | PeerMatch::NotReported => Some(APPROVAL_PEER_WARNING),
        }
    }
}

/// The fixed warning every approval screen shows (crypto §26.4).
pub const APPROVAL_WARNING: &str = "Only approve a device you are holding right now. Nobody from \
     Password Vault will ever ask you for this code.";

/// The warning for a request from a network none of the account's devices has used (crypto §26.4
/// "Peer comparison", IP-9 weakness 4, D97).
pub const APPROVAL_PEER_WARNING: &str = "This request comes from a network address none of your \
     devices has used. If you are not setting up a device there yourself right now, deny it: a web \
     page asking you to approve a sign-in is an attack.";

/// The new side's approval (crypto §26.4 step 1): the code to show **on this device only**, and how
/// long it lives. Not `Clone`: it holds the live code ([`ApprovalCode`], zeroized on drop).
#[derive(Debug, PartialEq, Eq)]
pub struct PendingApproval {
    /// Id.
    pub approval_id: ApprovalId,
    /// The code the owner types on an enrolled device. Show it here; never log or send it.
    pub code: ApprovalCode,
    /// Expiry (ms).
    pub expires_at: i64,
    /// This device's key fingerprint as the server bound it.
    pub fingerprint: String,
    /// The challenge it is bound to (reserved until the approval ends).
    pub challenge: [u8; 32],
}

#[derive(Deserialize)]
pub(crate) struct ApprovalWire {
    pub approval_id: ApprovalId,
    pub code: String,
    pub expires_at: i64,
    pub fingerprint: String,
}

impl ApprovalWire {
    pub(crate) fn into_pending(
        self,
        challenge: [u8; 32],
        own_fingerprint: &str,
    ) -> Result<PendingApproval> {
        if self.fingerprint != own_fingerprint {
            return Err(Error::Protocol("approval bound another device key"));
        }
        // The wire copy of the code is wiped once parsed.
        let typed = zeroize::Zeroizing::new(self.code);
        let code =
            ApprovalCode::parse(&typed).map_err(|_| Error::Protocol("approval code malformed"))?;
        Ok(PendingApproval {
            approval_id: self.approval_id,
            code,
            expires_at: self.expires_at,
            fingerprint: self.fingerprint,
            challenge,
        })
    }
}

/// `GET /v1/approvals/{id}/state` (api.md §19.3 row 65), polled by the new side every 2 s.
pub(crate) async fn approval_state<T: Transport>(
    t: &T,
    cfg: &ClientConfig,
    approval: &PendingApproval,
) -> Result<ApprovalState> {
    #[derive(Deserialize)]
    struct R {
        state: ApprovalState,
    }
    let r: R = super::http::send_json(
        t,
        cfg,
        Call::get(format!("/v1/approvals/{}/state", approval.approval_id)).header(
            "pvault-approval-challenge",
            &encode_b64url(&approval.challenge),
        ),
        None,
        "approval state",
    )
    .await?;
    Ok(r.state)
}

// ---------------------------------------------------------------------------------------------------
// Account events with their step-up proof (crypto §8.2, IP-4)

/// The most ids `GET /v1/account/events?kind=&target=` returns (api.md §19.5 row 70a).
pub const ACCOUNT_EVENTS_MAX: usize = 16;

/// `GET /v1/account/events/{event_id}` (api.md §19.4; D88): the evidence behind a keyless
/// downgrade or a keyed `policy` step-up write, i.e. the step-up assertion stored verbatim with the
/// nonce of its derived challenge (crypto §8.2). Check it with
/// [`crate::policy::keys::event_evidence`] against a key of a vetted record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountEventDetail {
    /// Id.
    #[serde(with = "b64_arr")]
    pub event_id: [u8; 16],
    /// `keyless_downgrade` or `policy_step_up`.
    pub kind: String,
    /// The step-up's target (the removed credential id), if any.
    #[serde(default, with = "b64_opt")]
    pub target: Option<Vec<u8>>,
    /// When (ms).
    pub at: i64,
    /// The device whose session made it.
    #[serde(default)]
    pub device_id: Option<DeviceId>,
    /// The step-up purpose's name.
    pub purpose: String,
    /// The nonce of the derived challenge (`None` from a record set without a ceremony).
    #[serde(default, with = "b64_arr_opt_de")]
    pub nonce: Option<[u8; 32]>,
    /// The WebAuthn assertion (the credential JSON, verbatim).
    pub assertion: Value,
}

mod b64_arr_opt_de {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_str(&crate::encoding::encode_b64url(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| {
                crate::encoding::decode_b64url_array::<32>(&s)
                    .map_err(|_| serde::de::Error::custom("bad nonce"))
            })
            .transpose()
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// `GET /v1/account/events/{event_id}`: the event a signed record's `loosened_by_action` names.
    pub async fn account_event(&mut self, event_id: &[u8; 16]) -> Result<AccountEventDetail> {
        self.ensure_fresh().await?;
        self.call_json(
            Call::get(format!("/v1/account/events/{}", encode_b64url(event_id))),
            "account event",
        )
        .await
    }

    /// `GET /v1/account/events?kind=&target=` (api.md §19.4, D97 review F2): the ids of this
    /// account's evidence events of `kind` (`key_remove` or `keyless_downgrade`) for the credential
    /// `target`, newest first. Server data: each event is verified by whoever uses it. The server
    /// sends at most [`ACCOUNT_EVENTS_MAX`]; a longer list is refused ([`Error::Protocol`]), so a
    /// server can't make the caller fetch and verify an unbounded number of events (D101, review
    /// L2).
    pub async fn account_events_for(&mut self, kind: &str, target: &[u8]) -> Result<Vec<[u8; 16]>> {
        #[derive(serde::Deserialize)]
        struct R {
            event_ids: Vec<String>,
        }
        self.ensure_fresh().await?;
        let r: R = self
            .call_json(
                Call::get(format!(
                    "/v1/account/events?kind={kind}&target={}",
                    encode_b64url(target)
                )),
                "account events",
            )
            .await?;
        if r.event_ids.len() > ACCOUNT_EVENTS_MAX {
            return Err(Error::Protocol("account events: too many ids"));
        }
        r.event_ids
            .iter()
            .map(|s| {
                crate::encoding::decode_b64url_array::<16>(s.trim_end_matches('='))
                    .map_err(|_| Error::Protocol("account events"))
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------------
// Platform attestation evidence (crypto §26.11, api.md §19 rows 68–69)

mod b64_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::encoding::{decode_b64url, encode_b64url};

    pub fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        v.iter()
            .map(|b| encode_b64url(b))
            .collect::<Vec<_>>()
            .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|s| decode_b64url(s).map_err(|_| serde::de::Error::custom("bad base64url")))
            .collect()
    }
}

/// One TPM key certified by the AK (`TPM2_Certify`, crypto §26.11 Linux/Windows row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmCertified {
    /// The key's `TPMT_PUBLIC` (its Name is `nameAlg ‖ H(this)`).
    #[serde(with = "b64")]
    pub public_area: Vec<u8>,
    /// The `TPMS_ATTEST` the AK signed (`TPM2B_ATTEST` contents).
    #[serde(with = "b64")]
    pub certify_info: Vec<u8>,
    /// The AK's `TPMT_SIGNATURE` over it.
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

/// TPM evidence (format `tpm`): EK certificate chain, the activated credential of row 68, and
/// `TPM2_Certify` of each registered key with `qualifyingData` = row 68's attestation challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmEvidence {
    /// Row 68's `attestation_id`.
    pub attestation_id: String,
    /// The secret `TPM2_ActivateCredential` returned.
    #[serde(with = "b64")]
    pub activation_secret: Vec<u8>,
    /// The EK certificate (DER), from NV or the vendor's service (§26.11.1).
    #[serde(with = "b64")]
    pub ek_cert: Vec<u8>,
    /// Intermediates fetched through AIA, leaf side first (DER).
    #[serde(with = "b64_vec", default)]
    pub intermediates: Vec<Vec<u8>>,
    /// `DeviceSignKP`, certified.
    pub sign_key: TpmCertified,
    /// `ApprovalSignKP`, certified (absent when the request registers no approval key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_key: Option<TpmCertified>,
}

/// Android Key Attestation evidence (format `android-key`): one Keystore certificate chain per key,
/// leaf first, made with `setAttestationChallenge(challenge)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidKeyEvidence {
    /// `DeviceSignKP`'s chain (DER). Empty (and not sent) when the request registers no device key
    /// and the device is already attested: row 66 on an attested phone (D92 Q-A).
    #[serde(with = "b64_vec", default, skip_serializing_if = "Vec::is_empty")]
    pub sign_key_chain: Vec<Vec<u8>>,
    /// `ApprovalSignKP`'s chain (DER), when one is registered.
    #[serde(with = "b64_vec_opt", default, skip_serializing_if = "Option::is_none")]
    pub approval_key_chain: Option<Vec<Vec<u8>>>,
}

mod b64_vec_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<Vec<u8>>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => super::b64_vec::serialize(v, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<Vec<u8>>>, D::Error> {
        Option::<Vec<String>>::deserialize(d)?
            .map(|v| {
                v.iter()
                    .map(|s| {
                        crate::encoding::decode_b64url(s)
                            .map_err(|_| serde::de::Error::custom("bad base64url"))
                    })
                    .collect()
            })
            .transpose()
    }
}

/// App Attest evidence (format `apple-appattest`): an attestation at enrolment, an assertion for
/// later key changes, both over [`crate::device::app_attest_client_data_hash`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppAttestEvidence {
    /// The App Attest key id.
    #[serde(with = "b64")]
    pub key_id: Vec<u8>,
    /// The attestation object (CBOR), at enrolment.
    #[serde(with = "b64_opt", default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<Vec<u8>>,
    /// An assertion (CBOR), for later key changes.
    #[serde(with = "b64_opt", default, skip_serializing_if = "Option::is_none")]
    pub assertion: Option<Vec<u8>>,
}

/// `attestation: {format, …}` (crypto §26.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format")]
pub enum Attestation {
    /// Linux and Windows.
    #[serde(rename = "tpm")]
    Tpm(TpmEvidence),
    /// Android.
    #[serde(rename = "android-key")]
    AndroidKey(AndroidKeyEvidence),
    /// iOS, iPadOS, macOS.
    #[serde(rename = "apple-appattest")]
    AppleAppAttest(AppAttestEvidence),
}

/// Row 68's request: the EK, the AK and the context the activation is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmAttestationBegin {
    /// Account.
    pub account_id: AccountId,
    /// Device.
    pub device_id: DeviceId,
    /// An unused or reserved `enrol` / `signup` / `recover` challenge of this device, or the `op`
    /// challenge of a session request.
    #[serde(with = "b64_arr")]
    pub context_challenge: [u8; 32],
    /// The EK certificate (DER).
    #[serde(with = "b64")]
    pub ek_cert: Vec<u8>,
    /// The EK's `TPMT_PUBLIC`.
    #[serde(with = "b64")]
    pub ek_pub: Vec<u8>,
    /// The AK's `TPMT_PUBLIC` (restricted signing key).
    #[serde(with = "b64")]
    pub ak_public: Vec<u8>,
}

/// Row 68's answer: the `MakeCredential` output for `TPM2_ActivateCredential` and the challenge the
/// `TPM2_Certify` calls use as `qualifyingData`. 5 minutes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmActivation {
    /// Id, sent back in [`TpmEvidence::attestation_id`].
    pub attestation_id: String,
    /// `TPM2B_ID_OBJECT`.
    #[serde(with = "b64")]
    pub credential_blob: Vec<u8>,
    /// `TPM2B_ENCRYPTED_SECRET`.
    #[serde(with = "b64")]
    pub encrypted_secret: Vec<u8>,
    /// `qualifyingData` for every `TPM2_Certify`.
    #[serde(with = "b64_arr")]
    pub attestation_challenge: [u8; 32],
    /// Expiry (ms).
    pub expires_at: i64,
}

/// `POST /v1/attestation/tpm/begin` (row 68). `token`: a session's, for the `op` context.
pub(crate) async fn tpm_attestation_begin<T: Transport>(
    t: &T,
    cfg: &ClientConfig,
    req: &TpmAttestationBegin,
    token: Option<&crate::secret::SecretString>,
) -> Result<TpmActivation> {
    super::http::send_json(
        t,
        cfg,
        Call::post("/v1/attestation/tpm/begin").json(req)?,
        token,
        "tpm attestation begin",
    )
    .await
}

/// The new approval key's registration fields (`approval_key`, `approval_key_sig`, crypto §26.5),
/// plus the evidence when the request carries it.
#[derive(Serialize)]
pub(crate) struct ApprovalKeyFields {
    #[serde(with = "b64_arr")]
    pub approval_key: [u8; 65],
    #[serde(with = "b64_arr")]
    pub approval_key_sig: [u8; 64],
    #[serde(with = "b64_arr")]
    pub approval_key_device_sig: [u8; 64],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<Attestation>,
}

/// Signs the `approval-key` message over `challenge` with the new approval key (proof of
/// possession) **and** with the device key (crypto §26.5, orchestrator 2026-11-25 Q1).
pub(crate) async fn approval_key_fields<D: DeviceSigner + ?Sized>(
    approval: &dyn ApprovalSigner,
    challenge: [u8; 32],
    account_id: AccountId,
    device_id: DeviceId,
    device: &D,
    attestation: Option<Attestation>,
) -> Result<ApprovalKeyFields> {
    let pk = approval.public_key();
    let msg = ApprovalKeyMessage::new(
        P256PublicKey::from_sec1_uncompressed(&pk)?,
        challenge,
        account_id,
        device_id,
        DevicePublicKey::from_bytes(device.sign_alg(), &device.public_key())?,
    );
    let bytes = msg.encode();
    let sig = approval.sign_async(&bytes).await?;
    let device_sig = device.sign_async(&bytes).await?;
    Ok(ApprovalKeyFields {
        approval_key: pk,
        approval_key_sig: sig,
        approval_key_device_sig: device_sig,
        attestation,
    })
}

/// A build without keyless mode refuses every keyless operation (install-policy §1, §3.1: it
/// "refuses to act on a server that claims the account is keyless").
pub(crate) fn require_keyless_build() -> Result<()> {
    if crate::policy::COMPILED.allow_keyless || test_keyless::forced() {
        Ok(())
    } else {
        Err(Error::KeylessNotAllowed)
    }
}

/// Tests only: lets the request-shape tests run the keyless paths in a Strict build. Always off
/// outside `cfg(test)`.
pub(crate) mod test_keyless {
    #[cfg(test)]
    thread_local! {
        static FORCED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    }

    /// Whether a test forced keyless mode on this thread.
    pub(crate) fn forced() -> bool {
        #[cfg(test)]
        return FORCED.with(core::cell::Cell::get);
        #[cfg(not(test))]
        false
    }

    /// Forces keyless mode on this thread (tests).
    #[cfg(test)]
    pub(crate) fn force(on: bool) {
        FORCED.with(|f| f.set(on));
    }
}

/// The client-side refusals before anything keyless is sent (install-policy §3.1, crypto §26.2).
pub(crate) fn check_keyless_allowed(device_alg: SignAlg) -> Result<()> {
    if !crate::policy::COMPILED.allow_keyless && !test_keyless::forced() {
        return Err(Error::KeylessNotAllowed);
    }
    if device_alg != SignAlg::P256 {
        return Err(Error::HardwareKeyRequired);
    }
    Ok(())
}

/// Inserts `"action_id":"…"` as the first member of a JSON object body without parsing it (the body
/// may hold secrets: a byte splice leaves no parsed copy behind).
pub(crate) fn inject_action_id(body: &[u8], action_id: &ActionId) -> Result<Vec<u8>> {
    let rest = body
        .strip_prefix(b"{")
        .ok_or(Error::Protocol("request body is not an object"))?;
    let field = format!("\"action_id\":\"{}\"", encode_b64url(action_id.as_bytes()));
    let mut out = Vec::with_capacity(body.len() + field.len() + 1);
    out.push(b'{');
    out.extend_from_slice(field.as_bytes());
    if rest.first() != Some(&b'}') {
        out.push(b',');
    }
    out.extend_from_slice(rest);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------
// The enrolled device's side

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// A device-op whose body is built from its `op` challenge, with an optional approval-key
    /// signature over the same challenge and body (api.md §19.1).
    pub(crate) async fn op_call_confirmed(
        &mut self,
        method: Method,
        path: &str,
        body: Vec<u8>,
        op: OpCode,
        target: OpTarget,
        approval: Option<&dyn ApprovalSigner>,
    ) -> Result<super::transport::Response> {
        let challenge = self.op_challenge().await?;
        self.op_send(challenge, method, path, body, op, target, approval)
            .await
    }

    fn confirm_body<B: Serialize>(&self, confirm: &Confirm<'_>, extra: B) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct W<'a, B> {
            #[serde(flatten)]
            extra: B,
            #[serde(skip_serializing_if = "Option::is_none")]
            auth_key: Option<SecretB64<'a>>,
        }
        let auth_key = match confirm {
            Confirm::ApprovalKey(_) => None,
            Confirm::MasterPassword => Some(SecretB64(self.auth_key()?.expose_secret())),
        };
        to_body(&W { extra, auth_key })
    }

    fn require_hardware_native(&self) -> Result<()> {
        if self.signer.sign_alg() != SignAlg::P256 {
            return Err(Error::HardwareKeyRequired);
        }
        Ok(())
    }

    /// `GET /v1/actions` (row 60): every action, or only the open ones.
    pub async fn actions(&mut self, open_only: bool) -> Result<Vec<Action>> {
        require_keyless_build()?;
        self.ensure_fresh().await?;
        let path = if open_only {
            "/v1/actions?open=1"
        } else {
            "/v1/actions"
        };
        self.call_json(Call::get(path), "actions").await
    }

    /// `POST /v1/actions/{id}/cancel` (row 61, device-op `0x0D`): no delay; the server checks
    /// seniority and the target rule (crypto §26.3.2).
    pub async fn cancel_action(&mut self, action_id: ActionId, confirm: Confirm<'_>) -> Result<()> {
        require_keyless_build()?;
        #[derive(Serialize)]
        struct E {}
        self.require_hardware_native()?;
        self.ensure_fresh().await?;
        let body = self.confirm_body(&confirm, E {})?;
        let approval = match confirm {
            Confirm::ApprovalKey(a) => Some(a),
            Confirm::MasterPassword => None,
        };
        self.op_call_confirmed(
            Method::Post,
            &format!("/v1/actions/{action_id}/cancel"),
            body,
            OpCode::ActionCancel,
            OpTarget::Action(action_id),
            approval,
        )
        .await?;
        Ok(())
    }

    /// `GET /v1/approvals` (row 62): the waiting approvals (never their codes).
    pub async fn approvals(&mut self) -> Result<Vec<Approval>> {
        require_keyless_build()?;
        self.ensure_fresh().await?;
        self.call_json(Call::get("/v1/approvals"), "approvals")
            .await
    }

    /// `POST /v1/approvals/{id}/approve {code}` (row 63, device-op `0x0C`): the owner **typed** the
    /// code shown on the new device and checked its fingerprint. A wrong code answers
    /// `422 approval_code_invalid` (3 end the approval).
    pub async fn approve(
        &mut self,
        approval_id: ApprovalId,
        code: &ApprovalCode,
        confirm: Confirm<'_>,
    ) -> Result<()> {
        require_keyless_build()?;
        #[derive(Serialize)]
        struct C<'a> {
            code: &'a str,
        }
        self.require_hardware_native()?;
        self.ensure_fresh().await?;
        let body = self.confirm_body(
            &confirm,
            C {
                code: code.as_str(),
            },
        )?;
        let approval = match confirm {
            Confirm::ApprovalKey(a) => Some(a),
            Confirm::MasterPassword => None,
        };
        self.op_call_confirmed(
            Method::Post,
            &format!("/v1/approvals/{approval_id}/approve"),
            body,
            OpCode::ApprovalApprove,
            OpTarget::Approval(approval_id),
            approval,
        )
        .await?;
        Ok(())
    }

    /// `POST /v1/approvals/{id}/deny` (row 64, device-op `0x0E`): a click may always deny.
    pub async fn deny(&mut self, approval_id: ApprovalId) -> Result<()> {
        require_keyless_build()?;
        self.ensure_fresh().await?;
        self.op_call(
            Method::Post,
            &format!("/v1/approvals/{approval_id}/deny"),
            b"{}".to_vec(),
            OpCode::ApprovalDeny,
            OpTarget::Approval(approval_id),
        )
        .await?;
        Ok(())
    }

    /// Keyless: starts revoking **another** device (row 18 + `auth_key`, crypto §26.3): the server
    /// answers `202 {action}` and applies it at `not_before` unless cancelled. Keyed accounts use
    /// [`revoke_device`](Self::revoke_device) after the `revoke` step-up.
    pub async fn start_revoke(
        &mut self,
        device_id: DeviceId,
        reason: Option<&str>,
    ) -> Result<Action> {
        require_keyless_build()?;
        #[derive(Serialize)]
        struct B<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            reason: Option<&'a str>,
            auth_key: SecretB64<'a>,
        }
        self.require_hardware_native()?;
        self.ensure_fresh().await?;
        let body = to_body(&B {
            reason,
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
        })?;
        let r = self
            .op_call(
                Method::Post,
                &format!("/v1/devices/{device_id}/revoke"),
                body,
                OpCode::RevokeDevice,
                OpTarget::Device(device_id),
            )
            .await?;
        Ok(wire::parse::<ActionWrap>(&r.body, "revoke action")?.action)
    }

    /// `POST /v1/account/policy {auth_key, mp_max_age_s?, action_delay_s?}` (row 26, keyless form,
    /// api.md §19.1): raising the delay or lowering the MP age applies at once (`200`, the server's
    /// answer as JSON); lowering the delay (`delay_lower`) or raising the MP age (`policy`) starts a
    /// delayed action (`202`).
    pub async fn set_account_policy(
        &mut self,
        mp_max_age_s: Option<i64>,
        action_delay_s: Option<u64>,
    ) -> Result<Outcome<Value>> {
        require_keyless_build()?;
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
            #[serde(skip_serializing_if = "Option::is_none")]
            mp_max_age_s: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            action_delay_s: Option<u64>,
        }
        self.ensure_fresh().await?;
        let body = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
            mp_max_age_s,
            action_delay_s,
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/account/policy",
                body,
                OpCode::AccountPolicy,
                OpTarget::None,
            )
            .await?;
        started_or(r, "policy")
    }

    /// Starts the keyless loosening of the signed account policy (IP-4 Q3, orchestrator decision
    /// 2026-11-25): `POST /v1/account/policy {auth_key, params_hash}` (device-op `0x07`), where
    /// `params_hash` is [`AccountPolicy::params_hash`](crate::policy::AccountPolicy::params_hash)
    /// of `intended` ([`Client::intended_account_policy`]). The server answers `202 {action}`;
    /// when it is `ready`, finish with [`Client::write_account_policy_claimed`].
    pub async fn start_policy_loosening(
        &mut self,
        intended: &crate::policy::AccountPolicy,
    ) -> Result<Action> {
        require_keyless_build()?;
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
            params_hash: String,
        }
        self.ensure_fresh().await?;
        let hash = intended.params_hash();
        let body = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
            params_hash: encode_b64url(&hash),
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/account/policy",
                body,
                OpCode::AccountPolicy,
                OpTarget::ParamsHash(hash),
            )
            .await?;
        match started_or::<Value>(r, "policy loosening")? {
            Outcome::Started(a) => Ok(*a),
            Outcome::Applied(_) => Err(Error::Protocol(
                "a loosening must start a delayed action (202)",
            )),
        }
    }

    /// Registers or replaces this device's `ApprovalSignKP` (row 66, device-op `0x0F`): keyed
    /// accounts after an `approval_key` step-up for this device (`200`, the device), keyless
    /// accounts as the delayed `approval_key` action (`202`). The new key proves possession over the
    /// request's `op` challenge (crypto §26.5); `attestation` is required on keyless accounts
    /// (§26.11).
    ///
    /// `attestation` here was made before the request's challenge existed, so it can only be
    /// evidence that doesn't bind to it (TPM: its context is the row 68 challenge). Evidence that
    /// must carry this request's challenge (Android Key Attestation, Apple App Attest; api rows
    /// 66/69) goes through [`register_approval_key_bound`](Self::register_approval_key_bound).
    pub async fn register_approval_key(
        &mut self,
        approval: &dyn ApprovalSigner,
        attestation: Option<Attestation>,
    ) -> Result<Outcome<DeviceInfo>> {
        self.register_approval_key_bound(|_challenge| async move { Ok((approval, attestation)) })
            .await
    }

    /// [`register_approval_key`](Self::register_approval_key), challenge first (IP-6): the core
    /// fetches the request's `op` challenge and hands it to `make`, which returns the approval key
    /// and the evidence made **over that challenge** (Android: a Keystore key generated with
    /// `setAttestationChallenge(challenge)`; Apple: `attestKey` / `generateAssertion` with a
    /// client-data hash over it). The request is then signed over that same challenge.
    pub async fn register_approval_key_bound<A, F, Fut>(
        &mut self,
        make: F,
    ) -> Result<Outcome<DeviceInfo>>
    where
        A: ApprovalSigner,
        F: FnOnce([u8; 32]) -> Fut,
        Fut: core::future::Future<Output = Result<(A, Option<Attestation>)>>,
    {
        #[derive(Serialize)]
        struct B<'a> {
            #[serde(with = "b64_arr")]
            approval_pk: [u8; 65],
            #[serde(with = "b64_arr")]
            approval_key_sig: [u8; 64],
            #[serde(with = "b64_arr")]
            approval_key_device_sig: [u8; 64],
            auth_key: SecretB64<'a>,
            #[serde(skip_serializing_if = "Option::is_none")]
            attestation: Option<Attestation>,
        }
        self.ensure_fresh().await?;
        let challenge = self.op_challenge().await?;
        let (approval, attestation) = make(challenge).await?;
        let f = approval_key_fields(
            &approval,
            challenge,
            self.device.account_id,
            self.device.device_id,
            &self.signer,
            attestation,
        )
        .await?;
        let body = to_body(&B {
            approval_pk: f.approval_key,
            approval_key_sig: f.approval_key_sig,
            approval_key_device_sig: f.approval_key_device_sig,
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
            attestation: f.attestation,
        })?;
        let me = self.device.device_id;
        let r = self
            .op_send(
                challenge,
                Method::Post,
                &format!("/v1/devices/{me}/approval-key"),
                body,
                OpCode::ApprovalKey,
                OpTarget::Device(me),
                None,
            )
            .await?;
        started_or(r, "approval key")
    }

    /// `POST /v1/devices/{own id}/attest {auth_key, attestation}` (row 69, device-op `0x11`): adds
    /// platform evidence for this device's current keys (a keyed account before a downgrade; a
    /// sign-in-only device becoming an approver, D84). No step-up, no delay. `attestation` was made
    /// before the request's challenge (TPM); for evidence over it see
    /// [`attest_device_bound`](Self::attest_device_bound).
    pub async fn attest_device(&mut self, attestation: Attestation) -> Result<DeviceInfo> {
        self.attest_device_bound(|_challenge| async move { Ok(attestation) })
            .await
    }

    /// [`attest_device`](Self::attest_device), challenge first (IP-6): `make` gets the request's
    /// `op` challenge and returns evidence over it; the request is signed over that same challenge.
    pub async fn attest_device_bound<F, Fut>(&mut self, make: F) -> Result<DeviceInfo>
    where
        F: FnOnce([u8; 32]) -> Fut,
        Fut: core::future::Future<Output = Result<Attestation>>,
    {
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
            attestation: Attestation,
        }
        self.ensure_fresh().await?;
        let challenge = self.op_challenge().await?;
        let attestation = make(challenge).await?;
        let body = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
            attestation,
        })?;
        let me = self.device.device_id;
        let r = self
            .op_send(
                challenge,
                Method::Post,
                &format!("/v1/devices/{me}/attest"),
                body,
                OpCode::Attest,
                OpTarget::Device(me),
                None,
            )
            .await?;
        wire::parse(&r.body, "attest")
    }

    /// Row 68 from a session (`op` context): fetches an `op` challenge as the context and asks the
    /// server for the activation. Returns the activation and the context challenge, which the
    /// following device-op must not reuse (it is only a context).
    pub async fn tpm_attestation_begin(
        &mut self,
        ek_cert: Vec<u8>,
        ek_pub: Vec<u8>,
        ak_public: Vec<u8>,
    ) -> Result<TpmActivation> {
        self.ensure_fresh().await?;
        let context_challenge = self.op_challenge().await?;
        let req = TpmAttestationBegin {
            account_id: self.device.account_id,
            device_id: self.device.device_id,
            context_challenge,
            ek_cert,
            ek_pub,
            ak_public,
        };
        tpm_attestation_begin(&self.transport, &self.config, &req, self.token()).await
    }

    /// Starts a **claim** kind (crypto §26.3: `mp_change`, `kit_regen`, `rotate_keys`): the
    /// operation's endpoint with `{auth_key}` only; nothing is fixed but the kind, because the new
    /// secrets are made at finish (D3). Re-anchors start with [`reanchor`](Self::reanchor);
    /// restores aren't started here (handoff: open question).
    pub async fn start_claim_action(&mut self, kind: ActionKind) -> Result<Action> {
        require_keyless_build()?;
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
        }
        let path = match kind {
            ActionKind::MpChange => "/v1/account/password",
            ActionKind::KitRegen => "/v1/account/recovery-kit",
            ActionKind::RotateKeys => "/v1/account/rotate-keys",
            _ => return Err(Error::Protocol("not a claim kind started this way")),
        };
        self.require_hardware_native()?;
        self.ensure_fresh().await?;
        let body = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
        })?;
        let r = self
            .op_call(Method::Post, path, body, kind.op_code(), OpTarget::None)
            .await?;
        Ok(wire::parse::<ActionWrap>(&r.body, "action")?.action)
    }

    /// Arms the claim of a `ready` action (`mp_change`, `kit_regen`, `rotate_keys`): the device-ops of
    /// the action's kind (the keyed flow, e.g. [`change_master_password`](Self::change_master_password),
    /// [`commit_kit_regen`](Self::commit_kit_regen), [`commit_rotation`](Self::commit_rotation))
    /// carry `action_id` until one is accepted (`2xx`), and the server applies it in place of the
    /// step-up (api.md §19.2, "Finish"). A failed request keeps the claim for the retry. One claim
    /// per op code; arming another of the same kind replaces it. Only this device's own `ready`
    /// claim actions.
    pub fn claim_action(&mut self, action: &Action) -> Result<()> {
        if !action.is_claim() || action.state != ActionState::Ready {
            return Err(Error::Protocol("action is not a ready claim"));
        }
        if action.started_by.device_id != self.device.device_id {
            return Err(Error::Protocol(
                "only the initiating device claims an action",
            ));
        }
        require_keyless_build()?;
        let kind = action
            .kind()
            .ok_or(Error::Protocol("unknown action kind"))?;
        // Re-anchors finish through `reanchor(…, Some(action))`; a restore's claim through
        // `account/commit` isn't specified yet (handoff). A `policy` claim (a loosened signed
        // record) has no endpoint of its own in api §19 yet either (handoff, spec gap).
        if !matches!(
            kind,
            ActionKind::MpChange | ActionKind::KitRegen | ActionKind::RotateKeys
        ) {
            return Err(Error::Protocol("this action kind isn't claimed this way"));
        }
        let mut c = self
            .claim
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let op = kind.op_code();
        c.retain(|(_, o)| *o != op);
        c.push((action.action_id, op));
        Ok(())
    }

    /// Row 67, `POST /v1/account/reanchor {auth_key, vault_id, action_id?}` (device-op `0x10`,
    /// target = the vault): without `action` it starts the keyless `reanchor` action (`202`); with
    /// the `ready` action it finishes it (`200`, the re-anchor is recorded for that vault).
    pub async fn reanchor(
        &mut self,
        vault_id: VaultId,
        action: Option<&Action>,
    ) -> Result<Outcome<Value>> {
        require_keyless_build()?;
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
            vault_id: VaultId,
            #[serde(skip_serializing_if = "Option::is_none")]
            action_id: Option<ActionId>,
        }
        self.require_hardware_native()?;
        self.ensure_fresh().await?;
        let body = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
            vault_id,
            action_id: action.map(|a| a.action_id),
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/account/reanchor",
                body,
                OpCode::Reanchor,
                OpTarget::Vault(vault_id),
            )
            .await?;
        started_or(r, "reanchor")
    }

    /// Keyless `key_add` (rows 20–21 with `auth_key`, crypto §26.6): posts the registration on the
    /// ceremony from [`begin_key_add`](Self::begin_key_add), checks this key answered, then
    /// `security-keys/finish`, which **starts** the delayed `key_add` (the credential stays inactive
    /// until `not_before`).
    pub async fn finish_key_add_keyless(
        &mut self,
        ceremony: &super::Ceremony,
        credential: &Value,
        nickname: &str,
    ) -> Result<Action> {
        require_keyless_build()?;
        #[derive(Serialize)]
        struct B<'a> {
            ceremony_id: &'a str,
            nickname: &'a str,
            auth_key: SecretB64<'a>,
        }
        let (registered, _) =
            super::ceremony::register(&self.transport, &self.config, ceremony, credential).await?;
        self.ensure_fresh().await?;
        let body = to_body(&B {
            ceremony_id: &ceremony.ceremony_id,
            nickname,
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/security-keys/finish",
                body,
                OpCode::SecurityKeyFinish,
                OpTarget::None,
            )
            .await?;
        let action = wire::parse::<ActionWrap>(&r.body, "key add action")?.action;
        // The parameters fixed at start name the key that answered (crypto §26.3); a summary
        // without the fingerprint fails closed (IP-9 review L8).
        if action
            .summary
            .get("credential_fingerprint")
            .and_then(Value::as_str)
            != Some(registered.credential_fingerprint.as_str())
        {
            return Err(Error::RegistrationMismatch);
        }
        Ok(action)
    }

    // --- web sign-in with an approval (crypto §26.4, api.md §19.1 row 8) ----------------------------

    /// Keyless web sign-in, first call: `auth/login` without `approval_id` (the usual §4.3 checks
    /// run first). The server answers `202 {approval}`: show [`PendingApproval::code`] on this page,
    /// poll [`approval_state`](Self::approval_state), then [`login_approved`](Self::login_approved).
    pub async fn login_approval_start(
        &mut self,
        challenge: &super::LoginChallenge,
        params: &crate::kdf::CheckedKdfParams,
        auth_key: &crate::kdf::AuthKey,
    ) -> Result<PendingApproval> {
        require_keyless_build()?;
        #[derive(Deserialize)]
        struct R {
            approval: ApprovalWire,
        }
        let r = self
            .login_request(challenge, params, auth_key, None, None)
            .await?;
        if r.status != 202 {
            return Err(Error::Protocol("expected an approval"));
        }
        let w: R = wire::parse(&r.body, "approval")?;
        let fp = super::key_fingerprint_text(&self.signer.public_key());
        w.approval.into_pending(challenge.challenge_bytes(), &fp)
    }

    /// `GET /v1/approvals/{id}/state` for this device's pending approval (row 65).
    pub async fn approval_state(&self, approval: &PendingApproval) -> Result<ApprovalState> {
        approval_state(&self.transport, &self.config, approval).await
    }

    /// Keyless web sign-in, second call: `auth/login` with `approval_id`, the same challenge, the
    /// `AuthKey` and a fresh device signature, all verified again (api.md §19.1 row 8). Then as
    /// [`login`](Self::login).
    pub async fn login_approved(
        &mut self,
        challenge: super::LoginChallenge,
        approval: &PendingApproval,
        params: &crate::kdf::CheckedKdfParams,
        auth_key: crate::kdf::AuthKey,
        kek: crate::kdf::Kek,
    ) -> Result<()> {
        if challenge.challenge_bytes() != approval.challenge {
            return Err(Error::Protocol("approval bound to another challenge"));
        }
        let r = self
            .login_request(
                &challenge,
                params,
                &auth_key,
                None,
                Some(approval.approval_id),
            )
            .await?;
        self.finish_login(r, params, auth_key, kek)
    }
}

/// `202 {action}` → [`Outcome::Started`], any other 2xx → [`Outcome::Applied`] with the body.
fn started_or<R: serde::de::DeserializeOwned>(
    r: super::transport::Response,
    what: &'static str,
) -> Result<Outcome<R>> {
    if r.status == 202 {
        Ok(Outcome::Started(Box::new(
            wire::parse::<ActionWrap>(&r.body, what)?.action,
        )))
    } else {
        Ok(Outcome::Applied(wire::parse(&r.body, what)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: u8, platform: &str, alg: u8, enrolled_at: i64, revoked: bool) -> DeviceInfo {
        DeviceInfo {
            device_id: DeviceId::from_bytes([id; 16]),
            name: format!("dev {id}"),
            platform: platform.into(),
            enrolled_at,
            last_seen_at: None,
            last_seen_node: None,
            last_mp_login_at: None,
            quick_unlock: false,
            revoked_at: revoked.then_some(1),
            revoke_reason: None,
            current: false,
            sign_alg: Some(alg),
            key_fingerprint: None,
            attested: None,
            approval_key: None,
            approval_pk_sha256: None,
        }
    }

    fn act(kind: &str, by: u8, target: Option<u8>, state: ActionState) -> Action {
        Action {
            action_id: ActionId::from_bytes([by; 16]),
            kind_name: kind.into(),
            target: target.map(|t| vec![t; 16]),
            state,
            started_at: 1,
            not_before: 2,
            claim_until: None,
            started_by: ActionDevice {
                device_id: DeviceId::from_bytes([by; 16]),
                name: String::new(),
                platform: "linux".into(),
            },
            summary: Value::Null,
            ended_at: None,
            ended_by_device: None,
            end_reason: None,
        }
    }

    #[test]
    fn ended_notices_are_key_added_and_own_frozen_within_a_week() {
        let me = DeviceId::from_bytes([1; 16]);
        let ended = |kind: &str, by: u8, reason: Option<&str>, at: i64| {
            let mut a = act(kind, by, None, ActionState::Cancelled);
            a.ended_at = Some(at);
            a.end_reason = reason.map(str::to_owned);
            a
        };
        let now = ENDED_NOTICE_MS + 10;
        let list = [
            ended("mp_change", 1, Some("frozen"), now),
            ended("mp_change", 2, Some("frozen"), now),
            ended("revoke", 2, Some("key_added"), now),
            ended("revoke", 2, Some("key_added"), 9),
            ended("revoke", 1, None, now),
            act("revoke", 2, None, ActionState::Pending),
        ];
        let n = ended_notices(&list, &me, now);
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].end_reason.as_deref(), Some("frozen"));
        assert_eq!(n[0].started_by.device_id, me);
        assert_eq!(n[1].end_reason.as_deref(), Some("key_added"));
    }

    #[test]
    fn seniority_matches_the_server() {
        let id = |n: u8| DeviceId::from_bytes([n; 16]);
        let devices = [
            dev(1, "linux", 2, 10, false),
            dev(2, "android", 2, 20, false),
            dev(3, "extension", 2, 5, false),
            dev(4, "linux", 1, 5, false),
            dev(5, "linux", 2, 5, true),
            dev(6, "cli", 2, 20, false),
        ];
        assert!(is_senior(&devices, &id(1), &id(2)));
        // Strictly earlier.
        assert!(!is_senior(&devices, &id(2), &id(1)));
        assert!(!is_senior(&devices, &id(2), &id(6)));
        assert!(!is_senior(&devices, &id(6), &id(2)));
        // Not native, a software key, revoked, unknown: never senior.
        assert!(!is_senior(&devices, &id(3), &id(1)));
        assert!(!is_senior(&devices, &id(4), &id(1)));
        assert!(!is_senior(&devices, &id(5), &id(1)));
        assert!(!is_senior(&devices, &id(9), &id(1)));
        assert!(!is_senior(&devices, &id(1), &id(9)));
        // No sign_alg (an older server): not senior.
        let mut old = devices.clone();
        old[0].sign_alg = None;
        assert!(!is_senior(&old, &id(1), &id(2)));
    }

    #[test]
    fn frozen_only_by_a_senior_open_revoke() {
        let me = DeviceId::from_bytes([2; 16]);
        let devices = [
            dev(1, "linux", 2, 10, false),
            dev(2, "linux", 2, 20, false),
            dev(3, "linux", 2, 30, false),
            dev(4, "extension", 2, 1, false),
        ];
        let frozen = |list: &[Action]| frozen_here(list, &devices, &me);
        assert!(frozen(&[act("revoke", 1, Some(2), ActionState::Pending)]));
        assert!(!frozen(&[act("revoke", 3, Some(2), ActionState::Pending)]));
        assert!(!frozen(&[act("revoke", 4, Some(2), ActionState::Pending)]));
        assert!(!frozen(&[act(
            "revoke",
            1,
            Some(2),
            ActionState::Cancelled
        )]));
        assert!(!frozen(&[act("revoke", 1, Some(3), ActionState::Pending)]));
        assert!(!frozen(&[act(
            "device_key",
            1,
            Some(2),
            ActionState::Pending
        )]));
    }

    #[test]
    fn cancel_rule_matches_the_server() {
        let id = |n: u8| DeviceId::from_bytes([n; 16]);
        let devices = [
            dev(1, "linux", 2, 10, false),
            dev(2, "linux", 2, 20, false),
            dev(3, "linux", 2, 20, false),
        ];
        let mp = |by| act("mp_change", by, None, ActionState::Pending);
        // Initiator, senior: yes; junior, equal: no.
        assert!(may_cancel(&mp(2), &[mp(2)], &devices, &id(2)));
        assert!(may_cancel(&mp(2), &[mp(2)], &devices, &id(1)));
        assert!(!may_cancel(&mp(1), &[mp(1)], &devices, &id(2)));
        assert!(!may_cancel(&mp(3), &[mp(3)], &devices, &id(2)));
        // A senior target cancels a junior device's revoke of it (D89 item 1).
        let rv = act("revoke", 2, Some(1), ActionState::Pending);
        assert!(may_cancel(&rv, std::slice::from_ref(&rv), &devices, &id(1)));
        // A junior target is frozen: not even its own actions.
        let rv = act("revoke", 1, Some(2), ActionState::Pending);
        let list = [rv.clone(), mp(2)];
        assert!(!may_cancel(&rv, &list, &devices, &id(2)));
        assert!(!may_cancel(&list[1], &list, &devices, &id(2)));
        // An equal-time target is not frozen but not senior either.
        let rv = act("revoke", 3, Some(2), ActionState::Pending);
        assert!(!may_cancel(
            &rv,
            std::slice::from_ref(&rv),
            &devices,
            &id(2)
        ));
        // Ended: no.
        let done = act("mp_change", 2, None, ActionState::Cancelled);
        assert!(!may_cancel(&done, &[], &devices, &id(2)));
    }

    #[test]
    fn action_kinds() {
        for k in ActionKind::ALL {
            assert_eq!(ActionKind::from_name(k.name()), Some(k));
        }
        assert!(ActionKind::MpChange.is_claim() && !ActionKind::Revoke.is_claim());
        assert_eq!(ActionKind::Reanchor.op_code(), OpCode::Reanchor);
    }

    #[test]
    fn action_wire() {
        let j = r#"{"action_id":"AAAAAAAAAAAAAAAAAAAAAA","kind":"revoke","target":"AQEBAQEBAQEBAQEBAQEBAQ",
            "state":"pending","started_at":1,"not_before":2,"claim_until":null,
            "started_by":{"device_id":"AgICAgICAgICAgICAgICAg","name":"laptop","platform":"linux"},
            "summary":{"target_name":"phone"},"ended_at":null,"ended_by_device":null}"#;
        let a: Action = serde_json::from_str(j).unwrap();
        assert_eq!(a.kind(), Some(ActionKind::Revoke));
        assert!(a.is_open() && !a.is_claim());
        assert_eq!(a.target.as_deref(), Some(&[1u8; 16][..]));
        let j2 = j.replace("\"pending\"", "\"paused\"");
        let b: Action = serde_json::from_str(&j2).unwrap();
        assert_eq!(b.state, ActionState::Unknown);
        assert!(!b.is_open());
    }

    #[test]
    fn approval_wire_checks_fingerprint_and_code() {
        let w = ApprovalWire {
            approval_id: ApprovalId::from_bytes([3; 16]),
            code: "7q2m-9xkd".into(),
            expires_at: 9,
            fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
        };
        let p = w.into_pending([1; 32], "1a2b 3c4d 5e6f 7a8b").unwrap();
        assert_eq!(p.code.as_str(), "7Q2M9XKD");
        let w = ApprovalWire {
            approval_id: ApprovalId::from_bytes([3; 16]),
            code: "7Q2M9XKD".into(),
            expires_at: 9,
            fingerprint: "ffff ffff ffff ffff".into(),
        };
        assert!(w.into_pending([1; 32], "1a2b 3c4d 5e6f 7a8b").is_err());
    }

    #[test]
    fn action_id_injection() {
        let id = ActionId::from_bytes([0; 16]);
        assert_eq!(
            inject_action_id(b"{}", &id).unwrap(),
            br#"{"action_id":"AAAAAAAAAAAAAAAAAAAAAA"}"#
        );
        assert_eq!(
            inject_action_id(br#"{"a":1}"#, &id).unwrap(),
            br#"{"action_id":"AAAAAAAAAAAAAAAAAAAAAA","a":1}"#
        );
        assert!(inject_action_id(b"[]", &id).is_err());
    }

    #[test]
    fn attestation_wire() {
        let a = Attestation::AndroidKey(AndroidKeyEvidence {
            sign_key_chain: vec![vec![1, 2], vec![3]],
            approval_key_chain: None,
        });
        let j = serde_json::to_value(&a).unwrap();
        assert_eq!(j["format"], "android-key");
        assert_eq!(j["sign_key_chain"][0], "AQI");
        assert!(j.get("approval_key_chain").is_none());
        let back: Attestation = serde_json::from_value(j).unwrap();
        assert_eq!(back, a);
        let t = Attestation::Tpm(TpmEvidence {
            attestation_id: "att".into(),
            activation_secret: vec![9],
            ek_cert: vec![1],
            intermediates: vec![],
            sign_key: TpmCertified {
                public_area: vec![1],
                certify_info: vec![2],
                signature: vec![3],
            },
            approval_key: None,
        });
        let j = serde_json::to_value(&t).unwrap();
        assert_eq!(j["format"], "tpm");
        assert_eq!(serde_json::from_value::<Attestation>(j).unwrap(), t);
    }
}
