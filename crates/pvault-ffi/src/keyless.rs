//! Keyless mode and the install policy for the apps (crypto.md §26, api.md §19, install-policy.md):
//! bindings only, the logic is in `pvault_core::{client::keyless, policy}`.
//!
//! - [`ApprovalKey`]: the device's `ApprovalSignKP` (iOS: Secure Enclave with a fresh `LAContext`
//!   per use; Android: Keystore with `setUserAuthenticationParameters(0, …)`), implemented by the app.
//!   Unlike [`DeviceKey`](crate::signer::DeviceKey) the platform prompts **inside** `sign`.
//! - On [`VaultClient`]: approvals (list, approve with the typed code, deny), delayed actions (list,
//!   cancel), approval-key registration, platform attestation, the effective policy.
//! - Free functions: the compiled anchors, the approval-code format, the server pin.

use std::sync::Arc;

use p256::ecdsa::signature::Verifier as _;
use pvault_core::client::{
    Action, ActionState, Approval, ApprovalSigner, ApprovalState, Attestation, Confirm, DeviceInfo,
    Outcome, SignFuture, ended_notices, frozen_here, may_cancel,
};
use pvault_core::device::ApprovalCode;
use pvault_core::device::local_tags::TagKey;
use pvault_core::encoding::{ActionId, ApprovalId, DeviceId};
use pvault_core::policy::{AccountMode, EffectivePolicy, ModeNotice};

use crate::client::VaultClient;
use crate::error::{PvaultError, Result, SIGNER_CODE_PREFIX};
use crate::signer::{KeyError, normalise_public_key, normalise_signature};

/// The device's approval key (crypto §26.5), implemented by the app. `sign` runs the per-use local
/// check (biometric / device credential / PIN) itself, on a background thread of this crate.
#[uniffi::export(with_foreign)]
pub trait ApprovalKey: Send + Sync {
    /// The public key: 65 B uncompressed SEC1, or X.509 `SubjectPublicKeyInfo` DER.
    fn public_key(&self) -> Vec<u8>;
    /// Prompts the user and signs `message` with ECDSA P-256 over SHA-256 (DER or 64 B `r ‖ s`).
    fn sign(&self, message: Vec<u8>) -> core::result::Result<Vec<u8>, KeyError>;
}

/// Platform evidence made over a request's own `op` challenge (IP-6; api.md rows 66/69, crypto
/// §26.11), implemented by the app. The core fetches the challenge first and calls
/// [`evidence`](Self::evidence) with it before anything is signed; the request is then signed over
/// that same challenge. Android generates the approval key here with
/// `setAttestationChallenge(challenge)` and returns the chains; Apple runs `attestKey` /
/// `generateAssertion` over a client-data hash of it. Called on a background thread of this crate.
#[uniffi::export(with_foreign)]
pub trait AttestationSource: Send + Sync {
    /// The evidence JSON (`{"format": "android-key", …}`) over `challenge` (32 B), or `None` when
    /// there is none to give (a keyed account that doesn't attest).
    fn evidence(&self, challenge: Vec<u8>) -> core::result::Result<Option<String>, KeyError>;
}

/// Where the app keeps this device's trusted key set (D88 chain of trust, crypto §8.2; D95), as
/// opaque bytes: a private app file or a database row, one per signed-in account. Optional
/// ([`VaultClient::set_trusted_set_store`]); without it the set lives in memory for one call.
///
/// The bytes are `KEK`-tagged by the core (the same tag as the Linux daemon's `trusted-keys.json`,
/// crypto §26.5.1): the app only stores them. Bytes the core doesn't accept (edited, planted, or
/// tagged under an older master password) count as none, so nothing is trusted from storage alone.
/// Called on a background thread of this crate while the vault is unlocked; keep it short.
/// Delete the stored bytes at sign-out.
#[uniffi::export(with_foreign)]
pub trait TrustedSetStore: Send + Sync {
    /// The stored bytes, or `None` when nothing is stored. An error means "can't read now":
    /// nothing is trusted from the store and nothing is written in that call.
    fn load(&self) -> core::result::Result<Option<Vec<u8>>, KeyError>;
    /// Replaces the stored bytes (write atomically: a torn write is refused later, not trusted).
    fn save(&self, bytes: Vec<u8>) -> core::result::Result<(), KeyError>;
}

/// Adapts [`TrustedSetStore`] to the core's raw-bytes side of the tagged store.
pub(crate) struct ForeignTrustedBytes(pub(crate) Arc<dyn TrustedSetStore>);

impl pvault_core::client::TrustedSetBytes for ForeignTrustedBytes {
    fn load(&self) -> core::result::Result<Option<Vec<u8>>, String> {
        self.0.load().map_err(|e| e.to_string())
    }

    fn save(&self, bytes: &[u8]) -> core::result::Result<(), String> {
        self.0.save(bytes.to_vec()).map_err(|e| e.to_string())
    }
}

/// The tag key of this unlock (its `KEK`, account and device), or `None` while locked.
pub(crate) fn trusted_set_key(g: &crate::client::Inner) -> Option<TagKey> {
    let kek = g.kek.as_ref()?;
    let st = g.client.device_state();
    Some(TagKey::derive(
        kek,
        st.account_id.as_bytes(),
        st.device_id.as_bytes(),
    ))
}

fn evidence_from(
    source: &dyn AttestationSource,
    challenge: [u8; 32],
) -> pvault_core::client::Result<Option<Attestation>> {
    source
        .evidence(challenge.to_vec())
        .map_err(PvaultError::from)
        .and_then(attestation)
        .map_err(to_core)
}

fn to_core(e: PvaultError) -> pvault_core::client::Error {
    pvault_core::client::Error::Signer(format!("{SIGNER_CODE_PREFIX}{} {e}", e.code()))
}

/// Adapts [`ApprovalKey`] to the core's [`ApprovalSigner`]: SEC1 public key, P1363 low-S signature
/// checked against the key before it is sent.
pub(crate) struct ForeignApprovalSigner {
    key: Arc<dyn ApprovalKey>,
    verifying: p256::ecdsa::VerifyingKey,
    public: [u8; 65],
}

impl ForeignApprovalSigner {
    pub(crate) fn new(key: Arc<dyn ApprovalKey>) -> Result<Self> {
        let verifying = normalise_public_key(&key.public_key())?;
        let public: [u8; 65] = verifying
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .map_err(|_| PvaultError::key("bad_public_key", "not an uncompressed P-256 point"))?;
        Ok(Self {
            key,
            verifying,
            public,
        })
    }

    fn sign_checked(&self, message: &[u8]) -> Result<[u8; 64]> {
        let raw = self.key.sign(message.to_vec())?;
        let sig = normalise_signature(&raw)?;
        self.verifying.verify(message, &sig).map_err(|_| {
            PvaultError::key(
                "bad_signature",
                "the approval key's signature does not verify with its public key",
            )
        })?;
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig.to_bytes());
        Ok(out)
    }
}

impl ApprovalSigner for ForeignApprovalSigner {
    fn public_key(&self) -> [u8; 65] {
        self.public
    }

    fn sign_async<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        Box::pin(core::future::ready(
            self.sign_checked(message).map_err(to_core),
        ))
    }
}

// --- records ----------------------------------------------------------------------------------------

/// A delayed action (api.md §19.2), for the banner with **Cancel**.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ActionInfo {
    /// Id (16 B).
    pub action_id: Vec<u8>,
    /// `revoke`, `mp_change`, `key_add`, …
    pub kind: String,
    /// `pending`, `ready`, `applied`, `finished`, `cancelled`, `superseded`, `expired`, `unknown`.
    pub state: String,
    /// Target bytes (device id, credential id, vault id), if any.
    pub target: Option<Vec<u8>>,
    /// Started (ms).
    pub started_at_ms: i64,
    /// Earliest effect (ms).
    pub not_before_ms: i64,
    /// Claim window end (ms), claim kinds.
    pub claim_until_ms: Option<i64>,
    /// The initiating device's name.
    pub started_by_name: String,
    /// Its platform.
    pub started_by_platform: String,
    /// The per-kind summary as JSON (display only).
    pub summary_json: String,
    /// Still open (pending or ready).
    pub open: bool,
    /// This device started it.
    pub started_here: bool,
    /// This device may cancel it (`pvault_core::client::may_cancel`, D89 item 1: also a senior
    /// target). The server also needs this device to be an attested approver, so `true` can still
    /// be refused.
    pub can_cancel: bool,
    /// This device may finish it now: its own claim, ready, and this device isn't frozen.
    pub can_finish: bool,
    /// An open claim of this device that it can't finish because it is frozen (D89 item 2: an
    /// older device is removing it); it expires unless that removal is cancelled.
    pub frozen_claim: bool,
    /// Why it ended (`key_added`, `frozen`, …), for an ended action.
    pub end_reason: Option<String>,
    /// Ended (ms).
    pub ended_at_ms: Option<i64>,
}

/// The banners' data (D89): the open actions, the ended ones worth a notice
/// (`pvault_core::client::ended_notices`) and whether this device is frozen
/// (`pvault_core::client::frozen_here`: it can't approve, cancel, start or finish anything).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ActionBoard {
    /// Open actions.
    pub open: Vec<ActionInfo>,
    /// Ended actions to show once as a notice (`end_reason` `key_added` or `frozen`).
    pub notices: Vec<ActionInfo>,
    /// This device is the target of an open `revoke` started by a senior device.
    pub frozen: bool,
}

fn state_name(s: ActionState) -> &'static str {
    match s {
        ActionState::Pending => "pending",
        ActionState::Ready => "ready",
        ActionState::Applied => "applied",
        ActionState::Finished => "finished",
        ActionState::Cancelled => "cancelled",
        ActionState::Superseded => "superseded",
        ActionState::Expired => "expired",
        ActionState::Unknown => "unknown",
    }
}

/// An action as this device sees it among `list` with the account's `devices` (the D89 rules are
/// the core's, as the server's).
pub(crate) fn action_info(
    a: &Action,
    me: &DeviceId,
    list: &[Action],
    devices: &[DeviceInfo],
) -> ActionInfo {
    let started_here = a.started_by.device_id == *me;
    let frozen = frozen_here(list, devices, me);
    ActionInfo {
        open: a.is_open(),
        action_id: a.action_id.as_bytes().to_vec(),
        kind: a.kind_name.clone(),
        state: state_name(a.state).to_owned(),
        target: a.target.clone(),
        started_at_ms: a.started_at,
        not_before_ms: a.not_before,
        claim_until_ms: a.claim_until,
        started_by_name: a.started_by.name.clone(),
        started_by_platform: a.started_by.platform.clone(),
        summary_json: a.summary.to_string(),
        started_here,
        can_cancel: may_cancel(a, list, devices, me),
        can_finish: started_here && a.is_claim() && a.state == ActionState::Ready && !frozen,
        frozen_claim: a.is_open() && started_here && frozen && a.is_claim(),
        end_reason: a.end_reason.clone(),
        ended_at_ms: a.ended_at,
    }
}

/// The board of [`VaultClient::action_board`] from `GET /v1/actions` (all) and `GET /v1/devices`.
pub(crate) fn action_board(
    list: &[Action],
    devices: &[DeviceInfo],
    me: &DeviceId,
    now_ms: i64,
) -> ActionBoard {
    ActionBoard {
        open: list
            .iter()
            .filter(|a| a.is_open())
            .map(|a| action_info(a, me, list, devices))
            .collect(),
        notices: ended_notices(list, me, now_ms)
            .into_iter()
            .map(|a| action_info(a, me, list, devices))
            .collect(),
        frozen: frozen_here(list, devices, me),
    }
}

/// An action this device just started (not frozen: the server refuses a frozen device's start).
fn started_info(a: &Action, me: &DeviceId) -> ActionInfo {
    action_info(a, me, std::slice::from_ref(a), &[])
}

/// A waiting approval as an approving device sees it (never the code, crypto §26.4).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ApprovalInfo {
    /// Id (16 B).
    pub approval_id: Vec<u8>,
    /// `enrol` or `web_login`.
    pub kind: String,
    /// The new device's name.
    pub device_name: String,
    /// Its platform.
    pub device_platform: String,
    /// Its key fingerprint, to compare with the new side.
    pub fingerprint: String,
    /// The requesting peer (node name or address).
    pub peer: String,
    /// Expiry (ms).
    pub expires_at_ms: i64,
    /// The fixed warning the screen shows.
    pub warning: String,
    /// When the request was made (ms), for the approval card.
    pub created_at_ms: i64,
    /// This device's own peer as the server saw it, shown next to `peer` (IP-9 weakness 4, D97);
    /// empty when the server did not say.
    pub viewer_peer: String,
    /// The peer warning the screen shows in red when the request comes from a network none of the
    /// account's devices has used (`APPROVAL_PEER_WARNING`).
    pub peer_warning: Option<String>,
}

impl From<Approval> for ApprovalInfo {
    fn from(a: Approval) -> Self {
        let peer_warning = a.peer_warning().map(str::to_owned);
        Self {
            approval_id: a.approval_id.as_bytes().to_vec(),
            kind: a.kind,
            device_name: a.device.name,
            device_platform: a.device.platform,
            fingerprint: a.device.fingerprint,
            peer: a.peer,
            expires_at_ms: a.expires_at,
            warning: pvault_core::client::APPROVAL_WARNING.to_owned(),
            created_at_ms: a.created_at,
            viewer_peer: a.viewer_peer.unwrap_or_default(),
            peer_warning,
        }
    }
}

/// The policy the app applies (install-policy.md §8, `pvault_core::policy::effective`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyInfo {
    /// The account is in keyless mode (build, signed record and server agree).
    pub keyless: bool,
    /// `none`, `not_confirmed` ("account mode not confirmed") or `refused_by_build`.
    pub mode_notice: String,
    /// This build allows keyless mode.
    pub allow_keyless: bool,
    /// Minimum MP strength, bits.
    pub mp_min_bits: u32,
    /// MP re-entry interval, seconds.
    pub mp_max_age_s: u64,
    /// `all`, `mobile_only`, `none`.
    pub quick_unlock: String,
    /// Minimum PIN length on this platform.
    pub pin_min: u32,
    /// Wrong PINs before the quick-unlock record is wiped.
    pub pin_tries: u32,
    /// Idle lock, seconds.
    pub idle_lock_s: u32,
    /// Clipboard clear, seconds.
    pub clipboard_clear_s: u32,
    /// Mobile background lock, seconds.
    pub mobile_bg_lock_s: u32,
    /// Paste / clipboard sync.
    pub paste: bool,
    /// Passkey provider.
    pub passkeys: bool,
    /// Autofill of cards and identities.
    pub fill_cards_ids: bool,
    /// Record fields ignored (looser than the build, or malformed): names, for the log.
    pub ignored: Vec<String>,
}

impl PolicyInfo {
    fn from_effective(e: &EffectivePolicy, platform: pvault_core::client::Platform) -> Self {
        Self {
            keyless: e.mode == AccountMode::Keyless,
            mode_notice: match e.mode_notice {
                ModeNotice::None => "none",
                ModeNotice::NotConfirmed => "not_confirmed",
                ModeNotice::RefusedByBuild => "refused_by_build",
            }
            .to_owned(),
            allow_keyless: e.allow_keyless,
            mp_min_bits: e.mp_min_bits,
            mp_max_age_s: e.mp_max_age_s,
            quick_unlock: e.quick_unlock.as_str().to_owned(),
            pin_min: e.pin_min_for(platform),
            pin_tries: e.pin_tries,
            idle_lock_s: e.idle_lock_s,
            clipboard_clear_s: e.clipboard_clear_s,
            mobile_bg_lock_s: e.mobile_bg_lock_s,
            paste: e.paste,
            passkeys: e.passkeys,
            fill_cards_ids: e.fill_cards_ids,
            ignored: e.ignored.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

// --- free functions ---------------------------------------------------------------------------------

/// What [`VaultClient::device_key_swap_check`] found (`pvault_core::client::KeySwap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeySwapOutcome {
    /// The server holds the new key; the client signs with it now.
    Applied,
    /// The server holds the old key and the request's window has passed: drop the new key.
    NotApplied,
    /// The server holds the old key, but the request may still land: keep both, ask later.
    Undecided,
    /// The server names neither key: keep both; the user may drop the new one (or re-enrol).
    Neither,
}

/// How long a row-69 key replacement without an answer stays undecided, from when its challenge
/// arrived (ms, `pvault_core::client::KEY_SWAP_SETTLE_MS`): for a pending key recorded before the
/// request, if the app never got to store the client's own time.
#[uniffi::export]
pub fn key_swap_settle_ms() -> u64 {
    pvault_core::client::KEY_SWAP_SETTLE_MS
}

/// The policy of this build alone (its compiled anchors, install-policy.md §1 kind C), before any
/// account or server value is known.
#[uniffi::export]
pub fn compiled_policy(platform: crate::transport::AppPlatform) -> PolicyInfo {
    let e = pvault_core::policy::effective(&pvault_core::policy::COMPILED, None, None, None);
    PolicyInfo::from_effective(&e, platform.core())
}

/// SHA-256 (hex) of this build's client anchors (install-policy.md §4): compare with the server's
/// `client_anchor_sha256` to show the one-time "built with a different policy" notice.
#[uniffi::export]
pub fn client_anchor_sha256() -> String {
    pvault_core::policy::COMPILED.anchor_sha256_hex()
}

/// Normalises a typed approval code (Crockford: case, `I`/`L` → 1, `O` → 0, spaces and hyphens
/// dropped) to its 8 canonical characters; `approval_code_malformed` otherwise.
#[uniffi::export]
pub fn approval_code_normalise(typed: String) -> Result<String> {
    Ok(code(&typed)?.as_str().to_owned())
}

/// Whether this build pins the server's addresses (api.md §21.3). Without a pin the app relies on
/// Web PKI alone and has no route to check.
#[uniffi::export]
pub fn server_pinned() -> bool {
    pvault_core::deployment::PINNED
}

/// The `android-key` evidence JSON (crypto §26.11) for [`AttestationSource::evidence`]: the
/// Keystore certificate chains (DER, leaf first, as `KeyStore.getCertificateChain`) of the device key
/// and, when one is registered, the approval key.
#[uniffi::export]
pub fn android_key_evidence_json(
    sign_key_chain: Vec<Vec<u8>>,
    approval_key_chain: Option<Vec<Vec<u8>>>,
) -> Result<String> {
    let att = Attestation::AndroidKey(pvault_core::client::AndroidKeyEvidence {
        sign_key_chain,
        approval_key_chain,
    });
    serde_json::to_string(&att).map_err(|e| PvaultError::internal(e.to_string()))
}

/// The server addresses this build pins (api.md §21.3), as text (`100.64.0.10`,
/// `fd7a:115c:a1e0::a`): none, one or both. The mobile route check (§2 check (3)) requires each of
/// them to be routed into the VPN; it isn't called when this is empty (the route check is then
/// `none`).
#[uniffi::export]
pub fn pinned_addresses() -> Vec<String> {
    let v4 = pvault_core::deployment::SERVER_IPV4.map(|a| std::net::Ipv4Addr::from(a).to_string());
    let v6 = pvault_core::deployment::SERVER_IPV6.map(|a| std::net::Ipv6Addr::from(a).to_string());
    v4.into_iter().chain(v6).collect()
}

/// The route check of this build: `tailscale`, `vpn:<interface>` or `none` (api.md §21.3). With
/// `none` the app's route check isn't called.
#[uniffi::export]
pub fn route_check() -> String {
    pvault_core::deployment::ROUTE_CHECK.to_profile_value()
}

fn code(typed: &str) -> Result<ApprovalCode> {
    ApprovalCode::parse(typed).map_err(|e| {
        PvaultError::invalid(
            e.code(),
            "an approval code is 8 characters (letters and digits)",
        )
    })
}

fn action_id(b: &[u8]) -> Result<ActionId> {
    <[u8; 16]>::try_from(b)
        .map(ActionId::from_bytes)
        .map_err(|_| PvaultError::bad("an action id is 16 bytes"))
}

fn approval_id(b: &[u8]) -> Result<ApprovalId> {
    <[u8; 16]>::try_from(b)
        .map(ApprovalId::from_bytes)
        .map_err(|_| PvaultError::bad("an approval id is 16 bytes"))
}

pub(crate) fn attestation(json: Option<String>) -> Result<Option<Attestation>> {
    json.map(|j| {
        serde_json::from_str(&j).map_err(|_| PvaultError::bad("attestation: not the evidence JSON"))
    })
    .transpose()
}

pub(crate) fn approval_state_name(s: ApprovalState) -> String {
    match s {
        ApprovalState::Waiting => "waiting",
        ApprovalState::Approved => "approved",
        ApprovalState::Denied => "denied",
        ApprovalState::Expired => "expired",
        ApprovalState::Used => "used",
        ApprovalState::Unknown => "unknown",
    }
    .to_owned()
}

#[uniffi::export]
impl VaultClient {
    /// Sets (or with `None` clears) where the trusted key set is kept between calls (D95,
    /// `TrustedSetStore`). Set it once after the client is made, before the first
    /// [`effective_policy`](Self::effective_policy); without it the set lives in memory per call.
    pub fn set_trusted_set_store(&self, store: Option<Arc<dyn TrustedSetStore>>) {
        *self
            .trusted_set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = store;
    }

    /// `GET /v1/approvals`: devices waiting for this device's approval.
    pub async fn approvals(&self) -> Result<Vec<ApprovalInfo>> {
        self.op(move |mut g| async move {
            Ok(g.client
                .approvals()
                .await?
                .into_iter()
                .map(ApprovalInfo::from)
                .collect())
        })
        .await
    }

    /// Approves with the code the owner **typed** from the new device (crypto §26.4), confirmed by
    /// the approval key's per-use check, or, with `approval_key = None`, by the master password of
    /// this unlock (`mp_entry_required` after a quick unlock).
    pub async fn approve(
        &self,
        approval_id: Vec<u8>,
        typed_code: String,
        approval_key: Option<Arc<dyn ApprovalKey>>,
    ) -> Result<()> {
        let id = self::approval_id(&approval_id)?;
        let code = self::code(&typed_code)?;
        let signer = approval_key.map(ForeignApprovalSigner::new).transpose()?;
        self.op(move |mut g| async move {
            let confirm = match &signer {
                Some(s) => Confirm::ApprovalKey(s),
                None => Confirm::MasterPassword,
            };
            Ok(g.client.approve(id, &code, confirm).await?)
        })
        .await
    }

    /// Denies an approval (a click may always deny).
    pub async fn deny(&self, approval_id: Vec<u8>) -> Result<()> {
        let id = self::approval_id(&approval_id)?;
        self.op(move |mut g| async move { Ok(g.client.deny(id).await?) })
            .await
    }

    /// `GET /v1/actions`: delayed actions (all, or only the open ones).
    pub async fn actions(&self, open_only: bool) -> Result<Vec<ActionInfo>> {
        self.op(move |mut g| async move {
            let me = g.client.device_state().device_id;
            let list = g.client.actions(open_only).await?;
            let devices = g.client.devices().await?;
            Ok(list
                .iter()
                .map(|a| action_info(a, &me, &list, &devices))
                .collect())
        })
        .await
    }

    /// The banners (D89): `GET /v1/actions` (all) and `GET /v1/devices`, judged by the core's
    /// seniority, freezing and notice rules.
    pub async fn action_board(&self) -> Result<ActionBoard> {
        self.op(move |mut g| async move {
            let me = g.client.device_state().device_id;
            let list = g.client.actions(false).await?;
            let devices = g.client.devices().await?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            Ok(action_board(&list, &devices, &me, now))
        })
        .await
    }

    /// Cancels a delayed action (no delay; the server checks seniority, crypto §26.3.2), confirmed
    /// like [`approve`](Self::approve).
    pub async fn cancel_action(
        &self,
        action_id: Vec<u8>,
        approval_key: Option<Arc<dyn ApprovalKey>>,
    ) -> Result<()> {
        let id = self::action_id(&action_id)?;
        let signer = approval_key.map(ForeignApprovalSigner::new).transpose()?;
        self.op(move |mut g| async move {
            let confirm = match &signer {
                Some(s) => Confirm::ApprovalKey(s),
                None => Confirm::MasterPassword,
            };
            Ok(g.client.cancel_action(id, confirm).await?)
        })
        .await
    }

    /// Registers or replaces this device's approval key (row 66): on a keyed account after an
    /// `ApprovalKey` step-up (returns `None`); on a keyless account it starts the delayed
    /// `approval_key` action (returns it). `attestation_json`: the platform evidence
    /// (`{"format": "android-key", …}`), required on keyless accounts.
    pub async fn register_approval_key(
        &self,
        approval_key: Arc<dyn ApprovalKey>,
        attestation_json: Option<String>,
    ) -> Result<Option<ActionInfo>> {
        let signer = ForeignApprovalSigner::new(approval_key)?;
        let att = attestation(attestation_json)?;
        self.op(move |mut g| async move {
            let me = g.client.device_state().device_id;
            Ok(match g.client.register_approval_key(&signer, att).await? {
                Outcome::Applied(_) => None,
                Outcome::Started(a) => Some(started_info(&a, &me)),
            })
        })
        .await
    }

    /// [`register_approval_key`](Self::register_approval_key), challenge first (IP-6): `source` is
    /// called with the request's `op` challenge before anything is signed (Android: it generates
    /// the approval key with that attestation challenge and returns both chains); `approval_key`'s
    /// public key is read only after that, so it may name the key `source` just made.
    pub async fn register_approval_key_bound(
        &self,
        approval_key: Arc<dyn ApprovalKey>,
        source: Arc<dyn AttestationSource>,
    ) -> Result<Option<ActionInfo>> {
        self.op(move |mut g| async move {
            let out = g
                .client
                .register_approval_key_bound(|challenge| {
                    let r = evidence_from(&*source, challenge).and_then(|att| {
                        let signer = ForeignApprovalSigner::new(approval_key).map_err(to_core)?;
                        Ok((signer, att))
                    });
                    core::future::ready(r)
                })
                .await?;
            let me = g.client.device_state().device_id;
            Ok(match out {
                Outcome::Applied(_) => None,
                Outcome::Started(a) => Some(started_info(&a, &me)),
            })
        })
        .await
    }

    /// [`attest_device`](Self::attest_device), challenge first (IP-6): `source` is called with
    /// the request's `op` challenge and must return evidence over it.
    pub async fn attest_device_bound(&self, source: Arc<dyn AttestationSource>) -> Result<()> {
        self.op(move |mut g| async move {
            g.client
                .attest_device_bound(|challenge| {
                    core::future::ready(evidence_from(&*source, challenge).and_then(|att| {
                        att.ok_or(pvault_core::client::Error::Protocol(
                            "the platform gave no attestation",
                        ))
                    }))
                })
                .await?;
            Ok(())
        })
        .await
    }

    /// Row 69 with a key rotation (D92 Q-A, Android): a device whose current key has no chain made
    /// with a current request's challenge (a phone enrolled before IP-6) becomes attested by
    /// replacing that key. `source` gets the request's `op` challenge and makes a **fresh** device
    /// key with it (`setAttestationChallenge`), returning its `android-key` evidence; `new_key`'s
    /// public key is read only after that, so it may name the key `source` just made. The current
    /// key signs the handover. On success the client signs with `new_key`: persist the device
    /// state and the new key's alias, then delete the old key. The server drops the device's
    /// approval key (register a fresh one); other sessions end.
    pub async fn attest_device_rotating(
        &self,
        new_key: Arc<dyn crate::signer::DeviceKey>,
        source: Arc<dyn AttestationSource>,
    ) -> Result<()> {
        self.op(move |mut g| async move {
            g.client
                .attest_device_rotating(|challenge| {
                    let r = evidence_from(&*source, challenge).and_then(|att| {
                        let att = att.ok_or(pvault_core::client::Error::Protocol(
                            "the platform gave no attestation",
                        ))?;
                        let signer = crate::signer::ForeignSigner::new(new_key).map_err(to_core)?;
                        Ok((signer, att))
                    });
                    core::future::ready(r)
                })
                .await?;
            Ok(())
        })
        .await
    }

    /// When the last [`attest_device_rotating`](Self::attest_device_rotating) stops being
    /// undecided (device clock, ms; review M2, round 4): persist it with the pending key after a
    /// `device_key_swap_unknown`, and pass it to [`device_key_swap_check`](Self::device_key_swap_check).
    /// `None` before any replacement in this client.
    pub async fn key_swap_undecided_until(&self) -> Result<Option<u64>> {
        self.op(move |g| async move { Ok(g.client.key_swap_undecided_until()) })
            .await
    }

    /// After [`attest_device_rotating`](Self::attest_device_rotating) failed with
    /// `device_key_swap_unknown` (both keys kept): asks the server which key it has for this device
    /// (review M2). `undecided_until` is the persisted
    /// [`key_swap_undecided_until`](Self::key_swap_undecided_until). `Applied`: the client now
    /// signs with `new_key` (persist the device state, then delete the old key). `NotApplied`:
    /// the new key may be deleted. `Undecided` and `Neither`: keep both keys. An error (the list
    /// unreadable) decides nothing either, and is never a verification error, so it doesn't lock.
    pub async fn device_key_swap_check(
        &self,
        new_key: Arc<dyn crate::signer::DeviceKey>,
        undecided_until: u64,
    ) -> Result<KeySwapOutcome> {
        self.op(move |mut g| async move {
            let signer = crate::signer::ForeignSigner::new(new_key)?;
            let pk = pvault_core::client::DeviceSigner::public_key(&signer);
            let (state, _) = g.client.device_key_swap_state(&pk, undecided_until).await?;
            Ok(match state {
                pvault_core::client::KeySwap::Applied => {
                    g.client.adopt_device_key(signer)?;
                    KeySwapOutcome::Applied
                }
                pvault_core::client::KeySwap::NotApplied => KeySwapOutcome::NotApplied,
                pvault_core::client::KeySwap::Undecided => KeySwapOutcome::Undecided,
                pvault_core::client::KeySwap::Neither => KeySwapOutcome::Neither,
            })
        })
        .await
    }

    /// Signs with `new_key` from now on (a P-256 key only). For a key replacement whose answer
    /// was lost: only once the server was seen to hold the key, e.g. a login it signed was
    /// accepted. Persist the device state after.
    pub async fn adopt_device_key(&self, new_key: Arc<dyn crate::signer::DeviceKey>) -> Result<()> {
        self.op(move |mut g| async move {
            let signer = crate::signer::ForeignSigner::new(new_key)?;
            g.client.adopt_device_key(signer)?;
            Ok(())
        })
        .await
    }

    /// Adds platform evidence for this device's current keys (row 69; D84: a sign-in-only device
    /// becomes an approver).
    pub async fn attest_device(&self, attestation_json: String) -> Result<()> {
        let att = attestation(Some(attestation_json))?
            .ok_or_else(|| PvaultError::bad("attestation missing"))?;
        self.op(move |mut g| async move {
            g.client.attest_device(att).await?;
            Ok(())
        })
        .await
    }

    /// The effective policy (install-policy.md §8): reads `GET /v1/meta` and `GET /v1/session`,
    /// vets the signed record against the remembered one with the loosening evidence the core
    /// resolves (`Client::policy_evidence`, IP-9 review M2: the keyless `policy` action, or an
    /// account event checked against the keys this phone trusts; an unproven loosening keeps the
    /// remembered value; persist the device state afterwards), and combines them with the build's
    /// anchors. An event is checked against the keys this phone trusts: the set kept through
    /// [`set_trusted_set_store`](Self::set_trusted_set_store) (`KEK`-tagged, D95), or without one
    /// the entries it added itself only, for this call. D93: the phone writes no trust from a
    /// registration it didn't receive from the authenticator.
    pub async fn effective_policy(&self) -> Result<PolicyInfo> {
        let hook = self.trusted_set_store();
        self.op(move |mut g| async move {
            let meta = g.client.meta().await?;
            let session = g.client.session_info().await?;
            // IP-9 weakness 3 (D97): key removals are proven per key, with the same store.
            let (evidence, removals) = match (hook, trusted_set_key(&g)) {
                (Some(hook), Some(key)) => {
                    let bytes = ForeignTrustedBytes(hook);
                    let store = pvault_core::client::TaggedTrustedKeyStore::new(&bytes, key);
                    let e = Box::pin(g.client.policy_evidence(&store)).await;
                    (e, Box::pin(g.client.key_removal_proofs(&store)).await)
                }
                _ => {
                    let store = pvault_core::client::MemoryTrustedKeyStore::default();
                    let e = Box::pin(g.client.policy_evidence(&store)).await;
                    (e, Box::pin(g.client.key_removal_proofs(&store)).await)
                }
            };
            g.client
                .vet_account_policy_proofs(evidence.as_ref(), &removals)?;
            let platform = g.client.device_state().platform;
            let e = g
                .client
                .effective_policy(meta.policy.as_ref(), Some(&session.policy));
            Ok(PolicyInfo::from_effective(&e, platform))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_core::encoding::encode_b64url;
    use serde_json::json;

    fn device(n: u8, enrolled_at: i64) -> DeviceInfo {
        serde_json::from_value(json!({
            "device_id": encode_b64url(&[n; 16]), "name": format!("dev {n}"), "platform": "android",
            "enrolled_at": enrolled_at, "quick_unlock": true, "current": n == 2, "sign_alg": 2
        }))
        .unwrap()
    }

    fn action(id: u8, kind: &str, by: u8, target: Option<u8>, state: &str) -> Action {
        serde_json::from_value(json!({
            "action_id": encode_b64url(&[id; 16]), "kind": kind,
            "target": target.map(|t| encode_b64url(&[t; 16])),
            "state": state, "started_at": 1, "not_before": 2, "claim_until": null,
            "started_by": {"device_id": encode_b64url(&[by; 16]), "name": "x", "platform": "android"}
        }))
        .unwrap()
    }

    /// D89 on the board: a senior device's revoke of this device freezes it (no cancel, and its own
    /// claim is `frozen_claim`), a junior's revoke of it may be cancelled by it, and the ended
    /// `key_added` actions are notices.
    #[test]
    fn board_follows_the_core_rules() {
        let me = DeviceId::from_bytes([2; 16]);
        let devices = [device(1, 10), device(2, 20), device(3, 30)];
        let revoke_by_senior = action(1, "revoke", 1, Some(2), "pending");
        let my_claim = action(2, "mp_change", 2, None, "ready");
        let mut ended = action(3, "revoke", 3, Some(1), "cancelled");
        ended.end_reason = Some("key_added".into());
        ended.ended_at = Some(1_000);
        let list = [revoke_by_senior.clone(), my_claim, ended];
        let b = action_board(&list, &devices, &me, 2_000);
        assert!(b.frozen);
        assert_eq!(b.open.len(), 2);
        assert!(!b.open[0].can_cancel, "frozen: no cancel");
        assert!(b.open[1].frozen_claim && !b.open[1].can_finish);
        assert_eq!(b.notices.len(), 1);
        assert_eq!(b.notices[0].end_reason.as_deref(), Some("key_added"));

        // A junior's revoke of this device: not frozen, and the (senior) target may cancel it.
        let junior = [action(4, "revoke", 3, Some(2), "pending")];
        let b = action_board(&junior, &devices, &me, 2_000);
        assert!(!b.frozen);
        assert!(b.open[0].can_cancel && !b.open[0].started_here);
    }

    #[test]
    fn pinned_addresses_follow_the_profile() {
        assert_eq!(pinned_addresses().is_empty(), !server_pinned());
        if !server_pinned() {
            assert_eq!(route_check(), "none");
        }
        for a in pinned_addresses() {
            a.parse::<std::net::IpAddr>().unwrap();
        }
    }

    #[derive(Default)]
    struct AppStore {
        bytes: std::sync::Mutex<Option<Vec<u8>>>,
        broken: std::sync::atomic::AtomicBool,
    }

    impl TrustedSetStore for AppStore {
        fn load(&self) -> core::result::Result<Option<Vec<u8>>, KeyError> {
            if self.broken.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(KeyError::Failed {
                    detail: "unreadable".into(),
                });
            }
            Ok(self.bytes.lock().unwrap().clone())
        }
        fn save(&self, bytes: Vec<u8>) -> core::result::Result<(), KeyError> {
            *self.bytes.lock().unwrap() = Some(bytes);
            Ok(())
        }
    }

    /// D95: through the app's hook the core stores only tagged bytes and refuses bytes it didn't
    /// tag under this `KEK`; an unreadable store trusts nothing and writes nothing.
    #[test]
    fn the_app_store_keeps_only_tagged_bytes() {
        use pvault_core::client::{
            TaggedTrustedKeyStore, TrustedKeyStore, add_trusted, load_trusted,
        };
        let app = Arc::new(AppStore::default());
        let bytes = ForeignTrustedBytes(app.clone());
        let key = |b: u8| TagKey::derive_raw(&[b; 32], &[1; 16], &[2; 16]);
        let s = TaggedTrustedKeyStore::new(&bytes, key(1));
        add_trusted(&s, [(vec![1], vec![0xA1])]);
        assert!(
            app.bytes
                .lock()
                .unwrap()
                .as_deref()
                .unwrap()
                .starts_with(b"pvault-tag v1 ")
        );
        assert_eq!(load_trusted(&s).len(), 1);
        // Another `KEK` (an MP change elsewhere) or planted bytes: none.
        assert!(load_trusted(&TaggedTrustedKeyStore::new(&bytes, key(2))).is_empty());
        *app.bytes.lock().unwrap() = Some(br#"{"AQ":"oQ"}"#.to_vec());
        assert!(load_trusted(&s).is_empty());
        // Unreadable: an error, so the core neither seeds nor writes.
        app.broken.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(s.read().is_err());
    }
}
