//! Device signatures (api.md §1.5, crypto §8.1), verified with `pvault_core::device` only.
//!
//! - **Device-login (DL)**, JSON field `device_sig`: [`verify_dl_signature`] builds the message the
//!   server expects from its own state (stored challenge purpose, account, device, `sign_alg`, and
//!   `SHA-256(auth_key)` of the same body for login/signup/recover, zeros otherwise) and verifies it
//!   with the stored key; [`consume_and_verify_dl`] also consumes the challenge first.
//! - **Device-op (DO)**, headers `Pvault-Challenge` + `Pvault-Device-Sig`: the [`DeviceOp<R, T>`]
//!   extractor. The op code and target come from the route ([`OpRoute`]), never the request (CR-12);
//!   the body hash is over the exact request bytes. It needs an [`Authed`](super::session::Authed)
//!   extractor **before** it in the handler (it reads the session from the request extensions).
//! - Failures (api.md §1.8, review 2026-11-13 finding 1). **Session-less** paths (`auth/login`,
//!   `auth/unlock`, `enrol/finish`, `signup/finish`), which anyone past the gate can call with a known
//!   `(account_id, device_id)`, count per `(device, node)` ([`record_devsig_failure`], checked with
//!   [`check_devsig_blocked`]): 10 / 15 min blocks that pair only, never the device's other nodes nor
//!   its sessions. A separate per-device count across all nodes only **alerts** (Pushover at
//!   [`ALERT_DEVICE_SIG_FAILURES`], 250, 500, … in 24 h) and never blocks. **Session-bound** paths
//!   (`session/refresh`, every device-op, `recover/finish`) count per session
//!   ([`record_session_devsig_failure`] / [`check_session_devsig_blocked`]), so only the holder of that
//!   session's token can block that session, and never another device's revoke or recovery cancel.

use std::marker::PhantomData;

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, RawPathParams, Request};
use pvault_core::device::{
    DeviceLoginMessage, DeviceOpMessage, DevicePublicKey, OpCode, OpTarget, Purpose, SessionId,
    SignAlg,
};
use pvault_core::encoding::{AccountId, DeviceId, decode_b64url, decode_b64url_array};
use pvault_core::kdf::AuthKey;
use rusqlite::Connection;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::challenge::{self, ChallengeError};
use super::session::SessionCtx;
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::http::encoding::{NoBody, body_bytes, parse_json};
use crate::http::ratelimit::{self, FailureKind, alert_due, keys};
use crate::routes::misc::push::{Alert, enqueue_alert_note};
use crate::state::AppState;

/// Session-less device-signature failures for one device, all nodes, in 24 h, that trigger a
/// Pushover alert (then again at 5×, 10×, every further 10×). Alert only, never a block.
pub const ALERT_DEVICE_SIG_FAILURES: i64 = 50;
const DAY_MS: i64 = 24 * 3600 * 1000;

/// Device-op challenge header (base64url, 32 B).
pub const CHALLENGE_HEADER: &str = "pvault-challenge";
/// Device-op signature header (base64url, 64 B).
pub const SIGNATURE_HEADER: &str = "pvault-device-sig";

/// What a device-login signature must bind.
#[derive(Debug)]
pub struct DlParams<'a> {
    /// The purpose the challenge was issued for (never `op`).
    pub purpose: Purpose,
    /// Account.
    pub account_id: AccountId,
    /// Device.
    pub device_id: DeviceId,
    /// The `sign_alg` stored with the key.
    pub sign_alg: SignAlg,
    /// The stored key.
    pub public_key: &'a DevicePublicKey,
    /// The `auth_key` of the same body for login / signup / recover; `None` for unlock, refresh,
    /// enrol (they sign 32 zero bytes, CR-11).
    pub auth_key: Option<&'a AuthKey>,
}

/// A DL check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DlError {
    /// The challenge was unknown, used, expired, of another purpose or bound elsewhere.
    Challenge(ChallengeError),
    /// The signature doesn't verify (or the parameters don't fit the purpose).
    Signature,
}

impl DlError {
    /// `401 signature_invalid`.
    pub fn to_api_error(self) -> ApiError {
        ApiError::signature_invalid()
    }
}

/// Verifies a device-login signature over the message built from `p` and `challenge` (no challenge
/// bookkeeping; use when the endpoint consumed the challenge earlier, e.g. `auth/login`'s order).
pub fn verify_dl_signature(
    p: &DlParams<'_>,
    challenge: &[u8; 32],
    sig: &[u8],
) -> Result<(), DlError> {
    let msg = DeviceLoginMessage::new(
        p.sign_alg,
        p.purpose,
        *challenge,
        p.account_id,
        p.device_id,
        p.auth_key,
    )
    .map_err(|_| DlError::Signature)?;
    msg.verify(p.public_key, sig)
        .map_err(|_| DlError::Signature)
}

/// Consumes the challenge (purpose and `(account, device)` binding) and verifies the signature. The
/// outer `Err` is a database error; the inner one the check result. Run inside
/// [`crate::db::Db::write_always`] so the burnt challenge commits on failure.
pub fn consume_and_verify_dl(
    conn: &Connection,
    now: i64,
    p: &DlParams<'_>,
    challenge: &[u8; 32],
    sig: &[u8],
) -> ApiResult<Result<(), DlError>> {
    if let Err(e) =
        challenge::consume(conn, now, challenge, p.purpose, &p.account_id, &p.device_id)?
    {
        return Ok(Err(DlError::Challenge(e)));
    }
    Ok(verify_dl_signature(p, challenge, sig))
}

/// `429` if session-less device signatures for `device` from `node` are blocked.
pub fn check_devsig_blocked(
    conn: &Connection,
    device: &DeviceId,
    node: &NodeIdentity,
    now: i64,
) -> ApiResult<()> {
    ratelimit::check_blocked(conn, &keys::device_sig(device, &node.node_stable_id), now)
}

/// Counts a **session-less** device-signature failure for `device` from `node`: blocks that
/// `(device, node)` pair 15 min at the 10th in 15 min; the per-device count across nodes only alerts.
pub fn record_devsig_failure(
    conn: &Connection,
    device: &DeviceId,
    node: &NodeIdentity,
    now: i64,
) -> ApiResult<()> {
    ratelimit::record_failure(
        conn,
        FailureKind::DeviceSig,
        &keys::device_sig(device, &node.node_stable_id),
        now,
    )?;
    let n = ratelimit::bump_alert(conn, &keys::alert_device_sig(device), DAY_MS, now)?;
    if alert_due(n, ALERT_DEVICE_SIG_FAILURES) {
        let name = crate::db::devices::get(conn, device)?.map(|r| r.name);
        enqueue_alert_note(
            conn,
            now,
            Alert::DeviceSigFailures,
            name.as_deref(),
            Some(&node.node_name),
            Some(&format!("Count: {n} in 24 hours.")),
        )?;
    }
    Ok(())
}

/// `429` if signed requests of `session` are blocked.
pub fn check_session_devsig_blocked(
    conn: &Connection,
    session: &SessionId,
    now: i64,
) -> ApiResult<()> {
    ratelimit::check_blocked(conn, &keys::device_sig_session(session), now)
}

/// Counts a device-signature failure inside a valid session (refresh, device-op, `recover/finish`):
/// blocks that session's signed requests 15 min at the 10th in 15 min.
pub fn record_session_devsig_failure(
    conn: &Connection,
    session: &SessionId,
    now: i64,
) -> ApiResult<()> {
    ratelimit::record_failure(
        conn,
        FailureKind::DeviceSigSession,
        &keys::device_sig_session(session),
        now,
    )
    .map(drop)
}

// --- device-op ---------------------------------------------------------------------------------------

/// A device-op route: its op code and, for ops with a target, the name of the path parameter that
/// holds it (base64url of the raw target bytes).
pub trait OpRoute: Send + Sync + 'static {
    /// The op code (crypto §8.1 table).
    const OP: OpCode;
    /// The path parameter carrying the target, `None` for target-less ops.
    const TARGET_PARAM: Option<&'static str>;
    /// For ops whose target travels in the body (row 67's `vault_id`): the target, from the exact
    /// body bytes. `None` = no body target.
    fn body_target(_body: &[u8]) -> ApiResult<Option<OpTarget>> {
        Ok(None)
    }
}

macro_rules! op_route {
    ($(#[$m:meta])* $name:ident, $op:ident, $param:expr) => {
        $(#[$m])*
        #[derive(Debug)]
        pub struct $name;
        impl OpRoute for $name {
            const OP: OpCode = OpCode::$op;
            const TARGET_PARAM: Option<&'static str> = $param;
        }
    };
}

op_route!(
    /// `0x01` `POST /v1/devices/{id}/revoke`, target = path `{id}`.
    RevokeDeviceOp,
    RevokeDevice,
    Some("id")
);
op_route!(
    /// `0x02` `POST /v1/security-keys/begin`.
    SecurityKeyBeginOp,
    SecurityKeyBegin,
    None
);
op_route!(
    /// `0x03` `POST /v1/security-keys/finish`.
    SecurityKeyFinishOp,
    SecurityKeyFinish,
    None
);
op_route!(
    /// `0x04` `DELETE /v1/security-keys/{cred}`, target = path `{cred}`.
    SecurityKeyDeleteOp,
    SecurityKeyDelete,
    Some("cred")
);
op_route!(
    /// `0x05` `POST /v1/account/password`.
    AccountPasswordOp,
    AccountPassword,
    None
);
op_route!(
    /// `0x06` `POST /v1/account/recovery-kit`.
    RecoveryKitOp,
    RecoveryKit,
    None
);
/// `0x07` `POST /v1/account/policy`: target = the body's `params_hash` when present (the record a
/// keyed `policy` step-up or a keyless `policy` action is for; IP-4, orchestrator decision
/// 2026-11-25), else none.
#[derive(Debug)]
pub struct AccountPolicyOp;

impl OpRoute for AccountPolicyOp {
    const OP: OpCode = OpCode::AccountPolicy;
    const TARGET_PARAM: Option<&'static str> = None;
    fn body_target(body: &[u8]) -> ApiResult<Option<OpTarget>> {
        #[derive(serde::Deserialize)]
        struct V {
            #[serde(default)]
            params_hash: Option<String>,
        }
        let v: V = serde_json::from_slice(body).map_err(|_| ApiError::bad_request())?;
        match v.params_hash {
            None => Ok(None),
            Some(h) => pvault_core::encoding::decode_b64url_array::<32>(&h)
                .map(|h| Some(OpTarget::ParamsHash(h)))
                .map_err(|_| ApiError::bad_request()),
        }
    }
}
op_route!(
    /// `0x08` `POST /v1/account/commit`.
    AccountCommitOp,
    AccountCommit,
    None
);
op_route!(
    /// `0x09` `POST /v1/account/rotate-keys`.
    RotateKeysOp,
    RotateKeys,
    None
);
op_route!(
    /// `0x0A` `POST /v1/recover/{id}/cancel`, target = path `{id}`.
    RecoveryCancelOp,
    RecoveryCancel,
    Some("id")
);
op_route!(
    /// `0x0B` `POST /v1/devices/{id}/key` (D74), target = path `{id}` (the caller's own device).
    DeviceKeyOp,
    DeviceKey,
    Some("id")
);

op_route!(
    /// `0x0C` `POST /v1/approvals/{id}/approve` (api.md §19.3 row 63).
    ApprovalApproveOp,
    ApprovalApprove,
    Some("id")
);
op_route!(
    /// `0x0D` `POST /v1/actions/{id}/cancel` (api.md §19.2 row 61).
    ActionCancelOp,
    ActionCancel,
    Some("id")
);
op_route!(
    /// `0x0E` `POST /v1/approvals/{id}/deny` (row 64).
    ApprovalDenyOp,
    ApprovalDeny,
    Some("id")
);
op_route!(
    /// `0x0F` `POST /v1/devices/{id}/approval-key` (row 66), target = the caller's own device.
    ApprovalKeyOp,
    ApprovalKey,
    Some("id")
);
op_route!(
    /// `0x11` `POST /v1/devices/{id}/attest` (row 69), target = the caller's own device.
    AttestOp,
    Attest,
    Some("id")
);

/// `0x10` `POST /v1/account/reanchor` (row 67): target = the body's `vault_id`.
#[derive(Debug)]
pub struct ReanchorOp;

impl OpRoute for ReanchorOp {
    const OP: OpCode = OpCode::Reanchor;
    const TARGET_PARAM: Option<&'static str> = None;
    fn body_target(body: &[u8]) -> ApiResult<Option<OpTarget>> {
        #[derive(serde::Deserialize)]
        struct V {
            vault_id: pvault_core::encoding::VaultId,
        }
        let v: V = serde_json::from_slice(body).map_err(|_| ApiError::bad_request())?;
        Ok(Some(OpTarget::Vault(v.vault_id)))
    }
}

/// A verified device-op request: the message the server built and verified, the parsed body `T`
/// (parsed with `deny_unknown_fields` on `T`; use [`NoBody`] for "—") and the raw bytes.
#[derive(Debug)]
pub struct DeviceOp<R: OpRoute, T> {
    /// The verified message (pass to [`crate::auth::stepup::check_and_consume`]).
    pub msg: DeviceOpMessage,
    /// The parsed body.
    pub body: T,
    /// The exact body bytes the signature covers.
    pub raw: Bytes,
    _route: PhantomData<R>,
}

impl<R: OpRoute, T> DeviceOp<R, T> {
    /// The verified target.
    pub fn target(&self) -> &OpTarget {
        self.msg.target()
    }
}

fn header_b64<const N: usize>(req: &Request, name: &str) -> ApiResult<[u8; N]> {
    let mut v = req.headers().get_all(name).iter();
    let (Some(h), None) = (v.next(), v.next()) else {
        return Err(ApiError::signature_invalid());
    };
    h.to_str()
        .ok()
        .and_then(|s| decode_b64url_array::<N>(s).ok())
        .ok_or_else(|| ApiError::bad_request().with_details(json!({ "header": name })))
}

/// Body types a [`DeviceOp`] can parse.
pub trait OpBody: Sized {
    /// Parses the exact body bytes.
    fn parse_body(bytes: &[u8]) -> ApiResult<Self>;
}

impl<T: DeserializeOwned> OpBody for T {
    fn parse_body(bytes: &[u8]) -> ApiResult<Self> {
        parse_json(bytes)
    }
}

impl<R: OpRoute, T: OpBody + Send> FromRequest<AppState> for DeviceOp<R, T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let ctx = req
            .extensions()
            .get::<SessionCtx>()
            .cloned()
            .ok_or_else(|| {
                tracing::error!("DeviceOp used without an Authed extractor before it");
                ApiError::internal()
            })?;
        let challenge = header_b64::<32>(&req, CHALLENGE_HEADER)?;
        let sig = header_b64::<64>(&req, SIGNATURE_HEADER)?;
        let target = match R::TARGET_PARAM {
            None => OpTarget::None,
            Some(name) => {
                let (mut parts, body) = req.into_parts();
                let params = RawPathParams::from_request_parts(&mut parts, state)
                    .await
                    .map_err(|_| ApiError::bad_request())?;
                let raw = params
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.to_owned())
                    .ok_or_else(|| {
                        tracing::error!(
                            param = name,
                            "device-op target parameter missing in route"
                        );
                        ApiError::internal()
                    })?;
                let bytes = decode_b64url(&raw).map_err(|_| ApiError::bad_request())?;
                let t = OpTarget::from_bytes(R::OP, &bytes).map_err(|_| ApiError::bad_request())?;
                return finish::<R, T>(
                    state,
                    ctx,
                    challenge,
                    sig,
                    t,
                    Request::from_parts(parts, body),
                )
                .await;
            }
        };
        finish::<R, T>(state, ctx, challenge, sig, target, req).await
    }
}

async fn finish<R: OpRoute, T: OpBody>(
    state: &AppState,
    ctx: SessionCtx,
    challenge: [u8; 32],
    sig: [u8; 64],
    target: OpTarget,
    req: Request,
) -> ApiResult<DeviceOp<R, T>> {
    let now = state.now();
    let session = ctx.session_id;
    state
        .db
        .read(move |c| check_session_devsig_blocked(c, &session, now))
        .await?;
    let body = body_bytes(req).await?;
    let target = match R::body_target(&body)? {
        Some(t) => t,
        None => target,
    };
    let msg = DeviceOpMessage::new(
        ctx.sign_alg,
        R::OP,
        challenge,
        ctx.account_id,
        ctx.device_id,
        target,
        &body,
    )
    .map_err(|_| ApiError::bad_request())?;
    let pk = ctx.public_key()?;
    let m = msg.clone();
    state
        .db
        .write_always(move |c| {
            let ok = match challenge::consume(
                c,
                now,
                &challenge,
                Purpose::Op,
                &ctx.account_id,
                &ctx.device_id,
            )? {
                Ok(()) => m.verify(&pk, &sig).is_ok(),
                Err(_) => false,
            };
            if ok {
                Ok(())
            } else {
                record_session_devsig_failure(c, &ctx.session_id, now)?;
                Err(ApiError::signature_invalid())
            }
        })
        .await?;
    let parsed = T::parse_body(&body)?;
    Ok(DeviceOp {
        msg,
        body: parsed,
        raw: body,
        _route: PhantomData,
    })
}

impl OpBody for NoBody {
    fn parse_body(bytes: &[u8]) -> ApiResult<Self> {
        NoBody::parse(bytes)
    }
}
