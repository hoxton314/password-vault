//! The bodies of claim-kind endpoints on keyless accounts (api.md §19.1 rows 24, 25, 27, 28; crypto
//! §26.3): a start is `{auth_key}` alone; the finish is the keyed operation's body plus `action_id`.

use axum::response::Response;
use pvault_core::encoding::decode_b64url_array;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::auth::device_sig::OpBody;
use crate::auth::session::SessionCtx;
use crate::db::actions::Kind;
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::WireKey32;
use crate::state::AppState;

/// A claim-kind body.
pub enum Claimable<T> {
    /// `{auth_key}`: starts the delayed action.
    Start {
        /// `AuthKey`.
        auth_key: WireKey32,
    },
    /// The operation's body, with `action_id` when it finishes a `ready` action.
    Op {
        /// The keyed operation's body.
        body: T,
        /// The action this finishes (keyless), `None` on a keyed account.
        action_id: Option<[u8; 16]>,
    },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StartBody {
    auth_key: WireKey32,
}

impl<T: DeserializeOwned> OpBody for Claimable<T> {
    fn parse_body(bytes: &[u8]) -> ApiResult<Self> {
        let mut v: Value = serde_json::from_slice(bytes).map_err(|_| ApiError::bad_request())?;
        let obj = v.as_object_mut().ok_or_else(ApiError::bad_request)?;
        if obj.len() == 1 && obj.contains_key("auth_key") {
            let s: StartBody = serde_json::from_value(v).map_err(|_| ApiError::bad_request())?;
            return Ok(Self::Start {
                auth_key: s.auth_key,
            });
        }
        let action_id = match obj.remove("action_id") {
            None => None,
            Some(Value::String(s)) => {
                Some(decode_b64url_array::<16>(&s).map_err(|_| ApiError::bad_request())?)
            }
            Some(_) => return Err(ApiError::bad_request()),
        };
        let body: T = serde_json::from_value(v).map_err(|_| ApiError::bad_request())?;
        Ok(Self::Op { body, action_id })
    }
}

/// Starts a claim kind (crypto §26.3 "Start"): keyless account, `mp` session, approver device,
/// `AuthKey`, no open recovery for `kit_regen` / `rotate_keys` / `restore` (crypto §26.3.2, api.md §1.7 `recovery_pending`). `202 {action}`.
pub async fn start(
    state: &AppState,
    ctx: &SessionCtx,
    kind: Kind,
    auth_key: WireKey32,
) -> ApiResult<Response> {
    if !crate::routes::keyless::is_keyless(state, ctx).await? {
        return Err(ApiError::bad_request().with_details(json!({ "reason": "keyed_account" })));
    }
    if ctx.kind != crate::db::sessions::SessionKind::Mp {
        return Err(ApiError::forbidden().with_details(json!({ "reason": "session_kind" })));
    }
    let key = auth_key.into_auth_key();
    crate::routes::sync::account::check_auth_key(state, ctx, &key).await?;
    drop(key);
    let (st, ctx2, now) = (state.clone(), ctx.clone(), state.now());
    let action = state
        .db
        .write(move |c| {
            crate::keyless::require_approver(c, &ctx2, now)?;
            if matches!(kind, Kind::KitRegen | Kind::RotateKeys | Kind::Restore) {
                refuse_if_recovery_open(c, &ctx2.account_id)?;
            }
            let row = crate::keyless::actions::start(
                c,
                &ctx2,
                &st.config.policy,
                st.rng.as_ref(),
                now,
                crate::keyless::actions::Start {
                    kind,
                    target: None,
                    params: json!({}),
                    claim: true,
                    peer: (&ctx2.node.node_stable_id, &ctx2.node.node_name),
                },
            )?;
            crate::routes::keyless::action_json(c, &row)
        })
        .await?;
    Ok(crate::routes::keyless::started(action))
}

/// `409 recovery_pending` while a recovery is open on a keyless account (crypto §26.3.2).
pub fn refuse_if_recovery_open(
    c: &rusqlite::Connection,
    account: &pvault_core::encoding::AccountId,
) -> ApiResult<()> {
    let open: i64 = c.query_row(
        "SELECT COUNT(*) FROM recoveries WHERE account_id = ?1 AND state IN ('pending', 'claimed')",
        [&account.as_bytes()[..]],
        |r| r.get(0),
    )?;
    if open > 0 {
        return Err(ApiError::recovery_pending());
    }
    Ok(())
}

/// In the operation's transaction, in place of the step-up: with `action_id` the claim (keyless,
/// the row becomes `finished`); without it the keyed step-up, except on a keyless account, which has
/// no keys (`409 keyless_account`).
pub fn authorize(
    c: &rusqlite::Connection,
    ctx: &SessionCtx,
    policy: &crate::policy::ServerPolicyConfig,
    kind: Kind,
    action_id: Option<&[u8; 16]>,
    msg: &pvault_core::device::DeviceOpMessage,
    now: i64,
) -> ApiResult<Option<crate::db::actions::ActionRow>> {
    match action_id {
        Some(id) => {
            if matches!(kind, Kind::KitRegen | Kind::RotateKeys) {
                refuse_if_recovery_open(c, &ctx.account_id)?;
            }
            crate::keyless::actions::claim(c, ctx, policy, kind, id, now).map(Some)
        }
        None => {
            if crate::keyless::mode(c, &ctx.account_id)? == crate::keyless::Mode::Keyless {
                return Err(
                    ApiError::keyless_account().with_details(json!({ "use": "delayed_action" }))
                );
            }
            crate::auth::stepup::check_and_consume(c, &ctx.session_id, msg, false, false, now)?;
            Ok(None)
        }
    }
}
