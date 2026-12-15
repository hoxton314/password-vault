//! The paste-root grant (api.md §18.3, crypto §23.2): `GET`/`PUT /v1/paste-root`, and the optional
//! `paste_root` field of `POST /v1/account/rotate-keys` ([`apply_rotation_paste_root`]).
//!
//! The server checks only shapes and epochs; it can't check what the signature means (clients verify
//! it against the verified account chain, crypto §23.2).

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use pvault_core::encoding::{AccountId, encode_b64url};
use pvault_core::paste::ROOT_GRANT_LEN;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};

use super::store;
use super::{audit_ok, remove_files, require_paste_session};
use crate::auth::session::{Authed, SessionCtx};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, B64Bytes};
use crate::state::AppState;

/// Ed25519 signature length.
pub const ROOT_SIG_LEN: usize = 64;

/// `PUT /v1/paste-root` body and the `paste_root` field of `rotate-keys`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootIn {
    /// The user key epoch the grant is sealed to.
    pub user_key_epoch: u32,
    /// The root epoch.
    pub paste_root_epoch: u32,
    /// 1168 B HPKE grant.
    pub grant: B64Bytes,
    /// 64 B Ed25519 signature.
    pub sig: B64Bytes,
}

impl RootIn {
    fn shape_ok(&self) -> bool {
        self.grant.0.len() == ROOT_GRANT_LEN && self.sig.0.len() == ROOT_SIG_LEN
    }
}

/// `GET /v1/paste-root`: the stored grant or `404 not_found`.
pub async fn get_root(a: Authed, State(state): State<AppState>) -> ApiResult<ApiJson<Value>> {
    require_paste_session(&a)?;
    let account = a.account_id;
    let r = state
        .db
        .read(move |c| store::root(c, &account))
        .await?
        .ok_or_else(ApiError::not_found)?;
    let (user_key_epoch, paste_root_epoch, grant, sig) = r;
    Ok(ApiJson(json!({
        "user_key_epoch": user_key_epoch,
        "paste_root_epoch": paste_root_epoch,
        "grant": encode_b64url(&grant),
        "sig": encode_b64url(&sig),
    })))
}

/// How a `PUT /v1/paste-root` is accepted (api.md §18.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootChange {
    /// No grant yet and `paste_root_epoch = 1`.
    Create,
    /// Same `paste_root_epoch`, higher `user_key_epoch` (user key rotation).
    Regrant,
    /// `paste_root_epoch` above the stored one (orchestrator 2026-11-22: any higher epoch, so a device
    /// whose high-water mark is above a restored server's can recover): every paste of the account is
    /// deleted.
    Reset,
}

/// How far a reset may move the root epoch at once.
pub const MAX_EPOCH_JUMP: u32 = 65_536;

/// The edge guard on a new root epoch (orchestrator 2026-11-22): never `u32::MAX`, and not more than
/// [`MAX_EPOCH_JUMP`] above the stored one (above 0 when none is stored, so a device whose HWM
/// outlived a restore to before any root can create at its HWM + 1). `false` = `400`
/// (`details.reason = "paste_root_epoch"`).
pub fn epoch_in_range(stored: Option<(u32, u32)>, paste_root_epoch: u32) -> bool {
    if paste_root_epoch == u32::MAX {
        return false;
    }
    match stored {
        Some((_, se)) => u64::from(paste_root_epoch) <= u64::from(se) + u64::from(MAX_EPOCH_JUMP),
        None => paste_root_epoch <= MAX_EPOCH_JUMP,
    }
}

/// The acceptance rule of api.md §18.3; `None` = `409 paste_root_exists`.
pub fn decide(
    stored: Option<(u32, u32)>,
    user_key_epoch: u32,
    paste_root_epoch: u32,
) -> Option<RootChange> {
    match stored {
        None if paste_root_epoch >= 1 => Some(RootChange::Create),
        None => None,
        Some((su, se)) if paste_root_epoch == se && user_key_epoch > su => {
            Some(RootChange::Regrant)
        }
        Some((_, se)) if paste_root_epoch > se => Some(RootChange::Reset),
        Some(_) => None,
    }
}

fn exists(stored: Option<(u32, u32)>) -> ApiError {
    ApiError::conflict("paste_root_exists", "A paste root exists.").with_details(json!({
        "user_key_epoch": stored.map(|s| s.0),
        "paste_root_epoch": stored.map(|s| s.1),
    }))
}

/// `PUT /v1/paste-root` (`Idempotency-Key` required): create, re-grant or reset → `204`.
pub async fn put_root(
    a: Authed,
    State(state): State<AppState>,
    ApiJson(req): ApiJson<RootIn>,
) -> ApiResult<Response> {
    require_paste_session(&a)?;
    if !req.shape_ok() {
        return Err(ApiError::bad_request().with_details(json!({ "reason": "length" })));
    }
    if req.paste_root_epoch < 1 {
        return Err(ApiError::bad_request().with_details(json!({ "reason": "paste_root_epoch" })));
    }
    let ctx = a.0.clone();
    let now = state.now();
    let (deleted, seq) = state
        .db
        .write(move |c| {
            let account = ctx.account_id;
            if store::user_key_epoch(c, &account)? != req.user_key_epoch {
                return Err(
                    ApiError::bad_request().with_details(json!({ "reason": "user_key_epoch" }))
                );
            }
            let stored = store::root(c, &account)?.map(|(u, e, _, _)| (u, e));
            if !epoch_in_range(stored, req.paste_root_epoch) {
                return Err(
                    ApiError::bad_request().with_details(json!({ "reason": "paste_root_epoch" }))
                );
            }
            let change = decide(stored, req.user_key_epoch, req.paste_root_epoch)
                .ok_or_else(|| exists(stored))?;
            let (deleted, seq) = if change == RootChange::Reset {
                let ids = store::delete_all(c, &account)?;
                audit_ok(c, &ctx, now, "paste_reset", json!({ "deleted": ids.len() }))?;
                let seq = store::bump_seq(c, &account)?;
                (ids, Some(seq))
            } else {
                (Vec::new(), None)
            };
            store::set_root(
                c,
                &account,
                req.user_key_epoch,
                req.paste_root_epoch,
                &req.grant.0,
                &req.sig.0,
            )?;
            audit_ok(
                c,
                &ctx,
                now,
                "paste_root_set",
                json!({
                    "paste_root_epoch": req.paste_root_epoch,
                    "user_key_epoch": req.user_key_epoch,
                    "reset": change == RootChange::Reset,
                }),
            )?;
            Ok((deleted, seq))
        })
        .await?;
    if let Some(seq) = seq {
        state.paste_hub.paste(&a.account_id, seq);
    }
    remove_files(&state, deleted).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The optional `paste_root` of `POST /v1/account/rotate-keys` (api.md §18.3 rule, orchestrator
/// 2026-11-22), applied inside the rotation's transaction: the field is stored only on a real
/// user-key transition (`transition`), if it is well-formed, its `paste_root_epoch` equals the
/// stored root epoch and its `user_key_epoch` is the rotation's new epoch, above the stored grant's;
/// anything else is ignored. The paste field never fails a rotation.
///
/// Returns `None` when no field was sent, else whether it was stored (`paste_root_stored`).
pub fn apply_rotation_paste_root(
    c: &Connection,
    ctx: &SessionCtx,
    now: i64,
    transition: bool,
    new_user_key_epoch: u32,
    field: Option<&Value>,
) -> ApiResult<Option<bool>> {
    let Some(field) = field else {
        return Ok(None);
    };
    if !transition {
        return Ok(Some(false));
    }
    let Ok(r) = RootIn::deserialize(field) else {
        return Ok(Some(false));
    };
    if !r.shape_ok() || r.user_key_epoch != new_user_key_epoch {
        return Ok(Some(false));
    }
    let account: AccountId = ctx.account_id;
    match store::root(c, &account)? {
        Some((stored_user, stored_epoch, _, _))
            if stored_epoch == r.paste_root_epoch && r.user_key_epoch > stored_user => {}
        _ => return Ok(Some(false)),
    }
    store::set_root(
        c,
        &account,
        r.user_key_epoch,
        r.paste_root_epoch,
        &r.grant.0,
        &r.sig.0,
    )?;
    audit::record(
        c,
        now,
        &AuditEntry::new("paste_root_set", Outcome::Ok)
            .account(ctx.account_id)
            .device(ctx.device_id)
            .session(ctx.session_id)
            .node(&ctx.node)
            .detail(json!({
                "paste_root_epoch": r.paste_root_epoch,
                "user_key_epoch": r.user_key_epoch,
                "reset": false,
            })),
    )?;
    Ok(Some(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acceptance_rule() {
        assert_eq!(decide(None, 1, 1), Some(RootChange::Create));
        assert_eq!(decide(None, 3, 2), Some(RootChange::Create));
        assert_eq!(decide(None, 1, 0), None);
        assert!(epoch_in_range(None, MAX_EPOCH_JUMP));
        assert!(!epoch_in_range(None, MAX_EPOCH_JUMP + 1));
        assert_eq!(decide(Some((1, 1)), 2, 1), Some(RootChange::Regrant));
        assert_eq!(decide(Some((2, 1)), 2, 1), None);
        assert_eq!(decide(Some((2, 1)), 1, 1), None);
        assert_eq!(decide(Some((2, 1)), 2, 2), Some(RootChange::Reset));
        assert_eq!(decide(Some((2, 1)), 2, 4), Some(RootChange::Reset));
        assert_eq!(decide(Some((2, 3)), 2, 3), None);
        assert!(epoch_in_range(Some((1, 1)), 1 + MAX_EPOCH_JUMP));
        assert!(!epoch_in_range(Some((1, 1)), 2 + MAX_EPOCH_JUMP));
        assert!(!epoch_in_range(Some((1, u32::MAX - 1)), u32::MAX));
        assert!(epoch_in_range(Some((1, u32::MAX - 2)), u32::MAX - 1));
        assert!(!epoch_in_range(None, u32::MAX));
        assert_eq!(decide(Some((2, 3)), 2, 2), None);
    }
}
