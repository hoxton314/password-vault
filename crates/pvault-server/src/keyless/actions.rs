//! Delayed actions (crypto §26.3, api.md §19.2): start, claim, cancel, and the settling that turns
//! due rows `ready` (claim kinds), applies them (auto kinds), expires unclaimed ones and sends the
//! one-hour reminder. Settling runs in the 60 s job and lazily at the start of keyless requests.

use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use rusqlite::Connection;
use serde_json::{Value, json};

use super::{Mode, mode};
use crate::auth::session::SessionCtx;
use crate::db::actions::{self as store, ActionRow, Kind, State};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::devices::{self, RevokeReason};
use crate::db::sessions::{self, EndReason};
use crate::db::{ceremonies, events};
use crate::error::{ApiError, ApiResult};
use crate::policy::ServerPolicyConfig;
use crate::rng::{ServerRng, random_array};
use crate::routes::misc::push::{Alert, clean_name, enqueue_alert_note};

/// At most this many open actions per initiating device (crypto §26.3).
pub const MAX_OPEN_PER_DEVICE: i64 = 8;
/// Action starts per device per 24 h (api.md §19.2).
pub const MAX_STARTS_PER_DAY: i64 = 20;
/// The reminder goes out this long before `not_before` (api.md §19.2).
pub const REMINDER_MS: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;
/// First alert of the account-wide band on delayed-action starts (10 / 24 h, then 50, 100, …; api.md
/// §19.2 "Rate limits", D97 follow-up). Alert only, never a block.
pub const ALERT_ACTIONS: i64 = 10;
/// Closed rows are kept 2 years (data-model §20.2).
pub const KEEP_CLOSED_MS: i64 = 730 * DAY_MS;

/// Whether `kind` is finished by its initiator (claim) rather than applied by the server (auto).
/// `policy` is auto for a server value (`mp_max_age_s`) and claim for a loosened signed record; the
/// row tells them apart by `claim_until`.
pub const fn is_claim(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::MpChange | Kind::KitRegen | Kind::RotateKeys | Kind::Restore | Kind::Reanchor
    )
}

/// What a start fixes.
pub struct Start<'a> {
    /// Kind.
    pub kind: Kind,
    /// Target bytes (device id, credential id, vault id), as the device-op target.
    pub target: Option<Vec<u8>>,
    /// The parameters fixed at start, shown in the alert and on every device (no secrets).
    pub params: Value,
    /// Claim (finished by the initiator) or auto (applied by the server).
    pub claim: bool,
    /// The session's peer key and display name.
    pub peer: (&'a str, &'a str),
}

/// Starts an action (crypto §26.3 "Start"), after the caller checked the device
/// ([`super::require_approver`]), the device-op, `AuthKey` and the operation's own preconditions.
/// Applies the open-action limits and the senior-supersedes rule, writes the row, the high-priority
/// alert, the account event and the audit row. A delay of 0 settles at once (auto kinds applied,
/// claim kinds `ready`).
pub fn start(
    c: &Connection,
    ctx: &SessionCtx,
    policy: &ServerPolicyConfig,
    rng: &dyn ServerRng,
    now: i64,
    s: Start<'_>,
) -> ApiResult<ActionRow> {
    let row = start_unsettled(c, ctx, policy, rng, now, s)?;
    settle_if_due(c, policy, row, now)
}

/// A delay of 0: settles the account at once and returns the started row as it is now (applied, or
/// `ready`); otherwise returns `row` as it is.
pub fn settle_if_due(
    c: &Connection,
    policy: &ServerPolicyConfig,
    row: ActionRow,
    now: i64,
) -> ApiResult<ActionRow> {
    if row.not_before > now {
        return Ok(row);
    }
    settle_account(c, &row.account_id, policy, now)?;
    store::get(c, &row.account_id, &row.action_id)?.ok_or_else(ApiError::internal)
}

/// [`start`] without the delay-0 settle at the end, for a caller that must write what the action
/// points at first (a `key_add`'s inactive credential is stored after its row, since a settle drops
/// inactive credentials no open `key_add` targets); it then calls [`settle_if_due`] in the same
/// transaction.
pub fn start_unsettled(
    c: &Connection,
    ctx: &SessionCtx,
    policy: &ServerPolicyConfig,
    rng: &dyn ServerRng,
    now: i64,
    s: Start<'_>,
) -> ApiResult<ActionRow> {
    // api.md §19.2 "Start": only from an `mp` session (review 2026-11-26: enforced here for every
    // start, not only where the route checks it).
    ctx.require_kind(&[crate::db::sessions::SessionKind::Mp])?;
    // IP-9 review INFO (D94): nothing starts a `device_key` action (row 59's keyless form isn't
    // built), and its apply would not do the §4.10a swap, so it is refused here and at apply.
    if s.kind == Kind::DeviceKey {
        return Err(ApiError::bad_request().with_details(json!({ "reason": "unsupported_kind" })));
    }
    // IP-9 review M1 (D94): the mode is decided here, in the transaction that writes the row, after
    // the lazy settle: a `key_add` applied since the route looked makes the account keyed, and an
    // action inserted after its cancel-all would otherwise apply on a keyed account without a step-up.
    if !keyless_now(c, &ctx.account_id, policy, now)? {
        return Err(super::keyed_account());
    }
    // The settle may have applied a revoke of this device or frozen it: the device checks again.
    if let Some(d) = devices::get(c, &ctx.device_id)?
        && let Some(at) = d.revoked_at
    {
        return Err(ApiError::device_revoked(
            d.revoke_reason.unwrap_or(RevokeReason::User).as_str(),
            at,
        ));
    }
    super::require_approver(c, ctx, now)?;
    if store::starts_by_device_since(c, &ctx.device_id, now - DAY_MS)? >= MAX_STARTS_PER_DAY {
        return Err(ApiError::rate_limited(3600));
    }
    if store::open_count_by_device(c, &ctx.device_id)? >= MAX_OPEN_PER_DEVICE {
        return Err(ApiError::action_pending(""));
    }
    if let Some(open) = store::open_for(c, &ctx.account_id, s.kind, s.target.as_deref())? {
        if super::senior(c, &ctx.device_id, &open.started_by_device)? {
            store::end(
                c,
                &open.action_id,
                State::Superseded,
                now,
                Some(&ctx.device_id),
                "superseded",
            )?;
            record(c, ctx, now, "action_superseded", &open)?;
        } else {
            return Err(ApiError::action_pending(&encode_b64url(&open.action_id)));
        }
    }
    let delay = super::delay_s(c, &ctx.account_id, policy)?;
    let not_before = now + delay * 1000;
    let row = ActionRow {
        action_id: random_array::<16>(rng)?,
        account_id: ctx.account_id,
        kind: s.kind,
        target: s.target,
        params: Some(s.params),
        state: State::Pending,
        started_at: now,
        not_before,
        claim_until: s
            .claim
            .then(|| not_before + policy.recovery_claim_window_s * 1000),
        started_by_device: ctx.device_id,
        started_by_session: ctx.session_id,
        started_peer: s.peer.0.to_owned(),
        reminder_sent_at: None,
        ended_at: None,
        ended_by_device: None,
        end_reason: None,
    };
    store::insert(c, &row)?;
    let by = devices::get(c, &ctx.device_id)?
        .map(|d| d.name)
        .unwrap_or_default();
    let note = format!(
        "Account change requested from {}: {}{}. It takes effect at {} unless cancelled.",
        clean_name(&by),
        row.kind.as_str(),
        target_note(&row),
        crate::routes::misc::push::format_utc(row.not_before)
    );
    enqueue_alert_note(
        c,
        now,
        Alert::ActionStarted,
        Some(&by),
        Some(s.peer.1),
        Some(&note),
    )?;
    record(c, ctx, now, "action_started", &row)?;
    // api.md §19.2 "Rate limits" (D97 follow-up): an account-wide alert band on starts, never a
    // block (CR-18: anyone with one device could otherwise stop the owner's changes).
    let n = crate::http::ratelimit::bump_alert(
        c,
        &crate::http::ratelimit::keys::alert_actions(&ctx.account_id),
        DAY_MS,
        now,
    )?;
    if crate::http::ratelimit::alert_due(n, ALERT_ACTIONS) {
        enqueue_alert_note(
            c,
            now,
            Alert::ActionFlood,
            Some(&by),
            Some(s.peer.1),
            Some(&format!("Count: {n} in 24 hours.")),
        )?;
    }
    Ok(row)
}

fn target_note(a: &ActionRow) -> String {
    match &a.params {
        Some(p) => p
            .get("target_name")
            .and_then(Value::as_str)
            .map(|n| format!(" ({})", clean_name(n)))
            .unwrap_or_default(),
        None => String::new(),
    }
}

/// Account event + audit row for an action transition.
fn record(
    c: &Connection,
    ctx: &SessionCtx,
    now: i64,
    event: &'static str,
    a: &ActionRow,
) -> ApiResult<()> {
    let detail = json!({
        "action_id": encode_b64url(&a.action_id),
        "kind": a.kind.as_str(),
        "target": a.target.as_deref().map(encode_b64url),
        "not_before": a.not_before,
    });
    events::record(c, &ctx.account_id, now, event, &detail)?;
    audit::record(
        c,
        now,
        &AuditEntry::new(event, Outcome::Ok)
            .account(ctx.account_id)
            .device(ctx.device_id)
            .session(ctx.session_id)
            .node(&ctx.node)
            .detail(detail),
    )?;
    Ok(())
}

fn record_server(
    c: &Connection,
    account: &AccountId,
    now: i64,
    event: &'static str,
    a: &ActionRow,
) -> ApiResult<()> {
    let detail = json!({
        "action_id": encode_b64url(&a.action_id),
        "kind": a.kind.as_str(),
        "target": a.target.as_deref().map(encode_b64url),
    });
    events::record(c, account, now, event, &detail)?;
    audit::record(
        c,
        now,
        &AuditEntry::new(event, Outcome::Ok)
            .account(*account)
            .detail(detail),
    )?;
    Ok(())
}

/// The finishing request of a claim kind (api.md §19.2 "Finish"): the row is `ready`, this device
/// started it, `now ≤ claim_until`, and the kind matches the route. Marks it `finished` in the
/// caller's transaction (the operation itself runs in the same one).
pub fn claim(
    c: &Connection,
    ctx: &SessionCtx,
    policy: &ServerPolicyConfig,
    kind: Kind,
    id: &[u8; 16],
    now: i64,
) -> ApiResult<ActionRow> {
    // crypto §26.3 claim kinds: finished "in an `mp` session".
    ctx.require_kind(&[crate::db::sessions::SessionKind::Mp])?;
    settle_account(c, &ctx.account_id, policy, now)?;
    let a = store::get(c, &ctx.account_id, id)?.ok_or_else(ApiError::not_found)?;
    if a.kind != kind || a.claim_until.is_none() {
        return Err(ApiError::bad_request().with_details(json!({ "reason": "action_kind" })));
    }
    match a.state {
        State::Pending => return Err(ApiError::action_not_ready(a.not_before)),
        State::Ready => {}
        other => return Err(ApiError::action_cancelled(end_word(other))),
    }
    // IP-9 review M1 (D94): a claim kind is keyless-only; on an account that is keyed now (a
    // `key_add` applied, which also cancels it) it is never finished.
    if mode(c, &ctx.account_id)? != Mode::Keyless {
        return Err(ApiError::action_cancelled("superseded"));
    }
    if a.started_by_device != ctx.device_id {
        return Err(ApiError::forbidden().with_details(json!({ "reason": "not_initiator" })));
    }
    if a.claim_until.is_some_and(|u| now > u) {
        let reason = expiry_reason(c, &a, now)?;
        store::end(c, &a.action_id, State::Expired, now, None, reason)?;
        return Err(ApiError::action_cancelled("expired"));
    }
    // D89 item 2: a device frozen by a senior device's open revoke can't finish its own claim
    // actions either; the row stays `ready` and expires at `claim_until` (crypto §26.3).
    if super::frozen(c, &ctx.account_id, &ctx.device_id, now)? {
        return Err(ApiError::device_under_revocation());
    }
    store::end(
        c,
        &a.action_id,
        State::Finished,
        now,
        Some(&ctx.device_id),
        "finished",
    )?;
    record(c, ctx, now, "action_finished", &a)?;
    Ok(a)
}

/// The `end_reason` of a claim action that runs out (api.md §19.2): `frozen` when its initiator is
/// under revocation by a senior device at that moment (D89 item 2), else `expired`.
fn expiry_reason(c: &Connection, a: &ActionRow, now: i64) -> ApiResult<&'static str> {
    Ok(
        if super::frozen(c, &a.account_id, &a.started_by_device, now)? {
            "frozen"
        } else {
            "expired"
        },
    )
}

fn end_word(s: State) -> &'static str {
    match s {
        State::Cancelled => "cancelled",
        State::Superseded => "superseded",
        State::Expired => "expired",
        _ => "finished",
    }
}

/// `POST /v1/actions/{id}/cancel` after the device checks (api.md §19.2 "Cancel"): seniority
/// (crypto §26.3.2), then `cancelled`, the high-priority push, event, audit.
///
/// The initiator, or a device enrolled strictly before it, also when the action targets the
/// cancelling device (owner, D89 item 1: a senior target may stop a junior device's revoke of it). A
/// junior target is frozen by a senior revoke, which [`super::require_approver`] refuses before this.
pub fn cancel(c: &Connection, ctx: &SessionCtx, id: &[u8; 16], now: i64) -> ApiResult<ActionRow> {
    let a = store::get(c, &ctx.account_id, id)?.ok_or_else(ApiError::not_found)?;
    let initiator = a.started_by_device == ctx.device_id;
    if !initiator && !super::senior(c, &ctx.device_id, &a.started_by_device)? {
        return Err(ApiError::not_senior());
    }
    if !a.state.is_open() {
        return Err(ApiError::action_cancelled(end_word(a.state)));
    }
    store::end(
        c,
        &a.action_id,
        State::Cancelled,
        now,
        Some(&ctx.device_id),
        "cancelled",
    )?;
    let by = devices::get(c, &ctx.device_id)?
        .map(|d| d.name)
        .unwrap_or_default();
    let note = format!(
        "Account change cancelled by {}: {}{}.",
        clean_name(&by),
        a.kind.as_str(),
        target_note(&a)
    );
    enqueue_alert_note(
        c,
        now,
        Alert::ActionCancelled,
        Some(&by),
        Some(&ctx.node.node_name),
        Some(&note),
    )?;
    record(c, ctx, now, "action_cancelled", &a)?;
    Ok(a)
}

/// Supersedes the open actions of an account (a finished recovery: all; crypto §26.3).
pub fn supersede_all(c: &Connection, account: &AccountId, now: i64) -> ApiResult<()> {
    for a in store::open_of_account(c, account)? {
        store::end(c, &a.action_id, State::Superseded, now, None, "superseded")?;
        record_server(c, account, now, "action_superseded", &a)?;
    }
    Ok(())
}

/// A finished `mp_change` supersedes open claim actions started before it; a finished
/// `rotate_keys` or `kit_regen` supersedes an open `kit_regen` (crypto §26.3 "Superseded").
pub fn supersede_after(
    c: &Connection,
    account: &AccountId,
    finished: Kind,
    started_before: i64,
    now: i64,
) -> ApiResult<()> {
    for a in store::open_of_account(c, account)? {
        let hit = match finished {
            Kind::MpChange => a.claim_until.is_some() && a.started_at < started_before,
            Kind::RotateKeys | Kind::KitRegen => a.kind == Kind::KitRegen,
            _ => false,
        };
        if hit {
            store::end(c, &a.action_id, State::Superseded, now, None, "superseded")?;
            record_server(c, account, now, "action_superseded", &a)?;
        }
    }
    Ok(())
}

/// Revoking a device supersedes the actions it started (crypto §26.3).
pub fn supersede_started_by(
    c: &Connection,
    account: &AccountId,
    device: &DeviceId,
    now: i64,
) -> ApiResult<()> {
    for a in store::open_of_account(c, account)? {
        if a.started_by_device == *device {
            store::end(c, &a.action_id, State::Superseded, now, None, "superseded")?;
            record_server(c, account, now, "action_superseded", &a)?;
        }
    }
    Ok(())
}

/// Settles one account's open actions at `now` (lazily from requests, and from the job).
pub fn settle_account(
    c: &Connection,
    account: &AccountId,
    policy: &ServerPolicyConfig,
    now: i64,
) -> ApiResult<()> {
    let mut open = store::open_of_account(c, account)?;
    open.sort_by_key(|a| (a.not_before, a.started_at));
    settle_rows(c, &open, policy, now)?;
    drop_unused_pending_keys(c)?;
    Ok(())
}

/// Settles `rows` (sorted by `not_before`, `started_at`) in two passes: first the due transitions
/// (auto kinds apply, claim kinds become `ready`), then the claim-window expiries. A revoke that
/// applies in this pass so supersedes the revoked device's claims before they could be labelled
/// `frozen` (orchestrator, D89 round 2: `superseded` wins over `frozen`).
fn settle_rows(
    c: &Connection,
    rows: &[ActionRow],
    policy: &ServerPolicyConfig,
    now: i64,
) -> ApiResult<()> {
    for a in rows {
        settle_one(c, a, policy, now, Pass::Due)?;
    }
    for a in rows {
        settle_one(c, a, policy, now, Pass::Expiry)?;
    }
    Ok(())
}

/// The two passes of [`settle_rows`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Due,
    Expiry,
}

/// Deletes credentials a keyless `key_add` stored inactive whose action ended without applying
/// (cancelled, superseded, expired): they never counted as keys and would block adding the same key
/// again (review 2026-11-26).
fn drop_unused_pending_keys(c: &Connection) -> ApiResult<usize> {
    Ok(c.execute(
        "DELETE FROM webauthn_credentials WHERE active = 0 AND NOT EXISTS (
             SELECT 1 FROM delayed_actions d WHERE d.kind = 'key_add'
               AND d.state IN ('pending', 'ready') AND d.target = webauthn_credentials.credential_id)",
        [],
    )?)
}

/// The 60 s job over every account.
pub fn settle_all(c: &Connection, policy: &ServerPolicyConfig, now: i64) -> ApiResult<()> {
    let mut open = store::all_open(c)?;
    open.sort_by_key(|a| (a.not_before, a.started_at));
    settle_rows(c, &open, policy, now)?;
    drop_unused_pending_keys(c)?;
    store::purge_closed(c, now - KEEP_CLOSED_MS)?;
    Ok(())
}

fn recovery_open(c: &Connection, account: &AccountId) -> ApiResult<bool> {
    Ok(c.query_row(
        "SELECT COUNT(*) FROM recoveries WHERE account_id = ?1 AND state IN ('pending', 'claimed')",
        [&account.as_bytes()[..]],
        |r| r.get::<_, i64>(0),
    )? > 0)
}

fn settle_one(
    c: &Connection,
    listed: &ActionRow,
    policy: &ServerPolicyConfig,
    now: i64,
    pass: Pass,
) -> ApiResult<()> {
    let _ = policy;
    // Re-read: an action applied earlier in the same pass may have ended this one (a revoke
    // supersedes the revoked device's actions; review 2026-11-26). Due actions run in `not_before`
    // order, so whichever became due first wins.
    let Some(fresh) = store::get(c, &listed.account_id, &listed.action_id)? else {
        return Ok(());
    };
    let a = &fresh;
    match a.state {
        State::Pending if pass == Pass::Due && now >= a.not_before => {
            if a.claim_until.is_some() {
                store::mark_ready(c, &a.action_id)?;
            } else {
                // A mode change waits while a recovery is open (crypto §26.3.2).
                if a.kind == Kind::KeyAdd && recovery_open(c, &a.account_id)? {
                    return Ok(());
                }
                // D89 addendum (owner 2026-12-02): a key add whose initiator is frozen by a senior
                // device's open revoke waits; the revoke's apply supersedes it, its cancel lets it
                // apply at the next settle (crypto §26.3 "Cancelled by a key add").
                if a.kind == Kind::KeyAdd
                    && super::frozen(c, &a.account_id, &a.started_by_device, now)?
                {
                    return Ok(());
                }
                apply(c, a, now)?;
            }
        }
        State::Pending
            if pass == Pass::Due
                && a.reminder_sent_at.is_none()
                && now >= a.not_before - REMINDER_MS =>
        {
            let note = format!(
                "Pending account change: {}{}. It takes effect at {} unless cancelled.",
                a.kind.as_str(),
                target_note(a),
                crate::routes::misc::push::format_utc(a.not_before)
            );
            enqueue_alert_note(c, now, Alert::ActionReminder, None, None, Some(&note))?;
            store::mark_reminded(c, &a.action_id, now)?;
        }
        State::Ready if pass == Pass::Expiry && a.claim_until.is_some_and(|u| now > u) => {
            let reason = expiry_reason(c, a, now)?;
            store::end(c, &a.action_id, State::Expired, now, None, reason)?;
            record_server(c, &a.account_id, now, "action_expired", a)?;
        }
        _ => {}
    }
    Ok(())
}

fn param_b64(a: &ActionRow, k: &str) -> ApiResult<Vec<u8>> {
    a.params
        .as_ref()
        .and_then(|p| p.get(k))
        .and_then(Value::as_str)
        .and_then(|s| pvault_core::encoding::decode_b64url(s).ok())
        .ok_or_else(ApiError::internal)
}

fn param_i64(a: &ActionRow, k: &str) -> ApiResult<i64> {
    a.params
        .as_ref()
        .and_then(|p| p.get(k))
        .and_then(Value::as_i64)
        .ok_or_else(ApiError::internal)
}

/// Applies an auto kind with the parameters fixed at start (crypto §26.3 "Auto kinds"); a vanished
/// or revoked target supersedes it instead.
fn apply(c: &Connection, a: &ActionRow, now: i64) -> ApiResult<()> {
    let target_device = a
        .target
        .as_deref()
        .and_then(|t| <[u8; 16]>::try_from(t).ok())
        .map(DeviceId::from_bytes);
    let live_target = match target_device {
        Some(d) => devices::get_for_account(c, &a.account_id, &d)?.filter(|r| !r.is_revoked()),
        None => None,
    };
    let supersede = |c: &Connection| -> ApiResult<()> {
        store::end(c, &a.action_id, State::Superseded, now, None, "target_gone")?;
        record_server(c, &a.account_id, now, "action_superseded", a)
    };
    // IP-9 review M1 (D94): an auto kind applies only while the account is keyless. A device
    // `revoke` is the exception (never cancelled by a key add, D89 addendum). Anything else found
    // open on a keyed account (it can't be started there any more) ends `superseded`.
    if a.kind != Kind::Revoke && mode(c, &a.account_id)? != Mode::Keyless {
        store::end(c, &a.action_id, State::Superseded, now, None, "superseded")?;
        return record_server(c, &a.account_id, now, "action_superseded", a);
    }
    match a.kind {
        Kind::Revoke => {
            let Some(d) = live_target else {
                return supersede(c);
            };
            devices::revoke(
                c,
                &d.device_id,
                now,
                Some(&a.started_by_device),
                RevokeReason::User,
            )?;
            sessions::end_for_device(c, &d.device_id, now, EndReason::Revoked)?;
            ceremonies::delete_for_device(c, &d.device_id)?;
            supersede_started_by(c, &a.account_id, &d.device_id, now)?;
            let note = format!(
                "Removed: {} ({}).",
                clean_name(&d.name),
                d.platform.as_str()
            );
            enqueue_alert_note(c, now, Alert::DeviceRevoked, None, None, Some(&note))?;
        }
        Kind::DeviceKey => {
            // IP-9 review INFO (D94): refused as unsupported. No route starts this kind ([`start`]
            // refuses it), and a bare key replacement would skip the §4.10a swap (other sessions
            // ended, ceremonies dropped, attestation and approval key reset). A row from an older
            // build ends `superseded` without touching the device.
            store::end(c, &a.action_id, State::Superseded, now, None, "superseded")?;
            return record_server(c, &a.account_id, now, "action_superseded", a);
        }
        Kind::ApprovalKey => {
            let Some(d) = live_target else {
                return supersede(c);
            };
            let pk = param_b64(a, "approval_pk")?;
            super::set_approval_key(c, &d.device_id, &pk)?;
            // The new key's evidence is recorded only now that the key is installed (review
            // 2026-11-26: not at start, where a cancel would leave evidence for an unused key).
            if let Some(rec) = a.params.as_ref().and_then(|p| p.get("attestation_record")) {
                let rec =
                    super::AttestationRecord::from_json(rec).ok_or_else(ApiError::internal)?;
                super::set_attested(c, &d.device_id, &rec, now)?;
            }
        }
        Kind::KeyAdd => {
            let cred = a.target.clone().ok_or_else(ApiError::internal)?;
            let n = c.execute(
                "UPDATE webauthn_credentials SET active = 1 WHERE credential_id = ?1 AND account_id = ?2",
                rusqlite::params![cred, &a.account_id.as_bytes()[..]],
            )?;
            if n == 0 {
                return supersede(c);
            }
            super::set_mode(c, &a.account_id, Mode::Keyed, None)?;
            enqueue_alert_note(
                c,
                now,
                Alert::KeyAdded,
                None,
                None,
                Some("The account is keyed again."),
            )?;
            cancel_on_key_add(c, a, now)?;
        }
        Kind::DelayLower => {
            let v = param_i64(a, "action_delay_s")?;
            c.execute(
                "UPDATE accounts SET action_delay_s = ?2 WHERE account_id = ?1",
                rusqlite::params![&a.account_id.as_bytes()[..], v],
            )?;
        }
        Kind::Policy => {
            let v = param_i64(a, "mp_max_age_s")?;
            c.execute(
                "UPDATE accounts SET mp_max_age_s = ?2 WHERE account_id = ?1",
                rusqlite::params![&a.account_id.as_bytes()[..], v],
            )?;
        }
        _ => return Ok(()),
    }
    store::end(c, &a.action_id, State::Applied, now, None, "applied")?;
    record_server(c, &a.account_id, now, "action_applied", a)?;
    let note = format!(
        "Account change applied: {}{}.",
        a.kind.as_str(),
        target_note(a)
    );
    enqueue_alert_note(c, now, Alert::ActionApplied, None, None, Some(&note))?;
    Ok(())
}

/// D89 item 3 (crypto §26.3 "Cancelled by a key add"): once a `key_add` is applied the account is
/// keyed, so every other open delayed action is cancelled (`end_reason = key_added`), whoever
/// started it, with one high-priority push naming them. A device `revoke` is never cancelled (owner,
/// D89 addendum 2026-12-02). The caller marks `added` itself `applied`.
fn cancel_on_key_add(c: &Connection, added: &ActionRow, now: i64) -> ApiResult<usize> {
    // IP-9 review M3 (D94): approvals given (or waiting) while the account was keyless are void
    // once it is keyed; a keyed sign-in or enrolment needs a security key.
    crate::db::approvals::void_open(c, &added.account_id, now)?;
    // D105 (a): so are security-key ceremonies begun before it applied (a keyless begin took no
    // step-up); they end here, and `security-keys/finish` refuses a mode mismatch as well.
    crate::db::ceremonies::end_open_key_adds(c, &added.account_id, now)?;
    let mut words = Vec::new();
    for o in store::open_of_account(c, &added.account_id)? {
        if o.action_id == added.action_id || o.kind == Kind::Revoke {
            continue;
        }
        if store::end(c, &o.action_id, State::Cancelled, now, None, "key_added")? {
            record_server(c, &o.account_id, now, "action_cancelled", &o)?;
            words.push(format!("{}{}", o.kind.as_str(), target_note(&o)));
        }
    }
    if !words.is_empty() {
        let note = format!(
            "{} pending account change{} cancelled because a security key was added: {}.",
            words.len(),
            if words.len() == 1 { "" } else { "s" },
            words.join(", ")
        );
        enqueue_alert_note(
            c,
            now,
            Alert::ActionsCancelledKeyAdded,
            None,
            None,
            Some(&note),
        )?;
    }
    Ok(words.len())
}

/// Whether the account is keyless now (settles first, so a just-applied `key_add` counts).
pub fn keyless_now(
    c: &Connection,
    account: &AccountId,
    policy: &ServerPolicyConfig,
    now: i64,
) -> ApiResult<bool> {
    settle_account(c, account, policy, now)?;
    Ok(mode(c, account)? == Mode::Keyless)
}
