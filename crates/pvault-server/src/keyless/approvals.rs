//! Device approvals with a typed code (crypto §26.4, api.md §19.3).

use pvault_core::device::ApprovalCode;
use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::auth::session::SessionCtx;
use crate::db::approvals::{self as store, ApprovalRow, Kind, MAX_WRONG_CODES, TTL_MS};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::devices;
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::policy::ServerPolicyConfig;
use crate::rng::{ServerRng, random_array};
use crate::routes::misc::push::{Alert, clean_name, enqueue_alert_note};

/// Approvals per `(account, peer)` per 15 min (api.md §19.3).
pub const MAX_PER_PEER: i64 = 5;
const WINDOW_MS: i64 = 15 * 60 * 1000;
/// The per-account alert band of approvals created (api.md §19.3, §1.8): 10 / 24 h, then 50, 100, …
/// (never a block, CR-18).
pub const ALERT_APPROVALS: i64 = 10;
const DAY_MS: i64 = 86_400_000;

/// The requesting device of a new approval.
pub struct Requester<'a> {
    /// Its id.
    pub device_id: DeviceId,
    /// `sign_alg` code.
    pub sign_alg: u8,
    /// `sign_pk`.
    pub sign_pk: &'a [u8],
    /// Name.
    pub name: &'a str,
    /// Platform word.
    pub platform: &'a str,
}

/// A created approval, with the code for the creator only.
pub struct Created {
    /// The row.
    pub row: ApprovalRow,
    /// The code (shown on the new side only; never stored).
    pub code: ApprovalCode,
}

/// The §4.4 fingerprint of a `sign_pk` ("1a2b 3c4d 5e6f 7a8b": the first 8 bytes of SHA-256 in four
/// groups), as the enrolment screen shows it.
pub fn fingerprint(sign_pk: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(sign_pk);
    h[..8]
        .chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Creates an approval bound to `(account, device, sign_pk, challenge)` after `AuthKey` (and for the
/// web the device signature) was verified; reserves the challenge until the approval expires; pushes
/// "New device waiting for approval".
#[allow(clippy::too_many_arguments)]
pub fn create(
    c: &Connection,
    rng: &dyn ServerRng,
    account: &AccountId,
    kind: Kind,
    who: &Requester<'_>,
    challenge: &[u8; 32],
    node: &NodeIdentity,
    now: i64,
) -> ApiResult<Created> {
    if store::count_for_peer_since(c, account, &node.node_stable_id, now - WINDOW_MS)?
        >= MAX_PER_PEER
    {
        return Err(ApiError::rate_limited(
            u64::try_from(WINDOW_MS / 1000).unwrap_or(900),
        ));
    }
    let approval_id = random_array::<16>(rng)?;
    let code = ApprovalCode::from_bits(random_array::<5>(rng)?);
    let row = ApprovalRow {
        approval_id,
        account_id: *account,
        kind: kind.as_str().to_owned(),
        device_id: who.device_id,
        sign_alg: who.sign_alg,
        sign_pk: who.sign_pk.to_vec(),
        device_name: who.name.to_owned(),
        platform: who.platform.to_owned(),
        challenge: *challenge,
        code_hash: code.hash(&pvault_core::encoding::ApprovalId::from_bytes(approval_id)),
        wrong_codes: 0,
        state: "waiting".into(),
        created_at: now,
        expires_at: now + TTL_MS,
        created_peer: node.node_stable_id.clone(),
        created_peer_name: peer_display(node),
        decided_by_device: None,
        decided_at: None,
    };
    store::insert(c, &row)?;
    crate::db::challenges::reserve(c, challenge, &approval_id, row.expires_at)?;
    let note = format!(
        "New device waiting for approval: {} ({}) from {}.",
        clean_name(who.name),
        who.platform,
        clean_name(&row.created_peer_name)
    );
    enqueue_alert_note(c, now, Alert::ApprovalWaiting, None, None, Some(&note))?;
    // api.md §19.3 / §1.8 (IP-9 review L5): an account-wide alert band, never a block.
    let n = crate::http::ratelimit::bump_alert(
        c,
        &crate::http::ratelimit::keys::alert_approvals(account),
        DAY_MS,
        now,
    )?;
    if crate::http::ratelimit::alert_due(n, ALERT_APPROVALS) {
        enqueue_alert_note(
            c,
            now,
            Alert::ApprovalFlood,
            None,
            Some(&row.created_peer_name),
            Some(&format!("Count: {n} in 24 hours.")),
        )?;
    }
    audit::record(
        c,
        now,
        &AuditEntry::new("approval_created", Outcome::Ok)
            .account(*account)
            .node(node)
            .detail(json!({
                "approval_id": encode_b64url(&approval_id),
                "kind": kind.as_str(),
                "device_id": who.device_id.to_b64url(),
            })),
    )?;
    Ok(Created { row, code })
}

/// What the approval screen shows as the requesting peer: the address and, with gate `tailscale`, the
/// node name (crypto §26.4).
pub fn peer_display(node: &NodeIdentity) -> String {
    let addr = crate::policy::canonical_ip(node.peer_ip).to_string();
    if node.node_name == addr {
        addr
    } else {
        format!("{} ({addr})", node.node_name)
    }
}

/// A waiting approval as an approver device sees it (api.md §19.3 "List"): [`store::to_json`] plus
/// the comparison of the requesting peer with the viewer's own (IP-9 weakness 4, D97):
/// `viewer_peer` (the approver's own peer, shown next to `peer`), `same_peer` (both requests came
/// from the same Tailscale node, or with gate `none` the same address) and `peer_known` (the
/// requesting peer is the enrolment or last-seen node of another live device of the account). A
/// request relayed by a phishing page comes from the relay's node: neither flag is set, and the
/// approval screen warns.
pub fn approver_json(
    c: &Connection,
    a: &ApprovalRow,
    viewer: &NodeIdentity,
    now: i64,
) -> ApiResult<Value> {
    let mut v = store::to_json(a, &fingerprint(&a.sign_pk), now);
    let same_peer = a.created_peer == viewer.node_stable_id;
    let peer_known = devices::list(c, &a.account_id)?.iter().any(|d| {
        !d.is_revoked()
            && d.device_id != a.device_id
            && (d.enrolled_node == a.created_peer
                || d.last_seen_node.as_deref() == Some(a.created_peer.as_str()))
    });
    v["viewer_peer"] = json!(peer_display(viewer));
    v["same_peer"] = json!(same_peer);
    v["peer_known"] = json!(peer_known);
    Ok(v)
}

/// The `{approval}` answer to the creator (the code included, once).
pub fn creator_json(c: &Created) -> Value {
    json!({
        "approval_id": encode_b64url(&c.row.approval_id),
        "code": c.code.display(),
        "expires_at": c.row.expires_at,
        "fingerprint": fingerprint(&c.row.sign_pk),
    })
}

/// Approve with the typed code (api.md §19.3 "Approve", after the device checks and DO + approval
/// signature / `AuthKey`). A wrong code: `422 approval_code_invalid`, the approval's count + 1 (the
/// third ends it `denied`); the session's device-op failure count is bumped by the caller.
pub fn approve(
    c: &Connection,
    ctx: &SessionCtx,
    policy: &ServerPolicyConfig,
    id: &[u8; 16],
    code: &str,
    now: i64,
) -> ApiResult<Result<ApprovalRow, ApiError>> {
    // IP-9 review M3 (D94): only while the account is keyless (settled first, so a `key_add` that is
    // due counts; its apply voids the open approvals).
    let keyless = super::actions::keyless_now(c, &ctx.account_id, policy, now)?;
    let a = store::get(c, id)?
        .filter(|a| a.account_id == ctx.account_id)
        .ok_or_else(ApiError::not_found)?;
    if !keyless {
        store::set_state(c, id, "waiting", "expired", None, now)?;
        return Err(key_added());
    }
    match a.state.as_str() {
        "waiting" if now < a.expires_at => {}
        "waiting" | "expired" => return Err(ApiError::approval_expired()),
        "denied" => return Err(ApiError::approval_denied()),
        _ => return Err(ApiError::approval_expired()),
    }
    let aid = pvault_core::encoding::ApprovalId::from_bytes(*id);
    let ok = ApprovalCode::parse(code).is_ok_and(|c| c.matches(&aid, &a.code_hash));
    if !ok {
        let n = store::bump_wrong(c, id)?;
        if n >= MAX_WRONG_CODES {
            store::set_state(c, id, "waiting", "denied", None, now)?;
            enqueue_alert_note(
                c,
                now,
                Alert::ApprovalDenied,
                None,
                None,
                Some("Three wrong codes ended a device approval."),
            )?;
        }
        audit::record(
            c,
            now,
            &AuditEntry::new("approval_code_invalid", Outcome::Denied)
                .account(ctx.account_id)
                .device(ctx.device_id)
                .session(ctx.session_id)
                .node(&ctx.node)
                .detail(json!({ "approval_id": encode_b64url(id), "wrong_codes": n })),
        )?;
        return Ok(Err(ApiError::approval_code_invalid()));
    }
    store::set_state(c, id, "waiting", "approved", Some(&ctx.device_id), now)?;
    audit::record(
        c,
        now,
        &AuditEntry::new("approval_granted", Outcome::Ok)
            .account(ctx.account_id)
            .device(ctx.device_id)
            .session(ctx.session_id)
            .node(&ctx.node)
            .detail(
                json!({ "approval_id": encode_b64url(id), "device_id": a.device_id.to_b64url() }),
            ),
    )?;
    Ok(Ok(a))
}

/// Deny (any attested native device not under revocation; a click may deny, D46).
pub fn deny(c: &Connection, ctx: &SessionCtx, id: &[u8; 16], now: i64) -> ApiResult<()> {
    let a = store::get(c, id)?
        .filter(|a| a.account_id == ctx.account_id)
        .ok_or_else(ApiError::not_found)?;
    if a.state != "waiting" || now >= a.expires_at {
        return Err(ApiError::approval_expired());
    }
    store::set_state(c, id, "waiting", "denied", Some(&ctx.device_id), now)?;
    let by = devices::get(c, &ctx.device_id)?
        .map(|d| d.name)
        .unwrap_or_default();
    let note = format!("Sign-in denied on {}.", clean_name(&by));
    enqueue_alert_note(c, now, Alert::ApprovalDenied, Some(&by), None, Some(&note))?;
    audit::record(
        c,
        now,
        &AuditEntry::new("approval_denied", Outcome::Ok)
            .account(ctx.account_id)
            .device(ctx.device_id)
            .session(ctx.session_id)
            .node(&ctx.node)
            .detail(json!({ "approval_id": encode_b64url(id) })),
    )?;
    Ok(())
}

/// Takes an approved approval in the session-creating transaction (api.md §19.3 "Use"): approved,
/// bound to the same device, `sign_pk` and challenge, unexpired; it becomes `used`.
#[allow(clippy::too_many_arguments)]
pub fn take(
    c: &Connection,
    policy: &ServerPolicyConfig,
    id: &[u8; 16],
    account: &AccountId,
    device: &DeviceId,
    sign_pk: &[u8],
    challenge: &[u8; 32],
    now: i64,
) -> ApiResult<ApprovalRow> {
    let a = store::get(c, id)?.ok_or_else(ApiError::approval_required)?;
    if a.account_id != *account
        || a.device_id != *device
        || a.sign_pk != sign_pk
        || a.challenge != *challenge
    {
        return Err(ApiError::approval_required());
    }
    // IP-9 review M3 (D94): an approval is used only while the account is keyless; a `key_add`
    // applied since (settled here first) voided it.
    if !super::actions::keyless_now(c, account, policy, now)? {
        return Err(key_added());
    }
    match a.state.as_str() {
        "approved" if now < a.expires_at => {}
        "denied" => return Err(ApiError::approval_denied()),
        "approved" | "waiting" if now >= a.expires_at => return Err(ApiError::approval_expired()),
        "expired" => return Err(ApiError::approval_expired()),
        _ => return Err(ApiError::approval_required()),
    }
    if !store::set_state(c, id, "approved", "used", None, now)? {
        return Err(ApiError::approval_required());
    }
    Ok(a)
}

/// `410 approval_expired {reason: "key_added"}`: the account is keyed now (IP-9 review M3, D94).
fn key_added() -> ApiError {
    ApiError::approval_expired().with_details(json!({ "reason": "key_added" }))
}
