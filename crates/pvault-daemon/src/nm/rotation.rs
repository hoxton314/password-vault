//! Phase 6: the rotation kinds of native-messaging protocol v2 (`docs/PHASE6-IPC.md` §3, §4, §6),
//! for the paired extension. Same authentication, cancellation and relay as every paired kind
//! (`super::items::PAIRED`); the results are core's shared JSON views
//! (`pvault_core::rotation::view`), so they are exactly what the standalone extension's WASM
//! `VaultSession` answers.
//!
//! | Request | Result |
//! |---|---|
//! | `rotation_queue {day_start_ms}` | the personal vault's queue (metadata only) |
//! | `rotation_current {url, top_url}` | the rotation for this tab, or `null` |
//! | `rotation_start {vault_id, item_id}` | `{attempt_id, revision}` |
//! | `rotation_record_discovery {vault_id, item_id, found_by, locating_ms}` | `ok` |
//! | `rotation_set_sub_step {vault_id, item_id, sub_step}` | `ok` (`signing_in` / `verifying`) |
//! | `rotation_generate {vault_id, item_id, url, top_url, page_hints}` | `{revision, length, …}`, only after the server acknowledged the candidate; never the password |
//! | `rotation_fill_values {vault_id, item_id, url, top_url}` | **secret** `{username, current, candidate}` |
//! | `rotation_submitted {vault_id, item_id}` | `ok` |
//! | `rotation_outcome {vault_id, item_id, outcome, snooze?, reason?, works?}` | `ok` |
//! | `rotation_learn_url {vault_id, item_id, url}` | `{other_host}` |
//! | `rotation_save_typed {vault_id, item_id, url, top_url, password}` | `{revision, length, entropy_bits, policy_source: "typed", …, weak}` after the server acknowledged the typed candidate (Q8); never the password |
//! | `rotation_set_generator_policy {vault_id, item_id, policy}` | `ok`: the item override (`policy` = the desktop's `GeneratorPolicyView` map, or `null` to clear), only for an item whose open attempt this connection started or that is the desktop's open target (`not_started_here` otherwise); a map core refuses → `bad_request` |
//! | `rotation_pending_open` | the desktop's pending "Open" `{vault_id, item_id, url}` (taken once), or `null` |
//!
//! Rules: no YubiKey touch for any of these (D53). A password leaves only through
//! `rotation_fill_values` (and `fill_values` with `which: "candidate"`), with the checks of
//! `fill_values`: the core matcher with the **item's own URL rules**, the D49 frame rules
//! (`no_match`, `copy_only`, `not_fill_eligible`), and the D24 re-auth of a sensitive item in the
//! daemon's prompt (naming the browser and the page origin). `rotation_fill_values` never fills a
//! sibling (review 2 M-3; `fill_values which:"candidate"` keeps the ordinary `allow_sibling` rule).
//! `rotation.change_url`, `candidate.origin` and the discovery URLs never authorise a fill (M2).
//! `rotation_generate` needs a page `url` that is a fill match (`Use::Fill`) of the item; the
//! candidate's origin is that page's `https://` origin. `rotation_current` offers only fill
//! matches (review 2 L-4). `rotation_outcome` `rotated` and `resolve` with `works: candidate` make
//! the candidate the password: on a D24 sensitive item they need the master password first
//! (review 2 M-1, as `update_password`). The attempts "started here" (§4) are per unlock and per
//! connection (`backend::rotation::Started`).
//!
//! The daemon's "Open" (`RotationOpen`) reaches the extension as the content-free event
//! `rotation_open` ([`push_open`]); the extension then asks `rotation_pending_open` for the page
//! to open in a new tab ([`pending_open`]), and `rotation_current` on that tab. The opened URL
//! only navigates: it never authorises a fill (M2).

use std::collections::HashMap;
use std::sync::Arc;

use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::generator::PageHints;
use pvault_core::matcher::view::{RotationFlags, Row, Use};
use pvault_core::matcher::{Scheme, normalise, registrable_domain};
use pvault_core::model::{DetailsBody, LoginOverview, OverviewBody, RotationState};
use pvault_core::rotation::view::{
    ViewItem, current_attempt, current_json, generate_json, learn_url_json, shown_unconfirmed,
    typed_json,
};
use pvault_core::rotation::{DiscoveryStep, discovery_plan, policy_from_json};
use pvault_core::secret::SecretString;
use pvault_native::ipc::{
    ErrorCode, Event, GeneratorPolicyView, IpcError, PromptAudience, RotationAction, SecretField,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Auth, D, In, NmErr, NmService, Out, Paired, lock, secret_out};
use crate::backend::rotation as brot;
use crate::backend::{DaemonTransport, Vault};
use crate::daemon::{Backend as _, as_approval, with_audience, with_requester};

/// The rotation kinds (appended to `super::items::PAIRED`; a test checks they all are).
#[cfg(test)]
pub(super) const KINDS: &[&str] = &[
    "rotation_queue",
    "rotation_current",
    "rotation_start",
    "rotation_record_discovery",
    "rotation_set_sub_step",
    "rotation_generate",
    "rotation_fill_values",
    "rotation_submitted",
    "rotation_outcome",
    "rotation_learn_url",
    "rotation_save_typed",
    "rotation_pending_open",
    "rotation_set_generator_policy",
];

/// `page_hints` of `rotation_generate`: what the change form's new-password field says
/// (untrusted; a malformed `passwordrules` is skipped and reported).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct PageHintsIn {
    passwordrules: Option<String>,
    min_length: Option<u64>,
    max_length: Option<u64>,
}

impl PageHintsIn {
    fn hints(&self) -> PageHints {
        let n = |v: Option<u64>| v.and_then(|n| usize::try_from(n).ok());
        PageHints {
            passwordrules: self.passwordrules.clone(),
            min_length: n(self.min_length),
            max_length: n(self.max_length),
        }
    }
}

fn plain(id: &Value, result: Value) -> Out {
    Out::Plain(json!({ "type": "result", "id": id, "result": result }))
}

fn ok(id: &Value) -> Out {
    Out::Plain(json!({ "type": "ok", "id": id }))
}

fn parsed(json: &str) -> Value {
    serde_json::from_str(json).unwrap_or(Value::Null)
}

fn bad(msg: &str) -> NmErr {
    NmErr::new("bad_request", msg)
}

/// The core codes a refusal may carry (`ErrorCode::Rotation`'s message), as static protocol
/// codes; anything else is `rotation_refused`.
const ROTATION_CODES: &[&str] = &[
    "not_a_login",
    "wrong_rotation_state",
    "unresolved_candidate",
    "no_open_attempt",
    "unknown_value",
    "bad_change_url",
    "bad_candidate_origin",
    "invalid_generator_policy",
    "candidate_not_saved",
    "candidate_breached",
    "empty_password",
    "not_in_queue",
    "candidate_exists",
    "no_candidate",
    "bad_rules",
    "below_floor",
    "unsatisfiable",
];

/// A request-layer error in the protocol's terms (`network` for a breach check that can't run).
fn nm_err(e: &IpcError) -> NmErr {
    match e.code {
        ErrorCode::Rotation => {
            let code = ROTATION_CODES
                .iter()
                .find(|c| **c == e.message)
                .copied()
                .unwrap_or("rotation_refused");
            NmErr::new(code, e.message.clone())
        }
        _ => NmErr::from_ipc(e),
    }
}

fn ids(m: &In) -> Result<(VaultId, ItemId), NmErr> {
    let v =
        VaultId::from_b64url(m.need(&m.vault_id, "vault_id")?).map_err(|_| bad("bad vault_id"))?;
    let i = ItemId::from_b64url(m.need(&m.item_id, "item_id")?).map_err(|_| bad("bad item_id"))?;
    Ok((v, i))
}

fn top(m: &In) -> Option<&str> {
    m.top_url.as_deref().filter(|t| !t.is_empty())
}

fn row<'a>(rows: &'a [Row], v: &VaultId, i: &ItemId) -> Result<&'a Row, NmErr> {
    rows.iter()
        .find(|r| r.vault_id == *v && r.item_id == *i)
        .ok_or_else(|| NmErr::new("unknown_item", "no such item"))
}

/// The item must be one the paired extension may see (the request layer's list).
async fn visible<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    v: &VaultId,
    i: &ItemId,
) -> Result<(), NmErr> {
    let rows = super::items::rows(d, vault, paired).await?;
    row(&rows, v, i).map(drop)
}

/// The rotation kinds.
pub(crate) async fn handle<T: DaemonTransport>(
    d: &Arc<D<T>>,
    vault: &Arc<Vault<T>>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let id = &m.id;
    let started = &vault.rot.started;
    match m.kind.as_str() {
        "rotation_queue" => {
            let json =
                brot::queue_json_for(vault, started, None, m.day_start_ms.unwrap_or_default())
                    .await
                    .map_err(|e| nm_err(&e))?;
            Ok(plain(id, parsed(&json)))
        }
        "rotation_current" => current(d, vault, paired, m).await,
        "rotation_pending_open" => pending_open(d, vault, paired, m).await,
        "rotation_set_generator_policy" => set_policy(d, vault, paired, m).await,
        "rotation_start" => {
            let (v, i) = ids(m)?;
            visible(d, vault, paired, &v, &i).await?;
            let (attempt, revision) = brot::start_now(vault, started, v, i)
                .await
                .map_err(|e| nm_err(&e))?;
            Ok(plain(
                id,
                json!({ "attempt_id": attempt.to_b64url(), "revision": revision }),
            ))
        }
        "rotation_record_discovery" => {
            let action = RotationAction::RecordDiscovery {
                found_by: m.need(&m.found_by, "found_by")?.to_owned(),
                locating_ms: m.locating_ms,
            };
            act(d, vault, paired, m, &action).await
        }
        "rotation_set_sub_step" => {
            let s = m.need(&m.sub_step, "sub_step")?;
            if !matches!(s, "signing_in" | "verifying") {
                return Err(bad("sub_step must be signing_in or verifying"));
            }
            let action = RotationAction::SetSubStep {
                sub_step: s.to_owned(),
            };
            act(d, vault, paired, m, &action).await
        }
        "rotation_generate" => generate(d, vault, paired, m).await,
        "rotation_save_typed" => save_typed(d, vault, paired, m).await,
        "rotation_fill_values" => fill(d, vault, paired, m).await,
        "rotation_submitted" => {
            let (v, i) = ids(m)?;
            visible(d, vault, paired, &v, &i).await?;
            brot::set_submitted(vault, v, i)
                .await
                .map_err(|e| nm_err(&e))?;
            Ok(ok(id))
        }
        "rotation_outcome" => {
            let need = |f: &Option<String>, n: &str| m.need(f, n).map(str::to_owned);
            let outcome = m.need(&m.outcome, "outcome")?;
            let action = match outcome {
                "rotated" => RotationAction::Confirm,
                "rejected" => RotationAction::RejectCandidate,
                "abandon" => RotationAction::Abandon,
                "skip" => RotationAction::Skip {
                    snooze: need(&m.snooze, "snooze")?,
                },
                "site_broken" => RotationAction::SiteBroken,
                "account_closed" => RotationAction::AccountClosed {
                    reason: need(&m.reason, "reason")?,
                },
                "resolve" => RotationAction::ResolveUnconfirmed {
                    works: need(&m.works, "works")?,
                },
                _ => return Err(bad("unknown outcome")),
            };
            if brot::changes_password(&action) {
                // D24 (crypto §10, review 2 M-1): the candidate becomes the password of a
                // sensitive login only after the master password, as for `update_password`.
                let (v, i) = ids(m)?;
                let rows = super::items::rows(d, vault, paired).await?;
                let r = row(&rows, &v, &i)?;
                if r.overview.common.details_need_reauth() {
                    super::items::confirm_sensitive(
                        d,
                        vault,
                        paired,
                        "change the password of a sensitive login",
                    )
                    .await?;
                }
            }
            let out = act(d, vault, paired, m, &action).await?;
            if outcome != "rejected" {
                let (v, i) = ids(m)?;
                let mut t = lock(&vault.rot.open_target);
                if t.as_ref().is_some_and(|t| t.vault == v && t.item == i) {
                    *t = None;
                }
            }
            Ok(out)
        }
        "rotation_learn_url" => {
            let (v, i) = ids(m)?;
            let url = m.need(&m.url, "url")?;
            visible(d, vault, paired, &v, &i).await?;
            let action = RotationAction::SetChangeUrl(Some(url.to_owned()));
            brot::act_now(vault, started, v, i, &action)
                .await
                .map_err(|e| nm_err(&e))?;
            let (ov, _) = vault
                .client()
                .await
                .item(&v, &i)
                .map_err(|_| NmErr::new("unknown_item", "no such item"))?;
            Ok(plain(id, parsed(&learn_url_json(&ov, url))))
        }
        _ => Err(NmErr::new("unsupported", "unknown request type")),
    }
}

/// A state change of `(vault_id, item_id)` → `ok`.
async fn act<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
    action: &RotationAction,
) -> Result<Out, NmErr> {
    let (v, i) = ids(m)?;
    visible(d, vault, paired, &v, &i).await?;
    brot::act_now(vault, &vault.rot.started, v, i, action)
        .await
        .map_err(|e| nm_err(&e))?;
    Ok(ok(&m.id))
}

/// Whether `(v, i)` is a fill match of `url` by the item's own rules (not a sibling, not a
/// `copy_only` frame, review 2 L-4): where a rotation for this tab may be offered.
fn on_page(rows: &[Row], v: &VaultId, i: &ItemId, url: &str, top: Option<&str>) -> bool {
    matches!(super::items::use_of_item(rows, v, i, url, top), Use::Fill)
}

/// `rotation_current`: the desktop's open target if it matches the tab by the item's own rules,
/// else the first item `in_progress` (or shown as unconfirmed) that does; `null` otherwise.
async fn current<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let url = m.need(&m.url, "url")?;
    let rows = super::items::rows(d, vault, paired).await?;
    let started = vault.rot.started.snapshot();
    let target = lock(&vault.rot.open_target).clone();
    let c = vault.client().await;
    let mut pick = target
        .filter(|t| on_page(&rows, &t.vault, &t.item, url, top(m)))
        .map(|t| (t.vault, t.item));
    if pick.is_none() {
        for r in &rows {
            let OverviewBody::Login(l) = &r.overview.body else {
                continue;
            };
            let Some(rot) = l.rotation.as_ref() else {
                continue;
            };
            let unconfirmed = || {
                let attempt = c
                    .item(&r.vault_id, &r.item_id)
                    .ok()
                    .and_then(|(_, det)| current_attempt(&det));
                shown_unconfirmed(rot, attempt, &started)
            };
            if (rot.state == RotationState::InProgress || unconfirmed())
                && on_page(&rows, &r.vault_id, &r.item_id, url, top(m))
            {
                pick = Some((r.vault_id, r.item_id));
                break;
            }
        }
    }
    let json = match pick {
        Some((v, i)) => {
            let (ov, det) = c
                .item(&v, &i)
                .map_err(|_| NmErr::new("unknown_item", "no such item"))?;
            let it = ViewItem {
                item_id: i,
                revision: brot::revision(&c, &v, &i),
                overview: &ov,
                details: Some(&det),
            };
            current_json(&v, Some(&it), &started)
        }
        None => "null".to_owned(),
    };
    Ok(plain(&m.id, parsed(&json)))
}

/// `In::policy`: a field that is present, even as `null`, is `Some`.
pub(crate) fn present<'de, De: serde::Deserializer<'de>>(
    d: De,
) -> Result<Option<Value>, De::Error> {
    Value::deserialize(d).map(Some)
}

/// `rotation_set_generator_policy` (rotation-agent §2.5 presets in the side panel): stores
/// `policy` as the item override through the desktop's path (`RotationAction::SetGeneratorPolicy`,
/// core `rotation_set_generator_policy`). The map is checked by core first (`policy_from_json`:
/// the `GeneratorPolicyView` shape, buildable by the generator; else `bad_request`). Only for the
/// item the owner has open in this panel: its open attempt was started on this connection (§4
/// "started here"), or it is the desktop's recorded open target, the item `rotation_current`
/// offers this connection first (lead decision 5, 2026-11-18: an attempt the desktop started and
/// opened here); else `not_started_here`.
async fn set_policy<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (v, i) = ids(m)?;
    let raw = m.policy.as_ref().ok_or_else(|| bad("missing \"policy\""))?;
    let invalid = || bad("invalid_generator_policy");
    policy_from_json(&raw.to_string()).map_err(|_| invalid())?;
    let view: Option<GeneratorPolicyView> =
        serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
    visible(d, vault, paired, &v, &i).await?;
    let attempt = vault
        .client()
        .await
        .item(&v, &i)
        .ok()
        .and_then(|(_, det)| current_attempt(&det));
    let conn = crate::daemon::request_connection().unwrap_or(0);
    let is_target = lock(&vault.rot.open_target)
        .as_ref()
        .is_some_and(|t| t.vault == v && t.item == i);
    if !is_target && !attempt.is_some_and(|a| vault.rot.started.started_by(&a, conn)) {
        return Err(NmErr::new(
            "not_started_here",
            "start the rotation of this item in this panel first",
        ));
    }
    let action = RotationAction::SetGeneratorPolicy(view);
    brot::act_now(vault, &vault.rot.started, v, i, &action)
        .await
        .map_err(|e| match nm_err(&e) {
            e if e.code == "invalid_generator_policy" => invalid(),
            e => e,
        })?;
    Ok(ok(&m.id))
}

/// `rotation_pending_open`: the target the desktop's `RotationOpen` recorded, taken once (a second
/// call is `null`; `rotation_current` still prefers the target). `{vault_id, item_id, url}`, where
/// `url` is the page of the recorded plan step ([`open_url`]). A target the peer may not see stays
/// for another paired connection (`null` here). Navigation only: the URL never authorises a fill
/// or widens where one may go (M2); nothing secret.
async fn pending_open<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let Some(t) = lock(&vault.rot.open_target)
        .clone()
        .filter(|t| t.pending_open)
    else {
        return Ok(plain(&m.id, Value::Null));
    };
    let rows = super::items::rows(d, vault, paired).await?;
    if row(&rows, &t.vault, &t.item).is_err() {
        return Ok(plain(&m.id, Value::Null));
    }
    let url = {
        let c = vault.client().await;
        match c.item(&t.vault, &t.item) {
            Ok((ov, _)) => match &ov.body {
                OverviewBody::Login(l) => open_url(l, t.step),
                _ => None,
            },
            Err(_) => return Ok(plain(&m.id, Value::Null)),
        }
    };
    // Taken only if it is still the same target (a new "Open" meanwhile stays pending).
    {
        let mut cur = lock(&vault.rot.open_target);
        match cur.as_mut() {
            Some(c) if c.pending_open && c.vault == t.vault && c.item == t.item => {
                c.pending_open = false;
            }
            _ => return Ok(plain(&m.id, Value::Null)),
        }
    }
    Ok(plain(
        &m.id,
        json!({
            "vault_id": t.vault.to_b64url(),
            "item_id": t.item.to_b64url(),
            "url": url,
        }),
    ))
}

/// The page to open for plan step `step` of core's `discovery_plan` (the plan the desktop's
/// `RotationDiscoveryPlan` showed, rebuilt from the item now): the step's https URL if it is the
/// learned change URL or on the item's own site (one of its hosts, or that host's registrable
/// domain: the heuristics root). A step without a URL (heuristics with `root_url: null`, by hand
/// with no `site_url`), a quirks URL on another site, no step or one past the plan → the item's
/// own `https://<first host>/` (the by-hand `site_url`), else `None`.
fn open_url(l: &LoginOverview, step: Option<u32>) -> Option<String> {
    let plan = discovery_plan(l);
    // The item's own hosts: one well-known step per host (core §2.4 step 3).
    let own: Vec<_> = plan
        .steps
        .iter()
        .filter_map(|s| match s {
            DiscoveryStep::WellKnown { url, .. } => normalise(url, false).ok().map(|u| u.host),
            _ => None,
        })
        .collect();
    let own_site = |url: &str| {
        normalise(url, false).ok().is_some_and(|u| {
            u.scheme == Scheme::Https
                && own.iter().any(|h| {
                    *h == u.host
                        || registrable_domain(h)
                            .is_some_and(|r| registrable_domain(&u.host).as_ref() == Some(&r))
                })
        })
    };
    let picked = step
        .and_then(|i| plan.steps.get(usize::try_from(i).ok()?))
        .and_then(|s| match s {
            DiscoveryStep::Learned { url } => Some(url.clone()),
            DiscoveryStep::Quirks { url, .. } | DiscoveryStep::WellKnown { url, .. } => {
                own_site(url).then(|| url.clone())
            }
            DiscoveryStep::Heuristics { root_url, .. } => root_url.clone().filter(|u| own_site(u)),
            DiscoveryStep::ByHand { site_url } => site_url.clone(),
        });
    picked.or_else(|| match plan.steps.last() {
        Some(DiscoveryStep::ByHand { site_url }) => site_url.clone(),
        _ => None,
    })
}

/// The change page `url` must be a fill match of `(v, i)` by the item's own rules (M2, D49: not a
/// sibling, not a `copy_only` frame) and https; its origin is the candidate's.
fn change_page_origin(
    paired: &Paired,
    m: &In,
    rows: &[Row],
    v: &VaultId,
    i: &ItemId,
) -> Result<String, NmErr> {
    let url = m.need(&m.url, "url")?;
    let item = i.to_b64url();
    match super::items::use_of_item(rows, v, i, url, top(m)) {
        Use::Fill => {}
        Use::CopyOnly => {
            paired.refused("copy_only", &item, url);
            return Err(NmErr::new(
                "copy_only",
                "this frame may not be filled (D49)",
            ));
        }
        Use::SiblingFill | Use::NoMatch => {
            paired.refused("no_match", &item, url);
            return Err(NmErr::new("no_match", "the item doesn't match this page"));
        }
    }
    normalise(url, false)
        .ok()
        .filter(|u| u.scheme == Scheme::Https)
        .map(|u| u.origin_string())
        .ok_or_else(|| bad("the change page must be https"))
}

/// `rotation_save_typed` (rotation-agent §2.5, §10 Q8): a password the owner typed in the side
/// panel (never in the page) becomes the candidate. The page check of `rotation_generate`, then
/// the D24 master password for a sensitive login (`confirm_sensitive`), then the HIBP check (a hit
/// is `candidate_breached`, no override; an HIBP failure fails closed) and the save; answers only
/// after the server acknowledged it, with the typed result view (§6.3 + `weak`), never the password.
async fn save_typed<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (v, i) = ids(m)?;
    let password = m
        .password
        .as_ref()
        .map(|p| SecretString::from_str_copy(&p.0))
        .ok_or_else(|| bad("missing \"password\""))?;
    let rows = super::items::rows(d, vault, paired).await?;
    let origin = change_page_origin(paired, m, &rows, &v, &i)?;
    if row(&rows, &v, &i)?.overview.common.details_need_reauth() {
        super::items::confirm_sensitive(
            d,
            vault,
            paired,
            "change the password of a sensitive login",
        )
        .await?;
    }
    let mut c = vault.client().await;
    let typed = brot::save_typed_candidate(
        vault,
        &mut c,
        &vault.rot.started,
        v,
        i,
        Some(origin),
        password,
    )
    .await
    .map_err(|e| nm_err(&e))?;
    drop(c);
    Ok(plain(&m.id, parsed(&typed_json(&typed))))
}

/// `rotation_generate`: the page must be a fill match of the item (M2, D49); its `https://` origin
/// is the candidate's. Answers only after the server acknowledged the candidate (M14).
async fn generate<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (v, i) = ids(m)?;
    let rows = super::items::rows(d, vault, paired).await?;
    let origin = change_page_origin(paired, m, &rows, &v, &i)?;
    let hints = m.page_hints.as_ref().map(PageHintsIn::hints);
    let mut c = vault.client().await;
    let (revision, resolved) = brot::generate_candidate(
        vault,
        &mut c,
        &vault.rot.started,
        v,
        i,
        Some(origin),
        hints.as_ref(),
    )
    .await
    .map_err(|e| nm_err(&e))?;
    drop(c);
    Ok(plain(&m.id, parsed(&generate_json(revision, &resolved))))
}

/// The D24 re-auth for a value of a sensitive item, in the daemon's prompt naming the browser and
/// the page (as `fill_values`' reveal does); a refusal is `reauth_required`.
async fn gate<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    title: &str,
) -> Result<(), NmErr> {
    let title = pvault_native::ipc::text::clean(title);
    as_approval(
        paired.pid,
        with_audience(
            PromptAudience::Desktop,
            with_requester(
                paired.who(),
                d.backend().confirm_master_password(
                    vault,
                    d.prompter(),
                    &format!("use the sensitive item \"{title}\""),
                    Vec::new(),
                ),
            ),
        ),
    )
    .await
    .map_err(|e| match e.code {
        ErrorCode::Cancelled
        | ErrorCode::Timeout
        | ErrorCode::WrongCredentials
        | ErrorCode::Unauthorized
        | ErrorCode::MasterPasswordRequired => {
            NmErr::new("reauth_required", "the master password was not confirmed")
        }
        _ => NmErr::from_ipc(&e),
    })
}

/// The fill checks of `fill_values` for `(v, i)` on `url` (matcher with the item's own rules, D49
/// frames, fill eligibility), but **never a sibling**, whatever `allow_sibling` says (review 2 M-3,
/// as the WASM `rotationFillValues`: M2, another host needs a URL the owner adds). Returns the
/// item's row.
async fn fill_checks<'r, T: DaemonTransport>(
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
    rows: &'r [Row],
    v: &VaultId,
    i: &ItemId,
    url: &str,
) -> Result<&'r Row, NmErr> {
    let item = i.to_b64url();
    match super::items::use_of_item(rows, v, i, url, top(m)) {
        Use::Fill => {}
        Use::SiblingFill | Use::NoMatch => {
            paired.refused("no_match", &item, url);
            return Err(NmErr::new("no_match", "the item doesn't match this page"));
        }
        Use::CopyOnly => {
            paired.refused("copy_only", &item, url);
            return Err(NmErr::new(
                "copy_only",
                "this frame may not be filled (D49)",
            ));
        }
    }
    let r = row(rows, v, i)?;
    let details_ok = vault
        .client()
        .await
        .item(v, i)
        .is_ok_and(|(_, det)| det.fill_eligible());
    if !r.overview.fill_eligible() || !details_ok {
        return Err(NmErr::new(
            "not_fill_eligible",
            "this item can't be filled here",
        ));
    }
    Ok(r)
}

/// The current password and the candidate of `(v, i)`, read after the gate. `no_candidate` when
/// there is none.
async fn passwords<T: DaemonTransport>(
    vault: &Vault<T>,
    v: &VaultId,
    i: &ItemId,
) -> Result<(Option<SecretString>, SecretString), NmErr> {
    let c = vault.client().await;
    let (_, det) = c
        .item(v, i)
        .map_err(|_| NmErr::new("unknown_item", "no such item"))?;
    let DetailsBody::Login(l) = det.body else {
        return Err(NmErr::new("not_a_login", "not a login"));
    };
    let candidate = l
        .rotation_secret
        .and_then(|r| r.candidate)
        .map(|c| c.password)
        .ok_or_else(|| NmErr::new("no_candidate", "the item has no saved candidate"))?;
    vault.ensure_live().map_err(|e| NmErr::from_ipc(&e))?;
    Ok((l.password, candidate))
}

/// `rotation_fill_values`: `{username, current, candidate}` (§2.6 step 4: the extension fills
/// current + new + confirm and submits in one task).
async fn fill<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (v, i) = ids(m)?;
    let url = m.need(&m.url, "url")?;
    let rows = super::items::rows(d, vault, paired).await?;
    let r = fill_checks(vault, paired, m, &rows, &v, &i, url).await?;
    if r.overview.common.details_need_reauth() {
        gate(d, vault, paired, &r.overview.common.title).await?;
    }
    let (current, candidate) = passwords(vault, &v, &i).await?;
    let username = match &r.overview.body {
        OverviewBody::Login(l) => l.username.clone(),
        _ => None,
    };
    #[derive(serde::Serialize)]
    struct Fill<'a> {
        username: Option<&'a str>,
        current: Option<&'a str>,
        candidate: &'a str,
    }
    let cur = current.as_ref().map(|p| p.expose_secret());
    let cand = candidate.expose_secret();
    let len = username.as_deref().map_or(0, str::len) + cur.map_or(0, str::len) + cand.len();
    paired.still()?;
    let out = secret_out(
        &m.id,
        &Fill {
            username: username.as_deref(),
            current: cur,
            candidate: cand,
        },
        len,
    );
    paired.served("rotation-fill", &i.to_b64url());
    Ok(out)
}

/// `fill_values`' `which` (PHASE6-IPC §3): `true` for `"candidate"`, `false` for absent or
/// `"current"`; anything else is `bad_request`.
pub(crate) fn wants_candidate(m: &In) -> Result<bool, NmErr> {
    match m.which.as_deref() {
        None | Some("current") => Ok(false),
        Some("candidate") => Ok(true),
        Some(_) => Err(bad("which must be current or candidate")),
    }
}

/// `fill_values` with `which: "candidate"`: the candidate as the password, after `fill_values`'
/// own checks and its D24 gate (`sensitive`). `no_candidate` when there is none.
pub(crate) async fn candidate_field<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    v: &VaultId,
    i: &ItemId,
    sensitive: bool,
    title: &str,
) -> Result<SecretField, NmErr> {
    if sensitive {
        gate(d, vault, paired, title).await?;
    }
    let (_, candidate) = passwords(vault, v, i).await?;
    Ok(SecretField::from_secret_string(&candidate))
}

/// The `match` entries' `rotation: {in_progress, unconfirmed}` (PHASE6-IPC §3, §4) for `rows`.
pub(crate) async fn flags<T: DaemonTransport>(
    vault: &Vault<T>,
    rows: &[Row],
) -> HashMap<(VaultId, ItemId), RotationFlags> {
    let started = vault.rot.started.snapshot();
    let c = vault.client().await;
    let mut out = HashMap::new();
    for r in rows {
        let OverviewBody::Login(l) = &r.overview.body else {
            continue;
        };
        let Some(rot) = l.rotation.as_ref() else {
            continue;
        };
        let attempt = c
            .item(&r.vault_id, &r.item_id)
            .ok()
            .and_then(|(_, det)| current_attempt(&det));
        out.insert(
            (r.vault_id, r.item_id),
            RotationFlags {
                in_progress: rot.state == RotationState::InProgress,
                unconfirmed: shown_unconfirmed(rot, attempt, &started),
            },
        );
    }
    out
}

/// `RotationOpen`: the content-free `rotation_open` event to every authenticated paired
/// connection. Returns how many there were; with none, the target is not left pending for
/// `rotation_pending_open` (the desktop got `ExtensionNotConnected`, so a browser connecting
/// later must not open a tab nobody asked for now).
pub(crate) fn push_open<T: DaemonTransport>(svc: &NmService<T>) -> usize {
    let Ok(d) = svc.daemon() else {
        return 0;
    };
    let events = d.events_sender();
    let conns = lock(&svc.conns);
    let mut n = 0;
    // Windows: rotation isn't served there (`super::served_on`), so nobody can open it.
    let served = super::served_on(cfg!(windows), "rotation_pending_open");
    for (conn_id, c) in conns.iter().filter(|_| served) {
        if let Auth::Authenticated { pairing_id } = &c.auth
            && matches!(svc.store.get(pairing_id), Ok(Some(_)))
        {
            let _ = events.send(Event::RotationOpen {
                audience: PromptAudience::Connection(*conn_id),
            });
            n += 1;
        }
    }
    drop(conns);
    if n == 0
        && let Some(vault) = d.vault()
        && let Some(t) = lock(&vault.rot.open_target).as_mut()
    {
        t.pending_open = false;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_is_paired_only() {
        for k in KINDS {
            assert!(super::super::items::PAIRED.contains(k), "{k}");
        }
    }

    fn msg(v: Value) -> In {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn which_and_hints_parse() {
        assert!(!wants_candidate(&msg(json!({"type": "fill_values"}))).unwrap());
        assert!(
            !wants_candidate(&msg(json!({"type": "fill_values", "which": "current"}))).unwrap()
        );
        assert!(
            wants_candidate(&msg(json!({"type": "fill_values", "which": "candidate"}))).unwrap()
        );
        assert_eq!(
            wants_candidate(&msg(json!({"type": "fill_values", "which": "both"})))
                .unwrap_err()
                .code,
            "bad_request"
        );
        let m = msg(json!({
            "type": "rotation_generate",
            "page_hints": {"passwordrules": "minlength: 20;", "min_length": 20, "max_length": 64},
        }));
        let h = m.page_hints.unwrap().hints();
        assert_eq!(h.min_length, Some(20));
        assert_eq!(h.max_length, Some(64));
        assert_eq!(h.passwordrules.as_deref(), Some("minlength: 20;"));
    }

    #[test]
    fn rotation_codes_pass_through() {
        let e = nm_err(&IpcError::new(ErrorCode::Rotation, "candidate_not_saved"));
        assert_eq!(e.code, "candidate_not_saved");
        let e = nm_err(&IpcError::new(ErrorCode::Rotation, "something_new"));
        assert_eq!(e.code, "rotation_refused");
        let e = nm_err(&IpcError::new(ErrorCode::Network, "down"));
        assert_eq!(e.code, "network");
    }
}
