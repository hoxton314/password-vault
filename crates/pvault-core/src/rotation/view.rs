//! The JSON views of the rotation queue (docs/PHASE6-IPC.md §6), shared by the Linux daemon (desktop
//! IPC, native messaging v2) and `pvault-wasm` (the standalone extension), so both answer with the same
//! shapes (the D65 precedent of [`crate::matcher::view`]). Pure functions over core types: no I/O, no
//! clock, no RNG.
//!
//! Nothing here is a secret: titles, usernames, hosts, states and counts come from overviews, and
//! attempt metadata from details. Passwords and candidates are never read.
//!
//! "Unconfirmed" follows PHASE6-IPC §4: [`shown_unconfirmed`] combines core
//! [`unconfirmed_change`] with the attempt ids the caller started in this
//! process / session (kept in RAM by the caller).

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::{Value, json};

use super::category::{CategorySource, infer_category};
use super::discovery::{DiscoveryPlan, DiscoveryStep, discovery_plan};
use super::policy::{PolicyStatus, ResolvedForItem};
use super::queue::{
    Availability, DiscoverySummary, Progress, QueueContext, QueueEntry, Why, build_queue,
    discovery_summary, progress,
};
use super::transition::unconfirmed_change;
use crate::encoding::{ItemId, VaultId};
use crate::generator::PolicySource;
use crate::matcher::view::to_json;
use crate::model::{
    Attempt, AttemptId, Details, DetailsBody, LoginDetails, LoginOverview, Ms, Overview,
    OverviewBody, QueueSettings, RotationOverview, RotationSubtasks, SNOOZE_NEVER, SubStep,
};

/// One item of a vault, as the queue view reads it.
#[derive(Clone, Copy)]
pub struct ViewItem<'a> {
    /// The item.
    pub item_id: ItemId,
    /// Its current revision (the `base_revision` for the next write).
    pub revision: u64,
    /// Its decrypted overview.
    pub overview: &'a Overview,
    /// Its decrypted details, when the caller has them: attempts (progress, discovery summary) and
    /// the open attempt's id (§4). `None`: no attempts, and the attempt counts as not started here.
    pub details: Option<&'a Details>,
}

impl core::fmt::Debug for ViewItem<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ViewItem")
            .field("item_id", &self.item_id)
            .field("revision", &self.revision)
            .field("has_details", &self.details.is_some())
            .finish_non_exhaustive()
    }
}

fn login_ov(ov: &Overview) -> Option<&LoginOverview> {
    match &ov.body {
        OverviewBody::Login(l) => Some(l),
        _ => None,
    }
}

fn login_det(det: &Details) -> Option<&LoginDetails> {
    match &det.body {
        DetailsBody::Login(l) => Some(l),
        _ => None,
    }
}

/// The attempt the item's rotation is in: the open attempt (newest, not ended), else the saved
/// candidate's attempt. `None` when neither exists.
pub fn current_attempt(det: &Details) -> Option<AttemptId> {
    let r = login_det(det)?.rotation_secret.as_ref()?;
    r.attempts
        .first()
        .filter(|a| a.ended_at.is_none())
        .map(|a| a.attempt_id)
        .or_else(|| r.candidate.as_ref().map(|c| c.attempt_id))
}

/// PHASE6-IPC §4: the item is shown as an *Unconfirmed password change* when core
/// `unconfirmed_change` holds **and** its attempt (`attempt`, from [`current_attempt`]) was not
/// started here (`started_here`, the caller's RAM set), or its sub-step is `submitted` / `verifying`.
pub fn shown_unconfirmed(
    r: &RotationOverview,
    attempt: Option<AttemptId>,
    started_here: &BTreeSet<AttemptId>,
) -> bool {
    unconfirmed_change(r)
        && (attempt.is_none_or(|a| !started_here.contains(&a))
            || matches!(r.sub_step, Some(SubStep::Submitted | SubStep::Verifying)))
}

/// [`shown_unconfirmed`] for one view item (`false` for a non-login or an item not in rotation).
pub fn item_unconfirmed(it: &ViewItem<'_>, started_here: &BTreeSet<AttemptId>) -> bool {
    let Some(r) = login_ov(it.overview).and_then(|l| l.rotation.as_ref()) else {
        return false;
    };
    shown_unconfirmed(r, it.details.and_then(current_attempt), started_here)
}

// --- small encoders --------------------------------------------------------------------------------

fn category_source(s: CategorySource) -> &'static str {
    match s {
        CategorySource::Override => "override",
        CategorySource::Table => "table",
        CategorySource::Keyword => "keyword",
        CategorySource::Suffix => "suffix",
        CategorySource::Default => "default",
    }
}

/// The `policy_source` code of a resolved policy.
pub fn policy_source(s: PolicySource) -> &'static str {
    match s {
        PolicySource::ItemOverride => "item_override",
        PolicySource::Page => "page",
        PolicySource::Quirks => "quirks",
        PolicySource::Default => "default",
    }
}

fn override_status(s: PolicyStatus) -> &'static str {
    match s {
        PolicyStatus::Absent => "absent",
        PolicyStatus::Valid => "valid",
        PolicyStatus::Invalid => "invalid",
    }
}

fn why_json(w: &Why) -> Value {
    match w {
        Why::Pinned => json!({"code": "pinned", "label": w.label()}),
        Why::RecoveryAddress => json!({"code": "recovery_address", "label": w.label()}),
        Why::Category(c) => json!({"code": "category", "category": c.as_str(), "label": w.label()}),
        Why::Breached => json!({"code": "breached", "label": w.label()}),
        Why::Imported => json!({"code": "imported", "label": w.label()}),
        Why::Reused { group_size } => {
            json!({"code": "reused", "group_size": group_size, "label": w.label()})
        }
        Why::Weak => json!({"code": "weak", "label": w.label()}),
        Why::Manual => json!({"code": "manual", "label": w.label()}),
    }
}

fn availability_json(a: Availability) -> Value {
    match a {
        Availability::Ready => json!({"kind": "ready"}),
        Availability::Snoozed { until } => json!({
            "kind": "snoozed",
            "until": (until != SNOOZE_NEVER).then_some(until),
        }),
        Availability::RetryLater { after } => json!({"kind": "retry_later", "after": after}),
        Availability::NeedsYou => json!({"kind": "needs_you"}),
    }
}

fn subtasks_json(s: Option<&RotationSubtasks>) -> Value {
    match s {
        None => Value::Null,
        Some(s) => json!({
            "totp_seed_exposed": s.totp_seed_exposed,
            "notes_review": s.notes_review,
        }),
    }
}

fn step_json(s: &DiscoveryStep) -> Value {
    match s {
        DiscoveryStep::Learned { url } => json!({"kind": "learned", "url": url}),
        DiscoveryStep::Quirks { host, url } => json!({"kind": "quirks", "host": host, "url": url}),
        DiscoveryStep::WellKnown {
            host,
            url,
            probe_url,
        } => json!({"kind": "well_known", "host": host, "url": url, "probe_url": probe_url}),
        DiscoveryStep::Heuristics {
            host,
            root_url,
            checklist,
        } => json!({
            "kind": "heuristics",
            "host": host,
            "root_url": root_url,
            "checklist": checklist,
        }),
        DiscoveryStep::ByHand { site_url } => json!({"kind": "by_hand", "site_url": site_url}),
    }
}

/// The discovery plan as `{steps: [Step]}` (desktop `RotationPlan`, and `plan` in
/// [`current_json`]). Step `kind` is also the `found_by` to record when that step found the page.
pub fn plan_value(p: &DiscoveryPlan) -> Value {
    json!({"steps": p.steps.iter().map(step_json).collect::<Vec<_>>()})
}

/// [`plan_value`] as a JSON string.
pub fn plan_json(p: &DiscoveryPlan) -> String {
    to_json(&plan_value(p))
}

fn progress_json(p: &Progress) -> Value {
    json!({
        "rotated": p.rotated,
        "remaining": p.remaining,
        "snoozed": p.snoozed,
        "broken": p.broken,
        "closed": p.closed,
        "total": p.total,
        "rotated_today": p.rotated_today,
        "daily_goal": p.daily_goal,
        "median_attempt_ms": p.median_attempt_ms,
        "estimated_days_left": p.estimated_days_left,
    })
}

fn discovery_json(d: &DiscoverySummary) -> Value {
    json!({
        "learned": d.learned,
        "quirks": d.quirks,
        "well_known": d.well_known,
        "heuristics": d.heuristics,
        "by_hand": d.by_hand,
        "other": d.other,
        "not_recorded": d.not_recorded,
        "median_locating_ms": d.median_locating_ms,
    })
}

/// `vault_settings.rotation` from a vault's items (the non-trashed, non-conflict settings item with
/// the lowest id), for [`QueueInput::settings`].
pub fn vault_queue_settings<'a>(items: &[ViewItem<'a>]) -> Option<&'a QueueSettings> {
    items
        .iter()
        .filter(|i| i.overview.common.conflict_of.is_none() && !i.overview.common.is_trashed())
        .filter_map(|i| match &i.overview.body {
            OverviewBody::VaultSettings(s) => Some((i.item_id, s)),
            _ => None,
        })
        .min_by_key(|(id, _)| *id)
        .and_then(|(_, s)| s.rotation.as_ref())
}

// --- the queue -------------------------------------------------------------------------------------

/// Everything [`queue_json`] needs for one vault.
pub struct QueueInput<'a> {
    /// The vault.
    pub vault_id: VaultId,
    /// The vault's items (any types; only live logins in rotation are listed).
    pub items: &'a [ViewItem<'a>],
    /// `vault_settings.rotation` of the vault, if any (daily goal).
    pub settings: Option<&'a QueueSettings>,
    /// Breached set and reuse group sizes from the health report (empty before the first check).
    pub ctx: &'a QueueContext,
    /// Attempt ids started by this process / session (§4).
    pub started_here: &'a BTreeSet<AttemptId>,
    /// Device time (ms).
    pub now: Ms,
    /// The owner's local midnight (ms), for "rotated today".
    pub day_start: Ms,
    /// When the last full HIBP check finished, if one did since unlock.
    pub health_checked_at: Option<Ms>,
}

impl core::fmt::Debug for QueueInput<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QueueInput")
            .field("vault_id", &self.vault_id)
            .field("items", &self.items.len())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct EntryOut<'a> {
    vault_id: String,
    item_id: String,
    revision: u64,
    title: &'a str,
    host: Option<String>,
    username: Option<&'a str>,
    tier: u8,
    category: &'static str,
    category_source: &'static str,
    category_override_invalid: bool,
    pinned: bool,
    recovery_address: bool,
    breached: bool,
    reuse_group_size: usize,
    has_totp: bool,
    why: Vec<Value>,
    state: &'a str,
    sub_step: Option<&'a str>,
    unconfirmed: bool,
    has_candidate: bool,
    attempt_count: u64,
    availability: Value,
    subtasks: Value,
}

/// The queue view (desktop `RotationQueue`, NM `rotation_queue`, WASM `rotationQueue`), PHASE6-IPC
/// §6.1: `{vault_id, ready, waiting, needs_you, unconfirmed, progress, discovery,
/// health_checked_at}`, each list in core queue order.
pub fn queue_json(input: &QueueInput<'_>) -> String {
    let pairs: Vec<(ItemId, &Overview)> = input
        .items
        .iter()
        .map(|i| (i.item_id, i.overview))
        .collect();
    let q = build_queue(&pairs, input.ctx, input.now);
    let attempts: Vec<&Attempt> = input
        .items
        .iter()
        .filter(|i| !i.overview.common.is_trashed())
        .filter_map(|i| i.details.and_then(login_det))
        .filter_map(|l| l.rotation_secret.as_ref())
        .flat_map(|r| r.attempts.iter())
        .collect();
    let prog = progress(&pairs, &attempts, input.settings, input.day_start);
    let disc = discovery_summary(&attempts);
    let find = |id: &ItemId| input.items.iter().find(|i| i.item_id == *id);
    let mut unconfirmed = Vec::new();
    let mut list = |entries: &[QueueEntry]| {
        entries
            .iter()
            .filter_map(|e| {
                let it = find(&e.item_id)?;
                let l = login_ov(it.overview)?;
                let shown = item_unconfirmed(it, input.started_here);
                if shown {
                    unconfirmed.push(e.item_id.to_b64url());
                }
                Some(EntryOut {
                    vault_id: input.vault_id.to_b64url(),
                    item_id: e.item_id.to_b64url(),
                    revision: it.revision,
                    title: &it.overview.common.title,
                    host: e.host.clone(),
                    username: l.username.as_deref(),
                    tier: e.tier,
                    category: e.category.as_str(),
                    category_source: category_source(e.category_source),
                    category_override_invalid: e.category_override_invalid,
                    pinned: e.pinned,
                    recovery_address: e.recovery_address,
                    breached: e.breached,
                    reuse_group_size: e.reuse_group_size,
                    has_totp: e.has_totp,
                    why: e.why.iter().map(why_json).collect(),
                    state: l.rotation.as_ref().map_or("", |r| r.state.as_str()),
                    sub_step: l
                        .rotation
                        .as_ref()
                        .and_then(|r| r.sub_step.as_ref())
                        .map(SubStep::as_str),
                    unconfirmed: shown,
                    has_candidate: l.rotation.as_ref().is_some_and(|r| r.has_candidate),
                    attempt_count: e.attempt_count,
                    availability: availability_json(e.availability),
                    subtasks: subtasks_json(e.subtasks.as_ref()),
                })
            })
            .collect::<Vec<_>>()
    };
    let ready = list(&q.ready);
    let waiting = list(&q.waiting);
    let needs_you = list(&q.needs_you);
    to_json(&json!({
        "vault_id": input.vault_id.to_b64url(),
        "ready": ready,
        "waiting": waiting,
        "needs_you": needs_you,
        "unconfirmed": unconfirmed,
        "progress": progress_json(&prog),
        "discovery": discovery_json(&disc),
        "health_checked_at": input.health_checked_at,
    }))
}

// --- the current rotation (one item) ----------------------------------------------------------------

/// The rotation for one tab (NM `rotation_current`, WASM `rotationCurrent`), PHASE6-IPC §6.2:
/// `{vault_id, item_id, revision, title, host, username, state, sub_step, unconfirmed,
/// has_candidate, plan, subtasks, category}`; `None` for a non-login or an item not in rotation.
/// The caller picks the item (desktop open target, else the in-progress / unconfirmed item that
/// matches the URL).
pub fn current_value(
    vault_id: &VaultId,
    it: &ViewItem<'_>,
    started_here: &BTreeSet<AttemptId>,
) -> Option<Value> {
    let l = login_ov(it.overview)?;
    let r = l.rotation.as_ref()?;
    let cat = infer_category(l);
    Some(json!({
        "vault_id": vault_id.to_b64url(),
        "item_id": it.item_id.to_b64url(),
        "revision": it.revision,
        "title": it.overview.common.title,
        "host": super::item_urls(l).first().map(|u| u.host.to_string()),
        "username": l.username,
        "state": r.state.as_str(),
        "sub_step": r.sub_step.as_ref().map(SubStep::as_str),
        "unconfirmed": item_unconfirmed(it, started_here),
        "has_candidate": r.has_candidate,
        "plan": plan_value(&discovery_plan(l)),
        "subtasks": subtasks_json(r.subtasks.as_ref()),
        "category": cat.category.as_str(),
    }))
}

/// [`current_value`] as a JSON string; `"null"` when there is none.
pub fn current_json(
    vault_id: &VaultId,
    it: Option<&ViewItem<'_>>,
    started_here: &BTreeSet<AttemptId>,
) -> String {
    to_json(&it.and_then(|i| current_value(vault_id, i, started_here)))
}

// --- learn URL ------------------------------------------------------------------------------------

/// Whether `url`'s host is one of the item's own web hosts (its `host`, `host+port`, `domain` and
/// `prefix` entries' hosts, exact host comparison). `false` for an unparsable URL or a non-login.
pub fn on_item_host(ov: &Overview, url: &str) -> bool {
    let (Some(l), Ok(u)) = (login_ov(ov), crate::matcher::normalise(url, false)) else {
        return false;
    };
    super::item_urls(l).iter().any(|i| i.host == u.host)
}

/// The learn-URL result (NM `rotation_learn_url`, WASM `rotationLearnUrl`), PHASE6-IPC §6.5:
/// `{other_host}`, true when the learned URL's host isn't one of the item's hosts (the UI warns).
/// A learned change URL never authorises a fill or widens where one goes (M2).
pub fn learn_url_json(ov: &Overview, url: &str) -> String {
    to_json(&json!({"other_host": !on_item_host(ov, url)}))
}

// --- generate --------------------------------------------------------------------------------------

/// The generate result (NM `rotation_generate`, WASM `rotationGenerate`; desktop
/// `RotationCandidate` adds `vault_id` / `item_id` itself), PHASE6-IPC §6.3: `{revision, length,
/// entropy_bits, policy_source, page_rules_ignored, quirks_host, override_status}`. `revision` is the
/// server-acknowledged revision holding the candidate. **Never the password.**
pub fn generate_value(revision: u64, resolved: &ResolvedForItem) -> Value {
    let p = &resolved.policy;
    json!({
        "revision": revision,
        "length": p.length(),
        "entropy_bits": p.entropy_bits(),
        "policy_source": policy_source(p.source()),
        "page_rules_ignored": p.page_rules_ignored(),
        "quirks_host": resolved.quirks_host,
        "override_status": override_status(resolved.override_status),
    })
}

/// [`generate_value`] as a JSON string.
pub fn generate_json(revision: u64, resolved: &ResolvedForItem) -> String {
    to_json(&generate_value(revision, resolved))
}

/// The result of a candidate typed by hand (PHASE6-IPC §6.3, rotation-agent §2.5 / §10 Q8): the
/// generate shape plus `weak`, with `policy_source: "typed"`. No policy was used, so
/// `page_rules_ignored` is false, `quirks_host` null and `override_status` `"absent"`; `length`
/// and `entropy_bits` are the typed password's (core's strength estimate). Never the password.
pub fn typed_value(c: &crate::client::TypedCandidate) -> Value {
    json!({
        "revision": c.revision,
        "length": c.length,
        "entropy_bits": c.entropy_bits,
        "policy_source": "typed",
        "page_rules_ignored": false,
        "quirks_host": null,
        "override_status": "absent",
        "weak": c.weak,
    })
}

/// [`typed_value`] as a JSON string.
pub fn typed_json(c: &crate::client::TypedCandidate) -> String {
    to_json(&typed_value(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AttemptVia, Candidate, CommonDetails, CommonOverview, Extra, RotationDetails,
        RotationReason, RotationState, UrlEntry,
    };
    use crate::rotation::resolve_for_item;
    use crate::secret::SecretString;

    fn id(n: u8) -> ItemId {
        ItemId::from_bytes([n; 16])
    }

    #[test]
    fn typed_result_shape() {
        let v = typed_value(&crate::client::TypedCandidate {
            revision: 9,
            length: 11,
            entropy_bits: 30.5,
            weak: true,
        });
        assert_eq!(
            v,
            json!({"revision": 9, "length": 11, "entropy_bits": 30.5, "policy_source": "typed",
                   "page_rules_ignored": false, "quirks_host": null, "override_status": "absent",
                   "weak": true})
        );
    }

    fn aid(n: u8) -> AttemptId {
        AttemptId::from_bytes([n; 16])
    }

    fn login(title: &str, url: &str, r: RotationOverview) -> Overview {
        Overview::new(
            CommonOverview::new(title, 1),
            OverviewBody::Login(LoginOverview {
                urls: vec![UrlEntry::web(url)],
                username: Some("synthetic-user".into()),
                rotation: Some(r),
                ..LoginOverview::default()
            }),
        )
    }

    fn details(attempt: Option<(AttemptId, bool)>, candidate: Option<AttemptId>) -> Details {
        let attempts = attempt
            .map(|(a, open)| Attempt {
                attempt_id: a,
                started_at: 10,
                ended_at: (!open).then_some(20),
                outcome: if open { "in_progress" } else { "rotated" }.into(),
                via: AttemptVia::Manual,
                found_by: None,
                locating_ms: Some(5),
                note: None,
                extra: Extra::default(),
            })
            .into_iter()
            .collect();
        Details::new(
            CommonDetails::default(),
            DetailsBody::Login(LoginDetails {
                rotation_secret: Some(RotationDetails {
                    candidate: candidate.map(|a| Candidate {
                        password: SecretString::from_str_copy("fake-candidate-xyz"),
                        generated_at: 15,
                        attempt_id: a,
                        origin: "https://example.test".into(),
                        extra: Extra::default(),
                    }),
                    attempts,
                    extra: Extra::default(),
                }),
                ..LoginDetails::default()
            }),
        )
    }

    fn rot(state: RotationState, sub: Option<SubStep>, cand: bool) -> RotationOverview {
        let mut r = RotationOverview::queued(vec![RotationReason::Imported]);
        r.state = state;
        r.sub_step = sub;
        r.has_candidate = cand;
        r
    }

    #[test]
    fn unconfirmed_rule() {
        let here: BTreeSet<AttemptId> = [aid(1)].into();
        let saved = rot(
            RotationState::InProgress,
            Some(SubStep::CandidateSaved),
            true,
        );
        assert!(!shown_unconfirmed(&saved, Some(aid(1)), &here), "ours");
        assert!(shown_unconfirmed(&saved, Some(aid(2)), &here), "not ours");
        assert!(shown_unconfirmed(&saved, None, &here), "unknown attempt");
        let sub = rot(RotationState::InProgress, Some(SubStep::Submitted), true);
        assert!(shown_unconfirmed(&sub, Some(aid(1)), &here), "submitted");
        let loc = rot(RotationState::InProgress, Some(SubStep::Locating), false);
        assert!(
            !shown_unconfirmed(&loc, Some(aid(2)), &here),
            "no candidate"
        );
        assert_eq!(
            current_attempt(&details(Some((aid(3), true)), None)),
            Some(aid(3))
        );
        assert_eq!(
            current_attempt(&details(Some((aid(3), false)), Some(aid(4)))),
            Some(aid(4))
        );
        assert_eq!(current_attempt(&details(None, None)), None);
    }

    #[test]
    fn queue_shape() {
        let a = login(
            "Bank",
            "https://bank.example.test/",
            rot(
                RotationState::InProgress,
                Some(SubStep::CandidateSaved),
                true,
            ),
        );
        let b = login(
            "Forum",
            "https://forum.example.test/",
            rot(RotationState::Pending, None, false),
        );
        let mut c_rot = rot(RotationState::Skipped, None, false);
        c_rot.snooze_until = Some(SNOOZE_NEVER);
        let c = login("Shop", "https://shop.example.test/", c_rot);
        let da = details(Some((aid(9), true)), Some(aid(9)));
        let items = [
            ViewItem {
                item_id: id(1),
                revision: 7,
                overview: &a,
                details: Some(&da),
            },
            ViewItem {
                item_id: id(2),
                revision: 3,
                overview: &b,
                details: None,
            },
            ViewItem {
                item_id: id(3),
                revision: 1,
                overview: &c,
                details: None,
            },
        ];
        let ctx = QueueContext::default();
        let here = BTreeSet::new();
        let v: Value = serde_json::from_str(&queue_json(&QueueInput {
            vault_id: VaultId::from_bytes([5; 16]),
            items: &items,
            settings: None,
            ctx: &ctx,
            started_here: &here,
            now: 100,
            day_start: 0,
            health_checked_at: None,
        }))
        .unwrap();
        assert_eq!(v["ready"].as_array().unwrap().len(), 2);
        assert_eq!(v["waiting"][0]["availability"]["kind"], "snoozed");
        assert_eq!(v["waiting"][0]["availability"]["until"], Value::Null);
        let bank = v["ready"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["title"] == "Bank")
            .unwrap();
        assert_eq!(bank["revision"], 7);
        assert_eq!(bank["state"], "in_progress");
        assert_eq!(bank["sub_step"], "candidate_saved");
        assert_eq!(bank["unconfirmed"], true);
        assert_eq!(bank["has_candidate"], true);
        assert_eq!(bank["username"], "synthetic-user");
        assert_eq!(
            bank["why"].as_array().unwrap().last().unwrap()["code"],
            "imported"
        );
        assert_eq!(v["unconfirmed"].as_array().unwrap().len(), 1);
        assert_eq!(v["progress"]["total"], 3);
        assert_eq!(v["discovery"]["not_recorded"], 1);
        assert_eq!(v["health_checked_at"], Value::Null);
        let text = queue_json(&QueueInput {
            vault_id: VaultId::from_bytes([5; 16]),
            items: &items,
            settings: None,
            ctx: &ctx,
            started_here: &[aid(9)].into(),
            now: 100,
            day_start: 0,
            health_checked_at: Some(50),
        });
        assert!(!text.contains("fake-candidate"), "never a secret");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["unconfirmed"].as_array().unwrap().len(), 0, "ours");
        assert_eq!(v["health_checked_at"], 50);
    }

    #[test]
    fn current_and_generate_shapes() {
        let a = login(
            "Mail",
            "https://mail.163.com/",
            rot(RotationState::InProgress, Some(SubStep::Locating), false),
        );
        let it = ViewItem {
            item_id: id(1),
            revision: 2,
            overview: &a,
            details: None,
        };
        let v: Value = serde_json::from_str(&current_json(
            &VaultId::from_bytes([5; 16]),
            Some(&it),
            &BTreeSet::new(),
        ))
        .unwrap();
        assert_eq!(v["host"], "mail.163.com");
        assert_eq!(v["sub_step"], "locating");
        assert_eq!(v["unconfirmed"], false);
        let steps = v["plan"]["steps"].as_array().unwrap();
        assert!(steps.iter().any(|s| s["kind"] == "well_known"));
        assert_eq!(steps.last().unwrap()["kind"], "by_hand");
        assert_eq!(
            current_json(&VaultId::from_bytes([5; 16]), None, &BTreeSet::new()),
            "null"
        );
        let OverviewBody::Login(l) = &a.body else {
            unreachable!()
        };
        let r = resolve_for_item(l, None).unwrap();
        let g: Value = serde_json::from_str(&generate_json(4, &r)).unwrap();
        assert_eq!(g["revision"], 4);
        assert_eq!(g["policy_source"], "quirks");
        assert_eq!(g["quirks_host"], "mail.163.com");
        assert_eq!(g["page_rules_ignored"], false);
        assert_eq!(g["override_status"], "absent");
        assert!(g["length"].as_u64().unwrap() >= 12);
        assert!(on_item_host(&a, "https://mail.163.com/settings/pw"));
        assert!(!on_item_host(&a, "https://evil.example.test/"));
        assert_eq!(
            learn_url_json(&a, "https://evil.example.test/"),
            r#"{"other_host":true}"#
        );
    }
}
