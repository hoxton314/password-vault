//! The computed queue order (rotation-agent.md §2.2), progress and the discovery summary (§3.2,
//! §2.4 "Measure this step"). Computed from overviews (and, for timings, attempts), never stored.
//!
//! §2.2 tie-breaker 4 is "has a stored card or TOTP". The data model has no link between a card
//! item and a site, so only TOTP is used; the card part is not built.

use std::collections::{BTreeMap, BTreeSet};

use crate::encoding::ItemId;
use crate::matcher::{normalise, registrable_domain};
use crate::model::{
    Attempt, FoundBy, LoginOverview, Ms, OtpKind, Overview, OverviewBody, QueueSettings,
    RotationReason, RotationState, RotationSubtasks, SNOOZE_NEVER, SubStep,
};

use super::category::{Category, CategorySource, infer_category};
use super::transition::{MAX_AUTO_RETRIES, outcome, unconfirmed_change};

/// Daily goal when the vault settings have none (design brief: "pleasant to do 20 a day").
pub const DEFAULT_DAILY_GOAL: u64 = 20;

/// What the health report knows, supplied by the caller (the queue doesn't depend on `health`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueContext {
    /// Items whose current password is in a breach (HIBP, D21).
    pub breached: BTreeSet<ItemId>,
    /// Size of the reuse group of each item whose password is shared (≥ 2).
    pub reuse_group_size: BTreeMap<ItemId, usize>,
}

/// One reason shown on the queue board ("identity provider", "banking · reused", "leaked").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// Pinned as a root account (tier 0).
    Pinned,
    /// The recovery address of other items (tier 0, §2.2 boost).
    RecoveryAddress,
    /// The category (left out for `other`).
    Category(Category),
    /// In a breach (HIBP).
    Breached,
    /// Imported from a plaintext file (`leaked (imported)`).
    Imported,
    /// Shares its password with `group_size − 1` other items (`group_size` 0 when the caller gave
    /// no size).
    Reused {
        /// Size of the reuse group.
        group_size: usize,
    },
    /// Weak password.
    Weak,
    /// Added by hand.
    Manual,
}

impl Why {
    /// Short English label (`identity provider`, `banking`, `leaked`, `reused`, …).
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::RecoveryAddress => "recovery address",
            Self::Category(c) => c.label(),
            Self::Breached => "breached",
            Self::Imported => "leaked",
            Self::Reused { .. } => "reused",
            Self::Weak => "weak",
            Self::Manual => "added by hand",
        }
    }
}

/// Whether an entry can be worked on now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// `pending`, `in_progress`, or a `skipped` / `site_broken` item that is due again.
    Ready,
    /// `skipped` until this time ([`SNOOZE_NEVER`] = never).
    Snoozed {
        /// `snooze_until`.
        until: Ms,
    },
    /// `site_broken`, retried automatically at this time.
    RetryLater {
        /// `retry_after`.
        after: Ms,
    },
    /// `site_broken` with 3 or more attempts, or a state this reader doesn't know: manual only.
    NeedsYou,
}

/// One item in the queue.
#[derive(Debug, Clone, PartialEq)]
pub struct QueueEntry {
    /// The item.
    pub item_id: ItemId,
    /// Title.
    pub title: String,
    /// First item host (the alphabetical key), if any.
    pub host: Option<String>,
    /// Tier 0–5 (0 = pinned or recovery address).
    pub tier: u8,
    /// Category.
    pub category: Category,
    /// Where the category came from.
    pub category_source: CategorySource,
    /// The stored override isn't a known category (ignored).
    pub category_override_invalid: bool,
    /// Pinned.
    pub pinned: bool,
    /// Moved to tier 0 by the recovery-address boost.
    pub recovery_address: bool,
    /// In the breached set (or flagged `breached`).
    pub breached: bool,
    /// Reuse group size (0 = not reused).
    pub reuse_group_size: usize,
    /// Has a TOTP.
    pub has_totp: bool,
    /// The stored state.
    pub state: RotationState,
    /// The stored sub-step.
    pub sub_step: Option<SubStep>,
    /// An unconfirmed password change (§2.6 step 8): the banner, and autofill offers both.
    pub unconfirmed: bool,
    /// Attempts counted toward the automatic-retry limit.
    pub attempt_count: u64,
    /// Due / waiting / needs you.
    pub availability: Availability,
    /// Reasons for the board, in display order.
    pub why: Vec<Why>,
    /// §2.7 sub-tasks.
    pub subtasks: Option<RotationSubtasks>,
}

/// The queue, each list in priority order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Queue {
    /// Items to work on now ([`Availability::Ready`]).
    pub ready: Vec<QueueEntry>,
    /// Snoozed or waiting for an automatic retry.
    pub waiting: Vec<QueueEntry>,
    /// The "needs you" list: manual retry only.
    pub needs_you: Vec<QueueEntry>,
}

fn login(ov: &Overview) -> Option<&LoginOverview> {
    match &ov.body {
        OverviewBody::Login(l) => Some(l),
        _ => None,
    }
}

fn live(ov: &Overview) -> bool {
    !ov.common.is_trashed() && !ov.common.is_archived()
}

/// The registrable domain (or the host) of an email address's domain part.
fn email_domain(username: &str) -> Option<String> {
    let (_, d) = username.trim().rsplit_once('@')?;
    if d.is_empty() || d.contains('/') {
        return None;
    }
    let n = normalise(&format!("https://{d}/"), false).ok()?;
    registrable_domain(&n.host).or_else(|| Some(n.host.to_string()))
}

fn availability(
    state: &RotationState,
    r: &crate::model::RotationOverview,
    now: Ms,
) -> Availability {
    match state {
        RotationState::Pending | RotationState::InProgress => Availability::Ready,
        RotationState::Skipped => match r.snooze_until {
            Some(t) if t == SNOOZE_NEVER || t > now => Availability::Snoozed { until: t },
            _ => Availability::Ready,
        },
        RotationState::SiteBroken if r.attempt_count >= MAX_AUTO_RETRIES => Availability::NeedsYou,
        RotationState::SiteBroken => match r.retry_after {
            Some(t) if t > now => Availability::RetryLater { after: t },
            _ => Availability::Ready,
        },
        _ => Availability::NeedsYou,
    }
}

/// Builds the queue (§2.1, §2.2) from a vault's overviews: every live login with
/// `needs_rotation = true` (archived, trashed and non-login items are left out).
///
/// Order: tier (0 pinned or recovery address, then the category tiers 1–5); within a tier breached
/// first, then larger reuse group, then has TOTP, then host alphabetically (no host last), then
/// title, then item id (stable). The recovery-address boost moves an `email` item to tier 0 when
/// another live login's username is an address at one of its domains (its URL hosts' registrable
/// domains or its own username's domain).
pub fn build_queue(items: &[(ItemId, &Overview)], ctx: &QueueContext, now: Ms) -> Queue {
    // Email items and their domains, for the boost.
    let mut email_domains: Vec<(ItemId, BTreeSet<String>)> = Vec::new();
    for (id, ov) in items {
        let Some(l) = login(ov).filter(|_| live(ov)) else {
            continue;
        };
        if infer_category(l).category != Category::Email {
            continue;
        }
        let mut ds: BTreeSet<String> = super::item_urls(l)
            .iter()
            .filter_map(|u| registrable_domain(&u.host))
            .collect();
        if let Some(d) = l.username.as_deref().and_then(email_domain) {
            ds.insert(d);
        }
        email_domains.push((*id, ds));
    }
    let mut boosted: BTreeSet<ItemId> = BTreeSet::new();
    for (id, ov) in items {
        let Some(l) = login(ov).filter(|_| live(ov)) else {
            continue;
        };
        let Some(d) = l.username.as_deref().and_then(email_domain) else {
            continue;
        };
        for (eid, ds) in &email_domains {
            if eid != id && ds.contains(&d) {
                boosted.insert(*eid);
            }
        }
    }

    let mut entries: Vec<QueueEntry> = Vec::new();
    for (id, ov) in items {
        let Some(l) = login(ov).filter(|_| live(ov)) else {
            continue;
        };
        let Some(r) = l.rotation.as_ref().filter(|r| r.needs_rotation) else {
            continue;
        };
        let cat = infer_category(l);
        let recovery_address = boosted.contains(id);
        let tier = if r.pinned || recovery_address {
            0
        } else {
            cat.category.tier()
        };
        let breached = ctx.breached.contains(id) || r.reasons.contains(&RotationReason::Breached);
        let reuse = ctx.reuse_group_size.get(id).copied().unwrap_or(0);
        let mut why = Vec::new();
        if r.pinned {
            why.push(Why::Pinned);
        }
        if recovery_address {
            why.push(Why::RecoveryAddress);
        }
        if cat.category != Category::Other {
            why.push(Why::Category(cat.category));
        }
        if breached {
            why.push(Why::Breached);
        }
        if r.reasons.contains(&RotationReason::Imported) {
            why.push(Why::Imported);
        }
        if reuse > 1 || r.reasons.contains(&RotationReason::Reused) {
            why.push(Why::Reused { group_size: reuse });
        }
        if r.reasons.contains(&RotationReason::Weak) {
            why.push(Why::Weak);
        }
        if r.reasons.contains(&RotationReason::Manual) {
            why.push(Why::Manual);
        }
        entries.push(QueueEntry {
            item_id: *id,
            title: ov.common.title.clone(),
            host: super::item_urls(l).first().map(|u| u.host.to_string()),
            tier,
            category: cat.category,
            category_source: cat.source,
            category_override_invalid: cat.override_invalid,
            pinned: r.pinned,
            recovery_address,
            breached,
            reuse_group_size: reuse,
            has_totp: l.otp_kind == Some(OtpKind::Totp),
            state: r.state.clone(),
            sub_step: r.sub_step.clone(),
            unconfirmed: unconfirmed_change(r),
            attempt_count: r.attempt_count,
            availability: availability(&r.state, r, now),
            why,
            subtasks: r.subtasks.clone(),
        });
    }
    entries.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then(b.breached.cmp(&a.breached))
            .then(b.reuse_group_size.cmp(&a.reuse_group_size))
            .then(b.has_totp.cmp(&a.has_totp))
            .then_with(|| match (&a.host, &b.host) {
                (Some(x), Some(y)) => x.cmp(y),
                (Some(_), None) => core::cmp::Ordering::Less,
                (None, Some(_)) => core::cmp::Ordering::Greater,
                (None, None) => core::cmp::Ordering::Equal,
            })
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.item_id.cmp(&b.item_id))
    });
    let mut q = Queue::default();
    for e in entries {
        match e.availability {
            Availability::Ready => q.ready.push(e),
            Availability::Snoozed { .. } | Availability::RetryLater { .. } => q.waiting.push(e),
            Availability::NeedsYou => q.needs_you.push(e),
        }
    }
    q
}

/// Rotation progress (§3.2): "37 of 412", the daily goal and an estimate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    /// State `rotated`.
    pub rotated: u64,
    /// `pending` and `in_progress` (and states this reader doesn't know).
    pub remaining: u64,
    /// `skipped`.
    pub snoozed: u64,
    /// `site_broken`.
    pub broken: u64,
    /// `account_closed`.
    pub closed: u64,
    /// Every login with a rotation block (not trashed); the sum of the five counts above.
    pub total: u64,
    /// Items whose `last_rotated_at` is at or after `day_start` and that are `rotated`.
    pub rotated_today: u64,
    /// `vault_settings.rotation.daily_goal`, or [`DEFAULT_DAILY_GOAL`].
    pub daily_goal: u64,
    /// Median duration of the `rotated` attempts given ("about N min each").
    pub median_attempt_ms: Option<u64>,
    /// `remaining` / `daily_goal`, rounded up (`None` with a goal of 0).
    pub estimated_days_left: Option<u64>,
}

fn median(mut v: Vec<u64>) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        v[n / 2 - 1] / 2 + v[n / 2] / 2 + (v[n / 2 - 1] % 2 + v[n / 2] % 2) / 2
    })
}

/// Progress over a vault's overviews. `attempts` are the attempts of those items (from their
/// details) for the median duration; `day_start` is the start of the owner's local day (the core
/// has no time zone).
pub fn progress(
    items: &[(ItemId, &Overview)],
    attempts: &[&Attempt],
    settings: Option<&QueueSettings>,
    day_start: Ms,
) -> Progress {
    let mut p = Progress {
        rotated: 0,
        remaining: 0,
        snoozed: 0,
        broken: 0,
        closed: 0,
        total: 0,
        rotated_today: 0,
        daily_goal: settings.map_or(DEFAULT_DAILY_GOAL, |s| s.daily_goal),
        median_attempt_ms: None,
        estimated_days_left: None,
    };
    for (_, ov) in items {
        if ov.common.is_trashed() {
            continue;
        }
        let Some(r) = login(ov).and_then(|l| l.rotation.as_ref()) else {
            continue;
        };
        p.total += 1;
        match r.state {
            RotationState::Rotated => {
                p.rotated += 1;
                if r.last_rotated_at.is_some_and(|t| t >= day_start) {
                    p.rotated_today += 1;
                }
            }
            RotationState::Skipped => p.snoozed += 1,
            RotationState::SiteBroken => p.broken += 1,
            RotationState::AccountClosed => p.closed += 1,
            _ => p.remaining += 1,
        }
    }
    p.median_attempt_ms = median(
        attempts
            .iter()
            .filter(|a| a.outcome == outcome::ROTATED)
            .filter_map(|a| a.ended_at.and_then(|e| e.checked_sub(a.started_at)))
            .collect(),
    );
    p.estimated_days_left = (p.daily_goal > 0).then(|| p.remaining.div_ceil(p.daily_goal));
    p
}

/// The discovery summary (§2.4 "Measure this step", §3.2): how many pages each step found, and the
/// median time spent locating. The evidence for whether agent mode is worth building (D50).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoverySummary {
    /// Found by the learned URL.
    pub learned: u64,
    /// Found by the quirks list.
    pub quirks: u64,
    /// Found by `/.well-known/change-password`.
    pub well_known: u64,
    /// Found by the heuristics.
    pub heuristics: u64,
    /// Found by hand.
    pub by_hand: u64,
    /// A `found_by` value this reader doesn't know.
    pub other: u64,
    /// Attempts with no `found_by` recorded.
    pub not_recorded: u64,
    /// Median `locating_ms` over the attempts that recorded one.
    pub median_locating_ms: Option<u64>,
}

/// Summarises `found_by` and `locating_ms` over attempts (from the items' details).
pub fn discovery_summary(attempts: &[&Attempt]) -> DiscoverySummary {
    let mut s = DiscoverySummary::default();
    for a in attempts {
        match &a.found_by {
            Some(FoundBy::Learned) => s.learned += 1,
            Some(FoundBy::Quirks) => s.quirks += 1,
            Some(FoundBy::WellKnown) => s.well_known += 1,
            Some(FoundBy::Heuristics) => s.heuristics += 1,
            Some(FoundBy::ByHand) => s.by_hand += 1,
            Some(FoundBy::Unknown(_)) => s.other += 1,
            None => s.not_recorded += 1,
        }
    }
    s.median_locating_ms = median(attempts.iter().filter_map(|a| a.locating_ms).collect());
    s
}

#[cfg(test)]
mod tests;
