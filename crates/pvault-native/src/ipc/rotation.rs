//! Phase 6 payloads (rotation queue and vault health, `docs/PHASE6-IPC.md` §1): the views the
//! daemon answers [`Request::RotationQueue`](super::Request::RotationQueue) and
//! [`Request::HealthReport`](super::Request::HealthReport) with, and the actions the desktop sends.
//!
//! Metadata only: titles, hosts, usernames, states and counts. No view here ever holds a password
//! (rotation-agent §2.9: only the extension's fill path gets one). Codes are the core's snake_case
//! strings (`pending`, `candidate_saved`, `identity_provider`, `breached`, …), so a newer daemon's
//! value reaches an older client unchanged; times are ms since the Unix epoch.
//!
//! The field names and contents are PHASE6-IPC §6's: the daemon builds each view from core's shared
//! JSON (`pvault_core::rotation::view`, `pvault_core::health::view`) and decodes it into these
//! types, so the desktop, the paired extension and the standalone extension see the same data.

use serde::{Deserialize, Serialize};

// --- requests ------------------------------------------------------------------------------------

/// One item and the revision the UI showed (`RotationBulk`, `HealthAddToQueue`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationTarget {
    /// Item id.
    pub item_id: String,
    /// The revision the UI acted on; a newer one answers `Conflict` for that item.
    pub base_revision: u64,
}

/// A rotation-queue action ([`Request::RotationAction`](super::Request::RotationAction),
/// [`Request::RotationBulk`](super::Request::RotationBulk)). Code strings are the core's; an
/// unknown one is refused with `BadRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RotationAction {
    /// `pending` (or `site_broken`) → `in_progress` (rotation-agent §2.3).
    Start,
    /// `signing_in` / `locating` before a candidate, `verifying` after one.
    SetSubStep {
        /// `locating`, `signing_in` or `verifying` (`submitted` is the extension's).
        sub_step: String,
    },
    /// Back to `pending` (refused at `submitted` / `verifying`).
    Abandon,
    /// The candidate works: `rotated` (§2.6 step 6).
    Confirm,
    /// The site rejected the candidate (§2.6 step 7).
    RejectCandidate,
    /// An unconfirmed change resolved (§2.6 step 8).
    ResolveUnconfirmed {
        /// `current` or `candidate`: which password works.
        works: String,
    },
    /// Skip / snooze.
    Skip {
        /// `day`, `week`, `month` or `never`.
        snooze: String,
    },
    /// The site's change flow is broken (retry in 7 days).
    SiteBroken,
    /// The account was closed or abandoned (the item is archived).
    AccountClosed {
        /// `closed` or `abandoned`.
        reason: String,
    },
    /// Queue or re-flag the item.
    Flag {
        /// `reused`, `weak`, `breached` or `manual` (`imported` only through an import).
        reason: String,
    },
    /// Pin (tier 0) or unpin.
    Pin(bool),
    /// Set (a category code) or clear the category override.
    SetCategory(Option<String>),
    /// Set (an `https://` URL) or clear the learned change-password URL.
    SetChangeUrl(Option<String>),
    /// Set or clear the item's generator policy (data-model §3.2 `GeneratorPolicy`).
    SetGeneratorPolicy(Option<GeneratorPolicyView>),
    /// Mark a §2.7 sub-task done or dismissed.
    DismissSubtask {
        /// `totp_seed_exposed` or `notes_review`.
        subtask: String,
    },
    /// How the change page was found and how long locating took (§2.4, D50).
    RecordDiscovery {
        /// `learned`, `quirks`, `well_known`, `heuristics` or `by_hand`.
        found_by: String,
        /// Time spent locating, if measured.
        #[serde(default)]
        locating_ms: Option<u64>,
    },
    /// An action from a newer client (serde: `other` must stay the last variant).
    #[serde(other)]
    Unknown,
}

impl RotationAction {
    /// Whether `RotationBulk` takes it (§2.0 step 2 triage: skip, account closed, flag, pin,
    /// category).
    pub fn is_bulk(&self) -> bool {
        matches!(
            self,
            Self::Skip { .. }
                | Self::AccountClosed { .. }
                | Self::Flag { .. }
                | Self::Pin(_)
                | Self::SetCategory(_)
        )
    }
}

/// A generator policy (data-model §3.2 `GeneratorPolicy`) in typed form: character sets as text of
/// printable ASCII. Unknown keys are refused, as by core `rotation::policy_from_json`, which the
/// daemon runs on the map too (PHASE6-IPC §3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratorPolicyView {
    /// Sets each password must draw from (≤ 8).
    #[serde(default)]
    pub required: Vec<String>,
    /// Further allowed characters.
    #[serde(default)]
    pub allowed: Option<String>,
    /// Shortest length.
    #[serde(default)]
    pub min_length: Option<u64>,
    /// Longest length.
    #[serde(default)]
    pub max_length: Option<u64>,
    /// Most identical characters in a row (≥ 1).
    #[serde(default)]
    pub max_consecutive: Option<u64>,
}

// --- queue ---------------------------------------------------------------------------------------

/// The rotation queue of one vault (rotation-agent §2.2, §3.2; PHASE6-IPC §6.1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RotationQueueView {
    /// The vault.
    pub vault_id: String,
    /// Work on these now, in priority order.
    pub ready: Vec<RotationEntryView>,
    /// Snoozed, or waiting for the automatic retry.
    pub waiting: Vec<RotationEntryView>,
    /// `site_broken` three times or more: manual retry only.
    pub needs_you: Vec<RotationEntryView>,
    /// The items shown as an *Unconfirmed password change* (PHASE6-IPC §4), by id, in list order;
    /// each is also in one of the lists above with [`RotationEntryView::unconfirmed`] set.
    pub unconfirmed: Vec<String>,
    /// Progress ("37 of 412") and the daily goal.
    pub progress: RotationProgressView,
    /// How change pages were found (§2.4 "Measure this step").
    pub discovery: DiscoverySummaryView,
    /// When the last full HIBP check finished (this unlock), if one did.
    #[serde(default)]
    pub health_checked_at: Option<u64>,
}

/// One queued item. No secret.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RotationEntryView {
    /// Vault id.
    pub vault_id: String,
    /// Item id.
    pub item_id: String,
    /// Revision (the `base_revision` of an action).
    pub revision: u64,
    /// Title.
    pub title: String,
    /// The first item host, if any.
    #[serde(default)]
    pub host: Option<String>,
    /// Username.
    #[serde(default)]
    pub username: Option<String>,
    /// Tier 0–5 (0 = pinned or recovery address).
    pub tier: u8,
    /// Category code (`identity_provider`, `email`, `finance`, …, `other`).
    pub category: String,
    /// `override`, `table`, `keyword`, `suffix` or `default`.
    pub category_source: String,
    /// The stored override isn't a known category (ignored).
    #[serde(default)]
    pub category_override_invalid: bool,
    /// Pinned.
    #[serde(default)]
    pub pinned: bool,
    /// Moved to tier 0 as the recovery address of other items.
    #[serde(default)]
    pub recovery_address: bool,
    /// In a known breach.
    #[serde(default)]
    pub breached: bool,
    /// Size of its reuse group (0 = not reused).
    #[serde(default)]
    pub reuse_group_size: u64,
    /// Has a TOTP.
    #[serde(default)]
    pub has_totp: bool,
    /// Why it is where it is, in display order.
    #[serde(default)]
    pub why: Vec<WhyView>,
    /// `pending`, `in_progress`, `skipped`, `site_broken`, … (a newer value verbatim).
    pub state: String,
    /// `locating`, `signing_in`, `candidate_saved`, `submitted`, `verifying`.
    #[serde(default)]
    pub sub_step: Option<String>,
    /// Shown as an *Unconfirmed password change* (PHASE6-IPC §4).
    #[serde(default)]
    pub unconfirmed: bool,
    /// A candidate is saved on the item.
    #[serde(default)]
    pub has_candidate: bool,
    /// `site_broken` outcomes so far.
    #[serde(default)]
    pub attempt_count: u64,
    /// Ready now, waiting, or manual only.
    pub availability: AvailabilityView,
    /// §2.7 sub-tasks, if the item has any.
    #[serde(default)]
    pub subtasks: Option<SubtasksView>,
}

/// One reason on the queue board.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhyView {
    /// `pinned`, `recovery_address`, `category`, `breached`, `imported`, `reused`, `weak`,
    /// `manual`.
    pub code: String,
    /// Short English label (`banking`, `leaked`, `reused`, …).
    pub label: String,
    /// For `category`: the category code.
    #[serde(default)]
    pub category: Option<String>,
    /// For `reused`: the size of the reuse group (0 when unknown).
    #[serde(default)]
    pub group_size: Option<u64>,
}

/// Whether an entry can be worked on now (`{kind: …}`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AvailabilityView {
    /// Ready now.
    #[default]
    Ready,
    /// Skipped until then (`None` = never).
    Snoozed {
        /// `snooze_until`.
        until: Option<u64>,
    },
    /// `site_broken`, retried automatically then.
    RetryLater {
        /// `retry_after`.
        after: u64,
    },
    /// Manual only.
    NeedsYou,
    /// A value from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// §2.7 sub-tasks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtasksView {
    /// Re-enrol 2FA (the TOTP seed was in the CSV).
    #[serde(default)]
    pub totp_seed_exposed: bool,
    /// Review the notes (they were in the CSV).
    #[serde(default)]
    pub notes_review: bool,
}

/// Rotation progress (§3.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationProgressView {
    /// `rotated`.
    pub rotated: u64,
    /// `pending` and `in_progress`.
    pub remaining: u64,
    /// `skipped`.
    pub snoozed: u64,
    /// `site_broken`.
    pub broken: u64,
    /// `account_closed`.
    pub closed: u64,
    /// Every login with a rotation block.
    pub total: u64,
    /// Rotated since the start of the UI's local day.
    pub rotated_today: u64,
    /// The daily goal.
    pub daily_goal: u64,
    /// Median duration of a successful attempt.
    #[serde(default)]
    pub median_attempt_ms: Option<u64>,
    /// `remaining / daily_goal`, rounded up.
    #[serde(default)]
    pub estimated_days_left: Option<u64>,
}

/// How change pages were found (§2.4, D50).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverySummaryView {
    /// By the learned URL.
    pub learned: u64,
    /// By the quirks list.
    pub quirks: u64,
    /// By `/.well-known/change-password`.
    pub well_known: u64,
    /// By the heuristics.
    pub heuristics: u64,
    /// By hand.
    pub by_hand: u64,
    /// A value this daemon doesn't know.
    pub other: u64,
    /// Attempts with nothing recorded.
    pub not_recorded: u64,
    /// Median time spent locating.
    #[serde(default)]
    pub median_locating_ms: Option<u64>,
}

/// One step of the change-page discovery plan (§2.4, PHASE6-IPC §6.2), in order. `kind` is also
/// the `found_by` to record when the step found the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RotationPlanStep {
    /// The learned URL.
    Learned {
        /// The URL to open.
        url: String,
        /// Its host isn't one of the item's own hosts (core `rotation::view::on_item_host`): the UI
        /// warns before opening it (it is only opened, it never fills there). Desktop IPC only, set by
        /// the daemon; added later (additive, absent = `false`).
        #[serde(default)]
        other_host: bool,
    },
    /// The bundled quirks list.
    Quirks {
        /// The item host it was found for.
        host: String,
        /// The URL to open.
        url: String,
    },
    /// `/.well-known/change-password`: fetch `probe_url` first (credentials omitted); a 2xx
    /// there means "no support", skip.
    WellKnown {
        /// The item host.
        host: String,
        /// The URL to open.
        url: String,
        /// The reliability probe.
        probe_url: String,
    },
    /// Heuristics: the registrable domain's root (if a subdomain), then the checklist.
    Heuristics {
        /// The item host.
        host: String,
        /// `https://<registrable domain>/`.
        #[serde(default)]
        root_url: Option<String>,
        /// Where to look by hand.
        #[serde(default)]
        checklist: Vec<String>,
    },
    /// Give up: site broken, or do it by hand on the site.
    ByHand {
        /// The item's first site.
        #[serde(default)]
        site_url: Option<String>,
    },
    /// A step from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// The answer to [`Request::RotationGenerate`](super::Request::RotationGenerate) (PHASE6-IPC
/// §6.3): the candidate is saved on the server. **No password.**
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RotationCandidateView {
    /// Vault id.
    pub vault_id: String,
    /// Item id.
    pub item_id: String,
    /// The acknowledged revision holding the candidate.
    pub revision: u64,
    /// Candidate length.
    pub length: u64,
    /// Its entropy.
    pub entropy_bits: f64,
    /// `item_override`, `page`, `quirks` or `default`.
    pub policy_source: String,
    /// A malformed page `passwordrules` was skipped.
    #[serde(default)]
    pub page_rules_ignored: bool,
    /// The item host whose quirks entry applied, if any.
    #[serde(default)]
    pub quirks_host: Option<String>,
    /// The item's stored policy override: `absent`, `valid` or `invalid` (ignored).
    #[serde(default)]
    pub override_status: String,
    // Added for Phase 6 Q8 (additive).
    /// A typed candidate ([`Request::RotationSaveTypedCandidate`](super::Request::RotationSaveTypedCandidate),
    /// `policy_source: "typed"`) estimated below 60 bits: the UI warns. Always false for a
    /// generated one (the field is absent there).
    #[serde(default)]
    pub weak: bool,
}

/// One saved item of a bulk action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationSaved {
    /// Item id.
    pub item_id: String,
    /// New revision.
    pub revision: u64,
}

/// One refused item of a bulk action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationFailed {
    /// Item id.
    pub item_id: String,
    /// Why: a core transition code (`wrong_rotation_state`, `unresolved_candidate`, …),
    /// `conflict`, `not_found`, `network`, `locked`, `bad_request`, or another error's code.
    pub code: String,
}

// --- health --------------------------------------------------------------------------------------

/// The vault health report (PLAN §4, rotation-agent §3.2, PHASE6-IPC §6.4). No secret.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthView {
    /// The vault.
    pub vault_id: String,
    /// Counts.
    pub counts: HealthCountsView,
    /// Every item with a finding.
    pub items: Vec<HealthItemView>,
    /// Items sharing a password.
    pub reuse_groups: Vec<ReuseGroupView>,
    /// Cards that have expired or soon will (form-fill.md §15). An older daemon sends none.
    #[serde(default)]
    pub cards: Vec<ExpiringCardView>,
    /// When the last full HIBP check finished (this unlock).
    #[serde(default)]
    pub checked_at: Option<u64>,
    /// The HIBP check now.
    pub check: HealthCheckState,
}

/// A card that has expired or soon will.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiringCardView {
    /// Item id.
    pub item_id: String,
    /// Title.
    pub title: String,
    /// Last four digits.
    pub last4: String,
    /// Expiry month, 1–12.
    pub exp_month: u8,
    /// Expiry year, four digits.
    pub exp_year: u64,
    /// The expiry month has ended.
    pub expired: bool,
}

/// Counts per finding, plus coverage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCountsView {
    /// Logins covered.
    pub logins: u64,
    /// Imported from a plaintext file, not rotated since.
    pub leaked: u64,
    /// In a known breach (HIBP).
    pub breached: u64,
    /// Sharing a password.
    pub reused: u64,
    /// Reuse groups.
    pub reuse_groups: u64,
    /// Under 60 bits.
    pub weak: u64,
    /// Unchanged for 3 years.
    pub old: u64,
    /// 2FA offered by the site, none stored.
    pub missing_2fa: u64,
    /// Abandoned accounts (low priority).
    pub abandoned: u64,
    /// Logins with a password but no current HIBP result.
    pub breach_unchecked: u64,
    /// Logins with a password but no `password_updated_at`.
    pub password_age_unknown: u64,
}

/// One item's findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthItemView {
    /// Vault id.
    pub vault_id: String,
    /// Item id.
    pub item_id: String,
    /// Revision (the `base_revision` of "Add to rotation queue").
    #[serde(default)]
    pub revision: Option<u64>,
    /// Title.
    #[serde(default)]
    pub title: Option<String>,
    /// The first item host, if any.
    #[serde(default)]
    pub host: Option<String>,
    /// `leaked`, `breached`, `reused`, `weak`, `old`, `missing_2fa`.
    pub findings: Vec<String>,
    /// Its reuse group, when reused.
    #[serde(default)]
    pub reuse_group: Option<u32>,
    /// HIBP count for the current password (0 = checked, clean).
    #[serde(default)]
    pub breach_count: Option<u64>,
    /// An abandoned account (low priority).
    #[serde(default)]
    pub abandoned: bool,
    /// Already in the rotation queue.
    #[serde(default)]
    pub in_queue: bool,
}

/// Items sharing a password.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReuseGroupView {
    /// Group id.
    pub id: u32,
    /// Item ids.
    pub members: Vec<String>,
}

/// The state of the HIBP check (PHASE6-IPC §2, `{state: …}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum HealthCheckState {
    /// Nothing running.
    #[default]
    Idle,
    /// A full check runs.
    Running {
        /// Done so far.
        done: u64,
        /// In all.
        total: u64,
    },
    /// The last check stopped on an error that isn't retried by itself.
    Failed {
        /// Its code.
        code: String,
    },
    /// A value from a newer daemon.
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PHASE6-IPC §3: the policy map has no other keys (as core `policy_from_json`); a request
    /// carrying one doesn't decode, so the daemon answers it `Unsupported` and stores nothing.
    #[test]
    fn generator_policy_view_refuses_unknown_keys() {
        let v: GeneratorPolicyView = serde_json::from_str(r#"{"max_length": 16}"#).unwrap();
        assert_eq!(v.max_length, Some(16));
        assert!(serde_json::from_str::<GeneratorPolicyView>(r#"{"max_len": 16}"#).is_err());
        let a = RotationAction::SetGeneratorPolicy(Some(v));
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&a, &mut buf).unwrap();
        let back: RotationAction = ciborium::de::from_reader(buf.as_slice()).unwrap();
        assert_eq!(back, a);
        let bad = serde_json::json!({"SetGeneratorPolicy": {"max_length": 16, "extra": true}});
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&bad, &mut buf).unwrap();
        assert!(ciborium::de::from_reader::<RotationAction, _>(buf.as_slice()).is_err());
    }
}
