//! Rotation queue (rotation-agent.md §2–§3, D12, D50, D53): category, ordering, state machine,
//! change-page discovery and per-site generator policy. Phase 6, no agent.
//!
//! Everything here is pure: no I/O, no clock (times are passed in), no RNG (new attempt ids are
//! passed in). The async client wrappers that commit each transition are the `Client::rotation_*`
//! methods in [`crate::client`].
//!
//! - [`category`]: [`Category`], its tier, and the inference order of §2.2 (override → bundled table
//!   → host-label keywords → suffix hints → `other`).
//! - [`queue`]: the computed order of §2.2 ([`build_queue`]), progress ([`progress`]) and the
//!   discovery summary of §2.4 "Measure this step" ([`discovery_summary`]).
//! - [`transition`]: every row of the §2.3 table and §2.6 steps 3–8, over an item's decoded parts.
//! - [`discovery`]: the §2.4 plan the extension executes ([`discovery_plan`]).
//! - [`policy`]: `GeneratorPolicy` ↔ [`PasswordRules`](crate::generator::PasswordRules), the quirks
//!   rules, and the §2.5 resolution for one item ([`resolve_for_item`]).
//!
//! # Embedded data (`src/rotation/data/`)
//!
//! - `change-password-URLs.json`, `password-rules.json`: Apple's `password-manager-resources`
//!   quirks (MIT), provenance and SHA-256 in `SOURCE.md` (pinned by a unit test). Parsed once, on
//!   first use. Never fetched at runtime.
//! - `categories.txt`: the bundled category table (OPEN-6), generic and hand-curated.
//!
//! **Quirks lookup** (both files): the keys are hosts. The lookup tries the exact item host, then
//! each parent domain down to (and including) its registrable domain; the most specific key wins.
//! An IP or a host without a registrable domain matches only its exact key.

pub mod category;
mod data;
pub mod discovery;
pub mod policy;
pub mod queue;
pub mod transition;
pub mod view;

pub use category::{Category, CategoryInfo, CategorySource, category_for_host, infer_category};
pub use data::{
    CATEGORIES_TXT, CHANGE_PASSWORD_URLS_JSON, PASSWORD_RULES_JSON, SOURCE_MD, quirk_change_url,
    quirk_password_rules, quirk_password_rules_text,
};
pub use discovery::{
    CHECKLIST, DiscoveryPlan, DiscoveryStep, WELL_KNOWN_PATH, WELL_KNOWN_PROBE_PATH, discovery_plan,
};
pub use policy::{
    PolicyStatus, ResolvedForItem, item_override, policy_from_json, policy_from_rules,
    resolve_for_item, rules_from_policy,
};
pub use queue::{
    Availability, DEFAULT_DAILY_GOAL, DiscoverySummary, Progress, Queue, QueueContext, QueueEntry,
    Why, build_queue, discovery_summary, progress,
};
pub use transition::{
    Snooze, Subtask, TransitionError, Works, abandon, account_closed, apply_due, confirm_rotated,
    dismiss_subtask, flag, password_changed, pin, record_discovery, reject_candidate,
    resolve_unconfirmed, save_candidate, set_category_override, set_change_url,
    set_generator_policy, set_sub_step, site_broken, skip, start, unarchive, unconfirmed_change,
};

use crate::matcher::{NormUrl, normalise};
use crate::model::{LoginOverview, UrlEntry, WebMode};

/// The item's web URL entries that may match, normalised (url-matching.md §4), deduplicated by
/// origin, in stored order. `regex`, `never` and unknown modes are left out: a regex is not a URL,
/// and `never` means the owner does not want that URL used.
pub(crate) fn item_urls(ov: &LoginOverview) -> Vec<NormUrl> {
    let mut out: Vec<NormUrl> = Vec::new();
    for e in &ov.urls {
        let UrlEntry::Web(w) = e else { continue };
        if !matches!(
            w.mode,
            WebMode::Host | WebMode::HostPort | WebMode::Domain | WebMode::Prefix
        ) {
            continue;
        }
        let Ok(n) = normalise(&w.value, true) else {
            continue;
        };
        if !out.iter().any(|o| o.same_origin(&n)) {
            out.push(n);
        }
    }
    out
}
