//! Pure decisions of the queue screen: which entry the card shows, which step it is on, and every
//! sentence built from the queue's data. No I/O, no iced: the tests read these directly.

use pvault_core::rotation::Category;
use pvault_native::ipc::{
    AvailabilityView, DiscoverySummaryView, GeneratorPolicyView, RotationEntryView,
    RotationPlanStep, RotationQueueView,
};

use crate::screens::parts;
use crate::widgets::fmt_duration;

/// Where the card is (board 19's four steps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// 1. Open the change-password page.
    Open,
    /// 2. Generate the new password (or type one).
    Generate,
    /// 3. Fill in the browser: the extension's job, a status line here.
    Fill,
    /// 4. Confirm it worked: the outcomes.
    Confirm,
}

impl Stage {
    /// The step's index (0–3).
    pub fn index(self) -> usize {
        match self {
            Self::Open => 0,
            Self::Generate => 1,
            Self::Fill => 2,
            Self::Confirm => 3,
        }
    }
}

/// The step an entry is on. `opened`: "Open" was used for it in this window (or the owner opens
/// the page by hand because no extension is connected). The attempt itself is the extension's
/// (or Generate's): once it runs, the page is taken as found.
pub fn stage(e: &RotationEntryView, opened: bool) -> Stage {
    let sub = e.sub_step.as_deref();
    if e.has_candidate {
        if matches!(sub, Some("submitted" | "verifying")) {
            Stage::Confirm
        } else {
            Stage::Fill
        }
    } else if opened || e.state == "in_progress" {
        Stage::Generate
    } else {
        Stage::Open
    }
}

/// The candidate was submitted (`submitted` / `verifying`): core refuses skip, account closed,
/// site broken and abandon (`unresolved_candidate`) until the owner says which password works.
pub fn must_resolve(e: &RotationEntryView) -> bool {
    e.has_candidate && matches!(e.sub_step.as_deref(), Some("submitted" | "verifying"))
}

/// Skip / account closed are accepted (pending, in progress before a submit, skipped, broken).
pub fn can_leave(e: &RotationEntryView) -> bool {
    !must_resolve(e)
}

/// Site broken is accepted: an attempt runs and nothing was submitted.
pub fn can_mark_broken(e: &RotationEntryView) -> bool {
    e.state == "in_progress" && !must_resolve(e)
}

/// Abandon ("The new password was never submitted") is accepted: an attempt runs and nothing was
/// submitted.
pub fn can_abandon(e: &RotationEntryView) -> bool {
    e.state == "in_progress" && !must_resolve(e)
}

/// Leaving this entry retires a saved candidate: say "The new password was never submitted"
/// (handoff rule 4, also in bulk triage).
pub fn retires_candidate(e: &RotationEntryView) -> bool {
    e.has_candidate || e.unconfirmed
}

/// The card's entry: the one the owner picked (if it is still ready), else the first ready one.
pub fn card_entry<'a>(
    q: &'a RotationQueueView,
    picked: Option<&str>,
) -> Option<&'a RotationEntryView> {
    picked
        .and_then(|id| q.ready.iter().find(|e| e.item_id == id))
        .or_else(|| q.ready.first())
}

/// The 1-based position of a ready entry ("#2").
pub fn position(q: &RotationQueueView, id: &str) -> Option<usize> {
    q.ready.iter().position(|e| e.item_id == id).map(|i| i + 1)
}

/// An entry in any of the three lists.
pub fn entry<'a>(q: &'a RotationQueueView, id: &str) -> Option<&'a RotationEntryView> {
    q.ready
        .iter()
        .chain(&q.waiting)
        .chain(&q.needs_you)
        .find(|e| e.item_id == id)
}

/// The owner said "Never ask again": still in the daemon's waiting list, but not work to do.
pub fn never(e: &RotationEntryView) -> bool {
    matches!(e.availability, AvailabilityView::Snoozed { until: None })
}

/// The waiting entries that come back by themselves.
pub fn waiting(q: &RotationQueueView) -> Vec<&RotationEntryView> {
    q.waiting.iter().filter(|e| !never(e)).collect()
}

/// The entries set to "Never ask again".
pub fn never_again(q: &RotationQueueView) -> Vec<&RotationEntryView> {
    q.waiting.iter().filter(|e| never(e)).collect()
}

/// Everything there is to do: ready, waiting (without "Never ask again") and needs you.
pub fn active(q: &RotationQueueView) -> impl Iterator<Item = &RotationEntryView> {
    q.ready
        .iter()
        .chain(q.waiting.iter().filter(|e| !never(e)))
        .chain(&q.needs_you)
}

/// The sidebar count: what the screen lists as work ([`active`]).
pub fn queue_count(q: &RotationQueueView) -> usize {
    active(q).count()
}

/// A category code as a label (core's), the code itself if this build doesn't know it.
pub fn category_label(code: &str) -> String {
    Category::parse(code).map_or_else(|| code.replace('_', " "), |c| c.label().to_owned())
}

/// The card's badge: "#2 · email".
pub fn badge(pos: usize, e: &RotationEntryView) -> String {
    format!("#{pos} · {}", category_label(&e.category))
}

/// The card's mono line: "alice@example.com · mail.example.com" (whichever parts exist).
pub fn meta_line(e: &RotationEntryView) -> String {
    [e.username.as_deref(), e.host.as_deref()]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

/// The first "why" label (Up next's right column).
pub fn why(e: &RotationEntryView) -> &str {
    e.why.first().map_or("", |w| w.label.as_str())
}

/// Every "why" label ("banking · reused").
pub fn why_all(e: &RotationEntryView) -> String {
    e.why
        .iter()
        .map(|w| w.label.as_str())
        .collect::<Vec<_>>()
        .join(" · ")
}

/// "about 2 min each" from the median attempt time.
pub fn about_each(ms: u64) -> String {
    let s = ms.div_ceil(1000);
    if s < 60 {
        format!("about {s} s each")
    } else {
        format!("about {} min each", (s + 30) / 60)
    }
}

/// The ring's fraction (rotated today of the goal).
pub fn today_fraction(q: &RotationQueueView) -> f32 {
    if q.progress.daily_goal == 0 {
        return 0.0;
    }
    (q.progress.rotated_today as f32 / q.progress.daily_goal as f32).min(1.0)
}

/// The header bar's fraction (rotated of total).
pub fn progress_fraction(q: &RotationQueueView) -> f32 {
    if q.progress.total == 0 {
        return 0.0;
    }
    q.progress.rotated as f32 / q.progress.total as f32
}

/// The daily goal is reached (board "20 done today").
pub fn goal_reached(q: &RotationQueueView) -> bool {
    q.progress.daily_goal > 0 && q.progress.rotated_today >= q.progress.daily_goal
}

/// No entry of tier 0–2 (pinned and recovery addresses, email and identity, finance) is left in
/// the queue: only then may the done panel say the important ones are rotated.
pub fn top_tiers_done(q: &RotationQueueView) -> bool {
    !q.ready
        .iter()
        .chain(&q.waiting)
        .chain(&q.needs_you)
        .any(|e| e.tier <= 2)
}

/// The done panel's sentence, from the data only.
pub fn day_sentence(q: &RotationQueueView) -> String {
    let p = &q.progress;
    let mut s = String::new();
    let top = top_tiers_done(q);
    if top {
        s.push_str("The accounts you put first, mail, sign-in providers and banking are rotated. ");
    }
    s.push_str(&format!("{} left", p.remaining));
    if top && p.remaining > 0 {
        s.push_str(", all lower priority");
    }
    match p.estimated_days_left {
        Some(d) if p.remaining > 0 => {
            let days = if d == 1 { "day" } else { "days" };
            s.push_str(&format!(": at this pace, done in {d} {days}."));
        }
        _ => s.push('.'),
    }
    s
}

/// The waiting list's note for an entry ("Snoozed until 2026-11-20", "Retry after …").
/// `offset_ms` turns the date into the owner's local one.
pub fn waiting_note(e: &RotationEntryView, offset_ms: i64) -> String {
    let d = |t: u64| {
        parts::date(
            i64::try_from(t)
                .unwrap_or(i64::MAX)
                .saturating_add(offset_ms),
        )
    };
    match e.availability {
        AvailabilityView::Snoozed { until: Some(t) } => format!("Snoozed until {}", d(t)),
        AvailabilityView::Snoozed { until: None } => "Never ask again".into(),
        AvailabilityView::RetryLater { after } => format!("Retry after {}", d(after)),
        AvailabilityView::NeedsYou => "Needs you".into(),
        AvailabilityView::Ready | AvailabilityView::Unknown => String::new(),
    }
}

/// The needs-you note ("Site broken 3 times").
pub fn broken_note(e: &RotationEntryView) -> String {
    match e.attempt_count {
        1 => "Site broken once".into(),
        n => format!("Site broken {n} times"),
    }
}

/// How the change pages were found so far (§2.4), in a sentence; `None` before the first one.
pub fn discovery_line(d: &DiscoverySummaryView) -> Option<String> {
    let parts: Vec<String> = [
        (d.learned, "remembered from last time"),
        (d.quirks, "from a public list"),
        (d.well_known, "from the site itself"),
        (d.by_hand, "by hand"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, how)| format!("{n} {how}"))
    .collect();
    if parts.is_empty() {
        return None;
    }
    let mut s = format!("Change-password pages found: {}.", parts.join(", "));
    if let Some(ms) = d.median_locating_ms {
        s.push_str(&format!(
            " Finding one usually takes {}.",
            fmt_duration(ms.div_ceil(1000))
        ));
    }
    Some(s)
}

/// Why the daemon refused a queue action, in words that fit after a title or a count ("Mail:
/// changed in the meantime"). The code itself is never shown.
pub fn refusal(code: &str) -> &'static str {
    match code {
        "conflict" => "changed in the meantime",
        "wrong_rotation_state" => "already at another step",
        "unresolved_candidate" => "waiting for you to say which password works",
        "no_open_attempt" => "not started yet",
        "not_in_queue" => "no longer in the queue",
        "not_found" => "no longer there",
        "not_a_login" => "not a login",
        "candidate_not_saved" => "the new password wasn't saved, so don't use it",
        "candidate_exists" => "a new password is already waiting",
        "no_candidate" => "no new password yet",
        "bad_change_url" => "the address must start with https://",
        "empty_password" => "the password is empty",
        "network" => "the server can't be reached",
        "locked" => "the vault is locked",
        c if is_policy_code(c) => "the password rules can't be used",
        _ => "something went wrong",
    }
}

/// The URL of the plan's first step that has one (Open's subtitle and the copy button).
pub fn first_plan_url(steps: &[RotationPlanStep]) -> Option<&str> {
    steps.iter().find_map(|s| match s {
        RotationPlanStep::Learned { url, .. }
        | RotationPlanStep::Quirks { url, .. }
        | RotationPlanStep::WellKnown { url, .. } => Some(url.as_str()),
        RotationPlanStep::Heuristics { root_url, .. } => root_url.as_deref(),
        RotationPlanStep::ByHand { site_url } => site_url.as_deref(),
        RotationPlanStep::Unknown => None,
    })
}

/// The learned change URL, if the plan has one (the URL field's starting value).
pub fn learned_url(steps: &[RotationPlanStep]) -> Option<&str> {
    steps.iter().find_map(|s| match s {
        RotationPlanStep::Learned { url, .. } => Some(url.as_str()),
        _ => None,
    })
}

/// Whether Open would start at a learned change URL on another host than the item's (the daemon's
/// `other_host`): the card warns before opening, as the extension does (it only opens there; it
/// never fills there). Only the first step with a URL counts, as for [`first_plan_url`].
pub fn open_warns_other_host(steps: &[RotationPlanStep]) -> bool {
    steps
        .iter()
        .find(|s| {
            !matches!(
                s,
                RotationPlanStep::Unknown
                    | RotationPlanStep::Heuristics { root_url: None, .. }
                    | RotationPlanStep::ByHand { site_url: None }
            )
        })
        .is_some_and(|s| {
            matches!(
                s,
                RotationPlanStep::Learned {
                    other_host: true,
                    ..
                }
            )
        })
}

/// A generator refusal the presets can fix (`ErrorCode::Rotation` message): the site's rules
/// can't be met above the floor (rotation-agent §2.5), or the stored override is bad.
pub fn is_policy_code(code: &str) -> bool {
    matches!(
        code,
        "below_floor" | "unsatisfiable" | "bad_rules" | "invalid_generator_policy"
    )
}

/// The generator presets (rotation-agent §2.5: "alphanumeric only, max 16").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// Letters and digits only.
    Alphanumeric,
    /// At most 16 characters (the default character sets).
    Max16,
}

impl Preset {
    /// Both, in the order offered.
    pub const ALL: [Preset; 2] = [Preset::Alphanumeric, Preset::Max16];

    /// The button's label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Alphanumeric => "Letters and digits only",
            Self::Max16 => "At most 16 characters",
        }
    }

    /// The item override it saves (`RotationAction::SetGeneratorPolicy`). No character sets =
    /// core's default sets (`resolve_policy`).
    pub fn policy(self) -> GeneratorPolicyView {
        match self {
            Self::Alphanumeric => GeneratorPolicyView {
                required: vec![
                    ('A'..='Z').collect(),
                    ('a'..='z').collect(),
                    ('0'..='9').collect(),
                ],
                ..GeneratorPolicyView::default()
            },
            Self::Max16 => GeneratorPolicyView {
                max_length: Some(16),
                ..GeneratorPolicyView::default()
            },
        }
    }
}

/// The candidate line under "Generate": "24 characters · ≈ 150 bits · not in use yet".
pub fn candidate_line(length: u64, bits: f64) -> String {
    format!(
        "{length} characters · ≈ {} bits · not in use yet",
        bits.max(0.0).round() as u64
    )
}

/// A bulk result's failures in a sentence: "2 not changed: changed in the meantime (2)".
pub fn failed_line(codes: &[String]) -> Option<String> {
    if codes.is_empty() {
        return None;
    }
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for c in codes {
        let why = refusal(c);
        match counts.iter_mut().find(|(k, _)| *k == why) {
            Some((_, n)) => *n += 1,
            None => counts.push((why, 1)),
        }
    }
    let list = counts
        .iter()
        .map(|(why, n)| format!("{why} ({n})"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("{} not changed: {list}.", codes.len()))
}

/// The daily goal typed in the menu, if valid (1–500).
pub fn parse_goal(s: &str) -> Option<u64> {
    s.trim()
        .parse::<u64>()
        .ok()
        .filter(|n| (1..=500).contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_native::ipc::{RotationProgressView, WhyView};

    fn e(id: &str) -> RotationEntryView {
        RotationEntryView {
            item_id: id.into(),
            title: id.into(),
            category: "email".into(),
            state: "pending".into(),
            tier: 1,
            ..Default::default()
        }
    }

    #[test]
    fn stages_follow_the_entry() {
        let mut x = e("a");
        assert_eq!(stage(&x, false), Stage::Open);
        assert_eq!(stage(&x, true), Stage::Generate);
        x.state = "in_progress".into();
        x.sub_step = Some("signing_in".into());
        assert_eq!(stage(&x, false), Stage::Generate);
        x.has_candidate = true;
        x.sub_step = Some("candidate_saved".into());
        assert_eq!(stage(&x, false), Stage::Fill);
        x.sub_step = Some("submitted".into());
        assert_eq!(stage(&x, false), Stage::Confirm);
        x.sub_step = Some("verifying".into());
        assert_eq!(stage(&x, true), Stage::Confirm);
    }

    #[test]
    fn what_core_accepts_per_step() {
        let mut x = e("a");
        // Pending: skip / closed yes; site broken and abandon need an attempt.
        assert!(can_leave(&x) && !can_mark_broken(&x) && !can_abandon(&x));
        assert!(!retires_candidate(&x));
        x.state = "in_progress".into();
        x.has_candidate = true;
        x.sub_step = Some("candidate_saved".into());
        assert!(can_leave(&x) && can_mark_broken(&x) && can_abandon(&x));
        assert!(
            retires_candidate(&x),
            "L3: a saved candidate, unconfirmed or not"
        );
        for sub in ["submitted", "verifying"] {
            x.sub_step = Some(sub.into());
            assert!(must_resolve(&x));
            assert!(!can_leave(&x) && !can_mark_broken(&x) && !can_abandon(&x));
        }
    }

    #[test]
    fn card_and_positions() {
        let q = RotationQueueView {
            ready: vec![e("a"), e("b")],
            waiting: vec![e("w")],
            needs_you: vec![e("n")],
            ..Default::default()
        };
        assert_eq!(card_entry(&q, None).unwrap().item_id, "a");
        assert_eq!(card_entry(&q, Some("b")).unwrap().item_id, "b");
        assert_eq!(
            card_entry(&q, Some("w")).unwrap().item_id,
            "a",
            "only ready ones"
        );
        assert_eq!(position(&q, "b"), Some(2));
        assert_eq!(entry(&q, "n").unwrap().item_id, "n");
        assert_eq!(queue_count(&q), 4);
        // "Never ask again" isn't work: it leaves the count and the waiting list.
        let mut never = e("x");
        never.availability = AvailabilityView::Snoozed { until: None };
        let mut later = e("l");
        later.availability = AvailabilityView::Snoozed { until: Some(1) };
        let q2 = RotationQueueView {
            waiting: vec![never, later],
            ..q.clone()
        };
        assert_eq!(queue_count(&q2), 4);
        assert_eq!(waiting(&q2).len(), 1);
        assert_eq!(never_again(&q2)[0].item_id, "x");
        let mut x = e("a");
        x.username = Some("alice@example.com".into());
        x.host = Some("mail.example.com".into());
        assert_eq!(meta_line(&x), "alice@example.com · mail.example.com");
        assert_eq!(badge(2, &x), "#2 · email");
        x.category = "identity".into();
        assert_eq!(badge(1, &x), "#1 · identity provider");
        x.category = "brand_new".into();
        assert_eq!(category_label(&x.category), "brand new");
        x.why = vec![
            WhyView {
                code: "category".into(),
                label: "banking".into(),
                ..Default::default()
            },
            WhyView {
                code: "reused".into(),
                label: "reused".into(),
                ..Default::default()
            },
        ];
        assert_eq!(why(&x), "banking");
        assert_eq!(why_all(&x), "banking · reused");
    }

    #[test]
    fn header_numbers() {
        assert_eq!(about_each(118_000), "about 2 min each");
        assert_eq!(about_each(40_000), "about 40 s each");
        let mut q = RotationQueueView::default();
        assert_eq!(progress_fraction(&q), 0.0);
        assert_eq!(today_fraction(&q), 0.0);
        assert!(!goal_reached(&q));
        q.progress = RotationProgressView {
            rotated: 37,
            total: 412,
            rotated_today: 20,
            daily_goal: 20,
            remaining: 355,
            estimated_days_left: Some(18),
            ..Default::default()
        };
        assert!(goal_reached(&q));
        assert_eq!(today_fraction(&q), 1.0);
        assert!((progress_fraction(&q) - 0.0898).abs() < 0.001);
    }

    #[test]
    fn done_sentence_claims_only_what_the_data_says() {
        let mut q = RotationQueueView::default();
        q.progress.remaining = 355;
        q.progress.estimated_days_left = Some(18);
        let mut low = e("low");
        low.tier = 4;
        q.ready = vec![low];
        assert_eq!(
            day_sentence(&q),
            "The accounts you put first, mail, sign-in providers and banking are rotated. 355 \
             left, all lower priority: at this pace, done in 18 days."
        );
        let mut bank = e("bank");
        bank.tier = 2;
        q.waiting = vec![bank];
        assert_eq!(day_sentence(&q), "355 left: at this pace, done in 18 days.");
        q.progress.estimated_days_left = None;
        assert_eq!(day_sentence(&q), "355 left.");
        q.progress.estimated_days_left = Some(1);
        assert_eq!(day_sentence(&q), "355 left: at this pace, done in 1 day.");
    }

    #[test]
    fn notes_and_lines() {
        let mut x = e("a");
        x.availability = AvailabilityView::Snoozed { until: None };
        assert_eq!(waiting_note(&x, 0), "Never ask again");
        x.availability = AvailabilityView::Snoozed {
            until: Some(1_794_746_096_000),
        };
        assert_eq!(waiting_note(&x, 0), "Snoozed until 2026-11-15");
        x.availability = AvailabilityView::RetryLater {
            after: 1_794_746_096_000,
        };
        assert_eq!(waiting_note(&x, 12 * 3_600_000), "Retry after 2026-11-16");
        x.attempt_count = 3;
        assert_eq!(broken_note(&x), "Site broken 3 times");
        let d = DiscoverySummaryView {
            learned: 3,
            quirks: 5,
            well_known: 2,
            by_hand: 1,
            median_locating_ms: Some(65_000),
            ..Default::default()
        };
        assert_eq!(
            discovery_line(&d).unwrap(),
            "Change-password pages found: 3 remembered from last time, 5 from a public list, 2 \
             from the site itself, 1 by hand. Finding one usually takes 1 min 05 s."
        );
        assert_eq!(discovery_line(&DiscoverySummaryView::default()), None);
        assert_eq!(
            candidate_line(24, 149.6),
            "24 characters · ≈ 150 bits · not in use yet"
        );
        assert_eq!(
            failed_line(&[
                "conflict".into(),
                "wrong_rotation_state".into(),
                "conflict".into()
            ])
            .unwrap(),
            "3 not changed: changed in the meantime (2), already at another step (1)."
        );
        assert_eq!(failed_line(&[]), None);
        assert_eq!(refusal("a_code_from_later"), "something went wrong");
        assert_eq!(parse_goal(" 25 "), Some(25));
        assert_eq!(parse_goal("0"), None);
        assert_eq!(parse_goal("501"), None);
        assert_eq!(parse_goal("x"), None);
    }

    #[test]
    fn plans_and_presets() {
        let steps = vec![
            RotationPlanStep::Heuristics {
                host: "h".into(),
                root_url: None,
                checklist: vec![],
            },
            RotationPlanStep::WellKnown {
                host: "h".into(),
                url: "https://h/.well-known/change-password".into(),
                probe_url: "p".into(),
            },
        ];
        assert_eq!(
            first_plan_url(&steps),
            Some("https://h/.well-known/change-password")
        );
        assert_eq!(learned_url(&steps), None);
        assert_eq!(
            learned_url(&[RotationPlanStep::Learned {
                url: "u".into(),
                other_host: false
            }]),
            Some("u")
        );
        // The other-host warning: only when Open starts at a learned URL on another host.
        let learned = |other_host| RotationPlanStep::Learned {
            url: "https://elsewhere.example.net/pw".into(),
            other_host,
        };
        assert!(open_warns_other_host(&[learned(true)]));
        assert!(!open_warns_other_host(&[learned(false)]));
        assert!(!open_warns_other_host(&[]));
        assert!(open_warns_other_host(&[
            RotationPlanStep::ByHand { site_url: None },
            learned(true)
        ]));
        assert!(!open_warns_other_host(&[
            RotationPlanStep::Quirks {
                host: "h".into(),
                url: "https://h/pw".into()
            },
            learned(true)
        ]));
        assert!(is_policy_code("below_floor"));
        assert!(!is_policy_code("candidate_breached"));
        let a = Preset::Alphanumeric.policy();
        assert_eq!(a.required.len(), 3);
        assert_eq!(a.required[2], "0123456789");
        assert_eq!(Preset::Max16.policy().max_length, Some(16));
        assert!(Preset::Max16.policy().required.is_empty());
    }
}
