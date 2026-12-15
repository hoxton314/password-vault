use super::*;
use crate::model::{AttemptId, AttemptVia, CommonOverview, Extra, RotationOverview, UrlEntry};

const NOW: Ms = 1_800_000_000_000;

fn id(b: u8) -> ItemId {
    ItemId::from_bytes([b; 16])
}

struct B {
    url: Option<&'static str>,
    user: Option<&'static str>,
    reasons: Vec<RotationReason>,
    totp: bool,
    pinned: bool,
    category: Option<&'static str>,
}

fn b(url: &'static str) -> B {
    B {
        url: Some(url),
        user: None,
        reasons: vec![RotationReason::Imported],
        totp: false,
        pinned: false,
        category: None,
    }
}

fn mk(x: B) -> Overview {
    let mut r = RotationOverview::queued(x.reasons);
    r.pinned = x.pinned;
    r.category_override = x.category.map(str::to_owned);
    let lo = LoginOverview {
        urls: x.url.into_iter().map(UrlEntry::web).collect(),
        username: x.user.map(str::to_owned),
        otp_kind: x.totp.then_some(OtpKind::Totp),
        rotation: Some(r),
        ..LoginOverview::default()
    };
    Overview::new(CommonOverview::new("t", NOW), OverviewBody::Login(lo))
}

fn rot(ov: &mut Overview) -> &mut RotationOverview {
    match &mut ov.body {
        OverviewBody::Login(l) => l.rotation.as_mut().unwrap(),
        _ => unreachable!(),
    }
}

fn order(q: &[QueueEntry]) -> Vec<ItemId> {
    q.iter().map(|e| e.item_id).collect()
}

fn run(items: &[(ItemId, Overview)], ctx: &QueueContext) -> Queue {
    let refs: Vec<(ItemId, &Overview)> = items.iter().map(|(i, o)| (*i, o)).collect();
    build_queue(&refs, ctx, NOW)
}

#[test]
fn tiers() {
    let items = vec![
        (id(1), mk(b("shop.example.test"))),
        (id(2), mk(b("www.paypal.com"))),
        (id(3), mk(b("accounts.google.com"))),
        (
            id(4),
            mk(B {
                pinned: true,
                ..b("router.example.test")
            }),
        ),
        (id(5), mk(b("www.amazon.com"))),
        (id(6), mk(b("podatki.gov.pl"))),
    ];
    let q = run(&items, &QueueContext::default());
    assert_eq!(order(&q.ready), [id(4), id(3), id(2), id(6), id(5), id(1)]);
    let tiers: Vec<u8> = q.ready.iter().map(|e| e.tier).collect();
    assert_eq!(tiers, [0, 1, 2, 3, 4, 5]);
    assert_eq!(q.ready[0].why[0], Why::Pinned);
    assert_eq!(q.ready[1].why[0], Why::Category(Category::Identity));
    assert_eq!(q.ready[1].why[0].label(), "identity provider");
    assert_eq!(q.ready[2].why[0].label(), "banking");
    // `other` has no category reason; imported shows as "leaked".
    assert_eq!(q.ready[5].why, [Why::Imported]);
    assert_eq!(q.ready[5].why[0].label(), "leaked");
}

#[test]
fn tie_breakers_within_a_tier() {
    let items = vec![
        (id(1), mk(b("a.example.test"))),
        (id(2), mk(b("b.example.test"))),
        (
            id(3),
            mk(B {
                totp: true,
                ..b("c.example.test")
            }),
        ),
        (id(4), mk(b("d.example.test"))),
        (id(5), mk(b("e.example.test"))),
        (id(6), mk(B { url: None, ..b("") })),
        (id(7), mk(b("z.example.test"))),
    ];
    let ctx = QueueContext {
        breached: [id(5)].into(),
        reuse_group_size: [(id(4), 3), (id(2), 2)].into(),
    };
    let q = run(&items, &ctx);
    // breached, then reuse 3, reuse 2, then TOTP, then host a < z, then no host last.
    assert_eq!(
        order(&q.ready),
        [id(5), id(4), id(2), id(3), id(1), id(7), id(6)]
    );
    assert_eq!(q.ready[0].why, [Why::Breached, Why::Imported]);
    assert_eq!(
        q.ready[1].why,
        [Why::Imported, Why::Reused { group_size: 3 }]
    );
    let labels: Vec<&str> = q.ready[1].why.iter().map(Why::label).collect();
    assert_eq!(labels.join(" · "), "leaked · reused");
}

#[test]
fn recovery_address_boost() {
    let items = vec![
        (
            id(1),
            mk(B {
                category: Some("email"),
                user: Some("me@provider.test"),
                ..b("mail.provider.test")
            }),
        ),
        (
            id(2),
            mk(B {
                user: Some("Me@Provider.test"),
                ..b("shop.example.test")
            }),
        ),
        // An email item nobody uses as an address: stays tier 1.
        (
            id(3),
            mk(B {
                category: Some("email"),
                user: Some("x@other-mail.test"),
                ..b("other-mail.test")
            }),
        ),
        (id(4), mk(b("accounts.google.com"))),
    ];
    let q = run(&items, &QueueContext::default());
    assert_eq!(order(&q.ready), [id(1), id(4), id(3), id(2)]);
    assert_eq!(q.ready[0].tier, 0);
    assert!(q.ready[0].recovery_address);
    assert_eq!(q.ready[0].why[0], Why::RecoveryAddress);
    assert!(
        !q.ready[2].recovery_address,
        "its own username doesn't count"
    );

    // The boosting item may itself be out of the queue (rotated); it still counts.
    let mut items = items;
    rot(&mut items[1].1).needs_rotation = false;
    let q = run(&items, &QueueContext::default());
    assert!(q.ready[0].recovery_address);
    // A trashed item doesn't count.
    items[1].1.common.trashed_at = Some(NOW);
    let q = run(&items, &QueueContext::default());
    assert!(!q.ready.iter().any(|e| e.recovery_address));
}

#[test]
fn membership_and_availability() {
    let mut items = vec![
        (id(1), mk(b("a.example.test"))),
        (id(2), mk(b("b.example.test"))),
        (id(3), mk(b("c.example.test"))),
        (id(4), mk(b("d.example.test"))),
        (id(5), mk(b("e.example.test"))),
        (id(6), mk(b("f.example.test"))),
        (id(7), mk(b("g.example.test"))),
        (id(8), mk(b("h.example.test"))),
        (id(9), mk(b("i.example.test"))),
    ];
    items[0].1.common.archived_at = Some(NOW);
    items[1].1.common.trashed_at = Some(NOW);
    rot(&mut items[2].1).needs_rotation = false;
    {
        let r = rot(&mut items[3].1);
        r.state = RotationState::Skipped;
        r.snooze_until = Some(NOW + 1);
    }
    {
        let r = rot(&mut items[4].1);
        r.state = RotationState::Skipped;
        r.snooze_until = Some(NOW);
    }
    {
        let r = rot(&mut items[5].1);
        r.state = RotationState::SiteBroken;
        r.attempt_count = 1;
        r.retry_after = Some(NOW + 5);
    }
    {
        let r = rot(&mut items[6].1);
        r.state = RotationState::SiteBroken;
        r.attempt_count = 3;
        r.retry_after = Some(NOW - 5);
    }
    {
        let r = rot(&mut items[7].1);
        r.state = RotationState::InProgress;
        r.sub_step = Some(SubStep::Submitted);
        r.has_candidate = true;
    }
    {
        let r = rot(&mut items[8].1);
        r.state = RotationState::Skipped;
        r.snooze_until = Some(SNOOZE_NEVER);
    }
    items.push((
        id(10),
        Overview::new(CommonOverview::new("note", NOW), OverviewBody::SecureNote),
    ));
    let q = run(&items, &QueueContext::default());
    assert_eq!(order(&q.ready), [id(5), id(8)]);
    assert!(q.ready[1].unconfirmed);
    assert_eq!(order(&q.waiting), [id(4), id(6), id(9)]);
    assert_eq!(
        q.waiting[0].availability,
        Availability::Snoozed { until: NOW + 1 }
    );
    assert_eq!(
        q.waiting[1].availability,
        Availability::RetryLater { after: NOW + 5 }
    );
    assert_eq!(
        q.waiting[2].availability,
        Availability::Snoozed {
            until: SNOOZE_NEVER
        }
    );
    assert_eq!(order(&q.needs_you), [id(7)]);
}

fn attempt(
    started: Ms,
    ended: Option<Ms>,
    outcome_: &str,
    found: Option<FoundBy>,
    loc: Option<u64>,
) -> Attempt {
    Attempt {
        attempt_id: AttemptId::from_bytes([1; 16]),
        started_at: started,
        ended_at: ended,
        outcome: outcome_.to_owned(),
        via: AttemptVia::Manual,
        found_by: found,
        locating_ms: loc,
        note: None,
        extra: Extra::default(),
    }
}

#[test]
fn progress_counts() {
    let day = NOW - 3_600_000;
    let mut items = vec![
        (id(1), mk(b("a.example.test"))),
        (id(2), mk(b("b.example.test"))),
        (id(3), mk(b("c.example.test"))),
        (id(4), mk(b("d.example.test"))),
        (id(5), mk(b("e.example.test"))),
        (id(6), mk(b("f.example.test"))),
        (id(7), mk(b("g.example.test"))),
    ];
    for (i, st, last) in [
        (0, RotationState::Rotated, Some(day)),
        (1, RotationState::Rotated, Some(day - 1)),
        (2, RotationState::Skipped, None),
        (3, RotationState::SiteBroken, None),
        (4, RotationState::AccountClosed, None),
        (5, RotationState::InProgress, None),
    ] {
        let r = rot(&mut items[i].1);
        r.state = st;
        r.last_rotated_at = last;
    }
    items[4].1.common.archived_at = Some(NOW); // closed items are archived, still counted
    items.push((id(8), mk(b("h.example.test"))));
    items[7].1.common.trashed_at = Some(NOW); // trashed: not counted
    let refs: Vec<(ItemId, &Overview)> = items.iter().map(|(i, o)| (*i, o)).collect();

    let a = [
        attempt(0, Some(60_000), outcome::ROTATED, None, None),
        attempt(0, Some(180_000), outcome::ROTATED, None, None),
        attempt(0, Some(120_000), outcome::ROTATED, None, None),
        attempt(0, Some(999_999), outcome::ABANDONED, None, None),
        attempt(0, None, outcome::IN_PROGRESS, None, None),
    ];
    let ar: Vec<&Attempt> = a.iter().collect();
    let p = progress(&refs, &ar, None, day);
    assert_eq!(
        (
            p.rotated,
            p.remaining,
            p.snoozed,
            p.broken,
            p.closed,
            p.total
        ),
        (2, 2, 1, 1, 1, 7)
    );
    assert_eq!(p.rotated_today, 1);
    assert_eq!(p.daily_goal, DEFAULT_DAILY_GOAL);
    assert_eq!(p.median_attempt_ms, Some(120_000));
    assert_eq!(p.estimated_days_left, Some(1));

    let s = QueueSettings {
        daily_goal: 0,
        ..QueueSettings::default()
    };
    let p = progress(&refs, &[], Some(&s), day);
    assert_eq!(
        (p.daily_goal, p.estimated_days_left, p.median_attempt_ms),
        (0, None, None)
    );
    assert_eq!(median(vec![3, 4]), Some(3));
    assert_eq!(median(vec![u64::MAX, u64::MAX]), Some(u64::MAX));
}

#[test]
fn discovery_summary_counts() {
    let a = [
        attempt(0, None, "x", Some(FoundBy::Learned), Some(1_000)),
        attempt(0, None, "x", Some(FoundBy::Quirks), Some(2_000)),
        attempt(0, None, "x", Some(FoundBy::Quirks), Some(3_000)),
        attempt(0, None, "x", Some(FoundBy::WellKnown), None),
        attempt(0, None, "x", Some(FoundBy::Heuristics), Some(40_000)),
        attempt(0, None, "x", Some(FoundBy::ByHand), Some(90_000)),
        attempt(0, None, "x", Some(FoundBy::Unknown("agent".into())), None),
        attempt(0, None, "x", None, None),
    ];
    let ar: Vec<&Attempt> = a.iter().collect();
    let s = discovery_summary(&ar);
    assert_eq!(
        (
            s.learned,
            s.quirks,
            s.well_known,
            s.heuristics,
            s.by_hand,
            s.other,
            s.not_recorded
        ),
        (1, 2, 1, 1, 1, 1, 1)
    );
    assert_eq!(s.median_locating_ms, Some(3_000));
    assert_eq!(discovery_summary(&[]), DiscoverySummary::default());
}
