use super::*;
use crate::ipc::{UiError, ok};
use crate::screens::test_support::status;
use pvault_native::ipc::{
    AvailabilityView, RotationEntryView, RotationFailed, RotationProgressView, RotationSaved,
    SessionState, SessionStatus, SubtasksView,
};

fn ctx(st: &SessionStatus) -> Ctx<'_> {
    Ctx {
        status: st,
        server: "x",
        now_ms: 1_794_996_000_000,
        daemon_version: None,
        lock_reason: None,
    }
}

fn entry(id: &str, rev: u64) -> RotationEntryView {
    RotationEntryView {
        vault_id: "v".into(),
        item_id: id.into(),
        revision: rev,
        title: format!("Title {id}"),
        host: Some(format!("{id}.example.com")),
        username: Some("alice@example.com".into()),
        tier: 1,
        category: "email".into(),
        category_source: "table".into(),
        state: "pending".into(),
        ..Default::default()
    }
}

fn queue(ready: Vec<RotationEntryView>) -> RotationQueueView {
    RotationQueueView {
        vault_id: "v".into(),
        ready,
        progress: RotationProgressView {
            rotated: 37,
            total: 412,
            rotated_today: 6,
            daily_goal: 20,
            remaining: 375,
            median_attempt_ms: Some(120_000),
            estimated_days_left: Some(19),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// A screen with `q` loaded (the plan call answered).
fn loaded(c: &Ctx<'_>, q: RotationQueueView) -> State {
    let (mut s, e) = enter(c);
    assert_eq!(e.requests(), ["rotation_queue"]);
    match e.request_list()[..] {
        [
            Request::RotationQueue {
                vault_id: None,
                day_start_ms,
            },
        ] => {
            assert_eq!(*day_start_ms, s.day_start_ms);
            assert!(*day_start_ms <= c.now_ms as u64);
            assert!(*day_start_ms + 86_400_000 + 14 * 3_600_000 > c.now_ms as u64);
        }
        ref other => panic!("{other:?}"),
    }
    let plan = update(&mut s, e.answer(ok(Reply::RotationQueue(q))).unwrap(), c);
    if !plan.requests().is_empty() {
        assert_eq!(plan.requests(), ["rotation_discovery_plan"]);
        update(
            &mut s,
            plan.answer(ok(Reply::RotationPlan {
                steps: vec![RotationPlanStep::Learned {
                    url: "https://a.example.com/settings/security".into(),
                    other_host: false,
                }],
            }))
            .unwrap(),
            c,
        );
    }
    s
}

fn reply(s: &mut State, e: Effect<Msg>, o: Outcome, c: &Ctx<'_>) -> Effect<Msg> {
    update(s, e.answer(o).unwrap(), c)
}

fn err(code: ErrorCode, msg: &str) -> Outcome {
    Err(UiError::with_code(code, msg))
}

fn key(c: &str) -> Key {
    Key::Character(c.into())
}

fn enter_key() -> Key {
    Key::Named(Named::Enter)
}

#[test]
fn loads_the_queue_and_the_card_plan() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let s = loaded(&c, queue(vec![entry("a", 1), entry("b", 2)]));
    assert_eq!(sidebar_count(&s), Some(2));
    assert_eq!(card_id(&s), Some("a"));
    assert_eq!(card_stage(&s), Some(Stage::Open));
    assert!(s.plan.as_ref().is_some_and(|(id, _)| id == "a"));
    let _ = view(&s, &c);
}

#[test]
fn open_then_generate_then_fill_then_confirm() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&c, queue(vec![entry("a", 1)]));
    // Enter on step 1 = Open.
    let e = on_key(&mut s, &enter_key(), Modifiers::default(), false, &c).unwrap();
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationOpen { item_id, step: None, .. }] if item_id == "a"
    ));
    let after = reply(&mut s, e, ok(Reply::Ok), &c);
    assert!(after.requests().is_empty(), "opening doesn't reload");
    assert_eq!(card_stage(&s), Some(Stage::Generate));
    let _ = view(&s, &c);
    // Enter on step 2 = Generate, on the shown revision.
    let e = on_key(&mut s, &enter_key(), Modifiers::default(), false, &c).unwrap();
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationGenerate { item_id, base_revision: 1, origin: None, .. }] if item_id == "a"
    ));
    let after = reply(
        &mut s,
        e,
        ok(Reply::RotationCandidate(RotationCandidateView {
            item_id: "a".into(),
            revision: 2,
            length: 24,
            entropy_bits: 150.2,
            ..Default::default()
        })),
        &c,
    );
    assert_eq!(after.requests(), ["rotation_queue"]);
    // The daemon's queue: the candidate is saved (step 3), then submitted (step 4).
    let mut x = entry("a", 2);
    x.state = "in_progress".into();
    x.has_candidate = true;
    x.sub_step = Some("candidate_saved".into());
    update(
        &mut s,
        after
            .answer(ok(Reply::RotationQueue(queue(vec![x.clone()]))))
            .unwrap(),
        &c,
    );
    assert_eq!(card_stage(&s), Some(Stage::Fill));
    assert!(
        on_key(&mut s, &key("r"), Modifiers::default(), false, &c).is_none(),
        "R only on step 4"
    );
    assert!(on_key(&mut s, &enter_key(), Modifiers::default(), false, &c).is_none());
    let _ = view(&s, &c);
    x.sub_step = Some("submitted".into());
    x.revision = 3;
    s.queue = Some(queue(vec![x]));
    assert_eq!(card_stage(&s), Some(Stage::Confirm));
    let _ = view(&s, &c);
    // A focused field takes the key; Ctrl+R is not R.
    assert!(on_key(&mut s, &key("r"), Modifiers::default(), true, &c).is_none());
    assert!(on_key(&mut s, &key("r"), Modifiers::CTRL, false, &c).is_none());
    let e = on_key(&mut s, &key("R"), Modifiers::SHIFT, false, &c).unwrap();
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction {
            base_revision: 3,
            action: RotationAction::Confirm,
            ..
        }]
    ));
    let after = reply(
        &mut s,
        e,
        ok(Reply::ItemSaved {
            item: "a".into(),
            revision: 4,
        }),
        &c,
    );
    assert_eq!(after.requests(), ["rotation_queue"]);
    assert!(s.candidate.is_none());
    assert!(s.reminder.is_none(), "not pinned: no D37 reminder");
}

#[test]
fn no_extension_offers_the_link_and_moves_on() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&c, queue(vec![entry("a", 1)]));
    let e = update(&mut s, Msg::Open("a".into()), &c);
    reply(&mut s, e, err(ErrorCode::ExtensionNotConnected, "none"), &c);
    assert_eq!(s.not_connected.as_deref(), Some("a"));
    assert!(s.error.is_none());
    assert_eq!(card_stage(&s), Some(Stage::Generate));
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::CopyUrl("https://a.example.com/x".into()), &c);
    assert!(matches!(e, Effect::Batch(ref v) if matches!(v[0], Effect::Copy { .. })));
}

#[test]
fn generate_errors_and_presets() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&c, queue(vec![entry("a", 5)]));
    let e = update(&mut s, Msg::Generate("a".into()), &c);
    reply(&mut s, e, err(ErrorCode::Network, "down"), &c);
    assert_eq!(s.issue, Some(("a".into(), Issue::Network { typed: false })));
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::Generate("a".into()), &c);
    let after = reply(&mut s, e, err(ErrorCode::Rotation, "below_floor"), &c);
    assert!(
        after.requests().is_empty(),
        "nothing saved, nothing reloaded"
    );
    assert_eq!(
        s.issue,
        Some(("a".into(), Issue::Policy("below_floor".into())))
    );
    let _ = view(&s, &c);
    // A preset is saved on the item, then Generate runs on the revision that holds it.
    let e = update(&mut s, Msg::Preset("a".into(), Preset::Max16), &c);
    match e.request_list()[..] {
        [
            Request::RotationAction {
                base_revision: 5,
                action: RotationAction::SetGeneratorPolicy(Some(p)),
                ..
            },
        ] => assert_eq!(p.max_length, Some(16)),
        ref other => panic!("{other:?}"),
    }
    let e = reply(
        &mut s,
        e,
        ok(Reply::ItemSaved {
            item: "a".into(),
            revision: 6,
        }),
        &c,
    );
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationGenerate {
            base_revision: 6,
            ..
        }]
    ));
    assert!(s.issue.is_none());
    // Conflict: refresh.
    let after = reply(&mut s, e, err(ErrorCode::Conflict, "changed"), &c);
    assert_eq!(after.requests(), ["rotation_queue"]);
}

#[test]
fn typed_password_is_masked_checked_and_never_kept() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&c, queue(vec![entry("a", 1)]));
    assert!(matches!(
        update(&mut s, Msg::TypeInstead, &c),
        Effect::Focus(TYPED_INPUT)
    ));
    assert!(
        update(&mut s, Msg::SaveTyped, &c).requests().is_empty(),
        "empty: nothing sent"
    );
    update(
        &mut s,
        Msg::Typed(SecretInput::new("typed-synthetic".into())),
        &c,
    );
    // Keys don't act while the form is open.
    assert!(on_key(&mut s, &enter_key(), Modifiers::default(), false, &c).is_none());
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::SaveTyped, &c);
    match e.request_list()[..] {
        [
            Request::RotationSaveTypedCandidate {
                item_id,
                base_revision: 1,
                password,
                ..
            },
        ] => {
            assert_eq!(item_id, "a");
            assert_eq!(password.expose(), b"typed-synthetic");
        }
        ref other => panic!("{other:?}"),
    }
    reply(
        &mut s,
        e,
        err(ErrorCode::Rotation, "candidate_breached"),
        &c,
    );
    assert_eq!(s.issue, Some(("a".into(), Issue::Breached)));
    assert!(
        s.typing
            .as_ref()
            .is_some_and(|(id, v)| id == "a" && v.is_empty()),
        "cleared for another"
    );
    let _ = view(&s, &c);
    update(
        &mut s,
        Msg::Typed(SecretInput::new("other-synthetic".into())),
        &c,
    );
    let e = update(&mut s, Msg::SaveTyped, &c);
    reply(
        &mut s,
        e,
        ok(Reply::RotationCandidate(RotationCandidateView {
            item_id: "a".into(),
            revision: 2,
            length: 15,
            entropy_bits: 48.0,
            policy_source: "typed".into(),
            weak: true,
            ..Default::default()
        })),
        &c,
    );
    assert!(s.typing.is_none(), "the typed value is dropped (wiped)");
    assert!(s.candidate.as_ref().is_some_and(|(_, v)| v.weak));
    s.loading = false;
    let _ = view(&s, &c);
    // A typed password's network failure retries the typed save.
    update(&mut s, Msg::TypeInstead, &c);
    update(
        &mut s,
        Msg::Typed(SecretInput::new("x-synthetic".into())),
        &c,
    );
    let e = update(&mut s, Msg::SaveTyped, &c);
    reply(&mut s, e, err(ErrorCode::Network, "down"), &c);
    assert_eq!(s.issue, Some(("a".into(), Issue::Network { typed: true })));
}

#[test]
fn outcomes_menus_and_the_d37_reminder() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut x = entry("a", 7);
    x.state = "in_progress".into();
    x.has_candidate = true;
    x.sub_step = Some("candidate_saved".into());
    x.pinned = true;
    x.subtasks = Some(SubtasksView {
        totp_seed_exposed: true,
        notes_review: true,
    });
    let mut s = loaded(&c, queue(vec![x.clone(), entry("b", 1)]));
    assert_eq!(card_stage(&s), Some(Stage::Fill));
    // Before the submit: S / C / B (core accepts them; the candidate goes to history).
    let e = on_key(&mut s, &key("s"), Modifiers::default(), false, &c).unwrap();
    assert!(e.requests().is_empty());
    assert_eq!(s.menu, Some(Menu::Skip));
    let _ = view(&s, &c);
    assert!(on_key(&mut s, &key("b"), Modifiers::default(), false, &c).is_none());
    escape(&mut s, &c);
    assert!(s.menu.is_none());
    on_key(&mut s, &key("c"), Modifiers::default(), false, &c).unwrap();
    assert_eq!(s.menu, Some(Menu::Closed));
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::Closed("a".into(), "abandoned".into()), &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction { action: RotationAction::AccountClosed { reason }, .. }]
            if reason == "abandoned"
    ));
    reply(
        &mut s,
        e,
        err(ErrorCode::Rotation, "unresolved_candidate"),
        &c,
    );
    assert_eq!(
        s.error.as_deref(),
        Some("Not possible now: waiting for you to say which password works.")
    );
    let e = on_key(&mut s, &key("b"), Modifiers::default(), false, &c).unwrap();
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction {
            action: RotationAction::SiteBroken,
            ..
        }]
    ));
    s.busy = None;
    let e = update(&mut s, Msg::Dismiss("a".into(), "notes_review".into()), &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction { action: RotationAction::DismissSubtask { subtask }, .. }]
            if subtask == "notes_review"
    ));
    s.busy = None;
    // Submitted (step 4): only Rotated / "The site refused it"; S / C / B are refused by core
    // (`unresolved_candidate`), so they are neither drawn nor bound (L2).
    x.sub_step = Some("verifying".into());
    s.queue = Some(queue(vec![x, entry("b", 1)]));
    assert_eq!(card_stage(&s), Some(Stage::Confirm));
    for k in ["s", "c", "b"] {
        assert!(
            on_key(&mut s, &key(k), Modifiers::default(), false, &c).is_none(),
            "{k}"
        );
    }
    for m in [
        Msg::Skip("a".into(), "day".into()),
        Msg::Closed("a".into(), "closed".into()),
        Msg::SiteBroken("a".into()),
    ] {
        assert!(update(&mut s, m, &c).requests().is_empty());
    }
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::Refused("a".into()), &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction {
            action: RotationAction::RejectCandidate,
            ..
        }]
    ));
    reply(
        &mut s,
        e,
        ok(Reply::ItemSaved {
            item: "a".into(),
            revision: 9,
        }),
        &c,
    );
    assert_eq!(s.issue, Some(("a".into(), Issue::Refused)));
    s.loading = false;
    let e = on_key(&mut s, &key("r"), Modifiers::default(), false, &c).unwrap();
    // D24 re-auth refused (cancelled): nothing changes, no banner.
    reply(&mut s, e, err(ErrorCode::Cancelled, "no"), &c);
    assert!(s.reminder.is_none());
    assert!(s.error.is_none());
    let e = update(&mut s, Msg::Rotated("a".into()), &c);
    reply(
        &mut s,
        e,
        ok(Reply::ItemSaved {
            item: "a".into(),
            revision: 10,
        }),
        &c,
    );
    assert_eq!(
        s.reminder.as_deref(),
        Some("Title a"),
        "pinned: D37 reminder"
    );
    let _ = view(&s, &c);
    update(&mut s, Msg::DismissReminder, &c);
    assert!(s.reminder.is_none());
}

#[test]
fn a_reload_that_changes_the_card_drops_the_typed_password_and_holds_keys() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut a = entry("a", 1);
    a.state = "in_progress".into();
    let mut s = loaded(&c, queue(vec![a, entry("b", 2)]));
    update(&mut s, Msg::TypeInstead, &c);
    update(
        &mut s,
        Msg::Typed(SecretInput::new("for-a-synthetic".into())),
        &c,
    );
    update(&mut s, Msg::Menu(Menu::Skip), &c);
    assert!(s.typing.as_ref().is_some_and(|(id, _)| id == "a"));
    // A sync moves A away: B is the card now.
    let ev = Event::RotationChanged {
        vault_id: "v".into(),
    };
    let e = on_event(&mut s, &ev, &c);
    let mut b = entry("b", 2);
    b.state = "in_progress".into();
    b.has_candidate = true;
    b.sub_step = Some("submitted".into());
    update(
        &mut s,
        e.answer(ok(Reply::RotationQueue(queue(vec![b])))).unwrap(),
        &c,
    );
    assert_eq!(card_id(&s), Some("b"));
    assert!(
        s.typing.is_none(),
        "A's password is dropped, never sent for B"
    );
    assert!(s.menu.is_none());
    assert!(update(&mut s, Msg::SaveTyped, &c).requests().is_empty());
    // Messages drawn for A do nothing to B.
    s.loading = false;
    for m in [
        Msg::Open("a".into()),
        Msg::Generate("a".into()),
        Msg::Rotated("a".into()),
        Msg::Refused("a".into()),
        Msg::Preset("a".into(), Preset::Max16),
        Msg::Dismiss("a".into(), "notes_review".into()),
    ] {
        assert!(update(&mut s, m, &c).requests().is_empty());
    }
    // R right after the change is held (it was meant for A) …
    let held = on_key(&mut s, &key("r"), Modifiers::default(), false, &c).unwrap();
    assert!(held.requests().is_empty());
    // … and acts on B once the hold is over.
    let later = Ctx {
        now_ms: c.now_ms + KEY_HOLD_MS,
        ..c
    };
    let e = on_key(&mut s, &key("r"), Modifiers::default(), false, &later).unwrap();
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction { item_id, action: RotationAction::Confirm, .. }] if item_id == "b"
    ));
}

#[test]
fn the_typed_form_belongs_to_its_item() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&c, queue(vec![entry("a", 1), entry("b", 2)]));
    update(&mut s, Msg::TypeInstead, &c);
    update(
        &mut s,
        Msg::Typed(SecretInput::new("x-synthetic".into())),
        &c,
    );
    // Picking another card drops it.
    update(&mut s, Msg::Pick("b".into()), &c);
    assert!(s.typing.is_none());
    // A stale form (its item no longer the card) is dropped, not sent.
    s.typing = Some(("a".into(), SecretInput::new("y-synthetic".into())));
    assert!(update(&mut s, Msg::SaveTyped, &c).requests().is_empty());
    assert!(s.typing.is_none());
}

#[test]
fn unconfirmed_banners_resolve_or_abandon() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut x = entry("u", 3);
    x.state = "in_progress".into();
    x.has_candidate = true;
    x.sub_step = Some("candidate_saved".into());
    x.unconfirmed = true;
    let mut q = queue(vec![x]);
    q.unconfirmed = vec!["u".into()];
    let mut s = loaded(&c, q);
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::Resolve("u".into(), "candidate".into()), &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction {
            action: RotationAction::ResolveUnconfirmed { works },
            base_revision: 3,
            ..
        }] if works == "candidate"
    ));
    s.busy = None;
    let e = update(&mut s, Msg::NeverSubmitted("u".into()), &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction {
            action: RotationAction::Abandon,
            ..
        }]
    ));
    // Once submitted, core refuses abandon: not offered (L2).
    s.busy = None;
    if let Some(q) = s.queue.as_mut() {
        q.ready[0].sub_step = Some("submitted".into());
    }
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::NeverSubmitted("u".into()), &c);
    assert!(e.requests().is_empty());
    let e = update(&mut s, Msg::Resolve("u".into(), "current".into()), &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction {
            action: RotationAction::ResolveUnconfirmed { works },
            ..
        }] if works == "current"
    ));
}

#[test]
fn waiting_needs_you_and_try_again() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut q = queue(vec![]);
    let mut w = entry("w", 1);
    w.availability = AvailabilityView::Snoozed { until: None };
    let mut n = entry("n", 4);
    n.availability = AvailabilityView::NeedsYou;
    n.attempt_count = 3;
    q.waiting = vec![w];
    q.needs_you = vec![n];
    let mut s = loaded(&c, q);
    assert_eq!(sidebar_count(&s), Some(1), "never ask again isn't counted");
    assert_eq!(card_id(&s), None);
    update(&mut s, Msg::ToggleNever, &c);
    update(&mut s, Msg::ToggleNeeds, &c);
    let _ = view(&s, &c);
    // "Never ask again" can be taken back.
    let e = update(&mut s, Msg::AskAgain("w".into()), &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction { item_id, action: RotationAction::Skip { snooze }, .. }]
            if item_id == "w" && snooze == "day"
    ));
    s.busy = None;
    let e = update(&mut s, Msg::TryAgain("n".into()), &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction {
            action: RotationAction::Start,
            base_revision: 4,
            ..
        }]
    ));
}

/// "Open rotation queue" on an item, and what the queue says when it isn't on the card.
#[test]
fn the_queue_opens_at_the_asked_item() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let full = || {
        let mut q = queue(vec![entry("a", 1), entry("b", 1)]);
        q.progress.rotated_today = 20;
        let mut w = entry("w", 1);
        w.availability = AvailabilityView::Snoozed {
            until: Some(1_794_746_096_000),
        };
        let mut x = entry("x", 1);
        x.availability = AvailabilityView::Snoozed { until: None };
        q.waiting = vec![w, x];
        q.needs_you = vec![entry("n", 1)];
        q
    };
    // Asked before the queue came: shown once it does, also past the day's goal.
    let (mut s, e) = enter(&c);
    assert!(
        update(&mut s, Msg::GoTo("b".into()), &c)
            .requests()
            .is_empty()
    );
    let e = reply(&mut s, e, ok(Reply::RotationQueue(full())), &c);
    assert_eq!(card_id(&s), Some("b"));
    assert!(s.keep_going && s.note.is_none());
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationDiscoveryPlan { item_id, .. }] if item_id == "b"
    ));
    for (id, says) in [
        ("w", "Title w is waiting. Snoozed until 2026-11-15."),
        (
            "x",
            "Title x is set to never ask again. See the list below.",
        ),
        ("n", "Title n needs you. See the list below."),
        ("gone", "That item isn't in the queue any more."),
    ] {
        update(&mut s, Msg::GoTo(id.into()), &c);
        assert_eq!(s.note.as_deref(), Some(says));
        let _ = view(&s, &c);
    }
    assert!(s.waiting_open && s.never_open && s.needs_open);
    assert_eq!(card_id(&s), Some("b"), "the card stays");
    update(&mut s, Msg::DismissNote, &c);
    assert!(s.note.is_none());
    let e = update(&mut s, Msg::OpenItem("w".into()), &c);
    assert!(matches!(e, Effect::OpenItem(ref id) if id == "w"));
}

#[test]
fn triage_bulk_and_per_item() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut b = entry("b", 2);
    b.category_override_invalid = true;
    // L3: a saved candidate (not shown as unconfirmed) still gets the "never submitted" wording.
    b.state = "in_progress".into();
    b.has_candidate = true;
    b.sub_step = Some("candidate_saved".into());
    let mut s = loaded(&c, queue(vec![entry("a", 1), b, entry("c", 3)]));
    update(&mut s, Msg::ToggleTriage, &c);
    update(&mut s, Msg::Select("a".into(), true), &c);
    update(&mut s, Msg::Select("b".into(), true), &c);
    update(&mut s, Msg::Menu(Menu::BulkSkip), &c);
    let _ = view(&s, &c);
    assert!(
        update(&mut s, Msg::Bulk(RotationAction::Confirm), &c)
            .requests()
            .is_empty(),
        "not a bulk action"
    );
    let e = update(
        &mut s,
        Msg::Bulk(RotationAction::Skip {
            snooze: "week".into(),
        }),
        &c,
    );
    match e.request_list()[..] {
        [Request::RotationBulk { items, .. }] => {
            assert_eq!(
                items,
                &vec![
                    RotationTarget {
                        item_id: "a".into(),
                        base_revision: 1
                    },
                    RotationTarget {
                        item_id: "b".into(),
                        base_revision: 2
                    },
                ]
            );
        }
        ref other => panic!("{other:?}"),
    }
    let after = reply(
        &mut s,
        e,
        ok(Reply::RotationBulkResult {
            saved: vec![RotationSaved {
                item_id: "a".into(),
                revision: 2,
            }],
            failed: vec![RotationFailed {
                item_id: "b".into(),
                code: "conflict".into(),
            }],
        }),
        &c,
    );
    assert_eq!(after.requests(), ["rotation_queue"]);
    assert_eq!(
        s.error.as_deref(),
        Some("1 not changed: changed in the meantime (1).")
    );
    assert_eq!(s.selected.iter().collect::<Vec<_>>(), ["b"]);
    // Per item: category override, pin, learned URL with the other-host warning.
    s.loading = false;
    update(&mut s, Msg::Menu(Menu::Category("c".into())), &c);
    let _ = view(&s, &c);
    let e = update(
        &mut s,
        Msg::SetCategory("c".into(), Some("finance".into())),
        &c,
    );
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction { action: RotationAction::SetCategory(Some(x)), .. }] if x == "finance"
    ));
    reply(
        &mut s,
        e,
        ok(Reply::ItemSaved {
            item: "c".into(),
            revision: 4,
        }),
        &c,
    );
    s.loading = false;
    let e = update(&mut s, Msg::Pin("c".into(), true), &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction {
            action: RotationAction::Pin(true),
            ..
        }]
    ));
    s.busy = None;
    update(&mut s, Msg::EditUrl("c".into()), &c);
    update(
        &mut s,
        Msg::UrlText(" https://other.example.net/pw ".into()),
        &c,
    );
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::SaveUrl, &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::RotationAction { action: RotationAction::SetChangeUrl(Some(u)), .. }]
            if u == "https://other.example.net/pw"
    ));
    reply(
        &mut s,
        e,
        ok(Reply::RotationChangeUrlSaved {
            item_id: "c".into(),
            revision: 5,
            other_host: true,
        }),
        &c,
    );
    assert_eq!(s.url_warning.as_deref(), Some("c"));
    assert!(s.url_edit.is_none());
    let _ = view(&s, &c);
    escape(&mut s, &c);
    assert!(s.selected.is_empty(), "Esc clears the selection last");
}

#[test]
fn events_reload_once_and_partner_hint() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut a = entry("a", 1);
    a.reuse_group_size = 3;
    let mut s = loaded(&c, queue(vec![a.clone()]));
    let other = Event::RotationChanged {
        vault_id: "other".into(),
    };
    assert!(on_event(&mut s, &other, &c).requests().is_empty());
    let ev = Event::RotationChanged {
        vault_id: "v".into(),
    };
    let e = on_event(&mut s, &ev, &c);
    assert_eq!(e.requests(), ["rotation_queue"]);
    assert!(
        on_event(&mut s, &ev, &c).requests().is_empty(),
        "one load at a time"
    );
    assert!(s.stale);
    a.reuse_group_size = 2;
    let again = update(
        &mut s,
        e.answer(ok(Reply::RotationQueue(queue(vec![a])))).unwrap(),
        &c,
    );
    assert_eq!(
        again.requests(),
        ["rotation_queue"],
        "the change during the load"
    );
    assert!(s.partners.contains("a"));
    let _ = view(&s, &c);
}

#[test]
fn daily_goal_and_the_done_state() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut q = queue(vec![entry("a", 1)]);
    q.progress.rotated_today = 20;
    let mut s = loaded(&c, q);
    let _ = view(&s, &c);
    // The card is hidden behind the done panel: its keys too.
    assert!(on_key(&mut s, &enter_key(), Modifiers::default(), false, &c).is_none());
    update(&mut s, Msg::KeepGoing, &c);
    assert!(on_key(&mut s, &enter_key(), Modifiers::default(), false, &c).is_some());
    s.busy = None;
    assert_eq!(
        update(&mut s, Msg::DoneForToday, &c).navigation(),
        Some(Route::Items)
    );
    update(&mut s, Msg::Menu(Menu::Goal), &c);
    assert_eq!(s.goal_text, "20");
    let _ = view(&s, &c);
    update(&mut s, Msg::GoalText("0".into()), &c);
    assert!(update(&mut s, Msg::SaveGoal, &c).requests().is_empty());
    update(&mut s, Msg::GoalText("25".into()), &c);
    let e = update(&mut s, Msg::SaveGoal, &c);
    assert!(matches!(
        e.request_list()[..],
        [Request::SetRotationDailyGoal {
            vault_id: None,
            goal: 25
        }]
    ));
    let after = reply(&mut s, e, ok(Reply::Ok), &c);
    assert_eq!(after.requests(), ["rotation_queue"]);
    assert!(s.menu.is_none());
}

#[test]
fn empty_queue() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&c, queue(vec![]));
    assert_eq!(sidebar_count(&s), Some(0));
    assert!(on_key(&mut s, &enter_key(), Modifiers::default(), false, &c).is_none());
    let _ = view(&s, &c);
    let (s2, _) = enter(&c);
    let _ = view(&s2, &c);
}
