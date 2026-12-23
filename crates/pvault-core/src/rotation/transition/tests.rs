use super::*;
use crate::model::{
    CommonDetails, HistoryReason, LoginOverview, MAX_HISTORY, RotationSubtasks, SecureNoteDetails,
    UrlEntry, decode_details, decode_overview, encode_details, encode_overview,
};

const T0: Ms = 1_800_000_000_000;

fn pw(s: &str) -> SecretString {
    SecretString::from_str_copy(s)
}

fn aid(b: u8) -> AttemptId {
    AttemptId::from_bytes([b; 16])
}

/// A login with a password, queued as `imported`.
fn item() -> (Overview, Details) {
    let mut lo = LoginOverview {
        urls: vec![UrlEntry::web("example.test")],
        rotation: Some(RotationOverview::queued(vec![RotationReason::Imported])),
        ..LoginOverview::default()
    };
    let mut ld = LoginDetails::default();
    ld.set_password(
        &mut lo,
        Some(pw("synthetic-old")),
        T0 - 1,
        HistoryReason::Edited,
        None,
    );
    (
        Overview::new(CommonOverview::new("Example", T0), OverviewBody::Login(lo)),
        Details::new(CommonDetails::default(), DetailsBody::Login(ld)),
    )
}

fn r(ov: &Overview) -> &RotationOverview {
    match &ov.body {
        OverviewBody::Login(l) => l.rotation.as_ref().unwrap(),
        _ => unreachable!(),
    }
}

fn ld(det: &Details) -> &LoginDetails {
    match &det.body {
        DetailsBody::Login(l) => l,
        _ => unreachable!(),
    }
}

fn state(ov: &Overview) -> RotationState {
    r(ov).state.clone()
}

fn attempts(det: &Details) -> &[Attempt] {
    &ld(det).rotation_secret.as_ref().unwrap().attempts
}

/// Item `in_progress` with a saved candidate.
fn with_candidate() -> (Overview, Details) {
    let (mut ov, mut det) = item();
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    set_sub_step(&mut ov, &mut det, SubStep::SigningIn).unwrap();
    save_candidate(
        &mut ov,
        &mut det,
        pw("synthetic-new"),
        "https://example.test",
        T0 + 10,
    )
    .unwrap();
    (ov, det)
}

/// Round trip through CBOR, so every result is also a writable item.
fn roundtrip(ov: &Overview, det: &Details) {
    let o = decode_overview(ov.item_type(), &encode_overview(ov).unwrap()).unwrap();
    let d = decode_details(
        det.item_type(),
        encode_details(det).unwrap().expose_secret(),
    )
    .unwrap();
    assert_eq!(&o, ov);
    assert_eq!(&d, det);
}

#[test]
fn start_records_attempt() {
    let (mut ov, mut det) = item();
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    assert_eq!(state(&ov), RotationState::InProgress);
    assert_eq!(r(&ov).sub_step, Some(SubStep::Locating));
    let a = &attempts(&det)[0];
    assert_eq!(
        (
            a.attempt_id,
            a.started_at,
            a.ended_at,
            a.outcome.as_str(),
            &a.via
        ),
        (aid(1), T0, None, outcome::IN_PROGRESS, &AttemptVia::Manual)
    );
    assert_eq!(
        start(&mut ov, &mut det, aid(2), T0),
        Err(TransitionError::WrongState)
    );
    roundtrip(&ov, &det);
}

#[test]
fn refused_outside_the_queue_and_for_non_logins() {
    let (mut ov, mut det) = item();
    if let OverviewBody::Login(l) = &mut ov.body {
        l.rotation = None;
    }
    assert_eq!(
        start(&mut ov, &mut det, aid(1), T0),
        Err(TransitionError::Invariant(InvariantError::NotInQueue))
    );
    assert_eq!(
        pin(&mut ov, &mut det, true),
        Err(TransitionError::Invariant(InvariantError::NotInQueue))
    );
    let mut note = Overview::new(CommonOverview::new("n", T0), OverviewBody::SecureNote);
    let mut nd = Details::new(
        CommonDetails::default(),
        DetailsBody::SecureNote(SecureNoteDetails {
            body: pw("synthetic-note"),
        }),
    );
    assert_eq!(
        start(&mut note, &mut nd, aid(1), T0),
        Err(TransitionError::NotALogin)
    );
}

#[test]
fn sub_steps() {
    let (mut ov, mut det) = item();
    assert_eq!(
        set_sub_step(&mut ov, &mut det, SubStep::SigningIn),
        Err(TransitionError::WrongState),
        "not in progress"
    );
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    set_sub_step(&mut ov, &mut det, SubStep::SigningIn).unwrap();
    set_sub_step(&mut ov, &mut det, SubStep::Locating).unwrap();
    for s in [
        SubStep::CandidateSaved,
        SubStep::Submitted,
        SubStep::Verifying,
    ] {
        assert_eq!(
            set_sub_step(&mut ov, &mut det, s),
            Err(TransitionError::WrongState)
        );
    }
    assert_eq!(
        set_sub_step(&mut ov, &mut det, SubStep::Unknown("x".into())),
        Err(TransitionError::UnknownValue)
    );
    let (mut ov, mut det) = with_candidate();
    assert_eq!(r(&ov).sub_step, Some(SubStep::CandidateSaved));
    assert_eq!(
        set_sub_step(&mut ov, &mut det, SubStep::SigningIn),
        Err(TransitionError::WrongState)
    );
    set_sub_step(&mut ov, &mut det, SubStep::Submitted).unwrap();
    set_sub_step(&mut ov, &mut det, SubStep::Submitted).unwrap();
    set_sub_step(&mut ov, &mut det, SubStep::Verifying).unwrap();
    assert_eq!(
        set_sub_step(&mut ov, &mut det, SubStep::Submitted),
        Err(TransitionError::WrongState)
    );
}

#[test]
fn save_candidate_rules() {
    let (mut ov, mut det) = item();
    assert_eq!(
        save_candidate(
            &mut ov,
            &mut det,
            pw("synthetic-x"),
            "https://example.test",
            T0
        ),
        Err(TransitionError::WrongState)
    );
    let (mut ov, mut det) = with_candidate();
    let c = ld(&det)
        .rotation_secret
        .as_ref()
        .unwrap()
        .candidate
        .as_ref()
        .unwrap();
    assert_eq!(
        (c.attempt_id, c.generated_at, c.origin.as_str()),
        (aid(1), T0 + 10, "https://example.test")
    );
    assert!(r(&ov).has_candidate);
    assert!(unconfirmed_change(r(&ov)));
    assert_eq!(
        save_candidate(
            &mut ov,
            &mut det,
            pw("synthetic-y"),
            "https://example.test",
            T0
        ),
        Err(TransitionError::WrongState)
    );
    roundtrip(&ov, &det);

    let (mut ov, mut det) = item();
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    for bad in [
        "http://example.test",
        "https://example.test/change",
        "nonsense",
    ] {
        assert_eq!(
            save_candidate(&mut ov, &mut det, pw("synthetic-x"), bad, T0),
            Err(TransitionError::BadOrigin),
            "{bad}"
        );
    }
    save_candidate(
        &mut ov,
        &mut det,
        pw("synthetic-x"),
        "HTTPS://Example.TEST:443",
        T0,
    )
    .unwrap();
    assert_eq!(
        ld(&det)
            .rotation_secret
            .as_ref()
            .unwrap()
            .candidate
            .as_ref()
            .unwrap()
            .origin,
        "https://example.test"
    );
}

#[test]
fn save_needs_an_open_attempt() {
    let (mut ov, mut det) = item();
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    if let DetailsBody::Login(l) = &mut det.body {
        l.rotation_secret.as_mut().unwrap().attempts[0].ended_at = Some(T0);
    }
    assert_eq!(
        save_candidate(
            &mut ov,
            &mut det,
            pw("synthetic-x"),
            "https://example.test",
            T0
        ),
        Err(TransitionError::NoOpenAttempt)
    );
}

#[test]
fn confirm_is_step_6() {
    let (mut ov, mut det) = with_candidate();
    set_sub_step(&mut ov, &mut det, SubStep::Submitted).unwrap();
    confirm_rotated(&mut ov, &mut det, T0 + 100).unwrap();
    let rot = r(&ov);
    assert_eq!(rot.state, RotationState::Rotated);
    assert!(!rot.needs_rotation && rot.reasons.is_empty() && !rot.has_candidate);
    assert_eq!(
        (rot.sub_step.clone(), rot.last_rotated_at),
        (None, Some(T0 + 100))
    );
    let l = ld(&det);
    assert_eq!(l.password, Some(pw("synthetic-new")));
    assert_eq!(l.history[0].password, pw("synthetic-old"));
    assert_eq!(l.history[0].reason, HistoryReason::Rotated);
    let a = &attempts(&det)[0];
    assert_eq!(
        (a.outcome.as_str(), a.ended_at),
        (outcome::ROTATED, Some(T0 + 100))
    );
    if let OverviewBody::Login(lo) = &ov.body {
        assert_eq!(lo.password_updated_at, Some(T0 + 100));
    }
    assert_eq!(
        confirm_rotated(&mut ov, &mut det, T0 + 101),
        Err(TransitionError::WrongState)
    );
    roundtrip(&ov, &det);

    let (mut ov, mut det) = item();
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    assert_eq!(
        confirm_rotated(&mut ov, &mut det, T0),
        Err(TransitionError::Invariant(InvariantError::NoCandidate))
    );
}

#[test]
fn rejected_candidate_goes_to_history() {
    let (mut ov, mut det) = with_candidate();
    set_sub_step(&mut ov, &mut det, SubStep::Submitted).unwrap();
    reject_candidate(&mut ov, &mut det, T0 + 20).unwrap();
    assert_eq!(state(&ov), RotationState::InProgress);
    assert_eq!(r(&ov).sub_step, Some(SubStep::SigningIn));
    let l = ld(&det);
    assert_eq!(l.history[0].reason, HistoryReason::RejectedCandidate);
    assert_eq!(l.history[0].password, pw("synthetic-new"));
    assert_eq!(l.password, Some(pw("synthetic-old")));
    assert_eq!(attempts(&det)[0].ended_at, None, "attempt stays open");
    save_candidate(
        &mut ov,
        &mut det,
        pw("synthetic-new-2"),
        "https://example.test",
        T0 + 30,
    )
    .unwrap();
    reject_candidate(&mut ov, &mut det, T0).unwrap();
    assert_eq!(
        reject_candidate(&mut ov, &mut det, T0),
        Err(TransitionError::Invariant(InvariantError::NoCandidate))
    );
}

#[test]
fn unresolved_resolution_step_8() {
    let (mut ov, mut det) = with_candidate();
    set_sub_step(&mut ov, &mut det, SubStep::Verifying).unwrap();
    resolve_unconfirmed(&mut ov, &mut det, Works::Candidate, T0 + 50).unwrap();
    assert_eq!(state(&ov), RotationState::Rotated);
    assert_eq!(ld(&det).history[0].reason, HistoryReason::Rotated);

    let (mut ov, mut det) = with_candidate();
    set_sub_step(&mut ov, &mut det, SubStep::Submitted).unwrap();
    resolve_unconfirmed(&mut ov, &mut det, Works::Current, T0 + 50).unwrap();
    assert_eq!(state(&ov), RotationState::Pending);
    assert!(r(&ov).needs_rotation && !r(&ov).has_candidate && r(&ov).sub_step.is_none());
    assert!(!unconfirmed_change(r(&ov)));
    let l = ld(&det);
    assert_eq!(l.history[0].reason, HistoryReason::UnresolvedCandidate);
    assert_eq!(l.password, Some(pw("synthetic-old")));
    assert_eq!(attempts(&det)[0].outcome, outcome::KEPT_CURRENT);
    roundtrip(&ov, &det);

    let (mut ov, mut det) = item();
    assert_eq!(
        resolve_unconfirmed(&mut ov, &mut det, Works::Current, T0),
        Err(TransitionError::WrongState)
    );
}

#[test]
fn abandon_before_submitted_only() {
    let (mut ov, mut det) = item();
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    abandon(&mut ov, &mut det, T0 + 5).unwrap();
    assert_eq!(state(&ov), RotationState::Pending);
    assert_eq!(attempts(&det)[0].outcome, outcome::ABANDONED);
    assert_eq!(
        abandon(&mut ov, &mut det, T0),
        Err(TransitionError::WrongState)
    );

    let (mut ov, mut det) = with_candidate();
    abandon(&mut ov, &mut det, T0 + 5).unwrap();
    assert_eq!(state(&ov), RotationState::Pending);
    assert_eq!(ld(&det).history[0].reason, HistoryReason::UnusedCandidate);
    assert!(!r(&ov).has_candidate);

    for s in [SubStep::Submitted, SubStep::Verifying] {
        let (mut ov, mut det) = with_candidate();
        set_sub_step(&mut ov, &mut det, s).unwrap();
        let before_ov = ov.clone();
        let before_det = encode_details(&det).unwrap();
        assert_eq!(
            abandon(&mut ov, &mut det, T0),
            Err(TransitionError::UnresolvedCandidate)
        );
        assert_eq!(
            skip(&mut ov, &mut det, Snooze::Day, T0),
            Err(TransitionError::UnresolvedCandidate)
        );
        assert_eq!(
            site_broken(&mut ov, &mut det, T0),
            Err(TransitionError::UnresolvedCandidate)
        );
        assert_eq!(
            account_closed(&mut ov, &mut det, ClosedReason::Closed, T0),
            Err(TransitionError::UnresolvedCandidate)
        );
        assert_eq!(ov, before_ov);
        assert_eq!(encode_details(&det).unwrap(), before_det);
    }
    assert!(must_resolve_before_leaving(Some(&SubStep::Unknown(
        "x".into()
    ))));
    assert!(!must_resolve_before_leaving(Some(&SubStep::CandidateSaved)));
}

#[test]
fn skip_and_snooze() {
    let (mut ov, mut det) = item();
    skip(&mut ov, &mut det, Snooze::Week, T0).unwrap();
    assert_eq!(state(&ov), RotationState::Skipped);
    assert_eq!(r(&ov).snooze_until, Some(T0 + 7 * DAY_MS));
    assert!(r(&ov).needs_rotation);
    skip(&mut ov, &mut det, Snooze::Never, T0).unwrap();
    assert_eq!(r(&ov).snooze_until, Some(SNOOZE_NEVER));
    assert!(
        !apply_due(&mut ov, &mut det, u64::MAX - 1).unwrap(),
        "never"
    );
    skip(&mut ov, &mut det, Snooze::Day, T0).unwrap();
    assert!(!apply_due(&mut ov, &mut det, T0 + DAY_MS - 1).unwrap());
    assert!(apply_due(&mut ov, &mut det, T0 + DAY_MS).unwrap());
    assert_eq!(state(&ov), RotationState::Pending);
    assert_eq!(r(&ov).snooze_until, None);

    let (mut ov, mut det) = with_candidate();
    skip(&mut ov, &mut det, Snooze::Month, T0).unwrap();
    assert_eq!(r(&ov).snooze_until, Some(T0 + 30 * DAY_MS));
    assert_eq!(ld(&det).history[0].reason, HistoryReason::UnusedCandidate);
    assert_eq!(attempts(&det)[0].outcome, outcome::SKIPPED);

    let (mut ov, mut det) = with_candidate();
    confirm_rotated(&mut ov, &mut det, T0).unwrap();
    assert_eq!(
        skip(&mut ov, &mut det, Snooze::Day, T0),
        Err(TransitionError::WrongState)
    );
}

#[test]
fn site_broken_and_retries() {
    let (mut ov, mut det) = item();
    assert_eq!(
        site_broken(&mut ov, &mut det, T0),
        Err(TransitionError::WrongState)
    );
    for n in 1..=3u64 {
        start(&mut ov, &mut det, aid(n as u8), T0).unwrap();
        site_broken(&mut ov, &mut det, T0).unwrap();
        assert_eq!(state(&ov), RotationState::SiteBroken);
        assert_eq!(r(&ov).attempt_count, n);
        assert_eq!(r(&ov).retry_after, Some(T0 + RETRY_AFTER_MS));
        assert!(!apply_due(&mut ov, &mut det, T0 + RETRY_AFTER_MS - 1).unwrap());
        let due = apply_due(&mut ov, &mut det, T0 + RETRY_AFTER_MS).unwrap();
        assert_eq!(due, n < 3);
        let want = if n < 3 {
            RotationState::Pending
        } else {
            RotationState::SiteBroken
        };
        assert_eq!(state(&ov), want);
    }
    assert!(!apply_due(&mut ov, &mut det, u64::MAX).unwrap());
    // Manual retry from site_broken.
    start(&mut ov, &mut det, aid(9), T0).unwrap();
    assert_eq!(state(&ov), RotationState::InProgress);
    assert_eq!(r(&ov).retry_after, None);
    site_broken(&mut ov, &mut det, T0).unwrap();
    assert_eq!(attempts(&det).len(), 4);
    assert!(
        attempts(&det)
            .iter()
            .all(|a| a.outcome == outcome::SITE_BROKEN)
    );
    roundtrip(&ov, &det);
}

#[test]
fn account_closed_archives_and_reflag_unarchives() {
    let (mut ov, mut det) = item();
    assert_eq!(
        account_closed(&mut ov, &mut det, ClosedReason::Unknown("x".into()), T0),
        Err(TransitionError::UnknownValue)
    );
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    account_closed(&mut ov, &mut det, ClosedReason::Abandoned, T0 + 1).unwrap();
    assert_eq!(state(&ov), RotationState::AccountClosed);
    assert_eq!(r(&ov).closed_reason, Some(ClosedReason::Abandoned));
    assert_eq!(ov.common.archived_at, Some(T0 + 1));
    assert!(!r(&ov).needs_rotation);
    assert_eq!(
        r(&ov).reasons,
        [RotationReason::Imported],
        "kept for health"
    );
    assert_eq!(ld(&det).password, Some(pw("synthetic-old")));
    assert_eq!(attempts(&det)[0].outcome, outcome::ACCOUNT_CLOSED);
    assert_eq!(
        start(&mut ov, &mut det, aid(2), T0),
        Err(TransitionError::WrongState)
    );
    assert_eq!(
        skip(&mut ov, &mut det, Snooze::Day, T0),
        Err(TransitionError::WrongState)
    );
    flag(&mut ov, &mut det, RotationReason::Breached, T0 + 2).unwrap();
    assert_eq!(state(&ov), RotationState::Pending);
    assert!(r(&ov).needs_rotation);
    assert_eq!(r(&ov).closed_reason, None);
    assert_eq!(ov.common.archived_at, None);
    assert_eq!(
        r(&ov).reasons,
        [RotationReason::Imported, RotationReason::Breached]
    );
    account_closed(&mut ov, &mut det, ClosedReason::Closed, T0 + 3).unwrap();
    assert_eq!(ov.common.archived_at, Some(T0 + 3));
    roundtrip(&ov, &det);
}

#[test]
fn unarchive_brings_an_item_back_but_not_a_closed_account() {
    let (mut ov, mut det) = item();
    assert_eq!(unarchive(&mut ov), Ok(false), "not archived");
    ov.common.archived_at = Some(T0);
    let before = r(&ov).clone();
    assert_eq!(unarchive(&mut ov), Ok(true));
    assert_eq!(ov.common.archived_at, None);
    assert_eq!(*r(&ov), before, "the queue entry stays as it was");
    // Closed is terminal (rotation-agent §2.3): nothing changes, a re-flag is the way back.
    account_closed(&mut ov, &mut det, ClosedReason::Closed, T0 + 1).unwrap();
    let closed = ov.clone();
    assert_eq!(unarchive(&mut ov), Err(TransitionError::WrongState));
    assert_eq!(ov, closed);
    roundtrip(&ov, &det);
}

#[test]
fn flag_queues_and_reflags() {
    let (mut ov, mut det) = item();
    if let OverviewBody::Login(l) = &mut ov.body {
        l.rotation = None;
    }
    flag(&mut ov, &mut det, RotationReason::Weak, T0).unwrap();
    assert_eq!(state(&ov), RotationState::Pending);
    assert_eq!(r(&ov).reasons, [RotationReason::Weak]);
    flag(&mut ov, &mut det, RotationReason::Weak, T0).unwrap();
    assert_eq!(r(&ov).reasons, [RotationReason::Weak]);
    assert_eq!(
        flag(&mut ov, &mut det, RotationReason::AgentExposure, T0),
        Err(TransitionError::UnknownValue)
    );
    assert_eq!(
        flag(&mut ov, &mut det, RotationReason::Unknown("x".into()), T0),
        Err(TransitionError::UnknownValue)
    );
    let (mut ov, mut det) = with_candidate();
    confirm_rotated(&mut ov, &mut det, T0).unwrap();
    flag(&mut ov, &mut det, RotationReason::Reused, T0).unwrap();
    assert_eq!(state(&ov), RotationState::Pending);
    assert!(r(&ov).needs_rotation);
    assert_eq!(r(&ov).reasons, [RotationReason::Reused]);
    start(&mut ov, &mut det, aid(2), T0).unwrap();
    flag(&mut ov, &mut det, RotationReason::Manual, T0).unwrap();
    assert_eq!(state(&ov), RotationState::InProgress);
}

#[test]
fn settings_on_the_block() {
    let (mut ov, mut det) = item();
    pin(&mut ov, &mut det, true).unwrap();
    assert!(r(&ov).pinned);
    set_category_override(&mut ov, &mut det, Some(Category::Finance)).unwrap();
    assert_eq!(r(&ov).category_override.as_deref(), Some("finance"));
    set_category_override(&mut ov, &mut det, None).unwrap();
    assert_eq!(r(&ov).category_override, None);

    set_change_url(
        &mut ov,
        &mut det,
        Some("HTTPS://Example.test/Account/Password"),
    )
    .unwrap();
    assert_eq!(
        r(&ov).change_url.as_deref(),
        Some("https://example.test/Account/Password")
    );
    assert_eq!(
        set_change_url(&mut ov, &mut det, Some("http://example.test/pw")),
        Err(TransitionError::BadChangeUrl)
    );
    assert_eq!(
        set_change_url(&mut ov, &mut det, Some("example.test/pw")),
        Err(TransitionError::BadChangeUrl),
        "no scheme defaulting"
    );
    set_change_url(&mut ov, &mut det, None).unwrap();
    assert_eq!(r(&ov).change_url, None);

    let good = crate::rotation::policy_from_rules(&crate::generator::PasswordRules::alphanumeric());
    set_generator_policy(&mut ov, &mut det, Some(good.clone())).unwrap();
    assert_eq!(r(&ov).generator_policy, Some(good));
    let bad = GeneratorPolicy(vec![(
        "min_length".into(),
        ciborium::Value::Text("x".into()),
    )]);
    assert_eq!(
        set_generator_policy(&mut ov, &mut det, Some(bad)),
        Err(TransitionError::InvalidPolicy)
    );

    if let OverviewBody::Login(l) = &mut ov.body {
        l.rotation.as_mut().unwrap().subtasks = Some(RotationSubtasks {
            totp_seed_exposed: true,
            notes_review: true,
            extra: Extra::default(),
        });
    }
    dismiss_subtask(&mut ov, &mut det, Subtask::NotesReview).unwrap();
    let s = r(&ov).subtasks.as_ref().unwrap();
    assert!(s.totp_seed_exposed && !s.notes_review);
    roundtrip(&ov, &det);
}

#[test]
fn discovery_measurement() {
    let (mut ov, mut det) = item();
    assert_eq!(
        record_discovery(&mut ov, &mut det, FoundBy::Quirks, Some(5)),
        Err(TransitionError::NoOpenAttempt)
    );
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    assert_eq!(
        record_discovery(&mut ov, &mut det, FoundBy::Unknown("x".into()), None),
        Err(TransitionError::UnknownValue)
    );
    record_discovery(&mut ov, &mut det, FoundBy::WellKnown, Some(42_000)).unwrap();
    let a = &attempts(&det)[0];
    assert_eq!(
        (a.found_by.clone(), a.locating_ms),
        (Some(FoundBy::WellKnown), Some(42_000))
    );
}

#[test]
fn caps_hold() {
    let (mut ov, mut det) = item();
    let rounds = MAX_ATTEMPTS as u64 + 10;
    for i in 0..rounds {
        start(&mut ov, &mut det, aid((i % 250) as u8), T0 + i).unwrap();
        set_sub_step(&mut ov, &mut det, SubStep::SigningIn).unwrap();
        save_candidate(
            &mut ov,
            &mut det,
            pw(&format!("synthetic-cand-{i}")),
            "https://example.test",
            T0 + i,
        )
        .unwrap();
        reject_candidate(&mut ov, &mut det, T0 + i).unwrap();
        abandon(&mut ov, &mut det, T0 + i).unwrap();
    }
    assert_eq!(attempts(&det).len(), MAX_ATTEMPTS);
    assert_eq!(ld(&det).history.len(), MAX_HISTORY.min(rounds as usize));
    roundtrip(&ov, &det);
}

#[test]
fn broken_item_is_refused() {
    let (mut ov, mut det) = item();
    if let OverviewBody::Login(l) = &mut ov.body {
        l.rotation.as_mut().unwrap().has_candidate = true;
    }
    assert_eq!(
        pin(&mut ov, &mut det, true),
        Err(TransitionError::Invariant(
            InvariantError::HasCandidateMismatch
        ))
    );
    assert_eq!(
        TransitionError::Invariant(InvariantError::HasCandidateMismatch).code(),
        "has_candidate_mismatch"
    );
    assert_eq!(TransitionError::WrongState.code(), "wrong_rotation_state");
}

#[test]
fn errors_and_debug_carry_no_secrets() {
    let (mut ov, mut det) = with_candidate();
    set_sub_step(&mut ov, &mut det, SubStep::Submitted).unwrap();
    let e = abandon(&mut ov, &mut det, T0).unwrap_err();
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains("synthetic"));
    assert!(!format!("{det:?}").contains("synthetic-new"));
}

/// A candidate left on a `pending` item, as a two-device merge made before the
/// `has_candidate ⇒ in_progress` invariant could leave it (data-model §3.2).
fn with_stray_candidate() -> (Overview, Details) {
    let (mut ov, det) = with_candidate();
    if let OverviewBody::Login(l) = &mut ov.body {
        l.rotation.as_mut().unwrap().state = RotationState::Pending;
    }
    (ov, det)
}

#[test]
fn stray_candidate_is_refused_except_by_skip_and_close() {
    let (mut ov, mut det) = with_stray_candidate();
    let stray = TransitionError::Invariant(InvariantError::CandidateOutsideInProgress);
    assert_eq!(pin(&mut ov, &mut det, true), Err(stray));
    assert_eq!(start(&mut ov, &mut det, aid(2), T0 + 20), Err(stray));
    assert_eq!(stray.code(), "candidate_outside_in_progress");
    // Refused transitions changed nothing.
    assert!(r(&ov).has_candidate && !r(&ov).pinned);
}

#[test]
fn skip_retires_a_stray_candidate() {
    let (mut ov, mut det) = with_stray_candidate();
    skip(&mut ov, &mut det, Snooze::Week, T0 + 20).unwrap();
    assert_eq!(state(&ov), RotationState::Skipped);
    assert!(!r(&ov).has_candidate && r(&ov).sub_step.is_none());
    assert!(
        ld(&det)
            .rotation_secret
            .as_ref()
            .unwrap()
            .candidate
            .is_none()
    );
    let h = &ld(&det).history[0];
    assert_eq!(h.reason, HistoryReason::UnusedCandidate);
    assert_eq!(h.password, pw("synthetic-new"));
    assert_eq!(ld(&det).password, Some(pw("synthetic-old")));
    roundtrip(&ov, &det);
    // The item works normally again.
    pin(&mut ov, &mut det, true).unwrap();
}

#[test]
fn account_closed_retires_a_stray_candidate() {
    let (mut ov, mut det) = with_stray_candidate();
    account_closed(&mut ov, &mut det, ClosedReason::Closed, T0 + 20).unwrap();
    assert_eq!(state(&ov), RotationState::AccountClosed);
    assert!(!r(&ov).has_candidate);
    assert_eq!(ld(&det).history[0].reason, HistoryReason::UnusedCandidate);
    roundtrip(&ov, &det);
}

/// What an edit does before it calls [`password_changed`].
fn edit_password(ov: &mut Overview, det: &mut Details, new: &str, now: Ms) -> bool {
    let (OverviewBody::Login(lo), DetailsBody::Login(l)) = (&mut ov.body, &mut det.body) else {
        unreachable!()
    };
    assert!(l.set_password(
        lo,
        Some(pw(new)),
        now,
        HistoryReason::Edited,
        Some(HistoryVia::Manual)
    ));
    password_changed(ov, det, aid(9), now)
}

fn assert_done(ov: &Overview, det: &Details, now: Ms) {
    let b = r(ov);
    assert_eq!(b.state, RotationState::Rotated);
    assert!(!b.needs_rotation && b.reasons.is_empty() && !b.has_candidate);
    assert_eq!((b.snooze_until, b.retry_after), (None, None));
    assert_eq!(b.last_rotated_at, Some(now));
    let a = &attempts(det)[0];
    assert_eq!(
        (a.outcome.as_str(), a.ended_at, &a.via),
        (outcome::ROTATED, Some(now), &AttemptVia::Manual)
    );
    roundtrip(ov, det);
}

/// D123: a password changed by hand takes the login off the list, from every waiting state.
#[test]
fn a_password_changed_by_hand_leaves_the_list() {
    let now = T0 + 100;
    // pending
    let (mut ov, mut det) = item();
    assert!(edit_password(&mut ov, &mut det, "synthetic-hand", now));
    assert_done(&ov, &det, now);
    assert_eq!(attempts(&det)[0].attempt_id, aid(9));
    // skipped for good: the snooze ends
    let (mut ov, mut det) = item();
    skip(&mut ov, &mut det, Snooze::Never, T0).unwrap();
    assert!(edit_password(&mut ov, &mut det, "synthetic-hand", now));
    assert_done(&ov, &det, now);
    // in progress, no candidate: the open attempt is the one that ends
    let (mut ov, mut det) = item();
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    assert!(edit_password(&mut ov, &mut det, "synthetic-hand", now));
    assert_done(&ov, &det, now);
    assert_eq!(attempts(&det).len(), 1);
    // site broken
    let (mut ov, mut det) = item();
    start(&mut ov, &mut det, aid(1), T0).unwrap();
    site_broken(&mut ov, &mut det, T0 + 1).unwrap();
    assert!(edit_password(&mut ov, &mut det, "synthetic-hand", now));
    assert_done(&ov, &det, now);
    // done already, or never in the queue: nothing to do
    assert!(!edit_password(&mut ov, &mut det, "synthetic-more", now + 1));
    assert_eq!(r(&ov).last_rotated_at, Some(now));
    if let OverviewBody::Login(l) = &mut ov.body {
        l.rotation = None;
    }
    assert!(!edit_password(&mut ov, &mut det, "synthetic-last", now + 2));
}

/// D123 with a generated password waiting: confirmed when it is the one, kept in the history when it
/// wasn't used, and left to the owner when it may be live.
#[test]
fn a_password_changed_by_hand_and_the_candidate() {
    let now = T0 + 100;
    let retired = |det: &Details, what: &str| {
        (ld(det).history.iter())
            .find(|h| h.password.expose_secret() == what)
            .map(|h| h.reason.clone())
    };
    for step in [None, Some(SubStep::Submitted), Some(SubStep::Verifying)] {
        let (mut ov, mut det) = with_candidate();
        if let Some(s) = step.clone() {
            set_sub_step(&mut ov, &mut det, s).unwrap();
        }
        assert!(edit_password(&mut ov, &mut det, "synthetic-new", now));
        assert_done(&ov, &det, now);
        assert_eq!(ld(&det).password, Some(pw("synthetic-new")));
        assert_eq!(retired(&det, "synthetic-old"), Some(HistoryReason::Edited));
        assert_eq!(retired(&det, "synthetic-new"), None);

        let (mut ov, mut det) = with_candidate();
        if let Some(s) = step.clone() {
            set_sub_step(&mut ov, &mut det, s).unwrap();
        }
        let changed = edit_password(&mut ov, &mut det, "synthetic-hand", now);
        assert_eq!(ld(&det).password, Some(pw("synthetic-hand")));
        if step.is_none() {
            assert!(changed);
            assert_done(&ov, &det, now);
            assert_eq!(
                retired(&det, "synthetic-new"),
                Some(HistoryReason::UnusedCandidate)
            );
        } else {
            assert!(!changed);
            assert_eq!(state(&ov), RotationState::InProgress);
            assert!(r(&ov).has_candidate && r(&ov).needs_rotation);
            roundtrip(&ov, &det);
        }
    }
}

/// Removing the password isn't changing it.
#[test]
fn a_removed_password_stays_on_the_list() {
    let (mut ov, mut det) = item();
    let (OverviewBody::Login(lo), DetailsBody::Login(l)) = (&mut ov.body, &mut det.body) else {
        unreachable!()
    };
    assert!(l.set_password(lo, None, T0, HistoryReason::Edited, None));
    assert!(!password_changed(&mut ov, &mut det, aid(9), T0));
    assert_eq!(state(&ov), RotationState::Pending);
}
