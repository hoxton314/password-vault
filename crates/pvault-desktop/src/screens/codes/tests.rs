//! The one-time codes screen's logic: the list and its search, copy with the period-end clear
//! (C5), D24 rows, the HOTP step (C6), adding a code (link, QR result, replace question) and the
//! migration import (preview, choices, apply, clipboard offer). Synthetic data only.

use super::*;
use crate::ipc::{UiError, ok};
use crate::screens::test_support::status;
use pvault_native::ipc::{
    ErrorCode, MigrationMissingView, MigrationRefusedView, MigrationRowView, MigrationTargetView,
    OtpListEntryView, SecretField, SessionState, SessionStatus,
};

const NOW: i64 = 1_800_000_000_000;
const URI: &str = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
const MIG: &str = "otpauth-migration://offline?data=CgYKAQAQAQ";

fn ctx(st: &SessionStatus) -> Ctx<'_> {
    Ctx {
        status: st,
        server: "x",
        now_ms: NOW,
        daemon_version: None,
        lock_reason: None,
    }
}

fn entry(item: &str, title: &str, kind: OtpKindView, code: Option<&str>) -> OtpListEntryView {
    OtpListEntryView {
        item: item.into(),
        vault: "v1".into(),
        title: title.into(),
        issuer: Some(format!("{title} Inc")),
        label: Some(format!("{item}@example.com")),
        kind,
        digits: Some(6),
        period: (kind == OtpKindView::Totp).then_some(30),
        sensitive: false,
        code: code.map(SecretField::from_str_copy),
        remaining: code.map(|_| 12),
    }
}

fn vault(id: &str, name: &str, keyring: bool) -> VaultSummary {
    VaultSummary {
        id: id.into(),
        name: name.into(),
        items: 1,
        keyring,
        keyring_role: None,
        trash_retention_days: None,
    }
}

fn login(id: &str, title: &str, otp: bool) -> ItemSummary {
    ItemSummary {
        id: id.into(),
        vault: "v1".into(),
        kind: "login".into(),
        title: title.into(),
        otp_kind: otp.then(|| "totp".into()),
        ..ItemSummary::default()
    }
}

fn loaded(st: &SessionStatus, entries: Vec<OtpListEntryView>) -> State {
    let c = ctx(st);
    let (mut s, e) = enter(&c);
    assert_eq!(e.requests(), ["otp_list", "list_vaults", "list_items"]);
    update(
        &mut s,
        Msg::Listed(ok(Reply::OtpList {
            entries,
            clear_after_seconds: 30,
        })),
        &c,
    );
    update(
        &mut s,
        Msg::Vaults(ok(Reply::Vaults(vec![
            vault("k", "Keyring", true),
            vault("v1", "Personal", false),
        ]))),
        &c,
    );
    update(
        &mut s,
        Msg::Logins(ok(Reply::Items(vec![
            login("a", "Alpha", true),
            login("b", "Beta", false),
        ]))),
        &c,
    );
    s
}

fn err(code: ErrorCode, msg: &str) -> Outcome {
    Err(UiError::with_code(code, msg))
}

fn decoded(payloads: &[&str], source: Source) -> Decoded {
    Decoded {
        payloads: payloads
            .iter()
            .map(|p| SecretInput::new((*p).to_owned()))
            .collect(),
        source,
    }
}

#[test]
fn list_search_and_order() {
    let st = status(SessionState::Unlocked);
    let s = loaded(
        &st,
        vec![
            entry("a", "Alpha", OtpKindView::Totp, Some("123456")),
            entry("b", "Beta", OtpKindView::Hotp, None),
        ],
    );
    assert!(s.loaded && !s.loading);
    // The daemon's order (by title) is kept.
    let titles: Vec<&str> = s.visible().map(|r| r.title.as_str()).collect();
    assert_eq!(titles, ["Alpha", "Beta"]);
    let mut s = s;
    for (q, want) in [
        ("beta", vec!["Beta"]),
        ("ALPHA INC", vec!["Alpha"]),
        ("b@example", vec!["Beta"]),
        ("example.com", vec!["Alpha", "Beta"]),
        ("nothing", vec![]),
    ] {
        s.query = q.into();
        let got: Vec<&str> = s.visible().map(|r| r.title.as_str()).collect();
        assert_eq!(got, want, "query {q}");
    }
    let mut polish = loaded(
        &st,
        vec![entry("l", "Łódź", OtpKindView::Totp, Some("123456"))],
    );
    polish.query = "lodz".into();
    assert_eq!(polish.visible().count(), 1, "Polish letters don't matter");
    // The targets: no Keyring vault; logins with a code say a replace.
    let t = view::target_choices(&s);
    assert_eq!(t[0].target, Target::New("v1".into()));
    assert!(t.iter().all(|c| c.target != Target::New("k".into())));
    assert!(
        t.iter()
            .any(|c| c.label.contains("Alpha (replaces its code)"))
    );
}

#[test]
fn copy_clears_at_the_period_end_or_policy_time() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(
        &st,
        vec![entry("a", "Alpha", OtpKindView::Totp, Some("123456"))],
    );
    // 12 s left, policy 30 s: cleared after 12 s.
    let e = update(&mut s, Msg::Copy("a".into()), &c);
    let Effect::Batch(v) = e else { panic!("{e:?}") };
    let Effect::Copy {
        value,
        clear_after_seconds,
    } = &v[0]
    else {
        panic!()
    };
    assert_eq!(value.expose(), b"123456");
    assert_eq!(*clear_after_seconds, 12);
    assert_eq!(totp_clear_seconds(45, 30), 30);
    assert_eq!(totp_clear_seconds(5, 0), 5, "0 from the daemon = 30 s");
    assert_eq!(totp_clear_seconds(0, 30), 1);
    // Expired: nothing copied; the tick lists again.
    let later = Ctx {
        now_ms: NOW + 13_000,
        ..c
    };
    assert!(matches!(
        update(&mut s, Msg::Copy("a".into()), &later),
        Effect::None
    ));
    assert_eq!(tick(&mut s, NOW + 13_000).requests(), ["otp_list"]);
    assert!(s.loading);
    assert!(
        tick(&mut s, NOW + 14_000).requests().is_empty(),
        "one call at a time"
    );
}

#[test]
fn sensitive_rows_ask_for_their_code() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut e = entry("a", "Alpha", OtpKindView::Totp, None);
    e.sensitive = true;
    e.issuer = None;
    e.label = None;
    let mut s = loaded(&st, vec![e]);
    assert!(s.rows[0].code.is_none());
    let eff = update(&mut s, Msg::AskCode("a".into(), false), &c);
    assert_eq!(eff.requests(), ["otp"]);
    // A cancelled re-auth: no banner, no code.
    let m = eff.answer(err(ErrorCode::Cancelled, "cancelled")).unwrap();
    update(&mut s, m, &c);
    assert!(s.error.is_none() && s.shown.is_none() && s.busy_item.is_none());
    let eff = update(&mut s, Msg::AskCode("a".into(), false), &c);
    let m = eff
        .answer(ok(Reply::Otp {
            code: SecretField::from_str_copy("654321"),
            period_seconds: 30,
            remaining_seconds: 20,
            clear_after_seconds: 30,
        }))
        .unwrap();
    update(&mut s, m, &c);
    let sh = s.shown.as_ref().unwrap();
    assert_eq!(sh.code.expose(), "654321");
    assert_eq!(sh.until_ms, NOW + 20_000);
    // Not refreshed by itself: hidden when it expires.
    assert!(tick(&mut s, NOW + 20_000).requests().is_empty());
    assert!(s.shown.is_none());
}

#[test]
fn hotp_shows_only_the_committed_code() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![entry("b", "Beta", OtpKindView::Hotp, None)]);
    let eff = update(&mut s, Msg::HotpNext("b".into()), &c);
    let reqs = eff.request_list();
    assert!(matches!(reqs.as_slice(), [Request::OtpHotpNext { item }] if item == "b"));
    // Busy: a second click sends nothing.
    assert!(
        update(&mut s, Msg::HotpNext("b".into()), &c)
            .requests()
            .is_empty()
    );
    // A failed write: no code.
    let m = eff
        .answer(err(ErrorCode::BadRequest, "hotp_counter_exhausted"))
        .unwrap();
    update(&mut s, m, &c);
    assert!(s.shown.is_none());
    assert!(
        s.error
            .as_deref()
            .unwrap()
            .contains("counter is at its end")
    );
    let eff = update(&mut s, Msg::HotpNext("b".into()), &c);
    let m = eff
        .answer(ok(Reply::Otp {
            code: SecretField::from_str_copy("111222"),
            period_seconds: 0,
            remaining_seconds: 0,
            clear_after_seconds: 0,
        }))
        .unwrap();
    update(&mut s, m, &c);
    let sh = s.shown.as_ref().unwrap();
    assert_eq!((sh.code.expose(), sh.period), ("111222", 0));
    let e = update(&mut s, Msg::CopyShown, &c);
    let Effect::Batch(v) = e else { panic!() };
    assert!(matches!(
        v[0],
        Effect::Copy {
            clear_after_seconds: 30,
            ..
        }
    ));
}

#[test]
fn add_a_code_from_a_link() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    assert!(matches!(
        update(&mut s, Msg::OpenAdd, &c),
        Effect::Focus(URI_INPUT)
    ));
    // Nothing typed / not a link: refused here, nothing sent.
    assert!(update(&mut s, Msg::Save, &c).requests().is_empty());
    update(
        &mut s,
        Msg::Uri(SecretInput::new("otpauth://nope".into())),
        &c,
    );
    assert!(update(&mut s, Msg::Save, &c).requests().is_empty());
    let Panel::Add(a) = &s.panel else { panic!() };
    assert!(a.error.as_deref().unwrap().contains("isn't a valid"));
    update(&mut s, Msg::Uri(SecretInput::new(URI.into())), &c);
    let e = update(&mut s, Msg::Save, &c);
    let reqs = e.request_list();
    let [Request::OtpAdd { item, vault, uri }] = reqs.as_slice() else {
        panic!("{reqs:?}")
    };
    assert_eq!((item, vault.as_deref()), (&None, Some("v1")));
    assert_eq!(uri.expose_str(), Some(URI));
    let m = e
        .answer(ok(Reply::ItemSaved {
            item: "n".into(),
            revision: 1,
        }))
        .unwrap();
    let e = update(&mut s, m, &c);
    assert_eq!(e.requests(), ["otp_list"]);
    assert!(matches!(s.panel, Panel::None), "the link is dropped");
}

#[test]
fn replacing_a_logins_code_asks_first() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    update(&mut s, Msg::OpenAdd, &c);
    update(&mut s, Msg::Uri(SecretInput::new(URI.into())), &c);
    // Beta has no code: no question.
    update(&mut s, Msg::Target(Target::Existing("b".into())), &c);
    let e = update(&mut s, Msg::Save, &c);
    assert!(
        matches!(e.request_list().as_slice(), [Request::OtpAdd { item: Some(i), vault: None, .. }] if i == "b")
    );
    update(
        &mut s,
        Msg::Saved(err(ErrorCode::BadRequest, "not_writable")),
        &c,
    );
    let Panel::Add(a) = &s.panel else { panic!() };
    assert!(a.error.as_deref().unwrap().contains("read-only"));
    // Alpha has one: the question, then the call; Esc backs out.
    update(&mut s, Msg::Target(Target::Existing("a".into())), &c);
    assert!(update(&mut s, Msg::Save, &c).requests().is_empty());
    assert!(matches!(&s.panel, Panel::Add(a) if a.confirm_replace));
    update(&mut s, Msg::Escape, &c);
    assert!(matches!(&s.panel, Panel::Add(a) if !a.confirm_replace));
    update(&mut s, Msg::Save, &c);
    assert_eq!(
        update(&mut s, Msg::ConfirmReplace, &c).requests(),
        ["otp_add"]
    );
}

#[test]
fn a_qr_result_fills_the_add_panel_without_showing_the_link() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    // Explicit action only; the result of an older (cancelled) read is dropped.
    assert!(matches!(
        update(&mut s, Msg::PasteImage, &c),
        Effect::Task(_)
    ));
    let g = s.decoding.unwrap();
    update(&mut s, Msg::CancelDecode, &c);
    update(
        &mut s,
        Msg::Decoded(g, Ok(decoded(&[URI], Source::Clipboard([0; 32])))),
        &c,
    );
    assert!(matches!(s.panel, Panel::None));
    update(&mut s, Msg::PasteImage, &c);
    let g = s.decoding.unwrap();
    update(
        &mut s,
        Msg::Decoded(g, Ok(decoded(&[URI], Source::Clipboard([0; 32])))),
        &c,
    );
    let Panel::Add(a) = &s.panel else { panic!() };
    assert!(a.from_qr && a.uri.expose() == URI);
    assert_eq!(a.target, Some(Target::New("v1".into())));
    assert_eq!(
        describe_uri(a.uri.expose()).unwrap(),
        "Example · alice@example.com"
    );
    // Several codes: pick one.
    update(&mut s, Msg::PickImage, &c);
    update(
        &mut s,
        Msg::ImageChosen(Ok(Chosen::Path("/tmp/synthetic.png".into()))),
        &c,
    );
    let g = s.decoding.unwrap();
    let other = "otpauth://totp/Other:bob@example.com?secret=JBSWY3DPEHPK3PXQ&issuer=Other";
    update(
        &mut s,
        Msg::Decoded(
            g,
            Ok(decoded(
                &[URI, other],
                Source::File("/tmp/synthetic.png".into()),
            )),
        ),
        &c,
    );
    let Panel::Add(a) = &s.panel else { panic!() };
    assert_eq!(a.found.len(), 2);
    update(&mut s, Msg::PickFound(1), &c);
    let Panel::Add(a) = &s.panel else { panic!() };
    assert!(a.found.is_empty() && a.uri.expose() == other);
    // A refusal is a sentence, never the payload.
    update(&mut s, Msg::PasteImage, &c);
    let g = s.decoding.unwrap();
    update(&mut s, Msg::Decoded(g, Err("qr_not_found".into())), &c);
    let Panel::Add(a) = &s.panel else { panic!() };
    assert!(a.error.as_deref().unwrap().contains("No QR code"));
    // No file dialog: the typed path.
    update(&mut s, Msg::ImageChosen(Err("no portal".into())), &c);
    assert!(s.path_ask.is_some());
    update(&mut s, Msg::Path("relative.png".into()), &c);
    assert!(matches!(update(&mut s, Msg::PathDone, &c), Effect::None));
    update(&mut s, Msg::Path("/tmp/synthetic.png".into()), &c);
    assert!(matches!(update(&mut s, Msg::PathDone, &c), Effect::Task(_)));
}

fn plan() -> MigrationPlanView {
    let row = |index: u32, action: &str| MigrationRowView {
        index,
        payload: 0,
        entry: index,
        issuer: Some(format!("Issuer{index}")),
        account: Some("alice@example.com".into()),
        kind: OtpKindView::Totp,
        target: MigrationTargetView {
            action: action.into(),
            item: (action != "new_login").then(|| "a".into()),
            item_title: (action != "new_login").then(|| "Alpha".into()),
            new_title: Some(format!("Issuer{index}")),
            choice: MigrationChoiceView::Skip,
        },
    };
    MigrationPlanView {
        plan_id: 9,
        vault: "v1".into(),
        rows: vec![row(0, "new_login"), row(1, "conflict")],
        refused: vec![MigrationRefusedView {
            payload: 0,
            entry: 2,
            issuer: Some("Old".into()),
            account: None,
            reason: "md5".into(),
        }],
        missing_parts: vec![MigrationMissingView {
            batch_id: 1,
            batch_size: 2,
            missing: vec![1],
        }],
        ..MigrationPlanView::default()
    }
}

#[test]
fn migration_preview_choices_apply_and_the_clipboard_offer() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    update(&mut s, Msg::PasteImage, &c);
    let g = s.decoding.unwrap();
    let e = update(
        &mut s,
        Msg::Decoded(g, Ok(decoded(&[MIG], Source::Clipboard([7; 32])))),
        &c,
    );
    let reqs = e.request_list();
    let [Request::MigrationPreview { vault, payloads }] = reqs.as_slice() else {
        panic!("{reqs:?}")
    };
    assert_eq!(vault, "v1");
    assert_eq!(payloads.len(), 1);
    let m = e.answer(ok(Reply::MigrationPlan(plan()))).unwrap();
    update(&mut s, m, &c);
    let Panel::Migration(mg) = &s.panel else {
        panic!()
    };
    assert_eq!(mg.choices.get(&1), Some(&MigrationChoiceView::Skip));
    assert_eq!(
        super::refused_reason("md5"),
        "uses MD5, which isn't supported"
    );
    // The second part: appended (a repeat isn't), previewed again.
    update(&mut s, Msg::PickImage, &c);
    update(
        &mut s,
        Msg::ImageChosen(Ok(Chosen::Path("/tmp/part2.png".into()))),
        &c,
    );
    let g = s.decoding.unwrap();
    let part2 = "otpauth-migration://offline?data=CgYKAQAQAg";
    let e = update(
        &mut s,
        Msg::Decoded(
            g,
            Ok(decoded(
                &[MIG, part2],
                Source::File("/tmp/part2.png".into()),
            )),
        ),
        &c,
    );
    let reqs = e.request_list();
    assert!(
        matches!(reqs.as_slice(), [Request::MigrationPreview { payloads, .. }] if payloads.len() == 2)
    );
    update(
        &mut s,
        e.answer(ok(Reply::MigrationPlan(plan()))).unwrap(),
        &c,
    );
    update(
        &mut s,
        Msg::MigrationChoice(1, MigrationChoiceView::NewLogin),
        &c,
    );
    let e = update(&mut s, Msg::Apply, &c);
    let reqs = e.request_list();
    let [Request::MigrationApply { plan_id, choices }] = reqs.as_slice() else {
        panic!("{reqs:?}")
    };
    assert_eq!(*plan_id, 9);
    assert_eq!(
        choices,
        &vec![MigrationRowChoice {
            row: 1,
            choice: MigrationChoiceView::NewLogin
        }]
    );
    let m = e
        .answer(ok(Reply::ImportApplied {
            created: 2,
            updated: 0,
            skipped: 0,
        }))
        .unwrap();
    assert_eq!(update(&mut s, m, &c).requests(), ["otp_list"]);
    let Panel::Imported(i) = &s.panel else {
        panic!()
    };
    assert_eq!(i.clipboard, Some([7; 32]));
    assert_eq!(i.files, ["/tmp/part2.png"]);
    assert!(matches!(
        update(&mut s, Msg::ClearClipboard, &c),
        Effect::Task(_)
    ));
    update(&mut s, Msg::ClipboardCleared(false), &c);
    let Panel::Imported(i) = &s.panel else {
        panic!()
    };
    assert_eq!(i.cleared, Some(false));
    update(&mut s, Msg::Close, &c);
    assert!(matches!(s.panel, Panel::None));
}

#[test]
fn a_pasted_export_link_opens_the_import_and_a_single_code_doesnt_join_it() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    update(&mut s, Msg::OpenAdd, &c);
    update(&mut s, Msg::Uri(SecretInput::new(MIG.into())), &c);
    assert_eq!(
        update(&mut s, Msg::Save, &c).requests(),
        ["migration_preview"]
    );
    assert!(matches!(s.panel, Panel::Migration(_)));
    update(&mut s, Msg::PasteImage, &c);
    let g = s.decoding.unwrap();
    update(
        &mut s,
        Msg::Decoded(g, Ok(decoded(&[URI], Source::Clipboard([1; 32])))),
        &c,
    );
    let Panel::Migration(m) = &s.panel else {
        panic!()
    };
    assert_eq!(m.payloads.len(), 1);
    assert!(m.error.as_deref().unwrap().contains("single code"));
    // An unknown preview error comes back as the daemon's text.
    update(
        &mut s,
        Msg::Planned(err(ErrorCode::BadRequest, "migration_malformed")),
        &c,
    );
    let Panel::Migration(m) = &s.panel else {
        panic!()
    };
    assert!(m.error.as_deref().unwrap().contains("migration_malformed"));
}

#[test]
fn items_changed_lists_again_and_errors_are_sentences() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    assert_eq!(
        on_event(&mut s, &Event::ItemsChanged, &c).requests(),
        ["otp_list", "list_items"]
    );
    let e = UiError::with_code(ErrorCode::Unauthorized, "reauth_required");
    assert!(error_text(&e).unwrap().contains("sensitive"));
    assert!(error_text(&UiError::with_code(ErrorCode::Cancelled, "x")).is_none());
}

#[test]
fn replace_asks_for_an_unknown_login_or_one_listed_with_a_code() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    // "c" isn't among the loaded logins (stale): ask anyway.
    let mut s = loaded(
        &st,
        vec![entry("b", "Beta", OtpKindView::Totp, Some("123456"))],
    );
    update(&mut s, Msg::OpenAdd, &c);
    update(&mut s, Msg::Uri(SecretInput::new(URI.into())), &c);
    update(&mut s, Msg::Target(Target::Existing("c".into())), &c);
    assert!(update(&mut s, Msg::Save, &c).requests().is_empty());
    assert!(matches!(&s.panel, Panel::Add(a) if a.confirm_replace));
    // Beta's summary says no code, but the codes list has it: ask.
    update(&mut s, Msg::Escape, &c);
    update(&mut s, Msg::Target(Target::Existing("b".into())), &c);
    assert!(update(&mut s, Msg::Save, &c).requests().is_empty());
    assert!(matches!(&s.panel, Panel::Add(a) if a.confirm_replace));
}

#[test]
fn a_failed_list_drops_expired_codes_and_backs_off() {
    let st = status(SessionState::Unlocked);
    let mut s = loaded(
        &st,
        vec![entry("a", "Alpha", OtpKindView::Totp, Some("123456"))],
    );
    let t = NOW + 13_000;
    let e = tick(&mut s, t);
    let later = Ctx {
        now_ms: t,
        ..ctx(&st)
    };
    update(
        &mut s,
        e.answer(err(ErrorCode::Network, "down")).unwrap(),
        &later,
    );
    assert!(s.rows[0].code.is_none() && s.error.is_some());
    assert!(
        tick(&mut s, t + 1_000).requests().is_empty(),
        "no reload every second"
    );
    assert_eq!(tick(&mut s, t + RETRY_MS).requests(), ["otp_list"]);
}

#[test]
fn a_code_added_from_an_image_offers_the_same_hint() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    update(&mut s, Msg::PasteImage, &c);
    let g = s.decoding.unwrap();
    update(
        &mut s,
        Msg::Decoded(g, Ok(decoded(&[URI], Source::Clipboard([3; 32])))),
        &c,
    );
    let Panel::Add(a) = &s.panel else { panic!() };
    assert_eq!(a.described.as_deref(), Some("Example · alice@example.com"));
    let e = update(&mut s, Msg::Save, &c);
    let m = e
        .answer(ok(Reply::ItemSaved {
            item: "n".into(),
            revision: 1,
        }))
        .unwrap();
    update(&mut s, m, &c);
    let Panel::Imported(i) = &s.panel else {
        panic!()
    };
    assert!(i.single && i.clipboard == Some([3; 32]) && i.files.is_empty());
    // Typed links get no hint.
    update(&mut s, Msg::OpenAdd, &c);
    update(&mut s, Msg::Uri(SecretInput::new(URI.into())), &c);
    let m = update(&mut s, Msg::Save, &c)
        .answer(ok(Reply::ItemSaved {
            item: "n".into(),
            revision: 2,
        }))
        .unwrap();
    update(&mut s, m, &c);
    assert!(matches!(s.panel, Panel::None));
}

/// Final review M2: a `migration_partial` answer (a later commit failed) says what was written and
/// that a new preview finishes it, still shows the clipboard / image hint (the seeds are partly in
/// the vault now), and isn't taken for an unreadable export.
#[test]
fn a_partial_migration_says_what_was_written_and_keeps_the_hint() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    update(&mut s, Msg::PasteImage, &c);
    let g = s.decoding.unwrap();
    let e = update(
        &mut s,
        Msg::Decoded(g, Ok(decoded(&[MIG], Source::Clipboard([7; 32])))),
        &c,
    );
    update(
        &mut s,
        e.answer(ok(Reply::MigrationPlan(plan()))).unwrap(),
        &c,
    );
    let e = update(&mut s, Msg::Apply, &c);
    let message = "migration_partial: created=200 updated=3 conflict_copies=1 skipped=2; the rest \
                   was not written: request timed out";
    let m = e.answer(err(ErrorCode::Timeout, message)).unwrap();
    assert_eq!(
        update(&mut s, m, &c).requests(),
        ["otp_list"],
        "the list again"
    );
    let Panel::Imported(i) = &s.panel else {
        panic!("{:?}", s.panel)
    };
    assert!(i.partial && !i.single);
    assert_eq!(
        (i.created, i.updated, i.skipped),
        (201, 3, 2),
        "copies are new logins"
    );
    assert_eq!(i.clipboard, Some([7; 32]), "the clipboard offer stays");
    // Its own sentence, before the generic `migration_` one.
    let t = error_text(&UiError::with_code(ErrorCode::Timeout, message)).unwrap();
    assert!(t.contains("Preview the export again"), "{t}");
    assert!(!t.contains("couldn't be read"), "{t}");
    assert_eq!(
        error_text(&UiError::with_code(
            ErrorCode::BadRequest,
            "migration_bad_encoding"
        ))
        .unwrap(),
        "The export couldn't be read (migration_bad_encoding)."
    );
    assert_eq!(super::partial_counts("migration_bad_encoding"), None);
    // Another failure keeps the preview's error path.
    let mut s = loaded(&st, vec![]);
    update(&mut s, Msg::PasteImage, &c);
    let g = s.decoding.unwrap();
    let e = update(
        &mut s,
        Msg::Decoded(g, Ok(decoded(&[MIG], Source::Clipboard([7; 32])))),
        &c,
    );
    update(
        &mut s,
        e.answer(ok(Reply::MigrationPlan(plan()))).unwrap(),
        &c,
    );
    let e = update(&mut s, Msg::Apply, &c);
    update(
        &mut s,
        e.answer(err(ErrorCode::Timeout, "request timed out"))
            .unwrap(),
        &c,
    );
    let Panel::Migration(m) = &s.panel else {
        panic!()
    };
    assert!(m.plan.is_none() && m.error.is_some());
}
