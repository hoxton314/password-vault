//! The Paste view's logic: composer defaults and the Secret rule, list order and badges, the
//! Secret mask and its 30 s reveal, refreshing on the paste counter, and the IPC each setting
//! sends. Synthetic data only.

use super::view::{
    ago, first_lines, heading, human_size, kind_line, left, lifetime_label, sender, sync_meaning,
    target_choices,
};
use super::*;
use crate::ipc::ok;
use crate::screens::test_support::status;
use pvault_native::ipc::{PasteSentView, SessionState, SessionStatus};

const NOW: i64 = 1_800_000_000_000;

fn ctx(st: &SessionStatus) -> Ctx<'_> {
    Ctx {
        status: st,
        server: "x",
        now_ms: NOW,
        daemon_version: None,
        lock_reason: None,
    }
}

fn paste(id: &str) -> PasteSummary {
    PasteSummary {
        id: id.into(),
        sender_device_id: "dev-phone".into(),
        sender_name: Some("Phone".into()),
        created_at: Some(NOW as u64 - 120_000),
        expires_at: Some(NOW as u64 + 3_600_000),
        state: PasteEntryState::Opened,
        secret: Some(false),
        kind: Some(PasteKind::Text),
        size: Some(18),
        preview: Some(format!("synthetic {id}")),
        ..PasteSummary::default()
    }
}

fn list(entries: Vec<PasteSummary>) -> PasteListView {
    PasteListView {
        state: PasteServiceState::Ready,
        live: true,
        seq: Some(1),
        entries,
        max_file_bytes: Some(1 << 20),
        max_lifetime_s: None,
    }
}

/// A loaded screen with `entries` (the enter calls answered).
fn loaded(st: &SessionStatus, entries: Vec<PasteSummary>) -> State {
    let c = ctx(st);
    let (mut s, e) = enter(&c);
    assert_eq!(
        e.requests(),
        ["paste_list", "list_devices", "get_paste_settings"]
    );
    update(
        &mut s,
        Msg::Reply(Op::Load, ok(Reply::Pastes(list(entries)))),
        &c,
    );
    update(
        &mut s,
        Msg::Reply(
            Op::Settings,
            ok(Reply::PasteSettings(PasteSettingsView::default())),
        ),
        &c,
    );
    s.busy.clear();
    s
}

#[test]
fn composer_defaults_and_the_secret_rule() {
    let mut c = Composer::new(None);
    assert_eq!(c.lifetime, PasteLifetime::SevenDays);
    assert_eq!(c.target, PasteTarget::All);
    assert!(!c.secret && !c.once && !c.pinned && !c.lifetime_chosen);
    assert!(c.draft().is_none(), "nothing to send yet");
    c.text = text_editor::Content::with_text("synthetic text\n");
    let d = c.draft().unwrap();
    assert_eq!(
        d.lifetime, None,
        "not chosen: the daemon's auto-Secret may apply"
    );
    assert!(!d.secret && !d.once);
    let PasteSendContent::Text(t) = &d.content else {
        panic!()
    };
    assert_eq!(t.expose_str(), Some("synthetic text"));
    // Secret on: one-time and 10 minutes, both changeable afterwards.
    c.set_secret(true);
    assert!(c.secret && c.once);
    assert_eq!(c.lifetime, PasteLifetime::TenMinutes);
    let d = c.draft().unwrap();
    assert_eq!(d.lifetime, Some(PasteLifetime::TenMinutes));
    assert!(d.secret && d.once);
    c.once = false;
    c.lifetime = PasteLifetime::OneHour;
    let d = c.draft().unwrap();
    assert!(d.secret && !d.once);
    assert_eq!(d.lifetime, Some(PasteLifetime::OneHour));
    // Off again: the rest stays as the user left it.
    c.set_secret(false);
    assert!(!c.secret);
    assert_eq!(c.lifetime, PasteLifetime::OneHour);
    // The device's defaults.
    let st = PasteSettingsView {
        default_lifetime: PasteLifetime::OneDay,
        default_target: PasteTarget::Device("dev-phone".into()),
        ..Default::default()
    };
    let c = Composer::new(Some(&st));
    assert_eq!(c.lifetime, PasteLifetime::OneDay);
    assert_eq!(c.target, PasteTarget::Device("dev-phone".into()));
    // A file wins over the text.
    let mut c = Composer::new(None);
    c.file = Some("/home/u/synthetic.png".into());
    assert!(matches!(
        c.draft().unwrap().content,
        PasteSendContent::File { .. }
    ));
}

#[test]
fn sending_shows_the_auto_secret_note_and_resets_the_composer() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    s.composer.text = text_editor::Content::with_text("synthetic matching value");
    s.composer.title = "t".into();
    let e = update(&mut s, Msg::Send, &c);
    let reqs = e.request_list();
    let [Request::PasteSend { draft }] = reqs.as_slice() else {
        panic!("{reqs:?}")
    };
    assert_eq!(draft.title.as_deref(), Some("t"));
    assert_eq!(draft.target, Some(PasteTarget::All));
    let after = update(
        &mut s,
        e.answer(ok(Reply::PasteSent(PasteSentView {
            paste: paste("p9"),
            auto_secret: true,
        })))
        .unwrap(),
        &c,
    );
    assert!(s.auto_secret, "\"Marked Secret: it matches a vault entry\"");
    assert!(!s.composer.ready(), "cleared");
    assert!(s.composer.title.is_empty());
    assert_eq!(after.requests(), ["paste_list"]);
}

#[test]
fn list_keeps_the_daemons_order_and_filters() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut pinned = paste("p2");
    pinned.pinned = true;
    let mut file = paste("p3");
    file.kind = Some(PasteKind::File);
    file.preview = None;
    file.file_name = Some("Report.PDF".into());
    let mut s = loaded(&st, vec![pinned, paste("p1"), file]);
    let ids: Vec<&str> = visible(&s).iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["p2", "p1", "p3"], "pinned first, as the daemon sorts");
    update(&mut s, Msg::Filter("report".into()), &c);
    let ids: Vec<&str> = visible(&s).iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["p3"], "file names match, case-insensitively");
    update(&mut s, Msg::Filter("SYNTHETIC P1".into()), &c);
    assert_eq!(visible(&s).len(), 1);
    if let Some(l) = s.list.as_mut() {
        l.entries[2].file_name = Some("Umowa Łódź.pdf".into());
    }
    update(&mut s, Msg::Filter("lodz".into()), &c);
    assert_eq!(visible(&s)[0].id, "p3", "Polish letters don't matter");
    update(&mut s, Msg::Escape, &c);
    assert!(s.filter.is_empty(), "Esc clears the filter");
}

#[test]
fn badges_headings_and_lines() {
    let mut e = paste("p1");
    assert_eq!(heading(&e), "Text");
    assert_eq!(sender(&e), "Phone");
    assert_eq!(kind_line(&e), "text, 18 B");
    e.from_this_device = true;
    assert_eq!(sender(&e), "this device");
    e.title = Some("Wi-Fi\u{202e}".into());
    assert_eq!(
        heading(&e),
        "Wi-Fi",
        "bidi characters never reach the screen"
    );
    let mut once = paste("p2");
    once.one_time = true;
    once.state = PasteEntryState::NotOpened;
    once.kind = None;
    assert!(needs_take(&once) && copyable(&once));
    assert_eq!(heading(&once), "One-time paste from Phone");
    assert_eq!(kind_line(&once), "not opened yet");
    let mut secret = paste("p3");
    secret.secret = Some(true);
    secret.preview = None;
    assert_eq!(heading(&secret), "Secret paste");
    secret.kind = Some(PasteKind::Image);
    assert_eq!(heading(&secret), "Secret image");
    let mut bad = paste("p4");
    bad.state = PasteEntryState::Unreadable;
    assert_eq!(heading(&bad), "Unreadable paste");
    assert!(!copyable(&bad));
    let mut file = paste("p5");
    file.kind = Some(PasteKind::File);
    assert!(!copyable(&file), "files are saved, not copied");
    assert_eq!(human_size(340_000), "340.0 KB");
    assert_eq!(human_size(2_100_000), "2.1 MB");
    assert_eq!(ago(NOW as u64 - 5 * 60_000, NOW), "5 min ago");
    assert_eq!(ago(NOW as u64, NOW), "just now");
    assert_eq!(left(None, NOW), "kept forever");
    assert_eq!(
        left(Some(NOW as u64 + 3_600_000), NOW),
        "expires in 1 h 0 min"
    );
    assert_eq!(first_lines("a\nb\nc\nd", 3), ("a\nb\nc".into(), true));
    assert_eq!(lifetime_label(PasteLifetime::Never), "Never");
}

#[test]
fn secret_is_masked_and_revealed_for_30_seconds() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut sec = paste("p1");
    sec.secret = Some(true);
    sec.preview = None;
    let mut s = loaded(&st, vec![sec]);
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::Show("p1".into()), &c);
    let reqs = e.request_list();
    assert!(matches!(
        reqs.as_slice(),
        [Request::PasteGet { reveal: true, .. }]
    ));
    update(
        &mut s,
        e.answer(ok(Reply::PasteText {
            paste_id: "p1".into(),
            text: SecretField::from_str_copy("synthetic secret"),
            secret: true,
        }))
        .unwrap(),
        &c,
    );
    let shown = s.shown.as_ref().unwrap();
    assert_eq!(shown.until_ms, Some(NOW + REVEAL_MS));
    let _ = view(&s, &c);
    tick(&mut s, NOW + REVEAL_MS - 1000);
    assert!(s.shown.is_some());
    tick(&mut s, NOW + REVEAL_MS);
    assert!(s.shown.is_none(), "hidden (and dropped) after 30 s");
    // A plain text's whole text has no timer.
    let mut long = paste("p2");
    long.preview_truncated = true;
    s.list.as_mut().unwrap().entries.push(long);
    let e = update(&mut s, Msg::Show("p2".into()), &c);
    assert!(matches!(
        e.request_list().as_slice(),
        [Request::PasteGet { reveal: false, .. }]
    ));
    update(
        &mut s,
        e.answer(ok(Reply::PasteText {
            paste_id: "p2".into(),
            text: SecretField::from_str_copy(&"line\n".repeat(30)),
            secret: false,
        }))
        .unwrap(),
        &c,
    );
    assert_eq!(s.shown.as_ref().unwrap().until_ms, None);
    let _ = view(&s, &c);
    update(&mut s, Msg::Expand, &c);
    let _ = view(&s, &c);
    tick(&mut s, NOW + 10 * REVEAL_MS);
    assert!(s.shown.is_some());
}

#[test]
fn secret_images_need_reveal_and_plain_ones_are_previewed() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut img = paste("i1");
    img.kind = Some(PasteKind::Image);
    img.preview = None;
    img.file_name = Some("synthetic.png".into());
    let mut simg = img.clone();
    simg.id = "i2".into();
    simg.secret = Some(true);
    let (mut s, _) = enter(&c);
    let e = update(
        &mut s,
        Msg::Reply(Op::Load, ok(Reply::Pastes(list(vec![img, simg])))),
        &c,
    );
    // Only the plain image's preview is asked for, never the Secret one's.
    let reqs = e.request_list();
    assert!(matches!(
        reqs.as_slice(),
        [Request::PastePreview { paste_id, reveal: false }] if paste_id == "i1"
    ));
    update(
        &mut s,
        e.answer(ok(Reply::PastePreview {
            paste_id: "i1".into(),
            width: 4,
            height: 2,
            rgba: SecretField::from_slice(&[200; 32]),
            secret: false,
        }))
        .unwrap(),
        &c,
    );
    assert!(s.previews.contains_key("i1"));
    let _ = view(&s, &c);
    let e = update(&mut s, Msg::RevealImage("i2".into()), &c);
    assert!(matches!(
        e.request_list().as_slice(),
        [Request::PastePreview { reveal: true, .. }]
    ));
    update(
        &mut s,
        e.answer(ok(Reply::PastePreview {
            paste_id: "i2".into(),
            width: 2,
            height: 2,
            rgba: SecretField::from_slice(&[9; 16]),
            secret: true,
        }))
        .unwrap(),
        &c,
    );
    assert!(s.secret_preview.is_some());
    assert!(
        !s.previews.contains_key("i2"),
        "a Secret image is never kept as a preview"
    );
    let _ = view(&s, &c);
    tick(&mut s, NOW + REVEAL_MS);
    assert!(s.secret_preview.is_none());
}

#[test]
fn refreshes_when_the_paste_counter_moves() {
    let mut st = status(SessionState::Unlocked);
    st.paste_seq = Some(4);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    assert_eq!(s.seen_seq, Some(4));
    assert!(
        on_event(&mut s, &Event::StateChanged(st.clone()), &c)
            .requests()
            .is_empty()
    );
    let mut moved = st.clone();
    moved.paste_seq = Some(5);
    assert_eq!(
        on_event(&mut s, &Event::StateChanged(moved), &c).requests(),
        ["paste_list"]
    );
    // The event with the same counter doesn't list twice; a list in flight lists again after.
    assert!(
        on_event(&mut s, &Event::PastesChanged { seq: 5 }, &c)
            .requests()
            .is_empty()
    );
    assert!(
        on_event(&mut s, &Event::PastesChanged { seq: 6 }, &c)
            .requests()
            .is_empty()
    );
    assert!(s.stale, "a list is already running");
    let e = update(
        &mut s,
        Msg::Reply(Op::Load, ok(Reply::Pastes(list(vec![paste("p1")])))),
        &c,
    );
    assert_eq!(e.requests(), ["paste_list"]);
    assert!(
        on_event(&mut s, &Event::ItemsChanged, &c)
            .requests()
            .is_empty()
    );
}

#[test]
fn settings_send_the_right_requests() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    let e = update(
        &mut s,
        Msg::Settings(PasteSettingsChange {
            notifications: Some(true),
            ..Default::default()
        }),
        &c,
    );
    assert!(matches!(
        e.request_list().as_slice(),
        [Request::SetPasteSettings { change }] if change.notifications == Some(true)
            && change.clipboard_sync.is_none()
    ));
    s.busy.clear();
    // Clipboard sync: explained first, then turned on.
    assert!(update(&mut s, Msg::AskSyncOn, &c).requests().is_empty());
    assert_eq!(s.confirm, Some(Confirm::SyncOn));
    let e = update(&mut s, Msg::Confirm, &c);
    assert!(matches!(
        e.request_list().as_slice(),
        [Request::SetPasteSettings { change }] if change.clipboard_sync == Some(true)
    ));
    let e = update(&mut s, Msg::Pause(PAUSE_SECONDS), &c);
    assert!(matches!(
        e.request_list().as_slice(),
        [Request::PasteSyncPause { seconds: 3600 }]
    ));
    let e = update(&mut s, Msg::Pause(0), &c);
    assert!(matches!(
        e.request_list().as_slice(),
        [Request::PasteSyncPause { seconds: 0 }]
    ));
    let ch = sync_lifetime(None);
    assert_eq!(ch.sync_lifetime, Some(PasteSyncLifetime::Default));
    let ch = sync_lifetime(Some(PasteLifetime::OneDay));
    assert_eq!(
        ch.sync_lifetime,
        Some(PasteSyncLifetime::Fixed(PasteLifetime::OneDay))
    );
    let v = PasteSettingsView {
        clipboard_sync: true,
        ..Default::default()
    };
    assert!(sync_meaning(&v).contains("kept for 7 days"));
    s.settings = Some(v);
    let _ = view(&s, &c);
}

#[test]
fn the_lifetime_cap_comes_from_the_list_or_the_settings() {
    // D90 (2): "Never" is offered only without a cap; the cap is the list's, else the settings'.
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![paste("p1")]);
    assert_eq!(s.lifetime_cap(), None);
    let day = 24 * 3600;
    s.settings = Some(PasteSettingsView {
        max_lifetime_s: Some(366 * day),
        ..Default::default()
    });
    assert_eq!(s.lifetime_cap(), Some(366 * day));
    if let Some(l) = s.list.as_mut() {
        l.max_lifetime_s = Some(day);
    }
    assert_eq!(s.lifetime_cap(), Some(day));
    assert!(!PasteLifetime::offered(s.lifetime_cap()).contains(&PasteLifetime::Never));
    assert!(!PasteLifetime::offered(s.lifetime_cap()).contains(&PasteLifetime::SevenDays));
    // The composer, the row's "Keep for" and the settings render with the cap.
    s.more = Some("p1".into());
    let _ = view(&s, &c);
}

#[test]
fn row_actions_send_the_right_requests() {
    let st = status(SessionState::Unlocked);
    let c = ctx(&st);
    let mut once = paste("p2");
    once.one_time = true;
    once.state = PasteEntryState::NotOpened;
    let mut s = loaded(&st, vec![paste("p1"), once]);
    let e = update(&mut s, Msg::Copy("p1".into()), &c);
    assert_eq!(e.requests(), ["paste_copy"]);
    let after = update(
        &mut s,
        e.answer(ok(Reply::Copied {
            clear_after_seconds: 30,
        }))
        .unwrap(),
        &c,
    );
    assert!(format!("{after:?}").contains("Clears in 30 s"));
    assert_eq!(
        update(&mut s, Msg::Take("p2".into()), &c).requests(),
        ["paste_take"]
    );
    assert_eq!(
        update(&mut s, Msg::SetPinned("p1".into(), true), &c).requests(),
        ["paste_pin"]
    );
    s.busy.clear();
    assert_eq!(
        update(
            &mut s,
            Msg::SetLifetime("p1".into(), PasteLifetime::Never),
            &c
        )
        .requests(),
        ["paste_set_expiry"]
    );
    s.busy.clear();
    assert_eq!(
        update(&mut s, Msg::SaveToVault("p1".into()), &c).requests(),
        ["paste_save_to_vault"]
    );
    s.busy.clear();
    update(&mut s, Msg::AskDelete("p1".into()), &c);
    let e = update(&mut s, Msg::Confirm, &c);
    assert_eq!(e.requests(), ["paste_delete"]);
    update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
    assert!(visible(&s).iter().all(|e| e.id != "p1"));
    // Keyboard: ↓ selects, Enter copies the selected paste.
    let down = iced::keyboard::Key::Named(Named::ArrowDown);
    on_key(&mut s, &down, Modifiers::empty(), false, &c);
    let enter_key = iced::keyboard::Key::Named(Named::Enter);
    let e = on_key(&mut s, &enter_key, Modifiers::empty(), false, &c).unwrap();
    assert_eq!(e.requests(), ["paste_copy"]);
}

#[test]
fn reset_is_the_owners_and_states_render() {
    let mut st = status(SessionState::Unlocked);
    st.connection_is_owner = Some(false);
    let c = ctx(&st);
    let mut s = loaded(&st, vec![]);
    for state in [
        PasteServiceState::NeedsReset,
        PasteServiceState::RollbackDetected,
        PasteServiceState::Unavailable,
        PasteServiceState::Starting,
    ] {
        s.list.as_mut().unwrap().state = state;
        let _ = view(&s, &c);
    }
    update(&mut s, Msg::AskReset, &c);
    assert!(s.confirm.is_none(), "not the owner connection");
    st.connection_is_owner = Some(true);
    let c = ctx(&st);
    update(&mut s, Msg::AskReset, &c);
    let e = update(&mut s, Msg::Confirm, &c);
    assert_eq!(e.requests(), ["paste_reset"]);
    let mut bad = paste("p1");
    bad.state = PasteEntryState::Unreadable;
    s.list = Some(list(vec![bad]));
    let _ = view(&s, &c);
}

#[test]
fn safe_names_and_links() {
    assert_eq!(safe_name(Some("../../etc/passwd"), NOW), "passwd");
    assert_eq!(safe_name(Some("C:\\x\\..report.pdf"), NOW), "report.pdf");
    assert_eq!(safe_name(Some("a\u{7}b.txt"), NOW), "ab.txt");
    assert_eq!(
        safe_name(Some("invoice\u{202e}fdp.exe"), NOW),
        "invoicefdp.exe",
        "no bidi override hides the extension"
    );
    assert_eq!(safe_name(Some("\u{200b}.hidden"), NOW), "hidden");
    assert!(safe_name(Some("..."), NOW).starts_with("paste-20"));
    assert!(safe_name(None, NOW).starts_with("paste-"));
    assert_eq!(
        link_target(" https://example.com/x "),
        Some("https://example.com/x")
    );
    assert_eq!(
        link_target("HTTP://example.com"),
        Some("HTTP://example.com")
    );
    assert_eq!(link_target("javascript:alert(1)"), None);
    assert_eq!(link_target("file:///etc/passwd"), None);
    assert_eq!(link_target("https://a b"), None);
    assert_eq!(link_target("https://"), None);
}

#[test]
fn targets_list_other_live_devices() {
    let d = |id: &str, current: bool, revoked: bool| DeviceView {
        id: id.into(),
        name: format!("{id} name"),
        platform: "linux".into(),
        created_ms: 0,
        last_seen_ms: None,
        current,
        revoked_ms: revoked.then_some(1),
        hardware_key: None,
        key_fingerprint: None,
    };
    let v = target_choices(&[
        d("me", true, false),
        d("phone", false, false),
        d("old", false, true),
    ]);
    let t: Vec<&PasteTarget> = v.iter().map(|c| &c.target).collect();
    assert_eq!(t, [&PasteTarget::All, &PasteTarget::Device("phone".into())]);
}
