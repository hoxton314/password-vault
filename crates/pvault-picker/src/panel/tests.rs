use super::*;
use iced::keyboard::key::Named;
use pvault_native::ipc::PanelStatus;

fn ch(s: &str) -> Key {
    Key::Character(s.into())
}

fn named(n: Named) -> Key {
    Key::Named(n)
}

fn item(id: &str, title: &str, updated: i64, totp: bool) -> ItemSummary {
    ItemSummary {
        id: id.into(),
        vault: "v".into(),
        kind: "login".into(),
        title: title.into(),
        subtitle: Some("alice".into()),
        urls: vec!["https://git.example.com/user/login".into()],
        otp_kind: totp.then(|| "totp".into()),
        updated_ms: updated,
        ..ItemSummary::default()
    }
}

fn status(state: SessionState, typed: bool, waiting: Option<&str>) -> SessionStatus {
    SessionStatus {
        state,
        quick_unlock_available: state != SessionState::Unlocked,
        idle_lock_in_seconds: (state == SessionState::Unlocked).then_some(14 * 60),
        pin_confirms_owner: true,
        panel: Some(PanelStatus {
            factor_typed: typed,
            waiting_app: waiting.map(str::to_owned),
        }),
        ..SessionStatus::default()
    }
}

/// Past the input guard (as if 600 ms went by).
fn settle(p: &mut Panel) {
    p.guard_until = Instant::now() - Duration::from_millis(1);
}

/// A panel past the handshake, unlocked, with synthetic items.
fn unlocked(typed: bool) -> Panel {
    let mut p = Panel::empty();
    p.ready = true;
    p.status = status(SessionState::Unlocked, typed, None);
    p.view = View::Home;
    let _ = p.update(Message::Items(Ok(vec![
        item("1", "Forge", 50, true),
        item("2", "Grafana", 40, false),
        item("3", "Example Bank", 30, false),
        item(
            "4",
            "Łódź — zgłoszenia do repozytorium gminnego, bardzo długi tytuł",
            20,
            true,
        ),
        item("5", "Mail", 10, true),
        item("6", "NAS", 5, false),
    ])));
    settle(&mut p);
    p
}

#[test]
fn key_bindings() {
    let none = Modifiers::empty();
    let ctrl = Modifiers::CTRL;
    let home = |k: Key, m| action_for(KeyCtx::Home, &k, m);
    assert_eq!(home(named(Named::Escape), none), Some(Act::Close));
    assert_eq!(home(named(Named::ArrowUp), none), Some(Act::Up));
    assert_eq!(home(named(Named::ArrowDown), none), Some(Act::Down));
    assert_eq!(home(named(Named::ArrowRight), none), Some(Act::Peek));
    assert_eq!(
        home(named(Named::Enter), none),
        Some(Act::Copy(CopyWhat::Password))
    );
    assert_eq!(home(ch("b"), ctrl), Some(Act::Copy(CopyWhat::Username)));
    assert_eq!(home(ch("T"), ctrl), Some(Act::Copy(CopyWhat::Otp)));
    assert_eq!(home(ch("g"), ctrl), Some(Act::Generate));
    assert_eq!(home(ch("o"), ctrl), Some(Act::Open));
    // Plain letters go to the search field.
    assert_eq!(home(ch("b"), none), None);
    let peek = |k: Key, m| action_for(KeyCtx::Peek, &k, m);
    assert_eq!(peek(named(Named::ArrowLeft), none), Some(Act::Back));
    assert_eq!(
        peek(named(Named::Enter), none),
        Some(Act::Copy(CopyWhat::Password))
    );
    assert_eq!(peek(ch("o"), ctrl), Some(Act::Open));
    assert_eq!(peek(named(Named::Escape), none), Some(Act::Close));
    let generate = |k: Key, m| action_for(KeyCtx::Generate, &k, m);
    assert_eq!(generate(ch("g"), ctrl), Some(Act::Generate));
    assert_eq!(
        generate(named(Named::Enter), none),
        Some(Act::CopyGenerated)
    );
    assert_eq!(generate(named(Named::ArrowLeft), none), Some(Act::Back));
    let unlock = |k: Key, m| action_for(KeyCtx::Unlock, &k, m);
    assert_eq!(unlock(named(Named::Enter), none), Some(Act::Submit));
    assert_eq!(unlock(ch("m"), ctrl), Some(Act::ToggleMethod));
    // Typing a PIN: arrows and digits stay in the field.
    assert_eq!(unlock(named(Named::ArrowLeft), none), None);
    assert_eq!(unlock(ch("1"), none), None);
    let reauth = |k: Key, m| action_for(KeyCtx::Reauth, &k, m);
    assert_eq!(reauth(named(Named::Enter), none), Some(Act::SubmitReauth));
    assert_eq!(reauth(named(Named::Escape), none), Some(Act::CancelReauth));
    assert_eq!(reauth(ch("b"), ctrl), None);
}

#[test]
fn arguments() {
    let a = |v: &[&str]| parse_args(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
    assert_eq!(
        a(&["--output", "DP-3", "--margin-right", "72"]),
        Some(Args {
            output: Some("DP-3".into()),
            margin_right: 72
        })
    );
    assert_eq!(
        a(&[]),
        Some(Args {
            output: None,
            margin_right: 6
        })
    );
    assert_eq!(a(&["--margin-right"]), None);
    assert_eq!(a(&["--bogus"]), None);
}

#[test]
fn home_lists_codes_and_recent_and_moves() {
    let mut p = unlocked(true);
    assert_eq!(
        p.code_items()
            .iter()
            .map(|i| i.id.as_str())
            .collect::<Vec<_>>(),
        ["1", "4", "5"]
    );
    assert_eq!(p.rows().len(), ROWS);
    assert_eq!(p.selected().unwrap().id, "1");
    let _ = p.update(Message::Act(Act::Up));
    assert_eq!(p.selected().unwrap().id, "5", "wraps to the last row");
    let _ = p.update(Message::Act(Act::Down));
    let _ = p.update(Message::Act(Act::Down));
    assert_eq!(p.selected().unwrap().id, "2");
    // Search filters by name, user and host (the picker's matching) and hides the codes.
    settle(&mut p);
    let _ = p.update(Message::Query("bank".into()));
    assert_eq!(p.rows().len(), 1);
    assert!(p.code_items().is_empty());
    let _ = p.update(Message::Query("git.example".into()));
    assert_eq!(p.rows().len(), ROWS);
    // → opens the peek of the selected row; ← goes back.
    let _ = p.update(Message::Query(String::new()));
    let _ = p.update(Message::Act(Act::Peek));
    assert_eq!(p.view, View::Peek("1".into()));
    assert_eq!(p.key_ctx(), KeyCtx::Peek);
    let _ = p.update(Message::Act(Act::Back));
    assert_eq!(p.view, View::Home);
    // Ctrl+G opens the generator.
    let _ = p.update(Message::Act(Act::Generate));
    assert_eq!(p.view, View::Generate);
}

#[test]
fn copies_show_the_countdown_and_never_hold_a_value() {
    let mut p = unlocked(true);
    let _ = p.update(Message::Copied("1".into(), CopyWhat::Password, Ok(30)));
    let clip = p.clip.as_ref().unwrap();
    assert_eq!(clip.label, "Password copied");
    assert!(clip.left() >= 29);
    assert!(clip.own.is_none(), "the daemon copied it");
    let _ = p.update(Message::Copied(
        "1".into(),
        CopyWhat::Username,
        Err("refused".into()),
    ));
    assert_eq!(p.note.as_ref().unwrap().1, "refused");
    // A copy of a code the item doesn't have is refused here.
    p.note = None;
    let _ = p.update(Message::CopyItem("2".into(), CopyWhat::Otp));
    assert!(p.note.is_some());
}

#[test]
fn own_prompts_touch_reauth_and_elsewhere() {
    let mut p = unlocked(false);
    // The user started a copy (an unsolicited re-auth is cancelled, see below).
    p.busy = true;
    let prompt = |id, kind| Prompt {
        prompt_id: id,
        kind,
        timeout_seconds: 60,
        audience: Default::default(),
        requester_pid: None,
        fallback_reason: None,
        key_missing: false,
        fingerprint: None,
    };
    let _ = p.update(Message::Daemon(Some(Event::Prompt(prompt(
        7,
        PromptKind::ApproveRelease {
            what: "the password".into(),
            item_title: "Forge".into(),
            requester: "a tray panel".into(),
        },
    )))));
    assert!(matches!(p.prompt, Some(OwnPrompt::Touch(7))));
    // The touch's prompt window may take the focus: the panel stays.
    p.opened = Instant::now() - Duration::from_secs(5);
    let _ = p.update(Message::Unfocused);
    assert!(p.prompt.is_some());
    assert!(p.focus_lost.is_none(), "no close pending");
    let _ = p.update(Message::Daemon(Some(Event::PromptClosed { prompt_id: 7 })));
    assert!(p.prompt.is_none());
    let _ = p.update(Message::Daemon(Some(Event::Prompt(prompt(
        8,
        PromptKind::Reauthenticate {
            item_title: "Example Bank".into(),
        },
    )))));
    assert_eq!(p.key_ctx(), KeyCtx::Reauth);
    let _ = p.update(Message::ReauthInput("synthetic mp".into()));
    let _ = p.update(Message::Act(Act::SubmitReauth));
    assert!(p.prompt.is_none());
    assert!(p.reauth.is_empty(), "the typed password is wiped once sent");
    let _ = p.update(Message::Daemon(Some(Event::Prompt(prompt(
        9,
        PromptKind::SecurityKeyPin {
            attempts_left: Some(8),
            purpose: None,
        },
    )))));
    assert!(matches!(p.prompt, Some(OwnPrompt::Elsewhere(9))));
    // A re-auth nobody asked for here (no copy running) is cancelled, never focused.
    p.prompt = None;
    p.busy = false;
    let _ = p.update(Message::Daemon(Some(Event::Prompt(prompt(
        10,
        PromptKind::Reauthenticate {
            item_title: "Example Bank".into(),
        },
    )))));
    assert!(p.prompt.is_none());
    assert_eq!(p.key_ctx(), KeyCtx::Home);
}

/// Focus loss (a click elsewhere, or the pointer crossing a window under follow-mouse) closes the
/// panel only once the pointer has been outside it for RETURN_GRACE, never in the OPEN_GRACE.
#[test]
fn focus_loss_closes_only_after_the_graces() {
    let mut p = unlocked(true);
    let now = Instant::now();
    p.opened = now - Duration::from_secs(5);
    // The pointer comes off the bar onto the panel.
    let _ = p.update(Message::Pointer(true));
    // It leaves onto a window: the keyboard goes first, then the pointer.
    let _ = p.update(Message::Unfocused);
    assert!(p.focus_lost.is_some(), "close pending");
    assert!(
        !p.should_close_unfocused(now + Duration::from_secs(60)),
        "pointer still inside"
    );
    let _ = p.update(Message::Pointer(false));
    let out = p.pointer_out.expect("pointer outside");
    assert!(!p.should_close_unfocused(out + RETURN_GRACE - Duration::from_millis(1)));
    assert!(p.should_close_unfocused(out + RETURN_GRACE));
    // Back on the panel within the grace: Hyprland hands the keyboard back without a Focused
    // event (layershellev), so the pointer cancels it.
    let _ = p.update(Message::Pointer(true));
    assert!(p.focus_lost.is_none() && p.pointer_out.is_none());
    assert!(!p.should_close_unfocused(now + Duration::from_secs(60)));
    // A Focused event cancels it too.
    let _ = p.update(Message::Pointer(false));
    let _ = p.update(Message::Unfocused);
    let _ = p.update(Message::Focused);
    assert!(p.focus_lost.is_none());
    // Right after opening: the clock starts only when OPEN_GRACE ends.
    p.opened = now;
    p.focus_lost = Some(now);
    p.pointer_out = Some(now);
    assert!(!p.should_close_unfocused(now + RETURN_GRACE));
    assert!(!p.should_close_unfocused(now + OPEN_GRACE));
    assert!(p.should_close_unfocused(now + OPEN_GRACE + RETURN_GRACE));
    // Its own key touch may take the focus: no close pending.
    p.focus_lost = None;
    p.busy = true;
    let _ = p.update(Message::Unfocused);
    assert!(p.focus_lost.is_none());
    // And a check while it's up drops a pending one.
    p.focus_lost = Some(now - Duration::from_secs(5));
    let _ = p.update(Message::FocusCheck);
    assert!(p.focus_lost.is_none());
}

/// L1: right after the panel maps or changes view, typing and Enter are dropped; Esc isn't.
#[test]
fn input_guard_after_map_and_view_change() {
    let mut p = unlocked(true);
    p.guard_until = Instant::now() + INPUT_GUARD;
    let _ = p.update(Message::Query("forge".into()));
    assert_eq!(p.search.query(), "", "typing dropped");
    let _ = p.update(Message::Key(Key::Named(Named::Enter), Modifiers::empty()));
    assert!(!p.busy && p.note.is_none(), "Enter copied nothing");
    let _ = p.update(Message::Key(
        Key::Named(Named::ArrowRight),
        Modifiers::empty(),
    ));
    assert_eq!(p.view, View::Home);
    settle(&mut p);
    let _ = p.update(Message::Query("forge".into()));
    assert_eq!(p.search.query(), "forge");
    // A view change arms it again.
    let _ = p.update(Message::Act(Act::Peek));
    assert!(p.guarded());
    let _ = p.update(Message::Key(
        Key::Named(Named::ArrowLeft),
        Modifiers::empty(),
    ));
    assert!(matches!(p.view, View::Peek(_)));
    // The locked view's field and its Enter too.
    let mut l = Panel::empty();
    l.ready = true;
    l.status = status(SessionState::Locked, false, None);
    l.view = View::Locked;
    let _ = l.update(Message::UnlockInput("1234".into()));
    assert!(l.unlock.is_empty());
    let _ = l.update(Message::Typed(Act::Submit));
    assert!(!l.unlocking);
}

#[test]
fn locked_unlock_home_and_lock_again() {
    let mut p = Panel::empty();
    p.ready = true;
    p.status = status(SessionState::Locked, false, None);
    p.view = View::Locked;
    assert_eq!(p.key_ctx(), KeyCtx::Unlock);
    assert!(p.pin_allowed());
    // Ctrl+M switches to the master password and back.
    let _ = p.update(Message::Act(Act::ToggleMethod));
    assert!(p.use_mp);
    let _ = p.update(Message::Act(Act::ToggleMethod));
    assert!(!p.use_mp);
    let _ = p.update(Message::Unlocked(Err((
        ErrorCode::WrongCredentials,
        "wrong".into(),
    ))));
    assert_eq!(p.unlock_error.as_deref(), Some("Wrong PIN."));
    assert_eq!(p.view, View::Locked);
    let _ = p.update(Message::Unlocked(Ok(status(
        SessionState::Unlocked,
        true,
        None,
    ))));
    assert_eq!(p.view, View::Home);
    assert!(p.typed());
    let _ = p.update(Message::Items(Ok(vec![item("1", "Forge", 1, true)])));
    assert_eq!(p.items.len(), 1);
    // A lock hides the names again.
    let _ = p.update(Message::Daemon(Some(Event::Locked {
        reason: LockReason::ScreenLocked,
    })));
    assert_eq!(p.view, View::Locked);
    assert!(p.items.is_empty());
    assert!(p.codes.is_empty());
    assert_eq!(reason_text(p.status.lock_reason), "on screen lock");
}

#[test]
fn server_unreachable_disables_the_field_until_try_again() {
    let mut p = Panel::empty();
    settle(&mut p);
    p.ready = true;
    p.status = status(SessionState::Locked, false, None);
    p.status.server_reachable = Some(false);
    p.view = View::Locked;
    assert!(p.unreachable());
    let _ = p.update(Message::UnlockInput("1234".into()));
    let _ = p.update(Message::Act(Act::Submit));
    assert!(!p.unlocking, "no attempt while unreachable");
    let _ = p.update(Message::TryAgain);
    assert!(!p.unreachable());
}

#[test]
fn owner_less_panel_offers_the_confirm() {
    let mut p = unlocked(false);
    assert!(!p.typed());
    let _ = p.update(Message::ConfirmView);
    assert_eq!(p.view, View::Confirm);
    assert_eq!(p.key_ctx(), KeyCtx::Unlock);
    let _ = p.update(Message::Unlocked(Ok(status(
        SessionState::Unlocked,
        true,
        None,
    ))));
    assert_eq!(p.view, View::Home);
    assert!(p.typed());
}

#[test]
fn generator_bits_follow_the_options() {
    let mut g = Gen::default();
    assert!(g.bits() > 140.0, "{}", g.bits());
    g.digits = false;
    g.symbols = false;
    g.length = 12;
    assert!((g.bits() - 12.0 * 52f64.log2()).abs() < 1e-9);
    g.mode = GenMode::Passphrase;
    assert!(g.options().passphrase);
    assert_eq!(g.options().length, Some(MP_DICEWARE_WORDS as u32));
}

#[test]
fn subtitles_and_reasons() {
    let i = item("1", "Forge", 1, false);
    assert_eq!(view::row_subtitle(&i), "alice · git.example.com");
    let mut j = i.clone();
    j.subtitle = None;
    j.urls = vec!["https://user@host.example:8443/x".into()];
    assert_eq!(view::row_subtitle(&j), "host.example:8443");
    assert_eq!(reason_text(None), "since the restart");
}

/// Every view and state renders (in the panel's one size).
#[test]
fn every_state_renders() {
    // In every theme (Kreatura wraps inputs, buttons and bars in its own widgets).
    for th in pvault_ui::color::Theme::ALL {
        pvault_ui::color::with_theme(th, every_state_renders_in);
    }
}

fn every_state_renders_in() {
    let mut p = Panel::empty();
    let _ = p.view();
    p.failed = Some("no socket".into());
    let _ = p.view();
    p.failed = None;
    p.ready = true;
    p.status = status(SessionState::Locked, false, None);
    for (state, reach, mp, err) in [
        (SessionState::Locked, Some(true), false, None),
        (
            SessionState::LockedPendingMp,
            None,
            true,
            Some("Wrong master password."),
        ),
        (SessionState::Locked, Some(false), false, None),
    ] {
        p.status.state = state;
        p.status.server_reachable = reach;
        p.view = View::Locked;
        p.use_mp = mp;
        p.unlock_error = err.map(str::to_owned);
        let _ = p.view();
    }
    for typed in [true, false] {
        let mut p = unlocked(typed);
        p.status.panel.as_mut().unwrap().waiting_app = Some("example-browser".into());
        p.codes.insert(
            "1".into(),
            Code {
                code: Zeroizing::new("482913".into()),
                period: 30,
                expires: Instant::now() + Duration::from_secs(3),
            },
        );
        let _ = p.view();
        p.clip = Some(Clip {
            label: "Username copied".into(),
            from: Some(("1".into(), CopyWhat::Username)),
            total: 30,
            until: Instant::now() + Duration::from_secs(27),
            own: None,
        });
        p.note = Some((pvault_ui::Tone::Danger, "x".repeat(200)));
        p.prompt = Some(OwnPrompt::Touch(1));
        let _ = p.view();
        p.prompt = Some(OwnPrompt::Reauth {
            id: 2,
            title: "Example Bank".into(),
        });
        let _ = p.view();
        p.prompt = Some(OwnPrompt::Elsewhere(3));
        let _ = p.view();
        let _ = p.update(Message::Query("nothing like it".into()));
        let _ = p.view();
        let _ = p.update(Message::Query(String::new()));
        // The Pastes tab in each of the service's states, and with no daemon support.
        p.view = View::Pastes;
        p.tab = Tab::Pastes;
        for st in [
            None,
            Some(pvault_native::ipc::PasteServiceState::Starting),
            Some(pvault_native::ipc::PasteServiceState::Unavailable),
            Some(pvault_native::ipc::PasteServiceState::NeedsReset),
            Some(pvault_native::ipc::PasteServiceState::RollbackDetected),
            Some(pvault_native::ipc::PasteServiceState::Ready),
        ] {
            p.paste_state = st;
            let _ = p.view();
        }
        p.pastes = (0..5).map(|i| paste(&format!("p{i}"), i == 1)).collect();
        let _ = p.view();
        p.paste_failed = true;
        p.paste_state = None;
        let _ = p.view();
        p.view = View::Home;
        p.tab = Tab::Logins;
        for id in ["1", "2", "4", "gone"] {
            p.view = View::Peek(id.into());
            let _ = p.view();
        }
        p.items[0].needs_rotation = true;
        p.items[0].sensitive = true;
        p.view = View::Peek("1".into());
        let _ = p.view();
        p.view = View::Generate;
        let _ = p.view();
        p.pwgen.value = Some(Zeroizing::new("kQ7v-mPx2WtLr#zN8hYc.bF4s".into()));
        let _ = p.view();
        p.pwgen.mode = GenMode::Passphrase;
        p.pwgen.busy = true;
        let _ = p.view();
        p.view = View::Confirm;
        let _ = p.view();
    }
}

/// Quick unlock on, no PIN since the reboot: the master-password unlock carries the PIN (optional,
/// at least 4 characters), and "Set PIN" after an unlock sends the PIN only.
#[test]
fn quick_unlock_pin_with_the_master_password_and_set_pin() {
    let mut p = Panel::empty();
    settle(&mut p);
    p.ready = true;
    p.status = status(SessionState::LockedPendingMp, false, None);
    p.status.quick_unlock_pin_wanted = true;
    p.view = View::Locked;
    p.use_mp = true;
    assert!(p.offers_quick_pin());
    p.unlock = Zeroizing::new("synthetic mp".into());
    p.quick_pin = Zeroizing::new("12".into());
    assert!(p.unlock_request().is_none());
    assert!(p.unlock_error.as_deref().unwrap().contains("at least 4"));
    p.quick_pin = Zeroizing::new("2468".into());
    match p.unlock_request() {
        Some(Request::UnlockWithPasswordAndPin {
            master_password,
            quick_unlock_pin,
        }) => {
            assert_eq!(master_password.expose(), b"synthetic mp");
            assert_eq!(quick_unlock_pin.expose(), b"2468");
        }
        other => panic!("{other:?}"),
    }
    assert!(p.unlock.is_empty() && p.quick_pin.is_empty(), "wiped");
    // Skipped: the master password alone.
    p.unlock = Zeroizing::new("synthetic mp".into());
    assert!(matches!(
        p.unlock_request(),
        Some(Request::UnlockWithPassword { .. })
    ));
    // Unlocked, the PIN still wanted: the strip leads to Set PIN, which sends the PIN only.
    let mut p = unlocked(true);
    p.status.quick_unlock_pin_wanted = true;
    p.status.master_password_typed = Some(true);
    let _ = p.update(Message::SetPinView);
    assert_eq!(p.view, View::SetPin);
    assert!(!p.offers_quick_pin());
    p.quick_pin = Zeroizing::new("1357".into());
    match p.unlock_request() {
        Some(Request::SetQuickUnlockPin { pin }) => assert_eq!(pin.expose(), b"1357"),
        other => panic!("{other:?}"),
    }
    let _ = p.update(Message::Act(Act::Back));
    assert_eq!(p.view, View::Home);
}

/// The only panel test that sets the process-wide theme. Unlocking from the panel with Signal
/// cached: the welcome carries it, the `StateChanged` events that follow don't (unlocking,
/// unlocked); no frame is graphite (owner report 2026-11-19). A real value still switches.
#[test]
fn a_status_without_a_theme_keeps_signal() {
    use pvault_core::theme::Theme;
    use pvault_ui::color::current_theme;
    let mut p = Panel::empty();
    p.ready = true;
    let mut welcome = status(SessionState::Locked, false, None);
    welcome.theme = Some("signal".into());
    let _ = p.set_status(welcome);
    assert_eq!(current_theme(), Theme::Signal);
    for state in [SessionState::Unlocking, SessionState::Unlocked] {
        let _ = p.set_status(status(state, true, None));
        assert_eq!(current_theme(), Theme::Signal, "{state:?}");
    }
    let mut back = status(SessionState::Unlocked, true, None);
    back.theme = Some("graphite".into());
    let _ = p.set_status(back);
    assert_eq!(current_theme(), Theme::Graphite);
}

// --- D72: the Pastes tab ------------------------------------------------------------------------

fn paste(id: &str, secret: bool) -> pvault_native::ipc::PasteSummary {
    use pvault_native::ipc::{PasteEntryState, PasteKind, PasteSummary};
    PasteSummary {
        id: id.into(),
        sender_device_id: "d".into(),
        sender_name: Some("Phone".into()),
        created_at: Some(pastes::now_ms() - 120_000),
        state: PasteEntryState::Opened,
        secret: Some(secret),
        kind: Some(PasteKind::Text),
        // The daemon never sends a Secret paste's preview; a planted one must not show either.
        preview: Some(format!("synthetic preview {id}")),
        ..PasteSummary::default()
    }
}

fn with_pastes(entries: Vec<pvault_native::ipc::PasteSummary>) -> Panel {
    let mut p = unlocked(true);
    let _ = p.update(Message::Pastes(Ok(pastes::PasteListMsg(
        entries,
        pvault_native::ipc::PasteServiceState::Ready,
        None,
    ))));
    p
}

/// D90 (2): under the server's cap a "∞" pick goes back to the default and isn't offered.
#[test]
fn a_lifetime_cap_drops_a_never_pick() {
    use pvault_native::ipc::PasteLifetime;
    let mut p = with_pastes(vec![]);
    let _ = p.update(Message::SendLifetime(Some(PasteLifetime::Never)));
    assert_eq!(p.send_lifetime, Some(PasteLifetime::Never));
    let _ = p.update(Message::Pastes(Ok(pastes::PasteListMsg(
        vec![],
        pvault_native::ipc::PasteServiceState::Ready,
        Some(366 * 24 * 3600),
    ))));
    assert_eq!(p.send_lifetime, None);
    assert_eq!(p.paste_cap, Some(366 * 24 * 3600));
    let _ = p.view();
}

/// TM-R54 as amended for D72: the panel's paste requests are the list, Copy, Take and Send of the
/// clipboard, nothing that returns a paste's text or pixels, and no other Send.
#[test]
fn panel_paste_requests_stay_on_the_allow_list() {
    use pvault_native::ipc::{PasteLifetime, PasteSendContent, SecretField};
    let id = || "p".to_owned();
    assert!(panel_may_send(&Request::PasteList));
    assert!(panel_may_send(&Request::PasteCopy { paste_id: id() }));
    assert!(panel_may_send(&Request::PasteTake { paste_id: id() }));
    assert!(panel_may_send(&send_clipboard_request(None)));
    assert!(panel_may_send(&send_clipboard_request(Some(
        PasteLifetime::OneHour
    ))));
    let Request::PasteSend { mut draft } = send_clipboard_request(None) else {
        panic!()
    };
    draft.content = PasteSendContent::Text(SecretField::from_str_copy("synthetic"));
    assert!(!panel_may_send(&Request::PasteSend { draft }));
    for r in [
        Request::PasteGet {
            paste_id: id(),
            reveal: false,
        },
        Request::PastePreview {
            paste_id: id(),
            reveal: false,
        },
        Request::PasteType {
            fill_id: 1,
            paste_id: id(),
        },
        Request::PasteSaveFile {
            paste_id: id(),
            path: "/tmp/x".into(),
        },
        Request::PasteDelete { paste_id: id() },
        Request::GetPasteSettings,
        Request::PasteReset,
    ] {
        assert!(!panel_may_send(&r), "{}", r.name());
    }

    // What the panel actually built over a session: lists, copies, a send.
    let mut p = with_pastes(vec![paste("p1", false), paste("p2", true)]);
    let _ = p.update(Message::PasteCopy("p2".into()));
    assert!(
        p.busy,
        "waits like an item copy (the touch gate's prompt is its own)"
    );
    let _ = p.update(Message::PasteCopied("p2".into(), Ok(30)));
    assert!(!p.busy);
    assert_eq!(
        p.clip.as_ref().map(|c| c.label.as_str()),
        Some("Paste copied")
    );
    let _ = p.update(Message::SendLifetime(Some(PasteLifetime::OneHour)));
    let _ = p.update(Message::SendClipboard);
    let _ = p.update(Message::PasteSent(Ok(())));
    let _ = p.update(Message::Daemon(Some(Event::PastesChanged { seq: 9 })));
    assert_eq!(p.paste_seq, Some(9));
    assert_eq!(p.paste_sent, ["paste_copy", "paste_send", "paste_list"]);
    let _ = p.update(Message::Daemon(Some(Event::PastesChanged { seq: 9 })));
    assert_eq!(p.paste_sent.len(), 3, "the same counter doesn't list again");
    // An unlock (status) lists as well.
    let mut q = Panel::empty();
    q.ready = true;
    let _ = q.update(Message::Status(Ok(status(
        SessionState::Unlocked,
        true,
        None,
    ))));
    assert_eq!(q.paste_sent, ["paste_list"]);
}

#[test]
fn pastes_section_masks_secret_and_shows_the_newest_five() {
    use pvault_native::ipc::{PasteEntryState, PasteKind};
    let mut entries: Vec<_> = (0..7).map(|i| paste(&format!("p{i}"), false)).collect();
    entries[1].secret = Some(true);
    entries[2].one_time = true;
    entries[2].state = PasteEntryState::NotOpened;
    entries[2].kind = None;
    entries[3].kind = Some(PasteKind::File);
    entries[3].file_name = Some("synthetic.pdf".into());
    let mut p = with_pastes(entries);
    let _ = p.update(Message::Key(ch("2"), Modifiers::CTRL));
    assert_eq!(p.view, View::Pastes);
    assert!(p.shows_pastes());
    assert_eq!(p.paste_rows().len(), PASTE_ROWS);
    let rows = p.paste_rows();
    assert_eq!(pastes::row_label(&rows[0]), "synthetic preview p0");
    assert_eq!(pastes::row_label(&rows[1]), "Secret paste");
    assert_eq!(pastes::row_label(&rows[2]), "One-time paste from Phone");
    assert_eq!(pastes::row_label(&rows[3]), "synthetic.pdf");
    assert!(pastes::copyable(&rows[2]), "Copy takes a one-time paste");
    assert!(!pastes::copyable(&rows[3]), "files are saved in the app");
    assert!(pastes::row_meta(&rows[0], pastes::now_ms()).starts_with("Phone · 2 min ago"));
    let _ = p.view();
    // A lock drops the summaries and goes back to Logins for the next unlock.
    let _ = p.update(Message::Daemon(Some(Event::Locked {
        reason: LockReason::User,
    })));
    assert!(p.pastes.is_empty());
    assert!(!p.shows_pastes());
    assert_eq!((p.view.clone(), p.tab), (View::Locked, Tab::Logins));
}

#[test]
fn tab_keys() {
    let none = Modifiers::empty();
    let ctrl = Modifiers::CTRL;
    for ctx in [KeyCtx::Home, KeyCtx::Pastes] {
        let k = |k: Key, m| action_for(ctx, &k, m);
        assert_eq!(k(ch("1"), ctrl), Some(Act::ShowTab(Tab::Logins)));
        assert_eq!(k(ch("2"), ctrl), Some(Act::ShowTab(Tab::Pastes)));
        assert_eq!(k(named(Named::Tab), ctrl), Some(Act::SwitchTab));
        assert_eq!(
            k(named(Named::Tab), ctrl | Modifiers::SHIFT),
            Some(Act::SwitchTab)
        );
        assert_eq!(k(ch("2"), none), None, "a plain 2 is typed into search");
        assert_eq!(k(named(Named::Escape), none), Some(Act::Close));
        assert_eq!(k(ch("g"), ctrl), Some(Act::Generate));
        assert_eq!(k(ch("o"), ctrl), Some(Act::Open));
    }
    let pastes = |k: Key, m| action_for(KeyCtx::Pastes, &k, m);
    assert_eq!(pastes(named(Named::Enter), none), Some(Act::CopyPaste));
    assert_eq!(pastes(named(Named::ArrowDown), none), Some(Act::Down));
    assert_eq!(pastes(named(Named::ArrowUp), none), Some(Act::Up));
    // No item copies from the Pastes tab.
    assert_eq!(pastes(ch("b"), ctrl), None);
    assert_eq!(pastes(ch("t"), ctrl), None);
    assert_eq!(pastes(named(Named::ArrowRight), none), None);
    // Not outside the tabs (Peek, Generate, the unlock fields).
    for ctx in [
        KeyCtx::Peek,
        KeyCtx::Generate,
        KeyCtx::Unlock,
        KeyCtx::Reauth,
    ] {
        assert_eq!(action_for(ctx, &ch("2"), ctrl), None);
    }
}

/// Switching tabs is a view change: keys wait the 600 ms guard again (TM-R54), Esc still closes.
/// Enter on Pastes copies the selected paste through the daemon; Back from the generator returns
/// to the tab it was opened from.
#[test]
fn tabs_switch_guard_and_copy_on_the_pastes_tab() {
    let mut p = with_pastes(vec![paste("p1", false), paste("p2", true)]);
    let _ = p.update(Message::Key(named(Named::Tab), Modifiers::CTRL));
    assert_eq!((p.view.clone(), p.tab), (View::Pastes, Tab::Pastes));
    assert!(p.guarded(), "a tab change re-arms the input guard");
    // Guarded: Enter does nothing, nor does another switch.
    let _ = p.update(Message::Key(named(Named::Enter), Modifiers::empty()));
    let _ = p.update(Message::Key(ch("1"), Modifiers::CTRL));
    assert_eq!(p.view, View::Pastes);
    assert!(p.paste_sent.is_empty());
    settle(&mut p);
    let _ = p.update(Message::Key(named(Named::ArrowDown), Modifiers::empty()));
    assert_eq!(p.paste_sel, 1);
    let _ = p.update(Message::Key(named(Named::ArrowDown), Modifiers::empty()));
    assert_eq!(p.paste_sel, 0, "wraps");
    let _ = p.update(Message::PasteSelect(9));
    assert_eq!(p.paste_sel, 1, "clamped to the rows");
    let _ = p.update(Message::Key(named(Named::Enter), Modifiers::empty()));
    assert_eq!(p.paste_sent, ["paste_copy"]);
    assert!(p.busy);
    let _ = p.update(Message::PasteCopied("p2".into(), Ok(30)));
    // A shorter list keeps the selection on a row.
    let _ = p.update(Message::Pastes(Ok(pastes::PasteListMsg(
        vec![paste("p1", false)],
        pvault_native::ipc::PasteServiceState::Ready,
        None,
    ))));
    assert_eq!(p.paste_sel, 0);
    // The generator from Pastes, and back.
    let _ = p.update(Message::Key(ch("g"), Modifiers::CTRL));
    assert_eq!(p.view, View::Generate);
    settle(&mut p);
    let _ = p.update(Message::Key(named(Named::ArrowLeft), Modifiers::empty()));
    assert_eq!(p.view, View::Pastes);
    settle(&mut p);
    let _ = p.update(Message::Key(ch("1"), Modifiers::CTRL));
    assert_eq!((p.view.clone(), p.tab), (View::Home, Tab::Logins));
    // Esc closes even while guarded.
    assert_eq!(
        action_for(p.key_ctx(), &named(Named::Escape), Modifiers::empty()),
        Some(Act::Close)
    );
    // The same tab again is no view change (no new guard).
    settle(&mut p);
    let _ = p.update(Message::Act(Act::ShowTab(Tab::Logins)));
    assert!(!p.guarded());
}

#[test]
fn paste_rows_say_when_they_expire() {
    let now = pastes::now_ms();
    assert_eq!(pastes::expiry_left(None, now), None);
    assert_eq!(
        pastes::expiry_left(Some(now - 1), now).as_deref(),
        Some("expired")
    );
    assert_eq!(
        pastes::expiry_left(Some(now + 9 * 60_000), now).as_deref(),
        Some("9 min left")
    );
    assert_eq!(
        pastes::expiry_left(Some(now + 3 * 3_600_000), now).as_deref(),
        Some("3 h left")
    );
    assert_eq!(
        pastes::expiry_left(Some(now + 6 * 86_400_000), now).as_deref(),
        Some("6 d left")
    );
    let mut e = paste("p", false);
    e.pinned = true;
    e.expires_at = Some(now + 3_600_000);
    assert_eq!(
        pastes::row_meta(&e, now),
        "Pinned · Phone · 2 min ago · 1 h left"
    );
}
