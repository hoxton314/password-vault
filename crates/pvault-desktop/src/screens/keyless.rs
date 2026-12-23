//! Install policy and keyless mode (IP-4; install-policy.md, crypto §26, api.md §19): the pieces
//! several screens share, and the unlocked shell's banners.
//!
//! - [`keyless_build`]: whether this build allows keyless mode (`PVAULT_POLICY_ALLOW_KEYLESS`). When
//!   it doesn't (the Strict build), no keyless flow is shown or reachable anywhere: sign-up,
//!   enrolment, recovery, "Make account keyless" and the PIN all check it.
//! - The typed approval code (crypto §26.4): [`normalise_code`] (what is sent) and [`group_code`]
//!   (what the field shows, `ABCD-EFGH`).
//! - Delayed actions (crypto §26.3): their names, the "takes effect at …" sentence and the toast a
//!   request shows when the daemon answered [`Reply::ActionStarted`](pvault_native::ipc::Reply)
//!   instead of applying at once.
//! - [`banners`]: one banner per open delayed action (Cancel when this device may, Finish for a
//!   claim kind this device started), the mode notice, "add a security key", the one-time anchor
//!   notice (install-policy §4) and "N sign-ins waiting for approval".

use iced::Element;
use iced::widget::row;
use pvault_native::ipc::{AccountModeView, AccountSecurityView, ActionView, ModeNoticeView};
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Tone, space};

use super::parts;
use crate::widgets::{Toast, fmt_duration, fmt_time};

/// The fixed warning on every approval (crypto §26.4), word for word.
pub const APPROVAL_WARNING: &str = "Only approve a device you are holding right now. Nobody from \
Password Vault will ever ask you for this code.";

/// The one-time notice when this app's compiled anchors differ from the server's installation
/// (install-policy §4), word for word.
pub const ANCHOR_NOTICE: &str = "This app was built with a different policy than the server's \
installation; rebuild it to pick up the server's choices.";

/// What the new device shows next to its code (crypto §26.4).
pub const TYPE_CODE_HERE: &str = "Type this code on a device that is already signed in";

/// Next to the code on the new device (IP-9 review L5, crypto §26.4), word for word.
pub const NOBODY_ASKS: &str = "Nobody from Password Vault will ever ask you for this code.";

/// The shortest PIN (one PIN for quick unlock and approvals on Linux, crypto §26.5.1): 4 characters, and the platform's own floor (Windows: 6, OC-2).
pub const MIN_APPROVAL_PIN: usize = if super::settings::MIN_PIN > 4 {
    super::settings::MIN_PIN
} else {
    4
};

/// The length of an approval code (8 Crockford base32 characters, crypto §26.4).
pub const CODE_LEN: usize = 8;

/// Whether this build allows keyless mode (install-policy §3.1 option 1a). `false` in the Strict
/// build: then nothing keyless is offered.
pub fn keyless_build() -> bool {
    pvault_core::policy::COMPILED.allow_keyless
}

/// The typed approval code as sent: spaces and dashes dropped, upper case, Crockford's aliases
/// read as the digits they stand for (`O` → `0`, `I`/`L` → `1`). `None` unless that leaves exactly
/// eight Crockford base32 characters.
pub fn normalise_code(typed: &str) -> Option<String> {
    let mut out = String::with_capacity(CODE_LEN);
    for c in typed.chars() {
        let c = match c.to_ascii_uppercase() {
            ' ' | '-' | '\t' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            // Not in Crockford's alphabet.
            'U' => return None,
            c if c.is_ascii_alphanumeric() => c,
            _ => return None,
        };
        out.push(c);
    }
    (out.len() == CODE_LEN).then_some(out)
}

/// What the code field shows while typing: letters and digits only, upper case, at most eight,
/// grouped `ABCD-EFGH`. Other characters (spaces, dashes) are dropped.
pub fn group_code(typed: &str) -> String {
    let chars: Vec<char> = typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .take(CODE_LEN)
        .collect();
    let mut out = String::with_capacity(CODE_LEN + 1);
    for (i, c) in chars.into_iter().enumerate() {
        if i == 4 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// A delayed action's kind in words (crypto §26.3's table).
pub fn kind_label(kind: &str) -> String {
    match kind {
        "mp_change" => "Master password change".into(),
        "kit_regen" => "New recovery kit".into(),
        "rotate_keys" => "Key rotation".into(),
        "restore" => "Restore".into(),
        "reanchor" => "Vault re-anchor".into(),
        "revoke" => "Device removal".into(),
        "key_add" => "Security key added".into(),
        "device_key" => "Device key change".into(),
        "approval_key" => "Approval key".into(),
        "delay_lower" => "Shorter delay".into(),
        "policy" => "Account policy loosened".into(),
        other => other.replace('_', " "),
    }
}

/// Whether the action is still open (the banners show these).
pub fn is_open(a: &ActionView) -> bool {
    matches!(a.state.as_str(), "pending" | "ready")
}

/// "Takes effect at 2026-11-26 14:00 UTC unless cancelled."
pub fn takes_effect(a: &ActionView) -> String {
    format!(
        "Takes effect at {} unless cancelled.",
        fmt_time(a.not_before_ms)
    )
}

/// The toast after a request started a delayed action instead of applying at once.
pub fn started_toast(a: &ActionView) -> Toast {
    Toast {
        tone: Tone::Attention,
        text: format!(
            "{} requested. {} Your devices were alerted.",
            kind_label(&a.kind),
            takes_effect(a)
        ),
    }
}

/// What to do after "Finish" on a claim kind: the operation again, which the daemon then sends with
/// the action (crypto §26.3, "Claim kinds").
pub fn redo_text(kind: &str) -> String {
    let what = match kind {
        "mp_change" => {
            "the master password change (Settings → Security → Full compromise response)"
        }
        "rotate_keys" => "the key rotation (Settings → Security)",
        "kit_regen" => "the recovery kit regeneration",
        "restore" => "the restore",
        "reanchor" => "the vault re-anchor",
        "policy" => "the account policy change (Settings → Security)",
        _ => "the change",
    };
    format!("Ready. Now do {what} again: that finishes it.")
}

/// Time left until `until_ms`, for a countdown (`2 d 3 h`, `4 min 05 s`); `None` once it passed.
pub fn left(until_ms: i64, now_ms: i64) -> Option<String> {
    (until_ms > now_ms).then(|| fmt_duration(((until_ms - now_ms) as u64).div_ceil(1000)))
}

/// What the banners can ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BannerMsg {
    /// Cancel this delayed action (the daemon asks for the PIN or the master password).
    Cancel(String),
    /// Finish this claim kind (`ClaimAction`), then redo the operation.
    Finish(String),
    /// Close the anchor notice (once per window).
    DismissAnchor,
    /// Close the notice about this ended action (D89: cancelled because a key was added, expired
    /// because this device was being removed); once per window.
    DismissEnded(String),
    /// Open the approvals screen.
    OpenApprovals,
    /// Open the security keys screen.
    OpenKeys,
    /// D88: confirm the account's keys into the signed key list (one touch each).
    ConfirmKeys,
}

/// Whether the security keys banner applies ("add a security key").
pub fn wants_a_key(v: &AccountSecurityView) -> bool {
    v.below_key_count || v.keys_below_authenticator_policy
}

/// The open (not yet ended) actions, in the order they take effect.
pub fn open_actions(v: &AccountSecurityView) -> Vec<&ActionView> {
    let mut a: Vec<&ActionView> = v.open_actions.iter().filter(|a| is_open(a)).collect();
    a.sort_by_key(|a| a.not_before_ms);
    a
}

/// The waiting approvals.
pub fn waiting_count(v: &AccountSecurityView) -> usize {
    v.waiting_approvals
        .iter()
        .filter(|a| a.state == "waiting")
        .count()
}

/// The ended actions still worth a notice (D89), less the ones closed in this window.
pub fn ended_notices<'a>(v: &'a AccountSecurityView, dismissed: &[String]) -> Vec<&'a ActionView> {
    v.ended_notices
        .iter()
        .filter(|a| a.note.is_some() && !dismissed.contains(&a.id))
        .collect()
}

/// The unlocked shell's banners for `v`. `busy` = the action whose cancel or finish is running;
/// `on_approvals` hides the approvals banner on that screen; `anchor_dismissed` hides the notice;
/// `ended_dismissed` = the ended-action notices closed in this window.
#[allow(clippy::too_many_arguments)]
pub fn banners<'a>(
    v: &'a AccountSecurityView,
    now_ms: i64,
    busy: Option<&str>,
    on_approvals: bool,
    on_keys: bool,
    anchor_dismissed: bool,
    ended_dismissed: &[String],
) -> Vec<Element<'a, BannerMsg>> {
    let mut out = Vec::new();
    for a in open_actions(v) {
        out.push(action_banner(a, now_ms, busy));
    }
    for a in ended_notices(v, ended_dismissed) {
        let lead = match a.end_reason.as_deref() {
            Some("key_added") => format!("Account change cancelled: {}.", a.summary),
            _ => format!("Account change expired: {}.", a.summary),
        };
        out.push(ui::banner(
            Tone::Info,
            lead,
            a.note.as_deref().unwrap_or_default(),
            Some(
                ui::banner_link(
                    "Dismiss",
                    Tone::Info,
                    Some(BannerMsg::DismissEnded(a.id.clone())),
                )
                .into(),
            ),
        ));
    }
    let waiting = waiting_count(v);
    if waiting > 0 && !on_approvals {
        let lead = if waiting == 1 {
            "1 sign-in waiting for approval.".to_owned()
        } else {
            format!("{waiting} sign-ins waiting for approval.")
        };
        out.push(ui::banner(
            Tone::Attention,
            lead,
            "Approve only a device you are holding right now.",
            Some(small(
                "Review…",
                ButtonKind::Secondary,
                Some(BannerMsg::OpenApprovals),
            )),
        ));
    }
    match v.notice {
        ModeNoticeView::NotConfirmed => out.push(ui::banner(
            Tone::Attention,
            "Account mode not confirmed.",
            "The server and your signed account policy disagree about whether this account has \
             security keys, so this app keeps the security-key rules.",
            None,
        )),
        ModeNoticeView::RefusedByBuild => out.push(ui::banner(
            Tone::Attention,
            "Keyless mode isn't allowed in this app.",
            "The server says this account has no security keys, but this app was built without \
             keyless mode, so it keeps the security-key rules. Add a security key.",
            None,
        )),
        ModeNoticeView::None | ModeNoticeView::Unknown => {}
    }
    if wants_a_key(v) && !on_keys {
        let body = if v.below_key_count {
            "This account has fewer security keys than the server requires."
        } else {
            "Some of your security keys no longer meet the server's accepted-authenticator \
             policy."
        };
        out.push(ui::banner(
            Tone::Attention,
            "Add a security key.",
            body,
            Some(small(
                "Security keys",
                ButtonKind::Secondary,
                Some(BannerMsg::OpenKeys),
            )),
        ));
    }
    if v.keys_unconfirmed {
        let title = match v.keys_to_confirm {
            0 => "Update the list of your security keys.".to_owned(),
            1 => "1 security key still needs confirming on this device (one touch).".to_owned(),
            n => {
                format!("{n} security keys still need confirming on this device (one touch each).")
            }
        };
        out.push(ui::banner(
            Tone::Attention,
            title,
            "This device records each key's public key in your signed account policy, so your \
             devices can check what a key approved.",
            Some(small(
                "Confirm keys",
                ButtonKind::Secondary,
                Some(BannerMsg::ConfirmKeys),
            )),
        ));
    }
    if v.anchor_mismatch && !anchor_dismissed {
        out.push(ui::banner(
            Tone::Info,
            "",
            ANCHOR_NOTICE,
            Some(ui::banner_link("Dismiss", Tone::Info, Some(BannerMsg::DismissAnchor)).into()),
        ));
    }
    out
}

fn small<'a>(label: &'a str, kind: ButtonKind, msg: Option<BannerMsg>) -> Element<'a, BannerMsg> {
    ui::button(label, kind, ButtonSize::Small, None, msg).into()
}

/// One delayed action: what, who started it, when it takes effect, and Cancel / Finish.
fn action_banner<'a>(a: &'a ActionView, now_ms: i64, busy: Option<&str>) -> Element<'a, BannerMsg> {
    let idle = busy.is_none();
    let who = if a.started_here {
        "this device".to_owned()
    } else {
        format!(
            "{} ({})",
            a.started_by_name,
            super::devices::platform_label(&a.started_by_platform)
        )
    };
    let mut body = vec![
        parts::plain(a.summary.as_str()),
        parts::plain(". Started by "),
        parts::bold(who),
        parts::plain(". "),
    ];
    if a.state == "ready" {
        match a.claim_until_ms {
            Some(t) if a.started_here => body.push(parts::plain(format!(
                "Ready to finish until {}.",
                fmt_time(t)
            ))),
            Some(t) => body.push(parts::plain(format!(
                "The device that started it can finish it until {}.",
                fmt_time(t)
            ))),
            None => body.push(parts::plain("Ready.")),
        }
        // IP-9 review L1 (api §19.2): a ready action is still cancellable until it is finished.
        body.push(parts::plain(
            " Until it is finished it can still be cancelled.",
        ));
    } else {
        match left(a.not_before_ms, now_ms) {
            Some(l) => {
                body.push(parts::plain("Takes effect in "));
                body.push(parts::mono_span(l));
                body.push(parts::plain(format!(
                    " (at {}) unless cancelled.",
                    fmt_time(a.not_before_ms)
                )));
            }
            None => body.push(parts::plain("Takes effect any moment now.")),
        }
    }
    // D89: why this device can't finish it (an older device is removing this one).
    if let Some(n) = &a.note {
        body.push(parts::plain(" "));
        body.push(parts::plain(n.as_str()));
    }
    let mut buttons = row![].spacing(space::XS);
    if a.can_finish {
        buttons = buttons.push(small(
            "Finish",
            ButtonKind::Primary,
            idle.then(|| BannerMsg::Finish(a.id.clone())),
        ));
    }
    if a.can_cancel {
        buttons = buttons.push(small(
            "Cancel",
            ButtonKind::DangerOutline,
            idle.then(|| BannerMsg::Cancel(a.id.clone())),
        ));
    }
    let tone = if a.started_here {
        Tone::Attention
    } else {
        Tone::Danger
    };
    let lead: &'a str = match a.kind.as_str() {
        "revoke" => "Account change: device removal.",
        "mp_change" => "Account change: master password.",
        "kit_regen" => "Account change: new recovery kit.",
        "rotate_keys" => "Account change: key rotation.",
        "key_add" => "Account change: security key.",
        "device_key" => "Account change: device key.",
        "approval_key" => "Account change: approval key.",
        "delay_lower" => "Account change: shorter delay.",
        "policy" => "Account change: account policy.",
        _ => "Account change.",
    };
    pvault_ui::blocks::banner_spans(tone, lead, body, Some(buttons.into()))
}

/// Whether "Make account keyless" may be offered (crypto §26.6): this build and the daemon's allow
/// it, the server allows keyless accounts, the account is keyed, and exactly one key remains.
pub fn downgrade_offered(v: Option<&AccountSecurityView>, keys: usize) -> bool {
    keyless_build()
        && v.is_some_and(|v| {
            v.build_allows_keyless
                && v.server_allows_keyless == Some(true)
                && v.mode != AccountModeView::Keyless
        })
        && keys == 1
}

/// Whether the account is keyless as this device acts on it.
pub fn is_keyless(v: Option<&AccountSecurityView>) -> bool {
    v.is_some_and(|v| v.mode == AccountModeView::Keyless)
}

#[cfg(test)]
pub(crate) mod test_support {
    use pvault_native::ipc::{
        AccountModeView, AccountSecurityView, ActionView, ApprovalView, ModeNoticeView,
    };

    /// A keyed account's view, nothing open.
    pub fn security(mode: AccountModeView) -> AccountSecurityView {
        AccountSecurityView {
            mode,
            notice: ModeNoticeView::None,
            build_allows_keyless: true,
            server_allows_keyless: Some(true),
            below_key_count: false,
            keys_below_authenticator_policy: false,
            action_delay_s: Some(86_400),
            approval_key: false,
            approval_key_unconfirmed: false,
            open_actions: Vec::new(),
            ended_notices: Vec::new(),
            waiting_approvals: Vec::new(),
            anchor_mismatch: false,
            pins_separate: false,
            keys_unconfirmed: false,
            keys_to_confirm: 0,
        }
    }

    /// A pending action.
    pub fn action(id: &str, kind: &str) -> ActionView {
        ActionView {
            id: id.into(),
            kind: kind.into(),
            state: "pending".into(),
            started_ms: 1_000,
            not_before_ms: 86_401_000,
            claim_until_ms: None,
            started_by_name: "Laptop".into(),
            started_by_platform: "linux".into(),
            started_here: false,
            summary: "remove device Phone".into(),
            can_cancel: true,
            can_finish: false,
            end_reason: None,
            note: None,
        }
    }

    /// A waiting approval.
    pub fn approval(id: &str) -> ApprovalView {
        ApprovalView {
            id: id.into(),
            kind: "enrol".into(),
            device_name: "New laptop".into(),
            platform: "linux".into(),
            fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
            peer: "100.64.0.10 (new-laptop)".into(),
            created_ms: 0,
            expires_ms: 600_000,
            state: "waiting".into(),
            viewer_peer: String::new(),
            peer_warning: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use pvault_core::theme::Theme;

    #[test]
    fn codes_are_normalised_and_grouped() {
        assert_eq!(normalise_code("abcd-efgh").as_deref(), Some("ABCDEFGH"));
        assert_eq!(normalise_code(" ab cd ef gh ").as_deref(), Some("ABCDEFGH"));
        // Crockford's aliases.
        assert_eq!(normalise_code("o1il-2345").as_deref(), Some("01112345"));
        assert!(normalise_code("ABCDEFG").is_none(), "too short");
        assert!(normalise_code("ABCDEFGHJ").is_none(), "too long");
        assert!(normalise_code("ABCD!FGH").is_none(), "not alphanumeric");
        assert!(
            normalise_code("ABCDUFGH").is_none(),
            "U is not in the alphabet"
        );
        assert_eq!(group_code("abcdefgh"), "ABCD-EFGH");
        assert_eq!(group_code("ab cd-e"), "ABCD-E");
        assert_eq!(group_code("ABCD-"), "ABCD");
        assert_eq!(group_code("abcdefghijk"), "ABCD-EFGH");
        assert_eq!(group_code(""), "");
        // What the field shows normalises to the same code.
        assert_eq!(
            normalise_code(&group_code("wxyz2345")).as_deref(),
            Some("WXYZ2345")
        );
    }

    #[test]
    fn action_texts() {
        let a = action("a1", "revoke");
        assert_eq!(kind_label("revoke"), "Device removal");
        assert_eq!(kind_label("something_new"), "something new");
        assert!(takes_effect(&a).starts_with("Takes effect at 1970-01-02"));
        assert!(started_toast(&a).text.contains("unless cancelled"));
        assert!(redo_text("rotate_keys").contains("key rotation"));
        assert_eq!(left(10_000, 0).as_deref(), Some("10 s"));
        assert_eq!(left(10_000, 10_000), None);
    }

    #[test]
    fn open_actions_waiting_and_downgrade() {
        let mut v = security(AccountModeView::Keyless);
        let mut done = action("a0", "revoke");
        done.state = "applied".into();
        let mut later = action("a2", "key_add");
        later.not_before_ms = 99_000_000;
        v.open_actions = vec![later, done, action("a1", "revoke")];
        let ids: Vec<&str> = open_actions(&v).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["a1", "a2"]);
        let mut old = approval("p2");
        old.state = "denied".into();
        v.waiting_approvals = vec![approval("p1"), old];
        assert_eq!(waiting_count(&v), 1);
        assert!(!downgrade_offered(Some(&v), 1), "already keyless");
        let mut k = security(AccountModeView::Keyed);
        assert_eq!(downgrade_offered(Some(&k), 1), keyless_build());
        assert!(!downgrade_offered(Some(&k), 2), "only the last key");
        k.server_allows_keyless = None;
        assert!(!downgrade_offered(Some(&k), 1), "the server must say so");
        k.server_allows_keyless = Some(true);
        k.build_allows_keyless = false;
        assert!(!downgrade_offered(Some(&k), 1), "the daemon's build too");
        assert!(!downgrade_offered(None, 1));
    }

    /// Every banner builds in every theme, busy or not.
    #[test]
    fn banners_build_in_every_theme() {
        let mut v = security(AccountModeView::Keyless);
        let mut ready = action("a2", "mp_change");
        ready.state = "ready".into();
        ready.started_here = true;
        ready.can_finish = true;
        ready.claim_until_ms = Some(200_000_000);
        v.open_actions = vec![action("a1", "revoke"), ready];
        v.waiting_approvals = vec![approval("p1"), approval("p2")];
        v.below_key_count = true;
        v.anchor_mismatch = true;
        // D89: a frozen claim says why it can't be finished; two ended notices.
        v.open_actions[1].note = Some("An older device is removing this device.".into());
        let mut cancelled = action("e1", "revoke");
        cancelled.state = "cancelled".into();
        cancelled.end_reason = Some("key_added".into());
        cancelled.note = Some("Cancelled because a security key was added.".into());
        let mut expired = action("e2", "mp_change");
        expired.state = "expired".into();
        expired.end_reason = Some("frozen".into());
        expired.note = Some("Expired: an older device was removing this device.".into());
        v.ended_notices = vec![cancelled, expired];
        for th in Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                for notice in [
                    ModeNoticeView::None,
                    ModeNoticeView::NotConfirmed,
                    ModeNoticeView::RefusedByBuild,
                ] {
                    v.notice = notice;
                    let all = banners(&v, 0, None, false, false, false, &[]);
                    let extra = usize::from(notice != ModeNoticeView::None);
                    assert_eq!(all.len(), 2 + 2 + 1 + extra + 1 + 1);
                    let _ = banners(&v, 0, Some("a1"), true, true, true, &[]);
                }
            });
        }
        // The anchor notice goes once dismissed; the approvals banner hides on its screen; a
        // dismissed ended notice goes.
        v.notice = ModeNoticeView::None;
        assert_eq!(banners(&v, 0, None, true, true, true, &[]).len(), 2 + 2);
        assert_eq!(
            banners(&v, 0, None, true, true, true, &["e1".to_owned()]).len(),
            2 + 1
        );
    }
}
