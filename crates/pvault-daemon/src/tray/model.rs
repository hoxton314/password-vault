//! What the tray shows, as pure data: the icon state, the status line and the menu. The D-Bus side
//! ([`super::sni`]) only serialises this. Nothing here carries a secret, an item name or the
//! username.

use pvault_native::ipc::{PasteSyncStatus, SessionState, SessionStatus};

use super::reach::Reach;

/// The three icon states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrayIcon {
    /// Locked, not set up, or unlocking (outline key, grey).
    Locked,
    /// Unlocked (solid key, white).
    Unlocked,
    /// The last server request failed to connect, or syncs fail (outline key with a red square).
    Unreachable,
}

impl TrayIcon {
    /// The icon theme name (installed into hicolor by `scripts/install-desktop-remote.sh`):
    /// `<app id>-tray-<state>`, the app id being [`pvault_native::desktop::APP_ID`].
    pub fn icon_name(self) -> &'static str {
        match self {
            Self::Locked => concat!(pvault_core::app_id!(), "-tray-locked"),
            Self::Unlocked => concat!(pvault_core::app_id!(), "-tray-unlocked"),
            Self::Unreachable => concat!(pvault_core::app_id!(), "-tray-unreachable"),
        }
    }
}

/// Everything the tray shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayView {
    /// The icon.
    pub icon: TrayIcon,
    /// The disabled first menu line and the tooltip text.
    pub status_line: String,
    /// Whether "Lock now" is offered (unlocked, or D63's keyring kept open: Lock closes it).
    pub can_lock: bool,
    /// D72 (paste.md §7.1): clipboard sync is on (`Some(false)`: sending, offer "Pause clipboard
    /// sync (1 h)") or paused (`Some(true)`: offer "Resume clipboard sync"); `None`: off or locked.
    pub sync_paused: Option<bool>,
}

/// The tray view for a session status and the server's reachability. While syncs fail (D123), the
/// line says since when and why, with the icon of a server that isn't there.
pub fn view(status: &SessionStatus, reach: Reach) -> TrayView {
    let unreachable = reach == Reach::Unreachable;
    let (icon, line, can_lock) = match (status.state, unreachable) {
        (SessionState::Unlocked, false) => (TrayIcon::Unlocked, "Unlocked", true),
        (SessionState::Unlocked, true) => {
            (TrayIcon::Unreachable, "Unlocked · server unreachable", true)
        }
        (SessionState::NoAccount, false) => (TrayIcon::Locked, "Not set up", false),
        (SessionState::NoAccount, true) => (
            TrayIcon::Unreachable,
            "Not set up · server unreachable",
            false,
        ),
        (SessionState::Unlocking, false) => (TrayIcon::Locked, "Unlocking…", false),
        (SessionState::Unlocking, true) => (
            TrayIcon::Unreachable,
            "Unlocking · server unreachable",
            false,
        ),
        (SessionState::Locked | SessionState::LockedPendingMp | SessionState::Unknown, false) => {
            (TrayIcon::Locked, "Locked", false)
        }
        (SessionState::Locked | SessionState::LockedPendingMp | SessionState::Unknown, true) => {
            (TrayIcon::Unreachable, "Locked · server unreachable", false)
        }
    };
    // D63: the vault is locked but the Keyring stays open until reboot; Lock now closes it.
    let (line, can_lock) = match (status.keyring_open && !can_lock, unreachable) {
        (true, false) => ("Locked · keyring open", true),
        (true, true) => ("Locked · keyring open · server unreachable", true),
        (false, _) => (line, can_lock),
    };
    let not_syncing = (status
        .sync
        .filter(|_| status.state == SessionState::Unlocked))
    .and_then(|s| s.problem_line(crate::backend::wall_clock_ms()));
    let (icon, line) = match not_syncing {
        Some(why) => (TrayIcon::Unreachable, why),
        None => (icon, line.to_owned()),
    };
    let sync_paused = match (status.state, status.paste_sync) {
        (SessionState::Unlocked, Some(PasteSyncStatus::On)) => Some(false),
        (SessionState::Unlocked, Some(PasteSyncStatus::Paused)) => Some(true),
        _ => None,
    };
    TrayView {
        icon,
        status_line: line,
        can_lock,
        sync_paused,
    }
}

/// How long the tray menu's "Pause clipboard sync" pauses it (paste.md §7.1).
pub const SYNC_PAUSE_SECONDS: u64 = 3600;

/// What a menu entry does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    /// Open the window, or focus it if it is open (also the left click).
    OpenWindow,
    /// Start `pvault-picker`.
    OpenPicker,
    /// Lock the vault (same as `Request::Lock`).
    Lock,
    /// Left click: open or close the quick-use panel under the icon (`Activate(x, y)`).
    TogglePanel {
        /// Where the host says the click was (`0, 0` when it doesn't say).
        x: i32,
        /// See `x`.
        y: i32,
    },
    /// D72: pause clipboard sync for [`SYNC_PAUSE_SECONDS`].
    PauseSync,
    /// D72: resume clipboard sync (opens the window's Paste view: resuming loosens, review L8).
    ResumeSync,
}

/// One dbusmenu entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuEntry {
    /// The dbusmenu id (stable per entry, > 0; 0 is the root).
    pub id: i32,
    /// What it shows.
    pub kind: MenuKind,
}

/// The kinds of entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuKind {
    /// A clickable line.
    Action {
        /// Its label.
        label: &'static str,
        /// What it does.
        action: TrayAction,
    },
    /// A disabled text line (the status).
    Info(String),
    /// A separator.
    Separator,
}

/// Menu ids. Fixed, so a click that races a layout change can't hit the wrong entry: an id that
/// is not in the current menu does nothing.
pub mod ids {
    /// The status line.
    pub const STATUS: i32 = 1;
    /// Separator under it.
    pub const SEPARATOR: i32 = 2;
    /// Open Password Vault.
    pub const OPEN: i32 = 3;
    /// Quick picker.
    pub const PICKER: i32 = 4;
    /// Lock now.
    pub const LOCK: i32 = 5;
    /// Pause or resume clipboard sync (D72; one id, the label says which).
    pub const SYNC: i32 = 6;
}

/// The menu for `view`, top to bottom.
pub fn menu(view: &TrayView) -> Vec<MenuEntry> {
    let mut m = vec![
        MenuEntry {
            id: ids::STATUS,
            kind: MenuKind::Info(view.status_line.clone()),
        },
        MenuEntry {
            id: ids::SEPARATOR,
            kind: MenuKind::Separator,
        },
        MenuEntry {
            id: ids::OPEN,
            kind: MenuKind::Action {
                label: "Open Password Vault",
                action: TrayAction::OpenWindow,
            },
        },
        MenuEntry {
            id: ids::PICKER,
            kind: MenuKind::Action {
                label: "Quick picker",
                action: TrayAction::OpenPicker,
            },
        },
    ];
    match view.sync_paused {
        Some(false) => m.push(MenuEntry {
            id: ids::SYNC,
            kind: MenuKind::Action {
                label: "Pause clipboard sync (1 h)",
                action: TrayAction::PauseSync,
            },
        }),
        Some(true) => m.push(MenuEntry {
            id: ids::SYNC,
            kind: MenuKind::Action {
                label: "Resume clipboard sync…",
                action: TrayAction::ResumeSync,
            },
        }),
        None => {}
    }
    if view.can_lock {
        m.push(MenuEntry {
            id: ids::LOCK,
            kind: MenuKind::Action {
                label: "Lock now",
                action: TrayAction::Lock,
            },
        });
    }
    m
}

/// The action of a clicked entry, if `id` is an action in `menu`.
pub fn action_for(menu: &[MenuEntry], id: i32) -> Option<TrayAction> {
    menu.iter().find(|e| e.id == id).and_then(|e| match e.kind {
        MenuKind::Action { action, .. } => Some(action),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use pvault_native::ipc::{SyncProblem, SyncStatus};

    use super::*;

    fn status(state: SessionState) -> SessionStatus {
        SessionStatus {
            state,
            // Never shown by the tray.
            username: Some("synthetic-user".into()),
            ..Default::default()
        }
    }

    #[test]
    fn state_mapping() {
        let cases = [
            (
                SessionState::Unlocked,
                Reach::Reachable,
                TrayIcon::Unlocked,
                "Unlocked",
                true,
            ),
            (
                SessionState::Unlocked,
                Reach::Unknown,
                TrayIcon::Unlocked,
                "Unlocked",
                true,
            ),
            (
                SessionState::Unlocked,
                Reach::Unreachable,
                TrayIcon::Unreachable,
                "Unlocked · server unreachable",
                true,
            ),
            (
                SessionState::Locked,
                Reach::Unknown,
                TrayIcon::Locked,
                "Locked",
                false,
            ),
            (
                SessionState::LockedPendingMp,
                Reach::Reachable,
                TrayIcon::Locked,
                "Locked",
                false,
            ),
            (
                SessionState::LockedPendingMp,
                Reach::Unreachable,
                TrayIcon::Unreachable,
                "Locked · server unreachable",
                false,
            ),
            (
                SessionState::Unlocking,
                Reach::Unknown,
                TrayIcon::Locked,
                "Unlocking…",
                false,
            ),
            (
                SessionState::NoAccount,
                Reach::Unknown,
                TrayIcon::Locked,
                "Not set up",
                false,
            ),
            (
                SessionState::Unknown,
                Reach::Unknown,
                TrayIcon::Locked,
                "Locked",
                false,
            ),
        ];
        for (state, reach, icon, line, can_lock) in cases {
            let v = view(&status(state), reach);
            assert_eq!(v.icon, icon, "{state:?} {reach:?}");
            assert_eq!(v.status_line, line, "{state:?} {reach:?}");
            assert_eq!(v.can_lock, can_lock, "{state:?} {reach:?}");
            assert!(!v.status_line.contains("synthetic-user"));
        }
    }

    /// D123: failing syncs show with the time and the reason, also when the server does answer.
    #[test]
    fn failing_syncs_say_since_when_and_why() {
        let mut s = status(SessionState::Unlocked);
        s.sync = Some(SyncStatus {
            last_ok_ms: Some(1),
            failing_since_ms: Some(2),
            reason: Some(SyncProblem::Session),
            ..Default::default()
        });
        let v = view(&s, Reach::Reachable);
        assert_eq!(v.icon, TrayIcon::Unreachable);
        assert!(v.status_line.starts_with("Not syncing since "));
        assert!(
            (v.status_line).ends_with(": lock and unlock to sign in again"),
            "{}",
            v.status_line
        );
        s.sync = Some(SyncStatus {
            last_ok_ms: Some(3),
            ..Default::default()
        });
        assert_eq!(view(&s, Reach::Reachable).status_line, "Unlocked");
    }

    #[test]
    fn a_keyring_kept_open_shows_and_can_be_locked() {
        let mut s = status(SessionState::Locked);
        s.keyring_open = true;
        let v = view(&s, Reach::Reachable);
        assert_eq!(v.icon, TrayIcon::Locked);
        assert_eq!(v.status_line, "Locked · keyring open");
        assert!(v.can_lock, "Lock now closes the keyring");
        assert_eq!(
            view(&s, Reach::Unreachable).status_line,
            "Locked · keyring open · server unreachable"
        );
    }

    #[test]
    fn menu_model() {
        let unlocked = menu(&view(&status(SessionState::Unlocked), Reach::Reachable));
        let ids: Vec<i32> = unlocked.iter().map(|e| e.id).collect();
        assert_eq!(
            ids,
            [
                ids::STATUS,
                ids::SEPARATOR,
                ids::OPEN,
                ids::PICKER,
                ids::LOCK
            ]
        );
        assert_eq!(unlocked[0].kind, MenuKind::Info("Unlocked".into()));
        assert_eq!(action_for(&unlocked, ids::LOCK), Some(TrayAction::Lock));
        assert_eq!(
            action_for(&unlocked, ids::OPEN),
            Some(TrayAction::OpenWindow)
        );
        assert_eq!(
            action_for(&unlocked, ids::PICKER),
            Some(TrayAction::OpenPicker)
        );
        assert_eq!(
            action_for(&unlocked, ids::STATUS),
            None,
            "status is not clickable"
        );
        assert_eq!(action_for(&unlocked, ids::SEPARATOR), None);
        assert_eq!(action_for(&unlocked, 99), None);

        let locked = menu(&view(&status(SessionState::Locked), Reach::Unreachable));
        assert!(
            locked.iter().all(|e| e.id != ids::LOCK),
            "no Lock while locked"
        );
        assert_eq!(
            action_for(&locked, ids::LOCK),
            None,
            "a stale Lock click does nothing"
        );
        assert_eq!(
            locked[0].kind,
            MenuKind::Info("Locked · server unreachable".into())
        );
    }

    #[test]
    fn clipboard_sync_pause_and_resume() {
        let mut s = status(SessionState::Unlocked);
        let ids_of = |s: &SessionStatus| {
            menu(&view(s, Reach::Reachable))
                .iter()
                .map(|e| e.id)
                .collect::<Vec<_>>()
        };
        assert!(!ids_of(&s).contains(&ids::SYNC), "no sync status: no entry");
        s.paste_sync = Some(PasteSyncStatus::Off);
        assert!(!ids_of(&s).contains(&ids::SYNC), "off: no entry");
        s.paste_sync = Some(PasteSyncStatus::On);
        let m = menu(&view(&s, Reach::Reachable));
        assert_eq!(action_for(&m, ids::SYNC), Some(TrayAction::PauseSync));
        assert!(m.iter().any(|e| e.kind
            == MenuKind::Action {
                label: "Pause clipboard sync (1 h)",
                action: TrayAction::PauseSync
            }));
        s.paste_sync = Some(PasteSyncStatus::Paused);
        let m = menu(&view(&s, Reach::Reachable));
        assert_eq!(action_for(&m, ids::SYNC), Some(TrayAction::ResumeSync));
        // Locked: never (sync only runs while unlocked).
        let mut l = status(SessionState::Locked);
        l.paste_sync = Some(PasteSyncStatus::On);
        assert!(!ids_of(&l).contains(&ids::SYNC));
    }

    #[test]
    fn icon_names_are_distinct() {
        let names =
            [TrayIcon::Locked, TrayIcon::Unlocked, TrayIcon::Unreachable].map(TrayIcon::icon_name);
        // `<app id>-tray-<state>`, the app id being the compiled-in one (`PVAULT_APP_ID`).
        let app = pvault_core::deployment::APP_ID;
        assert_eq!(pvault_native::desktop::APP_ID, app);
        assert_eq!(
            names.to_vec(),
            ["locked", "unlocked", "unreachable"].map(|s| format!("{app}-tray-{s}"))
        );
        assert_ne!(names[0], names[1]);
        assert_ne!(names[1], names[2]);
    }
}
