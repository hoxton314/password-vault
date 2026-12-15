//! The system tray icon (StatusNotifierItem), docs/linux-tray.md.
//!
//! The daemon always runs, so the tray lives here, not in the window. It shows the session state
//! (locked / unlocked / server unreachable), toggles the quick-use panel (`crate::panel`) on a
//! left click, and has a menu: the status line, Open Password Vault, Quick picker, "Pause clipboard
//! sync (1 h)" / "Resume clipboard sync…" (D72, while clipboard sync is on; Resume opens the window's
//! Paste view), Lock now (unlocked only, or while D63 keeps the keyring open: "Locked · keyring open", and Lock now
//! closes it).
//! Nothing in it names an item, a secret or the account.
//!
//! - [`model`]: state → icon, status line and menu (pure).
//! - [`reach`]: whether the server answered the last request (wraps the transport).
//! - [`sni`]: `org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` on zbus, registration with
//!   the watcher (again whenever the tray host restarts).
//! - [`launch`]: focus the open window (Hyprland) or start one; start the picker.
//! - [`icons`]: the icon as pixels for hosts that can't find the themed one.
//!
//! Off with `PVAULT_TRAY=off` in the daemon's environment (a `systemctl --user edit
//! pvault-daemon` drop-in).

pub mod icons;
pub mod launch;
pub mod model;
pub mod reach;
pub mod sni;

use std::sync::Arc;

use pvault_native::ipc::server::Handler;
use pvault_native::ipc::{Event, LockReason, SessionStatus};
use tokio::sync::{broadcast, mpsc};

use crate::daemon::{Backend, Daemon};
use launch::Launcher;
use model::TrayAction;
use reach::Reachability;

/// What the tray reads and does to the session (the daemon; a fake in tests).
pub trait TraySource: Send + Sync + 'static {
    /// The session status.
    fn status(&self) -> SessionStatus;
    /// Locks now, like `Request::Lock`.
    fn lock_now(&self);
    /// The daemon's events (state changes).
    fn subscribe(&self) -> broadcast::Receiver<Event>;
    /// D72: pauses clipboard sync for `seconds` (0 resumes), like `Request::PasteSyncPause`.
    fn pause_paste_sync(&self, _seconds: u64) {}
}

impl<B: Backend> TraySource for Daemon<B> {
    fn status(&self) -> SessionStatus {
        Handler::status(self)
    }

    fn lock_now(&self) {
        self.lock(LockReason::User);
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        Daemon::subscribe(self)
    }

    fn pause_paste_sync(&self, seconds: u64) {
        if self.vault().is_none() {
            return;
        }
        if let Some(p) = self.paste_hook() {
            p.pause_sync(seconds);
        }
    }
}

/// Whether the tray is on (`PVAULT_TRAY` unset, or anything but `off` / `0` / `false` / `no`).
pub fn enabled(var: Option<&str>) -> bool {
    !matches!(
        var.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("off" | "0" | "false" | "no")
    )
}

/// `$XDG_DATA_HOME/icons` (or `~/.local/share/icons`), where the install script puts the icons;
/// given to hosts as `IconThemePath`.
pub fn user_icon_dir(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> String {
    let abs = |k: &str| {
        get(k)
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    abs("XDG_DATA_HOME")
        .or_else(|| abs("HOME").map(|h| h.join(".local/share")))
        .map(|d| d.join("icons").to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A running tray. Dropping it stops the driver; the bus connection closes with it.
pub struct Tray {
    conn: zbus::Connection,
    name: String,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Tray {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Tray {
    /// Connects (`builder`: the session bus, or a test bus), serves the item and menu, registers
    /// with the watcher and follows `source` and `reach` until dropped.
    pub async fn start<S: TraySource>(
        source: Arc<S>,
        reach: Reachability,
        launcher: Arc<dyn Launcher>,
        builder: zbus::connection::Builder<'static>,
        icon_theme_path: String,
    ) -> zbus::Result<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        let initial = model::view(&source.status(), reach.get());
        let shared = sni::Shared::new(initial, tx, icon_theme_path);
        let name = sni::bus_name();
        let conn = builder
            .name(name.clone())
            .serve_at(sni::ITEM_PATH, sni::ItemIface::new(shared.clone()))
            .serve_at(sni::MENU_PATH, sni::MenuIface::new(shared.clone()))
            .build()
            .await?;
        let mut tasks = vec![tokio::spawn(sni::keep_registered(
            conn.clone(),
            name.clone(),
        ))];
        tasks.push(tokio::spawn(drive(
            source,
            reach,
            launcher,
            shared,
            conn.clone(),
            rx,
        )));
        Ok(Self { conn, name, tasks })
    }

    /// The tray's bus name.
    pub fn bus_name(&self) -> &str {
        &self.name
    }

    /// Its connection.
    pub fn connection(&self) -> &zbus::Connection {
        &self.conn
    }
}

async fn drive<S: TraySource>(
    source: Arc<S>,
    reach: Reachability,
    launcher: Arc<dyn Launcher>,
    shared: Arc<sni::Shared>,
    conn: zbus::Connection,
    mut actions: mpsc::UnboundedReceiver<TrayAction>,
) {
    let mut events = source.subscribe();
    let mut reach_rx = reach.subscribe();
    let refresh = |shared: &sni::Shared| {
        let v = model::view(&source.status(), reach.get());
        shared.set_view(v)
    };
    // A state change between `start` reading the status and the subscription above.
    let (icon, rev) = refresh(&shared);
    sni::announce(&conn, icon, rev).await;
    loop {
        tokio::select! {
            ev = events.recv() => match ev {
                Ok(Event::StateChanged(_) | Event::Locked { .. } | Event::Unlocked)
                | Err(broadcast::error::RecvError::Lagged(_)) => {
                    let (icon, rev) = refresh(&shared);
                    sni::announce(&conn, icon, rev).await;
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            },
            r = reach_rx.changed() => {
                if r.is_err() {
                    return;
                }
                let (icon, rev) = refresh(&shared);
                sni::announce(&conn, icon, rev).await;
            }
            a = actions.recv() => {
                let Some(a) = a else { return };
                match a {
                    TrayAction::Lock => {
                        tracing::info!("tray: lock");
                        source.lock_now();
                    }
                    TrayAction::OpenWindow => {
                        let l = launcher.clone();
                        tokio::task::spawn_blocking(move || l.open_window());
                    }
                    TrayAction::TogglePanel { x, y } => {
                        let l = launcher.clone();
                        tokio::task::spawn_blocking(move || l.toggle_panel(x, y));
                    }
                    TrayAction::OpenPicker => {
                        let l = launcher.clone();
                        tokio::task::spawn_blocking(move || l.open_picker());
                    }
                    TrayAction::PauseSync => {
                        tracing::info!("tray: pause clipboard sync");
                        source.pause_paste_sync(model::SYNC_PAUSE_SECONDS);
                    }
                    TrayAction::ResumeSync => {
                        // Review L8: resuming loosens, so it needs the owner (or the master
                        // password): the window's Paste view does it.
                        let l = launcher.clone();
                        tokio::task::spawn_blocking(move || l.open_window_on(Some("pastes")));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_switch() {
        assert!(enabled(None));
        assert!(enabled(Some("on")));
        assert!(enabled(Some("1")));
        for off in ["off", "0", "false", "no", " OFF "] {
            assert!(!enabled(Some(off)), "{off}");
        }
    }

    #[test]
    fn icon_dir() {
        let get = |k: &str| match k {
            "HOME" => Some("/home/u".into()),
            _ => None,
        };
        assert_eq!(user_icon_dir(get), "/home/u/.local/share/icons");
        let xdg = |k: &str| match k {
            "XDG_DATA_HOME" => Some("/d".into()),
            "HOME" => Some("/home/u".into()),
            _ => None,
        };
        assert_eq!(user_icon_dir(xdg), "/d/icons");
        assert_eq!(user_icon_dir(|_| None), "");
    }
}
