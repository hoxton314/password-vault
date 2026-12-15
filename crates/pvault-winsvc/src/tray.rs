//! The tray icon's look, kept in step with the session (design board 18 "Tray menu"): the same
//! state model and key-mark pixels as the Linux tray (`pvault_daemon::tray::{model, icons}`),
//! drawn by `pvault_win::session_window`. Mirrors the Linux tray's driver
//! (`pvault-daemon/src/tray/mod.rs`): the look is recomputed on every state-change event and every
//! reachability change.

use std::sync::Arc;

use pvault_daemon::tray::icons;
use pvault_daemon::tray::model::{self, TrayIcon};
use pvault_daemon::tray::reach::Reachability;
use pvault_native::ipc::server::Handler;
use pvault_native::ipc::{Event, SessionStatus};
use pvault_win::session_window::TrayHandle;
use pvault_win::tray::{IconRenderer, TrayLook};
use tokio::sync::broadcast;

/// The renderer of one icon state (ARGB32 at the size Windows asks for).
pub fn renderer(icon: TrayIcon) -> IconRenderer {
    Arc::new(move |size| icons::render(icon, size).2)
}

/// The look for a session status and the server's reachability.
pub fn look(status: &SessionStatus, reach: &Reachability) -> TrayLook {
    let v = model::view(status, reach.get());
    TrayLook {
        status_line: v.status_line.to_owned(),
        can_lock: v.can_lock,
        icon: renderer(v.icon),
    }
}

/// Follows the daemon's events and the reachability, updating the tray until the window is gone
/// or the daemon's event channel closes.
pub fn drive<H: Handler + 'static>(
    daemon: Arc<H>,
    mut events: broadcast::Receiver<Event>,
    reach: Reachability,
    tray: TrayHandle,
) {
    let mut reach_rx = reach.subscribe();
    tokio::spawn(async move {
        // A change between the window's first look and the subscription.
        if !tray.set(look(&daemon.status(), &reach)) {
            return;
        }
        loop {
            tokio::select! {
                ev = events.recv() => match ev {
                    Ok(Event::StateChanged(_) | Event::Locked { .. } | Event::Unlocked)
                    | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                r = reach_rx.changed() => if r.is_err() { return },
            }
            if !tray.set(look(&daemon.status(), &reach)) {
                return;
            }
        }
    });
}
