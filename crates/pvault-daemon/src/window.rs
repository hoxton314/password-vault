//! D67: the vault window the daemon starts is the owner connection.
//!
//! Every start of `pvault-desktop` by the daemon (the tray's click and menu, the tray panel's
//! "Open app", the unlock nudge, [`Request::OpenWindow`](pvault_native::ipc::Request::OpenWindow)
//! from a window started by hand) makes a `socketpair`, gives the window the other end as its
//! **stdin** with `--daemon-fd 0` (the argument names the fd number only, never a secret), and
//! serves its own end here ([`serve_window`]) as a `Desktop` connection whose id is registered
//! before the process even runs ([`Daemon::window_started`]). While the vault is unlocked and no
//! other connection is the owner, that connection is (`Daemon::adopt_window_owner`): the window
//! does no factor confirmation of its own; the vault's lock state alone decides whether it shows
//! the unlock screen. So unlocking in the tray panel and then opening the app asks for nothing more
//! (owner report 2026-11-18).
//!
//! **Trust**, the prompt overlay's and the tray panel's pattern: the connection is the window *by
//! construction*. The fd exists only in the child the daemon started, from the binary next to the
//! daemon's own (never a path from a request); a same-uid process that connects to the public
//! socket and says it is a `Desktop` is an ordinary connection (never the owner without a factor),
//! and all it can do is ask the daemon to show its own window ([`Request::OpenWindow`], rate
//! limited). Same-uid code that replaces the binary or attaches to the window process is out of
//! scope (Phase 3 handoff, "Same-uid code"), as for the overlay. The window moves the socket off
//! its stdin at start (`/dev/null` in its place), so a program it starts can't inherit it. A
//! connection that ends before its handshake (the start failed, the window died, a second start
//! that only focuses the first) ends its ownership too ([`Daemon::window_ended`]).
//!
//! [`Request::OpenWindow`]: pvault_native::ipc::Request::OpenWindow

use std::sync::Arc;

use pvault_native::ipc::ClientKind;
use pvault_native::ipc::server::{ConnConfig, ServeOptions, new_conn_id, serve_connection_with};
use std::os::unix::net::UnixStream;

use crate::daemon::{Backend, Daemon};

/// The argument that tells `pvault-desktop` its daemon connection is on an inherited fd.
pub const DAEMON_FD_ARG: &str = "--daemon-fd";
/// The fd it is on: stdin (`systemd-run --scope` passes fds 0–2 through).
pub const DAEMON_FD: &str = "0";

/// Serves `stream` (the daemon's end of a socket pair) as a vault window's connection: registered
/// at once ([`Daemon::window_started`]), served in a task until the window leaves, then
/// [`Daemon::window_ended`]. Needs a tokio runtime (it enters the one in `rt`).
pub fn serve_window<B: Backend>(
    rt: &tokio::runtime::Handle,
    daemon: &Arc<Daemon<B>>,
    stream: UnixStream,
) -> Result<(), String> {
    stream
        .set_nonblocking(true)
        .map_err(|e| format!("socket: {e}"))?;
    let stream = {
        let _guard = rt.enter();
        tokio::net::UnixStream::from_std(stream).map_err(|e| format!("socket: {e}"))?
    };
    let conn_id = new_conn_id();
    let events = daemon.subscribe();
    let d = daemon.clone();
    d.window_started(conn_id);
    rt.spawn(async move {
        let opts = ServeOptions {
            conn_id: Some(conn_id),
            require_kind: Some(ClientKind::Desktop),
            stop: None,
        };
        let cfg = ConnConfig::for_current_user();
        if let Err(e) = serve_connection_with(stream, d.clone(), events, cfg, opts).await {
            tracing::info!(error = %e, "vault window connection ended");
        }
        d.window_ended(conn_id);
    });
    Ok(())
}

/// What a launcher calls with the daemon's end of a new window's socket pair (a closure over
/// [`serve_window`], so the launcher needs no daemon type).
pub type WindowServer = dyn Fn(UnixStream) -> Result<(), String> + Send + Sync;

/// A [`WindowServer`] for `daemon` (weakly held) on the runtime of the caller.
pub fn server_for<B: Backend>(daemon: &Arc<Daemon<B>>) -> Result<Arc<WindowServer>, String> {
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    let weak = Arc::downgrade(daemon);
    Ok(Arc::new(move |stream: UnixStream| {
        let d = weak
            .upgrade()
            .ok_or_else(|| "the daemon is stopping".to_owned())?;
        serve_window(&rt, &d, stream)
    }))
}
