//! The tray's quick-use panel (docs/linux-tray.md, threat-model §13 "tray panel", TM-R54).
//!
//! A left click on the tray icon (`StatusNotifierItem.Activate`) toggles `pvault-picker
//! --tray-panel`: a 360 px layer-shell panel under the icon for grabbing one thing (a code, a
//! password, a fresh password) without the window. Right click keeps the menu.
//!
//! **Started by the daemon, over a socket pair**, like the prompt overlay ([`crate::overlay`]):
//! the daemon makes a `socketpair`, registers the connection id as the panel's
//! ([`Daemon::panel_started`]), starts the program from its own directory with the other end as
//! stdin, and serves its end itself with `require_kind = TrayPanel`. The connection is the panel
//! *by construction*; a same-uid client that says `TrayPanel` on the public socket is refused
//! (`daemon.rs`). A second click while it runs closes it (the daemon closes the connection; the
//! panel exits on EOF).
//!
//! **Placement**: anchored top-right on the output under the click, flush under the bar (the bar's
//! exclusive zone moves the surface down), its right edge in line with the icon. The click point
//! is `Activate(x, y)`; hosts that send `0, 0` (Quickshell's `activate()` takes no coordinates)
//! get Hyprland's cursor position instead, which at click time is on the icon. Without either,
//! the focused output's top-right corner.
//!
//! What the panel may ask is [`crate::daemon::tray_panel_may`]; the clipboard, "open the app" and
//! "show the prompt" are done here, by the daemon ([`SystemPanelHooks`]).

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use pvault_native::clipboard::{ClipboardBackend, Fingerprint, WlClipboard, clear_if_unchanged};
use pvault_native::desktop::{FocusTarget, focus_with};
use pvault_native::ipc::server::{ConnConfig, ServeOptions, new_conn_id, serve_connection_with};
use pvault_native::ipc::{ClientKind, SecretField};
use tokio::sync::watch;

use crate::daemon::{Backend, Daemon, PanelHooks};
use crate::fill::hyprland::{Hyprland, MonitorInfo};
use crate::tray::launch::{Launcher, SystemLauncher};

/// The panel's program next to the daemon.
pub const PANEL_PROGRAM: &str = "pvault-picker";
/// The flag that makes `pvault-picker` the tray panel.
pub const PANEL_FLAG: &str = "--tray-panel";
/// The panel's width (design board 07b).
pub const PANEL_WIDTH: i32 = 360;
/// Gap between the panel and the output's right edge when the icon's position is unknown.
pub const EDGE: i32 = 6;
/// Half a tray icon (Quickshell draws them 16 px wide): the click is taken as the icon's centre.
pub const ICON_HALF: i32 = 8;
/// A click this soon after the panel closed itself is the click that closed it (focus moved to
/// the bar when the icon was clicked): it doesn't open the panel again.
pub const REOPEN_GUARD: Duration = Duration::from_millis(400);

/// Where the panel goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The output (`DP-1`), or `None` for the compositor's active one.
    pub output: Option<String>,
    /// The right margin, from the output's right edge.
    pub margin_right: i32,
}

impl Placement {
    /// The program's arguments.
    pub fn args(&self) -> Vec<String> {
        let mut a = vec![PANEL_FLAG.to_owned()];
        if let Some(o) = &self.output {
            a.push("--output".into());
            a.push(o.clone());
        }
        a.push("--margin-right".into());
        a.push(self.margin_right.to_string());
        a
    }
}

/// The placement for a click at `click` (global logical coordinates; `None` = unknown).
pub fn place(click: Option<(i32, i32)>, monitors: &[MonitorInfo]) -> Placement {
    if let Some((x, y)) = click
        && let Some(m) = monitors.iter().find(|m| m.contains(x, y))
    {
        let right =
            m.x.saturating_add(m.width)
                .saturating_sub(x.saturating_add(ICON_HALF));
        let max = (m.width - PANEL_WIDTH).max(0);
        return Placement {
            output: Some(m.name.clone()),
            margin_right: right.clamp(0, max),
        };
    }
    Placement {
        output: monitors.iter().find(|m| m.focused).map(|m| m.name.clone()),
        margin_right: EDGE,
    }
}

/// The click point: `Activate`'s, unless the host sent `0, 0`; then Hyprland's cursor.
pub fn click_point(
    x: i32,
    y: i32,
    cursor: impl FnOnce() -> Option<(i32, i32)>,
) -> Option<(i32, i32)> {
    if (x, y) != (0, 0) {
        Some((x, y))
    } else {
        cursor()
    }
}

/// Opens or closes the panel (the tray's left click).
pub trait PanelToggle: Send + Sync + 'static {
    /// One left click at `(x, y)` (as the tray host sent it). Blocking.
    fn toggle(&self, x: i32, y: i32);
}

/// Serves `stream` (the daemon's end of a socket pair) as the panel connection `conn_id`, until
/// the panel leaves or `stop` turns `true`; then [`Daemon::panel_ended`] and `on_end`. Needs a
/// tokio runtime.
pub fn serve_panel<B: Backend>(
    daemon: &Arc<Daemon<B>>,
    conn_id: u64,
    stream: UnixStream,
    stop: watch::Receiver<bool>,
    on_end: impl FnOnce() + Send + 'static,
) -> Result<(), String> {
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    stream
        .set_nonblocking(true)
        .map_err(|e| format!("socket: {e}"))?;
    let stream = {
        let _guard = rt.enter();
        tokio::net::UnixStream::from_std(stream).map_err(|e| format!("socket: {e}"))?
    };
    let events = daemon.subscribe();
    let d = daemon.clone();
    d.panel_started(conn_id);
    rt.spawn(async move {
        let opts = ServeOptions {
            conn_id: Some(conn_id),
            require_kind: Some(ClientKind::TrayPanel),
            stop: Some(stop),
        };
        let cfg = ConnConfig::for_current_user();
        if let Err(e) = serve_connection_with(stream, d.clone(), events, cfg, opts).await {
            tracing::info!(error = %e, "tray panel connection ended");
        }
        d.panel_ended(conn_id);
        on_end();
    });
    Ok(())
}

/// Starts the panel process: gets the panel's end of the socket pair and the placement. `Ok` once
/// it runs (it is reaped elsewhere).
pub type Starter = dyn Fn(UnixStream, &Placement) -> Result<(), String> + Send + Sync;
/// Finds the placement for a click (Hyprland in the real launcher). Blocking.
pub type Locator = dyn Fn(i32, i32) -> Placement + Send + Sync;

#[derive(Default)]
struct State {
    running: Option<(u64, watch::Sender<bool>)>,
    closed_at: Option<Instant>,
}

/// The panel's launcher: one panel at a time, toggled by the tray.
pub struct PanelLauncher<B: Backend> {
    daemon: Weak<Daemon<B>>,
    state: Arc<Mutex<State>>,
    start: Box<Starter>,
    locate: Box<Locator>,
}

impl<B: Backend> PanelLauncher<B> {
    /// A launcher with its own starter and locator (tests).
    pub fn with(daemon: &Arc<Daemon<B>>, start: Box<Starter>, locate: Box<Locator>) -> Self {
        Self {
            daemon: Arc::downgrade(daemon),
            state: Arc::default(),
            start,
            locate,
        }
    }

    /// The real launcher: [`PANEL_PROGRAM`] in `bin_dir`, placed with Hyprland's help.
    pub fn system(daemon: &Arc<Daemon<B>>, bin_dir: &Path) -> Self {
        let program = bin_dir.join(PANEL_PROGRAM);
        Self::with(
            daemon,
            Box::new(move |stdin, placement| spawn(&program, stdin, placement)),
            Box::new(hyprland_placement),
        )
    }

    /// Whether a panel runs.
    pub fn is_open(&self) -> bool {
        lock(&self.state).running.is_some()
    }

    fn open(&self, x: i32, y: i32, st: &mut State) -> Result<(), String> {
        let daemon = self
            .daemon
            .upgrade()
            .ok_or_else(|| "the daemon is stopping".to_owned())?;
        let placement = (self.locate)(x, y);
        let (ours, theirs) = UnixStream::pair().map_err(|e| format!("socket pair: {e}"))?;
        let conn_id = new_conn_id();
        let (stop, stop_rx) = watch::channel(false);
        let state = self.state.clone();
        serve_panel(&daemon, conn_id, ours, stop_rx, move || {
            let mut st = lock(&state);
            if st.running.as_ref().is_some_and(|(c, _)| *c == conn_id) {
                st.running = None;
                st.closed_at = Some(Instant::now());
            }
        })?;
        if let Err(e) = (self.start)(theirs, &placement) {
            let _ = stop.send(true);
            daemon.panel_ended(conn_id);
            return Err(e);
        }
        tracing::info!(?placement, "tray panel open");
        st.running = Some((conn_id, stop));
        Ok(())
    }
}

impl<B: Backend> PanelToggle for PanelLauncher<B> {
    fn toggle(&self, x: i32, y: i32) {
        let mut st = lock(&self.state);
        if let Some((_, stop)) = st.running.take() {
            let _ = stop.send(true);
            st.closed_at = Some(Instant::now());
            tracing::info!("tray panel closed (second click)");
            return;
        }
        if st
            .closed_at
            .take()
            .is_some_and(|t| t.elapsed() < REOPEN_GUARD)
        {
            tracing::debug!("tray panel: the click that closed it; not reopened");
            return;
        }
        if let Err(e) = self.open(x, y, &mut st) {
            tracing::warn!(error = %e, "tray panel not started");
        }
    }
}

fn hyprland_placement(x: i32, y: i32) -> Placement {
    let env = crate::session_env::current();
    let h = match crate::fill::hyprland::socket_path(|k| env.get(k)).and_then(Hyprland::open) {
        Ok(h) => h,
        Err(e) => {
            tracing::debug!(error = %e, "tray panel: no Hyprland; default placement");
            return place(None, &[]);
        }
    };
    let monitors = h.monitors().unwrap_or_default();
    let click = click_point(x, y, || h.cursor_pos().ok());
    place(click, &monitors)
}

fn spawn(program: &Path, stdin: UnixStream, placement: &Placement) -> Result<(), String> {
    // The panel acts on the user's clicks without touches: only a program no one else can have
    // swapped gets its connection (audit run 1, major threat 2).
    let program = &crate::child_exe::check(program, "tray panel")?;
    let env = crate::session_env::current();
    if let Some(why) = crate::session_env::missing_wayland(&env) {
        return Err(why);
    }
    let mut cmd = Command::new(program);
    env.apply(&mut cmd);
    cmd.args(placement.args())
        .stdin(Stdio::from(OwnedFd::from(stdin)))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let child = cmd
        .spawn()
        .map_err(|e| format!("{}: {e}", program.display()))?;
    std::thread::spawn(move || reap(child));
    Ok(())
}

/// Waits for the panel to exit (it exits when its connection closes), so it leaves no zombie.
fn reap(mut child: Child) {
    match child.wait() {
        Ok(status) if !status.success() => tracing::info!(%status, "tray panel exited"),
        _ => {}
    }
}

/// The real [`PanelHooks`]: `wl-copy --sensitive` with the clear in the daemon, the tray's window
/// launcher, Hyprland's focus for the prompt window.
pub struct SystemPanelHooks {
    launcher: SystemLauncher,
    last: Arc<Mutex<Option<Fingerprint>>>,
}

impl SystemPanelHooks {
    /// Hooks that open the window with `launcher`.
    pub fn new(launcher: SystemLauncher) -> Self {
        Self {
            launcher,
            last: Arc::default(),
        }
    }
}

impl PanelHooks for SystemPanelHooks {
    fn copy(&self, value: SecretField, clear_after_seconds: u32) -> Result<u32, String> {
        let secs = match clear_after_seconds {
            0 => pvault_native::clipboard::DEFAULT_CLEAR_SECONDS,
            s => s.min(600),
        };
        let fp = Fingerprint::of(value.expose()).map_err(|e| e.to_string())?;
        WlClipboard
            .copy(value.expose())
            .map_err(|e| e.to_string())?;
        drop(value);
        *lock(&self.last) = Some(fp.clone());
        // The daemon outlives the 30 s: the clear runs here, not in a detached process.
        let rt = match tokio::runtime::Handle::try_current() {
            Ok(rt) => rt,
            Err(e) => {
                let _ = WlClipboard.clear();
                return Err(e.to_string());
            }
        };
        let last = self.last.clone();
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_secs(secs.into())).await;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = clear_if_unchanged(&WlClipboard, &fp);
                let mut l = lock(&last);
                if l.as_ref() == Some(&fp) {
                    *l = None;
                }
            })
            .await;
        });
        Ok(secs)
    }

    fn clear_clipboard(&self) -> Result<(), String> {
        let fp = lock(&self.last).take();
        match fp {
            Some(fp) => clear_if_unchanged(&WlClipboard, &fp)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }

    fn open_app(&self) {
        self.launcher.open_window();
    }

    fn show_prompt(&self) -> Result<(), String> {
        let env = crate::session_env::current();
        focus_with(|k| env.get(k), FocusTarget::PromptWindow).map_err(|e| e.to_string())
    }

    fn is_own_copy(&self, value: &[u8]) -> bool {
        lock(&self.last)
            .as_ref()
            .is_some_and(|fp| fp.matches(value))
    }

    fn on_lock(&self) {
        if lock(&self.last).is_none() {
            return;
        }
        let last = self.last.clone();
        // wl-paste / wl-copy block: off the lock path.
        std::thread::spawn(move || {
            if let Some(fp) = lock(&last).take() {
                let _ = clear_if_unchanged(&WlClipboard, &fp);
            }
        });
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::{Clock, Outcome, Prompter, Release, tray_panel_may};
    use crate::session::UnlockMethod;
    use pvault_core::secret::SecretString;
    use pvault_native::config::LockPolicy;
    use pvault_native::ipc::server::{Handler, PeerInfo};
    use pvault_native::ipc::{
        CopyWhat, ErrorCode, IpcClient, IpcError, LockReason, PromptKind, Reply, Request,
        SessionState,
    };
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    /// A synthetic password: the test asserts it never reaches the panel.
    const PASSWORD: &str = "synthetic-Pa55word!";
    const USERNAME: &str = "alice";
    const CODE: &str = "123456";

    struct FakeClock(AtomicU64);
    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// MP "right", PIN "1234"; reveals synthetic values; a "touch" approves when `touch` is set.
    #[derive(Default)]
    struct Fake {
        touch: AtomicBool,
        approvals: AtomicUsize,
        /// Quick unlock on with no record for this boot (`quick_unlock_pin_wanted`).
        no_record: AtomicBool,
        /// The PIN a record was sealed under (synthetic).
        sealed: Mutex<Option<String>>,
    }

    impl Backend for Fake {
        type Vault = ();
        fn has_account(&self) -> bool {
            true
        }
        fn quick_unlock_enrolled(&self) -> bool {
            !self.no_record.load(Ordering::SeqCst)
        }
        fn quick_unlock_flag(&self) -> bool {
            true
        }
        async fn seal_quick_unlock(&self, _: &(), pin: SecretString) -> Result<(), IpcError> {
            *self.sealed.lock().unwrap() = Some(pin.expose_secret().to_owned());
            self.no_record.store(false, Ordering::SeqCst);
            Ok(())
        }
        fn username(&self) -> Option<String> {
            Some("synthetic".into())
        }
        async fn unlock_with_password(
            &self,
            mp: SecretString,
            _: &Prompter,
        ) -> Result<(), IpcError> {
            if mp.expose_secret() == "right" {
                Ok(())
            } else {
                Err(IpcError::new(ErrorCode::WrongCredentials, "wrong"))
            }
        }
        async fn quick_unlock(&self, pin: SecretString, _: &Prompter) -> Result<(), IpcError> {
            if pin.expose_secret() == "1234" {
                Ok(())
            } else {
                Err(IpcError::new(ErrorCode::WrongCredentials, "wrong"))
            }
        }
        async fn handle_unlocked(
            &self,
            _: &(),
            r: Request,
            _: &Prompter,
        ) -> Result<Reply, IpcError> {
            Ok(match r {
                Request::CopyField { field, .. } => Reply::Copy {
                    value: SecretField::from_str_copy(if field == "username" {
                        USERNAME
                    } else {
                        PASSWORD
                    }),
                    clear_after_seconds: 0,
                },
                Request::Otp { .. } => Reply::Otp {
                    code: SecretField::from_str_copy(CODE),
                    period_seconds: 30,
                    remaining_seconds: 20,
                    clear_after_seconds: 0,
                },
                Request::RevealField { .. } => Reply::Secret {
                    value: SecretField::from_str_copy(PASSWORD),
                    clear_after_seconds: 0,
                },
                Request::OtpList => {
                    use pvault_native::ipc::{OtpKindView, OtpListEntryView};
                    let row = |item: &str, kind| OtpListEntryView {
                        item: item.into(),
                        title: item.into(),
                        kind,
                        ..Default::default()
                    };
                    Reply::OtpList {
                        entries: vec![
                            row("bank", OtpKindView::Hotp),
                            row("forge", OtpKindView::Totp),
                        ],
                        clear_after_seconds: 0,
                    }
                }
                _ => Reply::Items(vec![]),
            })
        }
        async fn handle_locked(&self, r: Request, _: &Prompter) -> Result<Outcome<()>, IpcError> {
            match r {
                Request::Generate { .. } => Ok(Outcome::Reply(Reply::Generated {
                    value: SecretField::from_str_copy("fresh-generated-value"),
                    clear_after_seconds: 0,
                })),
                r => Err(IpcError::new(ErrorCode::NotImplemented, r.name())),
            }
        }
        async fn approve_release(&self, _: &(), _: &Prompter, _: Release) -> Result<(), IpcError> {
            self.approvals.fetch_add(1, Ordering::SeqCst);
            if self.touch.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(IpcError::new(ErrorCode::Unauthorized, "no touch"))
            }
        }
        async fn verify_master_password(&self, _: &(), mp: SecretString) -> Result<(), IpcError> {
            if mp.expose_secret() == "right" {
                Ok(())
            } else {
                Err(IpcError::new(ErrorCode::WrongCredentials, "wrong"))
            }
        }
        async fn verify_quick_unlock(&self, _: &(), pin: SecretString) -> Result<(), IpcError> {
            if pin.expose_secret() == "1234" {
                Ok(())
            } else {
                Err(IpcError::new(ErrorCode::WrongCredentials, "wrong"))
            }
        }
    }

    /// Records what the daemon put on the "clipboard".
    #[derive(Default)]
    struct Hooks {
        copied: Mutex<Vec<String>>,
        opened: AtomicUsize,
        shown: AtomicUsize,
    }
    impl PanelHooks for Hooks {
        fn copy(&self, value: SecretField, secs: u32) -> Result<u32, String> {
            self.copied
                .lock()
                .unwrap()
                .push(value.expose_str().unwrap().to_owned());
            Ok(secs)
        }
        fn clear_clipboard(&self) -> Result<(), String> {
            self.copied.lock().unwrap().clear();
            Ok(())
        }
        fn open_app(&self) {
            self.opened.fetch_add(1, Ordering::SeqCst);
        }
        fn show_prompt(&self) -> Result<(), String> {
            self.shown.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn on_lock(&self) {
            self.copied.lock().unwrap().clear();
        }
    }

    type D = Daemon<Fake>;

    fn rig() -> (Arc<D>, Arc<Hooks>) {
        let d = Arc::new(Daemon::new(
            Fake::default(),
            LockPolicy::default(),
            Arc::new(FakeClock(AtomicU64::new(1_000))),
        ));
        let hooks = Arc::new(Hooks::default());
        d.set_panel_hooks(hooks.clone());
        (d, hooks)
    }

    fn peer(client: ClientKind, conn_id: u64) -> PeerInfo {
        PeerInfo {
            uid: 0,
            pid: None,
            client,
            conn_id,
        }
    }

    const WINDOW: u64 = 900_001;
    const PANEL: u64 = 900_002;

    fn window() -> PeerInfo {
        peer(ClientKind::Desktop, WINDOW)
    }

    /// The registered panel connection (what `serve_panel` does).
    fn panel(d: &D) -> PeerInfo {
        d.panel_started(PANEL);
        peer(ClientKind::TrayPanel, PANEL)
    }

    fn mp(s: &str) -> Request {
        Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(s),
        }
    }

    fn pin(s: &str) -> Request {
        Request::QuickUnlock {
            pin: SecretField::from_str_copy(s),
        }
    }

    fn copy(what: CopyWhat) -> Request {
        Request::CopyToClipboard {
            item: "item".into(),
            what,
        }
    }

    fn approvals(d: &D) -> usize {
        d.backend().approvals.load(Ordering::SeqCst)
    }

    fn panel_status(d: &D, p: &PeerInfo) -> SessionStatusPanel {
        let s = d.status_for(p);
        SessionStatusPanel {
            typed: s.panel.as_ref().is_some_and(|p| p.factor_typed),
            waiting: s.panel.and_then(|p| p.waiting_app),
        }
    }

    struct SessionStatusPanel {
        typed: bool,
        waiting: Option<String>,
    }

    /// D67: a daemon-started window (its socket pair registered with `window_started`).
    fn daemon_window(d: &D) -> PeerInfo {
        d.window_started(WINDOW);
        window()
    }

    /// D67 (owner report 2026-11-18): unlocked in the tray panel, then "Open app": the
    /// daemon's window is the owner with no PIN or MP of its own; a stray `Desktop` connection
    /// never is; a lock ends it and the next unlock (any path) gives it back; when the window
    /// leaves there is no owner.
    /// api §22 / audit C9: the panel's all-codes list carries no HOTP rows; the owner's does.
    #[tokio::test]
    async fn the_panel_codes_list_has_no_hotp_rows() {
        let (d, _) = rig();
        let w = daemon_window(&d);
        let p = panel(&d);
        d.handle(&p, mp("right")).await.unwrap();
        let items = |r: Reply| match r {
            Reply::OtpList { entries, .. } => {
                entries.into_iter().map(|e| e.item).collect::<Vec<_>>()
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(
            items(d.handle(&p, Request::OtpList).await.unwrap()),
            ["forge"]
        );
        assert_eq!(
            items(d.handle(&w, Request::OtpList).await.unwrap()),
            ["bank", "forge"]
        );
    }

    #[tokio::test]
    async fn d67_panel_unlock_then_open_app_needs_no_pin() {
        let (d, hooks) = rig();
        let w = daemon_window(&d);
        let p = panel(&d);
        assert_eq!(d.status_for(&w).connection_is_owner, Some(false), "locked");
        d.handle(&p, mp("right")).await.unwrap();
        assert_eq!(d.status_for(&w).connection_is_owner, Some(true));
        // The panel's "Open app" goes to the daemon's launcher (which starts or focuses it).
        d.handle(&p, Request::OpenApp).await.unwrap();
        tokio::task::yield_now().await;
        let stray = peer(ClientKind::Desktop, 900_003);
        assert_eq!(d.status_for(&stray).connection_is_owner, Some(false));
        // An owner-only request: the window may, the stray connection may not.
        assert_eq!(
            d.handle(&stray, Request::ListRememberedApps)
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized
        );
        // Lock: nobody; the next unlock (the panel's PIN this time) gives it back.
        d.handle(&p, Request::Lock).await.unwrap();
        assert_eq!(d.status_for(&w).connection_is_owner, Some(false));
        d.handle(&p, pin("1234")).await.unwrap();
        assert_eq!(d.status_for(&w).connection_is_owner, Some(true));
        // The window leaves: no owner.
        d.disconnected(&w);
        assert!(d.owner().is_none());
        assert!(hooks.opened.load(Ordering::SeqCst) <= 1);
    }

    /// D67: a connection that types a factor still becomes the owner (the CLI's MP); when it
    /// leaves, the daemon's window takes over. A window opened while the vault is unlocked and
    /// nobody owns it is the owner at once.
    #[tokio::test]
    async fn d67_a_factor_still_wins_and_the_window_takes_over() {
        let (d, _) = rig();
        let cli = peer(ClientKind::Cli, 900_004);
        d.handle(&cli, mp("right")).await.unwrap();
        let w = daemon_window(&d);
        assert_eq!(d.status_for(&cli).connection_is_owner, Some(true));
        assert_eq!(d.status_for(&w).connection_is_owner, Some(false));
        d.disconnected(&cli);
        assert_eq!(d.status_for(&w).connection_is_owner, Some(true));
        // A second daemon window (a start that only focuses the first and exits) doesn't take it.
        d.window_started(900_005);
        assert_eq!(d.status_for(&w).connection_is_owner, Some(true));
        d.disconnected(&peer(ClientKind::Desktop, 900_005));
        assert_eq!(d.status_for(&w).connection_is_owner, Some(true));
        // Opened after the unlock with no owner: the owner at once.
        let (d, _) = rig();
        let p = panel(&d);
        d.handle(&p, mp("right")).await.unwrap();
        assert!(d.owner().is_none(), "the panel never owns");
        let w = daemon_window(&d);
        assert_eq!(d.status_for(&w).connection_is_owner, Some(true));
    }

    #[derive(Default)]
    struct Opener(Mutex<Vec<Option<&'static str>>>);
    impl crate::daemon::WindowOpener for Opener {
        fn open_window_on(&self, screen: Option<&'static str>) {
            self.0.lock().unwrap().push(screen);
        }
    }

    /// D67: a window started by hand only asks (`OpenWindow`): the daemon starts its own, the
    /// asker gains nothing; rate-limited; only fixed screen names pass; without a launcher it is
    /// `Unsupported` (the window then opens itself).
    #[tokio::test]
    async fn d67_open_window_only_makes_the_daemon_start_its_own() {
        let (d, _) = rig();
        let stray = peer(ClientKind::Desktop, 900_006);
        let ask = |s: Option<&str>| Request::OpenWindow {
            screen: s.map(str::to_owned),
        };
        assert_eq!(
            d.handle(&stray, ask(None)).await.unwrap_err().code,
            ErrorCode::Unsupported
        );
        let opener = Arc::new(Opener::default());
        d.set_window_opener(opener.clone());
        d.handle(&window(), mp("right")).await.unwrap();
        d.disconnected(&window());
        d.handle(&stray, ask(Some("Settings"))).await.unwrap();
        assert_eq!(
            d.handle(&stray, ask(None)).await.unwrap_err().code,
            ErrorCode::Busy,
            "rate-limited"
        );
        for _ in 0..50 {
            if !opener.0.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(*opener.0.lock().unwrap(), vec![Some("settings")]);
        assert_eq!(d.status_for(&stray).connection_is_owner, Some(false));
        assert!(d.owner().is_none(), "asking makes nobody the owner");
        assert_eq!(crate::daemon::window_screen("../../etc/passwd"), None);
        assert_eq!(crate::daemon::window_screen(" KEYS "), Some("keys"));
    }

    /// D67, over a real socket pair (`window::serve_window`): the window's end is the owner after
    /// a panel unlock, with no confirmation of its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn d67_served_window_is_the_owner() {
        let (d, _) = rig();
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        crate::window::serve_window(&tokio::runtime::Handle::current(), &d, ours).unwrap();
        theirs.set_nonblocking(true).unwrap();
        let client = pvault_native::ipc::IpcClient::connect_stream(
            tokio::net::UnixStream::from_std(theirs).unwrap(),
            ClientKind::Desktop,
        )
        .await
        .unwrap();
        let p = panel(&d);
        d.handle(&p, mp("right")).await.unwrap();
        let Reply::Status(s) = client.call(Request::Status).await.unwrap() else {
            panic!("status");
        };
        assert_eq!(s.connection_is_owner, Some(true));
        // Owner-only: past the owner check on this connection (the fake has no keyring list).
        if let Err(pvault_native::ipc::ClientError::Daemon(e)) =
            client.call(Request::ListRememberedApps).await
        {
            assert_ne!(e.code, ErrorCode::Unauthorized);
        }
        drop(client);
        for _ in 0..50 {
            if d.owner().is_none() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(d.owner().is_none(), "the window left");
    }

    /// D67 (owner report 2026-11-18): unlocked in the tray panel first, then the window starts.
    /// Its welcome already says it is the owner (before the fix the welcome carried no owner
    /// flag, the window took it as "not the owner" and showed the unlock screen until its first
    /// 10 s status poll). A stray `Desktop` connection's welcome says it isn't.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn d67_window_opened_after_a_panel_unlock_is_the_owner_from_its_welcome() {
        let (d, _) = rig();
        let p = panel(&d);
        d.handle(&p, mp("right")).await.unwrap();
        assert!(d.owner().is_none(), "the panel never owns");
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        crate::window::serve_window(&tokio::runtime::Handle::current(), &d, ours).unwrap();
        theirs.set_nonblocking(true).unwrap();
        let client = IpcClient::connect_stream(
            tokio::net::UnixStream::from_std(theirs).unwrap(),
            ClientKind::Desktop,
        )
        .await
        .unwrap();
        let w = &client.welcome().status;
        assert_eq!(w.state, SessionState::Unlocked);
        assert_eq!(w.connection_is_owner, Some(true), "owner from the welcome");

        // A connection that only says it is a `Desktop` (the public socket): not the owner.
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        theirs.set_nonblocking(true).unwrap();
        let events = d.subscribe();
        let server = d.clone();
        tokio::spawn(async move {
            let _ = pvault_native::ipc::server::serve_connection(
                tokio::net::UnixStream::from_std(ours).unwrap(),
                server,
                events,
                pvault_native::ipc::server::ConnConfig::for_current_user(),
            )
            .await;
        });
        let stray = IpcClient::connect_stream(
            tokio::net::UnixStream::from_std(theirs).unwrap(),
            ClientKind::Desktop,
        )
        .await
        .unwrap();
        assert_eq!(stray.welcome().status.connection_is_owner, Some(false));

        // A second daemon window while the first owns it: not the owner (the safe direction).
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        crate::window::serve_window(&tokio::runtime::Handle::current(), &d, ours).unwrap();
        theirs.set_nonblocking(true).unwrap();
        let second = IpcClient::connect_stream(
            tokio::net::UnixStream::from_std(theirs).unwrap(),
            ClientKind::Desktop,
        )
        .await
        .unwrap();
        assert_eq!(second.welcome().status.connection_is_owner, Some(false));

        // A window started while the vault is locked: its welcome says locked, not the owner.
        d.handle(&p, Request::Lock).await.unwrap();
        drop((client, second));
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        crate::window::serve_window(&tokio::runtime::Handle::current(), &d, ours).unwrap();
        theirs.set_nonblocking(true).unwrap();
        let locked = IpcClient::connect_stream(
            tokio::net::UnixStream::from_std(theirs).unwrap(),
            ClientKind::Desktop,
        )
        .await
        .unwrap();
        assert_ne!(locked.welcome().status.state, SessionState::Unlocked);
        assert_eq!(locked.welcome().status.connection_is_owner, Some(false));
    }

    /// The tray panel's master-password unlock that carries the quick-unlock PIN seals this
    /// boot's record (crypto §8.3 row, TM-R54), and the panel still doesn't become the owner.
    #[tokio::test]
    async fn panel_mp_unlock_with_the_pin_seals_the_boot_record() {
        let fake = Fake::default();
        fake.no_record.store(true, Ordering::SeqCst);
        let d = Arc::new(Daemon::new(
            fake,
            LockPolicy::default(),
            Arc::new(FakeClock(AtomicU64::new(1_000))),
        ));
        d.set_panel_hooks(Arc::new(Hooks::default()));
        let p = panel(&d);
        assert!(d.status_for(&p).quick_unlock_pin_wanted);
        d.handle(
            &p,
            Request::UnlockWithPasswordAndPin {
                master_password: SecretField::from_str_copy("right"),
                quick_unlock_pin: SecretField::from_str_copy("2468"),
            },
        )
        .await
        .unwrap();
        assert_eq!(d.backend().sealed.lock().unwrap().as_deref(), Some("2468"));
        assert!(!d.status_for(&p).quick_unlock_pin_wanted);
        assert!(d.owner().is_none(), "the panel never owns");
    }

    /// D67 (review M1): a window whose connection ends before its handshake (the start failed, it
    /// died, a second start that only focused the first) doesn't stay the owner: the server reports
    /// no disconnect then, so `window_ended` clears it, and another daemon window takes over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn d67_window_gone_before_its_hello_isnt_left_the_owner() {
        let (d, _) = rig();
        let p = panel(&d);
        d.handle(&p, mp("right")).await.unwrap();
        let rt = tokio::runtime::Handle::current();
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        crate::window::serve_window(&rt, &d, ours).unwrap();
        let first = d.owner().expect("adopted at once").conn_id;
        // A second daemon window that comes up properly.
        let w = daemon_window(&d);
        drop(theirs);
        for _ in 0..100 {
            if d.owner().is_some_and(|o| o.conn_id != first) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(d.status_for(&w).connection_is_owner, Some(true));
        assert!(!d.is_daemon_window(first));
    }

    #[tokio::test]
    async fn the_panel_may_send_only_its_list() {
        let (d, _) = rig();
        d.handle(&window(), mp("right")).await.unwrap();
        let p = panel(&d);
        let refused = [
            Request::RevealField {
                item: "item".into(),
                field: "password".into(),
            },
            Request::CopyField {
                item: "item".into(),
                field: "password".into(),
            },
            Request::RevealHistoryPassword {
                item: "item".into(),
                index: 0,
            },
            Request::GetItem {
                item: "item".into(),
            },
            Request::FillBegin,
            Request::ListDevices,
            Request::SignOutThisDevice,
            Request::RegenerateRecoveryKit,
            Request::KeyringImport { dry_run: true },
            Request::ReportActivity,
            Request::DisableQuickUnlock,
            Request::GetSettings,
            Request::Sync,
            Request::TrashItem {
                item: "item".into(),
            },
            // Phase AP, audit C9: no HOTP step and no passkey actions from the panel (only the
            // TOTP list).
            Request::OtpHotpNext {
                item: "item".into(),
            },
            Request::OtpAdd {
                item: Some("item".into()),
                vault: None,
                uri: pvault_native::ipc::SecretField::from_str_copy("otpauth://totp/x?secret=AA"),
            },
            Request::MigrationPreview {
                vault: "v".into(),
                payloads: vec![],
            },
            Request::MigrationApply {
                plan_id: 0,
                choices: vec![],
            },
            Request::PasskeyList {
                item: "item".into(),
            },
            Request::PasskeyRename {
                item: "item".into(),
                credential_id: "AQ".into(),
                label: "x".into(),
            },
            Request::PasskeyDelete {
                item: "item".into(),
                credential_id: "AQ".into(),
            },
        ];
        assert!(tray_panel_may(&Request::OtpList));
        for r in refused {
            assert!(!tray_panel_may(&r), "{}", r.name());
            let name = r.name();
            let e = d.handle(&p, r).await.unwrap_err();
            assert_eq!(e.code, ErrorCode::Unauthorized, "{name}");
        }
        assert_eq!(approvals(&d), 0, "refused before any approval");
        // A client that only *says* it is the panel (public socket) gets nothing, not even status.
        let fake = peer(ClientKind::TrayPanel, 777);
        for r in [Request::Status, copy(CopyWhat::Password), Request::Lock] {
            assert_eq!(
                d.handle(&fake, r).await.unwrap_err().code,
                ErrorCode::Unauthorized
            );
        }
        // The panel-only requests from anything else.
        for r in [
            copy(CopyWhat::Password),
            Request::ClearClipboard,
            Request::OpenApp,
            Request::ShowPrompt,
        ] {
            let e = d.handle(&window(), r).await.unwrap_err();
            assert_eq!(e.code, ErrorCode::Unauthorized);
        }
        assert_eq!(d.status().state, SessionState::Unlocked);
    }

    #[tokio::test]
    async fn the_daemon_copies_and_the_panel_gets_no_password() {
        let (d, hooks) = rig();
        d.handle(&window(), mp("right")).await.unwrap();
        let p = panel(&d);
        // Every reply the panel can get carries no password: copies come back as "copied".
        for what in [CopyWhat::Password, CopyWhat::Username, CopyWhat::Otp] {
            match d.handle(&p, copy(what)).await.unwrap() {
                Reply::Copied {
                    clear_after_seconds,
                } => assert_eq!(clear_after_seconds, 30),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            *hooks.copied.lock().unwrap(),
            vec![PASSWORD.to_owned(), USERNAME.to_owned(), CODE.to_owned()]
        );
        // The only values it receives: a TOTP code to show and its own generator output.
        match d
            .handle(
                &p,
                Request::Otp {
                    item: "item".into(),
                },
            )
            .await
            .unwrap()
        {
            Reply::Otp { code, .. } => assert_eq!(code.expose_str(), Some(CODE)),
            other => panic!("{other:?}"),
        }
        match d
            .handle(
                &p,
                Request::Generate {
                    options: Default::default(),
                },
            )
            .await
            .unwrap()
        {
            Reply::Generated { value, .. } => assert_ne!(value.expose_str(), Some(PASSWORD)),
            other => panic!("{other:?}"),
        }
        d.handle(&p, Request::ClearClipboard).await.unwrap();
        assert!(hooks.copied.lock().unwrap().is_empty());
        // A lock takes the daemon's copy off the clipboard.
        d.handle(&p, copy(CopyWhat::Password)).await.unwrap();
        assert_eq!(hooks.copied.lock().unwrap().len(), 1);
        d.lock(LockReason::User);
        assert!(hooks.copied.lock().unwrap().is_empty());
        d.handle(&window(), mp("right")).await.unwrap();
        d.handle(&p, Request::OpenApp).await.unwrap();
        d.handle(&p, Request::ShowPrompt).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hooks.opened.load(Ordering::SeqCst), 1);
        assert_eq!(hooks.shown.load(Ordering::SeqCst), 1);
        // Never the owner.
        assert_eq!(d.owner().map(|o| o.conn_id), Some(WINDOW));
    }

    #[tokio::test]
    async fn gate_typed_factor_owner_less_touch_and_panel_confirm() {
        let (d, _) = rig();
        let p = panel(&d);
        // The window unlocked with the MP: typed this lock period, no touch, even after the
        // window closes.
        d.handle(&window(), mp("right")).await.unwrap();
        assert!(panel_status(&d, &p).typed);
        Handler::disconnected(&*d, &window());
        assert!(d.owner().is_none());
        d.handle(&p, copy(CopyWhat::Password)).await.unwrap();
        assert_eq!(approvals(&d), 0);

        // A lock resets it; an unlock nobody typed in (D61's prompt) leaves copies on the touch.
        d.lock(LockReason::User);
        assert_eq!(
            d.handle(&p, copy(CopyWhat::Password))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Locked
        );
        d.unlock_session(
            UnlockMethod::QuickUnlock,
            SecretString::from_str_copy("1234"),
            None,
            None,
        )
        .await
        .unwrap();
        assert!(!panel_status(&d, &p).typed);
        // No touch: refused (the backend's approval fails closed).
        assert_eq!(
            d.handle(&p, copy(CopyWhat::Password))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized
        );
        assert_eq!(
            d.handle(
                &p,
                Request::Otp {
                    item: "item".into()
                }
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::Unauthorized
        );
        assert_eq!(approvals(&d), 2);
        // With the touch it copies.
        d.backend().touch.store(true, Ordering::SeqCst);
        d.handle(&p, copy(CopyWhat::Password)).await.unwrap();
        assert_eq!(approvals(&d), 3);
        d.backend().touch.store(false, Ordering::SeqCst);
        // A wrong PIN in the panel changes nothing; the right one counts as typing the factor.
        assert_eq!(
            d.handle(&p, pin("0000")).await.unwrap_err().code,
            ErrorCode::WrongCredentials
        );
        assert!(!panel_status(&d, &p).typed);
        d.handle(&p, pin("1234")).await.unwrap();
        assert!(panel_status(&d, &p).typed);
        d.handle(&p, copy(CopyWhat::Password)).await.unwrap();
        assert_eq!(approvals(&d), 3, "no touch after the panel's PIN");
        // The single-owner rule for the window is untouched: still no owner, and the window
        // still has to confirm itself.
        assert!(d.owner().is_none());
        assert_eq!(d.status_for(&window()).connection_is_owner, Some(false));
        // Lock again: the panel's confirmation is gone too.
        d.lock(LockReason::Idle);
        d.unlock_session(
            UnlockMethod::QuickUnlock,
            SecretString::from_str_copy("1234"),
            None,
            None,
        )
        .await
        .unwrap();
        assert!(!panel_status(&d, &p).typed);
    }

    /// M2: a lock between the factor check and the write must not leave the factor "typed" (or an
    /// owner) for the next lock period.
    #[tokio::test]
    async fn a_lock_between_check_and_mark_doesnt_carry_over() {
        let (d, _) = rig();
        let p = panel(&d);
        d.handle(&window(), mp("right")).await.unwrap();
        // Captured before a check…
        let epoch = d.epoch_for_test();
        // …a lock comes in…
        d.lock(LockReason::Idle);
        // …then the write lands.
        d.mark_typed(epoch);
        d.set_owner(&window(), epoch);
        assert!(d.owner().is_none(), "no stale owner");
        // The next unlock nobody typed in (D61's prompt) must not count as typed.
        d.unlock_session(
            UnlockMethod::QuickUnlock,
            SecretString::from_str_copy("1234"),
            None,
            None,
        )
        .await
        .unwrap();
        assert!(!d.factor_typed());
        assert!(!panel_status(&d, &p).typed);
        assert!(d.owner().is_none());
        assert_eq!(
            d.handle(&p, copy(CopyWhat::Password))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized,
            "still needs the touch"
        );
    }

    #[tokio::test]
    async fn locked_panel_unlocks_without_becoming_the_owner() {
        let (d, _) = rig();
        let p = panel(&d);
        // After a restart only the MP unlocks.
        assert_eq!(
            d.handle(&p, pin("1234")).await.unwrap_err().code,
            ErrorCode::MasterPasswordRequired
        );
        let Reply::Status(s) = d.handle(&p, mp("right")).await.unwrap() else {
            panic!("status");
        };
        assert_eq!(s.state, SessionState::Unlocked);
        assert_eq!(s.connection_is_owner, Some(false));
        assert!(s.panel.unwrap().factor_typed);
        assert!(d.owner().is_none());
        // Home works without a touch.
        d.handle(&p, copy(CopyWhat::Username)).await.unwrap();
        assert!(matches!(
            d.handle(
                &p,
                Request::ListItems {
                    filter: Default::default()
                }
            )
            .await,
            Ok(Reply::Items(_))
        ));
        assert_eq!(approvals(&d), 0);
        // Lock from the panel; then the PIN unlocks it again.
        d.handle(&p, Request::Lock).await.unwrap();
        assert_eq!(d.status().lock_reason, Some(LockReason::User));
        d.handle(&p, pin("1234")).await.unwrap();
        assert!(panel_status(&d, &p).typed);
    }

    #[tokio::test]
    async fn the_strip_names_an_app_waiting_for_a_touch() {
        let (d, _) = rig();
        d.handle(&window(), mp("right")).await.unwrap();
        let p = panel(&d);
        assert_eq!(panel_status(&d, &p).waiting, None);
        let d2 = d.clone();
        // An approval raised outside any request (Secret Service): to the owner's window here.
        let ask = tokio::spawn(async move {
            d2.prompter()
                .ask(
                    PromptKind::ApproveSecretAccess {
                        app: "example-browser".into(),
                        item_title: "Example".into(),
                    },
                    Duration::from_secs(5),
                )
                .await
        });
        for _ in 0..50 {
            if panel_status(&d, &p).waiting.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            panel_status(&d, &p).waiting.as_deref(),
            Some("example-browser")
        );
        d.lock(LockReason::User);
        let _ = ask.await;
        assert_eq!(panel_status(&d, &p).waiting, None);
    }

    /// The panel over a real socket pair, started by the launcher: the toggle opens and closes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn activate_toggles_the_panel_over_a_socket_pair() {
        let (d, hooks) = rig();
        d.handle(&window(), mp("right")).await.unwrap();
        let clients: Arc<Mutex<Vec<tokio::sync::oneshot::Sender<()>>>> = Arc::default();
        let placements: Arc<Mutex<Vec<Placement>>> = Arc::default();
        let events_seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let (c, pl, ev) = (clients.clone(), placements.clone(), events_seen.clone());
        let rt = tokio::runtime::Handle::current();
        let launcher = Arc::new(PanelLauncher::with(
            &d,
            Box::new(move |theirs, placement| {
                pl.lock().unwrap().push(placement.clone());
                let (quit, quit_rx) = tokio::sync::oneshot::channel::<()>();
                c.lock().unwrap().push(quit);
                let ev = ev.clone();
                rt.spawn(async move {
                    theirs.set_nonblocking(true).unwrap();
                    let s = tokio::net::UnixStream::from_std(theirs).unwrap();
                    let client = IpcClient::connect_stream(s, ClientKind::TrayPanel)
                        .await
                        .unwrap();
                    let mut events = client.events();
                    // It copies a password: the reply says "copied", nothing more.
                    let r = client
                        .call(Request::CopyToClipboard {
                            item: "item".into(),
                            what: CopyWhat::Password,
                        })
                        .await
                        .unwrap();
                    assert!(matches!(r, Reply::Copied { .. }), "{r:?}");
                    let closed = client.closed();
                    tokio::select! {
                        _ = quit_rx => {}
                        () = closed => {}
                    }
                    while let Ok(e) = events.try_recv() {
                        ev.lock().unwrap().push(format!("{e:?}"));
                    }
                });
                Ok(())
            }),
            Box::new(|x, y| place(Some((x, y)), &desktop_monitors())),
        ));
        let l = launcher.clone();
        tokio::task::spawn_blocking(move || l.toggle(6380, 20))
            .await
            .unwrap();
        assert!(launcher.is_open());
        for _ in 0..100 {
            if !hooks.copied.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(*hooks.copied.lock().unwrap(), vec![PASSWORD.to_owned()]);
        assert!(d.panel_connection().is_some());
        // Second click: closed by the daemon.
        let l = launcher.clone();
        tokio::task::spawn_blocking(move || l.toggle(6380, 20))
            .await
            .unwrap();
        assert!(!launcher.is_open());
        for _ in 0..100 {
            if d.panel_connection().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(d.panel_connection().is_none());
        // The guard: a click right after the panel closed doesn't reopen it; a later one does.
        let l = launcher.clone();
        tokio::task::spawn_blocking(move || l.toggle(6380, 20))
            .await
            .unwrap();
        assert!(!launcher.is_open());
        tokio::time::sleep(REOPEN_GUARD).await;
        let l = launcher.clone();
        tokio::task::spawn_blocking(move || l.toggle(6380, 20))
            .await
            .unwrap();
        assert!(launcher.is_open());
        // The panel closes itself (Esc): the launcher notices.
        for q in clients.lock().unwrap().drain(..) {
            let _ = q.send(());
        }
        for _ in 0..200 {
            if !launcher.is_open() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!launcher.is_open());
        let pls = placements.lock().unwrap().clone();
        assert_eq!(
            pls[0],
            Placement {
                output: Some("DP-3".into()),
                margin_right: 5120 + 2560 - 6388,
            }
        );
        // No event the panel saw carries the password.
        for e in events_seen.lock().unwrap().iter() {
            assert!(!e.contains(PASSWORD));
        }
    }

    /// the desktop's layout (logical): HDMI-A-1 2560 wide, DP-1 4K at 1.5 (2560 logical), DP-3.
    fn desktop_monitors() -> Vec<MonitorInfo> {
        let m = |name: &str, x, focused| MonitorInfo {
            name: name.into(),
            x,
            y: 0,
            width: 2560,
            height: 1440,
            focused,
        };
        vec![
            m("HDMI-A-1", 0, false),
            m("DP-1", 2560, true),
            m("DP-3", 5120, false),
        ]
    }

    #[test]
    fn placement_follows_the_click() {
        let mons = desktop_monitors();
        // A click on DP-3's tray at x = 7600: right edge 7608, 72 px from the output's edge.
        assert_eq!(
            place(Some((7600, 20)), &mons),
            Placement {
                output: Some("DP-3".into()),
                margin_right: 72,
            }
        );
        // Right at the edge: never negative.
        assert_eq!(place(Some((2559, 5)), &mons).margin_right, 0);
        // Far left: the panel still fits on the output.
        assert_eq!(place(Some((10, 5)), &mons).margin_right, 2560 - PANEL_WIDTH);
        // Unknown click (0, 0 and no cursor): the focused output's top-right.
        let p = place(click_point(0, 0, || None), &mons);
        assert_eq!(
            p,
            Placement {
                output: Some("DP-1".into()),
                margin_right: EDGE,
            }
        );
        // 0, 0 from the host: the cursor decides.
        assert_eq!(click_point(0, 0, || Some((3000, 10))), Some((3000, 10)));
        assert_eq!(click_point(5, 6, || Some((3000, 10))), Some((5, 6)));
        // No Hyprland at all.
        assert_eq!(
            place(None, &[]),
            Placement {
                output: None,
                margin_right: EDGE
            }
        );
        assert_eq!(
            p.args(),
            ["--tray-panel", "--output", "DP-1", "--margin-right", "6"]
        );
    }

    #[test]
    fn monitors_are_logical() {
        let json = br#"[{"name":"HDMI-A-1","x":0,"y":0,"width":2560,"height":1440,"scale":1.0,"transform":0,"focused":false},
            {"name":"DP-1","x":2560,"y":0,"width":3840,"height":2160,"scale":1.5,"transform":0,"focused":true},
            {"name":"DP-9","x":0,"y":0,"width":1080,"height":1920,"scale":1.0,"transform":1,"focused":false}]"#;
        let m = crate::fill::hyprland::parse_monitors(json).unwrap();
        assert_eq!((m[1].width, m[1].height, m[1].focused), (2560, 1440, true));
        assert_eq!((m[2].width, m[2].height), (1920, 1080));
        assert_eq!(
            crate::fill::hyprland::parse_cursor_pos(br#"{"x": 6380.4, "y": 19.6}"#).unwrap(),
            (6380, 20)
        );
    }
}
