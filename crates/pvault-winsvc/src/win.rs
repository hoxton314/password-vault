//! The Windows main (see the crate docs).

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use pvault_daemon::backend::{
    AnyTransport, BACKGROUND_SYNC, DaemonBackend, RescueNotice, Store, read_boot_id, wall_clock_ms,
};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::tray::model::TrayIcon;
use pvault_daemon::tray::reach::{Reachability, Tracked};
use pvault_native::config::{ClientConfig, ServerEndpoint};
use pvault_native::ipc::server::{ConnConfig, ServeOptions, serve_verified};
use pvault_native::ipc::{Event, LockReason, ModuleStatus};
use pvault_native::paths::Paths;
use pvault_native::transport::{HttpsTransport, TransportOptions, UnixTransport};
use pvault_win::paths::WinPaths;
use pvault_win::pipe::PipeListener;
use pvault_win::session::{SessionEvent, TrayCommand};
use pvault_win::session_window::{SessionWindow, SessionWindowOptions};
use std::path::Path;
use tokio::sync::{Semaphore, broadcast, mpsc};

use crate::events;
use crate::launch::{self, DesktopLauncher, Why};

/// How often the idle / MP-age timers are checked.
const TICK: Duration = Duration::from_secs(5);
/// Connections served at once (as `pvault-daemon`'s `listen.rs`).
const MAX_CONNECTIONS: usize = 64;
/// The log file is rotated (one old copy) at start when it is bigger than this.
const LOG_ROTATE_BYTES: u64 = 4 * 1024 * 1024;
const LOG_NAME: &str = "pvault-winsvc.log";

/// Logs to stderr and, when the log directory can be made, to the log file.
fn init_logging(win: Option<&WinPaths>) {
    use tracing_subscriber::fmt::writer::MakeWriterExt;
    let filter = std::env::var("PVAULT_LOG").unwrap_or_else(|_| "info".into());
    let builder = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_ansi(false);
    match win.and_then(|w| open_log(w).ok()) {
        Some(file) => builder
            .with_writer(std::io::stderr.and(std::sync::Mutex::new(file)))
            .init(),
        None => builder.with_writer(std::io::stderr).init(),
    }
}

fn open_log(win: &WinPaths) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(&win.log_dir)?;
    let path = win.log_dir.join(LOG_NAME);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > LOG_ROTATE_BYTES) {
        let _ = std::fs::rename(&path, win.log_dir.join(format!("{LOG_NAME}.1")));
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    let _ = writeln!(f, "--- pvault-winsvc {} start", pvault_native::VERSION);
    Ok(f)
}

pub fn main() -> ExitCode {
    if let Some(a) = std::env::args().nth(1) {
        return cli(&a);
    }
    // The daemon has no JIT and no GPU: arbitrary code guard on.
    let hardening = pvault_win::harden::harden_process(true);
    let win = WinPaths::from_env();
    init_logging(win.as_ref());
    tracing::info!(?hardening, "process hardening");
    let paths = match Paths::from_env() {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "paths");
            return ExitCode::from(1);
        }
    };
    // `%LOCALAPPDATA%\PasswordVault` itself (the runtime and data dirs are made inside it).
    if let Err(e) = std::fs::create_dir_all(&paths.xdg_runtime_dir) {
        tracing::error!(error = %e, "creating the app directory");
        return ExitCode::from(1);
    }
    let config = match ClientConfig::load(&paths.config_file) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "config");
            return ExitCode::from(2);
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "runtime");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(run(paths, config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => match e.downcast_ref::<StartRefused>() {
            Some(StartRefused::AlreadyRunning) => {
                tracing::info!("pvault-winsvc is already running for this user; exiting");
                ExitCode::from(1)
            }
            Some(StartRefused::Squatted(why)) => {
                tracing::error!(
                    error = %why,
                    "SECURITY: another process holds the daemon pipe name and is not pvault-winsvc; \
                     not starting. Clients refuse it too. Sign out or find the process."
                );
                if launch::enabled(std::env::var("PVAULT_TRAY").ok().as_deref()) {
                    let _ = pvault_win::session_window::warning_balloon(
                        "Password Vault did not start",
                        "Another program has taken Password Vault's connection name. \
                         Password Vault won't use it. Sign out and back in; if this repeats, \
                         check the log.",
                        &crate::tray::renderer(TrayIcon::Locked),
                        Duration::from_secs(15),
                    );
                }
                ExitCode::from(SQUATTED_EXIT)
            }
            None => {
                tracing::error!(error = %e, "pvault-winsvc stopped");
                ExitCode::from(1)
            }
        },
    }
}

/// Exit code when the pipe name is held by a process that fails the client's checks.
const SQUATTED_EXIT: u8 = 3;

/// Why `run` refused to start (the pipe name is taken).
#[derive(Debug)]
enum StartRefused {
    /// A genuine `pvault-winsvc` of this user serves it (it passed the client's checks).
    AlreadyRunning,
    /// Something else holds it (or it couldn't be checked).
    Squatted(String),
}

impl std::fmt::Display for StartRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyRunning => f.write_str("pvault-winsvc is already running"),
            Self::Squatted(why) => {
                write!(f, "the daemon pipe name is held by another process: {why}")
            }
        }
    }
}

impl std::error::Error for StartRefused {}

const USAGE: &str = "usage: pvault-winsvc [--install | --uninstall | --stop | --version]";

/// The command-line modes (each runs and exits; the daemon itself takes no arguments).
fn cli(arg: &str) -> ExitCode {
    // A GUI-subsystem exe has no console: borrow the terminal's, if started from one.
    pvault_win::parent_console::attach_parent_console();
    match arg {
        "--version" => {
            println!("pvault-winsvc {}", pvault_native::VERSION);
            ExitCode::SUCCESS
        }
        "--install" => {
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("pvault-winsvc: own path unknown: {e}");
                    return ExitCode::from(1);
                }
            };
            match pvault_win::autostart::install(&exe) {
                Ok(value) => {
                    println!("Password Vault starts at logon: {value}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("pvault-winsvc: could not write the Run value: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "--uninstall" => match pvault_win::autostart::uninstall() {
            Ok(true) => {
                println!(
                    "Password Vault no longer starts at logon (a running one keeps running;                      `pvault-winsvc --stop` stops it)"
                );
                ExitCode::SUCCESS
            }
            Ok(false) => {
                println!("Password Vault was not set to start at logon");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("pvault-winsvc: could not remove the Run value: {e}");
                ExitCode::from(1)
            }
        },
        "--stop" => match pvault_win::stop::signal_running() {
            Ok(true) => {
                println!("asked pvault-winsvc to stop (the vault locks)");
                ExitCode::SUCCESS
            }
            Ok(false) => {
                println!("pvault-winsvc is not running in this session");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("pvault-winsvc: could not signal the running instance: {e}");
                ExitCode::from(1)
            }
        },
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Why the accept loop ends.
#[derive(Debug, Clone, Copy)]
enum Stop {
    /// `pvault-winsvc --stop`.
    Signalled,
    /// Windows is ending the session, the window was closed, or the tray's Quit.
    Session,
}

/// Starts the session window (screen lock, suspend, end of session, tray). Its handler runs on
/// the window's thread and locks **synchronously** (suspend and end-session give the process
/// about two seconds, then may freeze or end it).
fn start_session_window<B: pvault_daemon::daemon::Backend>(
    daemon: &Arc<Daemon<B>>,
    reach: &Reachability,
    launcher: &Arc<DesktopLauncher>,
    stop: &mpsc::UnboundedSender<Stop>,
    logon_end: LogonEnd,
) -> Option<SessionWindow> {
    let rt = tokio::runtime::Handle::current();
    let d = daemon.clone();
    let launcher = launcher.clone();
    let stop = stop.clone();
    let handler = move |ev: SessionEvent| {
        // Daemon calls may touch tokio (timers, tasks): give this thread the runtime.
        let _rt = rt.enter();
        tracing::info!(event = ?ev, "session event");
        match &ev {
            SessionEvent::Watching(Ok(())) => d.set_logind_status(ModuleStatus::Running),
            SessionEvent::Watching(Err(why)) => {
                d.set_logind_status(ModuleStatus::Unavailable(why.clone()))
            }
            SessionEvent::Tray(TrayCommand::Open) => launcher.open(Why::User),
            SessionEvent::Tray(TrayCommand::Lock) => d.lock(LockReason::User),
            SessionEvent::Tray(TrayCommand::Settings) => launcher.open_settings(),
            _ => {}
        }
        if let Some(reason) = events::lock_reason(&ev, &d.policy()) {
            d.lock(reason);
        }
        // P9B-1: the record must not outlive the logon (synchronously, like the lock).
        if events::ends_logon(&ev) {
            crate::parts::forget_quick_unlock(&logon_end.0, &*logon_end.1);
        }
        if events::stops(&ev) {
            let _ = stop.send(Stop::Session);
        }
    };
    let tray_on = launch::enabled(std::env::var("PVAULT_TRAY").ok().as_deref());
    // Subscribed before the first look, so no change is missed in between.
    let events = daemon.subscribe();
    let opts = SessionWindowOptions {
        tray: tray_on.then(|| {
            crate::tray::look(
                &pvault_native::ipc::server::Handler::status(&**daemon),
                reach,
            )
        }),
    };
    match SessionWindow::start(opts, Box::new(handler)) {
        Ok(w) => {
            if tray_on {
                crate::tray::drive(daemon.clone(), events, reach.clone(), w.tray_handle());
            }
            Some(w)
        }
        Err(e) => {
            tracing::error!(error = %e, "session window: screen-lock and suspend locking are OFF (TM-R47)");
            daemon.set_logind_status(ModuleStatus::Unavailable(format!(
                "no session window ({e}): the vault does not lock with the screen or before sleep"
            )));
            None
        }
    }
}

/// What the session window needs to drop quick unlock at the end of the logon.
struct LogonEnd(Store, Arc<dyn pvault_daemon::backend::QuickUnlock>);

/// Waits (on a thread of its own) for `pvault-winsvc --stop`.
fn start_stop_event(stop: &mpsc::UnboundedSender<Stop>) {
    let ev = match pvault_win::stop::StopEvent::create() {
        Ok(ev) => ev,
        Err(e) => {
            tracing::warn!(error = %e, "stop event: `pvault-winsvc --stop` won't work");
            return;
        }
    };
    let stop = stop.clone();
    let r = std::thread::Builder::new()
        .name("pvault-stop-event".into())
        .spawn(move || {
            if ev.wait().is_ok() {
                let _ = stop.send(Stop::Signalled);
            }
        });
    if let Err(e) = r {
        tracing::warn!(error = %e, "stop event thread: `pvault-winsvc --stop` won't work");
    }
}

/// Opens the vault window when an app waits for the locked vault or an approval has no UI.
fn start_window_nudge<B: pvault_daemon::daemon::Backend>(
    daemon: &Arc<Daemon<B>>,
    launcher: &Arc<DesktopLauncher>,
) {
    // The prompter's hook runs under its lock: only queue here.
    let (tx, mut rx) = mpsc::unbounded_channel::<Why>();
    let hook_tx = tx.clone();
    daemon.set_no_ui_hook(Arc::new(move || {
        let _ = hook_tx.send(Why::NoUi);
    }));
    let mut events = daemon.subscribe();
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(Event::UnlockRequested { .. }) => {
                    let _ = tx.send(Why::UnlockRequested);
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    });
    let launcher = launcher.clone();
    tokio::spawn(async move {
        while let Some(why) = rx.recv().await {
            let l = launcher.clone();
            // Process creation blocks briefly.
            let _ = tokio::task::spawn_blocking(move || l.open(why)).await;
        }
    });
}

/// Says when this PC's rescue copy (D119) is no longer kept up to date, unless the tray is off.
fn start_rescue_notices(mut notices: broadcast::Receiver<RescueNotice>) {
    if !launch::enabled(std::env::var("PVAULT_TRAY").ok().as_deref()) {
        return;
    }
    tokio::spawn(async move {
        loop {
            let n = match notices.recv().await {
                Ok(n) => n,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            };
            let (title, text) = pvault_daemon::rescue_notice::text(n, wall_clock_ms());
            let shown = tokio::task::spawn_blocking(move || {
                pvault_win::session_window::warning_balloon(
                    title,
                    &text,
                    &crate::tray::renderer(TrayIcon::Unlocked),
                    Duration::from_secs(15),
                )
            })
            .await;
            if !matches!(shown, Ok(Ok(()))) {
                tracing::info!("rescue copy: the notification could not be shown");
            }
        }
    });
}

/// This boot's and logon's id (crypto §8.3), or, if Windows won't tell, a random id for this
/// process: quick-unlock records then don't outlive a restart (fail closed). Without OS
/// randomness either, the start is refused (an all-zero id would match across boots; P9A-7).
fn boot_id() -> Result<[u8; 16], String> {
    match read_boot_id() {
        Ok(id) => Ok(id),
        Err(e) => {
            tracing::warn!(error = %e, "no boot id; quick unlock won't survive a restart");
            let mut id = [0u8; 16];
            getrandom::fill(&mut id)
                .map_err(|e| format!("no boot id and no OS randomness for a fallback: {e}"))?;
            Ok(id)
        }
    }
}

async fn run(paths: Paths, config: ClientConfig) -> Result<(), Box<dyn std::error::Error>> {
    // Single instance: the first pipe instance, before anything else touches state. If the name
    // is taken, connect as a client would: a genuine instance passes the checks, a squatter not.
    let mut listener = match PipeListener::bind() {
        Ok(l) => l,
        Err(e) if pvault_win::pipe::name_taken(&e) => {
            return Err(Box::new(match pvault_win::pipe::connect().await {
                Ok(_) => StartRefused::AlreadyRunning,
                Err(why) => StartRefused::Squatted(why.to_string()),
            }));
        }
        Err(e) => return Err(format!("cannot create the daemon pipe: {e}").into()),
    };
    paths.ensure_runtime_dir()?;
    paths.ensure_data_dir()?;
    let transport = match &config.server {
        ServerEndpoint::Https { origin } => {
            AnyTransport::Https(HttpsTransport::new(origin, TransportOptions::default())?)
        }
        ServerEndpoint::Unix { socket, peer } => AnyTransport::Unix(UnixTransport::new(
            socket.clone(),
            peer.clone(),
            TransportOptions::default(),
        )),
    };
    // Every server request records whether the server answered (the tray's "unreachable", and
    // the status's `server_reachable`, as on Linux).
    let reach = Reachability::default();
    let transport = Tracked::new(transport, reach.clone());
    let store = Store::new(paths.data_dir.clone(), paths.runtime_dir.clone());
    // TPM device key + quick unlock when PCP has a TPM 2.0, else the software key and the master
    // password only (crate::parts). Security keys through webauthn.dll (crate::keys).
    let (parts, tpm) =
        crate::parts::platform_parts(&store, Arc::new(crate::keys::WinSecurityKeys::new()));
    let boot_id = boot_id()?;
    let logon_end = LogonEnd(store.clone(), parts.quick.clone());
    crate::parts::startup_cleanup(&store, &boot_id, tpm);
    let backend = DaemonBackend::new(transport, store, parts, boot_id)?;
    start_rescue_notices(backend.rescue_notices());
    let daemon = Arc::new(Daemon::new(
        backend,
        pvault_daemon::daemon::startup_lock_policy(config.lock),
        Arc::new(BootClock),
    ));
    // The account theme cached on this device (the screens before an unlock).
    daemon.set_theme_cache(pvault_daemon::theme_cache::ThemeCache::new(
        paths.data_dir.clone(),
    ));
    daemon.set_reachability(reach.clone());
    // "Start with Windows" (board 18): the same Run value as `--install`.
    match std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
    {
        Some(exe) => daemon.set_autostart(Arc::new(crate::autostart::Autostart::new(
            crate::autostart::HkcuRun,
            exe,
        ))),
        None => tracing::warn!("own path unknown: start at logon can't be changed from the app"),
    }
    // Say honestly what isn't there: the UIs show module status. The session window sets the
    // "logind" status (screen lock / suspend watching) to Running once it is registered.
    daemon.set_logind_status(ModuleStatus::Unavailable(
        "Windows session notifications not registered yet".into(),
    ));
    daemon.set_secret_service_status(ModuleStatus::Unavailable("Linux only".into()));
    daemon.set_ssh_agent_status(ModuleStatus::Unavailable("not built on Windows yet".into()));
    tracing::info!(
        pipe = listener.name(),
        server = ?match &config.server {
            ServerEndpoint::Https { origin } => origin.clone(),
            ServerEndpoint::Unix { socket, .. } => format!("dev unix:{}", socket.display()),
        },
        "pvault-winsvc listening"
    );

    // Background sync while unlocked (keeps the 5-minute token fresh, api.md §4.8).
    let d = daemon.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(BACKGROUND_SYNC);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            d.sync_now().await;
        }
    });

    // Idle / MP-age timers.
    let d = daemon.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(TICK);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            d.tick();
        }
    });

    // Session owner: lock events, --stop, the vault window on demand, the tray.
    let (stop_tx, mut stop_rx) = mpsc::unbounded_channel::<Stop>();
    let own_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let auto_open = launch::enabled(std::env::var(launch::ENV).ok().as_deref());
    let launcher = Arc::new(DesktopLauncher::new(
        own_dir.as_deref().unwrap_or(Path::new(".")),
        auto_open && own_dir.is_some(),
    ));
    if own_dir.is_none() {
        tracing::warn!("own directory unknown: the vault window won't open by itself");
    }
    start_window_nudge(&daemon, &launcher);
    // Browser pairing (D65, D103): the native-messaging requests, and the browser's "Open the app".
    let nm = pvault_daemon::nm::install(&daemon, &paths.data_dir);
    let l = launcher.clone();
    nm.set_open_window(Arc::new(move || l.open(Why::User)));
    start_stop_event(&stop_tx);
    let mut window = start_session_window(&daemon, &reach, &launcher, &stop_tx, logon_end);

    let events = daemon.events_sender();
    let cfg = ConnConfig::for_current_user();
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // Ctrl+C only matters when started from a console (development).
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let result = loop {
        let accepted = tokio::select! {
            _ = &mut ctrl_c => {
                tracing::info!("ctrl-c");
                break Ok(());
            }
            why = stop_rx.recv() => {
                tracing::info!(?why, "stopping");
                break Ok(());
            }
            r = listener.accept() => match r {
                Ok(a) => a,
                Err(e) => break Err(e),
            },
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            tracing::warn!("too many ipc connections; dropping one");
            continue;
        };
        let handler = daemon.clone();
        let events = events.subscribe();
        let pid = i32::try_from(accepted.pid).ok();
        tokio::spawn(async move {
            // The pipe listener checked the client's token (our user, not sandboxed); uid 0 is a
            // placeholder.
            let peer = (0, pid);
            if let Err(e) = serve_verified(
                accepted.pipe,
                peer,
                handler,
                events,
                cfg,
                ServeOptions::default(),
            )
            .await
            {
                tracing::info!(error = %e, "ipc connection ended");
            }
            drop(permit);
        });
    };
    // Every exit path locks (an accept error too).
    daemon.lock(LockReason::Shutdown);
    if let Some(w) = window.as_mut() {
        w.close();
    }
    tracing::info!("pvault-winsvc stopped");
    result.map_err(Into::into)
}
