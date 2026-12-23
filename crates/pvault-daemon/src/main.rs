//! `pvault-daemon`: the Linux session owner.
//!
//! ```text
//! pvault-daemon [--version]
//! ```
//!
//! Runs as a systemd **user** service (`crates/pvault-daemon/systemd/pvault-daemon.service`). Owns
//! the unlocked session, the IPC socket `$XDG_RUNTIME_DIR/pvault/daemon.sock`, the D22 lock policy
//! (idle, screen lock and suspend via logind, MP age), the Secret Service on the session bus and
//! the ssh-agent at `$XDG_RUNTIME_DIR/pvault/ssh-agent.sock`, the unlock nudge, the hotkey fill, and starts the prompt
//! overlay (`pvault-picker --prompt-overlay`) for approvals. Later: native messaging.
//! Logs go to stderr (the journal under systemd), never with secrets; `PVAULT_LOG` sets the filter.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use pvault_native::config::ClientConfig;
use pvault_native::ipc::LockReason;
use pvault_native::paths::Paths;
use tokio::sync::mpsc;

use pvault_daemon::backend::KEYRING_INDEX;
use pvault_daemon::backend::{
    AnyTransport, BACKGROUND_SYNC, DaemonBackend, DaemonTransport as DaemonTransportBound,
    SessionFill, Store, read_boot_id,
};
use pvault_daemon::bridge::{self, LockWatch};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::fill::FillPolicy;
use pvault_daemon::notify::Notices;
use pvault_daemon::nudge::{self, Nudge};
use pvault_daemon::overlay::ProcessLauncher;
use pvault_daemon::panel::{PanelLauncher, SystemPanelHooks};
use pvault_daemon::ssh_agent::{AgentConfig, AgentSocket};
use pvault_daemon::tray::launch::{Launcher, SystemLauncher, exe_dir};
use pvault_daemon::tray::reach::{Reachability, Tracked};
use pvault_daemon::tray::{self, Tray};
use pvault_daemon::{listen, logind, session_env};
use pvault_native::config::ServerEndpoint;
use pvault_native::ipc::ModuleStatus;
use pvault_native::transport::{HttpsTransport, TransportOptions, UnixTransport};

/// How often the idle / MP-age timers are checked.
const TICK: Duration = Duration::from_secs(5);
/// Retry delay when the system bus is unavailable.
const LOGIND_RETRY: Duration = Duration::from_secs(30);

fn init_logging() {
    let filter = std::env::var("PVAULT_LOG").unwrap_or_else(|_| "info".into());
    let builder = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_ansi(false)
        .with_writer(std::io::stderr);
    // Under systemd the journal timestamps every line already.
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        builder.without_time().init();
    } else {
        builder.init();
    }
}

/// No core dumps, no ptrace by other processes of this user: the process holds keys (TM-R19).
fn harden_process() {
    let _ = rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    );
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        tracing::warn!(error = %e, "could not mark the process non-dumpable");
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
}

fn main() -> ExitCode {
    if let Some(a) = std::env::args().nth(1) {
        if a == "--version" {
            println!("pvault-daemon {}", pvault_native::VERSION);
            return ExitCode::SUCCESS;
        }
        eprintln!("usage: pvault-daemon [--version]");
        return ExitCode::from(2);
    }
    init_logging();
    harden_process();
    if rustix::process::geteuid().is_root() {
        tracing::error!("refusing to run as root; this is a per-user service");
        return ExitCode::from(1);
    }
    let paths = match Paths::from_env() {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "paths");
            return ExitCode::from(1);
        }
    };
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
        Err(e) => {
            tracing::error!(error = %e, "pvault-daemon stopped");
            ExitCode::from(1)
        }
    }
}

async fn run(paths: Paths, config: ClientConfig) -> Result<(), Box<dyn std::error::Error>> {
    let mut instance = listen::bind(&paths)?;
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
    // Every server request records whether the server answered (the tray's "unreachable").
    let reach = Reachability::default();
    let transport = Tracked::new(transport, reach.clone());
    let store = Store::new(paths.data_dir.clone(), paths.runtime_dir.clone());
    // YubiKeys through libfido2 (feature `ctap`), else every ceremony says "not built in".
    #[cfg(feature = "ctap")]
    let keys: Arc<dyn pvault_daemon::backend::SecurityKeys> =
        Arc::new(pvault_daemon::backend::ctap::CtapKeys::system());
    #[cfg(not(feature = "ctap"))]
    let keys = pvault_daemon::backend::BackendParts::default().keys;
    #[cfg(feature = "tpm")]
    let (parts, approval) = pvault_daemon::backend::tpm::platform_parts_with_approval(&store, keys);
    #[cfg(not(feature = "tpm"))]
    let parts = pvault_daemon::backend::BackendParts {
        keys,
        ..Default::default()
    };
    let backend = DaemonBackend::new(transport, store, parts, read_boot_id()?)?;
    // IP-4: the TPM approval key (crypto §26.5), on the same TPM as the device key.
    #[cfg(feature = "tpm")]
    backend.set_approval_keys(approval);
    // D114: approvals and passkeys take a fingerprint too, where the install policy says so.
    #[cfg(target_os = "linux")]
    backend.set_fingerprint_reader(Arc::new(pvault_daemon::fprintd::Fprintd::system()));
    // The session's variables come from the user manager at each GUI start, not from the daemon's
    // own environment: the daemon may start before the session imports them (session_env.rs).
    session_env::install(Arc::new(session_env::SystemdManager));
    // Hotkey fill (docs/linux-fill.md): only under Hyprland; it starts at the first fill request
    // that finds the session.
    backend.set_fill(Arc::new(SessionFill::new(FillPolicy::default())));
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
    // Approvals go to the prompt overlay (`pvault-picker --prompt-overlay`, a floating dialog
    // window started on demand); without a Wayland session each approval says why and goes to the
    // vault window.
    match ProcessLauncher::next_to_current_exe(&daemon) {
        Ok(l) => {
            tracing::info!(program = %l.program().display(), "prompt overlay");
            daemon.set_overlay_launcher(Arc::new(l));
        }
        Err(e) => tracing::warn!(error = %e, "prompt overlay off: own path unknown"),
    }

    // Secret Service and ssh-agent (bridge.rs). Neither may stop the daemon: failures are logged
    // and shown in the status.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let lock_watch = LockWatch::start(&daemon);
    let session_bus = zbus::Connection::session().await;
    let paste_bus = session_bus.as_ref().ok().cloned();
    // D67: every window the daemon starts is served as the owner connection (crate::window).
    let window_server = match pvault_daemon::window::server_for(&daemon) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!(error = %e, "vault windows start without a daemon connection");
            None
        }
    };
    start_nudge(
        &lock_watch,
        &paths,
        session_bus.as_ref().ok(),
        window_server.clone(),
    );
    if let Ok(conn) = &session_bus {
        // D123: what fails where nobody would see it: the sync, an app's keyring save, an ssh sign-in.
        pvault_daemon::sync_notice::start(daemon.clone(), conn.clone());
        lock_watch.set_notices(Notices::start(conn.clone()));
        // D119: this computer's rescue copy is no longer kept up to date.
        pvault_daemon::rescue_notice::start(conn.clone(), daemon.backend().rescue_notices());
    }
    let _secret_service = match session_bus {
        Ok(conn) => {
            bridge::start_secret_service(
                &daemon,
                &lock_watch,
                conn,
                Some(paths.data_dir.join(KEYRING_INDEX)),
            )
            .await
        }
        Err(e) => {
            tracing::warn!(error = %e, "no session bus: Secret Service and keyring import are off");
            daemon.set_secret_service_status(ModuleStatus::Unavailable(format!(
                "no session bus: {e}"
            )));
            None
        }
    };
    // Install-policy option 37: a build without the ssh-agent doesn't open its socket.
    let ssh_socket = if pvault_core::policy::COMPILED.ssh_agent {
        Some(AgentSocket::bind(&paths))
    } else {
        tracing::info!("ssh-agent off by this installation's policy");
        daemon.set_ssh_agent_status(ModuleStatus::Off);
        None
    };
    match ssh_socket
        .into_iter()
        .next()
        .map_or(Ok(None), |r| r.map(Some))
    {
        Ok(None) => {}
        Ok(Some(socket)) => {
            let mut rx = stop_rx.clone();
            bridge::start_ssh_agent(
                &daemon,
                &lock_watch,
                socket,
                AgentConfig::default(),
                async move {
                    let _ = rx.wait_for(|stop| *stop).await;
                },
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "ssh-agent socket");
            daemon.set_ssh_agent_status(ModuleStatus::Unavailable(e.to_string()));
        }
    }
    // The tray icon (docs/linux-tray.md). Optional: no session bus or no tray host is fine.
    let _tray = start_tray(&daemon, &reach, &paths, window_server).await;
    // D65: the browser extension paired with this daemon (native-messaging protocol v2).
    let _nm = pvault_daemon::nm::install(&daemon, &paths.data_dir);
    // D72: Paste (the socket, the list, notifications, auto-copy, clipboard sync; docs/linux-paste.md).
    // Install-policy option 36: a build without Paste doesn't start it.
    if pvault_core::policy::COMPILED.paste {
        start_paste(&daemon, &config, paste_bus)?;
    } else {
        tracing::info!("Paste off by this installation's policy");
    }
    tracing::info!(
        socket = %instance.socket.display(),
        server = ?match &config.server {
            ServerEndpoint::Https { origin } => origin.clone(),
            ServerEndpoint::Unix { socket, .. } => format!("dev unix:{}", socket.display()),
        },
        "pvault-daemon listening"
    );

    // Background sync while unlocked (keeps the 5-minute token fresh, api.md §4.8).
    let d = daemon.clone();
    tokio::spawn(async move { d.sync_loop(BACKGROUND_SYNC).await });

    // Timers.
    let d = daemon.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(TICK);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            d.tick();
        }
    });

    // logind (TM-R47): reconnects if the system bus goes away. While it is away the status says so
    // (`SessionStatus::logind`, P3A-7) and the UIs warn.
    let (tx, mut rx) = mpsc::channel(8);
    let d = daemon.clone();
    tokio::spawn(async move {
        loop {
            match logind::run(tx.clone()).await {
                Ok(()) => return,
                Err(e) => {
                    tracing::error!(error = %e, "logind unavailable: screen-lock and suspend locking are OFF until it returns (TM-R47)");
                    d.set_logind_status(ModuleStatus::Unavailable(format!(
                        "logind unavailable ({e}): the vault does not lock with the screen or before sleep"
                    )));
                }
            }
            tokio::time::sleep(LOGIND_RETRY).await;
        }
    });
    let d = daemon.clone();
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if matches!(ev, logind::LogindEvent::Watching) {
                d.set_logind_status(ModuleStatus::Running);
            }
            if let Some(reason) = logind::lock_reason(&ev, &d.policy()) {
                d.lock(reason);
            }
            if let logind::LogindEvent::Suspending { done } = ev {
                let _ = done.send(());
            }
        }
    });

    let events = daemon.events_sender();
    let shutdown = async {
        use tokio::signal::unix::{SignalKind, signal};
        match (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            _ => std::future::pending::<()>().await,
        }
    };
    listen::serve(&mut instance, daemon.clone(), events, shutdown).await?;
    let _ = stop_tx.send(true);
    daemon.lock(LockReason::Shutdown);
    tracing::info!("pvault-daemon stopped");
    Ok(())
}

/// Installs the paste service: its socket over the same pinned server as every request, the
/// session's clipboard, and freedesktop notifications when there is a session bus.
fn start_paste<B: DaemonTransportBound>(
    daemon: &Arc<Daemon<DaemonBackend<B>>>,
    config: &ClientConfig,
    bus: Option<zbus::Connection>,
) -> Result<(), Box<dyn std::error::Error>> {
    use pvault_daemon::paste::notify::{FdoNotifier, NoNotifier, PasteNotifier};
    use pvault_daemon::paste::socket::{Dialer, TransportDialer};
    use pvault_daemon::paste::{PasteParts, PasteService, clip::WlPasteClipboard};
    let dialer: Arc<dyn Dialer> = Arc::new(match &config.server {
        ServerEndpoint::Https { origin } => {
            TransportDialer::Https(HttpsTransport::new(origin, TransportOptions::default())?)
        }
        ServerEndpoint::Unix { socket, peer } => TransportDialer::Unix(UnixTransport::new(
            socket.clone(),
            peer.clone(),
            TransportOptions::default(),
        )),
    });
    let (tx, rx) = mpsc::unbounded_channel();
    let notifier: Arc<dyn PasteNotifier> = match bus {
        Some(conn) => Arc::new(FdoNotifier::start(conn, tx)),
        None => Arc::new(NoNotifier),
    };
    PasteService::install(
        daemon,
        PasteParts {
            dialer,
            clipboard: Arc::new(WlPasteClipboard),
            notifier,
            actions: Some(rx),
        },
    );
    Ok(())
}

/// Starts the unlock nudge (window + notification when an app waits for the locked vault) unless
/// `PVAULT_UNLOCK_NUDGE=off`. The window part needs a Wayland session, the notification part the
/// session bus; with neither, callers wait silently.
fn start_nudge(
    lock_watch: &LockWatch,
    paths: &Paths,
    bus: Option<&zbus::Connection>,
    window_server: Option<Arc<pvault_daemon::window::WindowServer>>,
) {
    if !nudge::enabled(std::env::var(nudge::ENV).ok().as_deref()) {
        tracing::info!("unlock nudge off ({})", nudge::ENV);
        return;
    }
    // The window part checks for a Wayland session each time it opens (session_env.rs).
    let window: Option<Arc<dyn Launcher>> = match exe_dir() {
        None => {
            tracing::info!("unlock nudge: the window won't open: own directory unknown");
            None
        }
        Some(bin_dir) => {
            let mut l = SystemLauncher::new(paths.clone(), bin_dir);
            if let Some(s) = window_server {
                l = l.with_window_server(s);
            }
            Some(Arc::new(l))
        }
    };
    if bus.is_none() {
        tracing::info!("unlock nudge: no session bus, no notifications");
    }
    if window.is_none() && bus.is_none() {
        return;
    }
    lock_watch.set_nudge(Nudge::start(
        lock_watch.keyring_state(),
        window,
        bus.cloned(),
    ));
}

/// Starts the tray unless `PVAULT_TRAY=off`. Failures are logged; the daemon runs on without it.
async fn start_tray<B: pvault_daemon::daemon::Backend>(
    daemon: &Arc<Daemon<B>>,
    reach: &Reachability,
    paths: &Paths,
    window_server: Option<Arc<pvault_daemon::window::WindowServer>>,
) -> Option<Tray> {
    if !tray::enabled(std::env::var("PVAULT_TRAY").ok().as_deref()) {
        tracing::info!("tray off (PVAULT_TRAY)");
        return None;
    }
    let Some(bin_dir) = exe_dir() else {
        tracing::warn!("tray off: can't find the daemon's own directory");
        return None;
    };
    let mut window = SystemLauncher::new(paths.clone(), bin_dir.clone());
    if let Some(s) = window_server {
        window = window.with_window_server(s);
    }
    // D67: a window started by hand asks the daemon to start its own (Request::OpenWindow).
    daemon.set_window_opener(Arc::new(window.clone()));
    // The quick-use panel on the left click (pvault-picker --tray-panel, socket pair); its copies,
    // "open the app" and "show the prompt" are done by the daemon.
    daemon.set_panel_hooks(Arc::new(SystemPanelHooks::new(window.clone())));
    let panel = Arc::new(PanelLauncher::system(daemon, &bin_dir));
    let launcher = Arc::new(window.with_panel(panel));
    match Tray::start(
        daemon.clone(),
        reach.clone(),
        launcher,
        zbus::connection::Builder::session(),
        tray::user_icon_dir(|k| std::env::var_os(k)),
    )
    .await
    {
        Ok(t) => Some(t),
        Err(e) => {
            tracing::warn!(error = %e, "tray off: no session bus");
            None
        }
    }
}
