//! `pvault-desktop`: the Linux window of Password Vault (iced 0.14, D9). A pure UI over the daemon's
//! IPC (`pvault-native::ipc`): every flow runs in `pvault-daemon`; this crate only shows state,
//! collects input and answers the daemon's prompts. See `TESTING.md` for the desktop checklist.

#![forbid(unsafe_code)]
// A window program: without this Windows opens a console next to it (from the tray and the Start
// menu), and closing that console closes the vault window.
#![windows_subsystem = "windows"]

mod app;
mod clipboard;
mod ipc;
mod kit_print;
#[cfg(unix)]
mod launch;
mod open;
mod portal;
mod prompt;
mod qr_read;
mod screens;
mod secret_input;
mod strength;
mod widgets;

fn main() -> iced::Result {
    // Windows (P9A-4): process mitigations, no crash dumps. No arbitrary code guard (wgpu, GPU
    // drivers). DLL search is System32-only after this: vulkan-1.dll, d3d12.dll, dxgi.dll,
    // d3dcompiler_47.dll and opengl32.dll are there, and GPU drivers are loaded by full path.
    #[cfg(windows)]
    let hardening = pvault_win::harden::harden_process(false);
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--clipboard-test") {
        let secs = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(30);
        if let Err(e) = clipboard::selftest(secs) {
            eprintln!("clipboard test failed: {e}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("--version") {
        println!("pvault-desktop {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("PVAULT_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    #[cfg(windows)]
    tracing::debug!(?hardening, "process hardening");
    // `--open <screen>`: start there, or switch the running window to it (open.rs).
    let open = open::from_args(&args);
    // D67 (Linux): the daemon starts the window on a socket pair it serves as the owner
    // connection (`--daemon-fd 0`). Started any other way (a launcher entry, a terminal), this
    // process asks the daemon to start its own window and exits; `--direct`, or a daemon that
    // can't, opens as before.
    #[cfg(unix)]
    match launch::mode(&args) {
        launch::Mode::Daemon => match pvault_native::desktop::take_daemon_stdin() {
            Ok(s) => ipc::set_daemon_stream(s),
            Err(e) => {
                eprintln!("pvault-desktop: --daemon-fd: {e}");
                std::process::exit(2);
            }
        },
        launch::Mode::AskDaemon => {
            if launch::ask_daemon(open) {
                return Ok(());
            }
        }
        launch::Mode::Direct => {}
    }
    if let Some(route) = open {
        open::set_initial(route);
    }
    // One window per session (docs/linux-tray.md): a second start focuses the first and exits.
    let _instance = match single_instance(open) {
        Some(lock) => lock,
        None => return Ok(()),
    };
    // The bundled fonts (pvault-ui: Space Grotesk for the UI, Fira Code for exact text); Space
    // Grotesk is the default, so nothing depends on what fontconfig has installed.
    let mut application = iced::application(app::App::boot, app::App::iced_update, app::App::view);
    for font in pvault_ui::fonts::ALL {
        application = application.font(font);
    }
    application
        .default_font(pvault_ui::fonts::UI)
        // The icons are canvas paths (pvault-ui); MSAA keeps their edges smooth on wgpu.
        .antialiasing(true)
        .title("Password Vault")
        .theme(|_: &app::App| pvault_ui::theme())
        .subscription(app::App::subscription)
        .window(iced::window::Settings {
            size: iced::Size::new(1100.0, 720.0),
            // The app closes itself: it asks about unsaved changes first.
            exit_on_close_request: false,
            platform_specific: iced::window::settings::PlatformSpecific {
                #[cfg(not(windows))]
                application_id: pvault_native::desktop::APP_ID.into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .run()
}

/// Takes the window's instance lock. `None`: another window runs (it was asked to come to the
/// front) and this process should exit. An error with the lock itself doesn't stop the window.
fn single_instance(
    open: Option<screens::Route>,
) -> Option<Option<pvault_native::desktop::InstanceLock>> {
    use pvault_native::desktop::{Acquired, FocusTarget, InstanceLock, focus};
    let paths = match pvault_native::paths::Paths::from_env() {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "no runtime dir: single-window check skipped");
            return Some(None);
        }
    };
    match InstanceLock::acquire(&paths) {
        Ok(Acquired::First(lock)) => Some(Some(lock)),
        Ok(Acquired::Running(pid)) => {
            if let Some(route) = open
                && let Err(e) = open::write_request(&paths.runtime_dir, route)
            {
                eprintln!(
                    "Password Vault is already open (could not ask it to switch screens: {e})"
                );
            }
            match focus(FocusTarget::from_pid(pid)) {
                Ok(()) => {}
                Err(e) => eprintln!("Password Vault is already open (could not focus it: {e})"),
            }
            None
        }
        Err(e) => {
            tracing::warn!(error = %e, "single-window lock failed; opening anyway");
            Some(None)
        }
    }
}
