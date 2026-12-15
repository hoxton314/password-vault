//! The graphical session's variables for the daemon's GUI children (the prompt window, the tray
//! panel, the vault window) and for its own Hyprland / Wayland clients (hotkey fill, focus).
//!
//! **Why not the daemon's own environment.** The daemon starts with the user manager (linger,
//! `default.target`), often **before** Hyprland's autostart runs `systemctl --user
//! import-environment`; its own environment then has no `WAYLAND_DISPLAY` for the whole boot. On
//! The desktop `graphical-session.target` never activates (greetd → start-hyprland, no uwsm), so the unit
//! can't wait for it either. So each time the daemon is about to start a GUI process or talk to the
//! compositor it reads the user manager's **current** environment over D-Bus
//! (`org.freedesktop.systemd1` `Manager.Environment`, what `systemctl --user show-environment`
//! prints) and passes the result to the child explicitly. The daemon's own process environment is
//! never changed.
//!
//! **Allow-list.** Only [`SESSION_VARS`] come through; everything else in the manager's
//! environment is ignored. Each value is checked: `WAYLAND_DISPLAY` must name a socket of ours in
//! `$XDG_RUNTIME_DIR` (a single name, not a path), `HYPRLAND_INSTANCE_SIGNATURE` a single path
//! component whose `hypr/<sig>/.socket.sock` exists, the others short plain words. A value that
//! fails is left out, and removed from the child. Only when the manager can't be read at all does
//! the daemon's own environment stand in (checked the same way). `XDG_RUNTIME_DIR` is always the
//! daemon's own (systemd sets it).
//!
//! **The compositor is pinned** (audit run 1, major threat 2). Any same-uid process can change the
//! manager's environment (`systemctl --user set-environment WAYLAND_DISPLAY=…`) and point it at a
//! socket of its own: a Wayland proxy would then see the next owner window, prompt or panel, inject
//! input and read its buffers. There is no safer source for the value: Hyprland publishes it only
//! through that same environment (its own `/proc/<pid>/environ` is its start environment, which
//! lacks it), and logind doesn't record it. So the value is still read there, but the program
//! serving the socket (its peer's `/proc/<pid>/exe`) is remembered the first time a valid value is
//! seen in this daemon run, and a later value is used only if the same program serves it (a
//! restarted Hyprland is the same program; a proxy isn't). A mismatch is logged and treated as no
//! Wayland session. This narrows, not closes, the same-uid residual (C-1): a process that wins the
//! race before the first import, or that runs the compositor binary itself, isn't caught.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// The variables taken from the user manager's environment.
pub const SESSION_VARS: [&str; 5] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "HYPRLAND_INSTANCE_SIGNATURE",
];

/// How long one read of the manager's environment may take before the daemon's own is used.
const READ_TIMEOUT: Duration = Duration::from_secs(2);

/// The checked session variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionEnv {
    vars: BTreeMap<&'static str, OsString>,
    runtime_dir: Option<PathBuf>,
}

impl SessionEnv {
    /// Builds the variables from the manager's `KEY=VALUE` list, each checked; `None` (it couldn't
    /// be read): from the daemon's own environment (`own`), checked the same way.
    pub fn resolve(manager: Option<&[String]>, own: impl Fn(&str) -> Option<OsString>) -> Self {
        let runtime_dir = own("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());
        let from_manager = |key: &str| -> Option<OsString> {
            manager?.iter().rev().find_map(|line| {
                let (k, v) = line.split_once('=')?;
                (k == key).then(|| OsString::from(v))
            })
        };
        let mut vars = BTreeMap::new();
        for key in SESSION_VARS {
            let ok = |v: &OsString| valid(key, v, runtime_dir.as_deref());
            let v = match manager {
                Some(_) => from_manager(key),
                None => own(key),
            };
            if let Some(v) = v.filter(ok) {
                vars.insert(key, v);
            }
        }
        Self { vars, runtime_dir }
    }

    /// A variable: one of [`SESSION_VARS`] (checked), or `XDG_RUNTIME_DIR` (the daemon's own).
    /// Anything else is `None`.
    pub fn get(&self, key: &str) -> Option<OsString> {
        if key == "XDG_RUNTIME_DIR" {
            return self.runtime_dir.clone().map(PathBuf::into_os_string);
        }
        self.vars.get(key).cloned()
    }

    /// Whether there is a Wayland session to show a window in.
    pub fn has_wayland(&self) -> bool {
        self.vars.contains_key("WAYLAND_DISPLAY")
    }

    /// The Wayland socket's path (`$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`), checked.
    pub fn wayland_socket(&self) -> Option<PathBuf> {
        Some(
            self.runtime_dir
                .as_ref()?
                .join(self.vars.get("WAYLAND_DISPLAY")?),
        )
    }

    /// Sets the session variables on `cmd`: removes every one of [`SESSION_VARS`] first (a stale
    /// value from the daemon's own environment must not leak), then sets the checked ones.
    pub fn apply(&self, cmd: &mut Command) {
        for k in SESSION_VARS {
            cmd.env_remove(k);
        }
        for (k, v) in &self.vars {
            cmd.env(k, v);
        }
    }

    /// The short form for logs: which variables are present (never their values).
    pub fn summary(&self) -> String {
        if self.vars.is_empty() {
            return "none".into();
        }
        self.vars.keys().copied().collect::<Vec<_>>().join(" ")
    }
}

/// Why a window can't open with `env`, if it can't.
pub fn missing_wayland(env: &SessionEnv) -> Option<String> {
    (!env.has_wayland()).then(|| {
        "no Wayland session yet (the user manager's environment has no WAYLAND_DISPLAY with a \
         socket in $XDG_RUNTIME_DIR; the session's `systemctl --user import-environment` adds it, \
         and the daemon checks again each time)"
            .to_owned()
    })
}

fn plain_word(v: &str, extra: &[char]) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-') || extra.contains(&c))
}

fn single_component(v: &str) -> bool {
    !v.is_empty() && v != "." && v != ".." && !v.contains('/') && v.len() <= 255
}

fn is_our_socket(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|md| {
        md.file_type().is_socket() && md.uid() == rustix::process::geteuid().as_raw()
    })
}

/// Whether `value` is acceptable for `key`.
fn valid(key: &str, value: &OsString, runtime: Option<&Path>) -> bool {
    let Some(v) = value.to_str() else {
        return false;
    };
    match key {
        "WAYLAND_DISPLAY" => {
            single_component(v) && runtime.is_some_and(|r| is_our_socket(&r.join(v)))
        }
        "HYPRLAND_INSTANCE_SIGNATURE" => {
            plain_word(v, &['.'])
                && single_component(v)
                && runtime
                    .is_some_and(|r| is_our_socket(&r.join("hypr").join(v).join(".socket.sock")))
        }
        // ":0", ":1.0", "localhost:10.0".
        "DISPLAY" => v.split_once(':').is_some_and(|(host, screen)| {
            (host.is_empty() || plain_word(host, &['.']))
                && plain_word(screen, &['.'])
                && screen.chars().all(|c| c.is_ascii_digit() || c == '.')
        }),
        // "Hyprland", "GNOME:GNOME", "wayland".
        "XDG_CURRENT_DESKTOP" | "XDG_SESSION_TYPE" => plain_word(v, &[':']),
        _ => false,
    }
}

/// Reads the user manager's environment (`KEY=VALUE` lines).
pub trait ManagerEnv: Send + Sync + 'static {
    /// The manager's environment now.
    fn environment(&self) -> Result<Vec<String>, String>;
}

/// The systemd user manager over the session bus.
pub struct SystemdManager;

impl ManagerEnv for SystemdManager {
    fn environment(&self) -> Result<Vec<String>, String> {
        // Callers may be on a tokio worker or a plain thread: read on a thread of its own with its
        // own small runtime, so this never blocks inside an async task's executor.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("pvault-session-env".into())
            .spawn(move || {
                let r = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())
                    .and_then(|rt| {
                        rt.block_on(async {
                            tokio::time::timeout(READ_TIMEOUT, read_manager_env())
                                .await
                                .map_err(|_| "the user manager didn't answer".to_owned())?
                        })
                    });
                let _ = tx.send(r);
            })
            .map_err(|e| e.to_string())?;
        rx.recv_timeout(READ_TIMEOUT + Duration::from_millis(500))
            .map_err(|_| "the user manager didn't answer".to_owned())?
    }
}

async fn read_manager_env() -> Result<Vec<String>, String> {
    let conn = zbus::Connection::session()
        .await
        .map_err(|e| format!("session bus: {e}"))?;
    let proxy = zbus::Proxy::new(
        &conn,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await
    .map_err(|e| format!("systemd: {e}"))?;
    proxy
        .get_property::<Vec<String>>("Environment")
        .await
        .map_err(|e| format!("systemd Environment: {e}"))
}

static SOURCE: OnceLock<Arc<dyn ManagerEnv>> = OnceLock::new();
static LAST: Mutex<Option<String>> = Mutex::new(None);
static COMPOSITOR: Mutex<Option<PathBuf>> = Mutex::new(None);

/// The program serving the unix socket `sock` (`/proc/<peer pid>/exe`, without a ` (deleted)`
/// suffix after an upgrade), if it can be told.
fn socket_server(sock: &Path) -> Option<PathBuf> {
    let s = std::os::unix::net::UnixStream::connect(sock).ok()?;
    let cred = rustix::net::sockopt::socket_peercred(&s).ok()?;
    let exe = std::fs::read_link(format!("/proc/{}/exe", cred.pid.as_raw_nonzero())).ok()?;
    let text = exe.to_str()?;
    Some(PathBuf::from(
        text.strip_suffix(" (deleted)").unwrap_or(text),
    ))
}

/// Keeps `env`'s `WAYLAND_DISPLAY` and `HYPRLAND_INSTANCE_SIGNATURE` only if their sockets are
/// served by the program `pin` remembers (remembering it on the first valid value). `server` tells
/// who serves a socket. Hyprland serves both from one process, so one pin covers both: a fake IPC
/// socket would otherwise feed hotkey fill a fake active window and layer list (review of this fix).
fn pin_compositor(
    mut env: SessionEnv,
    pin: &mut Option<PathBuf>,
    server: impl Fn(&Path) -> Option<PathBuf>,
) -> SessionEnv {
    let hypr = env
        .runtime_dir
        .as_ref()
        .zip(env.vars.get("HYPRLAND_INSTANCE_SIGNATURE"))
        .map(|(r, sig)| r.join("hypr").join(sig).join(".socket.sock"));
    for (key, sock) in [
        ("WAYLAND_DISPLAY", env.wayland_socket()),
        ("HYPRLAND_INSTANCE_SIGNATURE", hypr),
    ] {
        let Some(sock) = sock else { continue };
        match (pin.as_ref(), server(&sock)) {
            (None, Some(exe)) => {
                tracing::info!(compositor = %exe.display(), "compositor remembered");
                *pin = Some(exe);
            }
            (Some(want), Some(exe)) if *want == exe => {}
            (want, got) => {
                tracing::warn!(
                    var = key,
                    expected = ?want.map(|p| p.display().to_string()),
                    serving = ?got.map(|p| p.display().to_string()),
                    "names a socket the compositor doesn't serve; not used"
                );
                env.vars.remove(key);
            }
        }
    }
    env
}

/// Installs where [`current`] reads the manager's environment (once, at start). Without it (tests)
/// only the daemon's own environment is used.
pub fn install(source: Arc<dyn ManagerEnv>) {
    let _ = SOURCE.set(source);
}

/// The session variables now: the manager's current environment, checked, with the daemon's own
/// as the fallback. Blocking (a D-Bus round trip, at most a few seconds when the bus hangs).
pub fn current() -> SessionEnv {
    let manager = SOURCE.get().map(|s| s.environment());
    let env = match &manager {
        Some(Ok(lines)) => SessionEnv::resolve(Some(lines), |k| std::env::var_os(k)),
        Some(Err(e)) => {
            tracing::debug!(error = %e, "user manager environment unreadable; using the daemon's own");
            SessionEnv::resolve(None, |k| std::env::var_os(k))
        }
        None => SessionEnv::resolve(None, |k| std::env::var_os(k)),
    };
    let env = {
        let mut pin = COMPOSITOR.lock().unwrap_or_else(|e| e.into_inner());
        pin_compositor(env, &mut pin, socket_server)
    };
    // Log when what's present changes (names only, never values).
    let summary = env.summary();
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.as_deref() != Some(summary.as_str()) {
        tracing::info!(vars = %summary, "graphical session variables");
        *last = Some(summary);
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    struct Rig {
        dir: tempfile::TempDir,
        _socks: Vec<UnixListener>,
    }

    impl Rig {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let wl = UnixListener::bind(dir.path().join("wayland-1")).unwrap();
            std::fs::create_dir_all(dir.path().join("hypr/abc_123")).unwrap();
            let hy = UnixListener::bind(dir.path().join("hypr/abc_123/.socket.sock")).unwrap();
            std::fs::write(dir.path().join("not-a-socket"), b"").unwrap();
            Self {
                dir,
                _socks: vec![wl, hy],
            }
        }

        fn own(&self) -> impl Fn(&str) -> Option<OsString> + '_ {
            move |k| match k {
                "XDG_RUNTIME_DIR" => Some(self.dir.path().as_os_str().to_owned()),
                _ => None,
            }
        }
    }

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn takes_the_allow_listed_session_vars_from_the_manager() {
        let rig = Rig::new();
        let m = lines(&[
            "HOME=/home/x",
            "PATH=/evil",
            "LD_PRELOAD=/tmp/x.so",
            "WAYLAND_DISPLAY=wayland-1",
            "DISPLAY=:1",
            "XDG_CURRENT_DESKTOP=Hyprland",
            "XDG_SESSION_TYPE=wayland",
            "HYPRLAND_INSTANCE_SIGNATURE=abc_123",
        ]);
        let env = SessionEnv::resolve(Some(&m), rig.own());
        assert!(env.has_wayland());
        assert_eq!(env.get("WAYLAND_DISPLAY"), Some("wayland-1".into()));
        assert_eq!(env.get("DISPLAY"), Some(":1".into()));
        assert_eq!(
            env.get("HYPRLAND_INSTANCE_SIGNATURE"),
            Some("abc_123".into())
        );
        assert_eq!(env.wayland_socket(), Some(rig.dir.path().join("wayland-1")));
        // Nothing outside the allow-list.
        for k in ["PATH", "LD_PRELOAD", "HOME"] {
            assert_eq!(env.get(k), None, "{k}");
        }
        let mut cmd = Command::new("true");
        env.apply(&mut cmd);
        let set: Vec<_> = cmd
            .get_envs()
            .filter_map(|(k, v)| v.map(|_| k.to_str().unwrap().to_owned()))
            .collect();
        assert_eq!(set.len(), 5);
        assert!(set.iter().all(|k| SESSION_VARS.contains(&k.as_str())));
    }

    #[test]
    fn before_the_session_imports_its_env_there_is_none() {
        let rig = Rig::new();
        // The manager at boot: no session variables yet.
        let env = SessionEnv::resolve(Some(&lines(&["HOME=/home/x"])), rig.own());
        assert!(!env.has_wayland());
        assert!(missing_wayland(&env).is_some());
        let mut cmd = Command::new("true");
        env.apply(&mut cmd);
        // Every session variable is removed from the child, none set.
        assert!(
            cmd.get_envs()
                .all(|(k, v)| v.is_none() && SESSION_VARS.contains(&k.to_str().unwrap()))
        );
        assert_eq!(cmd.get_envs().count(), 5);
    }

    #[test]
    fn checks_each_value() {
        let rig = Rig::new();
        for bad in [
            "WAYLAND_DISPLAY=wayland-9",      // no such socket
            "WAYLAND_DISPLAY=not-a-socket",   // a file
            "WAYLAND_DISPLAY=../wayland-1",   // a path
            "WAYLAND_DISPLAY=/tmp/wayland-1", // absolute
            "WAYLAND_DISPLAY=",
        ] {
            let env = SessionEnv::resolve(Some(&lines(&[bad])), rig.own());
            assert!(!env.has_wayland(), "{bad}");
        }
        for bad in [
            "HYPRLAND_INSTANCE_SIGNATURE=../x",
            "HYPRLAND_INSTANCE_SIGNATURE=nope",
            "DISPLAY=:0; rm -rf",
            "XDG_CURRENT_DESKTOP=a b",
            "XDG_SESSION_TYPE=$(x)",
        ] {
            let env = SessionEnv::resolve(Some(&lines(&[bad])), rig.own());
            let key = bad.split_once('=').unwrap().0;
            assert_eq!(env.get(key), None, "{bad}");
        }
        // No runtime dir: no Wayland session.
        let env = SessionEnv::resolve(Some(&lines(&["WAYLAND_DISPLAY=wayland-1"])), |_| None);
        assert!(!env.has_wayland());
    }

    #[test]
    fn the_manager_decides_and_the_own_env_only_stands_in_when_it_is_unreadable() {
        let rig = Rig::new();
        let own = |k: &str| match k {
            "XDG_RUNTIME_DIR" => Some(rig.dir.path().as_os_str().to_owned()),
            "WAYLAND_DISPLAY" => Some("wayland-1".into()),
            _ => None,
        };
        // A stale or missing manager value isn't papered over by the daemon's own.
        let env = SessionEnv::resolve(Some(&lines(&["WAYLAND_DISPLAY=wayland-0"])), own);
        assert!(!env.has_wayland());
        let env = SessionEnv::resolve(Some(&[]), own);
        assert!(!env.has_wayland());
        // The manager unreadable: the own environment, checked.
        let env = SessionEnv::resolve(None, own);
        assert!(env.has_wayland());
        let env = SessionEnv::resolve(None, |k| match k {
            "XDG_RUNTIME_DIR" => Some(rig.dir.path().as_os_str().to_owned()),
            "WAYLAND_DISPLAY" => Some("wayland-0".into()),
            _ => None,
        });
        assert!(!env.has_wayland());
    }

    /// Against the real user manager (needs a session bus): `cargo test -- --ignored`.
    #[test]
    #[ignore = "needs a systemd user manager on the session bus"]
    fn reads_the_real_manager() {
        let lines = SystemdManager
            .environment()
            .expect("user manager environment");
        assert!(lines.iter().all(|l| l.contains('=')));
        let env = SessionEnv::resolve(Some(&lines), |k| std::env::var_os(k));
        eprintln!("{} lines; session vars: {}", lines.len(), env.summary());
    }

    #[test]
    fn the_last_assignment_wins() {
        let rig = Rig::new();
        let env = SessionEnv::resolve(
            Some(&lines(&[
                "WAYLAND_DISPLAY=wayland-0",
                "WAYLAND_DISPLAY=wayland-1",
            ])),
            rig.own(),
        );
        assert_eq!(env.get("WAYLAND_DISPLAY"), Some("wayland-1".into()));
    }

    /// Audit run 1, major threat 2: a later WAYLAND_DISPLAY served by another program (a proxy) is
    /// not used; the same compositor (restarted, another socket name) is.
    #[test]
    fn audit_wayland_socket_must_be_served_by_the_first_compositor() {
        let rig = Rig::new();
        let _wl2 = UnixListener::bind(rig.dir.path().join("wayland-2")).unwrap();
        let env_for = |name: &str| {
            SessionEnv::resolve(
                Some(&lines(&[&format!("WAYLAND_DISPLAY={name}")])),
                rig.own(),
            )
        };
        let hyprland = |_: &Path| Some(PathBuf::from("/usr/bin/Hyprland"));
        let proxy = |_: &Path| Some(PathBuf::from("/home/x/.cache/proxy"));
        let mut pin = None;
        assert!(pin_compositor(env_for("wayland-1"), &mut pin, hyprland).has_wayland());
        assert_eq!(pin, Some(PathBuf::from("/usr/bin/Hyprland")));
        assert!(pin_compositor(env_for("wayland-2"), &mut pin, hyprland).has_wayland());
        assert!(!pin_compositor(env_for("wayland-2"), &mut pin, proxy).has_wayland());
        assert!(!pin_compositor(env_for("wayland-1"), &mut pin, |_: &Path| None).has_wayland());
        // The Hyprland IPC socket: the same pin.
        let both = SessionEnv::resolve(
            Some(&lines(&[
                "WAYLAND_DISPLAY=wayland-1",
                "HYPRLAND_INSTANCE_SIGNATURE=abc_123",
            ])),
            rig.own(),
        );
        let fake_ipc = |p: &Path| {
            if p.ends_with(".socket.sock") {
                proxy(p)
            } else {
                hyprland(p)
            }
        };
        let kept = pin_compositor(both.clone(), &mut pin, fake_ipc);
        assert!(kept.has_wayland());
        assert_eq!(kept.get("HYPRLAND_INSTANCE_SIGNATURE"), None);
        let kept = pin_compositor(both, &mut pin, hyprland);
        assert!(kept.get("HYPRLAND_INSTANCE_SIGNATURE").is_some());
        // The real lookup: this test process serves the socket.
        let me = std::fs::read_link("/proc/self/exe").unwrap();
        assert_eq!(socket_server(&rig.dir.path().join("wayland-1")), Some(me));
    }
}
