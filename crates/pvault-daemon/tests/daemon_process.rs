//! The real binary: starts with a temp `$XDG_RUNTIME_DIR`, answers over IPC, refuses a second
//! instance, removes its socket on SIGTERM.

use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use pvault_native::ipc::{ClientKind, IpcClient, Reply, Request, SessionState};

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(xdg: &std::path::Path, home: &std::path::Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_pvault-daemon"))
        .env_clear()
        // A no-root build of the `tpm` feature finds libtss2 only through this.
        .envs(std::env::var_os("LD_LIBRARY_PATH").map(|v| ("LD_LIBRARY_PATH", v)))
        .env("XDG_RUNTIME_DIR", xdg)
        .env("HOME", home)
        .env("PVAULT_LOG", "debug")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The daemon is a per-user service and refuses root (`main.rs`). CI jobs run as root in a
/// container, so there this checks the refusal instead of the socket.
#[test]
fn daemon_refuses_root() {
    if !rustix::process::geteuid().is_root() {
        eprintln!("not root: the refusal is not exercised (the socket test runs instead)");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let xdg = tmp.path().join("run");
    std::fs::create_dir(&xdg).unwrap();
    std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
    let out = spawn(&xdg, tmp.path()).wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{:?}", out.status);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("refusing to run as root"), "{err}");
    assert!(!xdg.join("pvault").exists());
}

#[tokio::test]
async fn daemon_serves_status_and_is_single_instance() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped as root: the daemon refuses root (see daemon_refuses_root)");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let xdg = tmp.path().join("run");
    std::fs::create_dir(&xdg).unwrap();
    std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = xdg.join("pvault/daemon.sock");

    let first = Kill(spawn(&xdg, tmp.path()));
    let mut waited = 0;
    while !socket.exists() {
        assert!(waited < 100, "daemon socket never appeared");
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += 1;
    }
    assert_eq!(
        std::fs::metadata(xdg.join("pvault"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let c = IpcClient::connect(&socket, ClientKind::Cli).await.unwrap();
    assert_eq!(c.welcome().status.state, SessionState::NoAccount);
    match c.call(Request::Status).await.unwrap() {
        Reply::Status(s) => assert_eq!(s.state, SessionState::NoAccount),
        other => panic!("{other:?}"),
    }
    assert!(matches!(c.call(Request::Lock).await.unwrap(), Reply::Ok));

    // A second daemon exits at once with an error.
    let out = spawn(&xdg, tmp.path()).wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"));

    // SIGTERM: clean exit, socket removed.
    drop(c);
    let pid = rustix::process::Pid::from_raw(i32::try_from(first.0.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let mut first = first;
    let status = first.0.wait().unwrap();
    assert!(status.success(), "{status:?}");
    assert!(!socket.exists());
}
