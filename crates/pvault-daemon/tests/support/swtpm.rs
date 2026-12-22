//! A private `swtpm` for the TPM tests (from `$PVAULT_SWTPM` or `PATH`), on free localhost ports
//! with a fresh state dir. Same recipe as `crates/pvault-native/tests/tpm.rs`.

use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A running swtpm; killed on drop.
pub struct Swtpm {
    /// TCTI string for `TpmTarget::Tcti`.
    pub tcti: String,
    child: Child,
    _dir: tempfile::TempDir,
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn binary() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("PVAULT_SWTPM") {
        return Some(PathBuf::from(p));
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join("swtpm"))
            .find(|p| p.is_file())
    })
}

fn free_port_pair() -> u16 {
    loop {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let p = l.local_addr().unwrap().port();
        if p < u16::MAX && TcpListener::bind((Ipv4Addr::LOCALHOST, p + 1)).is_ok() {
            return p;
        }
    }
}

/// `PVAULT_REQUIRE_SWTPM=1` (CI's `tpm` job): no TPM to test with is a failure, not a skip.
fn skip_allowed() -> bool {
    !std::env::var("PVAULT_REQUIRE_SWTPM").is_ok_and(|v| v == "1")
}

/// Starts one, or `None` when there is no swtpm.
pub fn start() -> Option<Swtpm> {
    let Some(bin) = binary() else {
        assert!(skip_allowed(), "no swtpm, and PVAULT_REQUIRE_SWTPM=1");
        return None;
    };
    for _ in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let port = free_port_pair();
        let mut child = Command::new(&bin)
            .args(["socket", "--tpm2", "--tpmstate"])
            .arg(format!("dir={}", dir.path().display()))
            .arg("--server")
            .arg(format!("type=tcp,port={port},bindaddr=127.0.0.1"))
            .arg("--ctrl")
            .arg(format!("type=tcp,port={},bindaddr=127.0.0.1", port + 1))
            .args(["--flags", "not-need-init,startup-clear"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start swtpm");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok()
                && TcpStream::connect((Ipv4Addr::LOCALHOST, port + 1)).is_ok()
            {
                return Some(Swtpm {
                    tcti: format!("swtpm:host=127.0.0.1,port={port}"),
                    child,
                    _dir: dir,
                });
            }
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("swtpm did not come up");
}
