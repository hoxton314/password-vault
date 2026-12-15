//! Who is calling (TM-R21, DC-19): the D-Bus peer's process, exe, exe hash, script, unit.
//!
//! The identity is **a display hint only**. Any process of the same uid can ptrace, inject into,
//! run or pose as another of the user's programs, or hand its bus connection to another program
//! (DC-4, P3B-4). So nothing is remembered per app: an approval belongs to one D-Bus connection,
//! and the approval factor (YubiKey touch, D46) is the boundary.
//!
//! How:
//! 1. `org.freedesktop.DBus.GetConnectionCredentials` on the sender → uid, pid and, where the bus
//!    supports it (dbus-broker, dbus-daemon ≥ 1.15.x), `ProcessFD` (a pidfd).
//! 2. pid from the pidfd (`/proc/self/fdinfo`), then `/proc/<pid>/exe`, `cmdline`, `cgroup`.
//! 3. The pidfd is read again afterwards: if it still names the same pid, the process was alive the
//!    whole time, so the pid was not reused in between.
//!
//! Every string that comes from the caller (exe file name, script, unit, Flatpak id) is cleaned of
//! control, bidi and format characters before it reaches a prompt (P3B-12).
//!
//! [`CallerInfo::weak_because`] says why the hint is weaker than usual (an interpreter, a binary
//! the user can write, no pidfd); the prompt shows it.
//!
//! **D63 (keyring until reboot, owner 2026-11-17):** with that switch on, an app approved once is
//! remembered across reboots by [`CallerInfo::remember_identity`]: the resolved program path (for
//! a Flatpak, the app id and the exe path) **plus the exe's SHA-256** (TM-R21: "re-approve when the exe hash
//! changes"). Interpreters, emulators and loaders ([`INTERPRETERS`], the one list), exes the user
//! can rewrite or that live in the home directory (per-user Flatpaks too), replaced exes and
//! unidentified callers are never remembered (TM-R21: "no remember for interpreter exes or
//! user-writable paths"). This is still a hint against same-uid
//! code (DC-19): with the switch on, such code can pose as a remembered app.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use zbus::Connection;
use zbus::fdo::DBusProxy;
use zbus::names::BusName;

use crate::ssh_agent::text::clean;

/// What we know about a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerInfo {
    /// Unique bus name (`:1.42`).
    pub bus_name: String,
    /// Unix uid, from the bus.
    pub uid: Option<u32>,
    /// Process id, from the bus.
    pub pid: Option<u32>,
    /// Whether a pidfd proved the pid named the same process for the whole lookup.
    pub pidfd_checked: bool,
    /// `/proc/<pid>/exe`.
    pub exe: Option<PathBuf>,
    /// SHA-256 of the exe file's contents.
    pub exe_sha256: Option<[u8; 32]>,
    /// For a known interpreter: the script or module from the command line.
    pub script: Option<String>,
    /// The systemd unit or scope the process runs in.
    pub unit: Option<String>,
    /// The Flatpak app id, if any.
    pub flatpak_app: Option<String>,
    /// Why this identity is weaker than usual, if so (shown in the prompt).
    pub weak_because: Option<&'static str>,
}

/// Longest exe file name / script / unit shown.
const NAME_MAX: usize = 80;
/// Longest exe path shown.
const PATH_MAX: usize = 200;

impl CallerInfo {
    /// A short name for the approval prompt, on one line: "firefox (/usr/lib/firefox/firefox)",
    /// "python3 /home/u/bin/tool.py", or the bus name when nothing else is known. Every part is
    /// cleaned of control, bidi and format characters (P3B-12) and shortened.
    pub fn display_name(&self) -> String {
        let Some(exe) = &self.exe else {
            return format!("unknown process ({})", clean(&self.bus_name, NAME_MAX));
        };
        let base = exe
            .file_name()
            .map(|n| clean(&n.to_string_lossy(), NAME_MAX))
            .unwrap_or_default();
        let mut s = match &self.script {
            Some(script) => format!("{base} {}", clean(script, NAME_MAX)),
            None => format!("{base} ({})", self.exe_path().unwrap_or_default()),
        };
        if let Some(app) = &self.flatpak_app {
            s.push_str(&format!(" [flatpak {}]", clean(app, NAME_MAX)));
        } else if let Some(unit) = &self.unit {
            s.push_str(&format!(" [{}]", clean(unit, NAME_MAX)));
        }
        if let Some(pid) = self.pid {
            s.push_str(&format!(" pid {pid}"));
        }
        s
    }

    /// The full exe path, cleaned, for its own field in a prompt.
    pub fn exe_path(&self) -> Option<String> {
        self.exe
            .as_ref()
            .map(|e| clean(&e.to_string_lossy(), PATH_MAX))
    }

    /// An identity for the bus name alone (tests, or when `/proc` can't be read).
    pub fn unknown(bus_name: &str, uid: Option<u32>, pid: Option<u32>) -> Self {
        Self {
            bus_name: bus_name.to_owned(),
            uid,
            pid,
            pidfd_checked: false,
            exe: None,
            exe_sha256: None,
            script: None,
            unit: None,
            flatpak_app: None,
            weak_because: Some("process not identified"),
        }
    }

    /// D63: the identity under which this caller can be remembered, or why it can't. `Ok` holds
    /// the program (`/usr/bin/foo`, or `flatpak:<app id>:<exe path>`) and the exe's SHA-256; a
    /// remembered app counts as the same only while both match. A Flatpak id comes from
    /// `/proc/<pid>/root/.flatpak-info`, which a same-uid process can fake (its own sandbox), so
    /// it never stands alone: the exe path and hash are part of the identity, and the
    /// user-writable checks apply as to any other exe (a user-installed Flatpak is never
    /// remembered).
    pub fn remember_identity(&self) -> Result<RememberIdentity, &'static str> {
        let exe = self.exe.as_ref().ok_or("the process is not identified")?;
        let hash = self.exe_sha256.ok_or("the process is not identified")?;
        if exe.to_string_lossy().ends_with(" (deleted)") {
            return Err("its exe was replaced or deleted");
        }
        if is_interpreter(exe) {
            return Err("it is an interpreter, which runs whatever script it is given");
        }
        // TM-R21: no remember for user-writable paths (`inspect` set these reasons).
        if let Some(r @ (USER_WRITABLE | IN_HOME | USER_FLATPAK)) = self.weak_because {
            return Err(r);
        }
        let exe = exe.to_string_lossy();
        let program = match &self.flatpak_app {
            Some(app) => format!("flatpak:{app}:{exe}"),
            None => exe.into_owned(),
        };
        Ok(RememberIdentity {
            program,
            exe_sha256: hash,
        })
    }
}

/// `weak_because`: the exe (or its directory) is the user's or world-writable.
const USER_WRITABLE: &str = "the user can rewrite the exe";
/// `weak_because`: the exe is under the home directory.
const IN_HOME: &str = "the exe lives in the home directory";
/// `weak_because`: a Flatpak installed per user (its files are the user's).
const USER_FLATPAK: &str = "a Flatpak installed in the home directory, which the user can rewrite";

/// D63: who a remembered app is ([`CallerInfo::remember_identity`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RememberIdentity {
    /// The resolved exe path, or `flatpak:<app id>`.
    pub program: String,
    /// SHA-256 of the exe's contents when it was approved.
    pub exe_sha256: [u8; 32],
}

/// Exe hashes keyed by (device, inode, size, mtime, ctime): hashing a 200 MB browser once per
/// change, not once per call. ctime is in the key because userspace can set mtime (`utimensat`)
/// but not ctime: a rewrite in place that restores size and mtime still moves ctime.
#[derive(Default)]
pub(crate) struct HashCache(Mutex<HashMap<FileKey, [u8; 32]>>);

/// (device, inode, size, mtime s, mtime ns, ctime s, ctime ns).
type FileKey = (u64, u64, u64, i64, i64, i64, i64);

/// Program names treated as interpreters, matched on the file name's leading letters (see
/// [`is_interpreter`]: `python3.13` → `python`, `qemu-x86_64` → `qemu`, `ld-linux-x86-64.so.2`
/// → `ld`, `guile3.0` → `guile`). The prompt flags them, and D63 never remembers them: their exe
/// identity covers every script or program they run. The one list for both.
pub const INTERPRETERS: &[&str] = &[
    "python",
    "pypy",
    "node",
    "nodejs",
    "deno",
    "bun",
    "electron",
    "java",
    "perl",
    "ruby",
    "bash",
    "sh",
    "dash",
    "zsh",
    "fish",
    "ksh",
    "mksh",
    "csh",
    "tcsh",
    "lua",
    "luajit",
    "php",
    "gjs",
    "tclsh",
    "wish",
    "expect",
    "R",
    "Rscript",
    "julia",
    "guile",
    "racket",
    "sbcl",
    "clisp",
    "ecl",
    "ocaml",
    "ocamlrun",
    "erl",
    "beam",
    "elixir",
    "escript",
    "swipl",
    "gst",
    "pwsh",
    "ghc",
    "ghci",
    "runghc",
    "dotnet",
    "mono",
    // Emulators and loaders: they run whatever binary they are given under their own exe.
    "qemu",
    "ld",
    "box",
    "valgrind",
    "memcheck",
    "env",
    "wine",
    "busybox",
    "osascript",
    "awk",
    "gawk",
    "mawk",
    "nawk",
];

/// Whether `exe` is an interpreter, emulator or loader ([`INTERPRETERS`]). The name is cut at
/// the first character that isn't an ASCII letter, so any version or architecture suffix
/// (`3.13`, `-3.0`, `22`, `-x86_64`, `-linux-x86-64.so.2`, `.so`, `-preloader`) is ignored. A
/// name that only starts like an interpreter (`fishing`, `dashboard`) is not one: the whole
/// leading word must match.
pub fn is_interpreter(exe: &Path) -> bool {
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let word = name
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or(name);
    INTERPRETERS.contains(&word) || INTERPRETERS.contains(&name)
}

/// pid named by a pidfd, from `/proc/self/fdinfo/<fd>` ("Pid:\t1234"; -1 once the process died).
fn pid_of_pidfd(fd: &impl AsRawFd) -> io::Result<i64> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    text.lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .and_then(|v| v.trim().parse::<i64>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not a pidfd"))
}

fn sha256_file(file: &mut File) -> io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

fn script_from_cmdline(cmdline: &[u8]) -> Option<String> {
    let args: Vec<String> = cmdline
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-m" | "-c" | "-e" | "--eval" | "-jar" => {
                return Some(format!(
                    "{a} {}",
                    it.next().map(String::as_str).unwrap_or("")
                ));
            }
            s if s.starts_with('-') => {}
            s => return Some(s.to_owned()),
        }
    }
    None
}

fn unit_from_cgroup(text: &str) -> Option<String> {
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    path.rsplit('/')
        .find(|c| c.ends_with(".service") || c.ends_with(".scope"))
        .map(str::to_owned)
}

/// The Flatpak app id and its install path on the host (`[Application] name=`, `[Instance]
/// app-path=`), from `/proc/<pid>/root/.flatpak-info`. A hint: a same-uid process can make its
/// own sandbox with any `.flatpak-info`.
fn flatpak_info(pid: u32) -> Option<(String, Option<PathBuf>)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/root/.flatpak-info")).ok()?;
    parse_flatpak_info(&text)
}

fn parse_flatpak_info(text: &str) -> Option<(String, Option<PathBuf>)> {
    let mut section = "";
    let mut name = None;
    let mut app_path = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line;
        } else if section == "[Application]"
            && let Some(v) = line.strip_prefix("name=")
        {
            name = Some(v.to_owned());
        } else if section == "[Instance]"
            && let Some(v) = line.strip_prefix("app-path=")
        {
            app_path = Some(PathBuf::from(v));
        }
    }
    name.map(|n| (n, app_path))
}

/// Inspects `/proc/<pid>` (blocking file IO). `home` = the user's home directory.
fn inspect(
    info: &mut CallerInfo,
    pid: u32,
    our_uid: u32,
    home: Option<&Path>,
    cache: &HashCache,
) -> io::Result<()> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))?;
    let mut file = File::open(format!("/proc/{pid}/exe"))?;
    let meta = file.metadata()?;
    let key = (
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    );
    let cached = cache
        .0
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&key)
        .copied();
    let hash = match cached {
        Some(h) => h,
        None => {
            let h = sha256_file(&mut file)?;
            cache
                .0
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(key, h);
            h
        }
    };
    info.exe_sha256 = Some(hash);
    info.unit = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|t| unit_from_cgroup(&t));
    let flatpak = flatpak_info(pid);
    let user_flatpak = flatpak.as_ref().is_some_and(|(_, app_path)| {
        app_path
            .as_ref()
            .is_some_and(|p| home.is_some_and(|h| p.starts_with(h)))
    });
    info.flatpak_app = flatpak.map(|(name, _)| name);

    let exe_str = exe.to_string_lossy();
    // The exe's directory as the process sees it (a Flatpak's `/app/bin` is only under its root).
    let parent_writable = exe
        .parent()
        .and_then(|p| {
            std::fs::metadata(format!("/proc/{pid}/root{}", p.display()))
                .or_else(|_| std::fs::metadata(p))
                .ok()
        })
        .is_some_and(|m| m.uid() == our_uid || m.mode() & 0o002 != 0);
    let reason = if exe_str.ends_with(" (deleted)") {
        Some("the exe was replaced or deleted")
    } else if is_interpreter(&exe) {
        info.script = std::fs::read(format!("/proc/{pid}/cmdline"))
            .ok()
            .and_then(|c| script_from_cmdline(&c));
        Some("an interpreter runs whatever script it is given")
    } else if meta.uid() == our_uid || meta.mode() & 0o002 != 0 || parent_writable {
        Some(USER_WRITABLE)
    } else if user_flatpak {
        Some(USER_FLATPAK)
    } else if home.is_some_and(|h| exe.starts_with(h)) {
        Some(IN_HOME)
    } else {
        None
    };
    info.exe = Some(exe);
    info.weak_because = reason;
    Ok(())
}

/// Identifies `bus_name` on `conn`'s bus.
pub(crate) async fn identify(
    conn: &Connection,
    bus_name: &str,
    our_uid: u32,
    cache: Arc<HashCache>,
) -> zbus::Result<CallerInfo> {
    let dbus = DBusProxy::new(conn).await?;
    let name = BusName::try_from(bus_name.to_owned())?;
    let creds = dbus.get_connection_credentials(name).await?;
    let uid = creds.unix_user_id();
    let bus_pid = creds.process_id();
    let pidfd = creds
        .process_fd()
        .and_then(|fd| fd.as_fd().try_clone_to_owned().ok());
    let bus_name = bus_name.to_owned();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let info = tokio::task::spawn_blocking(move || {
        let pid = match &pidfd {
            Some(fd) => u32::try_from(pid_of_pidfd(fd).unwrap_or(-1)).ok(),
            None => bus_pid,
        };
        let mut info = CallerInfo::unknown(&bus_name, uid, pid);
        let Some(pid) = pid else {
            info.weak_because = Some("the caller has exited");
            return info;
        };
        if let Err(e) = inspect(&mut info, pid, our_uid, home.as_deref(), &cache) {
            tracing::debug!(error = %e, "secret service: could not inspect caller");
            info.exe = None;
            info.weak_because = Some("process not identified");
            return info;
        }
        info.pidfd_checked = pidfd
            .as_ref()
            .is_some_and(|fd| pid_of_pidfd(fd).ok() == Some(i64::from(pid)));
        if !info.pidfd_checked && info.weak_because.is_none() {
            info.weak_because = Some("no pidfd from the bus, so the pid may be reused");
        }
        info
    })
    .await
    .map_err(|e| zbus::Error::Failure(format!("caller lookup task: {e}")))?;
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpreters_are_recognised() {
        assert!(is_interpreter(Path::new("/usr/bin/python3.13")));
        assert!(is_interpreter(Path::new("/usr/bin/python3")));
        assert!(is_interpreter(Path::new("/usr/lib/jvm/bin/java")));
        assert!(is_interpreter(Path::new("/usr/bin/node")));
        assert!(!is_interpreter(Path::new("/usr/bin/secret-tool")));
        assert!(!is_interpreter(Path::new("/opt/microsoft/msedge/msedge")));
        for p in [
            "/usr/bin/bash",
            "/bin/sh",
            "/usr/bin/zsh",
            "/usr/bin/fish",
            "/usr/bin/perl5.40",
            "/usr/bin/ruby3.3",
            "/usr/bin/lua5.4",
            "/usr/bin/wine",
            "/usr/bin/wine64-preloader",
            "/usr/lib/jvm/java-21/bin/java",
            "/usr/bin/node22",
        ] {
            assert!(is_interpreter(Path::new(p)), "{p}");
        }
    }

    fn identified(exe: &str) -> CallerInfo {
        CallerInfo {
            exe: Some(exe.into()),
            exe_sha256: Some([7; 32]),
            pidfd_checked: true,
            weak_because: None,
            ..CallerInfo::unknown(":1.9", Some(1000), Some(9))
        }
    }

    // Review R4: interpreters, emulators and loaders run arbitrary code under their own
    // root-owned exe; the version/arch suffix must not hide them.
    #[test]
    fn interpreter_gaps_are_closed() {
        for exe in [
            "/usr/bin/qemu-x86_64",
            "/usr/bin/qemu-aarch64-static",
            "/usr/bin/qemu-system-x86_64",
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/ld-linux.so.2",
            "/usr/lib/ld.so",
            "/lib/ld-musl-x86_64.so.1",
            "/usr/lib/R/bin/exec/R",
            "/usr/bin/Rscript",
            "/usr/bin/guile3.0",
            "/usr/bin/guile-3.0",
            "/usr/bin/julia",
            "/usr/bin/python3.13t",
            "/usr/bin/python3.13-dbg",
            "/usr/bin/pypy3.10",
            "/usr/bin/php8.3",
            "/usr/bin/tclsh8.6",
            "/usr/bin/box64",
            "/usr/libexec/valgrind/memcheck-amd64-linux",
        ] {
            assert!(is_interpreter(Path::new(exe)), "{exe}");
            assert!(identified(exe).remember_identity().is_err(), "{exe}");
        }
        for exe in [
            "/usr/bin/secret-tool",
            "/usr/bin/fishing-game",
            "/usr/bin/dashboard",
            "/usr/bin/ssh",
            "/usr/lib/firefox/firefox",
            "/usr/bin/ldapsearch",
            "/usr/bin/Rnotr",
        ] {
            assert!(!is_interpreter(Path::new(exe)), "{exe}");
        }
    }

    // Review R5: a user-installed Flatpak's exe is user-owned (`inspect` sets "the user can
    // rewrite the exe"); the Flatpak branch must not skip that check, and the identity is never
    // the (fakeable) app id alone.
    #[test]
    fn user_writable_flatpak_is_not_remembered() {
        let mut c = identified("/app/bin/tool");
        c.flatpak_app = Some("org.example.Tool".into());
        c.weak_because = Some(USER_WRITABLE);
        assert!(
            c.remember_identity().is_err(),
            "user-writable flatpak exe is rememberable"
        );
        c.weak_because = Some(USER_FLATPAK);
        assert!(c.remember_identity().is_err(), "user-installed flatpak");
        c.weak_because = None;
        let id = c.remember_identity().unwrap();
        assert_eq!(id.program, "flatpak:org.example.Tool:/app/bin/tool");
        // Another exe claiming the same app id is another app.
        let mut d = identified("/app/bin/other");
        d.flatpak_app = Some("org.example.Tool".into());
        assert_ne!(d.remember_identity().unwrap().program, id.program);
    }

    #[test]
    fn interpreters_and_user_writable_exes_are_never_remembered() {
        let ok = identified("/usr/bin/secret-tool")
            .remember_identity()
            .unwrap();
        assert_eq!(ok.program, "/usr/bin/secret-tool");
        assert_eq!(ok.exe_sha256, [7; 32]);
        for exe in [
            "/usr/bin/python3.13",
            "/usr/bin/node",
            "/bin/bash",
            "/usr/bin/wine",
        ] {
            let e = identified(exe).remember_identity().unwrap_err();
            assert!(e.contains("interpreter"), "{exe}: {e}");
        }
        // Even inside a Flatpak, an interpreter exe is not an app identity.
        let mut c = identified("/usr/bin/python3");
        c.flatpak_app = Some("org.example.Tool".into());
        assert!(c.remember_identity().is_err());
        let mut c = identified("/app/bin/tool");
        c.flatpak_app = Some("org.example.Tool".into());
        assert_eq!(
            c.remember_identity().unwrap().program,
            "flatpak:org.example.Tool:/app/bin/tool"
        );
        let mut c = identified("/home/u/.cargo/bin/tool");
        c.weak_because = Some("the user can rewrite the exe");
        assert!(c.remember_identity().is_err());
        let mut c = identified("/home/u/bin/tool");
        c.weak_because = Some("the exe lives in the home directory");
        assert!(c.remember_identity().is_err());
        assert!(
            identified("/usr/bin/x (deleted)")
                .remember_identity()
                .is_err()
        );
        assert!(
            CallerInfo::unknown(":1.2", None, None)
                .remember_identity()
                .is_err()
        );
        // No pidfd: still rememberable (the hash is checked on every use).
        let mut c = identified("/usr/bin/secret-tool");
        c.weak_because = Some("no pidfd from the bus, so the pid may be reused");
        assert!(c.remember_identity().is_ok());
    }

    #[test]
    fn flatpak_info_names_the_app_and_its_install() {
        let t = "[Application]\nname=org.example.Tool\nruntime=x\n\n[Instance]\n\
                 app-path=/home/u/.local/share/flatpak/app/org.example.Tool/x86_64/stable/abc/files\n";
        let (name, path) = parse_flatpak_info(t).unwrap();
        assert_eq!(name, "org.example.Tool");
        assert!(path.unwrap().starts_with("/home/u"));
        assert!(parse_flatpak_info("[Instance]\napp-path=/x\n").is_none());
    }

    #[test]
    fn script_is_the_first_non_flag_argument() {
        assert_eq!(
            script_from_cmdline(b"python3\0-u\0/home/u/tool.py\0--flag\0"),
            Some("/home/u/tool.py".into())
        );
        assert_eq!(
            script_from_cmdline(b"python3\0-m\0keyring\0get\0"),
            Some("-m keyring".into())
        );
        assert_eq!(script_from_cmdline(b"node\0"), None);
    }

    #[test]
    fn unit_from_cgroup_line() {
        let t =
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox@1.service\n";
        assert_eq!(unit_from_cgroup(t), Some("app-firefox@1.service".into()));
    }

    #[test]
    fn display_names() {
        let mut c = CallerInfo::unknown(":1.5", Some(1000), Some(42));
        assert!(c.display_name().contains(":1.5"));
        c.exe = Some("/usr/bin/python3".into());
        c.script = Some("/home/u/x.py".into());
        assert_eq!(c.display_name(), "python3 /home/u/x.py pid 42");
    }

    #[test]
    fn our_own_process_is_inspected() {
        let mut info = CallerInfo::unknown(":1.1", None, None);
        let cache = HashCache::default();
        let uid = rustix::process::getuid().as_raw();
        inspect(&mut info, std::process::id(), uid, None, &cache).unwrap();
        assert_eq!(info.exe.as_deref(), std::env::current_exe().ok().as_deref());
        assert!(info.exe_sha256.is_some());
        // The test binary is the user's own file: a weak identity, and the prompt says so.
        assert!(info.weak_because.is_some());
    }
}
