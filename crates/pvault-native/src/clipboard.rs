//! Copying a secret to the Wayland clipboard and clearing it again (D22: after 30 s). Shared by
//! the CLI, the picker and the daemon (the tray panel's copies). Feature `clipboard`.
//!
//! `wl-copy` / `wl-paste` are run from `/usr/bin` or `/bin` only (never `$PATH`: the daemon's
//! environment comes from the session); without them every operation fails.
//!
//! The value goes to `wl-copy --sensitive` on its stdin (never argv): wl-clipboard ≥ 2.2 then also
//! offers `x-kde-passwordManagerHint: secret` and sets `CLIPBOARD_STATE=sensitive` for watchers, so
//! clipboard managers (cliphist, KDE, …) skip it. The desktop has wl-clipboard 2.3.0.
//!
//! The clear runs in a detached copy of `pvault` (`pvault __clear-clipboard <seconds>`), so the
//! command returns at once. The child gets no secret: only a salted SHA-256 of the value on its
//! stdin. When the time is up it reads the clipboard and clears it **only if it still holds our
//! value**, so something the user copied since is left alone.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use pvault_core::rng::{OsRng, SecureRng};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Why a clipboard operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClipboardError {
    /// No clipboard tool or Wayland session, or the tool failed.
    #[error("{0}")]
    Unavailable(String),
    /// Input/output (the clearer's stdin, starting a process, the OS random generator).
    #[error("{0}")]
    Io(String),
    /// The content is larger than the caller's limit (Paste: an image above 25 MiB).
    #[error("the clipboard content is too large")]
    TooLarge,
}

impl From<std::io::Error> for ClipboardError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// The clear delay when the daemon doesn't say (D22).
pub const DEFAULT_CLEAR_SECONDS: u32 = 30;
/// Clipboard content longer than this can't be ours; we stop reading it.
pub const MAX_COMPARE_BYTES: usize = 64 * 1024;

/// Where copies go.
pub trait ClipboardBackend: Send + Sync {
    /// Puts `value` on the clipboard, marked sensitive.
    fn copy(&self, value: &[u8]) -> Result<(), ClipboardError>;
    /// The current text content, or `None` when it's empty, not text, or longer than
    /// [`MAX_COMPARE_BYTES`].
    fn paste(&self) -> Result<Option<Zeroizing<Vec<u8>>>, ClipboardError>;
    /// Empties the clipboard.
    fn clear(&self) -> Result<(), ClipboardError>;
}

/// Arranges for [`clear_if_unchanged`] to run later.
pub trait ClearScheduler: Send + Sync {
    /// Clear after `after` if the clipboard still matches `fp`.
    fn schedule(&self, fp: &Fingerprint, after: Duration) -> Result<(), ClipboardError>;
}

/// A salted hash of a copied value: enough to recognise it, useless to recover it.
#[derive(Clone, PartialEq, Eq)]
pub struct Fingerprint {
    salt: [u8; 32],
    digest: [u8; 32],
}

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fingerprint(..)")
    }
}

/// Length of [`Fingerprint::to_bytes`].
pub const FINGERPRINT_BYTES: usize = 64;

impl Fingerprint {
    /// Fingerprints `value` with a fresh random salt.
    pub fn of(value: &[u8]) -> Result<Self, ClipboardError> {
        let mut salt = [0u8; 32];
        OsRng
            .try_fill(&mut salt)
            .map_err(|_| ClipboardError::Io("the OS random generator failed".into()))?;
        Ok(Self::with_salt(salt, value))
    }

    fn with_salt(salt: [u8; 32], value: &[u8]) -> Self {
        let digest = Sha256::new()
            .chain_update(b"pvault clipboard v1")
            .chain_update(salt)
            .chain_update(value)
            .finalize();
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        Self { salt, digest: d }
    }

    /// Whether `value` is the fingerprinted value.
    pub fn matches(&self, value: &[u8]) -> bool {
        Self::with_salt(self.salt, value).digest == self.digest
    }

    /// Salt then digest.
    pub fn to_bytes(&self) -> [u8; FINGERPRINT_BYTES] {
        let mut out = [0u8; FINGERPRINT_BYTES];
        out[..32].copy_from_slice(&self.salt);
        out[32..].copy_from_slice(&self.digest);
        out
    }

    /// Inverse of [`Fingerprint::to_bytes`].
    pub fn from_bytes(b: &[u8; FINGERPRINT_BYTES]) -> Self {
        let mut salt = [0u8; 32];
        let mut digest = [0u8; 32];
        salt.copy_from_slice(&b[..32]);
        digest.copy_from_slice(&b[32..]);
        Self { salt, digest }
    }
}

/// What [`clear_if_unchanged`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearOutcome {
    /// It still held our value; now it's empty.
    Cleared,
    /// It holds something else now; left alone.
    Changed,
    /// It was already empty.
    Empty,
}

/// Clears the clipboard if it still holds the value behind `fp`.
pub fn clear_if_unchanged(
    cb: &dyn ClipboardBackend,
    fp: &Fingerprint,
) -> Result<ClearOutcome, ClipboardError> {
    match cb.paste()? {
        None => Ok(ClearOutcome::Empty),
        Some(v) if fp.matches(&v) => {
            cb.clear()?;
            Ok(ClearOutcome::Cleared)
        }
        Some(_) => Ok(ClearOutcome::Changed),
    }
}

/// Copies `value` and schedules the clear. Returns the delay used.
pub fn copy_with_autoclear(
    cb: &dyn ClipboardBackend,
    sched: &dyn ClearScheduler,
    value: &[u8],
    clear_after_seconds: u32,
) -> Result<u32, ClipboardError> {
    let secs = match clear_after_seconds {
        0 => DEFAULT_CLEAR_SECONDS,
        s => s.min(600),
    };
    let fp = Fingerprint::of(value)?;
    cb.copy(value)?;
    if let Err(e) = sched.schedule(&fp, Duration::from_secs(secs.into())) {
        // Without a clear, don't leave the secret there.
        let _ = cb.clear();
        return Err(e);
    }
    Ok(secs)
}

/// `wl-copy` / `wl-paste` from wl-clipboard.
#[derive(Debug, Default)]
pub struct WlClipboard;

fn need_wayland() -> Result<(), ClipboardError> {
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return Err(ClipboardError::Unavailable(
            "no Wayland session (WAYLAND_DISPLAY is unset); use `pvault get --reveal` instead"
                .into(),
        ));
    }
    Ok(())
}

/// `tool` in `/usr/bin` or `/bin` (never `$PATH`).
pub fn tool_path(tool: &str) -> Result<std::path::PathBuf, ClipboardError> {
    ["/usr/bin", "/bin"]
        .iter()
        .map(|d| std::path::Path::new(d).join(tool))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            ClipboardError::Unavailable(format!(
                "{tool} not found in /usr/bin or /bin; install wl-clipboard"
            ))
        })
}

fn spawn_err(tool: &str, e: std::io::Error) -> ClipboardError {
    if e.kind() == std::io::ErrorKind::NotFound {
        ClipboardError::Unavailable(format!("{tool} not found; install wl-clipboard"))
    } else {
        ClipboardError::Unavailable(format!("{tool}: {e}"))
    }
}

impl ClipboardBackend for WlClipboard {
    fn copy(&self, value: &[u8]) -> Result<(), ClipboardError> {
        need_wayland()?;
        // stdout/stderr null: wl-copy forks a server that would otherwise keep our pipes open.
        let mut child = Command::new(tool_path("wl-copy")?)
            .args(["--type", "text/plain;charset=utf-8", "--sensitive"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| spawn_err("wl-copy", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(value)?;
        }
        let status = child.wait()?;
        if !status.success() {
            return Err(ClipboardError::Unavailable(format!(
                "wl-copy failed ({status})"
            )));
        }
        Ok(())
    }

    fn paste(&self) -> Result<Option<Zeroizing<Vec<u8>>>, ClipboardError> {
        need_wayland()?;
        let mut child = Command::new(tool_path("wl-paste")?)
            .args(["--no-newline", "--type", "text/plain"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| spawn_err("wl-paste", e))?;
        let mut buf = Zeroizing::new(vec![0u8; MAX_COMPARE_BYTES + 1]);
        let mut len = 0;
        if let Some(mut out) = child.stdout.take() {
            while len < buf.len() {
                match out.read(&mut buf[len..])? {
                    0 => break,
                    n => len += n,
                }
            }
        }
        if len > MAX_COMPARE_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(Some(Zeroizing::new(Vec::new()))); // not ours, but not empty either
        }
        let status = child.wait()?;
        if !status.success() || len == 0 {
            return Ok(None);
        }
        Ok(Some(Zeroizing::new(buf[..len].to_vec())))
    }

    fn clear(&self) -> Result<(), ClipboardError> {
        need_wayland()?;
        let status = Command::new(tool_path("wl-copy")?)
            .arg("--clear")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| spawn_err("wl-copy", e))?;
        if !status.success() {
            return Err(ClipboardError::Unavailable(format!(
                "wl-copy --clear failed ({status})"
            )));
        }
        Ok(())
    }
}

/// The MIME types Paste copies with ([`wl_copy_typed`]).
pub const TEXT_MIME: &str = "text/plain;charset=utf-8";
/// See [`TEXT_MIME`].
pub const PNG_MIME: &str = "image/png";
/// The image types a paste may be copied as (paste.md §10: decided by the bytes).
pub const IMAGE_MIMES: [&str; 4] = [PNG_MIME, "image/jpeg", "image/gif", "image/webp"];
/// The offer that marks a password manager's copy (wl-copy `--sensitive`, KDE).
pub const PASSWORD_HINT_MIME: &str = "x-kde-passwordManagerHint";
/// Longest type list read ([`wl_list_types`]).
const MAX_TYPES_BYTES: usize = 16 * 1024;

/// Paste (D72) on top of the text copies: typed copies, the offered types, one type's content.
/// `prepare` sets up each `wl-copy` / `wl-paste` command's environment (the daemon passes the
/// graphical session's variables; the daemon's own environment may lack `WAYLAND_DISPLAY`).
///
/// Puts `value` on the clipboard as `mime` ([`TEXT_MIME`] or one of [`IMAGE_MIMES`] only), marked
/// sensitive like every copy (`wl-copy --sensitive`, TM-R24).
pub fn wl_copy_typed(
    mime: &str,
    value: &[u8],
    prepare: &dyn Fn(&mut Command),
) -> Result<(), ClipboardError> {
    if mime != TEXT_MIME && !IMAGE_MIMES.contains(&mime) {
        return Err(ClipboardError::Unavailable(format!(
            "not a type Paste copies: {mime}"
        )));
    }
    let mut cmd = Command::new(tool_path("wl-copy")?);
    cmd.args(["--type", mime, "--sensitive"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    prepare(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| spawn_err("wl-copy", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(value)?;
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(ClipboardError::Unavailable(format!(
            "wl-copy failed ({status})"
        )));
    }
    Ok(())
}

/// Empties the clipboard (`wl-copy --clear`) with `prepare`'s environment.
pub fn wl_clear(prepare: &dyn Fn(&mut Command)) -> Result<(), ClipboardError> {
    let mut cmd = Command::new(tool_path("wl-copy")?);
    cmd.arg("--clear")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    prepare(&mut cmd);
    let status = cmd.status().map_err(|e| spawn_err("wl-copy", e))?;
    if !status.success() {
        return Err(ClipboardError::Unavailable(format!(
            "wl-copy --clear failed ({status})"
        )));
    }
    Ok(())
}

/// The MIME types the clipboard offers now (`wl-paste --list-types`); empty when it's empty.
pub fn wl_list_types(prepare: &dyn Fn(&mut Command)) -> Result<Vec<String>, ClipboardError> {
    let out = read_tool(&["--list-types"], MAX_TYPES_BYTES, prepare)?;
    let Some(out) = out else {
        return Ok(Vec::new());
    };
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

/// The clipboard's content as `mime` (`wl-paste --type <mime>`), at most `max` bytes: `Ok(None)`
/// when empty or not offered, [`ClipboardError::TooLarge`] above `max`.
pub fn wl_read_type(
    mime: &str,
    max: usize,
    prepare: &dyn Fn(&mut Command),
) -> Result<Option<Zeroizing<Vec<u8>>>, ClipboardError> {
    if mime.is_empty()
        || mime.starts_with('-')
        || mime.len() > 255
        || mime.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ClipboardError::Unavailable("bad MIME type".into()));
    }
    read_tool(&["--no-newline", "--type", mime], max, prepare)
}

/// Runs `wl-paste <args>` and reads at most `max` bytes of its output into a wiped buffer.
fn read_tool(
    args: &[&str],
    max: usize,
    prepare: &dyn Fn(&mut Command),
) -> Result<Option<Zeroizing<Vec<u8>>>, ClipboardError> {
    let mut cmd = Command::new(tool_path("wl-paste")?);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    prepare(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| spawn_err("wl-paste", e))?;
    // Grown in steps, each step copied into a fresh wiped buffer (no unwiped reallocation).
    let mut buf = Zeroizing::new(vec![0u8; max.min(64 * 1024) + 1]);
    let mut len = 0;
    if let Some(mut out) = child.stdout.take() {
        loop {
            if len == buf.len() {
                if len > max {
                    break;
                }
                let mut bigger = Zeroizing::new(vec![0u8; (buf.len() * 2).min(max + 1)]);
                bigger[..len].copy_from_slice(&buf[..len]);
                buf = bigger;
            }
            match out.read(&mut buf[len..])? {
                0 => break,
                n => len += n,
            }
        }
    }
    if len > max {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ClipboardError::TooLarge);
    }
    let status = child.wait()?;
    if !status.success() || len == 0 {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(buf[..len].to_vec())))
}

/// The Windows clipboard (`pvault_win::clipboard`): the value goes out as `CF_UNICODETEXT` with
/// `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` and
/// `CanUploadToCloudClipboard = 0` (kept out of Win+V history, cloud sync and monitors that honour
/// them; Microsoft's "Cloud clipboard and clipboard history formats"). The detached clearer compares
/// the content against the fingerprint, as on Linux.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WinClipboard;

#[cfg(windows)]
impl ClipboardBackend for WinClipboard {
    fn copy(&self, value: &[u8]) -> Result<(), ClipboardError> {
        let text = std::str::from_utf8(value)
            .map_err(|_| ClipboardError::Unavailable("the value is not text".into()))?;
        pvault_win::clipboard::copy_private(text)
            .map(|_| ())
            .map_err(|e| ClipboardError::Unavailable(e.to_string()))
    }

    fn paste(&self) -> Result<Option<Zeroizing<Vec<u8>>>, ClipboardError> {
        use pvault_win::clipboard::{Text, read_text};
        match read_text(MAX_COMPARE_BYTES)
            .map_err(|e| ClipboardError::Unavailable(e.to_string()))?
        {
            Text::None => Ok(None),
            Text::TooLong => Ok(Some(Zeroizing::new(Vec::new()))), // not ours, but not empty
            Text::Some(s) => Ok(Some(Zeroizing::new(s.as_bytes().to_vec()))),
        }
    }

    fn clear(&self) -> Result<(), ClipboardError> {
        pvault_win::clipboard::clear().map_err(|e| ClipboardError::Unavailable(e.to_string()))
    }
}

/// Runs the clear in a detached `pvault __clear-clipboard <seconds>` (own process group, so closing
/// the shell or Ctrl-C in it doesn't kill it).
#[derive(Debug, Default)]
pub struct DetachedClearer;

impl ClearScheduler for DetachedClearer {
    fn schedule(&self, fp: &Fingerprint, after: Duration) -> Result<(), ClipboardError> {
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.arg("__clear-clipboard")
            .arg(after.as_secs().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        detach(&mut cmd);
        let mut child = cmd.spawn()?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| ClipboardError::Io("no stdin for the clipboard clearer".into()))?;
        stdin.write_all(&fp.to_bytes())?;
        Ok(())
    }
}

/// Own process group: closing the shell or Ctrl-C in it doesn't kill the clearer.
#[cfg(unix)]
fn detach(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

/// Windows: a new process group without a console (`CREATE_NEW_PROCESS_GROUP |
/// DETACHED_PROCESS`), so Ctrl-C in the console doesn't reach it and closing it doesn't either.
#[cfg(windows)]
fn detach(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
}

/// The body of `pvault __clear-clipboard`: read the fingerprint from stdin, wait, clear.
pub fn run_clearer(
    cb: &dyn ClipboardBackend,
    input: &mut impl Read,
    after: Duration,
) -> Result<ClearOutcome, ClipboardError> {
    let mut b = [0u8; FINGERPRINT_BYTES];
    input.read_exact(&mut b)?;
    let fp = Fingerprint::from_bytes(&b);
    std::thread::sleep(after);
    clear_if_unchanged(cb, &fp)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// An in-memory clipboard.
    #[derive(Default)]
    pub struct FakeClipboard {
        pub content: Mutex<Option<Vec<u8>>>,
        pub clears: Mutex<u32>,
    }

    impl ClipboardBackend for FakeClipboard {
        fn copy(&self, value: &[u8]) -> Result<(), ClipboardError> {
            *self.content.lock().unwrap() = Some(value.to_vec());
            Ok(())
        }
        fn paste(&self) -> Result<Option<Zeroizing<Vec<u8>>>, ClipboardError> {
            Ok(self.content.lock().unwrap().clone().map(Zeroizing::new))
        }
        fn clear(&self) -> Result<(), ClipboardError> {
            *self.content.lock().unwrap() = None;
            *self.clears.lock().unwrap() += 1;
            Ok(())
        }
    }

    struct Recorder(Mutex<Vec<(Fingerprint, Duration)>>);
    impl ClearScheduler for Recorder {
        fn schedule(&self, fp: &Fingerprint, after: Duration) -> Result<(), ClipboardError> {
            self.0.lock().unwrap().push((fp.clone(), after));
            Ok(())
        }
    }

    struct Failing;
    impl ClearScheduler for Failing {
        fn schedule(&self, _: &Fingerprint, _: Duration) -> Result<(), ClipboardError> {
            Err(ClipboardError::Io("no".into()))
        }
    }

    #[test]
    fn fingerprint_round_trip_and_salting() {
        let a = Fingerprint::of(b"synthetic").unwrap();
        let b = Fingerprint::of(b"synthetic").unwrap();
        assert_ne!(a.to_bytes(), b.to_bytes(), "salt is random");
        assert!(a.matches(b"synthetic"));
        assert!(!a.matches(b"synthetiC"));
        assert_eq!(Fingerprint::from_bytes(&a.to_bytes()), a);
        assert_eq!(format!("{a:?}"), "Fingerprint(..)");
    }

    #[test]
    fn clears_only_our_value() {
        let cb = FakeClipboard::default();
        let sched = Recorder(Mutex::new(Vec::new()));
        let secs = copy_with_autoclear(&cb, &sched, b"value-1", 30).unwrap();
        assert_eq!(secs, 30);
        let (fp, after) = sched.0.lock().unwrap()[0].clone();
        assert_eq!(after, Duration::from_secs(30));

        // Still ours → cleared.
        assert_eq!(clear_if_unchanged(&cb, &fp).unwrap(), ClearOutcome::Cleared);
        assert_eq!(*cb.content.lock().unwrap(), None);
        // Already empty.
        assert_eq!(clear_if_unchanged(&cb, &fp).unwrap(), ClearOutcome::Empty);

        // The user copied something else meanwhile → left alone.
        copy_with_autoclear(&cb, &sched, b"value-1", 0).unwrap();
        assert_eq!(
            sched.0.lock().unwrap()[1].1,
            Duration::from_secs(DEFAULT_CLEAR_SECONDS.into())
        );
        cb.copy(b"user text").unwrap();
        assert_eq!(clear_if_unchanged(&cb, &fp).unwrap(), ClearOutcome::Changed);
        assert_eq!(
            cb.content.lock().unwrap().as_deref(),
            Some(&b"user text"[..])
        );
        assert_eq!(*cb.clears.lock().unwrap(), 1);
    }

    #[test]
    fn scheduler_failure_clears_at_once() {
        let cb = FakeClipboard::default();
        assert!(copy_with_autoclear(&cb, &Failing, b"v", 30).is_err());
        assert_eq!(*cb.content.lock().unwrap(), None);
    }

    #[test]
    fn clearer_reads_fingerprint_from_stdin() {
        let cb = FakeClipboard::default();
        cb.copy(b"v").unwrap();
        let fp = Fingerprint::of(b"v").unwrap();
        let out = run_clearer(&cb, &mut &fp.to_bytes()[..], Duration::ZERO).unwrap();
        assert_eq!(out, ClearOutcome::Cleared);
        assert!(run_clearer(&cb, &mut &[0u8; 10][..], Duration::ZERO).is_err());
    }
}
