//! The compositor's active window and layer surfaces, from Hyprland's IPC sockets (TM-R46: record
//! the target at hotkey time, re-check it right before and while typing).
//!
//! - `j/activewindow` on `$XDG_RUNTIME_DIR/hypr/$HYPRLAND_INSTANCE_SIGNATURE/.socket.sock` answers
//!   a JSON object (`address`, `pid`, `class`, `title`, …), or `{}` when no window has focus.
//! - A layer-shell surface (the picker, a launcher, an overlay) is **not** a window: it never shows
//!   up in `activewindow`, even while it holds the keyboard (P3B-6). Hyprland 0.57's IPC doesn't
//!   say which layer has keyboard focus or which asked for exclusive keyboard interactivity
//!   (`j/layers` lists address, geometry, namespace and pid only; checked in Hyprland's
//!   `src/ipc/s1/Commands.cpp`). So the fill refuses to type while a layer surface on the `top`
//!   or `overlay` level is mapped that wasn't there when the hotkey was pressed (other than the
//!   picker's own), and while any foreign layer sits on the `overlay` level.
//! - `.socket2.sock` streams events; while typing, an `activewindowv2` naming another window, an
//!   `openlayer` or a `focusedmon` aborts the fill ([`FocusWatch`]).
//! - The socket paths are checked before every use: `hypr/` and `hypr/<sig>/` must be real
//!   directories (not symlinks) owned by us and not group- or world-writable, the sockets must be
//!   sockets owned by us, and the command socket must be the same inode as at start. Same-uid code
//!   can still replace them (or run a fake Hyprland) before the daemon starts: these checks catch
//!   accidents and late swaps, not a same-uid attacker (TM-R40: the touch is the boundary).

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Deserialize;

use super::FillError;
use crate::ssh_agent::text;

/// Longest reply we read (an `activewindow` answer is a few hundred bytes, `layers` a few KiB).
const MAX_REPLY: u64 = 256 * 1024;
/// Longest title we keep for display.
const MAX_TITLE_CHARS: usize = 80;
/// The picker's layer-shell namespace (`pvault-picker/src/app.rs`). Any same-uid client can use it
/// too; it is only exempt from the "new layer" rule because the picker is open while typing.
pub const PICKER_NAMESPACE: &str = "pvault-picker";
/// Layer levels: 0 background, 1 bottom, 2 top, 3 overlay.
const LEVEL_TOP: u8 = 2;
const LEVEL_OVERLAY: u8 = 3;

/// A window, as the compositor sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowInfo {
    /// Compositor address (Hyprland: `0x…`). Identifies the window while it exists.
    pub address: String,
    /// Owning process.
    pub pid: Option<i32>,
    /// App id / class. Chosen by the app itself: a display hint only.
    pub class: String,
    /// Title (shortened, control/bidi characters removed). Chosen by the app itself.
    pub title: String,
    /// The owning process's exe (from `/proc`, cleaned), filled in by the fill service. A hint.
    pub exe: Option<String>,
}

impl WindowInfo {
    /// Whether `other` is the same window (address and pid).
    pub fn same_window(&self, other: &WindowInfo) -> bool {
        self.address == other.address && self.pid == other.pid
    }
}

/// A mapped layer-shell surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerInfo {
    /// Compositor address.
    pub address: String,
    /// 0 background, 1 bottom, 2 top, 3 overlay.
    pub level: u8,
    /// The namespace the client chose.
    pub namespace: String,
    /// Owning process.
    pub pid: Option<i32>,
}

impl LayerInfo {
    /// A layer that could take the keyboard over the target (top or overlay level).
    pub fn above_windows(&self) -> bool {
        self.level >= LEVEL_TOP
    }

    /// The picker's own surface (by namespace: a hint).
    pub fn is_picker(&self) -> bool {
        self.namespace == PICKER_NAMESPACE
    }
}

/// Set while a fill types when the compositor reports a focus change (see [`Compositor::watch`]).
/// Dropping it stops the watcher.
pub struct FocusWatch {
    changed: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

impl FocusWatch {
    /// A watch that a test (or another compositor) sets by hand.
    pub fn manual() -> (Self, Arc<AtomicBool>) {
        let changed = Arc::new(AtomicBool::new(false));
        (
            Self {
                changed: changed.clone(),
                stop: Arc::new(AtomicBool::new(false)),
            },
            changed,
        )
    }

    /// Whether focus moved since the watch started.
    pub fn changed(&self) -> bool {
        self.changed.load(Ordering::SeqCst)
    }
}

impl Drop for FocusWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Where the active window comes from (Hyprland in production, a fake in tests).
pub trait Compositor: Send + Sync + 'static {
    /// The window with keyboard focus, or `None` (no window, e.g. an empty workspace). Blocking.
    fn active_window(&self) -> Result<Option<WindowInfo>, FillError>;

    /// Every mapped layer surface. Blocking. Default: none (a compositor without layers).
    fn layers(&self) -> Result<Vec<LayerInfo>, FillError> {
        Ok(Vec::new())
    }

    /// Starts watching for focus changes away from `target` (window or layer). `None`: the
    /// compositor can't; the per-key checks still run. Blocking.
    fn watch(&self, _target: &WindowInfo) -> Option<FocusWatch> {
        None
    }

    /// Whether `layer` (named [`PICKER_NAMESPACE`]) belongs to the real picker: its pid runs the
    /// `pvault-picker` next to this daemon (audit run 1, hardening: the namespace is chosen by the
    /// client, so any Wayland client that may use layer-shell could take it). Default: that check
    /// on `/proc`.
    fn is_our_picker(&self, layer: &LayerInfo) -> bool {
        layer.pid.is_some_and(runs_our_picker)
    }
}

/// `/proc/<pid>/exe` is the `pvault-picker` in this daemon's own directory (either may have been
/// replaced by an upgrade since it started: the ` (deleted)` suffix is ignored).
fn runs_our_picker(pid: i32) -> bool {
    let strip = |p: PathBuf| -> Option<PathBuf> {
        let t = p.to_str()?;
        Some(PathBuf::from(t.strip_suffix(" (deleted)").unwrap_or(t)))
    };
    let Some(want) = std::env::current_exe()
        .ok()
        .and_then(strip)
        .and_then(|d| d.parent().map(|p| p.join("pvault-picker")))
    else {
        return false;
    };
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(strip)
        .is_some_and(|exe| exe == want)
}

/// Hyprland's IPC sockets.
#[derive(Debug, Clone)]
pub struct Hyprland {
    socket: PathBuf,
    /// (device, inode) of the command socket when it was opened.
    pinned: (u64, u64),
}

/// The command socket's path from `$XDG_RUNTIME_DIR` and `$HYPRLAND_INSTANCE_SIGNATURE`.
pub fn socket_path(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> Result<PathBuf, FillError> {
    let runtime = get("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(FillError::NoCompositor("XDG_RUNTIME_DIR is not set"))?;
    let sig = get("HYPRLAND_INSTANCE_SIGNATURE")
        .and_then(|s| s.into_string().ok())
        .ok_or(FillError::NoCompositor(
            "HYPRLAND_INSTANCE_SIGNATURE is not set yet (the session's `systemctl --user \
             import-environment` adds it; the daemon checks again at each request)",
        ))?;
    // The signature is a single path component.
    if sig.is_empty() || sig.contains('/') || sig == "." || sig == ".." {
        return Err(FillError::NoCompositor("bad HYPRLAND_INSTANCE_SIGNATURE"));
    }
    Ok(runtime.join("hypr").join(sig).join(".socket.sock"))
}

fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A real directory (not a symlink) of ours, not writable by group or others.
fn check_dir(p: &Path) -> Result<(), FillError> {
    let md = std::fs::symlink_metadata(p)
        .map_err(|e| FillError::Compositor(format!("Hyprland ipc dir: {e}")))?;
    if !md.file_type().is_dir() || md.uid() != uid() || md.mode() & 0o022 != 0 {
        return Err(FillError::Compositor(format!(
            "Hyprland ipc dir {} is not a private directory of ours",
            p.display()
        )));
    }
    Ok(())
}

/// A socket (not a symlink) of ours, in a checked directory. Returns (device, inode).
fn check_socket(p: &Path) -> Result<(u64, u64), FillError> {
    let dir = p
        .parent()
        .ok_or(FillError::NoCompositor("bad Hyprland socket path"))?;
    check_dir(dir)?;
    if dir.file_name().is_some_and(|n| n != "hypr")
        && let Some(hypr) = dir
            .parent()
            .filter(|d| d.file_name().is_some_and(|n| n == "hypr"))
    {
        check_dir(hypr)?;
    }
    let md = std::fs::symlink_metadata(p)
        .map_err(|e| FillError::Compositor(format!("cannot reach Hyprland: {e}")))?;
    if !md.file_type().is_socket() || md.uid() != uid() {
        return Err(FillError::Compositor(format!(
            "{} is not a socket of ours",
            p.display()
        )));
    }
    Ok((md.dev(), md.ino()))
}

/// A socket timeout shows up as `EAGAIN` ("Resource temporarily unavailable"); say what it means.
fn ipc_error(e: std::io::Error) -> FillError {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            FillError::Compositor("Hyprland ipc: no answer within 2 s".into())
        }
        _ => FillError::Compositor(format!("Hyprland ipc: {e}")),
    }
}

impl Hyprland {
    /// From `$XDG_RUNTIME_DIR` and `$HYPRLAND_INSTANCE_SIGNATURE`; the socket is checked and
    /// pinned now.
    pub fn from_env() -> Result<Self, FillError> {
        Self::open(socket_path(|k| std::env::var_os(k))?)
    }

    /// A given command socket path, checked and pinned (its directory must be private and ours).
    pub fn open(socket: impl Into<PathBuf>) -> Result<Self, FillError> {
        let socket = socket.into();
        let pinned = check_socket(&socket)?;
        Ok(Self { socket, pinned })
    }

    /// The socket path.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    fn connect(&self, path: &Path, pin: Option<(u64, u64)>) -> Result<UnixStream, FillError> {
        let now = check_socket(path)?;
        if pin.is_some_and(|p| p != now) {
            return Err(FillError::Compositor(
                "Hyprland's ipc socket was replaced since the daemon started".into(),
            ));
        }
        UnixStream::connect(path)
            .map_err(|e| FillError::Compositor(format!("cannot reach Hyprland: {e}")))
    }

    fn request(&self, cmd: &str) -> Result<Vec<u8>, FillError> {
        let mut s = self.connect(&self.socket, Some(self.pinned))?;
        let t = Some(Duration::from_secs(2));
        s.set_read_timeout(t).ok();
        s.set_write_timeout(t).ok();
        s.write_all(cmd.as_bytes()).map_err(ipc_error)?;
        let mut out = Vec::new();
        s.take(MAX_REPLY + 1)
            .read_to_end(&mut out)
            .map_err(ipc_error)?;
        if out.len() as u64 > MAX_REPLY {
            return Err(FillError::Compositor("Hyprland ipc reply too large".into()));
        }
        Ok(out)
    }
}

impl Hyprland {
    /// The monitors (`j/monitors`), in logical (scaled) coordinates: where the tray panel goes.
    pub fn monitors(&self) -> Result<Vec<MonitorInfo>, FillError> {
        parse_monitors(&self.request("j/monitors")?)
    }

    /// The cursor position (`j/cursorpos`), in global logical coordinates.
    pub fn cursor_pos(&self) -> Result<(i32, i32), FillError> {
        parse_cursor_pos(&self.request("j/cursorpos")?)
    }
}

/// A monitor in global logical coordinates.
#[derive(Debug, Clone, PartialEq)]
pub struct MonitorInfo {
    /// Its output name (`DP-1`), which layer-shell clients can target.
    pub name: String,
    /// Left edge.
    pub x: i32,
    /// Top edge.
    pub y: i32,
    /// Logical width (pixels / scale, sides swapped when rotated).
    pub width: i32,
    /// Logical height.
    pub height: i32,
    /// It has the focus.
    pub focused: bool,
}

impl MonitorInfo {
    /// Whether the point is on this monitor.
    pub fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.x && x < self.x + self.width && y >= self.y && y < self.y + self.height
    }
}

#[derive(Deserialize)]
struct RawMonitorInfo {
    name: String,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    #[serde(default = "one")]
    scale: f64,
    #[serde(default)]
    transform: i32,
    #[serde(default)]
    focused: bool,
}

fn one() -> f64 {
    1.0
}

/// Parses a `j/monitors` reply.
pub fn parse_monitors(json: &[u8]) -> Result<Vec<MonitorInfo>, FillError> {
    let raw: Vec<RawMonitorInfo> = serde_json::from_slice(json)
        .map_err(|_| FillError::Compositor("unexpected monitors reply from Hyprland".into()))?;
    Ok(raw
        .into_iter()
        .map(|m| {
            let scale = if m.scale > 0.0 { m.scale } else { 1.0 };
            let (w, h) = if m.transform % 2 == 1 {
                (m.height, m.width)
            } else {
                (m.width, m.height)
            };
            #[allow(clippy::cast_possible_truncation)]
            let logical = |v: i32| (f64::from(v) / scale).round() as i32;
            MonitorInfo {
                name: text::clean(&m.name, MAX_TITLE_CHARS),
                x: m.x,
                y: m.y,
                width: logical(w),
                height: logical(h),
                focused: m.focused,
            }
        })
        .collect())
}

#[derive(Deserialize)]
struct RawCursor {
    x: f64,
    y: f64,
}

/// Parses a `j/cursorpos` reply (`{"x": 1, "y": 2}`).
pub fn parse_cursor_pos(json: &[u8]) -> Result<(i32, i32), FillError> {
    let c: RawCursor = serde_json::from_slice(json)
        .map_err(|_| FillError::Compositor("unexpected cursorpos reply from Hyprland".into()))?;
    #[allow(clippy::cast_possible_truncation)]
    Ok((c.x.round() as i32, c.y.round() as i32))
}

impl Compositor for Hyprland {
    fn active_window(&self) -> Result<Option<WindowInfo>, FillError> {
        parse_active_window(&self.request("j/activewindow")?)
    }

    fn layers(&self) -> Result<Vec<LayerInfo>, FillError> {
        parse_layers(&self.request("j/layers")?)
    }

    fn watch(&self, target: &WindowInfo) -> Option<FocusWatch> {
        let path = self.socket.with_file_name(".socket2.sock");
        let stream = match self.connect(&path, None) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "fill: no Hyprland event socket; per-key checks only");
                return None;
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .ok();
        let (watch, changed) = FocusWatch::manual();
        let stop = watch.stop.clone();
        // activewindowv2 carries the address without "0x".
        let target_addr = target.address.trim_start_matches("0x").to_owned();
        std::thread::spawn(move || {
            let mut r = BufReader::new(stream.take(16 * 1024 * 1024));
            let mut line = String::new();
            while !stop.load(Ordering::SeqCst) {
                match r.read_line(&mut line) {
                    Ok(0) => {
                        // Hyprland went away: nothing typed after this is checked by events.
                        changed.store(true, Ordering::SeqCst);
                        return;
                    }
                    Ok(_) => {
                        if line.ends_with('\n') {
                            if focus_event_moves_away(line.trim_end(), &target_addr) {
                                changed.store(true, Ordering::SeqCst);
                            }
                            line.clear();
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => {
                        changed.store(true, Ordering::SeqCst);
                        return;
                    }
                }
            }
        });
        Some(watch)
    }
}

/// Whether a socket2 event line means keyboard focus may have left `target_addr` (hex, no `0x`).
pub fn focus_event_moves_away(line: &str, target_addr: &str) -> bool {
    let Some((event, data)) = line.split_once(">>") else {
        return false;
    };
    match event {
        "activewindowv2" => data.trim_start_matches("0x") != target_addr,
        "openlayer" | "focusedmon" | "focusedmonv2" => true,
        _ => false,
    }
}

#[derive(Deserialize)]
struct RawWindow {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    pid: Option<i64>,
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

/// Parses a `j/activewindow` reply.
pub fn parse_active_window(json: &[u8]) -> Result<Option<WindowInfo>, FillError> {
    let raw: RawWindow = serde_json::from_slice(json)
        .map_err(|_| FillError::Compositor("unexpected reply from Hyprland".into()))?;
    let Some(address) = raw.address.filter(|a| !a.is_empty()) else {
        return Ok(None);
    };
    let pid = raw
        .pid
        .and_then(|p| i32::try_from(p).ok())
        .filter(|&p| p > 0);
    Ok(Some(WindowInfo {
        address,
        pid,
        class: clean(&raw.class.unwrap_or_default()),
        title: clean(&raw.title.unwrap_or_default()),
        exe: None,
    }))
}

#[derive(Deserialize)]
struct RawMonitor {
    #[serde(default)]
    levels: std::collections::BTreeMap<String, Vec<RawLayer>>,
}

#[derive(Deserialize)]
struct RawLayer {
    #[serde(default)]
    address: String,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    pid: Option<i64>,
}

/// Parses a `j/layers` reply: `{ "<monitor>": { "levels": { "0": [ {address, namespace, pid,
/// …} ], … } }, … }`.
pub fn parse_layers(json: &[u8]) -> Result<Vec<LayerInfo>, FillError> {
    let raw: std::collections::BTreeMap<String, RawMonitor> = serde_json::from_slice(json)
        .map_err(|_| FillError::Compositor("unexpected layers reply from Hyprland".into()))?;
    let mut out = Vec::new();
    for mon in raw.into_values() {
        for (level, layers) in mon.levels {
            let Ok(level) = level.parse::<u8>() else {
                continue;
            };
            for l in layers {
                out.push(LayerInfo {
                    address: l.address,
                    level,
                    namespace: text::clean(&l.namespace, MAX_TITLE_CHARS),
                    pid: l.pid.and_then(|p| i32::try_from(p).ok()).filter(|&p| p > 0),
                });
            }
        }
    }
    Ok(out)
}

/// A layer that blocks typing: on the overlay level and not the picker's, or on the top/overlay
/// level and not in `baseline` (mapped after the hotkey) and not the picker's. The picker's is one
/// named [`PICKER_NAMESPACE`] that `ours` confirms ([`Compositor::is_our_picker`]).
pub fn blocking_layer<'a>(
    now: &'a [LayerInfo],
    baseline: &[String],
    ours: impl Fn(&LayerInfo) -> bool,
) -> Option<&'a LayerInfo> {
    now.iter().find(|l| {
        l.above_windows()
            && !(l.is_picker() && ours(l))
            && (l.level >= LEVEL_OVERLAY || !baseline.contains(&l.address))
    })
}

/// Drops control, bidi and format characters and shortens, for display (P3B-14).
fn clean(s: &str) -> String {
    text::clean(s, MAX_TITLE_CHARS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn parses_a_window() {
        let j = br#"{"address":"0x55d0c3a0","mapped":true,"pid":4242,"class":"org.gnome.Nautilus",
                     "title":"Files\u0007 bell","workspace":{"id":1}}"#;
        let w = parse_active_window(j).unwrap().unwrap();
        assert_eq!(w.address, "0x55d0c3a0");
        assert_eq!(w.pid, Some(4242));
        assert_eq!(w.class, "org.gnome.Nautilus");
        assert_eq!(w.title, "Files? bell");
    }

    #[test]
    fn empty_object_is_no_window() {
        assert_eq!(parse_active_window(b"{}").unwrap(), None);
        assert!(parse_active_window(b"not json").is_err());
    }

    #[test]
    fn long_titles_are_shortened() {
        let j = format!(
            r#"{{"address":"0x1","pid":1,"class":"c","title":"{}"}}"#,
            "t".repeat(500)
        );
        let w = parse_active_window(j.as_bytes()).unwrap().unwrap();
        assert_eq!(w.title.chars().count(), MAX_TITLE_CHARS + 1);
        let j = r#"{"address":"0x1","pid":1,"class":"c\u202e","title":"a\u2066b"}"#;
        let w = parse_active_window(j.as_bytes()).unwrap().unwrap();
        assert_eq!((w.class.as_str(), w.title.as_str()), ("c?", "a?b"));
    }

    #[test]
    fn parses_layers_and_finds_blockers() {
        let j = br#"{"DP-1": {"levels": {"0": [], "1": [],
            "2": [{"address":"0xbar","x":0,"y":0,"w":10,"h":10,"alpha":1,"namespace":"waybar","pid":5}],
            "3": [{"address":"0xpick","namespace":"pvault-picker","pid":6}]}}}"#;
        let l = parse_layers(j).unwrap();
        assert_eq!(l.len(), 2);
        let baseline = vec!["0xbar".to_owned()];
        assert_eq!(blocking_layer(&l, &baseline, |_| true), None);
        // A layer that only calls itself the picker (another pid) blocks.
        assert_eq!(
            blocking_layer(&l, &baseline, |_| false).unwrap().address,
            "0xpick"
        );
        // A new top-level layer, or anything foreign on the overlay level, blocks.
        let mut more = l.clone();
        more.push(LayerInfo {
            address: "0xnew".into(),
            level: 2,
            namespace: "evil".into(),
            pid: Some(7),
        });
        assert_eq!(
            blocking_layer(&more, &baseline, |_| true).unwrap().address,
            "0xnew"
        );
        let mut over = l.clone();
        over.push(LayerInfo {
            address: "0xold".into(),
            level: 3,
            namespace: "notify".into(),
            pid: Some(8),
        });
        let baseline2 = vec!["0xbar".to_owned(), "0xold".to_owned()];
        assert_eq!(
            blocking_layer(&over, &baseline2, |_| true).unwrap().address,
            "0xold"
        );
        // Background and bottom layers never block.
        let low = vec![LayerInfo {
            address: "0xwall".into(),
            level: 0,
            namespace: "wallpaper".into(),
            pid: None,
        }];
        assert_eq!(blocking_layer(&low, &[], |_| true), None);
    }

    #[test]
    fn focus_events() {
        assert!(!focus_event_moves_away(
            "activewindowv2>>55d0c3a0",
            "55d0c3a0"
        ));
        assert!(focus_event_moves_away("activewindowv2>>1234", "55d0c3a0"));
        assert!(focus_event_moves_away("activewindowv2>>", "55d0c3a0"));
        assert!(focus_event_moves_away("openlayer>>evil", "55d0c3a0"));
        assert!(!focus_event_moves_away("workspace>>2", "55d0c3a0"));
        assert!(!focus_event_moves_away("garbage", "55d0c3a0"));
    }

    #[test]
    fn socket_path_from_env() {
        let vars = |k: &str| match k {
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "HYPRLAND_INSTANCE_SIGNATURE" => Some(OsString::from("abc_123")),
            _ => None,
        };
        assert_eq!(
            socket_path(vars).unwrap(),
            Path::new("/run/user/1000/hypr/abc_123/.socket.sock")
        );
        let bad = |k: &str| match k {
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "HYPRLAND_INSTANCE_SIGNATURE" => Some(OsString::from("../x")),
            _ => None,
        };
        assert!(socket_path(bad).is_err());
        assert!(socket_path(|_| None).is_err());
    }

    #[test]
    fn socket_checks() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let sig = dir.path().join("hypr").join("sig");
        std::fs::create_dir_all(&sig).unwrap();
        for d in [dir.path().join("hypr"), sig.clone()] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = sig.join(".socket.sock");
        let _l = UnixListener::bind(&path).unwrap();
        assert!(Hyprland::open(&path).is_ok());
        // A symlink in place of the socket is refused.
        let link = sig.join("link.sock");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Hyprland::open(&link).is_err());
        // A group-writable directory is refused.
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(Hyprland::open(&path).is_err());
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o700)).unwrap();
        // A replaced socket (new inode) is refused after start. The old socket is moved aside,
        // not deleted: ext4 (CI's container overlay) hands a freed inode number straight to the
        // next file, so delete + bind can give the new socket the old (device, inode). Hyprland's
        // real socket is on tmpfs (`$XDG_RUNTIME_DIR`), whose inode numbers only count up.
        let h = Hyprland::open(&path).unwrap();
        std::fs::rename(&path, sig.join("old.sock")).unwrap();
        let _l2 = UnixListener::bind(&path).unwrap();
        let e = h.active_window().unwrap_err();
        assert!(e.to_string().contains("replaced"), "{e}");
    }

    #[test]
    fn talks_to_a_fake_hyprland_socket() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join(".socket.sock");
        let l = UnixListener::bind(&path).unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"j/activewindow");
            s.write_all(br#"{"address":"0xabc","pid":7,"class":"kitty","title":"t"}"#)
                .unwrap();
        });
        let w = Hyprland::open(&path)
            .unwrap()
            .active_window()
            .unwrap()
            .unwrap();
        assert_eq!(w.address, "0xabc");
        assert_eq!(w.pid, Some(7));
        t.join().unwrap();
    }
}
