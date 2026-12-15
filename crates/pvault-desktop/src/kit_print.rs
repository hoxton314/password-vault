//! The printable recovery-kit page (crypto §7.2, CR-19).
//!
//! The primary path is writing the kit down by hand. Printing is offered with its limits stated:
//! we write one self-contained, light HTML page (kit in groups + QR as inline SVG, no external
//! resources, no title or file name hinting at the content) to a path the user picks — by default
//! in `$XDG_RUNTIME_DIR` (a tmpfs, private to the user, gone at logout) — with mode 0600 and
//! `O_EXCL`. The user opens it in a browser and prints to a **directly attached** printer, then
//! deletes it with the button (overwrite + unlink; best effort on a copy-on-write or journalling
//! file system, which is why the runtime dir is the default).
//!
//! **Windows (OC-5, crypto §7.2):** there is no RAM-only folder, so the page is on disk, and the
//! app deletes it by itself ([`janitor`]): when the owner confirms the kit is written down, when the
//! kit page goes away for any reason (dialog closed, flow left), at the latest 10 minutes after it
//! was written, and at every start (leftover `page-<hex>.html` in the run dir). A failed delete is
//! retried every 5 s for a minute, then the window shows a blocking warning naming the path.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use qrcode::{EcLevel, QrCode};
use zeroize::Zeroizing;

use crate::widgets::fmt_time;

/// What the page shows next to the kit (crypto §7.2).
#[derive(Debug, Clone, Default)]
pub struct KitMeta {
    /// Account name.
    pub account: Option<String>,
    /// Server origin.
    pub server: String,
    /// Created, ms since the epoch.
    pub created_ms: i64,
    /// `recovery_gen`, if known.
    pub recovery_gen: Option<u32>,
    /// `user_key_epoch`, if known.
    pub user_key_epoch: Option<u32>,
    /// The device the kit was made on, if known ("Created … · arch-desk").
    pub device: Option<String>,
}

/// The warning (crypto §7.3, D18), on screen and on paper.
pub const KIT_WARNING: &str = "This recovery kit is the most powerful secret of your vault. On its own it \
removes every security key and sets a new master password (after a 24-hour wait that any of your \
devices can cancel), and together with any server backup it decrypts everything at once. Keep it \
offline, on paper, where only you can reach it.";

/// Print advice (CR-19).
#[cfg(unix)]
pub const PRINT_ADVICE: &str = "Print only to a printer attached directly to this computer. Network \
printers and \"Save as PDF\" keep copies. On Linux, set `PreserveJobFiles No` in CUPS. Delete the \
file afterwards with the button here.";

/// Print advice (CR-19), Windows: no RAM-only temp dir, so the page is on disk until deleted.
#[cfg(windows)]
pub const PRINT_ADVICE: &str = "Print only to a printer attached directly to this computer. Network \
printers, \"Microsoft Print to PDF\" and \"Save as PDF\" keep copies. Windows has no RAM-only \
temporary folder: the page is written to your disk (in %LOCALAPPDATA%\\PasswordVault\\run, readable \
only by you). The app deletes it by itself (overwritten first, which an SSD may not honour) when you \
confirm you wrote the kit down, when this page closes, and at the latest after 10 minutes. Your \
browser's history and cache may keep the page: open it in a private window.";

/// The default path: `$XDG_RUNTIME_DIR/<random>.html` (tmpfs, user-only), else the home dir.
#[cfg(unix)]
pub fn default_path() -> PathBuf {
    let mut name = [0u8; 6];
    let _ = getrandom_name(&mut name);
    let stem: String = name.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    dir.join(format!("page-{stem}.html"))
}

#[cfg(unix)]
fn getrandom_name(buf: &mut [u8]) -> std::io::Result<()> {
    // Not a secret; only avoids collisions. /dev/urandom keeps us off another RNG dependency.
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

/// The default path on Windows: `%LOCALAPPDATA%\PasswordVault\run\page-<random>.html` (on disk:
/// Windows has no tmpfs; the file itself gets a user-only DACL in [`write_private`]). The name is
/// 12 hex digits from the OS RNG. Falls back to the user's profile dir.
#[cfg(windows)]
pub fn default_path() -> PathBuf {
    use pvault_core::rng::{OsRng, SecureRng};
    let mut name = [0u8; 6];
    let _ = OsRng.try_fill(&mut name);
    let stem: String = name.iter().map(|b| format!("{b:02x}")).collect();
    let dir = pvault_native::paths::Paths::from_env()
        .ok()
        .and_then(|p| {
            std::fs::create_dir_all(&p.xdg_runtime_dir).ok()?;
            p.ensure_runtime_dir().ok()?;
            Some(p.runtime_dir)
        })
        .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    dir.join(format!("page-{stem}.html"))
}

/// Opens the written page with the default browser (`ShellExecuteW "open"` on the absolute path).
#[cfg(windows)]
pub fn open_in_browser(path: &Path) -> std::io::Result<()> {
    pvault_win::private_file::open_with_default_app(path)
}

/// One kit group as HTML: digits bold and underlined, so they stay distinct from letters on a
/// greyscale print (0/O, 1/I). The group's characters are only `0-9A-Z`; anything else is escaped.
fn group_html(g: &str) -> String {
    let mut out = String::new();
    for c in g.chars() {
        if c.is_ascii_digit() {
            out.push_str("<b>");
            out.push(c);
            out.push_str("</b>");
        } else {
            out.push_str(&escape(c.encode_utf8(&mut [0; 4])));
        }
    }
    out
}

/// The page (board `L-Kit`): light, A4, one sheet (the only light surface of the app). The key
/// mark, the wordmark and "RECOVERY KIT" over a 2 pt rule; the account table; the kit as `PV1`
/// plus 14 numbered cells (four to a row) in large monospace (Fira Code if installed) with the
/// real QR beside them; the warning in a 2 pt frame; when and how to use it; lines to write where
/// the keys are kept; the alphabet note and the print date at the foot. Returned zeroizing: it
/// holds the kit.
pub fn render_html(kit: &str, meta: &KitMeta) -> Zeroizing<String> {
    let upper = Zeroizing::new(kit.trim().to_ascii_uppercase());
    let qr = Zeroizing::new(
        QrCode::with_error_correction_level(upper.as_bytes(), EcLevel::M)
            .map(|c| {
                c.render::<qrcode::render::svg::Color<'_>>()
                    .min_dimensions(200, 200)
                    .quiet_zone(true)
                    .build()
            })
            .unwrap_or_default(),
    );
    let mut groups: Vec<&str> = upper.split('-').filter(|g| !g.is_empty()).collect();
    let prefix = if groups.first() == Some(&"PV1") {
        groups.remove(0);
        "PV1"
    } else {
        ""
    };
    let mut cells = Zeroizing::new(String::new());
    if !prefix.is_empty() {
        cells.push_str(&format!(
            "<div class=\"c p\"><i>prefix</i><span>{}</span></div>",
            escape(prefix)
        ));
    }
    for (i, g) in groups.iter().enumerate() {
        cells.push_str(&format!(
            "<div class=\"c\"><i>{:02}</i><span>{}</span></div>",
            i + 1,
            group_html(g)
        ));
    }
    let mut facts = String::new();
    let mut fact = |k: &str, v: &str, mono: bool| {
        facts.push_str(&format!(
            "<span class=\"k\">{}</span><span{}>{}</span>",
            escape(k),
            if mono { " class=\"mono\"" } else { "" },
            escape(v)
        ));
    };
    if let Some(a) = &meta.account {
        fact("Account", a, false);
    }
    fact("Server", &meta.server, true);
    let created = fmt_time(meta.created_ms);
    match &meta.device {
        Some(d) => fact("Created", &format!("{created} \u{b7} {d}"), false),
        None => fact("Created", &created, false),
    }
    if let Some(g) = meta.recovery_gen {
        fact("Kit generation", &g.to_string(), true);
    }
    if let Some(e) = meta.user_key_epoch {
        fact("Key epoch", &e.to_string(), true);
    }
    let label = if prefix.is_empty() {
        format!("RECOVERY KEY &middot; {} GROUPS", groups.len())
    } else {
        format!(
            "RECOVERY KEY &middot; {} + {} GROUPS",
            escape(prefix),
            groups.len()
        )
    };
    let printed: String = fmt_time(meta.created_ms).chars().take(10).collect();
    let generation = meta
        .recovery_gen
        .map_or_else(String::new, |g| format!("Kit generation {g} &middot; "));
    Zeroizing::new(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>&#8203;</title>\
<meta name=\"referrer\" content=\"no-referrer\"><style>\
@page{{size:A4;margin:15mm 16mm}}\
*{{box-sizing:border-box}}\
body{{margin:0 auto;max-width:178mm;background:#fff;color:#141519;\
font:11pt/1.45 'Space Grotesk','DejaVu Sans',system-ui,sans-serif;\
display:flex;flex-direction:column;gap:5.5mm}}\
.mono{{font-family:'Fira Code','DejaVu Sans Mono',ui-monospace,monospace}}\
header{{display:flex;align-items:center;gap:3mm;padding-bottom:3.5mm;border-bottom:2pt solid #141519}}\
header svg{{width:7.5mm;height:7.5mm}}header .w{{font-size:18pt;font-weight:500;letter-spacing:-.035em;flex-grow:1}}\
header .t{{font-size:10pt;font-weight:700;letter-spacing:.08em}}\
.facts{{display:grid;grid-template-columns:30mm minmax(0,1fr);row-gap:1.5mm}}\
.k,.lab{{color:#5A616D}}\
.lab{{font-size:10pt;font-weight:700;letter-spacing:.06em}}\
.key{{display:flex;flex-direction:column;gap:2.5mm}}\
.row{{display:flex;gap:6mm;align-items:flex-start}}\
.grid{{flex-grow:1;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:2mm}}\
.c{{display:flex;flex-direction:column;gap:1mm;padding:2mm 2.6mm;border:1px solid #C9CDD4;border-radius:1mm}}\
.c.p{{border:2pt solid #141519}}\
.c i{{font:normal 9pt/1 'Space Grotesk','DejaVu Sans',sans-serif;color:#5A616D}}\
.c span{{font:500 18pt/1.3 'Fira Code','DejaVu Sans Mono',ui-monospace,monospace;letter-spacing:.06em}}\
.c b{{font-weight:800;text-decoration:underline;text-underline-offset:1.2mm;text-decoration-thickness:.4mm}}\
.qr svg{{width:45mm;height:45mm;display:block}}\
.warn{{display:flex;flex-direction:column;gap:2mm;padding:3.5mm 4mm;border:2pt solid #141519;border-radius:1mm}}\
.warn strong{{font-size:12pt}}\
.two{{display:grid;grid-template-columns:1fr 1fr;gap:5mm;font-size:10.5pt}}\
.two div{{display:flex;flex-direction:column;gap:1.5mm}}\
.lines{{display:grid;grid-template-columns:42mm minmax(0,1fr);row-gap:3.5mm;font-size:10.5pt}}\
.lines .l{{border-bottom:1px solid #8A919C}}\
footer{{margin-top:auto;display:flex;justify-content:space-between;padding-top:3mm;\
border-top:1px solid #C9CDD4;font-size:9pt;color:#5A616D}}\
@media screen{{body{{padding:12mm}}}}</style></head><body>\
<header><svg viewBox=\"0 0 64 64\" aria-hidden=\"true\"><path fill=\"#141519\" fill-rule=\"evenodd\" d=\"{mark}\"/></svg>\
<span class=\"w\">password vault</span><span class=\"t\">RECOVERY KIT</span></header>\
<div class=\"facts\">{facts}</div>\
<div class=\"key\"><span class=\"lab\">{label}</span>\
<div class=\"row\"><div class=\"grid\">{cells}</div><div class=\"qr\">{qr}</div></div>\
<span class=\"k\">Digits are <b>bold and underlined</b>. Letters are not case-sensitive. The QR holds \
the same key and is as secret as the groups.</span></div>\
<div class=\"warn\"><strong>This key alone can reset your account.</strong><span>{warning} Store this \
page somewhere you'd store a passport, not next to your computer. Don't photograph it.</span></div>\
<div class=\"two\"><div><b>When to use it</b><span>You forgot the master password, or you lost both \
security keys. Not for a new phone or computer: enrol those normally.</span></div>\
<div><b>How</b><span>Install Password Vault, choose <i>Recover the account</i>, type this key. After \
24 hours set a new master password and register 2 keys. Afterwards delete the file this page was \
printed from (the button in the app).</span></div></div>\
<div class=\"key\"><span class=\"lab\">ALSO WRITE DOWN BY HAND (OPTIONAL)</span><div class=\"lines\">\
<span class=\"k\">Where key 1 is kept</span><span class=\"l\"></span>\
<span class=\"k\">Where key 2 is kept</span><span class=\"l\"></span>\
<span class=\"k\">Server admin contact</span><span class=\"l\"></span></div></div>\
<footer><span>Characters: no I, L, O or U. 0 and 1 are digits.</span><span>{generation}printed {printed}</span></footer>\
</body></html>",
        mark = pvault_ui::icons::MARK_PATH,
        label = label,
        cells = *cells,
        qr = *qr,
        warning = escape(KIT_WARNING),
        generation = generation,
        printed = escape(&printed),
    ))
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Writes `contents` to a new file at `path` (refuses an existing one), mode 0600.
#[cfg(unix)]
pub fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    if !path.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "use an absolute path",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()
}

/// Windows: writes `contents` to a new file at `path` (`CREATE_NEW`, refuses an existing one) with a
/// protected DACL granting only the current user.
#[cfg(windows)]
pub fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    let mut f = pvault_win::private_file::create_new(path)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()
}

/// Overwrites the file with zeros, syncs and removes it (best effort on COW / journalling file
/// systems; the default path is on tmpfs).
pub fn shred(path: &Path) -> std::io::Result<()> {
    let len = std::fs::metadata(path)?.len();
    {
        let mut f = OpenOptions::new().write(true).open(path)?;
        let zeros = vec![0u8; 8192];
        let mut left = len;
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            f.write_all(&zeros[..n])?;
            left -= n as u64;
        }
        f.sync_all()?;
    }
    std::fs::remove_file(path)
}

/// Whether written kit files are deleted by the app itself (Windows, OC-5). Linux keeps the page
/// on tmpfs until the user deletes it or logs out (unchanged).
pub const AUTO_DELETE: bool = cfg!(windows);

/// Whether `path`'s file name is one [`default_path`] makes: `page-` + 12 hex digits + `.html`.
pub fn is_kit_file_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("page-"))
        .and_then(|n| n.strip_suffix(".html"))
        .is_some_and(|stem| stem.len() == 12 && stem.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Deletes kit page files on Windows without the owner's help (crypto §7.2, OC-5).
///
/// One process-wide registry, because the kit pages live in several screens and the delete must
/// outlive them (a closed dialog drops its page). Deletes run on their own threads: [`shred`],
/// retried every `RETRY_PAUSE` for `RETRY_ROUNDS` − 1 more times (about a minute: the browser may
/// hold the file open). A path that is still there after that is reported by `take_failed` for
/// the window's blocking warning.
pub mod janitor {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::thread::JoinHandle;
    use std::time::Duration;

    /// The latest a written kit file is kept: 10 minutes.
    pub const MAX_AGE_MS: i64 = 10 * 60 * 1000;
    /// Pause between delete tries.
    pub const RETRY_PAUSE: Duration = Duration::from_secs(5);
    /// Tries in all: the first, then every 5 s for a minute.
    pub const RETRY_ROUNDS: u32 = 13;

    /// The registry's state (pure; the process-wide one is behind [`STATE`]).
    #[derive(Debug, Default)]
    pub struct Janitor {
        /// Written files and when (ms since the epoch).
        tracked: Vec<(PathBuf, i64)>,
        /// Deletes running now.
        deleting: BTreeSet<PathBuf>,
        /// Deletes that gave up, for the warning.
        failed: Vec<PathBuf>,
    }

    impl Janitor {
        /// A file was written at `now_ms`.
        pub fn track(&mut self, path: PathBuf, now_ms: i64) {
            self.tracked.retain(|(p, _)| *p != path);
            self.tracked.push((path, now_ms));
        }

        /// Files written [`MAX_AGE_MS`] or more ago (no longer tracked once returned).
        pub fn due(&mut self, now_ms: i64) -> Vec<PathBuf> {
            let (due, keep) = core::mem::take(&mut self.tracked)
                .into_iter()
                .partition(|(_, at)| now_ms.saturating_sub(*at) >= MAX_AGE_MS);
            self.tracked = keep;
            due.into_iter().map(|(p, _)| p).collect()
        }

        /// Starts a delete of `path` (`false`: one is already running). Stops tracking it.
        pub fn begin(&mut self, path: &Path) -> bool {
            self.tracked.retain(|(p, _)| p != path);
            self.deleting.insert(path.to_path_buf())
        }

        /// A delete finished.
        pub fn end(&mut self, path: &Path, deleted: bool) {
            self.deleting.remove(path);
            if !deleted && !self.failed.iter().any(|p| p == path) {
                self.failed.push(path.to_path_buf());
            }
        }

        /// The deletes that gave up since the last call.
        pub fn take_failed(&mut self) -> Vec<PathBuf> {
            core::mem::take(&mut self.failed)
        }

        /// Whether `path` is tracked or being deleted.
        pub fn knows(&self, path: &Path) -> bool {
            self.deleting.contains(path) || self.tracked.iter().any(|(p, _)| p == path)
        }
    }

    static STATE: Mutex<Janitor> = Mutex::new(Janitor {
        tracked: Vec::new(),
        deleting: BTreeSet::new(),
        failed: Vec::new(),
    });

    fn state() -> std::sync::MutexGuard<'static, Janitor> {
        STATE.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Overwrites and deletes `path`, trying `rounds` times with `pause` between tries. A file that
    /// is already gone counts as deleted. The error is the last try's.
    pub fn delete_with_retry(
        path: &Path,
        rounds: u32,
        pause: Duration,
        mut shred: impl FnMut(&Path) -> std::io::Result<()>,
    ) -> Result<(), String> {
        let mut last = String::new();
        for round in 1..=rounds.max(1) {
            match shred(path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => last = e.to_string(),
            }
            if !path.exists() {
                return Ok(());
            }
            if round < rounds {
                std::thread::sleep(pause);
            }
        }
        tracing::warn!(error = %last, "kit page file: delete failed after retries");
        Err(last)
    }

    /// Records a written kit file (for the 10-minute limit).
    pub fn track(path: PathBuf, now_ms: i64) {
        state().track(path, now_ms);
    }

    /// Deletes `path` now, on a thread, with the retries (`None`: one is already running).
    pub fn delete_soon(path: PathBuf) -> Option<JoinHandle<()>> {
        delete_soon_with(path, RETRY_ROUNDS, RETRY_PAUSE)
    }

    pub(crate) fn delete_soon_with(
        path: PathBuf,
        rounds: u32,
        pause: Duration,
    ) -> Option<JoinHandle<()>> {
        if !state().begin(&path) {
            return None;
        }
        let spawned = std::thread::Builder::new()
            .name("kit-file-delete".into())
            .spawn({
                let path = path.clone();
                move || {
                    let ok = delete_with_retry(&path, rounds, pause, super::shred).is_ok();
                    state().end(&path, ok);
                }
            });
        match spawned {
            Ok(h) => Some(h),
            Err(e) => {
                tracing::warn!(error = %e, "kit page file: couldn't start the delete");
                state().end(&path, false);
                None
            }
        }
    }

    /// The window's 1 s tick: starts the deletes that are due and returns the paths whose delete
    /// gave up (for the warning).
    pub fn tick(now_ms: i64) -> Vec<PathBuf> {
        let due = state().due(now_ms);
        for p in due {
            delete_soon(p);
        }
        state().take_failed()
    }

    /// Kit files left in `dir` by an earlier run ([`super::is_kit_file_name`]), not known to
    /// this one.
    pub fn leftovers(dir: &Path) -> Vec<PathBuf> {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let st = state();
        rd.filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .map(|e| e.path())
            .filter(|p| super::is_kit_file_name(p) && !st.knows(p))
            .collect()
    }

    /// At start: deletes every leftover kit file in the default folder (Windows).
    pub fn sweep_leftovers() {
        if !super::AUTO_DELETE {
            return;
        }
        let Some(dir) = super::default_path().parent().map(Path::to_path_buf) else {
            return;
        };
        for p in leftovers(&dir) {
            delete_soon(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    const KIT: &str = "PV1-0000-1111-2222-3333-4444-5555-6666-7777-8888-9999-AAAA-BBBB-CCCC-DDDD";

    #[test]
    fn page_has_kit_groups_qr_and_warning_but_no_hinting_title() {
        let meta = KitMeta {
            account: Some("owner".into()),
            server: "https://passwords.example.invalid".into(),
            created_ms: 0,
            recovery_gen: Some(1),
            user_key_epoch: Some(1),
            device: Some("desk".into()),
        };
        let html = render_html(KIT, &meta);
        assert!(html.contains("<span>AAAA</span>"));
        assert!(html.contains("<i>prefix</i><span>PV1</span>"));
        assert!(html.contains("PV1 + 14 GROUPS"));
        assert!(html.contains("\u{b7} desk"), "device next to the date");
        assert!(html.contains("Kit generation 1"));
        assert!(html.contains("ALSO WRITE DOWN BY HAND"));
        assert!(
            html.contains("<span><b>0</b><b>0</b><b>0</b><b>0</b></span>"),
            "digits stand out without colour"
        );
        assert!(
            html.contains("<i>14</i>") && html.contains("<i>01</i>"),
            "groups numbered"
        );
        assert!(html.contains("'Fira Code'"));
        assert!(html.contains("size:A4"));
        assert!(html.contains("background:#fff"));
        assert!(html.contains("<svg"));
        assert!(html.contains("most powerful secret"));
        assert!(html.contains("<title>&#8203;</title>"));
        for external in ["src=", "<link", "url(", "@import"] {
            assert!(!html.contains(external), "no external resources");
        }
    }

    #[test]
    fn kit_file_names_are_recognised() {
        assert!(is_kit_file_name(Path::new("/run/x/page-0123456789ab.html")));
        assert!(is_kit_file_name(&default_path()));
        for other in [
            "page-0123456789a.html",
            "page-0123456789abc.html",
            "page-0123456789ag.html",
            "page-0123456789ab.htm",
            "notes.html",
        ] {
            assert!(!is_kit_file_name(Path::new(other)), "{other}");
        }
    }

    #[test]
    fn janitor_deletes_after_ten_minutes_and_reports_failures_once() {
        use janitor::{Janitor, MAX_AGE_MS};
        let mut j = Janitor::default();
        let a = PathBuf::from("/x/page-000000000001.html");
        let b = PathBuf::from("/x/page-000000000002.html");
        j.track(a.clone(), 1_000);
        j.track(b.clone(), 61_000);
        assert!(j.due(1_000 + MAX_AGE_MS - 1).is_empty());
        assert_eq!(j.due(1_000 + MAX_AGE_MS), vec![a.clone()]);
        assert!(j.due(1_000 + MAX_AGE_MS).is_empty(), "returned once");
        // A delete started for b stops its tracking; a second start is refused.
        assert!(j.begin(&b) && j.knows(&b));
        assert!(!j.begin(&b));
        assert!(j.due(i64::MAX).is_empty());
        j.end(&b, false);
        j.begin(&b);
        j.end(&b, false);
        assert_eq!(j.take_failed(), vec![b.clone()], "listed once");
        assert!(j.take_failed().is_empty());
        assert!(!j.knows(&b));
    }

    #[test]
    fn delete_retries_then_gives_up_or_succeeds() {
        use std::cell::Cell;
        let p = Path::new("/nonexistent-dir-pvault/page-000000000003.html");
        // A file that's gone counts as deleted.
        let gone = janitor::delete_with_retry(p, 3, std::time::Duration::ZERO, |_| {
            Err(std::io::ErrorKind::NotFound.into())
        });
        assert!(gone.is_ok());
        // Held open: fails twice, then goes.
        let dir = std::env::temp_dir().join(format!("pvd-retry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("page-000000000004.html");
        std::fs::write(&f, "synthetic").unwrap();
        let tries = Cell::new(0);
        let r = janitor::delete_with_retry(&f, 13, std::time::Duration::ZERO, |path| {
            tries.set(tries.get() + 1);
            if tries.get() < 3 {
                Err(std::io::Error::other("sharing violation"))
            } else {
                shred(path)
            }
        });
        assert!(r.is_ok() && tries.get() == 3 && !f.exists());
        // Never goes: every round is tried, then the error comes back.
        std::fs::write(&f, "synthetic").unwrap();
        tries.set(0);
        let r = janitor::delete_with_retry(&f, 13, std::time::Duration::ZERO, |_| {
            tries.set(tries.get() + 1);
            Err(std::io::Error::other("access denied"))
        });
        assert_eq!(r, Err("access denied".to_string()));
        assert_eq!(tries.get(), 13);
        assert!(f.exists());
        std::fs::remove_file(&f).unwrap();
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn leftovers_are_found_and_deleted_with_their_contents_overwritten() {
        let dir = std::env::temp_dir().join(format!("pvd-left-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let kit = dir.join("page-00000000000a.html");
        let other = dir.join("notes.html");
        std::fs::write(&kit, "synthetic kit").unwrap();
        std::fs::write(&other, "keep").unwrap();
        let found = janitor::leftovers(&dir);
        assert_eq!(found, vec![kit.clone()]);
        let h = janitor::delete_soon_with(kit.clone(), 2, std::time::Duration::ZERO).unwrap();
        h.join().unwrap();
        assert!(!kit.exists() && other.exists());
        assert!(janitor::tick(0).iter().all(|p| *p != kit), "not a failure");
        std::fs::remove_file(&other).unwrap();
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_is_private_exclusive_and_shred_removes() {
        let dir = std::env::temp_dir().join(format!("pvd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.html");
        let _ = std::fs::remove_file(&p);
        write_private(&p, "synthetic").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(write_private(&p, "again").is_err(), "never overwrites");
        shred(&p).unwrap();
        assert!(!p.exists());
        assert!(write_private(Path::new("relative.html"), "x").is_err());
        let _ = std::fs::remove_dir(&dir);
    }
}
