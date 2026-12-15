//! Local app icons for keyring items (item icons, data-model §17; Linux only). A keyring item has
//! no stored icon: when a list shows it, the daemon looks up the icon of the app that wrote it
//! from the freedesktop `.desktop` entries and icon themes on this machine. Nothing is stored,
//! synced or sent anywhere; results live in the unlocked vault's RAM cache and go at lock.
//!
//! Matching (in order, first hit wins):
//! 1. the names an item gives ([`app_names`]): the Secret Service attribute `application`, the
//!    reverse-DNS prefixes of `xdg:schema` (generic schemas skipped), and the label patterns
//!    `"<App> Safe Storage"` / `"<App> Keys"`;
//! 2. each name against the `.desktop` entries of `$XDG_DATA_HOME/applications` and
//!    `$XDG_DATA_DIRS/*/applications` ([`Index`]): desktop id (and its last reverse-DNS part),
//!    `StartupWMClass`, `Name` and the `Exec` basename, compared lower-cased with only letters and
//!    digits kept; failing that, a `Name` that ends with the name as a whole word ("Google Chrome"
//!    for "chrome");
//! 3. the entry's `Icon=`: an absolute path to a PNG, or a name looked up in the current icon theme
//!    (GTK's `gtk-icon-theme-name`, if set) and then `hicolor`, largest first: [`SIZES`]
//!    (`256x256`, `128x128`, then `96x96`, `64x64`, `48x48`, `32x32`, each `apps/<name>.png`), then
//!    `scalable/apps/<name>.png` (a PNG there, if any), then `pixmaps/<name>.png`.
//!
//! PNG only (an SVG-only app keeps its letter). Every file read is bounded: an icon at most
//! [`pvault_core::icon::MAX_LOCAL_BYTES`], a `.desktop` file's first [`MAX_DESKTOP_BYTES`]; a
//! scan looks at [`MAX_DIRENTS`] directory entries, [`MAX_SUBDIRS`] subdirectories (one level
//! deep) and [`MAX_DESKTOP_FILES`] `.desktop` files at most. Files are opened non-blocking and
//! only regular files are read (a FIFO never hangs a lookup). The bytes go through the core's
//! bounded local decoder ([`pvault_core::icon::decode_local_png`]: ≤ 256×256, decoder memory
//! capped, no APNG), never the stored-icon normaliser: an app icon is never stored. A candidate
//! that fails (too big, not a PNG, over 256 px) is skipped for the next one. The pixels are kept
//! in RAM at their own size, downscaled ([`pvault_core::icon::resample`], area filter) to at most
//! [`APP_ICON_PX`]; clients scale them to the tile's size in physical pixels. Nothing here parses
//! an image.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use pvault_core::icon::{self, IconPixels, decode_local_png, resample};

/// `.desktop` entries read at most (all directories together).
pub const MAX_DESKTOP_FILES: usize = 4000;
/// Bytes of a `.desktop` file read at most (its start: `[Desktop Entry]` comes first).
pub const MAX_DESKTOP_BYTES: usize = 64 * 1024;
/// Directory entries a scan looks at at most (all kinds, every directory together).
pub const MAX_DIRENTS: usize = 20_000;
/// Subdirectories of `applications` a scan enters at most (all directories together).
pub const MAX_SUBDIRS: usize = 64;
/// Names one item may give at most.
pub const MAX_NAMES: usize = 8;
/// Longest name kept, in bytes.
const MAX_NAME: usize = 128;
/// `XDG_DATA_DIRS` entries used at most.
const MAX_DATA_DIRS: usize = 16;
/// Icon size directories tried, best (largest) first. Larger ones (`512x512`) aren't tried: the
/// local decoder reads at most 256×256.
pub const SIZES: [&str; 6] = ["256x256", "128x128", "96x96", "64x64", "48x48", "32x32"];
/// Largest side an app icon is kept at in RAM (and sent over IPC), in pixels: the 40 px item
/// header at a scale factor of 3.
pub const APP_ICON_PX: u32 = 128;

/// Schemas every app may use: they name no app.
const GENERIC_SCHEMAS: [&str; 2] = ["org.freedesktop.Secret.Generic", "org.gnome.keyring."];

/// Where to look: the XDG base directories.
#[derive(Debug, Clone)]
pub struct XdgDirs {
    /// `$XDG_DATA_HOME` (default `~/.local/share`).
    pub data_home: Option<PathBuf>,
    /// `$XDG_DATA_DIRS` (default `/usr/local/share:/usr/share`).
    pub data_dirs: Vec<PathBuf>,
    /// `$XDG_CONFIG_HOME` (default `~/.config`), for the GTK icon theme name.
    pub config_home: Option<PathBuf>,
}

impl XdgDirs {
    /// From the environment, with the spec's defaults. Relative paths are ignored (the spec says
    /// so).
    pub fn from_env() -> Self {
        let abs = |p: PathBuf| p.is_absolute().then_some(p);
        let home = std::env::var_os("HOME").map(PathBuf::from).and_then(abs);
        let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
        let data_home = var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .and_then(abs)
            .or_else(|| home.as_ref().map(|h| h.join(".local/share")));
        let config_home = var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .and_then(abs)
            .or_else(|| home.as_ref().map(|h| h.join(".config")));
        let data_dirs = var("XDG_DATA_DIRS")
            .map(|v| {
                std::env::split_paths(&v)
                    .filter_map(abs)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["/usr/local/share".into(), "/usr/share".into()]);
        Self {
            data_home,
            data_dirs,
            config_home,
        }
    }

    /// `data_home`, then `data_dirs` (the spec's precedence), at most [`MAX_DATA_DIRS`] of them.
    fn data(&self) -> impl Iterator<Item = &PathBuf> {
        self.data_home
            .iter()
            .chain(self.data_dirs.iter().take(MAX_DATA_DIRS))
    }
}

fn push_name(out: &mut Vec<String>, seen: &mut HashSet<String>, raw: &str) {
    let n = raw.trim();
    if n.is_empty() || n.len() > MAX_NAME || n.chars().any(char::is_control) {
        return;
    }
    if out.len() < MAX_NAMES && seen.insert(n.to_lowercase()) {
        out.push(n.to_owned());
    }
}

/// The app names a keyring item gives, best first (module docs); empty when it gives none.
pub fn app_names(attributes: &BTreeMap<String, String>, label: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Some(a) = attributes.get("application") {
        push_name(&mut out, &mut seen, a);
    }
    if let Some(schema) = attributes.get("xdg:schema") {
        let generic = GENERIC_SCHEMAS
            .iter()
            .any(|g| schema == g.trim_end_matches('.') || schema.starts_with(g));
        let parts: Vec<&str> = schema.split('.').collect();
        // Reverse DNS: at least `tld.org.App`, no empty parts.
        if !generic && parts.len() >= 3 && parts.iter().all(|p| !p.is_empty()) {
            for n in (3..=parts.len()).rev() {
                push_name(&mut out, &mut seen, &parts[..n].join("."));
            }
        }
    }
    let l = label.trim();
    for suffix in [" Safe Storage", " Keys"] {
        if l.len() > suffix.len()
            && l.is_char_boundary(l.len() - suffix.len())
            && l[l.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            push_name(&mut out, &mut seen, &l[..l.len() - suffix.len()]);
        }
    }
    out
}

/// Lower case, letters and digits only.
fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// One `.desktop` entry, as far as matching needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Desktop id without `.desktop` (a subdirectory joined with `-`).
    pub id: String,
    /// `StartupWMClass`.
    pub wm_class: Option<String>,
    /// `Name` (untranslated).
    pub name: Option<String>,
    /// The basename of `Exec`'s program.
    pub exec: Option<String>,
    /// `Icon`.
    pub icon: String,
}

impl Entry {
    fn strong(&self, n: &str) -> bool {
        let last = self.id.rsplit('.').next().unwrap_or(&self.id);
        [
            Some(self.id.as_str()),
            Some(last),
            self.wm_class.as_deref(),
            self.name.as_deref(),
            self.exec.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|f| norm(f) == n)
    }

    /// `Name` ends with `name` as a whole word ("Google Chrome" for "chrome").
    fn weak(&self, name: &str) -> bool {
        let Some(full) = &self.name else {
            return false;
        };
        let (full, name) = (full.to_lowercase(), name.trim().to_lowercase());
        full.len() > name.len()
            && full.ends_with(&name)
            && full[..full.len() - name.len()].ends_with(' ')
    }
}

/// The `[Desktop Entry]` group of `text` (the first group), or `None` for a hidden entry or one
/// without `Icon`.
fn parse_entry(id: String, text: &str) -> Option<Entry> {
    let mut in_group = false;
    let (mut wm_class, mut name, mut exec, mut icon) = (None, None, None, None);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            if in_group {
                break;
            }
            in_group = line == "[Desktop Entry]";
            continue;
        }
        if !in_group {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "Hidden" if v == "true" => return None,
            "StartupWMClass" => wm_class = Some(v.to_owned()),
            "Name" => name = Some(v.to_owned()),
            "Icon" => icon = Some(v.to_owned()),
            "Exec" => {
                exec = v
                    .split_whitespace()
                    .next()
                    .map(|p| p.trim_matches(|c| c == '"' || c == '\''))
                    .and_then(|p| p.rsplit('/').next())
                    .filter(|b| !b.is_empty())
                    .map(str::to_owned);
            }
            _ => {}
        }
    }
    let icon = icon.filter(|i| !i.is_empty())?;
    Some(Entry {
        id,
        wm_class,
        name,
        exec,
        icon,
    })
}

/// Opens `path` for reading without blocking and returns it only if the opened handle is a
/// regular file (checked with `fstat` on the handle, so nothing is swapped in between). A FIFO,
/// socket or device never blocks the open (`O_NONBLOCK`) and is refused. Symlinks are followed:
/// icon themes and Flatpak exports are mostly symlinks, and whatever they point at gets the same
/// checks.
fn open_regular(path: &Path) -> Option<(std::fs::File, u64)> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    m.is_file().then_some((f, m.len()))
}

/// Reads at most `max` bytes of `path` (a regular file, [`open_regular`]).
fn read_prefix(path: &Path, max: usize) -> Option<Vec<u8>> {
    let (f, _) = open_regular(path)?;
    let mut buf = Vec::new();
    f.take(max as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Reads `path` whole if it is a regular file ([`open_regular`]) of at most `max` bytes.
fn read_bounded(path: &Path, max: usize) -> Option<Vec<u8>> {
    let (f, len) = open_regular(path)?;
    if len > max as u64 {
        return None;
    }
    let mut buf = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut buf).ok()?;
    (buf.len() <= max).then_some(buf)
}

/// The `.desktop` entries found (module docs), in XDG precedence; built once per unlock (also
/// when the scan was cut short: [`Index::truncated`]).
#[derive(Debug, Default)]
pub struct Index {
    entries: Vec<Entry>,
    truncated: bool,
}

/// What one scan may still do.
struct Budget {
    /// Directory entries left to look at (any kind, every directory together).
    dirents: usize,
    /// Subdirectories left to enter.
    subdirs: usize,
    /// `.desktop` files left to read.
    files: usize,
    /// A limit was reached.
    hit: bool,
}

impl Index {
    /// Scans the `applications` directories of `dirs` (bounded, module docs).
    pub fn scan(dirs: &XdgDirs) -> Self {
        Self::scan_limited(dirs, MAX_DIRENTS, MAX_SUBDIRS, MAX_DESKTOP_FILES)
    }

    fn scan_limited(dirs: &XdgDirs, dirents: usize, subdirs: usize, files: usize) -> Self {
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        let mut budget = Budget {
            dirents,
            subdirs,
            files,
            hit: false,
        };
        for base in dirs.data() {
            if budget.hit {
                break;
            }
            let apps = base.join("applications");
            scan_dir(&apps, "", 0, &mut seen, &mut entries, &mut budget);
        }
        Self {
            entries,
            truncated: budget.hit,
        }
    }

    /// Whether a limit ([`MAX_DIRENTS`], [`MAX_SUBDIRS`], [`MAX_DESKTOP_FILES`]) cut the scan
    /// short.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// How many entries were kept.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether none were.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry for the first of `names` that matches one (strong matches before weak ones).
    pub fn find(&self, names: &[String]) -> Option<&Entry> {
        for n in names {
            let k = norm(n);
            if k.is_empty() {
                continue;
            }
            if let Some(e) = self.entries.iter().find(|e| e.strong(&k)) {
                return Some(e);
            }
        }
        names
            .iter()
            .find_map(|n| self.entries.iter().find(|e| e.weak(n)))
    }
}

fn scan_dir(
    dir: &Path,
    prefix: &str,
    depth: u8,
    seen: &mut HashSet<String>,
    entries: &mut Vec<Entry>,
    budget: &mut Budget,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    // Every entry counts, whatever its kind; at most the budget is read from the directory.
    let mut list = Vec::new();
    for de in rd {
        if budget.dirents == 0 {
            budget.hit = true;
            break;
        }
        budget.dirents -= 1;
        if let Ok(de) = de {
            list.push(de);
        }
    }
    list.sort_by_key(std::fs::DirEntry::file_name);
    for de in list {
        if budget.files == 0 {
            budget.hit = true;
            return;
        }
        let name = de.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let path = de.path();
        let Ok(ft) = de.file_type() else {
            continue;
        };
        if ft.is_dir() {
            if depth == 0 && !name.starts_with('.') {
                if budget.subdirs == 0 {
                    budget.hit = true;
                    continue;
                }
                budget.subdirs -= 1;
                scan_dir(&path, &format!("{name}-"), depth + 1, seen, entries, budget);
            }
            continue;
        }
        let Some(stem) = name.strip_suffix(".desktop") else {
            continue;
        };
        budget.files -= 1;
        let id = format!("{prefix}{stem}");
        // The first directory in precedence order owns a desktop id, hidden or not.
        if !seen.insert(id.clone()) {
            continue;
        }
        let Some(bytes) = read_prefix(&path, MAX_DESKTOP_BYTES) else {
            continue;
        };
        if let Some(e) = parse_entry(id, &String::from_utf8_lossy(&bytes)) {
            entries.push(e);
        }
    }
}

/// GTK's icon theme name (`gtk-icon-theme-name` in `gtk-3.0` or `gtk-4.0` `settings.ini`), if set
/// and plain (no path separators).
pub fn gtk_icon_theme(dirs: &XdgDirs) -> Option<String> {
    let cfg = dirs.config_home.as_ref()?;
    ["gtk-3.0", "gtk-4.0"].iter().find_map(|d| {
        let b = read_bounded(&cfg.join(d).join("settings.ini"), 16 * 1024)?;
        String::from_utf8_lossy(&b).lines().find_map(|l| {
            let (k, v) = l.split_once('=')?;
            let v = v.trim().trim_matches('"');
            (k.trim() == "gtk-icon-theme-name" && plain_name(v)).then(|| v.to_owned())
        })
    })
}

/// A file or theme name without path tricks.
fn plain_name(v: &str) -> bool {
    !v.is_empty() && v.len() <= MAX_NAME && !v.contains('/') && v != "." && v != ".."
}

/// The pixels for an `Icon=` value (module docs): the candidate files in order, the first that is
/// at most [`pvault_core::icon::MAX_LOCAL_BYTES`] and that the core's local decoder accepts, kept at
/// its own size up to [`APP_ICON_PX`] (larger ones are downscaled).
pub fn icon_pixels(dirs: &XdgDirs, theme: Option<&str>, icon_value: &str) -> Option<IconPixels> {
    let accept = |p: &Path| -> Option<IconPixels> {
        let bytes = read_bounded(p, icon::MAX_LOCAL_BYTES)?;
        let px = decode_local_png(&bytes).ok()?;
        Some(if px.width().max(px.height()) > APP_ICON_PX {
            resample(&px, APP_ICON_PX)
        } else {
            px
        })
    };
    if icon_value.starts_with('/') {
        let p = Path::new(icon_value);
        let png = p.extension().is_some_and(|e| e.eq_ignore_ascii_case("png"));
        return if png { accept(p) } else { None };
    }
    let name = icon_value.strip_suffix(".png").unwrap_or(icon_value);
    if !plain_name(name) {
        return None;
    }
    let file = format!("{name}.png");
    let mut themes: Vec<&str> = Vec::new();
    if let Some(t) = theme.filter(|t| plain_name(t) && *t != "hicolor") {
        themes.push(t);
    }
    themes.push("hicolor");
    for t in &themes {
        for size in SIZES.iter().chain(&["scalable"]) {
            for base in dirs.data() {
                let p = base
                    .join("icons")
                    .join(t)
                    .join(size)
                    .join("apps")
                    .join(&file);
                if let Some(px) = accept(&p) {
                    return Some(px);
                }
            }
        }
    }
    dirs.data()
        .find_map(|base| accept(&base.join("pixmaps").join(&file)))
}

/// The icon of the app `names` points at, if any (module docs).
pub fn lookup(
    dirs: &XdgDirs,
    index: &Index,
    theme: Option<&str>,
    names: &[String],
) -> Option<IconPixels> {
    let e = index.find(names)?;
    icon_pixels(dirs, theme, &e.icon)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 16×16 opaque PNG (kept at its own size).
    fn png(r: u8) -> Vec<u8> {
        png_sized(r, 16)
    }

    /// An `n`×`n` opaque PNG of one colour.
    fn png_sized(r: u8, n: u32) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut out, n, n);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            let px: Vec<u8> = (0..n * n).flat_map(|_| [r, 20, 30, 255]).collect();
            w.write_image_data(&px).unwrap();
        }
        out
    }

    /// The red channel of the centre pixel.
    fn red(p: &IconPixels) -> u8 {
        p.pixel(p.width() / 2, p.height() / 2)[0]
    }

    fn write(p: &Path, b: &[u8]) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    }

    fn attrs(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    struct Tree {
        _tmp: tempfile::TempDir,
        dirs: XdgDirs,
        home: PathBuf,
        sys: PathBuf,
    }

    fn tree() -> Tree {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home/share");
        let sys = tmp.path().join("usr/share");
        let dirs = XdgDirs {
            data_home: Some(home.clone()),
            data_dirs: vec![sys.clone()],
            config_home: Some(tmp.path().join("home/config")),
        };
        Tree {
            _tmp: tmp,
            dirs,
            home,
            sys,
        }
    }

    #[test]
    fn names_from_attributes_and_label() {
        assert_eq!(
            app_names(&attrs(&[("application", "chrome")]), "Chrome Safe Storage"),
            vec!["chrome".to_owned()]
        );
        assert_eq!(
            app_names(
                &attrs(&[("xdg:schema", "org.gnome.Evolution.Data.Source")]),
                "x"
            ),
            vec![
                "org.gnome.Evolution.Data.Source".to_owned(),
                "org.gnome.Evolution.Data".to_owned(),
                "org.gnome.Evolution".to_owned()
            ]
        );
        assert!(
            app_names(
                &attrs(&[("xdg:schema", "org.freedesktop.Secret.Generic")]),
                "x"
            )
            .is_empty()
        );
        assert!(app_names(&attrs(&[("xdg:schema", "org.gnome.keyring.Note")]), "x").is_empty());
        assert!(app_names(&attrs(&[("xdg:schema", "chrome_libsecret_v2")]), "x").is_empty());
        assert_eq!(
            app_names(&attrs(&[]), "Microsoft Edge Safe Storage"),
            vec!["Microsoft Edge".to_owned()]
        );
        assert_eq!(
            app_names(&attrs(&[]), "Brave keys"),
            vec!["Brave".to_owned()]
        );
        assert!(app_names(&attrs(&[]), " Safe Storage").is_empty());
        assert!(app_names(&attrs(&[]), "My secret").is_empty());
        let many: BTreeMap<_, _> = attrs(&[("xdg:schema", "a.b.c.d.e.f.g.h.i.j.k.l")]);
        assert_eq!(app_names(&many, "x").len(), MAX_NAMES);
    }

    #[test]
    fn desktop_entries_and_icon_lookup() {
        let t = tree();
        // Chrome: matched weakly by Name ("Google Chrome" ends with "chrome").
        write(
            &t.sys.join("applications/google-chrome.desktop"),
            b"[Desktop Entry]\nName=Google Chrome\nName[pl]=Przegl\xc4\x85darka\nExec=/usr/bin/google-chrome-stable %U\nIcon=google-chrome\n[Desktop Action new]\nName=New window\nIcon=other\n",
        );
        write(
            &t.sys.join("icons/hicolor/48x48/apps/google-chrome.png"),
            &png(200),
        );
        // Evolution: by desktop id, icon in the current theme.
        write(
            &t.sys.join("applications/org.gnome.Evolution.desktop"),
            b"[Desktop Entry]\nName=Evolution\nIcon=org.gnome.Evolution\n",
        );
        write(
            &t.sys
                .join("icons/Papirus/32x32/apps/org.gnome.Evolution.png"),
            &png(10),
        );
        write(
            &t.dirs
                .config_home
                .clone()
                .unwrap()
                .join("gtk-3.0/settings.ini"),
            b"[Settings]\ngtk-icon-theme-name=Papirus\n",
        );
        // Element: by StartupWMClass, absolute icon path.
        let abs = t.home.join("icons/element.png");
        write(&abs, &png(90));
        write(
            &t.home.join("applications/sub/riot.desktop"),
            format!(
                "[Desktop Entry]\nName=Riot\nStartupWMClass=Element\nIcon={}\n",
                abs.display()
            )
            .as_bytes(),
        );
        // SVG only: no icon.
        write(
            &t.sys.join("applications/inkscape.desktop"),
            b"[Desktop Entry]\nName=Inkscape\nIcon=inkscape\n",
        );
        write(
            &t.sys.join("icons/hicolor/scalable/apps/inkscape.svg"),
            b"<svg/>",
        );
        // A user entry hides the system one with the same id.
        write(
            &t.home.join("applications/hidden.desktop"),
            b"[Desktop Entry]\nName=Hidden app\nHidden=true\nIcon=hidden\n",
        );
        write(
            &t.sys.join("applications/hidden.desktop"),
            b"[Desktop Entry]\nName=Hidden app\nIcon=google-chrome\n",
        );
        // Too big an icon (bytes, or pixels in the wrong size directory) is skipped, the next size
        // is used.
        write(
            &t.sys.join("applications/big.desktop"),
            b"[Desktop Entry]\nName=Big\nIcon=big\n",
        );
        write(
            &t.sys.join("icons/hicolor/256x256/apps/big.png"),
            &vec![0u8; icon::MAX_LOCAL_BYTES + 1],
        );
        write(
            &t.sys.join("icons/hicolor/128x128/apps/big.png"),
            &png_sized(2, 300),
        );
        write(&t.sys.join("icons/hicolor/64x64/apps/big.png"), &png(1));
        // The largest size wins; a 256 px icon is kept at 128 px.
        write(
            &t.sys.join("applications/sizes.desktop"),
            b"[Desktop Entry]\nName=Sizes\nIcon=sizes\n",
        );
        write(&t.sys.join("icons/hicolor/32x32/apps/sizes.png"), &png(3));
        write(&t.sys.join("icons/hicolor/48x48/apps/sizes.png"), &png(4));
        write(
            &t.sys.join("icons/hicolor/256x256/apps/sizes.png"),
            &png_sized(250, 256),
        );
        // A PNG under `scalable` when no size directory has one.
        write(
            &t.sys.join("applications/scal.desktop"),
            b"[Desktop Entry]\nName=Scal\nIcon=scal\n",
        );
        write(
            &t.sys.join("icons/hicolor/scalable/apps/scal.png"),
            &png_sized(77, 96),
        );

        let idx = Index::scan(&t.dirs);
        let theme = gtk_icon_theme(&t.dirs);
        assert_eq!(theme.as_deref(), Some("Papirus"));
        let get = |n: &[&str]| {
            let names: Vec<String> = n.iter().map(|s| (*s).to_owned()).collect();
            lookup(&t.dirs, &idx, theme.as_deref(), &names).map(|p| red(&p))
        };
        assert_eq!(get(&["chrome"]), Some(200));
        assert_eq!(
            idx.find(&["chrome".into()]).unwrap().exec.as_deref(),
            Some("google-chrome-stable")
        );
        assert_eq!(
            get(&["org.gnome.Evolution.Data.Source", "org.gnome.Evolution"]),
            Some(10)
        );
        assert_eq!(get(&["element"]), Some(90));
        assert_eq!(idx.find(&["element".into()]).unwrap().id, "sub-riot");
        assert_eq!(get(&["Inkscape"]), None);
        assert_eq!(get(&["Hidden app"]), None);
        assert_eq!(get(&["big"]), Some(1));
        assert_eq!(get(&["sizes"]), Some(250));
        let sizes = lookup(&t.dirs, &idx, None, &["sizes".to_owned()]).unwrap();
        assert_eq!((sizes.width(), sizes.height()), (APP_ICON_PX, APP_ICON_PX));
        let chrome = lookup(&t.dirs, &idx, None, &["chrome".to_owned()]).unwrap();
        assert_eq!(
            (chrome.width(), chrome.height()),
            (16, 16),
            "kept at its own size"
        );
        let scal = lookup(&t.dirs, &idx, None, &["scal".to_owned()]).unwrap();
        assert_eq!((scal.width(), red(&scal)), (96, 77));
        assert_eq!(get(&["nothing"]), None);
        assert_eq!(get(&[]), None);
    }

    #[test]
    fn bounded_reads_and_odd_values() {
        let t = tree();
        // A long .desktop file: only the start is read, and that's enough.
        let mut big = b"[Desktop Entry]\nName=Long\nIcon=long\n".to_vec();
        big.extend(std::iter::repeat_n(b'#', MAX_DESKTOP_BYTES * 2));
        write(&t.sys.join("applications/long.desktop"), &big);
        write(&t.sys.join("icons/hicolor/32x32/apps/long.png"), &png(5));
        // A path in Icon= that isn't absolute, a non-PNG absolute path, a traversal.
        write(
            &t.sys.join("applications/rel.desktop"),
            b"[Desktop Entry]\nName=Rel\nIcon=../../etc/passwd\n",
        );
        write(
            &t.sys.join("applications/svg.desktop"),
            b"[Desktop Entry]\nName=Svg\nIcon=/usr/share/icons/x.svg\n",
        );
        write(
            &t.sys.join("applications/noicon.desktop"),
            b"[Desktop Entry]\nName=NoIcon\n",
        );
        // Not a PNG at all.
        write(
            &t.sys.join("applications/junk.desktop"),
            b"[Desktop Entry]\nName=Junk\nIcon=junk\n",
        );
        write(
            &t.sys.join("icons/hicolor/32x32/apps/junk.png"),
            b"not a png",
        );
        let idx = Index::scan(&t.dirs);
        let get = |n: &str| lookup(&t.dirs, &idx, None, &[n.to_owned()]).is_some();
        assert!(get("long"));
        assert!(!get("rel"));
        assert!(!get("svg"));
        assert!(!get("noicon"));
        assert!(!get("junk"));
        assert!(idx.find(&["noicon".into()]).is_none());
        // Theme names with path tricks are ignored.
        assert!(!plain_name("../x"));
        assert!(!plain_name(".."));
        assert!(plain_name("Papirus-Dark"));
    }

    #[test]
    fn scan_is_bounded() {
        let t = tree();
        for i in 0..(MAX_DESKTOP_FILES + 50) {
            write(
                &t.sys.join(format!("applications/a{i:05}.desktop")),
                b"[Desktop Entry]\nName=A\nIcon=a\n",
            );
        }
        let idx = Index::scan(&t.dirs);
        assert_eq!(idx.len(), MAX_DESKTOP_FILES);
        assert!(idx.truncated());
    }

    /// Every directory entry counts (not only `.desktop` files), and so does every subdirectory;
    /// a scan cut short says so.
    #[test]
    fn dirents_and_subdirs_are_bounded() {
        let t = tree();
        for i in 0..30 {
            write(&t.sys.join(format!("applications/junk{i:02}.txt")), b"x");
        }
        write(
            &t.sys.join("applications/zz.desktop"),
            b"[Desktop Entry]\nName=Zz\nIcon=zz\n",
        );
        let idx = Index::scan_limited(&t.dirs, 20, 64, 100);
        assert!(idx.truncated());
        assert!(idx.len() <= 1);
        let idx = Index::scan_limited(&t.dirs, 1000, 64, 100);
        assert!(!idx.truncated());
        assert_eq!(idx.len(), 1);
        for i in 0..5 {
            write(
                &t.home.join(format!("applications/sub{i}/s{i}.desktop")),
                b"[Desktop Entry]\nName=S\nIcon=s\n",
            );
        }
        let idx = Index::scan_limited(&t.dirs, 1000, 2, 100);
        // Two subdirectories of the first data dir, then the scan stops (the rest is cut).
        assert!(idx.truncated());
        assert_eq!(idx.len(), 2);
        assert!(!Index::scan_limited(&t.dirs, 1000, 64, 100).truncated());
    }

    /// A FIFO (named `.desktop`, as `Icon=`, behind a symlink, or in a theme) never blocks a scan
    /// or a lookup: it's opened non-blocking and refused as not a regular file.
    #[test]
    fn fifos_never_block() {
        let t = tree();
        let fifo = |p: &Path| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            rustix::fs::mkfifoat(rustix::fs::CWD, p, rustix::fs::Mode::from_raw_mode(0o600))
                .unwrap();
        };
        fifo(&t.sys.join("applications/pipe.desktop"));
        let abs = t.home.join("icons/pipe.png");
        fifo(&abs);
        write(
            &t.sys.join("applications/abs.desktop"),
            format!("[Desktop Entry]\nName=Abs\nIcon={}\n", abs.display()).as_bytes(),
        );
        write(
            &t.sys.join("applications/themed.desktop"),
            b"[Desktop Entry]\nName=Themed\nIcon=themed\n",
        );
        fifo(&t.sys.join("icons/hicolor/256x256/apps/themed.png"));
        std::fs::create_dir_all(t.sys.join("icons/hicolor/128x128/apps")).unwrap();
        std::os::unix::fs::symlink(&abs, t.sys.join("icons/hicolor/128x128/apps/themed.png"))
            .unwrap();
        write(&t.sys.join("icons/hicolor/64x64/apps/themed.png"), &png(42));
        let dirs = t.dirs.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let idx = Index::scan(&dirs);
            let get = |n: &str| lookup(&dirs, &idx, None, &[n.to_owned()]).map(|p| red(&p));
            let _ = tx.send((idx.len(), get("abs"), get("themed")));
        });
        let (n, abs_px, themed) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a FIFO blocked the scan or the lookup");
        assert_eq!(n, 2, "the FIFO .desktop is no entry");
        assert_eq!(abs_px, None);
        assert_eq!(
            themed,
            Some(42),
            "the FIFO and the symlink to one are skipped"
        );
    }
}
