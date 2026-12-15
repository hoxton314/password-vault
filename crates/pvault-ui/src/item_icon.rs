//! Item icons (data-model §2.4 `icon`, §17): the tile a list row or the item view header shows in
//! the letter avatar's place.
//!
//! **Only lists and the item view header use [`item_tile`].** Security surfaces (prompts,
//! approvals, pairing, re-auth, the keyring request overlay, rotation, unlock, fill confirmations)
//! keep the letter avatar ([`crate::widget::avatar`]): a page chooses its own favicon, so an icon
//! must never be what someone trusts. The title and the mono host stay next to it wherever it is
//! shown.
//!
//! The pixels come from the daemon, already checked and decoded by the core (`pvault_core::icon`):
//! RGBA at the icon's own size (a stored website icon 64×64, or 32×32 for a legacy one; a Linux
//! app icon up to 128×128). Nothing here parses an image. A tile is drawn **at its size in physical
//! pixels**: the window's scale factor ([`set_scale_factor`], which each app keeps current from its
//! window events) times the tile's logical size gives `n`, the core's smooth scaler
//! ([`pvault_core::icon::resample`]: area filter down, bilinear up, never nearest neighbour) makes
//! `n`×`n` pixels, and the canvas draws them as rectangles of whole `1 / scale` logical pixels
//! ([`rects`]: runs of one colour, merged down identical rows) snapped to the physical pixel grid,
//! so one image pixel lands on one screen pixel. (iced's `image`
//! feature would bring in the `image` crate and `kamadak-exif`, whose licence `cargo deny` refuses.)
//! [`rgba_tile`] draws any such pixels (D72: a paste's image preview, up to [`MAX_IMAGE_PX`] a side)
//! the same way, at a non-square size.
//! [`IconStore`] is a client's RAM cache, keyed by item and icon key; each [`IconImage`] in it
//! keeps up to two scaled copies (64 MiB of them per process at most). Nothing is written to disk.

use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use iced::widget::canvas::{self, Cache};
use iced::widget::container;
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Size, Theme, mouse};
use pvault_core::icon::{IconPixels, resample};

use crate::style;
use crate::tokens::{color, radius};
use crate::widget::avatar;

/// Largest width or height of pixels an [`IconImage`] takes (the IPC limit).
pub const MAX_ICON_PX: u32 = 128;
/// Largest width or height of an image for [`rgba_tile`] (and of anything drawn: the core's
/// [`resample`] makes at most this many pixels a side).
pub const MAX_IMAGE_PX: u32 = pvault_core::icon::MAX_PIXELS_DIM;
/// Icons an [`IconStore`] keeps at most (at most 64 KiB each as received, 16 KiB for a 64×64
/// website icon). Their scaled copies count against [`MAX_SCALED_BYTES`] instead.
pub const MAX_STORED: usize = 2000;
/// Scaled copies one [`IconImage`] keeps (one per tile size and scale in use).
const MAX_SIZED: usize = 2;
/// Bytes of scaled copies kept by all [`IconImage`]s of the process together: 64 MiB. Past it, the
/// least recently made copies go (and are scaled again if a tile needs them). Without it, 2,000
/// icons × 2 copies of up to 240² × 4 B (a 40 px header at 6×) would be about 1 GiB.
pub const MAX_SCALED_BYTES: usize = 64 * 1024 * 1024;
/// Largest scale factor honoured (a 40 px tile at 6× is 240 physical pixels).
const MAX_SCALE: f32 = 6.0;

/// The window's scale factor (`f32` bits), see [`set_scale_factor`]. 1.0 until an app sets it.
static SCALE: AtomicU32 = AtomicU32::new(0x3f80_0000);

/// Sets the scale factor tiles are drawn for (physical pixels per logical pixel): each app calls
/// it with its window's scale factor when the window opens and whenever it changes. Values that
/// aren't finite and positive are ignored; the rest are clamped to 0.5–6.
pub fn set_scale_factor(scale: f32) {
    if scale.is_finite() && scale > 0.0 {
        SCALE.store(scale.clamp(0.5, MAX_SCALE).to_bits(), Ordering::Relaxed);
    }
}

/// The scale factor tiles are drawn for ([`set_scale_factor`]).
pub fn scale_factor() -> f32 {
    f32::from_bits(SCALE.load(Ordering::Relaxed))
}

/// The byte budget of scaled copies ([`MAX_SCALED_BYTES`]): a running total and the copies in the
/// order they were made. An entry whose copy is already gone (dropped with its icon, or replaced
/// under [`MAX_SIZED`]) is skipped when it comes up.
struct Budget {
    cap: usize,
    total: AtomicUsize,
    order: Mutex<VecDeque<(Weak<Source>, u32)>>,
}

impl Budget {
    const fn new(cap: usize) -> Self {
        Self {
            cap,
            total: AtomicUsize::new(0),
            order: Mutex::new(VecDeque::new()),
        }
    }

    /// Counts a new copy of `n`² pixels of `src`, then drops the oldest copies while over the cap
    /// (never the one just made).
    fn added(&self, src: &Arc<Source>, n: u32) {
        self.total.fetch_add(copy_bytes(n), Ordering::Relaxed);
        let mut order = self.order.lock().unwrap_or_else(|e| e.into_inner());
        order.push_back((Arc::downgrade(src), n));
        while self.total.load(Ordering::Relaxed) > self.cap && order.len() > 1 {
            let Some((w, n)) = order.pop_front() else {
                break;
            };
            if let Some(owner) = w.upgrade() {
                owner.forget(n);
            }
        }
    }
}

fn copy_bytes(n: u32) -> usize {
    (n as usize) * (n as usize) * 4
}

static BUDGET: Budget = Budget::new(MAX_SCALED_BYTES);

struct Source {
    px: IconPixels,
    key: u64,
    /// Scaled copies by side in physical pixels, most recent last.
    sized: Mutex<Vec<(u32, Arc<IconPixels>)>>,
    budget: &'static Budget,
}

impl Source {
    /// Drops the copy of side `n`, if kept, and gives its bytes back to the budget.
    fn forget(&self, n: u32) {
        let mut sized = self.sized.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = sized.iter().position(|(k, _)| *k == n) {
            sized.remove(i);
            self.budget
                .total
                .fetch_sub(copy_bytes(n), Ordering::Relaxed);
        }
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        let sized = self.sized.get_mut().unwrap_or_else(|e| e.into_inner());
        let bytes: usize = sized.iter().map(|(n, _)| copy_bytes(*n)).sum();
        self.budget.total.fetch_sub(bytes, Ordering::Relaxed);
    }
}

/// Checked RGBA pixels at their own size, cheap to clone, with their scaled copies.
#[derive(Clone)]
pub struct IconImage(Arc<Source>);

impl std::fmt::Debug for IconImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IconImage({:016x}, {:?})", self.0.key, self.0.px)
    }
}

impl IconImage {
    /// The pixels, if `width` and `height` are 1 to [`MAX_ICON_PX`] and `rgba` is exactly
    /// `width × height × 4` bytes.
    pub fn from_rgba(width: u32, height: u32, rgba: Vec<u8>) -> Option<Self> {
        Self::with_budget(&BUDGET, MAX_ICON_PX, width, height, rgba)
    }

    /// Larger pixels for [`rgba_tile`] (D72: a paste's image preview the daemon decoded): sides 1
    /// to [`MAX_IMAGE_PX`], `rgba` exactly `width × height × 4` bytes. Their scaled copies share the
    /// process's [`MAX_SCALED_BYTES`] with the icons.
    pub fn image_from_rgba(width: u32, height: u32, rgba: Vec<u8>) -> Option<Self> {
        Self::with_budget(&BUDGET, MAX_IMAGE_PX, width, height, rgba)
    }

    fn with_budget(
        budget: &'static Budget,
        max: u32,
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    ) -> Option<Self> {
        if width > max || height > max {
            return None;
        }
        let px = IconPixels::from_rgba(width, height, rgba)?;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (width, height, px.rgba()).hash(&mut h);
        Some(Self(Arc::new(Source {
            key: h.finish(),
            px,
            sized: Mutex::new(Vec::new()),
            budget,
        })))
    }

    /// The pixels as received.
    pub fn pixels(&self) -> &IconPixels {
        &self.0.px
    }

    /// The icon scaled to `n`×`n` physical pixels ([`pvault_core::icon::resample`]), cached
    /// (two per icon, [`MAX_SCALED_BYTES`] for the process).
    pub fn at(&self, n: u32) -> Arc<IconPixels> {
        let budget = self.0.budget;
        let px = {
            let mut sized = self.0.sized.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = sized.iter().position(|(k, _)| *k == n) {
                let hit = sized.remove(i);
                let px = hit.1.clone();
                sized.push(hit);
                return px;
            }
            let px = Arc::new(resample(&self.0.px, n));
            if sized.len() >= MAX_SIZED {
                let (old, _) = sized.remove(0);
                budget.total.fetch_sub(copy_bytes(old), Ordering::Relaxed);
            }
            sized.push((n, px.clone()));
            px
        };
        // Outside the icon's own lock: eviction may lock other icons (and this one).
        budget.added(&self.0, n);
        px
    }

    /// Scaled copies kept (tests).
    #[cfg(test)]
    fn sized_len(&self) -> usize {
        self.0.sized.lock().map(|s| s.len()).unwrap_or(0)
    }
}

/// The runs `px` draws at 1:1: (x, y, length, rgba) per horizontal run of one colour, fully
/// transparent pixels left out.
pub fn runs(px: &IconPixels) -> Vec<(u32, u32, u32, [u8; 4])> {
    let mut out = Vec::new();
    for y in 0..px.height() {
        let mut x = 0;
        while x < px.width() {
            let c = px.pixel(x, y);
            let mut len = 1;
            while x + len < px.width() && px.pixel(x + len, y) == c {
                len += 1;
            }
            if c[3] != 0 {
                out.push((x, y, len, c));
            }
            x += len;
        }
    }
    out
}

/// The rectangles `px` draws at 1:1: (x, y, width, height, rgba). Horizontal runs of one colour
/// ([`runs`]), and a run identical to the one right above it (same x, length and colour) extends
/// that rectangle downwards, so flat areas of an icon (and its letterbox) cost one rectangle. Exact:
/// every non-transparent pixel is covered once, with its own colour.
pub fn rects(px: &IconPixels) -> Vec<(u32, u32, u32, u32, [u8; 4])> {
    let mut out: Vec<(u32, u32, u32, u32, [u8; 4])> = Vec::new();
    // Runs of the previous row → their rectangle's index in `out`.
    let mut open: HashMap<(u32, u32, [u8; 4]), usize> = HashMap::new();
    let mut row: HashMap<(u32, u32, [u8; 4]), usize> = HashMap::new();
    let mut last_y = None;
    for (x, y, len, c) in runs(px) {
        if last_y != Some(y) {
            open = std::mem::take(&mut row);
            last_y = Some(y);
        }
        let k = (x, len, c);
        match open.get(&k) {
            Some(&i) if out[i].1 + out[i].3 == y => {
                out[i].3 += 1;
                row.insert(k, i);
            }
            _ => {
                out.push((x, y, len, 1, c));
                row.insert(k, out.len() - 1);
            }
        }
    }
    out
}

/// The size the icon is drawn at inside a tile of `px` logical pixels (32 in the 40 px header, a
/// 2 px margin in the smaller list tiles); the pixels drawn are this times the scale factor.
pub fn inner_px(px: f32) -> f32 {
    if px >= 40.0 {
        32.0
    } else {
        (px - 4.0).max(8.0)
    }
}

/// Where a tile of `side` logical pixels at `origin` (logical) draws its `n`×`n` physical pixels:
/// `n`, and the offset (logical, from `origin`) of the first pixel, centred and snapped to the
/// physical pixel grid.
fn placement(origin: f32, extent: f32, scale: f32) -> (u32, f32) {
    let n = (extent * scale).round().clamp(1.0, MAX_IMAGE_PX as f32);
    let start = origin * scale + (extent * scale - n) / 2.0;
    ((n as u32), (start.round() - origin * scale) / scale)
}

/// The logical size of one drawn pixel for `n` pixels across `extent` logical pixels: one physical
/// pixel (`1 / scale`) while the side fits [`MAX_IMAGE_PX`] physical pixels, else the side spread
/// evenly (a large preview on a HiDPI screen: smooth, just not 1:1).
fn unit(extent: f32, n: u32, scale: f32) -> f32 {
    if (extent * scale).round() <= MAX_IMAGE_PX as f32 {
        1.0 / scale
    } else {
        extent / n as f32
    }
}

struct Art(IconImage);

#[derive(Default)]
struct ArtState {
    key: std::cell::Cell<u64>,
    cache: Cache,
}

impl<M> canvas::Program<M> for Art {
    type State = ArtState;

    fn draw(
        &self,
        state: &ArtState,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let scale = scale_factor();
        // The square the image is fitted into (`resample` centres it on transparent pixels, which
        // are never drawn): the tile itself, or for a non-square [`rgba_tile`] its longer side,
        // centred on the shorter one, so only the image's own band lands in the bounds.
        let side = bounds.width.max(bounds.height);
        let (n, off_x) = placement(bounds.x + (bounds.width - side) / 2.0, side, scale);
        let (_, off_y) = placement(bounds.y + (bounds.height - side) / 2.0, side, scale);
        let off_x = off_x + (bounds.width - side) / 2.0;
        let off_y = off_y + (bounds.height - side) / 2.0;
        // The geometry depends on the icon, `n`, the scale and the sub-pixel phase of the tile on
        // the physical grid (the offsets are the centring plus that phase, never the tile's
        // absolute position; quantised to 1/64 physical pixel against float jitter). Scrolling
        // doesn't change a canvas's layout bounds (the scrollable translates the renderer, by
        // whole logical pixels), so it never invalidates the cache, and neither does a tile moving
        // by whole physical pixels. A cached geometry can't be re-snapped after the fact, so a
        // phase change has to redraw: translating it instead would put the pixels off the grid.
        let q = |v: f32| (v * scale * 64.0).round() as i64;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (self.0.0.key, n, scale.to_bits(), q(off_x), q(off_y)).hash(&mut h);
        let key = h.finish();
        if state.key.get() != key {
            state.cache.clear();
            state.key.set(key);
        }
        let geometry = state.cache.draw(renderer, bounds.size(), |frame| {
            let px = self.0.at(n);
            let unit = unit(side, n, scale);
            for (x, y, w, rh, [r, g, b, a]) in rects(&px) {
                frame.fill_rectangle(
                    Point::new(off_x + x as f32 * unit, off_y + y as f32 * unit),
                    Size::new(w as f32 * unit, rh as f32 * unit),
                    Color::from_rgba8(r, g, b, f32::from(a) / 255.0),
                );
            }
        });
        vec![geometry]
    }
}

/// The icon tile at `px` (the letter avatar's sizes: 20–28 in rows, 40 in the item header) when
/// there is an icon, else the letter avatar for `title`. Same size and corner radius as the letter
/// tile. **Lists and the item view header only** (module docs).
pub fn item_tile<'a, M: 'a>(title: &str, px: f32, icon: Option<&IconImage>) -> Element<'a, M> {
    let Some(img) = icon else {
        return avatar(title, px);
    };
    let r = if px >= 40.0 { radius::M } else { radius::S };
    let inner = inner_px(px);
    container(
        canvas::Canvas::new(Art(img.clone()))
            .width(Length::Fixed(inner))
            .height(Length::Fixed(inner)),
    )
    .width(px)
    .height(px)
    .center_x(px)
    .center_y(px)
    .style(style::fill(color::raised(), r))
    .into()
}

/// The logical size an image of `width × height` pixels is drawn at by [`rgba_tile`] when it may
/// take up to `max` logical pixels a side: its own size (in logical pixels, 1:1 at scale 1) if
/// that fits, else fitted into `max` with its aspect kept.
pub fn fit_size(width: u32, height: u32, max: f32) -> (f32, f32) {
    let (w, h) = (width.max(1) as f32, height.max(1) as f32);
    let k = (max / w.max(h)).min(1.0);
    ((w * k).round().max(1.0), (h * k).round().max(1.0))
}

/// D72: an image (a paste's preview) drawn like an icon, at `width × height` logical pixels
/// ([`fit_size`]), its pixels scaled with [`resample`] to the physical size and drawn as
/// [`rects`] snapped to the physical pixel grid, the geometry cached. No frame: the caller puts
/// it where it belongs. Nothing here parses an image (the daemon decoded it).
pub fn rgba_tile<'a, M: 'a>(img: &IconImage, width: f32, height: f32) -> Element<'a, M> {
    canvas::Canvas::new(Art(img.clone()))
        .width(Length::Fixed(width))
        .height(Length::Fixed(height))
        .into()
}

/// A client's RAM cache of item icons: item id → (icon key, pixels). An entry whose key no
/// longer matches the item's is ignored, so a changed or removed icon is never shown.
#[derive(Debug, Default)]
pub struct IconStore {
    map: HashMap<String, (String, Option<IconImage>)>,
}

impl IconStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The pixels of item `id` while its key is `key`.
    pub fn get(&self, id: &str, key: Option<&str>) -> Option<&IconImage> {
        let key = key?;
        self.map
            .get(id)
            .filter(|(k, _)| k == key)
            .and_then(|(_, i)| i.as_ref())
    }

    /// Which of `items` (vault, id, key) to fetch, at most `limit`: the ones with a key that the
    /// store hasn't asked for under that key. They are marked as asked (a miss stays a miss until
    /// the key changes). Stops at [`MAX_STORED`] entries.
    pub fn plan<'a>(
        &mut self,
        items: impl IntoIterator<Item = (&'a str, &'a str, Option<&'a str>)>,
        limit: usize,
    ) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (vault, id, key) in items {
            if out.len() >= limit {
                break;
            }
            let Some(key) = key else {
                continue;
            };
            match self.map.get(id) {
                Some((k, _)) if k == key => continue,
                Some(_) => {}
                None if self.map.len() >= MAX_STORED => continue,
                None => {}
            }
            self.map.insert(id.to_owned(), (key.to_owned(), None));
            out.push((vault.to_owned(), id.to_owned()));
        }
        out
    }

    /// Keeps the pixels the daemon sent for `id` under `key` (only if the store asked for that
    /// key; pixels that don't match their size are dropped).
    pub fn put(&mut self, id: &str, key: &str, width: u32, height: u32, rgba: Vec<u8>) {
        if let Some((k, slot)) = self.map.get_mut(id)
            && k == key
        {
            *slot = IconImage::from_rgba(width, height, rgba);
        }
    }

    /// Forgets an asked-for entry (its request failed), so it is asked again later.
    pub fn forget(&mut self, id: &str) {
        if self.map.get(id).is_some_and(|(_, i)| i.is_none()) {
            self.map.remove(id);
        }
    }

    /// Drops everything (lock, sign-out, a new list).
    pub fn clear(&mut self) {
        self.map.clear();
    }

    /// Entries kept (asked-for ones too).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether none are.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RGBA_LEN: usize = 64 * 64 * 4;

    fn img(n: u32, f: impl Fn(u32, u32) -> [u8; 4]) -> IconImage {
        let mut v = Vec::new();
        for y in 0..n {
            for x in 0..n {
                v.extend(f(x, y));
            }
        }
        IconImage::from_rgba(n, n, v).unwrap()
    }

    #[test]
    fn only_exact_pixels() {
        assert!(IconImage::from_rgba(64, 64, vec![0; RGBA_LEN - 1]).is_none());
        assert!(IconImage::from_rgba(64, 64, vec![0; RGBA_LEN + 4]).is_none());
        assert!(IconImage::from_rgba(64, 64, vec![0; RGBA_LEN]).is_some());
        assert!(IconImage::from_rgba(32, 32, vec![0; 32 * 32 * 4]).is_some());
        assert!(IconImage::from_rgba(128, 128, vec![0; 128 * 128 * 4]).is_some());
        assert!(IconImage::from_rgba(129, 129, vec![0; 129 * 129 * 4]).is_none());
        assert!(IconImage::from_rgba(0, 0, vec![]).is_none());
    }

    #[test]
    fn runs_merge_and_skip_transparent() {
        // Left half red, right half transparent.
        let i = img(32, |x, _| if x < 16 { [255, 0, 0, 255] } else { [0; 4] });
        let r = runs(i.pixels());
        assert_eq!(r.len(), 32);
        assert!(
            r.iter()
                .all(|(x, _, len, c)| *x == 0 && *len == 16 && c[0] == 255)
        );
        // All transparent: nothing drawn.
        assert!(runs(img(28, |_, _| [9, 9, 9, 0]).pixels()).is_empty());
    }

    /// The tile is drawn at its physical size, scaled smoothly: a legacy 32 px checkerboard at a
    /// 40 px header on a 2× screen (80 physical pixels) gets blended pixels, never 2.5×2.5 blocks of
    /// the source colours.
    /// `rects` covers every non-transparent pixel exactly once with its own colour, and merges
    /// flat areas.
    #[test]
    fn rects_are_exact_and_merge_rows() {
        let check = |i: &IconImage| {
            let px = i.pixels();
            let mut cover = vec![0u8; (px.width() * px.height()) as usize];
            let r = rects(px);
            for (x, y, w, h, c) in &r {
                for yy in *y..y + h {
                    for xx in *x..x + w {
                        assert_eq!(px.pixel(xx, yy), *c);
                        cover[(yy * px.width() + xx) as usize] += 1;
                    }
                }
            }
            for y in 0..px.height() {
                for x in 0..px.width() {
                    let want = u8::from(px.pixel(x, y)[3] != 0);
                    assert_eq!(cover[(y * px.width() + x) as usize], want, "{x},{y}");
                }
            }
            r.len()
        };
        // A solid square is one rectangle; quadrants are four; a letterboxed icon adds nothing
        // for its transparent bands.
        assert_eq!(check(&img(64, |_, _| [1, 2, 3, 255])), 1);
        let quad = |x: u32, y: u32| [u8::from(x < 32) * 200, u8::from(y < 32) * 200, 9, 255];
        assert_eq!(check(&img(64, quad)), 4);
        assert_eq!(
            check(&img(64, |_, y| if (16..48).contains(&y) {
                [5, 5, 5, 255]
            } else {
                [0; 4]
            })),
            1
        );
        // Busy pixels: still exact, never more rectangles than runs.
        let busy = img(40, |x, y| {
            [
                (x * 7 + y * 13) as u8,
                (x * y) as u8,
                3,
                128 + (x % 2) as u8,
            ]
        });
        let n = check(&busy);
        assert!(n <= runs(busy.pixels()).len());
        let smooth = img(32, |x, y| {
            if (x + y) % 2 == 0 {
                [0, 0, 0, 255]
            } else {
                [255; 4]
            }
        });
        let scaled = smooth.at(80);
        let src = IconImage::from_rgba(80, 80, scaled.rgba().to_vec()).unwrap();
        check(&src);
    }

    /// Scaled copies of all icons together stay within the byte budget; the oldest go first and
    /// are scaled again when asked for.
    #[test]
    fn scaled_copies_are_bounded_by_bytes() {
        static SMALL: Budget = Budget::new(3 * 100 * 100 * 4);
        let mk =
            |v: u8| IconImage::with_budget(&SMALL, MAX_ICON_PX, 8, 8, vec![v; 8 * 8 * 4]).unwrap();
        let icons: Vec<IconImage> = (0..10).map(mk).collect();
        for i in &icons {
            i.at(100);
            assert!(SMALL.total.load(Ordering::Relaxed) <= SMALL.cap);
        }
        let kept: usize = icons.iter().map(IconImage::sized_len).sum();
        assert_eq!(kept, 3);
        assert_eq!(icons[0].sized_len(), 0, "the oldest went first");
        assert_eq!(icons[9].sized_len(), 1);
        // Asked again: scaled again, and something else goes.
        assert_eq!(icons[0].at(100).width(), 100);
        assert_eq!(icons[0].sized_len(), 1);
        assert!(SMALL.total.load(Ordering::Relaxed) <= SMALL.cap);
        // Dropping icons gives their bytes back; per-icon replacement too.
        icons[9].at(50);
        icons[9].at(60);
        assert_eq!(icons[9].sized_len(), 2);
        drop(icons);
        assert_eq!(SMALL.total.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn scaled_smoothly_to_physical_pixels() {
        let i = img(32, |x, y| {
            if (x + y) % 2 == 0 {
                [0, 0, 0, 255]
            } else {
                [255, 255, 255, 255]
            }
        });
        let px = i.at(80);
        assert_eq!((px.width(), px.height()), (80, 80));
        let grey = px
            .rgba()
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|p| p[0] > 20 && p[0] < 235)
            .count();
        assert!(grey > 80 * 80 / 2, "{grey}");
        // Down to a 20 px list tile at 1×: the area filter averages the checkerboard to grey.
        let small = i.at(20);
        assert!(
            small
                .rgba()
                .as_chunks::<4>()
                .0
                .iter()
                .all(|p| p[0] > 100 && p[0] < 155)
        );
        // Cached per size, bounded.
        assert!(Arc::ptr_eq(&i.at(80), &i.at(80)));
        for n in [10, 11, 12, 13, 14, 15] {
            i.at(n);
        }
        assert_eq!(i.sized_len(), MAX_SIZED);
        // Same size: the pixels as received.
        let same = img(64, |x, _| [x as u8, 1, 2, 255]);
        assert_eq!(*same.at(64), *same.pixels());
    }

    /// No nearest-neighbour scaling here: every line of this file's code that mentions it says
    /// it isn't used.
    #[test]
    fn no_nearest_neighbour_path() {
        let src = include_str!("item_icon.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        for line in code.lines() {
            let l = line.to_ascii_lowercase();
            if l.contains("nearest") {
                assert!(l.contains("never") || l.contains("not "), "{line}");
            }
        }
    }

    /// D72 previews: larger pixels are taken up to the drawing limit, sizes fit the box with
    /// their aspect, and a side past the physical limit is spread evenly instead of drawn smaller.
    #[test]
    fn images_for_previews() {
        assert!(IconImage::from_rgba(200, 10, vec![0; 200 * 10 * 4]).is_none());
        assert!(IconImage::image_from_rgba(256, 10, vec![0; 256 * 10 * 4]).is_some());
        assert!(IconImage::image_from_rgba(257, 10, vec![0; 257 * 10 * 4]).is_none());
        assert_eq!(fit_size(256, 75, 240.0), (240.0, 70.0));
        assert_eq!(fit_size(40, 30, 240.0), (40.0, 30.0));
        assert_eq!(fit_size(10, 256, 240.0), (9.0, 240.0));
        assert_eq!(unit(240.0, 240, 1.0), 1.0);
        assert_eq!(unit(100.0, 200, 2.0), 0.5);
        // 240 logical at 2× would be 480 physical: 256 pixels spread over the 240.
        assert_eq!(unit(240.0, 256, 2.0), 240.0 / 256.0);
        assert_eq!(placement(0.0, 240.0, 2.0).0, MAX_IMAGE_PX);
        // A non-square image in a square resample: its band only (the letterbox is transparent).
        let wide = IconImage::image_from_rgba(4, 2, vec![255; 4 * 2 * 4]).unwrap();
        let px = wide.at(4);
        let r = rects(&px);
        assert_eq!(r, vec![(0, 1, 4, 2, [255, 255, 255, 255])]);
    }

    /// The worst case for the preview's geometry: a 256 × 256 photo-like image where no two
    /// neighbouring pixels share a colour, so nothing merges: one rectangle per pixel (65 536),
    /// which the wgpu canvas tessellates into one solid-colour buffer, once (cached).
    #[test]
    fn worst_case_preview_rects() {
        let n = MAX_IMAGE_PX;
        let mut v = Vec::with_capacity((n * n * 4) as usize);
        for y in 0..n {
            for x in 0..n {
                v.extend_from_slice(&[
                    (x * 7 + y) as u8,
                    (y * 13 + x * 3) as u8,
                    (x ^ y) as u8,
                    255,
                ]);
            }
        }
        let i = IconImage::image_from_rgba(n, n, v).unwrap();
        let t = std::time::Instant::now();
        let r = rects(&i.at(n));
        let took = t.elapsed();
        assert!(r.len() <= (n * n) as usize);
        assert!(r.len() > (n * n) as usize * 9 / 10, "{}", r.len());
        // Debug builds are slow; this only catches something pathological (seconds).
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn placement_snaps_to_physical_pixels() {
        // 20 logical px at 1.5×: 30 physical pixels, starting on a whole physical pixel.
        for origin in [0.0f32, 13.0, 13.25, 7.5, 100.4] {
            for scale in [1.0f32, 1.25, 1.5, 2.0, 3.0] {
                let (n, off) = placement(origin, 20.0, scale);
                assert_eq!(n, (20.0 * scale).round() as u32);
                let start = (origin + off) * scale;
                assert!(
                    (start - start.round()).abs() < 1e-3,
                    "{origin} {scale}: {start}"
                );
                assert!(off.abs() * scale <= 0.5 + 1e-3);
            }
        }
    }

    #[test]
    fn scale_factor_is_sanitised() {
        set_scale_factor(2.0);
        assert_eq!(scale_factor(), 2.0);
        set_scale_factor(f32::NAN);
        set_scale_factor(-1.0);
        set_scale_factor(0.0);
        assert_eq!(scale_factor(), 2.0);
        set_scale_factor(100.0);
        assert_eq!(scale_factor(), MAX_SCALE);
        set_scale_factor(1.0);
    }

    #[test]
    fn inner_sizes() {
        assert_eq!(inner_px(40.0), 32.0);
        assert_eq!(inner_px(24.0), 20.0);
        assert_eq!(inner_px(26.0), 22.0);
    }

    #[test]
    fn store_follows_the_key() {
        let mut s = IconStore::new();
        let items = [
            ("v", "a", Some("k1")),
            ("v", "b", None),
            ("v", "c", Some("app:1")),
        ];
        let plan = s.plan(items, 10);
        assert_eq!(
            plan,
            vec![("v".into(), "a".into()), ("v".into(), "c".into())]
        );
        // Asked once: not again for the same key.
        assert!(s.plan(items, 10).is_empty());
        s.put("a", "k1", 64, 64, vec![1; RGBA_LEN]);
        // Pixels for a key the store didn't ask for are dropped.
        s.put("c", "app:other", 64, 64, vec![1; RGBA_LEN]);
        assert!(s.get("a", Some("k1")).is_some());
        assert!(
            s.get("a", Some("k2")).is_none(),
            "a changed icon isn't shown"
        );
        assert!(s.get("a", None).is_none(), "a removed icon isn't shown");
        assert!(s.get("c", Some("app:1")).is_none());
        // A new key is asked for again; a failed request is forgotten.
        assert_eq!(s.plan([("v", "a", Some("k2"))], 10).len(), 1);
        s.forget("a");
        assert_eq!(s.plan([("v", "a", Some("k2"))], 10).len(), 1);
        // The limit.
        let many: Vec<(String, Option<String>)> = (0..5)
            .map(|i| (format!("x{i}"), Some("k".to_owned())))
            .collect();
        let p = s.plan(many.iter().map(|(i, k)| ("v", i.as_str(), k.as_deref())), 3);
        assert_eq!(p.len(), 3);
        s.clear();
        assert!(s.is_empty());
    }
}
