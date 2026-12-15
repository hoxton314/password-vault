//! Item icons (data-model §2.4 `icon`, §17): a website's favicon stored inside a login's encrypted
//! overview, so lists can show it without decrypting details and the server never sees it.
//!
//! Every byte that becomes an icon comes from a web page (the browser's favicon cache for that page),
//! so it is **untrusted input**. This module is the only place that parses PNG; clients never do:
//!
//! - [`normalize_png`]: untrusted PNG in, the stored format out. PNG only (magic checked), at most
//!   [`MAX_INPUT_BYTES`], width and height at most [`MAX_INPUT_DIM`], no APNG, decoder memory capped
//!   at [`DECODER_MEMORY_LIMIT`] before decoding, text and ICC chunks never inflated; any decode error
//!   refuses the input. The pixels are converted to 8-bit RGBA, scaled to exactly
//!   [`ICON_SIZE`]×[`ICON_SIZE`] with [`resample`] (area / box filter down, bilinear up,
//!   never nearest neighbour; alpha-weighted, aspect kept, transparent padding), fully transparent pixels
//!   zeroed, and written as a fresh PNG with no ancillary chunks. A fully transparent image, or a
//!   result over [`MAX_STORED_BYTES`], is refused.
//! - [`decode_stored`]: the strict check of stored bytes and their RGBA pixels, the only form a
//!   client draws. Two shapes pass: the current one (at most [`MAX_STORED_BYTES`], PNG, exactly
//!   [`ICON_SIZE`]×[`ICON_SIZE`] 8-bit RGBA, not animated) and the legacy one written before
//!   2026-11-19 (at most [`LEGACY_MAX_STORED_BYTES`], exactly [`LEGACY_ICON_SIZE`]² 8-bit RGBA).
//!   A legacy icon is shown (clients scale it smoothly) but counts as stale ([`icon_stale`]), so the
//!   next matching fill replaces it. Stored bytes that fail are shown as "no icon" and kept byte for
//!   byte.
//! - [`resample`]: the one scaler every Rust client uses to draw pixels at a tile's size in physical
//!   pixels (area / box down, bilinear up, alpha-weighted). JS, Swift and Kotlin use their
//!   platform's smooth scaling instead.
//! - [`decode_local_png`]: a separate bounded decoder for icons that never leave the device (Linux
//!   app icons, read from the local icon theme): PNG only, at most [`MAX_LOCAL_BYTES`] and
//!   [`MAX_LOCAL_DIM`]² pixels, decoder memory capped at [`LOCAL_DECODER_MEMORY_LIMIT`], no APNG.
//!   Its output is never stored.
//! - [`icon_hash`]: SHA-256 of the stored bytes, the key of a client's in-RAM cache of decoded pixels.
//!   Icons are never written to disk outside the encrypted item (data-model §7).
//! - [`page_host`] / [`icon_wanted`]: the host rule (an icon only comes from an `https` page whose host
//!   equals the host of one of the login's `web` entries, url-matching §4 normalisation) and the
//!   30-day refresh rule, so a caller can skip reading the favicon when nothing would be written.
//! - [`IconRateLimiter`]: at most one write per item per minute and [`RATE_GLOBAL_MAX`] per
//!   [`RATE_GLOBAL_WINDOW_MS`], held per extension instance / native-messaging connection.
//!
//! An icon is cosmetic: it is never used for matching, ranking or any decision, and security surfaces
//! (prompts, confirmations, the in-page UI, approvals, re-auth) never show it.

use std::collections::{HashMap, VecDeque};
use std::io::Cursor;

use sha2::{Digest, Sha256};

use crate::encoding::ItemId;
use crate::matcher::{Host, Scheme, normalise};
use crate::model::{LoginOverview, Ms, Overview, OverviewBody, StoredIcon, UrlEntry, WebMode};

mod resample;

pub use resample::resample;

/// Width and height of a stored icon, in pixels (64 since 2026-11-19: the owner found 32 px
/// pixelated on a 4K HiDPI screen).
pub const ICON_SIZE: u32 = 64;
/// Width and height of a legacy stored icon (written before 2026-11-19), still read, never written.
pub const LEGACY_ICON_SIZE: u32 = 32;
/// Largest untrusted PNG [`normalize_png`] reads: 32 KiB. A 64×64 RGBA PNG of noise is about
/// 16.5 KiB, so any 64-px `_favicon` answer fits; the base64url of 32 KiB (43,692 characters) stays
/// well inside the native-messaging host's 64 KiB inbound message limit.
pub const MAX_INPUT_BYTES: usize = 32 * 1024;
/// Largest width or height [`normalize_png`] reads, in pixels (twice [`ICON_SIZE`], so a browser
/// that answers a 64-px request at 2× still fits).
pub const MAX_INPUT_DIM: u32 = 128;
/// Largest stored icon (the re-encoded 64×64 PNG): 12 KiB.
pub const MAX_STORED_BYTES: usize = 12 * 1024;
/// Largest legacy (32×32) stored icon: 4 KiB, the limit it was written under.
pub const LEGACY_MAX_STORED_BYTES: usize = 4096;
/// A stored icon younger than this is not replaced: 30 days, in ms.
pub const REFRESH_AFTER_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Memory the PNG decoder may allocate for its own buffers (set before decoding): 128 KiB (4× the
/// input cap, as before). The output buffer is ours and at most 128 × 128 × 4 B (64 KiB).
pub const DECODER_MEMORY_LIMIT: usize = 128 * 1024;
/// Longest `host` an icon may carry (a DNS name is at most 253 characters).
pub const MAX_HOST_LEN: usize = 255;
/// Bytes of decoded pixels of a stored icon (64 × 64 × RGBA).
pub const RGBA_LEN: usize = (ICON_SIZE * ICON_SIZE * 4) as usize;
/// Bytes of decoded pixels of a legacy stored icon (32 × 32 × RGBA).
pub const LEGACY_RGBA_LEN: usize = (LEGACY_ICON_SIZE * LEGACY_ICON_SIZE * 4) as usize;
/// Largest local PNG [`decode_local_png`] reads: 256 KiB.
pub const MAX_LOCAL_BYTES: usize = 256 * 1024;
/// Largest width or height [`decode_local_png`] reads, in pixels.
pub const MAX_LOCAL_DIM: u32 = 256;
/// Decoder memory for [`decode_local_png`] (4× its input cap). The output buffer is ours and at
/// most 256 × 256 × 4 B (256 KiB).
pub const LOCAL_DECODER_MEMORY_LIMIT: usize = 1024 * 1024;
/// Largest width or height of any [`IconPixels`] (and of a [`resample`] target), in pixels.
pub const MAX_PIXELS_DIM: u32 = 256;
/// [`IconRateLimiter`]: one write per item per this many ms.
pub const RATE_ITEM_INTERVAL_MS: u64 = 60_000;
/// [`IconRateLimiter`]: at most this many writes per [`RATE_GLOBAL_WINDOW_MS`].
pub const RATE_GLOBAL_MAX: usize = 20;
/// [`IconRateLimiter`]: the global window, 10 minutes.
pub const RATE_GLOBAL_WINDOW_MS: u64 = 10 * 60_000;

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Why an icon was refused. Codes are stable and carry no host, URL or title (refusals may be logged
/// by code only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IconError {
    /// The input is over [`MAX_INPUT_BYTES`] (or [`MAX_LOCAL_BYTES`]).
    #[error("icon input is too large")]
    TooLarge,
    /// The input doesn't start with the PNG signature.
    #[error("icon is not a PNG")]
    NotPng,
    /// Width or height is 0 or over [`MAX_INPUT_DIM`] (or [`MAX_LOCAL_DIM`]).
    #[error("icon dimensions out of range")]
    Dimensions,
    /// An animated PNG (`acTL`, `fcTL` or `fdAT`).
    #[error("animated PNG refused")]
    Animated,
    /// The PNG didn't decode (truncated, bad CRC, bad data, over the decoder's memory limit, …).
    #[error("icon does not decode")]
    Undecodable,
    /// Every pixel is fully transparent.
    #[error("icon is fully transparent")]
    Transparent,
    /// The re-encoded icon is over [`MAX_STORED_BYTES`].
    #[error("icon is too large once re-encoded")]
    StoredTooLarge,
    /// Stored bytes that aren't a stored format (module docs: 64×64 ≤ 12 KiB or legacy 32×32
    /// ≤ 4 KiB, 8-bit RGBA, not animated, decodable).
    #[error("stored icon is not in the stored format")]
    BadStored,
    /// The page isn't an `https` URL.
    #[error("icon page is not https")]
    NotHttps,
    /// The page's host isn't the host of one of the login's `web` entries.
    #[error("icon page host is not one of the item's hosts")]
    HostMismatch,
    /// The item isn't a login.
    #[error("only logins have icons")]
    NotALogin,
    /// The item is in the trash.
    #[error("item is in the trash")]
    Trashed,
    /// The item is archived.
    #[error("item is archived")]
    Archived,
    /// The item's vault is read-only for this account.
    #[error("item's vault is not writable")]
    NotWritable,
    /// [`IconRateLimiter`] refused the write.
    #[error("too many icon writes")]
    RateLimited,
}

impl IconError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "icon_too_large",
            Self::NotPng => "icon_not_png",
            Self::Dimensions => "icon_dimensions",
            Self::Animated => "icon_animated",
            Self::Undecodable => "icon_undecodable",
            Self::Transparent => "icon_transparent",
            Self::StoredTooLarge => "icon_stored_too_large",
            Self::BadStored => "icon_bad_stored",
            Self::NotHttps => "icon_not_https",
            Self::HostMismatch => "icon_host_mismatch",
            Self::NotALogin => "icon_not_a_login",
            Self::Trashed => "icon_item_trashed",
            Self::Archived => "icon_item_archived",
            Self::NotWritable => "icon_not_writable",
            Self::RateLimited => "icon_rate_limited",
        }
    }
}

/// Decoded icon pixels: `width`×`height` 8-bit RGBA, rows top to bottom, straight (not
/// premultiplied) alpha. Both sides are 1 to [`MAX_PIXELS_DIM`]. A stored icon decodes to
/// [`ICON_SIZE`]² (or [`LEGACY_ICON_SIZE`]² for a legacy one).
#[derive(Clone, PartialEq, Eq)]
pub struct IconPixels {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

impl IconPixels {
    /// Pixels a client received (e.g. over IPC): `None` unless both sides are 1 to
    /// [`MAX_PIXELS_DIM`] and `rgba` is exactly `width × height × 4` bytes.
    pub fn from_rgba(width: u32, height: u32, rgba: Vec<u8>) -> Option<Self> {
        let ok = (1..=MAX_PIXELS_DIM).contains(&width)
            && (1..=MAX_PIXELS_DIM).contains(&height)
            && rgba.len() == (width as usize) * (height as usize) * 4;
        ok.then_some(Self {
            width,
            height,
            rgba,
        })
    }

    /// Width in pixels.
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// The `width × height × 4` bytes.
    pub fn rgba(&self) -> &[u8] {
        &self.rgba
    }

    /// The bytes, owned.
    pub fn into_rgba(self) -> Vec<u8> {
        self.rgba
    }

    /// The pixel at (`x`, `y`) (clamped to the image), straight alpha.
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        let x = x.min(self.width - 1) as usize;
        let y = y.min(self.height - 1) as usize;
        let i = (y * self.width as usize + x) * 4;
        [
            self.rgba[i],
            self.rgba[i + 1],
            self.rgba[i + 2],
            self.rgba[i + 3],
        ]
    }
}

impl core::fmt::Debug for IconPixels {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IconPixels({}x{})", self.width, self.height)
    }
}

/// SHA-256 of stored icon bytes: the key of a client's in-RAM cache of decoded pixels.
pub fn icon_hash(png: &[u8]) -> [u8; 32] {
    Sha256::digest(png).into()
}

/// Untrusted PNG → the stored format (module docs). Never panics; every refusal is an [`IconError`].
pub fn normalize_png(input: &[u8]) -> Result<Vec<u8>, IconError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(IconError::TooLarge);
    }
    if !input.starts_with(&PNG_MAGIC) {
        return Err(IconError::NotPng);
    }
    let src = decode_rgba8(input, MAX_INPUT_DIM, DECODER_MEMORY_LIMIT)?;
    if all_transparent(src.rgba()) {
        return Err(IconError::Transparent);
    }
    let mut out = resample(&src, ICON_SIZE).into_rgba();
    for p in out.as_chunks_mut::<4>().0 {
        if p[3] == 0 {
            p[..3].fill(0);
        }
    }
    if all_transparent(&out) {
        return Err(IconError::Transparent);
    }
    let png = encode_rgba(&out)?;
    if png.len() > MAX_STORED_BYTES {
        return Err(IconError::StoredTooLarge);
    }
    Ok(png)
}

/// Strict check of stored bytes and their pixels (module docs): [`ICON_SIZE`]² or, for a legacy
/// icon, [`LEGACY_ICON_SIZE`]². Never panics.
pub fn decode_stored(png: &[u8]) -> Result<IconPixels, IconError> {
    let side = stored_side(png).ok_or(IconError::BadStored)?;
    match decode_rgba8(png, side, DECODER_MEMORY_LIMIT) {
        Ok(p) if p.width == side && p.height == side => Ok(p),
        _ => Err(IconError::BadStored),
    }
}

/// Whether stored bytes are the current stored format: [`decode_stored`] passes and they are
/// [`ICON_SIZE`]². A legacy 32×32 icon is `false` (shown, but replaced at the next matching fill).
pub fn stored_is_current(png: &[u8]) -> bool {
    stored_side(png) == Some(ICON_SIZE) && decode_stored(png).is_ok()
}

/// The cheap structural check of stored bytes, without decoding the image data: the PNG signature
/// and an `IHDR` of bit depth 8, colour type RGBA, and either [`ICON_SIZE`]² within
/// [`MAX_STORED_BYTES`] or [`LEGACY_ICON_SIZE`]² within [`LEGACY_MAX_STORED_BYTES`]. The model uses
/// it to tell a well-formed `icon` from one it only keeps verbatim ([`StoredIcon::Raw`]);
/// [`decode_stored`] is the full check.
pub fn stored_header_ok(png: &[u8]) -> bool {
    stored_side(png).is_some()
}

/// The side of well-formed stored bytes ([`stored_header_ok`]).
fn stored_side(png: &[u8]) -> Option<u32> {
    // signature (8) + length (4) + "IHDR" (4) + 13 bytes of header data.
    if png.len() > MAX_STORED_BYTES || png.len() < 8 + 8 + 13 || !png.starts_with(&PNG_MAGIC) {
        return None;
    }
    let be32 = |i: usize| u32::from_be_bytes([png[i], png[i + 1], png[i + 2], png[i + 3]]);
    let (w, h) = (be32(16), be32(20));
    let shape = be32(8) == 13
        && &png[12..16] == b"IHDR"
        && w == h
        && png[24] == 8 // bit depth
        && png[25] == 6; // colour type RGBA
    match w {
        ICON_SIZE if shape => Some(ICON_SIZE),
        LEGACY_ICON_SIZE if shape && png.len() <= LEGACY_MAX_STORED_BYTES => Some(LEGACY_ICON_SIZE),
        _ => None,
    }
}

/// A local PNG (a Linux app icon from the icon theme, never stored or synced) → its pixels at its
/// own size: PNG only, at most [`MAX_LOCAL_BYTES`] and [`MAX_LOCAL_DIM`] each way, no APNG,
/// decoder memory capped at [`LOCAL_DECODER_MEMORY_LIMIT`], truncated streams and fully
/// transparent images refused. Never panics. Scale the result with [`resample`].
pub fn decode_local_png(bytes: &[u8]) -> Result<IconPixels, IconError> {
    if bytes.len() > MAX_LOCAL_BYTES {
        return Err(IconError::TooLarge);
    }
    if !bytes.starts_with(&PNG_MAGIC) {
        return Err(IconError::NotPng);
    }
    let px = decode_rgba8(bytes, MAX_LOCAL_DIM, LOCAL_DECODER_MEMORY_LIMIT)?;
    if all_transparent(px.rgba()) {
        return Err(IconError::Transparent);
    }
    Ok(px)
}

fn all_transparent(rgba: &[u8]) -> bool {
    rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 0)
}

/// Whether a chunk walk finds an APNG chunk. A malformed chunk list stops the walk (the decoder then
/// refuses it).
fn has_apng_chunk(png: &[u8]) -> bool {
    let mut i = PNG_MAGIC.len();
    while let Some(head) = png.get(i..i + 8) {
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        if matches!(&head[4..8], b"acTL" | b"fcTL" | b"fdAT") {
            return true;
        }
        match i.checked_add(12).and_then(|n| n.checked_add(len)) {
            Some(next) if next <= png.len() => i = next,
            _ => return false,
        }
    }
    false
}

/// Decodes any PNG of at most `max_dim` pixels each way into 8-bit RGBA, the decoder's own
/// allocations capped at `memory` bytes.
fn decode_rgba8(input: &[u8], max_dim: u32, memory: usize) -> Result<IconPixels, IconError> {
    use png::{BitDepth, ColorType, Decoder, Limits, Transformations};

    debug_assert!(max_dim <= MAX_PIXELS_DIM);
    if has_apng_chunk(input) {
        return Err(IconError::Animated);
    }
    let mut dec = Decoder::new_with_limits(Cursor::new(input), Limits { bytes: memory });
    dec.set_ignore_text_chunk(true);
    dec.set_ignore_iccp_chunk(true);
    dec.set_transformations(
        Transformations::EXPAND | Transformations::STRIP_16 | Transformations::ALPHA,
    );
    let (w, h) = {
        let info = dec.read_header_info().map_err(|_| IconError::Undecodable)?;
        (info.width, info.height)
    };
    if w == 0 || h == 0 || w > max_dim || h > max_dim {
        return Err(IconError::Dimensions);
    }
    let mut reader = dec.read_info().map_err(|_| IconError::Undecodable)?;
    if reader.info().animation_control.is_some() {
        return Err(IconError::Animated);
    }
    let size = reader
        .output_buffer_size()
        .filter(|n| *n <= (max_dim as usize) * (max_dim as usize) * 4)
        .ok_or(IconError::Undecodable)?;
    let mut buf = vec![0u8; size];
    let out = reader
        .next_frame(&mut buf)
        .map_err(|_| IconError::Undecodable)?;
    if out.width != w || out.height != h {
        return Err(IconError::Undecodable);
    }
    // The rest of the stream up to `IEND`: a truncated file is refused even when its pixels are all
    // there.
    reader.finish().map_err(|_| IconError::Undecodable)?;
    let px = (w as usize) * (h as usize);
    let rgba = match reader.output_color_type() {
        (ColorType::Rgba, BitDepth::Eight) if out.line_size == (w as usize) * 4 => {
            buf.truncate(px * 4);
            buf
        }
        (ColorType::GrayscaleAlpha, BitDepth::Eight) if out.line_size == (w as usize) * 2 => buf
            [..px * 2]
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[0], p[0], p[1]])
            .collect(),
        _ => return Err(IconError::Undecodable),
    };
    IconPixels::from_rgba(w, h, rgba).ok_or(IconError::Undecodable)
}

/// Writes [`ICON_SIZE`]² RGBA as a PNG with only `IHDR`, `IDAT` and `IEND`.
fn encode_rgba(rgba: &[u8]) -> Result<Vec<u8>, IconError> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, ICON_SIZE, ICON_SIZE);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::High);
    let mut w = enc.write_header().map_err(|_| IconError::Undecodable)?;
    w.write_image_data(rgba)
        .map_err(|_| IconError::Undecodable)?;
    w.finish().map_err(|_| IconError::Undecodable)?;
    Ok(out)
}

// --- the host and refresh rules ----------------------------------------------------------------------

/// The host rule: `page_url` (the tab's top-level page) must be `https` and its host (url-matching §4
/// normalisation) must equal the host of one of the login's `web` entries in mode `host`,
/// `host+port`, `domain` or `prefix`. `regex` entries have no host, `never` entries never match and
/// unknown modes are inert, so none of them qualifies. Ports aren't compared. Returns the page host
/// (the icon's `host`).
pub fn page_host(lo: &LoginOverview, page_url: &str) -> Result<Host, IconError> {
    let page = normalise(page_url, false).map_err(|_| IconError::NotHttps)?;
    if page.scheme != Scheme::Https {
        return Err(IconError::NotHttps);
    }
    let found = lo.urls.iter().any(|e| match e {
        UrlEntry::Web(w)
            if matches!(
                w.mode,
                WebMode::Host | WebMode::HostPort | WebMode::Domain | WebMode::Prefix
            ) =>
        {
            normalise(&w.value, true).is_ok_and(|n| n.host == page.host)
        }
        _ => false,
    });
    if found {
        Ok(page.host)
    } else {
        Err(IconError::HostMismatch)
    }
}

/// Whether the item may get an icon at all (a writable vault aside): a login this reader may edit,
/// neither trashed nor archived.
pub(crate) fn item_takes_icon(ov: &Overview) -> Result<&LoginOverview, IconError> {
    let OverviewBody::Login(lo) = &ov.body else {
        return Err(IconError::NotALogin);
    };
    if ov.common.trashed_at.is_some() {
        return Err(IconError::Trashed);
    }
    if ov.common.archived_at.is_some() {
        return Err(IconError::Archived);
    }
    Ok(lo)
}

/// Whether the login's current icon should be replaced at `now`: there is none, the stored one
/// doesn't pass [`decode_stored`], it is a legacy [`LEGACY_ICON_SIZE`]² icon (replaced whatever its
/// age, [`stored_is_current`]), or it was captured at least [`REFRESH_AFTER_MS`] ago. (A capture
/// time in the future counts as fresh.)
pub fn icon_stale(lo: &LoginOverview, now: Ms) -> bool {
    match &lo.icon {
        Some(StoredIcon::Valid(i)) => {
            !stored_is_current(&i.png) || now.saturating_sub(i.captured_at) >= REFRESH_AFTER_MS
        }
        _ => true,
    }
}

/// Cheap pre-check for a caller about to read a page's favicon (the extension): `true` only when a
/// write could follow, i.e. the item is a login this reader may edit, not trashed or archived, the
/// page passes [`page_host`], and the icon is missing, invalid, legacy 32×32 or older than 30 days.
/// The vault's write access is checked by [`Client::item_icon_wanted`](crate::client::Client::item_icon_wanted).
/// Pure; reads no PNG but the stored one.
pub fn icon_wanted(ov: &Overview, page_url: &str, now: Ms) -> bool {
    if !ov.editable() {
        return false;
    }
    let Ok(lo) = item_takes_icon(ov) else {
        return false;
    };
    page_host(lo, page_url).is_ok() && icon_stale(lo, now)
}

// --- rate limit --------------------------------------------------------------------------------------

/// Icon writes allowed per caller: one per item per [`RATE_ITEM_INTERVAL_MS`] and at most
/// [`RATE_GLOBAL_MAX`] per [`RATE_GLOBAL_WINDOW_MS`]. Held per native-messaging connection (the daemon)
/// or per extension instance (the WASM client); the time is passed in, so it is testable. A clock that
/// goes back counts as "too soon" (fails closed). Memory stays bounded: entries older than the windows
/// are dropped on every call.
#[derive(Debug, Default)]
pub struct IconRateLimiter {
    by_item: HashMap<ItemId, Ms>,
    recent: VecDeque<Ms>,
}

impl IconRateLimiter {
    /// An empty limiter.
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now: Ms) {
        self.by_item
            .retain(|_, t| now < *t || now - *t < RATE_ITEM_INTERVAL_MS);
        while let Some(t) = self.recent.front() {
            if *t <= now && now - *t >= RATE_GLOBAL_WINDOW_MS {
                self.recent.pop_front();
            } else {
                break;
            }
        }
    }

    /// Whether a write of `item` is allowed at `now`, without counting it.
    pub fn check(&mut self, item: &ItemId, now: Ms) -> Result<(), IconError> {
        self.prune(now);
        if self.by_item.contains_key(item) || self.recent.len() >= RATE_GLOBAL_MAX {
            return Err(IconError::RateLimited);
        }
        Ok(())
    }

    /// [`check`](Self::check), and counts the write when it is allowed. Call it right before a write
    /// that will go out (after the no-op checks), so attempts that write nothing don't use the budget.
    pub fn try_acquire(&mut self, item: ItemId, now: Ms) -> Result<(), IconError> {
        self.check(&item, now)?;
        self.by_item.insert(item, now);
        self.recent.push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
