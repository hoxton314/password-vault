//! Image previews of pastes (paste.md §8.4, §10; D72, orchestrator 2026-11-22): decoded **here**,
//! in the daemon, from the verified, decrypted file in RAM, and handed to the window as a small
//! RGBA thumbnail ([`pvault_native::ipc::Reply::PastePreview`]). No UI process parses image bytes.
//!
//! - The format is chosen by **sniffing the magic bytes**, never the MIME field: PNG, JPEG, GIF
//!   (first frame only) and WebP (the first frame of an animation). Anything else, SVG included, is
//!   a file: no format that can fetch or script is ever decoded.
//! - **Caps before allocating:** the input at most the paste file limit; the dimensions read from
//!   the header (before any pixel is decoded) at most [`MAX_SIDE`] each way and [`MAX_PIXELS`] in
//!   all (a JPEG's whole decode budgeted from its frame header, [`JpegFrame::budget`]; a GIF's first
//!   frame at its own size, never the logical screen it claims); every decoder that takes one runs under a memory limit ([`DECODE_MEMORY`], as the icon
//!   code caps `png`'s), and the output buffer is sized from the checked dimensions.
//! - The decoded image is scaled down with a box (area) filter to at most
//!   [`PASTE_PREVIEW_PX`] (256) each way (premultiplied alpha, so transparent pixels don't bleed colour).
//! - Everything in between is wiped on drop ([`Zeroizing`]): a Secret image's pixels are as secret
//!   as its bytes.

use std::io::Cursor;
use std::num::NonZeroU64;

use pvault_native::ipc::PASTE_PREVIEW_PX;
use zeroize::Zeroizing;

/// Longest side of an image that is previewed at all (paste.md §10).
pub const MAX_SIDE: u32 = 8192;
/// Most pixels of an image that is previewed (64 Mpx).
///
/// Review M4: a preview's own cap, below the file's (a larger image is still a file that can be
/// saved; it just has no preview).
pub const MAX_PIXELS: u64 = 16_000_000;
/// The memory one decode may use: the decoders' own limit, and the budget a JPEG's header must fit
/// (coefficient planes, component planes and the RGBA output) before anything is allocated.
pub const DECODE_MEMORY: usize = 192 * 1024 * 1024;

/// The sniffed format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// PNG (`\x89PNG\r\n\x1a\n`).
    Png,
    /// JPEG (`FF D8 FF`).
    Jpeg,
    /// GIF (`GIF87a` / `GIF89a`).
    Gif,
    /// WebP (`RIFF....WEBP`).
    Webp,
}

/// Why there is no preview (the codes the window shows as "no preview").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PreviewError {
    /// Not one of the four formats (by the bytes).
    #[error("not an image that is previewed")]
    NotAnImage,
    /// Over the file limit.
    #[error("the file is too large to preview")]
    TooLarge,
    /// Zero, over 8192 px a side or over 64 Mpx (from the header).
    #[error("the image dimensions are out of range")]
    Dimensions,
    /// The decoder refused it (truncated, malformed, over its memory limit).
    #[error("the image doesn't decode")]
    Undecodable,
    /// Decoding it would need more than [`DECODE_MEMORY`] (from its header).
    #[error("the image needs too much memory to preview")]
    Memory,
}

/// A decoded preview: 8-bit RGBA, row-major.
pub struct Preview {
    /// Width (1..=256).
    pub width: u32,
    /// Height (1..=256).
    pub height: u32,
    /// `width * height * 4` bytes.
    pub rgba: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Preview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Preview({}x{})", self.width, self.height)
    }
}

/// The format of `bytes`, by their magic (paste.md §10: never by the MIME field).
pub fn sniff(bytes: &[u8]) -> Option<Format> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(Format::Png)
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some(Format::Jpeg)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(Format::Gif)
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(Format::Webp)
    } else {
        None
    }
}

/// Checks header dimensions against the caps.
fn check_dims(w: u64, h: u64) -> Result<(u32, u32), PreviewError> {
    if w == 0 || h == 0 || w > u64::from(MAX_SIDE) || h > u64::from(MAX_SIDE) {
        return Err(PreviewError::Dimensions);
    }
    if w * h > MAX_PIXELS {
        return Err(PreviewError::Dimensions);
    }
    Ok((w as u32, h as u32))
}

/// Decodes `bytes` (at most `max_input` long) and scales the image to fit [`PASTE_PREVIEW_PX`].
pub fn preview(bytes: &[u8], max_input: u64) -> Result<Preview, PreviewError> {
    if bytes.len() as u64 > max_input {
        return Err(PreviewError::TooLarge);
    }
    let format = sniff(bytes).ok_or(PreviewError::NotAnImage)?;
    let (w, h, rgba) = match format {
        Format::Png => decode_png(bytes)?,
        Format::Jpeg => decode_jpeg(bytes)?,
        Format::Gif => decode_gif(bytes)?,
        Format::Webp => decode_webp(bytes)?,
    };
    let (tw, th) = fit(w, h, PASTE_PREVIEW_PX);
    let rgba = if (tw, th) == (w, h) {
        rgba
    } else {
        box_downscale(&rgba, w, h, tw, th)
    };
    Ok(Preview {
        width: tw,
        height: th,
        rgba,
    })
}

type Decoded = (u32, u32, Zeroizing<Vec<u8>>);

fn decode_png(bytes: &[u8]) -> Result<Decoded, PreviewError> {
    use png::{BitDepth, ColorType, Decoder, Limits, Transformations};
    let mut dec = Decoder::new_with_limits(
        Cursor::new(bytes),
        Limits {
            bytes: DECODE_MEMORY,
        },
    );
    dec.set_ignore_text_chunk(true);
    dec.set_ignore_iccp_chunk(true);
    dec.set_transformations(
        Transformations::EXPAND | Transformations::STRIP_16 | Transformations::ALPHA,
    );
    let (w, h) = {
        let info = dec
            .read_header_info()
            .map_err(|_| PreviewError::Undecodable)?;
        check_dims(u64::from(info.width), u64::from(info.height))?
    };
    let mut reader = dec.read_info().map_err(|_| PreviewError::Undecodable)?;
    let size = reader
        .output_buffer_size()
        .filter(|n| *n as u64 <= u64::from(w) * u64::from(h) * 4)
        .ok_or(PreviewError::Undecodable)?;
    let mut buf = Zeroizing::new(vec![0u8; size]);
    // The first frame (an APNG shows its default image, like a browser without animation).
    let out = reader
        .next_frame(&mut buf)
        .map_err(|_| PreviewError::Undecodable)?;
    if out.width != w || out.height != h {
        return Err(PreviewError::Undecodable);
    }
    // The rest of the stream up to `IEND` (as the icon code): a truncated file is refused even when
    // its pixels are all there.
    reader.finish().map_err(|_| PreviewError::Undecodable)?;
    let px = (w as usize) * (h as usize);
    let rgba = match reader.output_color_type() {
        (ColorType::Rgba, BitDepth::Eight) if out.line_size == (w as usize) * 4 => {
            buf.truncate(px * 4);
            buf
        }
        (ColorType::GrayscaleAlpha, BitDepth::Eight) if out.line_size == (w as usize) * 2 => {
            Zeroizing::new(
                buf[..px * 2]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .flat_map(|p| [p[0], p[0], p[0], p[1]])
                    .collect(),
            )
        }
        _ => return Err(PreviewError::Undecodable),
    };
    Ok((w, h, rgba))
}

fn decode_jpeg(bytes: &[u8]) -> Result<Decoded, PreviewError> {
    use zune_jpeg::JpegDecoder;
    use zune_jpeg::zune_core::bytestream::ZCursor;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    // zune-jpeg has no allocation limit of its own: its buffers follow the frame size, which the
    // header check below caps (and its own max width / height refuse larger frames earlier).
    // Review M4: the frame header first, and the decode's memory from it, before zune-jpeg
    // allocates anything.
    let sof = jpeg_frame(bytes).ok_or(PreviewError::Undecodable)?;
    check_dims(u64::from(sof.width), u64::from(sof.height))?;
    if sof.budget() > DECODE_MEMORY as u64 {
        return Err(PreviewError::Memory);
    }
    let opts = DecoderOptions::new_safe()
        .set_max_width(MAX_SIDE as usize)
        .set_max_height(MAX_SIDE as usize)
        .set_strict_mode(false)
        .jpeg_set_out_colorspace(ColorSpace::RGBA);
    let mut dec = JpegDecoder::new_with_options(ZCursor::new(bytes), opts);
    dec.decode_headers().map_err(|_| PreviewError::Dimensions)?;
    let info = dec.info().ok_or(PreviewError::Undecodable)?;
    let (w, h) = check_dims(u64::from(info.width), u64::from(info.height))?;
    let size = dec
        .output_buffer_size()
        .filter(|n| *n as u64 == u64::from(w) * u64::from(h) * 4)
        .ok_or(PreviewError::Undecodable)?;
    let mut buf = Zeroizing::new(vec![0u8; size]);
    dec.decode_into(&mut buf)
        .map_err(|_| PreviewError::Undecodable)?;
    Ok((w, h, buf))
}

fn decode_gif(bytes: &[u8]) -> Result<Decoded, PreviewError> {
    use gif::{ColorOutput, DecodeOptions, MemoryLimit};
    let mut opts = DecodeOptions::new();
    opts.set_color_output(ColorOutput::RGBA);
    opts.set_memory_limit(MemoryLimit::Bytes(
        NonZeroU64::new(DECODE_MEMORY as u64).unwrap_or(NonZeroU64::MIN),
    ));
    opts.check_frame_consistency(true);
    let mut dec = opts
        .read_info(Cursor::new(bytes))
        .map_err(|_| PreviewError::Undecodable)?;
    // First frame only (paste.md §10), at the size of its own rectangle (review M4): the logical
    // screen it claims is never allocated.
    let frame = dec
        .next_frame_info()
        .map_err(|_| PreviewError::Undecodable)?
        .ok_or(PreviewError::Undecodable)?;
    let (w, h) = check_dims(u64::from(frame.width), u64::from(frame.height))?;
    let size = dec.buffer_size();
    if size as u64 != u64::from(w) * u64::from(h) * 4 {
        return Err(PreviewError::Undecodable);
    }
    let mut buf = Zeroizing::new(vec![0u8; size]);
    dec.read_into_buffer(&mut buf)
        .map_err(|_| PreviewError::Undecodable)?;
    Ok((w, h, buf))
}

/// A JPEG frame header (`SOFn`): what the decode will allocate follows from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JpegFrame {
    /// Width.
    pub width: u16,
    /// Height.
    pub height: u16,
    /// Progressive (or lossless / hierarchical): every coefficient is kept until the end.
    pub progressive: bool,
    /// Each component's sampling factors (h, v).
    pub sampling: Vec<(u8, u8)>,
}

impl JpegFrame {
    /// Bytes the decode needs at most, by the frame: the RGBA output, one plane per component
    /// (padded to whole MCUs), and for a progressive image every component's coefficients
    /// (64 × `i16` per 8 × 8 block).
    pub fn budget(&self) -> u64 {
        let (w, h) = (u64::from(self.width), u64::from(self.height));
        let hmax = u64::from(self.sampling.iter().map(|s| s.0).max().unwrap_or(1).max(1));
        let vmax = u64::from(self.sampling.iter().map(|s| s.1).max().unwrap_or(1).max(1));
        let mcu_w = w.div_ceil(8 * hmax) * 8 * hmax;
        let mcu_h = h.div_ceil(8 * vmax) * 8 * vmax;
        let mut total = w * h * 4;
        for &(hs, vs) in &self.sampling {
            let cw = mcu_w * u64::from(hs.max(1)) / hmax;
            let ch = mcu_h * u64::from(vs.max(1)) / vmax;
            // The component's samples, and the up-sampled plane the colour conversion reads.
            total += cw * ch + mcu_w * mcu_h;
            if self.progressive {
                total += (cw / 8) * (ch / 8) * 64 * 2;
            }
        }
        total
    }
}

/// The first frame header of a JPEG, read by walking its markers (`None`: malformed, or a scan
/// before any frame).
pub fn jpeg_frame(b: &[u8]) -> Option<JpegFrame> {
    if !b.starts_with(&[0xff, 0xd8]) {
        return None;
    }
    let mut i = 2;
    loop {
        // Fill bytes, then the marker.
        if *b.get(i)? != 0xff {
            return None;
        }
        while *b.get(i)? == 0xff {
            i += 1;
        }
        let m = *b.get(i)?;
        i += 1;
        if m == 0x01 || (0xd0..=0xd7).contains(&m) {
            continue;
        }
        let len = usize::from(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]));
        if len < 2 {
            return None;
        }
        let seg = b.get(i + 2..i + len)?;
        match m {
            0xc0..=0xcf if !matches!(m, 0xc4 | 0xc8 | 0xcc) => {
                let height = u16::from_be_bytes([*seg.get(1)?, *seg.get(2)?]);
                let width = u16::from_be_bytes([*seg.get(3)?, *seg.get(4)?]);
                let n = usize::from(*seg.get(5)?);
                if n == 0 || n > 4 {
                    return None;
                }
                let mut sampling = Vec::with_capacity(n);
                for c in 0..n {
                    let f = *seg.get(6 + c * 3 + 1)?;
                    sampling.push((f >> 4, f & 0x0f));
                }
                return Some(JpegFrame {
                    width,
                    height,
                    progressive: !matches!(m, 0xc0 | 0xc1),
                    sampling,
                });
            }
            0xd9 | 0xda => return None,
            _ => i += len,
        }
    }
}

fn decode_webp(bytes: &[u8]) -> Result<Decoded, PreviewError> {
    use image_webp::WebPDecoder;
    let mut dec = WebPDecoder::new(Cursor::new(bytes)).map_err(|_| PreviewError::Undecodable)?;
    dec.set_memory_limit(DECODE_MEMORY);
    let (w, h) = dec.dimensions();
    let (w, h) = check_dims(u64::from(w), u64::from(h))?;
    let alpha = dec.has_alpha();
    let bpp = if alpha { 4 } else { 3 };
    let size = dec
        .output_buffer_size()
        .filter(|n| *n as u64 == u64::from(w) * u64::from(h) * bpp)
        .ok_or(PreviewError::Undecodable)?;
    let mut buf = Zeroizing::new(vec![0u8; size]);
    // For an animation this is the first frame.
    dec.read_image(&mut buf)
        .map_err(|_| PreviewError::Undecodable)?;
    if alpha {
        return Ok((w, h, buf));
    }
    let rgba = Zeroizing::new(
        buf.as_chunks::<3>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2], 255])
            .collect(),
    );
    Ok((w, h, rgba))
}

/// The size of a `w × h` image scaled down (never up) to fit `max × max`, aspect kept.
pub fn fit(w: u32, h: u32, max: u32) -> (u32, u32) {
    if w <= max && h <= max {
        return (w, h);
    }
    let (w64, h64, m) = (u64::from(w), u64::from(h), u64::from(max));
    if w >= h {
        (max, ((h64 * m + w64 / 2) / w64).clamp(1, m) as u32)
    } else {
        (((w64 * m + h64 / 2) / h64).clamp(1, m) as u32, max)
    }
}

/// Area-averaging downscale of 8-bit RGBA (`sw × sh` → `dw × dh`, each no larger), in premultiplied
/// alpha. Each output pixel is the mean of the source pixels its box covers (whole pixels: the box
/// edges are rounded to the source grid, which is enough for a preview).
pub fn box_downscale(src: &[u8], sw: u32, sh: u32, dw: u32, dh: u32) -> Zeroizing<Vec<u8>> {
    let (sw, sh, dw, dh) = (sw as usize, sh as usize, dw as usize, dh as usize);
    let mut out = Zeroizing::new(vec![0u8; dw * dh * 4]);
    if sw == 0 || sh == 0 || dw == 0 || dh == 0 || src.len() < sw * sh * 4 {
        return out;
    }
    let span = |d: usize, s: usize, n: usize| {
        let a = d * s / n;
        let b = ((d + 1) * s / n).max(a + 1).min(s);
        (a, b)
    };
    for dy in 0..dh {
        let (y0, y1) = span(dy, sh, dh);
        for dx in 0..dw {
            let (x0, x1) = span(dx, sw, dw);
            let (mut r, mut g, mut b, mut a) = (0u64, 0u64, 0u64, 0u64);
            for y in y0..y1 {
                let row = &src[(y * sw + x0) * 4..(y * sw + x1) * 4];
                for p in row.as_chunks::<4>().0 {
                    let pa = u64::from(p[3]);
                    r += u64::from(p[0]) * pa;
                    g += u64::from(p[1]) * pa;
                    b += u64::from(p[2]) * pa;
                    a += pa;
                }
            }
            let n = ((y1 - y0) * (x1 - x0)) as u64;
            let o = &mut out[(dy * dw + dx) * 4..(dy * dw + dx) * 4 + 4];
            let avg = |v: u64| (v + a / 2).checked_div(a).unwrap_or(0) as u8;
            o[0] = avg(r);
            o[1] = avg(g);
            o[2] = avg(b);
            o[3] = ((a + n / 2) / n) as u8;
        }
    }
    out
}

#[cfg(test)]
mod tests;
