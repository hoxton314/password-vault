//! QR decoding of one-time-code QRs from an image (crypto.md §27, D111 AP-D5), feature `qr`.
//!
//! A pure function: image bytes in, the `otpauth://` / `otpauth-migration://` payloads of the QR
//! codes found out. No I/O, no logging; errors carry a code, never a payload (TM-R63).
//!
//! - **Formats:** PNG (`png`) and JPEG (`zune-jpeg`), chosen by the magic bytes; anything else is
//!   refused (`qr_unsupported_format`).
//! - **Limits before decoding** (audit C2): the file at most [`MAX_IMAGE_BYTES`], the dimensions read
//!   from the header at most [`MAX_SIDE`] each way and [`MAX_PIXELS`] in all, before any pixel buffer
//!   is allocated. The image is grey-scaled here and handed to `rqrr`.
//! - **Payloads:** a QR whose text isn't an `otpauth://` or `otpauth-migration://` URI is dropped and
//!   not echoed; if every QR found is like that, the decode fails with `qr_not_otp`.
//! - Pixel buffers are wiped on drop. The payload strings `rqrr` builds internally are not under our
//!   control; ours are [`SecretString`]s (a migration payload holds seeds).

use std::io::Cursor;

use zeroize::Zeroizing;

use crate::secret::SecretString;

/// Largest image file decoded (audit C2).
pub const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
/// Longest side, in pixels (audit C2).
pub const MAX_SIDE: u32 = 4096;
/// Most pixels in all (audit C2: 16 M pixels).
pub const MAX_PIXELS: u64 = 16_000_000;
/// The memory one decode may use: `png`'s own limit, and the budget a JPEG's frame header must fit
/// before anything is allocated.
const DECODE_MEMORY: usize = 96 * 1024 * 1024;
/// Most QR codes read from one image.
pub const MAX_CODES: usize = 16;

/// Why an image gave no payload. [`code`](Self::code) is what a client shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum QrError {
    /// Over [`MAX_IMAGE_BYTES`].
    #[error("the image file is too large")]
    TooLarge,
    /// Not PNG or JPEG (by the bytes).
    #[error("only PNG and JPEG images are read")]
    UnsupportedFormat,
    /// Zero, over [`MAX_SIDE`] a side or over [`MAX_PIXELS`] (from the header).
    #[error("the image dimensions are out of range")]
    Dimensions,
    /// The image decoder refused it (truncated, malformed, over its memory limit).
    #[error("the image doesn't decode")]
    Undecodable,
    /// No QR code could be read.
    #[error("no readable QR code in the image")]
    NotFound,
    /// QR codes were read, but none holds a one-time-code URI.
    #[error("the QR code is not a one-time-code QR")]
    NotOtp,
}

impl QrError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "qr_image_too_large",
            Self::UnsupportedFormat => "qr_unsupported_format",
            Self::Dimensions => "qr_image_dimensions",
            Self::Undecodable => "qr_image_undecodable",
            Self::NotFound => "qr_not_found",
            Self::NotOtp => "qr_not_otp",
        }
    }
}

/// Whether a QR payload is a one-time-code URI (`otpauth://` or `otpauth-migration://`, scheme
/// case-insensitive).
pub fn is_otp_payload(text: &str) -> bool {
    let t = text.trim_start();
    ["otpauth://", "otpauth-migration://"].iter().any(|p| {
        t.get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p))
    })
}

/// Decodes the one-time-code QR codes in a PNG or JPEG image (crypto §27): the payloads in the order
/// found, duplicates removed. Other QR codes in the image are skipped.
pub fn decode_otp_qr(image: &[u8]) -> Result<Vec<SecretString>, QrError> {
    let grey = decode_grey(image)?;
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(
        grey.width as usize,
        grey.height as usize,
        |x, y| grey.pixels[y * grey.width as usize + x],
    );
    drop(grey);
    let grids = prepared.detect_grids();
    let mut any = false;
    let mut out: Vec<SecretString> = Vec::new();
    for grid in grids.iter().take(MAX_CODES) {
        let Ok((_, text)) = grid.decode() else {
            continue;
        };
        let text = Zeroizing::new(text);
        any = true;
        if !is_otp_payload(&text) {
            continue;
        }
        let trimmed = text.trim();
        if !out.iter().any(|p| p.expose_secret() == trimmed) {
            out.push(SecretString::from_str_copy(trimmed));
        }
    }
    match (out.is_empty(), any) {
        (false, _) => Ok(out),
        (true, true) => Err(QrError::NotOtp),
        (true, false) => Err(QrError::NotFound),
    }
}

/// An 8-bit grey image (0 = black), wiped on drop.
struct Grey {
    width: u32,
    height: u32,
    pixels: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Png,
    Jpeg,
}

fn sniff(bytes: &[u8]) -> Option<Format> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(Format::Png)
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some(Format::Jpeg)
    } else {
        None
    }
}

fn check_dims(w: u64, h: u64) -> Result<(u32, u32), QrError> {
    if w == 0 || h == 0 || w > u64::from(MAX_SIDE) || h > u64::from(MAX_SIDE) || w * h > MAX_PIXELS
    {
        return Err(QrError::Dimensions);
    }
    Ok((w as u32, h as u32))
}

fn decode_grey(bytes: &[u8]) -> Result<Grey, QrError> {
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(QrError::TooLarge);
    }
    match sniff(bytes).ok_or(QrError::UnsupportedFormat)? {
        Format::Png => decode_png(bytes),
        Format::Jpeg => decode_jpeg(bytes),
    }
}

fn decode_png(bytes: &[u8]) -> Result<Grey, QrError> {
    use png::{BitDepth, ColorType, Decoder, Limits, Transformations};
    let mut dec = Decoder::new_with_limits(
        Cursor::new(bytes),
        Limits {
            bytes: DECODE_MEMORY,
        },
    );
    dec.set_ignore_text_chunk(true);
    dec.set_ignore_iccp_chunk(true);
    dec.set_transformations(Transformations::EXPAND | Transformations::STRIP_16);
    let (w, h) = {
        let info = dec.read_header_info().map_err(|_| QrError::Undecodable)?;
        check_dims(u64::from(info.width), u64::from(info.height))?
    };
    let mut reader = dec.read_info().map_err(|_| QrError::Undecodable)?;
    let px = (w as usize) * (h as usize);
    let size = reader
        .output_buffer_size()
        .filter(|n| *n <= px * 4)
        .ok_or(QrError::Undecodable)?;
    let mut buf = Zeroizing::new(vec![0u8; size]);
    let out = reader
        .next_frame(&mut buf)
        .map_err(|_| QrError::Undecodable)?;
    if out.width != w || out.height != h {
        return Err(QrError::Undecodable);
    }
    let (channels, alpha) = match reader.output_color_type() {
        (ColorType::Grayscale, BitDepth::Eight) => (1, false),
        (ColorType::GrayscaleAlpha, BitDepth::Eight) => (2, true),
        (ColorType::Rgb, BitDepth::Eight) => (3, false),
        (ColorType::Rgba, BitDepth::Eight) => (4, true),
        _ => return Err(QrError::Undecodable),
    };
    if out.line_size != (w as usize) * channels {
        return Err(QrError::Undecodable);
    }
    let mut pixels = Zeroizing::new(Vec::with_capacity(px));
    for p in buf[..px * channels].chunks_exact(channels) {
        let (luma, a) = match channels {
            1 | 2 => (u32::from(p[0]), p.get(1).copied()),
            _ => (
                luma(p[0], p[1], p[2]),
                alpha.then(|| p.get(3).copied()).flatten(),
            ),
        };
        // Transparent pixels over white, as an image viewer shows them.
        let v = match a {
            Some(a) => (luma * u32::from(a) + 255 * (255 - u32::from(a))) / 255,
            None => luma,
        };
        pixels.push(v as u8);
    }
    Ok(Grey {
        width: w,
        height: h,
        pixels,
    })
}

/// ITU-R BT.601 luma.
fn luma(r: u8, g: u8, b: u8) -> u32 {
    (299 * u32::from(r) + 587 * u32::from(g) + 114 * u32::from(b)) / 1000
}

fn decode_jpeg(bytes: &[u8]) -> Result<Grey, QrError> {
    use zune_jpeg::JpegDecoder;
    use zune_jpeg::zune_core::bytestream::ZCursor;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    // zune-jpeg has no allocation limit of its own: the frame header first, and the decode's memory
    // from it, before it allocates anything.
    let sof = jpeg_frame(bytes).ok_or(QrError::Undecodable)?;
    check_dims(u64::from(sof.width), u64::from(sof.height))?;
    if sof.budget() > DECODE_MEMORY as u64 {
        return Err(QrError::Dimensions);
    }
    let opts = DecoderOptions::new_safe()
        .set_max_width(MAX_SIDE as usize)
        .set_max_height(MAX_SIDE as usize)
        .set_strict_mode(false)
        .jpeg_set_out_colorspace(ColorSpace::Luma);
    let mut dec = JpegDecoder::new_with_options(ZCursor::new(bytes), opts);
    dec.decode_headers().map_err(|_| QrError::Undecodable)?;
    let info = dec.info().ok_or(QrError::Undecodable)?;
    let (w, h) = check_dims(u64::from(info.width), u64::from(info.height))?;
    let size = dec
        .output_buffer_size()
        .filter(|n| *n as u64 == u64::from(w) * u64::from(h))
        .ok_or(QrError::Undecodable)?;
    let mut pixels = Zeroizing::new(vec![0u8; size]);
    dec.decode_into(&mut pixels)
        .map_err(|_| QrError::Undecodable)?;
    Ok(Grey {
        width: w,
        height: h,
        pixels,
    })
}

/// A JPEG frame header (`SOFn`).
struct JpegFrame {
    width: u16,
    height: u16,
    progressive: bool,
    sampling: Vec<(u8, u8)>,
}

impl JpegFrame {
    /// Bytes the decode needs at most, by the frame: the output, one plane per component (padded to
    /// whole MCUs) and the up-sampled plane, and for a progressive image every coefficient.
    fn budget(&self) -> u64 {
        let (w, h) = (u64::from(self.width), u64::from(self.height));
        let hmax = u64::from(self.sampling.iter().map(|s| s.0).max().unwrap_or(1).max(1));
        let vmax = u64::from(self.sampling.iter().map(|s| s.1).max().unwrap_or(1).max(1));
        let mcu_w = w.div_ceil(8 * hmax) * 8 * hmax;
        let mcu_h = h.div_ceil(8 * vmax) * 8 * vmax;
        let mut total = w * h * 4;
        for &(hs, vs) in &self.sampling {
            let cw = mcu_w * u64::from(hs.max(1)) / hmax;
            let ch = mcu_h * u64::from(vs.max(1)) / vmax;
            total += cw * ch + mcu_w * mcu_h;
            if self.progressive {
                total += (cw / 8) * (ch / 8) * 64 * 2;
            }
        }
        total
    }
}

/// The first frame header of a JPEG, by walking its markers (`None`: malformed, or a scan before
/// any frame).
fn jpeg_frame(b: &[u8]) -> Option<JpegFrame> {
    if !b.starts_with(&[0xff, 0xd8]) {
        return None;
    }
    let mut i = 2;
    loop {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_filter() {
        assert!(is_otp_payload("otpauth://totp/x?secret=A"));
        assert!(is_otp_payload("OTPAUTH-MIGRATION://offline?data=x"));
        assert!(!is_otp_payload("https://example.com/"));
        assert!(!is_otp_payload("otpauth:/x"));
    }

    #[test]
    fn refuses_other_formats_and_sizes() {
        assert_eq!(
            decode_otp_qr(b"GIF89a....").unwrap_err(),
            QrError::UnsupportedFormat
        );
        let big = vec![0u8; MAX_IMAGE_BYTES + 1];
        assert_eq!(decode_otp_qr(&big).unwrap_err(), QrError::TooLarge);
        assert_eq!(check_dims(4097, 1), Err(QrError::Dimensions));
        assert_eq!(check_dims(4096, 4096), Err(QrError::Dimensions));
        assert_eq!(check_dims(4000, 4000), Ok((4000, 4000)));
        assert_eq!(check_dims(0, 10), Err(QrError::Dimensions));
    }

    #[test]
    fn jpeg_header_walk() {
        assert!(jpeg_frame(&[0xff, 0xd8, 0xff, 0xd9]).is_none());
        assert!(jpeg_frame(b"nope").is_none());
    }
}
