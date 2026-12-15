//! Image previews: every format decodes; malformed, truncated and oversized images are refused
//! cleanly (an error, never a panic); the dimension caps hold before anything is allocated.

use super::*;

const LIMIT: u64 = 25 * 1024 * 1024;
const TINY_JPG: &[u8] = include_bytes!("../../../tests/data/paste-preview/tiny.jpg");
const BIG_JPG: &[u8] = include_bytes!("../../../tests/data/paste-preview/big.jpg");
const LOSSY_WEBP: &[u8] = include_bytes!("../../../tests/data/paste-preview/lossy.webp");
const ANIM_WEBP: &[u8] = include_bytes!("../../../tests/data/paste-preview/anim.webp");

fn pattern(w: u32, h: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            v.extend_from_slice(&[(x * 7) as u8, (y * 5) as u8, 128, 255]);
        }
    }
    v
}

fn png(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut e = png::Encoder::new(&mut out, w, h);
        e.set_color(png::ColorType::Rgba);
        e.set_depth(png::BitDepth::Eight);
        let mut wr = e.write_header().unwrap();
        wr.write_image_data(&pattern(w, h)).unwrap();
    }
    out
}

/// A two-frame GIF: red first, blue second, on a 4-colour global palette.
fn gif2(w: u16, h: u16) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let palette = [255, 0, 0, 0, 0, 255, 0, 255, 0, 0, 0, 0];
        let mut e = gif::Encoder::new(&mut out, w, h, &palette).unwrap();
        let n = usize::from(w) * usize::from(h);
        e.write_frame(&gif::Frame::from_indexed_pixels(w, h, vec![0u8; n], None))
            .unwrap();
        e.write_frame(&gif::Frame::from_indexed_pixels(w, h, vec![1u8; n], None))
            .unwrap();
    }
    out
}

fn webp_lossless(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    image_webp::WebPEncoder::new(&mut out)
        .encode(&pattern(w, h), w, h, image_webp::ColorType::Rgba8)
        .unwrap();
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// A PNG that is only a signature and an `IHDR` for `w × h` (no pixel data at all).
fn png_header_only(w: u32, h: u32) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = b"IHDR".to_vec();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    v.extend_from_slice(&13u32.to_be_bytes());
    v.extend_from_slice(&ihdr);
    v.extend_from_slice(&crc32(&ihdr).to_be_bytes());
    v
}

/// `TINY_JPG` with its frame header (SOF0/SOF2) claiming `w × h`.
fn jpeg_claiming(w: u16, h: u16) -> Vec<u8> {
    let mut v = TINY_JPG.to_vec();
    let at = v
        .windows(2)
        .position(|m| m == [0xff, 0xc0] || m == [0xff, 0xc2])
        .expect("a frame header");
    // FF C0, length (2), precision (1), height (2), width (2).
    v[at + 5..at + 7].copy_from_slice(&h.to_be_bytes());
    v[at + 7..at + 9].copy_from_slice(&w.to_be_bytes());
    v
}

/// A WebP whose extended header (`VP8X`) claims a `w × h` canvas, followed by nothing.
fn webp_claiming(w: u32, h: u32) -> Vec<u8> {
    let mut chunk = b"VP8X".to_vec();
    chunk.extend_from_slice(&10u32.to_le_bytes());
    chunk.extend_from_slice(&[0, 0, 0, 0]);
    chunk.extend_from_slice(&(w - 1).to_le_bytes()[..3]);
    chunk.extend_from_slice(&(h - 1).to_le_bytes()[..3]);
    let mut v = b"RIFF".to_vec();
    v.extend_from_slice(&((4 + chunk.len()) as u32).to_le_bytes());
    v.extend_from_slice(b"WEBP");
    v.extend_from_slice(&chunk);
    v
}

fn gif_claiming(w: u16, h: u16) -> Vec<u8> {
    let mut v = gif2(4, 4);
    v[6..8].copy_from_slice(&w.to_le_bytes());
    v[8..10].copy_from_slice(&h.to_le_bytes());
    v
}

/// [`gif2`] whose first frame's descriptor claims `w × h` (the logical screen as well).
fn gif_frame_claiming(w: u16, h: u16) -> Vec<u8> {
    let mut v = gif_claiming(w, h);
    let at = v
        .iter()
        .position(|&b| b == 0x2c)
        .expect("an image descriptor");
    // 2C, left (2), top (2), width (2), height (2).
    v[at + 5..at + 7].copy_from_slice(&w.to_le_bytes());
    v[at + 7..at + 9].copy_from_slice(&h.to_le_bytes());
    v
}

/// A JPEG that is only its frame header: `sof` (C0 baseline, C2 progressive), `w × h`, and one
/// component per sampling factor.
fn jpeg_header(sof: u8, w: u16, h: u16, sampling: &[u8]) -> Vec<u8> {
    let mut v = vec![0xff, 0xd8, 0xff, sof];
    let len = 8 + 3 * sampling.len() as u16;
    v.extend_from_slice(&len.to_be_bytes());
    v.push(8);
    v.extend_from_slice(&h.to_be_bytes());
    v.extend_from_slice(&w.to_be_bytes());
    v.push(sampling.len() as u8);
    for (i, f) in sampling.iter().enumerate() {
        v.extend_from_slice(&[i as u8 + 1, *f, 0]);
    }
    v
}

/// Review M4: a JPEG's decode is budgeted from its frame header before zune-jpeg allocates: a
/// progressive CMYK image within the pixel cap still needs more than [`DECODE_MEMORY`].
#[test]
fn jpeg_memory_is_budgeted_from_the_header() {
    let f = jpeg_frame(TINY_JPG).unwrap();
    assert_eq!((f.width, f.height), (40, 30));
    let cmyk = jpeg_header(0xc2, 4000, 4000, &[0x11; 4]);
    let f = jpeg_frame(&cmyk).unwrap();
    assert!(f.progressive);
    assert_eq!(f.sampling.len(), 4);
    assert!(f.budget() > DECODE_MEMORY as u64);
    assert_eq!(preview(&cmyk, LIMIT).unwrap_err(), PreviewError::Memory);
    // The same frame baseline and RGB fits (it then fails as truncated: no scan follows).
    let rgb = jpeg_header(0xc0, 4000, 4000, &[0x22, 0x11, 0x11]);
    assert!(jpeg_frame(&rgb).unwrap().budget() <= DECODE_MEMORY as u64);
    assert_ne!(preview(&rgb, LIMIT).unwrap_err(), PreviewError::Memory);
    // Over the pixel cap: refused by the dimensions first.
    let huge = jpeg_header(0xc2, 8000, 8000, &[0x11; 3]);
    assert_eq!(preview(&huge, LIMIT).unwrap_err(), PreviewError::Dimensions);
    // Malformed marker walks.
    assert_eq!(jpeg_frame(&[0xff, 0xd8, 0x00]), None);
    assert_eq!(
        jpeg_frame(&[0xff, 0xd8, 0xff, 0xda, 0, 2]),
        None,
        "a scan before the frame"
    );
    assert_eq!(
        jpeg_frame(&[0xff, 0xd8, 0xff, 0xe0, 0, 1]),
        None,
        "length below 2"
    );
}

fn px(p: &Preview, x: u32, y: u32) -> [u8; 4] {
    let i = ((y * p.width + x) * 4) as usize;
    p.rgba[i..i + 4].try_into().unwrap()
}

#[test]
fn sniffing_is_by_the_bytes() {
    assert_eq!(sniff(&png(2, 2)), Some(Format::Png));
    assert_eq!(sniff(TINY_JPG), Some(Format::Jpeg));
    assert_eq!(sniff(&gif2(2, 2)), Some(Format::Gif));
    assert_eq!(sniff(LOSSY_WEBP), Some(Format::Webp));
    for not in [
        &b"<svg xmlns='http://www.w3.org/2000/svg'/>"[..],
        b"BM\x00\x00",
        b"",
        b"RIFF\x00\x00\x00\x00WAVE",
    ] {
        assert_eq!(sniff(not), None);
        assert_eq!(preview(not, LIMIT).unwrap_err(), PreviewError::NotAnImage);
    }
}

#[test]
fn png_decodes_and_large_ones_are_scaled_to_fit() {
    let p = preview(&png(40, 30), LIMIT).unwrap();
    assert_eq!((p.width, p.height), (40, 30));
    assert_eq!(px(&p, 3, 2), [21, 10, 128, 255]);
    let p = preview(&png(1024, 256), LIMIT).unwrap();
    assert_eq!((p.width, p.height), (256, 64));
    assert_eq!(p.rgba.len(), 256 * 64 * 4);
    let p = preview(&png(100, 2000), LIMIT).unwrap();
    assert_eq!((p.width, p.height), (13, 256));
}

#[test]
fn jpeg_decodes() {
    let p = preview(TINY_JPG, LIMIT).unwrap();
    assert_eq!((p.width, p.height), (40, 30));
    assert!(p.rgba.as_chunks::<4>().0.iter().all(|c| c[3] == 255));
    let p = preview(BIG_JPG, LIMIT).unwrap();
    assert_eq!((p.width, p.height), (256, 192));
}

#[test]
fn gif_shows_its_first_frame_only() {
    let p = preview(&gif2(20, 10), LIMIT).unwrap();
    assert_eq!((p.width, p.height), (20, 10));
    assert!(
        p.rgba
            .as_chunks::<4>()
            .0
            .iter()
            .all(|c| *c == [255, 0, 0, 255]),
        "red: the first frame, not the second"
    );
}

#[test]
fn webp_decodes_lossless_lossy_and_animated() {
    let p = preview(&webp_lossless(40, 30), LIMIT).unwrap();
    assert_eq!((p.width, p.height), (40, 30));
    assert_eq!(px(&p, 3, 2), [21, 10, 128, 255]);
    let p = preview(LOSSY_WEBP, LIMIT).unwrap();
    assert_eq!((p.width, p.height), (40, 30));
    let p = preview(ANIM_WEBP, LIMIT).unwrap();
    assert_eq!((p.width, p.height), (40, 30));
}

#[test]
fn malformed_and_truncated_images_are_refused_per_format() {
    let valid: Vec<(&str, Vec<u8>)> = vec![
        ("png", png(40, 30)),
        ("jpeg", TINY_JPG.to_vec()),
        ("gif", gif2(20, 10)),
        ("webp lossless", webp_lossless(40, 30)),
        ("webp lossy", LOSSY_WEBP.to_vec()),
        ("webp anim", ANIM_WEBP.to_vec()),
    ];
    for (name, bytes) in &valid {
        // Truncated at several points: an error, never a panic.
        for cut in [bytes.len() / 4, bytes.len() / 2, bytes.len() - 3] {
            let r = std::panic::catch_unwind(|| preview(&bytes[..cut], LIMIT).map(|_| ()));
            assert!(r.is_ok(), "{name} cut at {cut}: panicked");
            // Lossy decoders may fill a cut-off tail (JPEG with grey, as browsers do; VP8 with its
            // last partition's padding), and only the first frame of an animation is read (a later
            // frame cut off doesn't matter); every other cut must be refused.
            let lenient = match *name {
                "jpeg" => true,
                "webp lossy" => cut > bytes.len() / 2,
                "gif" | "webp anim" => cut > bytes.len() / 4,
                _ => false,
            };
            if !lenient {
                assert!(r.unwrap().is_err(), "{name} cut at {cut}");
            }
        }
        // Garbage after the magic: refused.
        let magic = match sniff(bytes).unwrap() {
            Format::Png => 8,
            Format::Jpeg => 3,
            Format::Gif => 6,
            Format::Webp => 12,
        };
        let mut junk = bytes[..magic].to_vec();
        junk.extend((0..400u32).map(|i| (i * 37 % 251) as u8));
        let r = std::panic::catch_unwind(|| preview(&junk, LIMIT).map(|_| ()));
        assert!(matches!(r, Ok(Err(_))), "{name} with junk");
        // Bytes flipped in the middle: an error or a (wrong) picture, never a panic.
        let mut flipped = bytes.clone();
        let mid = flipped.len() / 2;
        let end = (mid + 8).min(flipped.len());
        for b in &mut flipped[mid..end] {
            *b ^= 0x5a;
        }
        let r = std::panic::catch_unwind(|| preview(&flipped, LIMIT).map(|_| ()));
        assert!(r.is_ok(), "{name} flipped: panicked");
    }
}

/// A header claiming a huge image is refused from the header alone: the files below hold no pixel
/// data, so anything that got past the check would fail differently (and a decoder that allocated
/// first would need gigabytes).
#[test]
fn oversized_dimensions_are_refused_before_decoding() {
    assert_eq!(
        preview(&png_header_only(100_000, 100_000), LIMIT).unwrap_err(),
        PreviewError::Dimensions
    );
    assert_eq!(
        preview(&png_header_only(8193, 10), LIMIT).unwrap_err(),
        PreviewError::Dimensions
    );
    // 8192 × 2000 = 16.4 Mpx: within the side limit, over the preview's 16 Mpx.
    assert_eq!(
        preview(&png_header_only(8192, 2000), LIMIT).unwrap_err(),
        PreviewError::Dimensions
    );
    assert_eq!(
        preview(&png_header_only(0, 10), LIMIT).unwrap_err(),
        PreviewError::Undecodable,
        "png refuses a zero side itself"
    );
    assert_eq!(
        preview(&jpeg_claiming(60_000, 60_000), LIMIT).unwrap_err(),
        PreviewError::Dimensions
    );
    // A GIF's logical screen is never allocated: a huge one around a small first frame is a
    // small preview; a first frame that is itself huge is refused.
    let p = preview(&gif_claiming(60_000, 60_000), LIMIT).unwrap();
    assert_eq!((p.width, p.height), (4, 4));
    assert_eq!(
        preview(&gif_frame_claiming(60_000, 60_000), LIMIT).unwrap_err(),
        PreviewError::Dimensions
    );
    let r = preview(&webp_claiming(100_000, 100_000), LIMIT).unwrap_err();
    assert!(
        matches!(r, PreviewError::Dimensions | PreviewError::Undecodable),
        "{r:?}"
    );
    assert!(check_dims(100_000, 100_000).is_err());
    assert!(check_dims(4000, 4000).is_ok());
    assert!(check_dims(4001, 4000).is_err());
}

#[test]
fn input_over_the_file_limit_is_refused() {
    let p = png(4, 4);
    assert_eq!(
        preview(&p, p.len() as u64 - 1).unwrap_err(),
        PreviewError::TooLarge
    );
    assert!(preview(&p, p.len() as u64).is_ok());
}

#[test]
fn box_filter_averages_without_colour_bleed() {
    // 2 × 2 → 1 × 1: two opaque white pixels and two fully transparent red ones.
    let src = [
        255, 255, 255, 255, 255, 0, 0, 0, //
        255, 0, 0, 0, 255, 255, 255, 255,
    ];
    let out = box_downscale(&src, 2, 2, 1, 1);
    assert_eq!(&out[..], &[255, 255, 255, 128]);
    // 3 × 1 → 2 × 1 covers every source pixel.
    let src = [0, 0, 0, 255, 90, 90, 90, 255, 200, 200, 200, 255];
    let out = box_downscale(&src, 3, 1, 2, 1);
    assert_eq!(out.len(), 8);
    assert_eq!(fit(512, 512, 512), (512, 512));
    assert_eq!(fit(4000, 1, 512), (512, 1));
    assert_eq!(fit(10, 20, 512), (10, 20));
}
