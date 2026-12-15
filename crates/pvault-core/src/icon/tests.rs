use super::*;
use crate::model::{
    CommonOverview, Extra, ItemIcon, LoginOverview, Overview, OverviewBody, StoredIcon, UrlEntry,
    WebEntry, WebMode,
};

/// A PNG made with the `png` encoder: `w`×`h`, colour type, bit depth, raw sample bytes.
fn encode(
    w: u32,
    h: u32,
    color: png::ColorType,
    depth: png::BitDepth,
    data: &[u8],
    palette: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(color);
    enc.set_depth(depth);
    if let Some((plte, trns)) = palette {
        enc.set_palette(plte.to_vec());
        if !trns.is_empty() {
            enc.set_trns(trns.to_vec());
        }
    }
    let mut wr = enc.write_header().unwrap();
    wr.write_image_data(data).unwrap();
    wr.finish().unwrap();
    out
}

/// A `w`×`h` RGBA test pattern: quadrants of four colours, opaque.
fn rgba_pattern(w: u32, h: u32) -> Vec<u8> {
    let mut v = Vec::new();
    for y in 0..h {
        for x in 0..w {
            let q = u8::from(x >= w / 2) + 2 * u8::from(y >= h / 2);
            v.extend_from_slice(match q {
                0 => &[255, 0, 0, 255],
                1 => &[0, 255, 0, 255],
                2 => &[0, 0, 255, 255],
                _ => &[255, 255, 255, 255],
            });
        }
    }
    v
}

fn rgba_png(w: u32, h: u32) -> Vec<u8> {
    encode(
        w,
        h,
        png::ColorType::Rgba,
        png::BitDepth::Eight,
        &rgba_pattern(w, h),
        None,
    )
}

fn pixel(p: &IconPixels, x: u32, y: u32) -> [u8; 4] {
    assert!(x < p.width() && y < p.height());
    p.pixel(x, y)
}

/// The chunk types of a PNG, in order.
fn chunk_types(png: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 8;
    while i + 8 <= png.len() {
        let len = u32::from_be_bytes(png[i..i + 4].try_into().unwrap()) as usize;
        out.push(String::from_utf8_lossy(&png[i + 4..i + 8]).into_owned());
        i += 12 + len;
    }
    out
}

/// Normalises, checks the stored format and idempotence, and returns the pixels.
fn stored(input: &[u8]) -> (Vec<u8>, IconPixels) {
    let out = normalize_png(input).unwrap();
    assert!(out.len() <= MAX_STORED_BYTES);
    assert!(stored_header_ok(&out));
    let ct = chunk_types(&out);
    assert_eq!(ct.first().map(String::as_str), Some("IHDR"));
    assert_eq!(ct.last().map(String::as_str), Some("IEND"));
    assert!(
        ct.iter()
            .all(|c| matches!(c.as_str(), "IHDR" | "IDAT" | "IEND")),
        "{ct:?}"
    );
    let px = decode_stored(&out).unwrap();
    assert_eq!(px.rgba().len(), RGBA_LEN);
    assert_eq!(normalize_png(&out).unwrap(), out, "idempotent");
    (out, px)
}

#[test]
fn rgba_64_is_kept_pixel_for_pixel() {
    let src = rgba_pattern(64, 64);
    let (_, px) = stored(&rgba_png(64, 64));
    assert_eq!((px.width(), px.height()), (ICON_SIZE, ICON_SIZE));
    assert_eq!(px.rgba(), &src[..]);
}

#[test]
fn larger_inputs_are_box_downscaled() {
    for (w, h) in [(128, 128), (96, 96), (65, 65), (128, 127)] {
        let (_, px) = stored(&rgba_png(w, h));
        assert_eq!(pixel(&px, 0, 0), [255, 0, 0, 255], "{w}x{h}");
        assert_eq!(pixel(&px, 63, 0), [0, 255, 0, 255], "{w}x{h}");
        assert_eq!(pixel(&px, 0, 63), [0, 0, 255, 255], "{w}x{h}");
        assert_eq!(pixel(&px, 63, 63), [255, 255, 255, 255], "{w}x{h}");
    }
    // 65 → 64 averages across the quadrant border (column 32 of the source is green).
    let (_, px) = stored(&rgba_png(65, 65));
    let mid = pixel(&px, 31, 0);
    assert_eq!(mid[3], 255);
    assert!(mid[0] > 0 && mid[1] > 0, "{mid:?}");
}

#[test]
fn smaller_inputs_are_smoothly_upscaled() {
    for n in [16u32, 32, 10, 2] {
        let (_, px) = stored(&rgba_png(n, n));
        // The corners keep their quadrant's colour.
        assert_eq!(pixel(&px, 0, 0), [255, 0, 0, 255], "{n}");
        assert_eq!(pixel(&px, 63, 0), [0, 255, 0, 255], "{n}");
        assert_eq!(pixel(&px, 0, 63), [0, 0, 255, 255], "{n}");
        assert_eq!(pixel(&px, 63, 63), [255, 255, 255, 255], "{n}");
        // Across the red/green border, the row blends: intermediate values, not a hard step.
        let row: Vec<[u8; 4]> = (0..64).map(|x| pixel(&px, x, 0)).collect();
        assert!(
            row.iter()
                .any(|p| p[0] > 10 && p[0] < 245 && p[1] > 10 && p[1] < 245),
            "{n}: {row:?}"
        );
    }
    // A single pixel stays a solid square.
    let one = encode(
        1,
        1,
        png::ColorType::Rgba,
        png::BitDepth::Eight,
        &[10, 20, 30, 255],
        None,
    );
    let (_, px) = stored(&one);
    assert!(
        px.rgba()
            .as_chunks::<4>()
            .0
            .iter()
            .all(|p| *p == [10, 20, 30, 255])
    );
}

#[test]
fn non_square_inputs_keep_their_aspect() {
    // 128×64 → 64×32, centred: rows 0–15 and 48–63 transparent.
    let (_, px) = stored(&rgba_png(128, 64));
    assert_eq!(pixel(&px, 5, 0), [0, 0, 0, 0]);
    assert_eq!(pixel(&px, 5, 63), [0, 0, 0, 0]);
    assert_eq!(pixel(&px, 0, 16), [255, 0, 0, 255]);
    assert_eq!(pixel(&px, 63, 47), [255, 255, 255, 255]);
    // 1×128 → 1×64 in column 31.
    let (_, px) = stored(&rgba_png(1, 128));
    assert_eq!(pixel(&px, 31, 0)[3], 255);
    assert_eq!(pixel(&px, 30, 0), [0, 0, 0, 0]);
    assert_eq!(pixel(&px, 32, 0), [0, 0, 0, 0]);
}

#[test]
fn every_colour_type_and_depth_becomes_rgba8() {
    // Greyscale 8-bit.
    let g: Vec<u8> = (0..64 * 64).map(|i| (i % 256) as u8).collect();
    let (_, px) = stored(&encode(
        64,
        64,
        png::ColorType::Grayscale,
        png::BitDepth::Eight,
        &g,
        None,
    ));
    assert_eq!(pixel(&px, 2, 0), [2, 2, 2, 255]);
    // Greyscale 1-bit (all white).
    let (_, px) = stored(&encode(
        64,
        64,
        png::ColorType::Grayscale,
        png::BitDepth::One,
        &[0xff; 8 * 64],
        None,
    ));
    assert_eq!(pixel(&px, 63, 63), [255, 255, 255, 255]);
    // Greyscale + alpha.
    let ga: Vec<u8> = (0..16 * 16).flat_map(|_| [200, 128]).collect();
    let (_, px) = stored(&encode(
        16,
        16,
        png::ColorType::GrayscaleAlpha,
        png::BitDepth::Eight,
        &ga,
        None,
    ));
    assert_eq!(pixel(&px, 0, 0), [200, 200, 200, 128]);
    // RGB 8-bit.
    let rgb: Vec<u8> = (0..20 * 20).flat_map(|_| [10, 20, 30]).collect();
    let (_, px) = stored(&encode(
        20,
        20,
        png::ColorType::Rgb,
        png::BitDepth::Eight,
        &rgb,
        None,
    ));
    assert_eq!(pixel(&px, 7, 7), [10, 20, 30, 255]);
    // 16-bit RGBA: the high byte is kept.
    let rgba16: Vec<u8> = (0..16 * 16)
        .flat_map(|_| [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xff, 0xff])
        .collect();
    let (_, px) = stored(&encode(
        16,
        16,
        png::ColorType::Rgba,
        png::BitDepth::Sixteen,
        &rgba16,
        None,
    ));
    assert_eq!(pixel(&px, 3, 3), [0x12, 0x56, 0x9a, 0xff]);
    // The largest input (128×128 16-bit RGBA) fits the decoder's memory limit.
    let big16: Vec<u8> = (0..128 * 128)
        .flat_map(|_| [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xff, 0xff])
        .collect();
    let (_, px) = stored(&encode(
        128,
        128,
        png::ColorType::Rgba,
        png::BitDepth::Sixteen,
        &big16,
        None,
    ));
    assert_eq!(pixel(&px, 31, 31), [0x12, 0x56, 0x9a, 0xff]);
    // Palette with tRNS: index 0 transparent, index 1 opaque red.
    let idx: Vec<u8> = (0..64 * 64).map(|i| u8::from(i % 2 == 0)).collect();
    let (_, px) = stored(&encode(
        64,
        64,
        png::ColorType::Indexed,
        png::BitDepth::Eight,
        &idx,
        Some((&[0, 0, 0, 255, 0, 0], &[0])),
    ));
    assert_eq!(pixel(&px, 0, 0), [255, 0, 0, 255]);
    assert_eq!(pixel(&px, 1, 0), [0, 0, 0, 0]);
    // Palette without tRNS, 4-bit.
    let (_, px) = stored(&encode(
        16,
        16,
        png::ColorType::Indexed,
        png::BitDepth::Four,
        &[0x11; 8 * 16],
        Some((&[0, 0, 0, 0, 0, 255], &[])),
    ));
    assert_eq!(pixel(&px, 9, 9), [0, 0, 255, 255]);
}

#[test]
fn transparent_pixels_lose_their_colour() {
    let mut src = rgba_pattern(64, 64);
    src[0..4].copy_from_slice(&[9, 9, 9, 0]);
    let (_, px) = stored(&encode(
        64,
        64,
        png::ColorType::Rgba,
        png::BitDepth::Eight,
        &src,
        None,
    ));
    assert_eq!(pixel(&px, 0, 0), [0, 0, 0, 0]);
}

#[test]
fn fully_transparent_is_refused() {
    let src = vec![0u8; 16 * 16 * 4];
    let png = encode(
        16,
        16,
        png::ColorType::Rgba,
        png::BitDepth::Eight,
        &src,
        None,
    );
    assert_eq!(normalize_png(&png), Err(IconError::Transparent));
    let src: Vec<u8> = (0..16 * 16).flat_map(|_| [255, 255, 255, 0]).collect();
    let png = encode(
        16,
        16,
        png::ColorType::Rgba,
        png::BitDepth::Eight,
        &src,
        None,
    );
    assert_eq!(normalize_png(&png), Err(IconError::Transparent));
}

#[test]
fn wrong_magic_and_size_limits() {
    assert_eq!(normalize_png(b""), Err(IconError::NotPng));
    assert_eq!(normalize_png(b"GIF89a....."), Err(IconError::NotPng));
    assert_eq!(normalize_png(b"<svg/>"), Err(IconError::NotPng));
    let mut big = rgba_png(16, 16);
    big.resize(MAX_INPUT_BYTES + 1, 0);
    assert_eq!(normalize_png(&big), Err(IconError::TooLarge));
    assert_eq!(
        normalize_png(&rgba_png(129, 16)),
        Err(IconError::Dimensions)
    );
    assert_eq!(
        normalize_png(&rgba_png(16, 129)),
        Err(IconError::Dimensions)
    );
    assert!(normalize_png(&rgba_png(128, 128)).is_ok());
    // Any 64×64 `_favicon` answer fits the input cap, even one that doesn't compress at all.
    assert!(noise_png(64, 64).len() <= MAX_INPUT_BYTES);
}

/// CRC-32 (ISO-HDLC) of `kind ‖ data`, as PNG computes it.
fn crc32(kind: &[u8], data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for b in kind.iter().chain(data) {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A PNG chunk with its CRC.
fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&(data.len() as u32).to_be_bytes());
    c.extend_from_slice(kind);
    c.extend_from_slice(data);
    c.extend_from_slice(&crc32(kind, data).to_be_bytes());
    c
}

fn ihdr(w: u32, h: u32, depth: u8, color: u8) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&w.to_be_bytes());
    d.extend_from_slice(&h.to_be_bytes());
    d.extend_from_slice(&[depth, color, 0, 0, 0]);
    chunk(b"IHDR", &d)
}

#[test]
fn huge_declared_dimensions_are_refused_before_decoding() {
    let mut png = PNG_MAGIC.to_vec();
    png.extend(ihdr(100_000, 100_000, 8, 6));
    png.extend(chunk(b"IDAT", &[0x78, 0x01, 0x03, 0x00, 0, 0, 0, 1]));
    png.extend(chunk(b"IEND", &[]));
    assert_eq!(normalize_png(&png), Err(IconError::Dimensions));
    let mut png = PNG_MAGIC.to_vec();
    png.extend(ihdr(0, 16, 8, 6));
    png.extend(chunk(b"IEND", &[]));
    assert!(normalize_png(&png).is_err());
}

#[test]
fn apng_is_refused() {
    let base = rgba_png(16, 16);
    // acTL right after IHDR (8 + 25 bytes).
    let mut apng = base[..33].to_vec();
    apng.extend(chunk(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]));
    apng.extend_from_slice(&base[33..]);
    assert_eq!(normalize_png(&apng), Err(IconError::Animated));
    // An fdAT before IEND.
    let mut apng = base[..base.len() - 12].to_vec();
    apng.extend(chunk(b"fdAT", &[0, 0, 0, 1]));
    apng.extend_from_slice(&base[base.len() - 12..]);
    assert_eq!(normalize_png(&apng), Err(IconError::Animated));
}

#[test]
fn truncated_and_corrupted_inputs_never_panic() {
    let good = rgba_png(20, 20);
    for n in 0..good.len() {
        assert!(normalize_png(&good[..n]).is_err(), "truncated at {n}");
        let _ = decode_stored(&good[..n]);
    }
    for i in 0..good.len() {
        for v in [0x00, 0xff, good[i] ^ 0x01, good[i] ^ 0x80] {
            let mut bad = good.clone();
            bad[i] = v;
            let _ = normalize_png(&bad);
            let _ = decode_stored(&bad);
            let _ = stored_header_ok(&bad);
        }
    }
}

/// A zlib stream inflating to about `filler` zero bytes, in fixed-Huffman deflate: a literal 0, then
/// (length 258, distance 1) pairs. Small on disk, large inflated.
fn zero_bomb(filler: usize) -> Vec<u8> {
    struct Bits {
        out: Vec<u8>,
        acc: u32,
        n: u32,
    }
    impl Bits {
        // Header and extra bits go LSB first.
        fn put(&mut self, v: u32, n: u32) {
            for i in 0..n {
                self.acc |= ((v >> i) & 1) << self.n;
                self.n += 1;
                if self.n == 8 {
                    self.out.push(self.acc as u8);
                    self.acc = 0;
                    self.n = 0;
                }
            }
        }
        // Huffman codes go MSB first.
        fn code(&mut self, v: u32, n: u32) {
            for i in (0..n).rev() {
                self.put((v >> i) & 1, 1);
            }
        }
    }
    let mut b = Bits {
        out: vec![0x78, 0x01],
        acc: 0,
        n: 0,
    };
    b.put(1, 1); // BFINAL
    b.put(1, 2); // fixed Huffman
    b.code(0x30, 8); // literal 0
    let pairs = (filler - 1) / 258;
    for _ in 0..pairs {
        b.code(0xc5, 8); // length 258 (code 285)
        b.code(0, 5); // distance 1
    }
    b.code(0, 7); // end of block
    if b.n > 0 {
        b.out.push(b.acc as u8);
    }
    let total = 1 + pairs * 258;
    let adler_b = (total % 65521) as u32;
    b.out
        .extend_from_slice(&((adler_b << 16) | 1).to_be_bytes());
    b.out
}

#[test]
fn decompression_bomb_is_bounded() {
    // 128×128 greyscale needs 128·129 bytes; the IDAT inflates to about 2.5 MB of zeros.
    let z = zero_bomb(2_500_000);
    assert!(z.len() < MAX_INPUT_BYTES - 100, "{}", z.len());
    let mut png = PNG_MAGIC.to_vec();
    png.extend(ihdr(128, 128, 8, 0));
    png.extend(chunk(b"IDAT", &z));
    png.extend(chunk(b"IEND", &[]));
    let started = std::time::Instant::now();
    // Either refused, or the image's 128·129 bytes decoded and the rest ignored: never more.
    match normalize_png(&png) {
        Ok(out) => assert_eq!(pixel(&decode_stored(&out).unwrap(), 3, 3), [0, 0, 0, 255]),
        Err(e) => assert_eq!(e, IconError::Undecodable),
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    // A zTXt bomb is never inflated (text chunks are skipped).
    let base = rgba_png(16, 16);
    let mut ztxt = b"Comment\0\0".to_vec();
    ztxt.extend(zero_bomb(2_000_000));
    let mut png = base[..33].to_vec();
    png.extend(chunk(b"zTXt", &ztxt));
    png.extend_from_slice(&base[33..]);
    assert!(normalize_png(&png).is_ok());
}

/// `w`×`h` of pseudo-random RGBA (never fully transparent), as a PNG.
fn noise_png(w: u32, h: u32) -> Vec<u8> {
    encode(
        w,
        h,
        png::ColorType::Rgba,
        png::BitDepth::Eight,
        &noise(w * h * 4),
        None,
    )
}

fn noise(n: u32) -> Vec<u8> {
    let mut s = 0x1234_5678u32;
    (0..n)
        .map(|i| {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            if i % 4 == 3 { (s as u8) | 1 } else { s as u8 }
        })
        .collect()
}

#[test]
fn noisy_icons_over_the_stored_limit_are_refused() {
    // 64×64 of pseudo-random pixels doesn't compress below 12 KiB.
    assert_eq!(
        normalize_png(&noise_png(64, 64)),
        Err(IconError::StoredTooLarge)
    );
}

#[test]
fn decode_stored_is_strict() {
    // Fine PNGs that aren't the stored format: refused.
    assert_eq!(decode_stored(&rgba_png(16, 16)), Err(IconError::BadStored));
    assert_eq!(decode_stored(&rgba_png(48, 48)), Err(IconError::BadStored));
    assert_eq!(
        decode_stored(&rgba_png(128, 128)),
        Err(IconError::BadStored)
    );
    assert_eq!(decode_stored(&rgba_png(64, 32)), Err(IconError::BadStored));
    let rgb: Vec<u8> = vec![7; 64 * 64 * 3];
    let png = encode(
        64,
        64,
        png::ColorType::Rgb,
        png::BitDepth::Eight,
        &rgb,
        None,
    );
    assert_eq!(decode_stored(&png), Err(IconError::BadStored));
    let mut big = normalize_png(&rgba_png(64, 64)).unwrap();
    big.resize(MAX_STORED_BYTES + 1, 0);
    assert_eq!(decode_stored(&big), Err(IconError::BadStored));
    // A 64×64 RGBA PNG over 12 KiB (noise) is not the stored format either.
    let noisy = noise_png(64, 64);
    assert!(noisy.len() > MAX_STORED_BYTES);
    assert_eq!(decode_stored(&noisy), Err(IconError::BadStored));
    // A good header over broken image data passes the cheap check only.
    let good = normalize_png(&rgba_png(64, 64)).unwrap();
    let mut bad = good.clone();
    let n = bad.len();
    bad[n - 20] ^= 0xff;
    assert!(stored_header_ok(&bad));
    assert_eq!(decode_stored(&bad), Err(IconError::BadStored));
    assert_ne!(icon_hash(&good), icon_hash(&bad));
    assert_eq!(icon_hash(&good), icon_hash(&good.clone()));
}

/// A legacy stored icon (the format written before 2026-11-19): a 32×32 RGBA PNG with only
/// `IHDR`, `IDAT`, `IEND`, under 4 KiB.
fn legacy_png() -> Vec<u8> {
    let png = rgba_png(32, 32);
    assert!(png.len() <= LEGACY_MAX_STORED_BYTES);
    png
}

#[test]
fn legacy_32_icons_are_read_and_not_current() {
    let png = legacy_png();
    assert!(stored_header_ok(&png));
    let px = decode_stored(&png).unwrap();
    assert_eq!(
        (px.width(), px.height()),
        (LEGACY_ICON_SIZE, LEGACY_ICON_SIZE)
    );
    assert_eq!(px.rgba().len(), LEGACY_RGBA_LEN);
    assert_eq!(px.rgba(), &rgba_pattern(32, 32)[..]);
    assert!(!stored_is_current(&png));
    let current = normalize_png(&png).unwrap();
    assert!(stored_is_current(&current));
    assert_eq!(decode_stored(&current).unwrap().width(), ICON_SIZE);
    // A legacy icon is held to its own 4 KiB limit.
    let noisy = noise_png(32, 32);
    assert!(noisy.len() > LEGACY_MAX_STORED_BYTES && noisy.len() <= MAX_STORED_BYTES);
    assert!(!stored_header_ok(&noisy));
    assert_eq!(decode_stored(&noisy), Err(IconError::BadStored));
}

#[test]
fn resample_keeps_solid_colours_solid() {
    for (w, h) in [
        (1, 1),
        (2, 2),
        (16, 16),
        (32, 32),
        (64, 64),
        (128, 128),
        (256, 256),
        (7, 13),
    ] {
        let src = IconPixels::from_rgba(w, h, [40, 90, 200, 255].repeat((w * h) as usize)).unwrap();
        for n in [1, 13, 20, 32, 40, 64, 80, 120, 128, 256] {
            let out = resample(&src, n);
            assert_eq!((out.width(), out.height()), (n, n));
            for y in 0..n {
                for x in 0..n {
                    let p = out.pixel(x, y);
                    if w == h || p[3] != 0 {
                        assert_eq!(p, [40, 90, 200, 255], "{w}x{h} → {n} at {x},{y}");
                    }
                }
            }
        }
    }
}

#[test]
fn resample_same_size_is_the_identity() {
    let src = IconPixels::from_rgba(64, 64, noise(64 * 64 * 4)).unwrap();
    assert_eq!(resample(&src, 64), src);
    let src = IconPixels::from_rgba(32, 32, rgba_pattern(32, 32)).unwrap();
    assert_eq!(resample(&src, 32), src);
}

#[test]
fn resample_upscale_is_smooth_never_nearest_neighbour() {
    // A 2×2 checkerboard (black / white, opaque) upscaled: intermediate greys appear, and no output
    // row is a copy of a source row stretched into blocks.
    let k = [0, 0, 0, 255];
    let w = [255, 255, 255, 255];
    let src = IconPixels::from_rgba(2, 2, [k, w, w, k].concat()).unwrap();
    for n in [4, 7, 20, 64, 120] {
        let out = resample(&src, n);
        let greys: std::collections::BTreeSet<u8> = out
            .rgba()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| {
                assert_eq!(p[3], 255);
                assert!(p[0] == p[1] && p[1] == p[2]);
                p[0]
            })
            .collect();
        assert!(
            greys.iter().any(|g| *g > 20 && *g < 235),
            "{n}: only {greys:?}"
        );
        assert!(greys.len() > 2, "{n}: {greys:?}");
        // The corners keep the source corner colours (edge pixels are clamped, not wrapped).
        assert_eq!(out.pixel(0, 0), k);
        assert_eq!(out.pixel(n - 1, 0), w);
        assert_eq!(out.pixel(n - 1, n - 1), k);
    }
    // Monotone along a row from the black corner to the white one, as bilinear is.
    let out = resample(&src, 64);
    let row: Vec<u8> = (0..64).map(|x| out.pixel(x, 0)[0]).collect();
    assert!(row.windows(2).all(|p| p[0] <= p[1]), "{row:?}");
}

#[test]
fn resample_is_alpha_weighted() {
    // Down: a transparent red pixel next to an opaque blue one gives blue at half alpha, never a
    // purple or darkened edge.
    let src = IconPixels::from_rgba(2, 1, vec![255, 0, 0, 0, 0, 0, 255, 255]).unwrap();
    let out = resample(&src, 1);
    assert_eq!(out.pixel(0, 0), [0, 0, 255, 128]);
    // Up: the same, between a transparent black pixel and an opaque white one, never grey.
    let src = IconPixels::from_rgba(2, 1, vec![0, 0, 0, 0, 255, 255, 255, 255]).unwrap();
    let out = resample(&src, 16);
    for x in 0..16 {
        let p = out.pixel(x, 8);
        if p[3] > 0 {
            assert_eq!(&p[..3], &[255, 255, 255], "{x}: {p:?}");
        }
    }
    // Box down: 2×2 → 1×1 is the alpha-weighted mean.
    let src = IconPixels::from_rgba(
        2,
        2,
        [
            [200, 0, 0, 255],
            [0, 200, 0, 255],
            [0, 0, 200, 255],
            [0, 0, 0, 0],
        ]
        .concat(),
    )
    .unwrap();
    let p = resample(&src, 1).pixel(0, 0);
    assert_eq!(p, [67, 67, 67, 191]);
    // Fully transparent stays fully transparent (and zeroed).
    let src = IconPixels::from_rgba(4, 4, [9, 9, 9, 0].repeat(16)).unwrap();
    assert!(resample(&src, 40).rgba().iter().all(|b| *b == 0));
}

#[test]
fn resample_bounds() {
    let src = IconPixels::from_rgba(3, 3, [1, 2, 3, 255].repeat(9)).unwrap();
    assert_eq!(resample(&src, 0).width(), 1);
    assert_eq!(resample(&src, 10_000).width(), MAX_PIXELS_DIM);
    // Non-square sources are fitted and centred.
    let src = IconPixels::from_rgba(4, 2, [1, 2, 3, 255].repeat(8)).unwrap();
    let out = resample(&src, 8);
    assert_eq!(out.pixel(0, 0)[3], 0);
    assert_eq!(out.pixel(0, 2), [1, 2, 3, 255]);
    assert_eq!(out.pixel(7, 5), [1, 2, 3, 255]);
    assert_eq!(out.pixel(7, 6)[3], 0);
    // `from_rgba` is exact.
    assert!(IconPixels::from_rgba(0, 1, vec![]).is_none());
    assert!(IconPixels::from_rgba(2, 2, vec![0; 15]).is_none());
    assert!(IconPixels::from_rgba(257, 1, vec![0; 257 * 4]).is_none());
    assert!(IconPixels::from_rgba(256, 256, vec![0; 256 * 256 * 4]).is_some());
}

#[test]
fn local_decoder_bounds() {
    // Up to 256×256, any colour type (16-bit too), at its own size.
    let px = decode_local_png(&rgba_png(256, 256)).unwrap();
    assert_eq!((px.width(), px.height()), (256, 256));
    assert_eq!(px.pixel(0, 0), [255, 0, 0, 255]);
    let px = decode_local_png(&rgba_png(48, 20)).unwrap();
    assert_eq!((px.width(), px.height()), (48, 20));
    let big16: Vec<u8> = (0..256 * 256)
        .flat_map(|_| [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xff, 0xff])
        .collect();
    let px = decode_local_png(&encode(
        256,
        256,
        png::ColorType::Rgba,
        png::BitDepth::Sixteen,
        &big16,
        None,
    ))
    .unwrap();
    assert_eq!(px.pixel(255, 255), [0x12, 0x56, 0x9a, 0xff]);
    // Over the limits.
    assert_eq!(
        decode_local_png(&rgba_png(257, 16)),
        Err(IconError::Dimensions)
    );
    assert_eq!(
        decode_local_png(&rgba_png(16, 257)),
        Err(IconError::Dimensions)
    );
    let mut big = rgba_png(16, 16);
    big.resize(MAX_LOCAL_BYTES + 1, 0);
    assert_eq!(decode_local_png(&big), Err(IconError::TooLarge));
    assert_eq!(decode_local_png(b"<svg/>"), Err(IconError::NotPng));
    assert_eq!(
        decode_local_png(&encode(
            8,
            8,
            png::ColorType::Rgba,
            png::BitDepth::Eight,
            &[0; 8 * 8 * 4],
            None
        )),
        Err(IconError::Transparent)
    );
    // APNG.
    let base = rgba_png(16, 16);
    let mut apng = base[..33].to_vec();
    apng.extend(chunk(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]));
    apng.extend_from_slice(&base[33..]);
    assert_eq!(decode_local_png(&apng), Err(IconError::Animated));
    // Huge declared dimensions, a decompression bomb: refused or bounded, never slow.
    let mut png = PNG_MAGIC.to_vec();
    png.extend(ihdr(100_000, 100_000, 8, 6));
    png.extend(chunk(b"IDAT", &[0x78, 0x01, 0x03, 0x00, 0, 0, 0, 1]));
    png.extend(chunk(b"IEND", &[]));
    assert_eq!(decode_local_png(&png), Err(IconError::Dimensions));
    let z = zero_bomb(20_000_000);
    assert!(z.len() < MAX_LOCAL_BYTES - 100, "{}", z.len());
    let mut png = PNG_MAGIC.to_vec();
    png.extend(ihdr(256, 256, 8, 0));
    png.extend(chunk(b"IDAT", &z));
    png.extend(chunk(b"IEND", &[]));
    let started = std::time::Instant::now();
    match decode_local_png(&png) {
        Ok(px) => assert_eq!(px.pixel(3, 3), [0, 0, 0, 255]),
        Err(e) => assert_eq!(e, IconError::Undecodable),
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    // Truncated and corrupted: never a panic.
    let good = rgba_png(40, 40);
    for n in 0..good.len() {
        assert!(decode_local_png(&good[..n]).is_err(), "truncated at {n}");
    }
    for i in (0..good.len()).step_by(3) {
        let mut bad = good.clone();
        bad[i] ^= 0x55;
        let _ = decode_local_png(&bad);
    }
}

/// No nearest-neighbour scaling is left in the core's icon code: every line that mentions it says
/// it is not used.
#[test]
fn no_nearest_neighbour_path_remains() {
    for (name, src) in [
        ("icon/mod.rs", include_str!("mod.rs")),
        ("icon/resample.rs", include_str!("resample.rs")),
    ] {
        for line in src.lines() {
            let l = line.to_ascii_lowercase();
            if l.contains("nearest") {
                assert!(l.contains("never") || l.contains("not "), "{name}: {line}");
            }
        }
    }
}

fn login(urls: &[(&str, WebMode)], icon: Option<StoredIcon>) -> Overview {
    Overview::new(
        CommonOverview::new("Example", 1),
        OverviewBody::Login(LoginOverview {
            urls: urls
                .iter()
                .map(|(v, m)| {
                    UrlEntry::Web(WebEntry {
                        value: (*v).to_owned(),
                        mode: m.clone(),
                        extra: Extra::default(),
                    })
                })
                .collect(),
            icon,
            ..LoginOverview::default()
        }),
    )
}

#[test]
fn host_rule() {
    let ov = login(
        &[
            ("https://example.com/login", WebMode::Host),
            ("https://shop.example.net:8443", WebMode::HostPort),
            ("example.org", WebMode::Domain),
            ("https://pre.example.io/app", WebMode::Prefix),
            ("^https://re\\.example\\.dev/.*$", WebMode::Regex),
            ("https://never.example.com", WebMode::Never),
            ("https://new.example.com", WebMode::Unknown("future".into())),
        ],
        None,
    );
    let OverviewBody::Login(l) = &ov.body else {
        unreachable!()
    };
    let ok = |u: &str| page_host(l, u).map(|h| h.to_string());
    assert_eq!(ok("https://example.com/").as_deref(), Ok("example.com"));
    assert_eq!(ok("https://EXAMPLE.com./x?y").as_deref(), Ok("example.com"));
    assert_eq!(
        ok("https://shop.example.net/").as_deref(),
        Ok("shop.example.net")
    );
    assert_eq!(ok("https://example.org/").as_deref(), Ok("example.org"));
    assert_eq!(
        ok("https://pre.example.io/other").as_deref(),
        Ok("pre.example.io")
    );
    // A domain entry gives no icon to a sibling host; regex, never and unknown modes give none.
    assert_eq!(ok("https://www.example.org/"), Err(IconError::HostMismatch));
    assert_eq!(ok("https://re.example.dev/"), Err(IconError::HostMismatch));
    assert_eq!(
        ok("https://never.example.com/"),
        Err(IconError::HostMismatch)
    );
    assert_eq!(ok("https://new.example.com/"), Err(IconError::HostMismatch));
    assert_eq!(
        ok("https://login.example.com/"),
        Err(IconError::HostMismatch)
    );
    // https only.
    assert_eq!(ok("http://example.com/"), Err(IconError::NotHttps));
    assert_eq!(ok("chrome-extension://abc/x"), Err(IconError::NotHttps));
    assert_eq!(ok("not a url"), Err(IconError::NotHttps));
}

fn valid_icon(captured_at: Ms) -> StoredIcon {
    StoredIcon::Valid(ItemIcon {
        png: normalize_png(&rgba_png(16, 16)).unwrap(),
        host: "example.com".into(),
        captured_at,
        extra: Extra::default(),
    })
}

#[test]
fn wanted_and_stale() {
    let urls = [("example.com", WebMode::Host)];
    let page = "https://example.com/login";
    let now = 100 * REFRESH_AFTER_MS;
    assert!(icon_wanted(&login(&urls, None), page, now));
    assert!(!icon_wanted(
        &login(&urls, None),
        "https://other.test/",
        now
    ));
    assert!(!icon_wanted(
        &login(&urls, None),
        "http://example.com/",
        now
    ));
    let fresh = login(&urls, Some(valid_icon(now - 1000)));
    assert!(!icon_wanted(&fresh, page, now));
    let old = login(&urls, Some(valid_icon(now - REFRESH_AFTER_MS)));
    assert!(icon_wanted(&old, page, now));
    let future = login(&urls, Some(valid_icon(now + 5_000)));
    assert!(!icon_wanted(&future, page, now));
    // A legacy 32×32 icon is shown but replaced at the next matching fill, whatever its age.
    let legacy = login(
        &urls,
        Some(StoredIcon::Valid(ItemIcon {
            png: legacy_png(),
            host: "example.com".into(),
            captured_at: now - 1000,
            extra: Extra::default(),
        })),
    );
    assert!(icon_wanted(&legacy, page, now));
    let OverviewBody::Login(lo) = &legacy.body else {
        unreachable!()
    };
    assert!(icon_stale(lo, now));
    assert!(
        lo.valid_icon().is_some(),
        "a legacy icon is still a valid icon"
    );
    // An icon whose pixels don't decode is replaced.
    let StoredIcon::Valid(mut broken) = valid_icon(now) else {
        unreachable!()
    };
    let n = broken.png.len();
    broken.png[n - 20] ^= 0xff;
    assert!(icon_wanted(
        &login(&urls, Some(StoredIcon::Valid(broken))),
        page,
        now
    ));
    // Trashed, archived: never.
    let mut t = login(&urls, None);
    t.common.trashed_at = Some(1);
    assert!(!icon_wanted(&t, page, now));
    let mut a = login(&urls, None);
    a.common.archived_at = Some(1);
    assert!(!icon_wanted(&a, page, now));
    // Not a login.
    let note = Overview::new(CommonOverview::new("n", 1), OverviewBody::SecureNote);
    assert!(!icon_wanted(&note, page, now));
}

#[test]
fn rate_limiter() {
    let a = ItemId::from_bytes([1; 16]);
    let b = ItemId::from_bytes([2; 16]);
    let mut l = IconRateLimiter::new();
    let t0 = 1_000_000;
    l.try_acquire(a, t0).unwrap();
    assert_eq!(l.try_acquire(a, t0 + 59_999), Err(IconError::RateLimited));
    l.try_acquire(b, t0 + 1).unwrap();
    l.try_acquire(a, t0 + 60_000).unwrap();
    // A clock that goes back fails closed.
    assert_eq!(l.try_acquire(a, t0 - 10), Err(IconError::RateLimited));
    // Global cap: 20 per 10 minutes, whatever the items.
    let mut l = IconRateLimiter::new();
    for i in 0..RATE_GLOBAL_MAX {
        l.try_acquire(ItemId::from_bytes([i as u8; 16]), t0 + i as u64)
            .unwrap();
    }
    let c = ItemId::from_bytes([200; 16]);
    assert_eq!(l.check(&c, t0 + 1_000), Err(IconError::RateLimited));
    assert_eq!(
        l.try_acquire(c, t0 + RATE_GLOBAL_WINDOW_MS - 1),
        Err(IconError::RateLimited)
    );
    // The first slot frees once it is 10 minutes old.
    l.try_acquire(c, t0 + RATE_GLOBAL_WINDOW_MS).unwrap();
    assert_eq!(
        l.try_acquire(ItemId::from_bytes([201; 16]), t0 + RATE_GLOBAL_WINDOW_MS),
        Err(IconError::RateLimited)
    );
    // Memory stays bounded.
    let mut l = IconRateLimiter::new();
    for i in 0..10_000u64 {
        let _ = l.try_acquire(
            ItemId::from_bytes([(i % 251) as u8; 16]),
            t0 + i * RATE_GLOBAL_WINDOW_MS,
        );
    }
    assert!(l.by_item.len() <= 1 && l.recent.len() <= 1);
}

#[test]
fn codes_are_stable() {
    for e in [
        IconError::TooLarge,
        IconError::NotPng,
        IconError::Dimensions,
        IconError::Animated,
        IconError::Undecodable,
        IconError::Transparent,
        IconError::StoredTooLarge,
        IconError::BadStored,
        IconError::NotHttps,
        IconError::HostMismatch,
        IconError::NotALogin,
        IconError::Trashed,
        IconError::Archived,
        IconError::NotWritable,
        IconError::RateLimited,
    ] {
        assert!(e.code().starts_with("icon_"));
        let wrapped: crate::Error = e.into();
        assert_eq!(wrapped.module(), "icon");
        assert_eq!(wrapped.code(), e.code());
    }
}

mod model {
    use super::*;
    use crate::model::{ItemType, decode_overview, encode_overview};
    use ciborium::Value;

    fn tree(b: &[u8]) -> Value {
        ciborium::from_reader(b).unwrap()
    }

    fn with_icon_value(v: Value) -> Vec<u8> {
        let base = encode_overview(&login(&[("example.com", WebMode::Host)], None)).unwrap();
        let mut t = tree(&base);
        if let Value::Map(m) = &mut t {
            m.push((Value::Text("icon".into()), v));
        }
        let mut out = Vec::new();
        ciborium::into_writer(&t, &mut out).unwrap();
        out
    }

    fn icon_of(ov: &Overview) -> Option<&StoredIcon> {
        match &ov.body {
            OverviewBody::Login(l) => l.icon.as_ref(),
            _ => None,
        }
    }

    #[test]
    fn valid_icon_round_trips_with_unknown_keys() {
        let png = normalize_png(&rgba_png(16, 16)).unwrap();
        let v = Value::Map(vec![
            (Value::Text("png".into()), Value::Bytes(png.clone())),
            (
                Value::Text("host".into()),
                Value::Text("example.com".into()),
            ),
            (Value::Text("captured_at".into()), Value::Integer(5.into())),
            (Value::Text("future".into()), Value::Bool(true)),
        ]);
        let bytes = with_icon_value(v);
        let ov = decode_overview(ItemType::Login, &bytes).unwrap();
        let Some(StoredIcon::Valid(i)) = icon_of(&ov) else {
            panic!("valid icon")
        };
        assert_eq!(i.png, png);
        assert_eq!(i.host, "example.com");
        assert_eq!(i.captured_at, 5);
        assert_eq!(i.extra.len(), 1);
        let again = encode_overview(&ov).unwrap();
        assert_eq!(tree(&again), tree(&bytes));
    }

    #[test]
    fn invalid_icons_never_fail_the_item_and_are_kept_verbatim() {
        let good = normalize_png(&rgba_png(16, 16)).unwrap();
        let map = |png: Value, host: Value| {
            Value::Map(vec![
                (Value::Text("png".into()), png),
                (Value::Text("host".into()), host),
                (Value::Text("captured_at".into()), Value::Integer(5.into())),
            ])
        };
        let mut oversize = good.clone();
        oversize.resize(MAX_STORED_BYTES + 1, 0);
        for v in [
            Value::Integer(3.into()),
            Value::Null,
            Value::Text("data:image/png;base64,AAAA".into()),
            Value::Map(vec![]),
            map(
                Value::Bytes(b"GIF89a".to_vec()),
                Value::Text("a.test".into()),
            ),
            map(Value::Bytes(oversize), Value::Text("a.test".into())),
            map(Value::Bytes(rgba_png(16, 16)), Value::Text("a.test".into())),
            map(Value::Bytes(good.clone()), Value::Text(String::new())),
            map(Value::Bytes(good.clone()), Value::Text("a".repeat(300))),
            map(Value::Text("png".into()), Value::Text("a.test".into())),
        ] {
            let bytes = with_icon_value(v);
            let ov = decode_overview(ItemType::Login, &bytes).unwrap();
            assert!(matches!(icon_of(&ov), Some(StoredIcon::Raw(_))));
            let OverviewBody::Login(l) = &ov.body else {
                unreachable!()
            };
            assert!(l.valid_icon().is_none());
            assert_eq!(tree(&encode_overview(&ov).unwrap()), tree(&bytes));
        }
    }

    #[test]
    fn writers_refuse_a_malformed_valid_icon() {
        let mut ov = login(&[("example.com", WebMode::Host)], None);
        if let OverviewBody::Login(l) = &mut ov.body {
            l.icon = Some(StoredIcon::Valid(ItemIcon {
                png: rgba_png(16, 16),
                host: "example.com".into(),
                captured_at: 1,
                extra: Extra::default(),
            }));
        }
        assert!(encode_overview(&ov).is_err());
    }
}
