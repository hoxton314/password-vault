//! QR decoding vectors (crypto.md §27): QR images rendered here with `qrcode` (every ECC level, a few
//! scales and rotations), and checked-in PNG/JPEG fixtures with their expected payloads
//! (`tests/vectors/qr/expected.json`, synthetic seeds only, including a 2-part migration batch).
#![cfg(feature = "qr")]

use pvault_core::import::migration::{MigrationTarget, build_migration_plan};
use pvault_core::otp::parse_otpauth_uri;
use pvault_core::qr::{MAX_SIDE, QrError, decode_otp_qr};
use pvault_core::secret::SecretString;
use qrcode::{Color, EcLevel, QrCode};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/qr");

/// Renders `text` as an 8-bit grey PNG: `scale` px per module, a 4-module quiet zone, rotated by
/// `quarter_turns` × 90°.
fn render_png(text: &str, ec: EcLevel, scale: usize, quarter_turns: u8) -> Vec<u8> {
    let code = QrCode::with_error_correction_level(text, ec).unwrap();
    let n = code.width();
    let colors = code.to_colors();
    let side = (n + 8) * scale;
    let mut px = vec![255u8; side * side];
    for y in 0..side {
        for x in 0..side {
            let (mx, my) = (x / scale, y / scale);
            if (4..n + 4).contains(&mx)
                && (4..n + 4).contains(&my)
                && colors[(my - 4) * n + (mx - 4)] == Color::Dark
            {
                px[y * side + x] = 0;
            }
        }
    }
    for _ in 0..quarter_turns % 4 {
        let mut r = vec![0u8; side * side];
        for y in 0..side {
            for x in 0..side {
                r[x * side + (side - 1 - y)] = px[y * side + x];
            }
        }
        px = r;
    }
    encode_png(side as u32, side as u32, png::ColorType::Grayscale, &px)
}

fn encode_png(w: u32, h: u32, color: png::ColorType, px: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(color);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().unwrap().write_image_data(px).unwrap();
    out
}

fn texts(v: Vec<SecretString>) -> Vec<String> {
    v.iter().map(|s| s.expose_secret().to_owned()).collect()
}

const TOTP: &str = "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&digits=8";

#[test]
fn rendered_round_trip_every_ecc_level_scale_and_rotation() {
    for ec in [EcLevel::L, EcLevel::M, EcLevel::Q, EcLevel::H] {
        for (scale, turns) in [(3, 0), (5, 1), (8, 2), (4, 3)] {
            let img = render_png(TOTP, ec, scale, turns);
            let got =
                decode_otp_qr(&img).unwrap_or_else(|e| panic!("{ec:?} {scale} {turns}: {e:?}"));
            assert_eq!(texts(got), vec![TOTP.to_owned()], "{ec:?} {scale} {turns}");
        }
    }
    // The decoded URI is what the otpauth:// parser takes.
    let got = decode_otp_qr(&render_png(TOTP, EcLevel::M, 4, 0)).unwrap();
    let cfg = parse_otpauth_uri(got[0].expose_secret()).unwrap();
    assert_eq!(cfg.digits.get(), 8);
}

#[test]
fn rgb_and_alpha_pngs() {
    let grey = render_png(TOTP, EcLevel::M, 4, 0);
    let dec = png::Decoder::new(std::io::Cursor::new(&grey));
    let mut r = dec.read_info().unwrap();
    let mut buf = vec![0; r.output_buffer_size().unwrap()];
    let info = r.next_frame(&mut buf).unwrap();
    let (w, h) = (info.width, info.height);
    let rgb: Vec<u8> = buf.iter().flat_map(|&v| [v, v, v]).collect();
    let rgba: Vec<u8> = buf.iter().flat_map(|&v| [v, v, v, 255]).collect();
    // Dark modules as opaque black on a transparent background (shown over white).
    let alpha: Vec<u8> = buf
        .iter()
        .flat_map(|&v| if v == 0 { [0, 0, 0, 255] } else { [0, 0, 0, 0] })
        .collect();
    for (color, px) in [
        (png::ColorType::Rgb, &rgb),
        (png::ColorType::Rgba, &rgba),
        (png::ColorType::Rgba, &alpha),
    ] {
        let img = encode_png(w, h, color, px);
        assert_eq!(texts(decode_otp_qr(&img).unwrap()), vec![TOTP.to_owned()]);
    }
}

#[test]
fn refusals() {
    let other = render_png("https://vault.example.com/", EcLevel::M, 4, 0);
    assert_eq!(decode_otp_qr(&other).unwrap_err(), QrError::NotOtp);
    assert_eq!(decode_otp_qr(&other).unwrap_err().code(), "qr_not_otp");
    let blank = encode_png(64, 64, png::ColorType::Grayscale, &[255; 64 * 64]);
    assert_eq!(decode_otp_qr(&blank).unwrap_err(), QrError::NotFound);
    let mut truncated = render_png(TOTP, EcLevel::M, 4, 0);
    truncated.truncate(truncated.len() / 2);
    assert_eq!(decode_otp_qr(&truncated).unwrap_err(), QrError::Undecodable);
    assert_eq!(
        decode_otp_qr(b"BM\x00\x00").unwrap_err(),
        QrError::UnsupportedFormat
    );
    // Dimensions from the header, refused before any pixel buffer: a 1 × (MAX_SIDE + 1) PNG.
    let tall = encode_png(
        1,
        MAX_SIDE + 1,
        png::ColorType::Grayscale,
        &vec![255; MAX_SIDE as usize + 1],
    );
    assert_eq!(decode_otp_qr(&tall).unwrap_err(), QrError::Dimensions);
    // A JPEG whose frame header claims 60000 × 60000.
    let mut jpeg = std::fs::read(format!("{DIR}/migration-2of2.jpg")).unwrap();
    let sof = jpeg
        .windows(2)
        .position(|w| w[0] == 0xff && matches!(w[1], 0xc0..=0xc2))
        .unwrap();
    jpeg[sof + 5..sof + 9].copy_from_slice(&[0xea, 0x60, 0xea, 0x60]);
    assert_eq!(decode_otp_qr(&jpeg).unwrap_err(), QrError::Dimensions);
}

#[test]
fn checked_in_fixtures() {
    let expected: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/expected.json")).unwrap())
            .unwrap();
    let mut n = 0;
    for case in expected.as_array().unwrap() {
        let file = case["file"].as_str().unwrap();
        let bytes = std::fs::read(format!("{DIR}/{file}")).unwrap();
        let got = decode_otp_qr(&bytes);
        match case["error"].as_str() {
            Some(code) => assert_eq!(got.unwrap_err().code(), code, "{file}"),
            None => {
                let want: Vec<String> = case["payloads"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p.as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(
                    texts(got.unwrap_or_else(|e| panic!("{file}: {e:?}"))),
                    want,
                    "{file}"
                );
            }
        }
        n += 1;
    }
    assert_eq!(n, 5);
}

#[test]
fn two_part_migration_batch_from_images() {
    let read = |f: &str| decode_otp_qr(&std::fs::read(format!("{DIR}/{f}")).unwrap()).unwrap();
    let part1 = read("migration-1of2.png");
    let part2 = read("migration-2of2.jpg");
    // One part only: importable after the warning.
    let plan = build_migration_plan(&part1, &[]);
    assert!(plan.is_partial());
    assert_eq!(plan.missing_parts(), vec![(12345, vec![1])]);
    assert_eq!(plan.rows.len(), 2);
    let all: Vec<SecretString> = part1.into_iter().chain(part2).collect();
    let plan = build_migration_plan(&all, &[]);
    assert!(!plan.is_partial());
    let rows: Vec<_> = plan
        .rows
        .iter()
        .map(|r| (r.issuer.clone(), r.account.clone(), r.target.clone()))
        .collect();
    assert_eq!(
        rows,
        vec![
            (
                Some("Example".into()),
                Some("alice@example.com".into()),
                MigrationTarget::NewLogin {
                    title: "Example".into()
                }
            ),
            (
                Some("Example Two".into()),
                Some("bob".into()),
                MigrationTarget::NewLogin {
                    title: "Example Two".into()
                }
            ),
            (
                Some("HotpCo".into()),
                Some("carol".into()),
                MigrationTarget::NewLogin {
                    title: "HotpCo".into()
                }
            ),
        ]
    );
    let (_, det) = plan.rows[2].to_new_item(1).unwrap();
    let pvault_core::model::DetailsBody::Login(ld) = det.body else {
        panic!()
    };
    let otp = ld.otp.unwrap();
    assert_eq!(otp.counter, Some(7));
    assert_eq!(otp.secret.expose_secret(), b"synthetic-seed-0003!");
}

/// Hostile images of review F1/F2: (name, png).
fn hostile() -> Vec<(&'static str, Vec<u8>)> {
    // 300 × 300 tiled with 7 × 7 finder-like patterns (1 px modules, 1 px gap).
    let side = 300usize;
    let mut tile = vec![255u8; side * side];
    for y in 0..side {
        for x in 0..side {
            let (mx, my) = (x % 8, y % 8);
            if mx < 7 && my < 7 {
                let ring = mx.min(my).min(6 - mx).min(6 - my);
                if ring != 1 {
                    tile[y * side + x] = 0;
                }
            }
        }
    }
    let noise = |side: usize, seed: u64| {
        let mut s = seed;
        let px: Vec<u8> = (0..side * side)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                if s & 1 == 0 { 0 } else { 255 }
            })
            .collect();
        encode_png(side as u32, side as u32, png::ColorType::Grayscale, &px)
    };
    vec![
        (
            "finder-tiles-300",
            encode_png(300, 300, png::ColorType::Grayscale, &tile),
        ),
        ("noise-600", noise(600, 0x9e37_79b9_7f4a_7c15)),
        ("noise-3990", noise(3990, 0x2545_f491_4f6c_dd1d)),
    ]
}

#[test]
fn hostile_images_are_bounded() {
    for (name, img) in hostile() {
        let t = std::time::Instant::now();
        let r = decode_otp_qr(&img);
        let ms = t.elapsed().as_millis();
        eprintln!(
            "{name}: {:?} in {ms} ms",
            r.as_ref().map(|v| v.len()).map_err(|e| e.code())
        );
        assert!(r.is_err(), "{name}");
        // Generous for unoptimised test builds; release timings are in the PR.
        assert!(ms < 20_000, "{name} took {ms} ms");
    }
    // A real QR still decodes after the guard and the downscale (a 4000 px wide image).
    let img = render_png(TOTP, EcLevel::M, 40, 0);
    assert_eq!(texts(decode_otp_qr(&img).unwrap()), vec![TOTP.to_owned()]);
}

/// Timing probe (run with `--release --ignored --nocapture`): images just under the finder limit,
/// which reach rqrr.
#[test]
#[ignore]
fn timing_probe() {
    for (n, module) in [(7usize, 2usize), (7, 4), (8, 3)] {
        let side = n * 8 * module + 16;
        let mut px = vec![255u8; side * side];
        for y in 0..n * 8 * module {
            for x in 0..n * 8 * module {
                let (mx, my) = ((x / module) % 8, (y / module) % 8);
                if mx < 7 && my < 7 && mx.min(my).min(6 - mx).min(6 - my) != 1 {
                    px[(y + 8) * side + x + 8] = 0;
                }
            }
        }
        let img = encode_png(side as u32, side as u32, png::ColorType::Grayscale, &px);
        let t = std::time::Instant::now();
        let r = decode_otp_qr(&img);
        eprintln!(
            "{}x{} finders, {module}px: {:?} in {} ms",
            n,
            n,
            r.map(|v| v.len()).map_err(|e| e.code()),
            t.elapsed().as_millis()
        );
    }
    for (name, img) in hostile() {
        let t = std::time::Instant::now();
        let r = decode_otp_qr(&img);
        eprintln!(
            "{name}: {:?} in {} ms",
            r.map(|v| v.len()).map_err(|e| e.code()),
            t.elapsed().as_millis()
        );
    }
    for f in [
        "totp.png",
        "totp-photo.jpg",
        "migration-1of2.png",
        "migration-2of2.jpg",
    ] {
        let img = std::fs::read(format!("{DIR}/{f}")).unwrap();
        let t = std::time::Instant::now();
        let r = decode_otp_qr(&img);
        eprintln!(
            "{f}: {:?} in {} ms",
            r.map(|v| v.len()).map_err(|e| e.code()),
            t.elapsed().as_millis()
        );
    }
}
