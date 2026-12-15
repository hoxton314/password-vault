//! The tray icon as pixels (`IconPixmap`), for tray hosts that can't find the themed icon by name.
//!
//! The key mark from the design (system C v2, "Mark" and "Platform icons"; sources in
//! `design/mark/`), drawn from the same path data as the tray SVGs in
//! `crates/pvault-desktop/assets/icons/hicolor/scalable/status/` (a 64-unit grid; a test keeps the
//! two in step). Locked: outline key, muted grey. Unlocked: solid key, text white. Unreachable:
//! outline key with a red square in the bottom-right corner, a transparent gap cut around it. The
//! heavier small cut is used at 22 px (the design switches at ≤ 22 px), the master cut above.
//!
//! The path is flattened to line segments and filled even-odd. Edges are anti-aliased from the
//! distance to the outline, so no rasteriser crate is needed. Output is SNI's `ARGB32` in network
//! byte order (A, R, G, B per pixel, not premultiplied).

use super::model::TrayIcon;

/// Sizes offered (hosts pick the closest).
pub const SIZES: [u32; 3] = [22, 32, 64];

/// The master key, 64-unit grid, even-odd (design "C v2 · Mark", used at ≥ 24 px).
pub const KEY_MASTER: &str = "M12.43 5.0A11.47 11.47 0 0 1 28.65 5.0L35.12 11.47A2.79 2.79 0 0 1 35.12 15.41L32.76 17.78A1.67 1.67 0 0 0 32.76 20.14L58.64 46.03A1.34 1.34 0 0 1 59.0 47.28L56.99 55.99A1.34 1.34 0 0 1 55.99 56.99L47.28 59.0A1.34 1.34 0 0 1 46.03 58.64L43.71 56.32A0.89 0.89 0 0 1 43.46 55.58L44.43 48.1A0.89 0.89 0 0 0 43.43 47.1L35.95 48.07A0.89 0.89 0 0 1 35.21 47.82L34.22 46.83A0.89 0.89 0 0 1 33.96 46.16L34.29 39.26A0.89 0.89 0 0 0 33.35 38.32L26.45 38.65A0.89 0.89 0 0 1 25.78 38.39L20.14 32.76A1.67 1.67 0 0 0 17.78 32.76L15.41 35.12A2.79 2.79 0 0 1 11.47 35.12L5.0 28.65A11.47 11.47 0 0 1 5.0 12.43ZM21.33 21.33A6.13 6.13 0 1 0 12.65 12.65A6.13 6.13 0 1 0 21.33 21.33Z";

/// The heavier small cut (bigger hole, deeper teeth, 1-unit margin), used at ≤ 22 px.
pub const KEY_SMALL: &str = "M12.64 1.0A13.02 13.02 0 0 1 31.05 1.0L38.28 8.23A3.32 3.32 0 0 1 38.28 12.93L35.46 15.74A1.99 1.99 0 0 0 35.46 18.56L62.56 45.66A1.59 1.59 0 0 1 63.0 47.1L60.56 59.31A1.59 1.59 0 0 1 59.31 60.56L47.1 63.0A1.59 1.59 0 0 1 45.66 62.56L44.31 61.21A1.06 1.06 0 0 1 44.02 60.27L45.98 49.66A1.06 1.06 0 0 0 44.74 48.42L34.14 50.39A1.06 1.06 0 0 1 33.19 50.09L31.63 48.53A1.06 1.06 0 0 1 31.33 47.6L32.87 38.34A1.06 1.06 0 0 0 31.65 37.12L22.39 38.66A1.06 1.06 0 0 1 21.46 38.36L18.56 35.46A1.99 1.99 0 0 0 15.74 35.46L12.93 38.28A3.32 3.32 0 0 1 8.23 38.28L1.0 31.05A13.02 13.02 0 0 1 1.0 12.64ZM22.32 22.32A7.97 7.97 0 1 0 11.05 11.05A7.97 7.97 0 1 0 22.32 22.32Z";

/// `#A7AEBA` (design token `--text-muted`): the locked and unreachable key.
const MUTED: [u8; 3] = [0xA7, 0xAE, 0xBA];
/// `#ECEEF2` (`--text`): the unlocked key.
const TEXT: [u8; 3] = [0xEC, 0xEE, 0xF2];
/// `#FF6B7A` (`--danger`): the unreachable square.
const DANGER: [u8; 3] = [0xFF, 0x6B, 0x7A];

/// Outline stroke width in grid units: 5 for the small cut, 4 for the master (as the design
/// draws them at 16/22 px and at 32 px).
const STROKE_SMALL: f32 = 5.0;
const STROKE_MASTER: f32 = 4.0;

/// The unreachable square: grid box `[40, 64]²`, corner radius 3, with a 4-unit gap cut out of the
/// key around it (keep in step with the unreachable SVG).
const BADGE_CENTRE: f32 = 52.0;
const BADGE_HALF: f32 = 12.0;
const BADGE_RADIUS: f32 = 3.0;
const BADGE_GAP: f32 = 4.0;

/// One pixmap: width, height, ARGB32 bytes.
pub type Pixmap = (i32, i32, Vec<u8>);

type Pt = (f32, f32);

/// Flattens an SVG path (absolute `M`, `L`, `A` with equal radii and no rotation, `Z`: all the
/// mark uses) into closed polygons.
fn flatten(d: &str) -> Vec<Vec<Pt>> {
    let mut toks: Vec<String> = Vec::new();
    for c in d.chars() {
        if c.is_ascii_alphabetic() {
            toks.push(c.to_string());
            toks.push(String::new());
        } else if c == ' ' || c == ',' {
            toks.push(String::new());
        } else if let Some(last) = toks.last_mut() {
            last.push(c);
        }
    }
    toks.retain(|t| !t.is_empty());
    let mut toks = toks.iter();
    let num = |toks: &mut std::slice::Iter<String>| -> f32 {
        toks.next()
            .and_then(|t| t.parse().ok())
            .expect("number in path data")
    };
    let mut polys: Vec<Vec<Pt>> = Vec::new();
    let mut cur: Vec<Pt> = Vec::new();
    while let Some(cmd) = toks.next() {
        match cmd.as_str() {
            "M" => {
                if !cur.is_empty() {
                    polys.push(std::mem::take(&mut cur));
                }
                cur.push((num(&mut toks), num(&mut toks)));
            }
            "L" => cur.push((num(&mut toks), num(&mut toks))),
            "A" => {
                // rx ry x-axis-rotation large-arc sweep x y; the mark's arcs are circles.
                let r = num(&mut toks);
                let _ry = num(&mut toks);
                let _rotation = num(&mut toks);
                let large = num(&mut toks) != 0.0;
                let sweep = num(&mut toks) != 0.0;
                let end = (num(&mut toks), num(&mut toks));
                let start = *cur.last().expect("arc after a point");
                arc(&mut cur, start, end, r, large, sweep);
            }
            "Z" => polys.push(std::mem::take(&mut cur)),
            other => panic!("unsupported path command {other}"),
        }
    }
    if !cur.is_empty() {
        polys.push(cur);
    }
    polys
}

/// Appends a circular arc from `a` to `b` (SVG endpoint parameterisation; the radius is scaled up
/// when the rounded path data makes it slightly too small for the chord, as the SVG spec does).
fn arc(out: &mut Vec<Pt>, a: Pt, b: Pt, r: f32, large: bool, sweep: bool) {
    use std::f32::consts::PI;
    let (hx, hy) = ((a.0 - b.0) / 2.0, (a.1 - b.1) / 2.0);
    let d2 = hx * hx + hy * hy;
    if d2 == 0.0 {
        return;
    }
    let r = r.max(d2.sqrt());
    let sign = if large != sweep { 1.0 } else { -1.0 };
    let k = sign * ((r * r - d2).max(0.0) / d2).sqrt();
    let (cxp, cyp) = (k * hy, -k * hx);
    let c = (cxp + (a.0 + b.0) / 2.0, cyp + (a.1 + b.1) / 2.0);
    let t1 = (hy - cyp).atan2(hx - cxp);
    let t2 = (-hy - cyp).atan2(-hx - cxp);
    let mut dt = t2 - t1;
    if sweep && dt < 0.0 {
        dt += 2.0 * PI;
    } else if !sweep && dt > 0.0 {
        dt -= 2.0 * PI;
    }
    let n = ((dt.abs() * 32.0 / PI).ceil() as usize).max(2);
    for i in 1..n {
        let t = t1 + dt * i as f32 / n as f32;
        out.push((c.0 + r * t.cos(), c.1 + r * t.sin()));
    }
    out.push(b);
}

/// Distance from `p` to the segment a–b.
fn segment(p: Pt, a: Pt, b: Pt) -> f32 {
    let (pax, pay) = (p.0 - a.0, p.1 - a.1);
    let (bax, bay) = (b.0 - a.0, b.1 - a.1);
    let t = ((pax * bax + pay * bay) / (bax * bax + bay * bay)).clamp(0.0, 1.0);
    ((pax - bax * t).powi(2) + (pay - bay * t).powi(2)).sqrt()
}

/// Distance from `p` to the outline, and whether `p` is inside (even-odd).
fn probe(polys: &[Vec<Pt>], p: Pt) -> (f32, bool) {
    let mut dist = f32::MAX;
    let mut inside = false;
    for poly in polys {
        for i in 0..poly.len() {
            let a = poly[i];
            let b = poly[(i + 1) % poly.len()];
            dist = dist.min(segment(p, a, b));
            if (a.1 > p.1) != (b.1 > p.1) && p.0 < a.0 + (p.1 - a.1) * (b.0 - a.0) / (b.1 - a.1) {
                inside = !inside;
            }
        }
    }
    (dist, inside)
}

/// Distance from `p` to a square centred at (`c`, `c`) with half size `h` and corner radius `r`.
fn rounded_box(p: Pt, c: f32, h: f32, r: f32) -> f32 {
    let qx = (p.0 - c).abs() - (h - r);
    let qy = (p.1 - c).abs() - (h - r);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) - r
}

/// The key's colour and whether it is drawn as an outline.
fn style(icon: TrayIcon) -> ([u8; 3], bool) {
    match icon {
        TrayIcon::Locked | TrayIcon::Unreachable => (MUTED, true),
        TrayIcon::Unlocked => (TEXT, false),
    }
}

/// The icon at `size`×`size` pixels.
pub fn render(icon: TrayIcon, size: u32) -> Pixmap {
    let small = size <= 22;
    let polys = flatten(if small { KEY_SMALL } else { KEY_MASTER });
    let stroke = if small { STROKE_SMALL } else { STROKE_MASTER };
    let (key_rgb, outline) = style(icon);
    let px = size as f32 / 64.0;
    // Coverage of a shape at signed distance `d` (grid units, negative inside).
    let cov = |d: f32| (0.5 - d * px).clamp(0.0, 1.0);
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let p = ((x as f32 + 0.5) / px, (y as f32 + 0.5) / px);
            let (dist, inside) = probe(&polys, p);
            let mut key = if outline {
                cov(dist - stroke / 2.0)
            } else {
                cov(if inside { -dist } else { dist })
            };
            let mut badge = 0.0;
            if icon == TrayIcon::Unreachable {
                let d = rounded_box(p, BADGE_CENTRE, BADGE_HALF, BADGE_RADIUS);
                key *= 1.0 - cov(d - BADGE_GAP);
                badge = cov(d);
            }
            // Badge over key, straight (not premultiplied) alpha.
            let a = badge + key * (1.0 - badge);
            let mut rgb = key_rgb;
            if a > 0.0 {
                for (i, c) in rgb.iter_mut().enumerate() {
                    let v = DANGER[i] as f32 * badge + key_rgb[i] as f32 * key * (1.0 - badge);
                    *c = (v / a).round() as u8;
                }
            }
            out.extend_from_slice(&[(a * 255.0).round() as u8, rgb[0], rgb[1], rgb[2]]);
        }
    }
    (size as i32, size as i32, out)
}

/// The icon at every size in [`SIZES`].
pub fn pixmaps(icon: TrayIcon) -> Vec<Pixmap> {
    SIZES.iter().map(|&s| render(icon, s)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [TrayIcon; 3] = [TrayIcon::Locked, TrayIcon::Unlocked, TrayIcon::Unreachable];

    fn px(p: &Pixmap, x: i32, y: i32) -> [u8; 4] {
        let i = ((y * p.0 + x) * 4) as usize;
        [p.2[i], p.2[i + 1], p.2[i + 2], p.2[i + 3]]
    }

    #[test]
    fn sizes_and_format() {
        for icon in ALL {
            let all = pixmaps(icon);
            assert_eq!(all.len(), SIZES.len());
            for (p, s) in all.iter().zip(SIZES) {
                assert_eq!((p.0, p.1), (s as i32, s as i32));
                assert_eq!(p.2.len(), (s * s * 4) as usize);
                // Some ink, some transparency.
                assert!(p.2.chunks(4).any(|c| c[0] == 255));
                assert!(p.2.chunks(4).any(|c| c[0] == 0));
                let key = style(icon).0;
                if icon == TrayIcon::Unreachable {
                    // A grey key and a red square.
                    assert!(p.2.chunks(4).any(|c| c == [255, 0xFF, 0x6B, 0x7A]));
                    assert!(p.2.chunks(4).any(|c| c[0] == 255 && c[1..] == key));
                } else {
                    // Colour channels are the state colour everywhere (alpha carries the shape).
                    assert!(p.2.chunks(4).all(|c| c[1..] == key));
                }
            }
        }
    }

    #[test]
    fn paths_parse_closed_with_hole() {
        for d in [KEY_MASTER, KEY_SMALL] {
            let polys = flatten(d);
            assert_eq!(polys.len(), 2, "outline + ring hole");
            // The ring hole is centred on the bow's construction point.
            assert!(!probe(&polys, (16.99, 16.99)).1);
            assert!(probe(&polys, (8.0, 17.0)).1, "bow is filled");
            assert!(probe(&polys, (40.0, 33.0)).1, "blade is filled");
            assert!(
                !probe(&polys, (10.0, 55.0)).1,
                "bottom-left corner is empty"
            );
        }
    }

    #[test]
    fn states_differ_where_the_design_says() {
        let locked = render(TrayIcon::Locked, 64);
        let unlocked = render(TrayIcon::Unlocked, 64);
        let unreachable = render(TrayIcon::Unreachable, 64);
        // The ring hole is open in all three.
        for p in [&locked, &unlocked, &unreachable] {
            assert_eq!(px(p, 16, 16)[0], 0);
        }
        // Outline (locked) vs solid (unlocked): the bow between the hole and its outer edge.
        assert_eq!(px(&unlocked, 7, 16)[0], 255);
        assert_eq!(px(&locked, 7, 16)[0], 0);
        // Grey outline for locked, white for unlocked (on the blade's spine edge).
        assert_eq!(px(&locked, 48, 36), [255, 0xA7, 0xAE, 0xBA]);
        assert_eq!(px(&unlocked, 48, 36)[1..], TEXT);
        // Unreachable: a red square in the bottom-right corner, absent from the others ...
        assert_eq!(px(&unreachable, 52, 52), [255, 0xFF, 0x6B, 0x7A]);
        assert_ne!(px(&locked, 52, 52)[1..], DANGER);
        // ... with a gap cut out of the key around it ...
        assert_eq!(px(&unreachable, 48, 36)[0], 0);
        // ... and the locked icon everywhere else.
        for (x, y) in [(7, 16), (20, 6), (30, 30), (12, 30)] {
            assert_eq!(px(&unreachable, x, y), px(&locked, x, y));
        }
    }

    #[test]
    fn small_cut_at_22_px() {
        // The small cut's 1-unit margin runs off the top edge; the master's 5-unit margin doesn't.
        let small = render(TrayIcon::Unlocked, 22);
        let big = render(TrayIcon::Unlocked, 32);
        assert!((0..22).any(|x| px(&small, x, 0)[0] == 255));
        assert!((0..32).all(|x| px(&big, x, 0)[0] < 128));
    }

    /// The themed SVGs draw the same path data and colours as the pixmaps. In the tree they are
    /// `app.svg` and `app-tray-<state>.svg`; the install renames `app` to the app id.
    #[test]
    fn svgs_in_step() {
        const DIR: &str = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../pvault-desktop/assets/icons/hicolor/scalable/"
        );
        for (name, colour) in [
            ("locked", "#A7AEBA"),
            ("unlocked", "#ECEEF2"),
            ("unreachable", "#A7AEBA"),
        ] {
            let path = format!("{DIR}status/app-tray-{name}.svg");
            let svg = std::fs::read_to_string(path).unwrap();
            assert!(svg.contains(KEY_SMALL), "{name}");
            assert!(svg.contains(colour), "{name}");
        }
        let app = std::fs::read_to_string(format!("{DIR}apps/app.svg")).unwrap();
        assert!(app.contains(KEY_MASTER));
    }
}
