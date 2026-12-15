//! [`resample`]: smooth scaling of icon pixels (area / box filter down, bilinear up). Never nearest
//! neighbour: a blocky icon on a HiDPI screen is what this replaced (owner, 2026-11-19).

use super::{IconPixels, MAX_PIXELS_DIM};

/// The source pixels one output pixel reads along one axis, and their weights (summing to 1).
struct Taps {
    first: usize,
    weights: Vec<f64>,
}

/// The taps of every output pixel when `src` pixels become `dst` (both ≥ 1).
///
/// - `src > dst` (down): an area / box filter. Output pixel `i` covers the source interval
///   `[i·src/dst, (i+1)·src/dst)`, and each source pixel weighs by the length it overlaps.
/// - `src ≤ dst` (up, or the same size): bilinear between the two closest source pixel centres
///   (`x = (i + ½)·src/dst − ½`, clamped to the edge pixels). The same size is the identity.
fn axis(src: u32, dst: u32) -> Vec<Taps> {
    let (s, d) = (f64::from(src), f64::from(dst));
    let last = src as usize - 1;
    (0..dst)
        .map(|i| {
            let i = f64::from(i);
            if src > dst {
                let (a, b) = (i * s / d, (i + 1.0) * s / d);
                let first = a.floor() as usize;
                let end = (b.ceil() as usize).min(src as usize);
                let weights = (first..end)
                    .map(|j| {
                        let j = j as f64;
                        (b.min(j + 1.0) - a.max(j)).max(0.0) * d / s
                    })
                    .collect();
                Taps { first, weights }
            } else {
                let x = ((i + 0.5) * s / d - 0.5).clamp(0.0, s - 1.0);
                let j = x.floor() as usize;
                let f = x - x.floor();
                if f == 0.0 || j >= last {
                    Taps {
                        first: j.min(last),
                        weights: vec![1.0],
                    }
                } else {
                    Taps {
                        first: j,
                        weights: vec![1.0 - f, f],
                    }
                }
            }
        })
        .collect()
}

/// `src` scaled into a `target_px`×`target_px` square (`target_px` clamped to 1 to
/// [`MAX_PIXELS_DIM`]): the image fitted with its aspect kept (the longest side becomes
/// `target_px`, the other rounded, at least 1) and centred on transparent pixels. Larger sources
/// are area / box filtered, smaller ones bilinear interpolated (never nearest neighbour), and the
/// same size is copied unchanged. Colour is alpha-weighted (premultiplied while filtering), so
/// transparent pixels never darken or tint an edge. Deterministic (plain `f64` arithmetic, no fused
/// operations), so every platform produces the same bytes.
pub fn resample(src: &IconPixels, target_px: u32) -> IconPixels {
    let n = target_px.clamp(1, MAX_PIXELS_DIM);
    let (w, h) = (src.width(), src.height());
    let longest = u64::from(w.max(h));
    let fit = |v: u32| -> u32 {
        if u64::from(v) == longest {
            n
        } else {
            let scaled = (u64::from(v) * u64::from(n) + longest / 2) / longest;
            scaled.clamp(1, u64::from(n)) as u32
        }
    };
    let (tw, th) = (fit(w), fit(h));
    let (ox, oy) = (((n - tw) / 2) as usize, ((n - th) / 2) as usize);
    let (xs, ys) = (axis(w, tw), axis(h, th));
    let n = n as usize;
    let stride = w as usize * 4;
    let rgba = src.rgba();
    let mut out = vec![0u8; n * n * 4];
    for (y, ty) in ys.iter().enumerate() {
        for (x, tx) in xs.iter().enumerate() {
            let (mut sa, mut sr, mut sg, mut sb) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
            for (dy, wy) in ty.weights.iter().enumerate() {
                let row = (ty.first + dy) * stride;
                for (dx, wx) in tx.weights.iter().enumerate() {
                    let i = row + (tx.first + dx) * 4;
                    let p = &rgba[i..i + 4];
                    let wa = wy * wx * f64::from(p[3]);
                    sa += wa;
                    sr += wa * f64::from(p[0]);
                    sg += wa * f64::from(p[1]);
                    sb += wa * f64::from(p[2]);
                }
            }
            let a = sa.round().clamp(0.0, 255.0);
            if a < 1.0 {
                continue;
            }
            let c = |s: f64| (s / sa).round().clamp(0.0, 255.0) as u8;
            let o = ((y + oy) * n + (x + ox)) * 4;
            out[o..o + 4].copy_from_slice(&[c(sr), c(sg), c(sb), a as u8]);
        }
    }
    let n = n as u32;
    IconPixels {
        width: n,
        height: n,
        rgba: out,
    }
}
