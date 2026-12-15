//! A small SVG path-data reader for pvault-ui's own, built-in shapes.
//!
//! The icon set and the mark are SVG path strings. iced's `svg` feature would draw them through
//! resvg, which also brings an SVG text shaper (rustybuzz, unmaintained), raster image decoders and
//! duplicate crates, none of which these fixed strings need. Instead the strings are read here into
//! absolute move / line / cubic / close segments and drawn with iced's `canvas` (lyon). Supported:
//! `M L H V C S A Z` in both absolute and relative forms, implicit repeats, packed numbers
//! (`.75.75`, `0-6`). Elliptical arcs are converted to cubic Béziers (≤ 90° each). Only ever fed
//! the constants in [`crate::icons`]; not a general SVG parser.

/// A point.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct P {
    /// x.
    pub x: f32,
    /// y.
    pub y: f32,
}

impl P {
    /// A point.
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }
}

/// An absolute path segment.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Seg {
    /// Start a subpath.
    Move(P),
    /// Straight line.
    Line(P),
    /// Cubic Bézier: two controls, end.
    Cubic(P, P, P),
    /// Close the subpath.
    Close,
}

/// Why a path string couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

struct Reader<'a> {
    s: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn skip(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b',' | b'\n' | b'\t' | b'\r')
        {
            self.i += 1;
        }
    }

    fn number(&mut self) -> Result<f32, Error> {
        self.skip();
        let start = self.i;
        if self.i < self.s.len() && matches!(self.s[self.i], b'-' | b'+') {
            self.i += 1;
        }
        let mut dot = false;
        let mut digits = false;
        while self.i < self.s.len() {
            match self.s[self.i] {
                b'0'..=b'9' => digits = true,
                b'.' if !dot => dot = true,
                _ => break,
            }
            self.i += 1;
        }
        if self.i < self.s.len() && matches!(self.s[self.i], b'e' | b'E') {
            self.i += 1;
            if self.i < self.s.len() && matches!(self.s[self.i], b'-' | b'+') {
                self.i += 1;
            }
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if !digits {
            return Err(Error(format!("number expected at {start}")));
        }
        std::str::from_utf8(&self.s[start..self.i])
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| Error(format!("bad number at {start}")))
    }

    fn flag(&mut self) -> Result<bool, Error> {
        self.skip();
        match self.s.get(self.i) {
            Some(b'0') => {
                self.i += 1;
                Ok(false)
            }
            Some(b'1') => {
                self.i += 1;
                Ok(true)
            }
            _ => Err(Error(format!("arc flag expected at {}", self.i))),
        }
    }

    fn point(&mut self) -> Result<P, Error> {
        Ok(P::new(self.number()?, self.number()?))
    }
}

/// Reads SVG path data into absolute segments.
pub fn parse(d: &str) -> Result<Vec<Seg>, Error> {
    let mut r = Reader {
        s: d.as_bytes(),
        i: 0,
    };
    let mut out = Vec::new();
    let mut cur = P::new(0.0, 0.0);
    let mut start = cur;
    // The second control point of the last cubic, for `S`.
    let mut last_ctrl: Option<P> = None;
    let mut cmd = 0u8;
    loop {
        r.skip();
        if r.i >= r.s.len() {
            break;
        }
        let c = r.s[r.i];
        if c.is_ascii_alphabetic() {
            cmd = c;
            r.i += 1;
        } else if cmd == 0 || matches!(cmd, b'Z' | b'z') {
            return Err(Error(format!("command expected at {}", r.i)));
        }
        let rel = cmd.is_ascii_lowercase();
        let off = |p: P, cur: P| {
            if rel {
                P::new(p.x + cur.x, p.y + cur.y)
            } else {
                p
            }
        };
        let mut ctrl = None;
        match cmd.to_ascii_uppercase() {
            b'M' => {
                cur = off(r.point()?, cur);
                start = cur;
                out.push(Seg::Move(cur));
                // Further pairs are implicit line-tos.
                cmd = if rel { b'l' } else { b'L' };
            }
            b'L' => {
                cur = off(r.point()?, cur);
                out.push(Seg::Line(cur));
            }
            b'H' => {
                let x = r.number()?;
                cur = P::new(if rel { cur.x + x } else { x }, cur.y);
                out.push(Seg::Line(cur));
            }
            b'V' => {
                let y = r.number()?;
                cur = P::new(cur.x, if rel { cur.y + y } else { y });
                out.push(Seg::Line(cur));
            }
            b'C' => {
                let a = off(r.point()?, cur);
                let b = off(r.point()?, cur);
                let e = off(r.point()?, cur);
                out.push(Seg::Cubic(a, b, e));
                ctrl = Some(b);
                cur = e;
            }
            b'S' => {
                let a = match last_ctrl {
                    Some(p) => P::new(2.0 * cur.x - p.x, 2.0 * cur.y - p.y),
                    None => cur,
                };
                let b = off(r.point()?, cur);
                let e = off(r.point()?, cur);
                out.push(Seg::Cubic(a, b, e));
                ctrl = Some(b);
                cur = e;
            }
            b'A' => {
                let rx = r.number()?;
                let ry = r.number()?;
                let rot = r.number()?;
                let large = r.flag()?;
                let sweep = r.flag()?;
                let e = off(r.point()?, cur);
                for (a, b, to) in arc_to_cubics(cur, rx, ry, rot, large, sweep, e) {
                    out.push(Seg::Cubic(a, b, to));
                }
                cur = e;
            }
            b'Z' => {
                out.push(Seg::Close);
                cur = start;
            }
            other => {
                return Err(Error(format!(
                    "unsupported command {:?}",
                    char::from(other)
                )));
            }
        }
        last_ctrl = ctrl;
    }
    Ok(out)
}

/// An SVG endpoint arc from `p0` to `p1` as cubic Béziers (W3C SVG 1.1 F.6.5 / F.6.6).
pub fn arc_to_cubics(
    p0: P,
    rx: f32,
    ry: f32,
    x_rot_deg: f32,
    large: bool,
    sweep: bool,
    p1: P,
) -> Vec<(P, P, P)> {
    let (mut rx, mut ry) = (f64::from(rx.abs()), f64::from(ry.abs()));
    if (p0.x - p1.x).abs() < 1e-6 && (p0.y - p1.y).abs() < 1e-6 {
        return Vec::new();
    }
    if rx == 0.0 || ry == 0.0 {
        return vec![(p0, p1, p1)];
    }
    let phi = f64::from(x_rot_deg).to_radians();
    let (sin_phi, cos_phi) = phi.sin_cos();
    let (x0, y0, x1, y1) = (
        f64::from(p0.x),
        f64::from(p0.y),
        f64::from(p1.x),
        f64::from(p1.y),
    );
    let dx = (x0 - x1) / 2.0;
    let dy = (y0 - y1) / 2.0;
    let x1p = cos_phi * dx + sin_phi * dy;
    let y1p = -sin_phi * dx + cos_phi * dy;
    // Scale radii up if they can't reach.
    let lambda = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry);
    if lambda > 1.0 {
        let s = lambda.sqrt();
        rx *= s;
        ry *= s;
    }
    let num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p;
    let den = rx * rx * y1p * y1p + ry * ry * x1p * x1p;
    let mut coef = (num / den).max(0.0).sqrt();
    if large == sweep {
        coef = -coef;
    }
    let cxp = coef * rx * y1p / ry;
    let cyp = -coef * ry * x1p / rx;
    let cx = cos_phi * cxp - sin_phi * cyp + (x0 + x1) / 2.0;
    let cy = sin_phi * cxp + cos_phi * cyp + (y0 + y1) / 2.0;
    let angle = |ux: f64, uy: f64, vx: f64, vy: f64| (ux * vy - uy * vx).atan2(ux * vx + uy * vy);
    let theta1 = angle(1.0, 0.0, (x1p - cxp) / rx, (y1p - cyp) / ry);
    let mut dtheta = angle(
        (x1p - cxp) / rx,
        (y1p - cyp) / ry,
        (-x1p - cxp) / rx,
        (-y1p - cyp) / ry,
    );
    if !sweep && dtheta > 0.0 {
        dtheta -= std::f64::consts::TAU;
    } else if sweep && dtheta < 0.0 {
        dtheta += std::f64::consts::TAU;
    }
    let mut out = ellipse_cubics(cx, cy, rx, ry, phi, theta1, dtheta);
    // Land exactly on the endpoint.
    if let Some(last) = out.last_mut() {
        last.2 = p1;
    }
    out
}

/// An elliptical arc (centre form) as cubic Béziers of at most 90° each.
fn ellipse_cubics(
    cx: f64,
    cy: f64,
    rx: f64,
    ry: f64,
    phi: f64,
    theta1: f64,
    dtheta: f64,
) -> Vec<(P, P, P)> {
    let n = (dtheta.abs() / std::f64::consts::FRAC_PI_2).ceil().max(1.0) as usize;
    let step = dtheta / n as f64;
    let k = 4.0 / 3.0 * (step / 4.0).tan();
    let (sin_phi, cos_phi) = phi.sin_cos();
    let map = |x: f64, y: f64| {
        P::new(
            (cx + cos_phi * x - sin_phi * y) as f32,
            (cy + sin_phi * x + cos_phi * y) as f32,
        )
    };
    let mut out = Vec::with_capacity(n);
    let mut t = theta1;
    for _ in 0..n {
        let (s1, c1) = t.sin_cos();
        let (s2, c2) = (t + step).sin_cos();
        let a = map(rx * (c1 - k * s1), ry * (s1 + k * c1));
        let b = map(rx * (c2 + k * s2), ry * (s2 - k * c2));
        let e = map(rx * c2, ry * s2);
        out.push((a, b, e));
        t += step;
    }
    out
}

/// A circular arc from `start` sweeping `sweep` radians (clockwise on screen when positive), as a
/// move plus cubics. Angles: 0 = 3 o'clock.
pub fn circle_arc(c: P, r: f32, start: f32, sweep: f32) -> Vec<Seg> {
    let (cx, cy, r) = (f64::from(c.x), f64::from(c.y), f64::from(r));
    let start = f64::from(start);
    let p0 = P::new((cx + r * start.cos()) as f32, (cy + r * start.sin()) as f32);
    let mut out = vec![Seg::Move(p0)];
    out.extend(
        ellipse_cubics(cx, cy, r, r, 0.0, start, f64::from(sweep))
            .into_iter()
            .map(|(a, b, e)| Seg::Cubic(a, b, e)),
    );
    out
}

/// A full circle (closed).
pub fn circle(c: P, r: f32) -> Vec<Seg> {
    let mut v = circle_arc(c, r, 0.0, std::f32::consts::TAU);
    v.push(Seg::Close);
    v
}

/// A rectangle with corner radius `r` (closed).
pub fn rounded_rect(x: f32, y: f32, w: f32, h: f32, r: f32) -> Vec<Seg> {
    let d = format!(
        "M{} {y}H{}A{r} {r} 0 0 1 {} {}V{}A{r} {r} 0 0 1 {} {}H{}A{r} {r} 0 0 1 {x} {}V{}A{r} {r} 0 0 1 {} {y}Z",
        x + r,
        x + w - r,
        x + w,
        y + r,
        y + h - r,
        x + w - r,
        y + h,
        x + r,
        y + h - r,
        y + r,
        x + r,
    );
    parse(&d).unwrap_or_default()
}

/// A closed polygon.
pub fn polygon(points: &[P]) -> Vec<Seg> {
    let mut v = Vec::with_capacity(points.len() + 1);
    for (i, p) in points.iter().enumerate() {
        v.push(if i == 0 { Seg::Move(*p) } else { Seg::Line(*p) });
    }
    v.push(Seg::Close);
    v
}

/// The outline of a two-segment polyline `a → b → c` stroked `width` wide with butt caps and a
/// miter join, as a closed polygon (for cut-outs filled with the even-odd rule).
pub fn stroke_outline(a: P, b: P, c: P, width: f32) -> Vec<Seg> {
    let h = width / 2.0;
    let unit = |p: P, q: P| {
        let (dx, dy) = (q.x - p.x, q.y - p.y);
        let l = (dx * dx + dy * dy).sqrt();
        P::new(dx / l, dy / l)
    };
    let (d1, d2) = (unit(a, b), unit(b, c));
    let (n1, n2) = (P::new(-d1.y, d1.x), P::new(-d2.y, d2.x));
    // Where the two offset lines meet (miter).
    let join = |s: f32| {
        let p = P::new(a.x + s * h * n1.x, a.y + s * h * n1.y);
        let q = P::new(b.x + s * h * n2.x, b.y + s * h * n2.y);
        // p + t d1 = q + u d2
        let det = d1.x * (-d2.y) - d1.y * (-d2.x);
        let t = ((q.x - p.x) * (-d2.y) - (q.y - p.y) * (-d2.x)) / det;
        P::new(p.x + t * d1.x, p.y + t * d1.y)
    };
    let off = |p: P, n: P, s: f32| P::new(p.x + s * h * n.x, p.y + s * h * n.y);
    polygon(&[
        off(a, n1, 1.0),
        join(1.0),
        off(c, n2, 1.0),
        off(c, n2, -1.0),
        join(-1.0),
        off(a, n1, -1.0),
    ])
}

/// An "×" of two bars `half_len` long from `centre` along the diagonals, `width` wide, as one
/// 12-point outline (so an even-odd fill cuts it out cleanly where the bars cross).
pub fn cross(centre: P, half_len: f32, width: f32) -> Vec<Seg> {
    let (l, w) = (half_len, width / 2.0);
    let pts = [
        (l, w),
        (w, w),
        (w, l),
        (-w, l),
        (-w, w),
        (-l, w),
        (-l, -w),
        (-w, -w),
        (-w, -l),
        (w, -l),
        (w, -w),
        (l, -w),
    ];
    let (s, c) = std::f32::consts::FRAC_PI_4.sin_cos();
    let rotated: Vec<P> = pts
        .iter()
        .map(|&(u, v)| P::new(centre.x + c * u - s * v, centre.y + s * u + c * v))
        .collect();
    polygon(&rotated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: P, b: P) -> bool {
        (a.x - b.x).abs() < 1e-3 && (a.y - b.y).abs() < 1e-3
    }

    #[test]
    fn reads_packed_numbers_and_relative_commands() {
        let v = parse("M6.25 7a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0Z").unwrap();
        assert_eq!(v[0], Seg::Move(P::new(6.25, 7.0)));
        // Two half circles, each ≤ 90° pieces, back at the start, then close.
        let Seg::Cubic(_, _, mid) = v[1] else {
            panic!("{v:?}")
        };
        assert!(
            close(mid, P::new(7.0, 7.75)) || close(mid, P::new(7.0, 6.25)),
            "{mid:?}"
        );
        assert!(matches!(v.last(), Some(Seg::Close)));
        let v = parse("M3 3h14v14H3ZM7 7l6 6").unwrap();
        assert_eq!(v[1], Seg::Line(P::new(17.0, 3.0)));
        assert_eq!(v[2], Seg::Line(P::new(17.0, 17.0)));
        assert_eq!(v[6], Seg::Line(P::new(13.0, 13.0)));
    }

    #[test]
    fn implicit_lines_after_move() {
        let v = parse("M8 1.5 15.5 14.5H.5Z").unwrap();
        assert_eq!(v[1], Seg::Line(P::new(15.5, 14.5)));
        assert_eq!(v[2], Seg::Line(P::new(0.5, 14.5)));
    }

    #[test]
    fn smooth_cubic_reflects_the_control() {
        let v = parse("M1.75 10S4.75 4.5 10 4.5 18.25 10 18.25 10").unwrap();
        let Seg::Cubic(a, _, e) = v[2] else { panic!() };
        assert!(close(a, P::new(15.25, 4.5)), "{a:?}");
        assert!(close(e, P::new(18.25, 10.0)));
    }

    #[test]
    fn arcs_end_where_they_should() {
        // Half circle from (0,0) to (2,0) with r = 1: passes (1, ±1).
        let c = arc_to_cubics(
            P::new(0.0, 0.0),
            1.0,
            1.0,
            0.0,
            false,
            true,
            P::new(2.0, 0.0),
        );
        assert_eq!(c.len(), 2);
        assert!(close(c[0].2, P::new(1.0, -1.0)), "{:?}", c[0].2);
        assert!(close(c[1].2, P::new(2.0, 0.0)));
    }

    #[test]
    fn rejects_unsupported_input() {
        assert!(parse("M0 0Q1 1 2 2").is_err());
        assert!(parse("0 0").is_err());
        assert!(parse("M0 0A1 1 0 2 0 1 1").is_err());
    }
}
