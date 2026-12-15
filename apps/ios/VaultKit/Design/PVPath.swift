import CoreGraphics
import Foundation

/// A small SVG path-data reader for the design's own, fixed shapes (the icon set, the key mark),
/// the Swift twin of `crates/pvault-ui/src/path.rs`. Reads `M L H V C S A Z` in absolute and
/// relative forms, implicit repeats and packed numbers (`.75.75`, `0-6`, packed arc flags) into a
/// `CGPath`; elliptical arcs become cubic Béziers (≤ 90° each, SVG 1.1 F.6.5). Only ever fed the
/// constants in `PVShapes`; not a general SVG parser.
///
/// CoreGraphics only (no UIKit / SwiftUI), so `scripts/make-app-icon.swift` compiles it on macOS
/// and draws the app icon with exactly the geometry the app draws.
public enum PVPath {
    public struct ParseError: Error, Equatable {
        public let message: String
    }

    private static let lock = NSLock()
    private static var cache: [String: CGPath] = [:]

    /// The path for `d` (cached), or an empty path if it can't be read.
    public static func cgPath(_ d: String) -> CGPath {
        lock.lock()
        if let p = cache[d] {
            lock.unlock()
            return p
        }
        lock.unlock()
        let p = (try? parse(d)) ?? CGMutablePath()
        lock.lock()
        cache[d] = p
        lock.unlock()
        return p
    }

    /// Reads `d` into a path in the data's own units.
    public static func parse(_ d: String) throws -> CGPath {
        var r = Reader(Array(d.utf8))
        let path = CGMutablePath()
        var cur = CGPoint.zero
        var start = CGPoint.zero
        var lastCubicCtrl: CGPoint?
        var cmd: UInt8 = 0
        while true {
            r.skip()
            if r.atEnd { break }
            if let c = r.peekCommand() {
                cmd = c
                r.i += 1
            } else if cmd == 0 {
                throw ParseError(message: "path must start with a command")
            } else if cmd == UInt8(ascii: "M") {
                cmd = UInt8(ascii: "L") // implicit repeat after a move is a line
            } else if cmd == UInt8(ascii: "m") {
                cmd = UInt8(ascii: "l")
            }
            let rel = cmd >= UInt8(ascii: "a")
            let base = rel ? cur : .zero
            switch cmd | 0x20 { // lower-cased
            case UInt8(ascii: "m"):
                let p = try CGPoint(x: base.x + r.number(), y: base.y + r.number())
                path.move(to: p)
                cur = p
                start = p
                lastCubicCtrl = nil
            case UInt8(ascii: "l"):
                let p = try CGPoint(x: base.x + r.number(), y: base.y + r.number())
                path.addLine(to: p)
                cur = p
                lastCubicCtrl = nil
            case UInt8(ascii: "h"):
                let p = try CGPoint(x: base.x + r.number(), y: cur.y)
                path.addLine(to: p)
                cur = p
                lastCubicCtrl = nil
            case UInt8(ascii: "v"):
                let p = try CGPoint(x: cur.x, y: base.y + r.number())
                path.addLine(to: p)
                cur = p
                lastCubicCtrl = nil
            case UInt8(ascii: "c"):
                let c1 = try CGPoint(x: base.x + r.number(), y: base.y + r.number())
                let c2 = try CGPoint(x: base.x + r.number(), y: base.y + r.number())
                let p = try CGPoint(x: base.x + r.number(), y: base.y + r.number())
                path.addCurve(to: p, control1: c1, control2: c2)
                cur = p
                lastCubicCtrl = c2
            case UInt8(ascii: "s"):
                let c1 = lastCubicCtrl.map { CGPoint(x: 2 * cur.x - $0.x, y: 2 * cur.y - $0.y) } ?? cur
                let c2 = try CGPoint(x: base.x + r.number(), y: base.y + r.number())
                let p = try CGPoint(x: base.x + r.number(), y: base.y + r.number())
                path.addCurve(to: p, control1: c1, control2: c2)
                cur = p
                lastCubicCtrl = c2
            case UInt8(ascii: "a"):
                let rx = try r.number(), ry = try r.number(), rot = try r.number()
                let large = try r.flag(), sweep = try r.flag()
                let p = try CGPoint(x: base.x + r.number(), y: base.y + r.number())
                addArc(path, from: cur, rx: rx, ry: ry, rotationDeg: rot, large: large, sweep: sweep, to: p)
                cur = p
                lastCubicCtrl = nil
            case UInt8(ascii: "z"):
                path.closeSubpath()
                cur = start
                lastCubicCtrl = nil
                cmd = 0 // a number right after Z is an error
            default:
                throw ParseError(message: "unsupported command \(Character(Unicode.Scalar(cmd)))")
            }
        }
        return path
    }

    /// SVG 1.1 F.6.5: endpoint → centre parameterisation, then ≤ 90° cubic segments.
    static func addArc(_ path: CGMutablePath, from p0: CGPoint, rx rx0: CGFloat, ry ry0: CGFloat, rotationDeg: CGFloat,
                       large: Bool, sweep: Bool, to p1: CGPoint)
    {
        if p0 == p1 { return }
        var rx = abs(rx0), ry = abs(ry0)
        if rx == 0 || ry == 0 {
            path.addLine(to: p1)
            return
        }
        let phi = rotationDeg * .pi / 180
        let cosP = cos(phi), sinP = sin(phi)
        let dx = (p0.x - p1.x) / 2, dy = (p0.y - p1.y) / 2
        let x1 = cosP * dx + sinP * dy
        let y1 = -sinP * dx + cosP * dy
        let lambda = (x1 * x1) / (rx * rx) + (y1 * y1) / (ry * ry)
        if lambda > 1 {
            rx *= lambda.squareRoot()
            ry *= lambda.squareRoot()
        }
        let num = rx * rx * ry * ry - rx * rx * y1 * y1 - ry * ry * x1 * x1
        let den = rx * rx * y1 * y1 + ry * ry * x1 * x1
        let coef = (den == 0 ? 0 : max(0, num / den).squareRoot()) * (large == sweep ? -1 : 1)
        let cxp = coef * rx * y1 / ry
        let cyp = -coef * ry * x1 / rx
        let cx = cosP * cxp - sinP * cyp + (p0.x + p1.x) / 2
        let cy = sinP * cxp + cosP * cyp + (p0.y + p1.y) / 2
        func angle(_ ux: CGFloat, _ uy: CGFloat, _ vx: CGFloat, _ vy: CGFloat) -> CGFloat {
            atan2(ux * vy - uy * vx, ux * vx + uy * vy)
        }
        let ux = (x1 - cxp) / rx, uy = (y1 - cyp) / ry
        let vx = (-x1 - cxp) / rx, vy = (-y1 - cyp) / ry
        let theta1 = angle(1, 0, ux, uy)
        var dtheta = angle(ux, uy, vx, vy)
        if !sweep, dtheta > 0 { dtheta -= 2 * .pi }
        if sweep, dtheta < 0 { dtheta += 2 * .pi }
        let n = max(1, Int((abs(dtheta) / (.pi / 2)).rounded(.up)))
        let delta = dtheta / CGFloat(n)
        let t = 4.0 / 3.0 * tan(delta / 4)
        func map(_ u: CGFloat, _ v: CGFloat) -> CGPoint {
            CGPoint(x: cx + rx * cosP * u - ry * sinP * v, y: cy + rx * sinP * u + ry * cosP * v)
        }
        for i in 0 ..< n {
            let a1 = theta1 + CGFloat(i) * delta
            let a2 = a1 + delta
            let c1 = map(cos(a1) - t * sin(a1), sin(a1) + t * cos(a1))
            let c2 = map(cos(a2) + t * sin(a2), sin(a2) - t * cos(a2))
            let end = i == n - 1 ? p1 : map(cos(a2), sin(a2))
            path.addCurve(to: end, control1: c1, control2: c2)
        }
    }

    struct Reader {
        let s: [UInt8]
        var i = 0
        init(_ s: [UInt8]) { self.s = s }

        var atEnd: Bool { i >= s.count }

        mutating func skip() {
            while i < s.count, s[i] == 0x20 || s[i] == 0x2C || s[i] == 0x0A || s[i] == 0x09 || s[i] == 0x0D {
                i += 1
            }
        }

        func peekCommand() -> UInt8? {
            guard i < s.count else { return nil }
            let c = s[i]
            return "MmLlHhVvCcSsAaZz".utf8.contains(c) ? c : nil
        }

        mutating func number() throws -> CGFloat {
            skip()
            let startI = i
            if i < s.count, s[i] == UInt8(ascii: "-") || s[i] == UInt8(ascii: "+") { i += 1 }
            var dot = false
            var digits = 0
            while i < s.count {
                let c = s[i]
                if c >= 0x30, c <= 0x39 {
                    digits += 1
                    i += 1
                } else if c == UInt8(ascii: "."), !dot {
                    dot = true
                    i += 1
                } else {
                    break
                }
            }
            if i < s.count, s[i] == UInt8(ascii: "e") || s[i] == UInt8(ascii: "E") {
                i += 1
                if i < s.count, s[i] == UInt8(ascii: "-") || s[i] == UInt8(ascii: "+") { i += 1 }
                while i < s.count, s[i] >= 0x30, s[i] <= 0x39 { i += 1 }
            }
            guard digits > 0, let v = Double(String(decoding: s[startI ..< i], as: UTF8.self)) else {
                throw ParseError(message: "expected a number at \(startI)")
            }
            return CGFloat(v)
        }

        /// An arc flag: one `0` or `1`, which may be packed against the next value.
        mutating func flag() throws -> Bool {
            skip()
            guard i < s.count, s[i] == UInt8(ascii: "0") || s[i] == UInt8(ascii: "1") else {
                throw ParseError(message: "expected an arc flag at \(i)")
            }
            defer { i += 1 }
            return s[i] == UInt8(ascii: "1")
        }
    }
}

/// The design's fixed shapes: the key mark (64-unit grid, C-Mark) and the icon set (20-unit grid,
/// L-Components), copied from `crates/pvault-ui/src/icons.rs` (`MARK_PATH`, `MARK_SMALL_PATH`,
/// `Icon::path`). Keep them in step with that file.
public enum PVShapes {
    /// The key mark, master cut (24 px and above).
    public static let mark = "M12.43 5.0A11.47 11.47 0 0 1 28.65 5.0L35.12 11.47A2.79 2.79 0 0 1 35.12 15.41L32.76 17.78A1.67 1.67 0 0 0 32.76 20.14L58.64 46.03A1.34 1.34 0 0 1 59.0 47.28L56.99 55.99A1.34 1.34 0 0 1 55.99 56.99L47.28 59.0A1.34 1.34 0 0 1 46.03 58.64L43.71 56.32A0.89 0.89 0 0 1 43.46 55.58L44.43 48.1A0.89 0.89 0 0 0 43.43 47.1L35.95 48.07A0.89 0.89 0 0 1 35.21 47.82L34.22 46.83A0.89 0.89 0 0 1 33.96 46.16L34.29 39.26A0.89 0.89 0 0 0 33.35 38.32L26.45 38.65A0.89 0.89 0 0 1 25.78 38.39L20.14 32.76A1.67 1.67 0 0 0 17.78 32.76L15.41 35.12A2.79 2.79 0 0 1 11.47 35.12L5.0 28.65A11.47 11.47 0 0 1 5.0 12.43ZM21.33 21.33A6.13 6.13 0 1 0 12.65 12.65A6.13 6.13 0 1 0 21.33 21.33Z"

    /// The heavier small cut (20 px and below).
    public static let markSmall = "M12.64 1.0A13.02 13.02 0 0 1 31.05 1.0L38.28 8.23A3.32 3.32 0 0 1 38.28 12.93L35.46 15.74A1.99 1.99 0 0 0 35.46 18.56L62.56 45.66A1.59 1.59 0 0 1 63.0 47.1L60.56 59.31A1.59 1.59 0 0 1 59.31 60.56L47.1 63.0A1.59 1.59 0 0 1 45.66 62.56L44.31 61.21A1.06 1.06 0 0 1 44.02 60.27L45.98 49.66A1.06 1.06 0 0 0 44.74 48.42L34.14 50.39A1.06 1.06 0 0 1 33.19 50.09L31.63 48.53A1.06 1.06 0 0 1 31.33 47.6L32.87 38.34A1.06 1.06 0 0 0 31.65 37.12L22.39 38.66A1.06 1.06 0 0 1 21.46 38.36L18.56 35.46A1.99 1.99 0 0 0 15.74 35.46L12.93 38.28A3.32 3.32 0 0 1 8.23 38.28L1.0 31.05A13.02 13.02 0 0 1 1.0 12.64ZM22.32 22.32A7.97 7.97 0 1 0 11.05 11.05A7.97 7.97 0 1 0 22.32 22.32Z"

    /// The accent dot that sits in the key's ring on the app icon and the privacy cover.
    public static let markDotCenter = CGPoint(x: 16.99, y: 16.99)
    public static let markDotRadius: CGFloat = 6.5

    /// The icon set (only the icons the iOS screens use).
    public enum Icon: String, CaseIterable, Sendable {
        case login, note, card, identity, sshKey, keyring, passkey, totp, copy, reveal, hide, generate, edit,
             delete, add, search, lock, settings, devices, securityKey, history, menu, more, close, check,
             chevronRight, attention, rotate, online, offline, recovery, fork, attach, qr, back

        public var d: String {
            switch self {
            case .login: return "M6 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM9 10h8.25M14.25 10v3M17 10v2"
            case .note: return "M5 2.75h7l3.25 3.25V17.25H5ZM12 2.75V6h3.25M7.75 10h4.5M7.75 13h4.5"
            case .card: return "M2.75 5h14.5v10H2.75ZM2.75 8.25h14.5M5.5 12.25h3"
            case .identity: return "M10 9.25a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM4 17c.8-3.2 3.1-5 6-5s5.2 1.8 6 5"
            case .sshKey: return "M2.75 3.75h14.5v12.5H2.75ZM6 8l2.5 2L6 12M10.5 12.5H14"
            case .keyring: return "M2.75 9a3.25 3.25 0 1 0 6.5 0 3.25 3.25 0 1 0-6.5 0ZM10.75 11a3.25 3.25 0 1 0 6.5 0 3.25 3.25 0 1 0-6.5 0Z"
            case .passkey: return "M7.5 8.75a2.75 2.75 0 1 0 0-5.5 2.75 2.75 0 0 0 0 5.5ZM2.75 16.5c.6-2.8 2.4-4.5 4.75-4.5 1 0 1.9.3 2.6.8M14.5 12.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM14.5 12.5v4.75M14.5 15h1.75"
            case .totp: return "M10 17.25a7.25 7.25 0 1 0 0-14.5 7.25 7.25 0 0 0 0 14.5ZM10 6v4l2.75 1.75"
            case .copy: return "M7 7h10.25v10.25H7ZM13 7V2.75H2.75V13H7"
            case .reveal: return "M1.75 10S4.75 4.5 10 4.5 18.25 10 18.25 10 15.25 15.5 10 15.5 1.75 10 1.75 10ZM10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z"
            case .hide: return "M1.75 10S4.75 4.5 10 4.5 18.25 10 18.25 10 15.25 15.5 10 15.5 1.75 10 1.75 10ZM10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM3 3l14 14"
            case .generate: return "M3.25 3.25h13.5v13.5H3.25ZM6.25 7a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM12.25 7a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM9.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM6.25 13a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM12.25 13a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0Z"
            case .edit: return "M12.75 3.75l3.5 3.5L7.5 16H4v-3.5ZM10.75 5.75l3.5 3.5"
            case .delete: return "M3.5 5.5h13M8 5.5V3.25h4V5.5M5.25 5.5l.75 11.25h8l.75-11.25M8.5 8.75v5M11.5 8.75v5"
            case .add: return "M10 3.5v13M3.5 10h13"
            case .search: return "M8.75 14.5a5.75 5.75 0 1 0 0-11.5 5.75 5.75 0 0 0 0 11.5ZM13 13l4.25 4.25"
            case .lock: return "M4.25 9h11.5v8.25H4.25ZM6.75 9V6.25a3.25 3.25 0 0 1 6.5 0V9"
            case .settings: return "M3 5.5h8M14.5 5.5H17M3 14.5h2.5M9 14.5h8M12.75 3.5v4M7.25 12.5v4"
            case .devices: return "M2.75 4h10.5v8H2.75ZM1.5 15h12.75M15.5 7.5h3v8.75h-3Z"
            case .securityKey: return "M5.75 2.75h8.5v10h-8.5ZM7.5 12.75v4.5h5v-4.5M10 8.75a1.75 1.75 0 1 0 0-3.5 1.75 1.75 0 0 0 0 3.5Z"
            case .history: return "M3 10a7 7 0 1 0 2.05-4.95M3 3v3.5h3.5M10 6.5V10l2.5 1.5"
            case .menu: return "M3.25 5.5h13.5M3.25 10h13.5M3.25 14.5h13.5"
            case .more: return "M4.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM9.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM14.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0Z"
            case .close: return "M4.5 4.5l11 11M15.5 4.5l-11 11"
            case .check: return "M4 10.5l3.75 3.75L16 6"
            case .chevronRight: return "M8 5.5 12.5 10 8 14.5"
            case .attention: return "M10 2.75 17.75 16.5H2.25ZM10 8v3.75M10 14v.01"
            case .rotate: return "M16.5 7.5A7 7 0 0 0 3.6 6.5M3.5 12.5a7 7 0 0 0 12.9 1M3.25 3v3.75H7M16.75 17v-3.75H13"
            case .online: return "M2.75 7.5a10.5 10.5 0 0 1 14.5 0M5.5 10.75a6.5 6.5 0 0 1 9 0M8.5 13.75a2.25 2.25 0 0 1 3 0M9.25 16.5a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0Z"
            case .offline: return "M2.75 7.5a10.5 10.5 0 0 1 14.5 0M5.5 10.75a6.5 6.5 0 0 1 9 0M8.5 13.75a2.25 2.25 0 0 1 3 0M3 3l14 14"
            case .recovery: return "M10 17.25a7.25 7.25 0 1 0 0-14.5 7.25 7.25 0 0 0 0 14.5ZM10 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM4.9 4.9l2.95 2.95M15.1 4.9l-2.95 2.95M4.9 15.1l2.95-2.95M15.1 15.1l-2.95-2.95"
            case .fork: return "M6 2.75v4.5a3 3 0 0 0 3 3h2a3 3 0 0 0 3-3v-4.5M10 10.25v7"
            case .attach: return "M14.5 9.5 9.25 14.75a3.2 3.2 0 0 1-4.5-4.5l6.25-6.25a2.1 2.1 0 0 1 3 3L7.75 13.25a1 1 0 0 1-1.5-1.5L11.5 6.5"
            case .qr: return "M3 3h5v5H3ZM12 3h5v5h-5ZM3 12h5v5H3ZM12 12h2v2h-2ZM15.5 15.5h1.5v1.5h-1.5Z"
            // The boards' back chevron (M-iPhone detail header), not in the 45-icon set.
            case .back: return "M12 5 7 10l5 5"
            }
        }
    }
}
