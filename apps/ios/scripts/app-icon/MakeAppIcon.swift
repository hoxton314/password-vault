// Draws the iOS / iPadOS app icon of the L-Icons board ("iOS / iPadOS: 1024 master · default,
// dark, tinted") into PasswordVault/Assets.xcassets/AppIcon.appiconset. Built and run by
// scripts/make-app-icon.sh together with VaultKit/Design/PVPath.swift, so the icon uses exactly
// the mark geometry the app draws (`PVShapes.mark` / `markSmall`, from crates/pvault-ui).
//
// Geometry (board): a 1024 full-bleed tile; the 64-unit mark scaled 10.875 and offset 164, so its
// box is 696 px, centred ("key 68 %"); iOS applies the corner mask, so no rounding here.
// - default: selection-violet tile #262145, accent dot #9D8BFF in the ring, key #ECEEF2; opaque.
// - dark: transparent background, dot #ECEEF2, key accent-hover #B3A5FF.
// - tinted: transparent background, greyscale key (white), no dot; iOS applies the tint.
// Smaller explicit sizes repeat the default; below 64 px the heavier small cut takes over (the
// board: 58 and 40 px use it, 80 px and up the master cut).
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

@main
enum MakeAppIcon {
    struct Look {
        var background: UInt32?
        var key: UInt32
        var dot: UInt32?
    }

    static let defaultLook = Look(background: 0x262145, key: 0xECEEF2, dot: 0x9D8BFF)
    static let darkLook = Look(background: nil, key: 0xB3A5FF, dot: 0xECEEF2)
    static let tintedLook = Look(background: nil, key: 0xFFFFFF, dot: nil)

    /// (points, scale) of Xcode's iOS "All Sizes" app icon set.
    static let sizes: [(String, Int)] = [
        ("20", 2), ("20", 3), ("29", 2), ("29", 3), ("38", 2), ("38", 3), ("40", 2), ("40", 3),
        ("60", 2), ("60", 3), ("64", 2), ("64", 3), ("68", 2), ("76", 2), ("83.5", 2),
    ]

    static func color(_ v: UInt32) -> CGColor {
        CGColor(srgbRed: CGFloat((v >> 16) & 0xFF) / 255, green: CGFloat((v >> 8) & 0xFF) / 255,
                blue: CGFloat(v & 0xFF) / 255, alpha: 1)
    }

    static func render(px: Int, look: Look) -> CGImage {
        let space = CGColorSpace(name: CGColorSpace.sRGB)!
        let info = look.background == nil ? CGImageAlphaInfo.premultipliedLast.rawValue : CGImageAlphaInfo.noneSkipLast.rawValue
        let ctx = CGContext(data: nil, width: px, height: px, bitsPerComponent: 8, bytesPerRow: 0, space: space, bitmapInfo: info)!
        ctx.setShouldAntialias(true)
        if let bg = look.background {
            ctx.setFillColor(color(bg))
            ctx.fill(CGRect(x: 0, y: 0, width: px, height: px))
        }
        // SVG coordinates: y down.
        ctx.translateBy(x: 0, y: CGFloat(px))
        ctx.scaleBy(x: 1, y: -1)
        ctx.scaleBy(x: CGFloat(px) / 1024, y: CGFloat(px) / 1024)
        ctx.translateBy(x: 164, y: 164)
        ctx.scaleBy(x: 10.875, y: 10.875)
        if let dot = look.dot {
            let c = PVShapes.markDotCenter, r = PVShapes.markDotRadius
            ctx.setFillColor(color(dot))
            ctx.fillEllipse(in: CGRect(x: c.x - r, y: c.y - r, width: 2 * r, height: 2 * r))
        }
        ctx.setFillColor(color(look.key))
        ctx.addPath(PVPath.cgPath(px < 64 ? PVShapes.markSmall : PVShapes.mark))
        ctx.fillPath(using: .evenOdd)
        return ctx.makeImage()!
    }

    static func write(_ img: CGImage, to url: URL) {
        let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)!
        CGImageDestinationAddImage(dest, img, nil)
        guard CGImageDestinationFinalize(dest) else { fatalError("can't write \(url.path)") }
    }

    static func main() {
        let args = CommandLine.arguments
        guard args.count == 2 else {
            FileHandle.standardError.write(Data("usage: MakeAppIcon <AppIcon.appiconset>\n".utf8))
            exit(2)
        }
        let dir = URL(fileURLWithPath: args[1], isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var images: [[String: Any]] = []
        for (name, look, appearance) in [("AppIcon-1024.png", defaultLook, nil as String?),
                                         ("AppIcon-1024-dark.png", darkLook, "dark"),
                                         ("AppIcon-1024-tinted.png", tintedLook, "tinted")]
        {
            write(render(px: 1024, look: look), to: dir.appendingPathComponent(name))
            var e: [String: Any] = ["filename": name, "idiom": "universal", "platform": "ios", "size": "1024x1024"]
            if let a = appearance { e["appearances"] = [["appearance": "luminosity", "value": a]] }
            images.append(e)
        }
        for (pt, scale) in sizes {
            let px = Int((Double(pt)! * Double(scale)).rounded())
            let name = "AppIcon-\(pt)@\(scale)x.png"
            write(render(px: px, look: defaultLook), to: dir.appendingPathComponent(name))
            images.append(["filename": name, "idiom": "universal", "platform": "ios", "scale": "\(scale)x", "size": "\(pt)x\(pt)"])
        }
        let contents: [String: Any] = ["images": images, "info": ["author": "xcode", "version": 1]]
        let data = try! JSONSerialization.data(withJSONObject: contents, options: [.prettyPrinted, .sortedKeys])
        try! data.write(to: dir.appendingPathComponent("Contents.json"))
        print("wrote \(images.count) images to \(dir.path)")
    }
}
