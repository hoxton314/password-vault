// Item icons (data-model §17): the straight → premultiplied conversion, the RAM cache's fallback
// rules, and where icons may show (never on a security surface).
import Compression
import CoreGraphics
import XCTest
@testable import PasswordVault
@testable import VaultKit

final class ItemIconTests: XCTestCase {
    // MARK: pixels

    /// The core's RGBA is straight alpha; Core Graphics draws premultiplied: half-transparent red
    /// becomes (128, 0, 0, 128), opaque stays, transparent goes to zero.
    func testPremultiplies() {
        XCTAssertEqual(IconRaster.premultiplied([255, 0, 0, 128]), [128, 0, 0, 128])
        XCTAssertEqual(IconRaster.premultiplied([200, 100, 50, 255]), [200, 100, 50, 255])
        XCTAssertEqual(IconRaster.premultiplied([171, 205, 239, 0]), [0, 0, 0, 0])
        XCTAssertEqual(IconRaster.premultiplied([255, 255, 255, 1]), [1, 1, 1, 1])
    }

    /// Exactly the shapes the core hands out: square 64 (stored) or 32 (legacy), `w·h·4` bytes.
    func testOnlyCoreShapesAreDrawn() {
        XCTAssertNotNil(IconRaster.cgImage(width: 64, height: 64, rgba: [UInt8](repeating: 9, count: 64 * 64 * 4)))
        XCTAssertNotNil(IconRaster.cgImage(width: 32, height: 32, rgba: [UInt8](repeating: 9, count: 32 * 32 * 4)))
        XCTAssertNotNil(IconRaster.cgImage(Self.icon()))
        XCTAssertNotNil(IconRaster.cgImage(Self.icon(32)))
        for (w, h) in [(48, 48), (128, 128), (16, 16), (1, 1), (64, 32), (32, 64), (0, 0), (65, 65)] {
            XCTAssertNil(IconRaster.cgImage(width: w, height: h, rgba: [UInt8](repeating: 9, count: w * h * 4)), "\(w)×\(h)")
            XCTAssertNil(IconRaster.cgImage(IconImage(width: UInt32(w), height: UInt32(h), rgba: Data(count: w * h * 4))), "\(w)×\(h)")
        }
        // Wrong length for a valid size.
        XCTAssertNil(IconRaster.cgImage(width: 64, height: 64, rgba: [UInt8](repeating: 9, count: 64 * 64 * 4 - 1)))
        XCTAssertNil(IconRaster.cgImage(width: 64, height: 64, rgba: [UInt8](repeating: 9, count: 64 * 64 * 4 + 4)))
        XCTAssertNil(IconRaster.cgImage(width: 32, height: 32, rgba: [UInt8](repeating: 9, count: 64 * 64 * 4)))
        XCTAssertNil(IconRaster.cgImage(IconImage(width: 64, height: 64, rgba: Data(count: 32 * 32 * 4))))
        XCTAssertNil(IconRaster.cgImage(width: -64, height: -64, rgba: [UInt8](repeating: 9, count: 64 * 64 * 4)))
        // Sizes that would overflow never reach the conversion.
        XCTAssertNil(IconRaster.cgImage(IconImage(width: .max, height: .max, rgba: Data(count: 4))))
        XCTAssertNil(IconRaster.cgImage(IconImage(width: .max, height: 1, rgba: Data(count: 4))))
    }

    /// A real stored 64×64 icon through the core (`iconDecode`), then drawn back out of the CGImage
    /// at its own size: each pixel is the core's colour premultiplied by its alpha.
    func testCoreIconDrawsPixelForPixel() throws {
        let side = 64
        var rgba = [UInt8](repeating: 0, count: side * side * 4)
        for i in 0 ..< rgba.count { rgba[i] = i % 4 == 3 ? (i / 4 % 2 == 0 ? 255 : 128) : UInt8(i % 251) }
        let png = Self.pngIcon(side, rgba)
        XCTAssertLessThanOrEqual(png.count, 12 * 1024, "fixture fits the stored cap")
        let decoded = try iconDecode(png: png)
        XCTAssertEqual(decoded.width, 64)
        XCTAssertEqual(decoded.height, 64)
        XCTAssertEqual([UInt8](decoded.rgba), rgba) // straight alpha out of the core
        let img = try XCTUnwrap(IconRaster.cgImage(decoded))
        XCTAssertEqual(img.width, 64)
        XCTAssertEqual(img.alphaInfo, .premultipliedLast)
        var back = [UInt8](repeating: 0, count: side * side * 4)
        let ctx = try XCTUnwrap(CGContext(data: &back, width: side, height: side, bitsPerComponent: 8, bytesPerRow: side * 4,
                                          space: CGColorSpace(name: CGColorSpace.sRGB)!,
                                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
        ctx.draw(img, in: CGRect(x: 0, y: 0, width: side, height: side))
        let want = IconRaster.premultiplied(rgba)
        for i in [0, 4, 37 * 4, 37 * 4 + 1, 37 * 4 + 3, (64 * 33 + 17) * 4 + 2, 4095 * 4 + 2] {
            XCTAssertEqual(Int(back[i]), Int(want[i]), accuracy: 1, "byte \(i)")
        }
        XCTAssertThrowsError(try iconDecode(png: Data([1, 2, 3])))
    }

    /// A legacy 32×32 icon (written before 2026-11-19) still decodes and is drawn (scaled smoothly).
    func testLegacyIconStillDraws() throws {
        var rgba = [UInt8](repeating: 0, count: 32 * 32 * 4)
        for i in 0 ..< rgba.count { rgba[i] = i % 4 == 3 ? 255 : UInt8(i % 199) }
        let decoded = try iconDecode(png: Self.pngIcon(32, rgba))
        XCTAssertEqual(decoded.width, 32)
        XCTAssertEqual(decoded.height, 32)
        XCTAssertEqual([UInt8](decoded.rgba), rgba)
        XCTAssertEqual(try XCTUnwrap(IconRaster.cgImage(decoded)).width, 32)
    }

    // MARK: cache

    @MainActor
    func testFallbackRules() async {
        let cache = ItemIconCache()
        XCTAssertEqual(cache.lookup(nil), .letter) // no icon key: the letter, nothing fetched
        XCTAssertEqual(cache.lookup("k"), .unknown)
        let ok = await cache.load(itemId: "i", key: "k") { _ in Self.icon() }
        XCTAssertNotNil(ok)
        guard case .icon = cache.lookup("k") else { return XCTFail("not cached") }
        // A missing, malformed or failing icon is a remembered miss: the letter, not asked again.
        let none = await cache.load(itemId: "i", key: "none") { _ in nil }
        let bad = await cache.load(itemId: "i", key: "bad") { _ in IconImage(width: 32, height: 32, rgba: Data(count: 3)) }
        let err = await cache.load(itemId: "i", key: "err") { _ in throw PvaultError.Locked(code: "locked", detail: "x") }
        XCTAssertNil(none)
        XCTAssertNil(bad)
        XCTAssertNil(err)
        for k in ["none", "bad", "err"] { XCTAssertEqual(cache.lookup(k), .letter, k) }
        _ = await cache.load(itemId: "i", key: "none") { _ in XCTFail("a miss was fetched again"); return Self.icon() }
        // Lock: everything goes.
        cache.clear()
        XCTAssertEqual(cache.lookup("k"), .unknown)
        XCTAssertEqual(cache.count, 0)
    }

    @MainActor
    func testAFetchRunningAcrossALockIsDropped() async {
        let cache = ItemIconCache()
        let late = Task { await cache.load(itemId: "i", key: "k") { _ in
            try await Task.sleep(nanoseconds: 200_000_000)
            return Self.icon()
        } }
        try? await Task.sleep(nanoseconds: 50_000_000) // the fetch is running
        cache.clear()
        let img = await late.value
        XCTAssertNil(img)
        XCTAssertEqual(cache.lookup("k"), .unknown)
    }

    /// A second row waiting on the first row's fetch gets nothing either when a lock came between.
    @MainActor
    func testASharedFetchAcrossALockIsDropped() async {
        let cache = ItemIconCache()
        let first = Task { await cache.load(itemId: "i", key: "k") { _ in
            try await Task.sleep(nanoseconds: 300_000_000)
            return Self.icon()
        } }
        try? await Task.sleep(nanoseconds: 50_000_000)
        let second = Task { await cache.load(itemId: "i", key: "k") { _ in XCTFail("second fetch"); return Self.icon() } }
        try? await Task.sleep(nanoseconds: 50_000_000)
        cache.clear()
        let a = await first.value
        let b = await second.value
        XCTAssertNil(a)
        XCTAssertNil(b)
        XCTAssertEqual(cache.lookup("k"), .unknown)
    }

    @MainActor
    func testRemovedIconIsForgotten() async {
        let cache = ItemIconCache()
        _ = await cache.load(itemId: "i", key: "k") { _ in Self.icon() }
        _ = await cache.load(itemId: "j", key: "other") { _ in Self.icon() }
        cache.forget("k")
        XCTAssertEqual(cache.lookup("k"), .unknown)
        guard case .icon = cache.lookup("other") else { return XCTFail("other dropped") }
    }

    /// Icon fetch errors: a lost session or a verification failure lock (through the session),
    /// a step for one entry doesn't.
    func testIconErrorsRouteThroughTheLockRules() throws {
        XCTAssertTrue(VaultSession.keepsUnlocked.contains("reauth_required"))
        XCTAssertFalse(VaultSession.keepsUnlocked.contains("locked"))
        let code = try Self.source("PasswordVault/ItemIcons.swift")
        XCTAssertTrue(code.contains("backgroundCallFailed(error, client: client)"))
        XCTAssertFalse(code.contains("try? await client.itemIcon"))
    }

    /// 64×64 images are 16 KiB each: the default cache stays within 16 MiB.
    @MainActor
    func testCacheMemoryIsBounded() async {
        XCTAssertEqual(ItemIconCache.maxImageBytes, 64 * 64 * 4)
        XCTAssertEqual(ItemIconCache.maxTotalBytes, 16 * 1024 * 1024)
        XCTAssertLessThanOrEqual(ItemIconCache.defaultCapacity * ItemIconCache.maxImageBytes, ItemIconCache.maxTotalBytes)
        let cache = ItemIconCache()
        for i in 0 ..< ItemIconCache.defaultCapacity + 20 { _ = await cache.load(itemId: "i\(i)", key: "k\(i)") { _ in Self.icon() } }
        XCTAssertEqual(cache.count, ItemIconCache.defaultCapacity)
        XCTAssertEqual(cache.lookup("k0"), .unknown) // oldest evicted
    }

    @MainActor
    func testBounded() async {
        let cache = ItemIconCache(capacity: 2)
        for k in ["a", "b", "c"] { _ = await cache.load(itemId: k, key: k) { _ in Self.icon() } }
        XCTAssertEqual(cache.count, 2)
        XCTAssertEqual(cache.lookup("a"), .unknown)
    }

    /// Icons are scaled smoothly to device pixels: no nearest-neighbour (or lower-quality) path.
    func testIconsAreNeverScaledWithNearestNeighbour() throws {
        let code = try Self.source("PasswordVault/ItemIcons.swift")
        XCTAssertTrue(code.contains(".interpolation(.high)"))
        XCTAssertTrue(code.contains("shouldInterpolate: true"))
        for bad in [".interpolation(.none)", ".interpolation(.low)", ".interpolation(.medium)", "shouldInterpolate: false",
                    "interpolationQuality = .none", "interpolationQuality = .low", "magnificationFilter", ".nearest"] {
            XCTAssertFalse(code.contains(bad), bad)
        }
        // Every drawn icon image goes through `.interpolation(.high)`.
        XCTAssertEqual(code.components(separatedBy: "Image(decorative:").count, code.components(separatedBy: ".interpolation(.high)").count)
    }

    // MARK: where icons may show

    static let apps = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent() // apps/ios

    static func source(_ path: String) throws -> String {
        guard let s = try? String(contentsOf: apps.appendingPathComponent(path), encoding: .utf8) else {
            throw XCTSkip("\(path) not readable from the simulator here")
        }
        return s
    }

    /// AutoFill (credential and passkey sheets, its unlock and D24 re-auth), unlock, enrolment,
    /// account (devices, keys, pairing), settings: never an icon. VaultKit (shared with the
    /// extension) has no icon code at all.
    func testSecuritySurfacesKeepTheLetterTile() throws {
        let api = try NSRegularExpression(pattern: #"\bItemTile\b|\bitemIcon\b|\biconKey\b|\bItemIconCache\b|\bIconRaster\b|\biconDecode\b"#)
        var files = ["AutoFill/CredentialProviderViewController.swift", "PasswordVault/Views/UnlockView.swift",
                     "PasswordVault/Views/OnboardingView.swift", "PasswordVault/Views/AccountView.swift",
                     "PasswordVault/Views/SettingsView.swift", "PasswordVault/Views/TailscaleView.swift",
                     "PasswordVault/Ceremonies.swift"]
        let kit = Self.apps.appendingPathComponent("VaultKit")
        if let e = FileManager.default.enumerator(atPath: kit.path) {
            for case let p as String in e where p.hasSuffix(".swift") { files.append("VaultKit/\(p)") }
        }
        XCTAssertGreaterThan(files.count, 12)
        for f in files {
            let s = try Self.source(f)
            XCTAssertEqual(api.numberOfMatches(in: s, range: NSRange(s.startIndex..., in: s)), 0, "\(f) may not show item icons")
        }
        XCTAssertTrue(try Self.source("AutoFill/CredentialProviderViewController.swift").contains("PVTile(title: c.summary.title)"))
    }

    /// Only the list row and the item view header draw `ItemTile`.
    func testIconsOnlyInTheListAndHeader() throws {
        let main = try Self.source("PasswordVault/Views/MainView.swift")
        let detail = try Self.source("PasswordVault/Views/ItemDetailView.swift")
        XCTAssertEqual(main.components(separatedBy: "ItemTile(").count - 1, 1)
        XCTAssertEqual(detail.components(separatedBy: "ItemTile(").count - 1, 1)
        for f in ["PasswordVault/Views/ItemEditorView.swift", "PasswordVault/Views/GeneratorView.swift"] {
            XCTAssertFalse(try Self.source(f).contains("ItemTile("), f)
        }
        // RAM only: the icon code never touches files, defaults, the keychain or the identity store.
        let code = try Self.source("PasswordVault/ItemIcons.swift")
        for io in ["FileManager", "UserDefaults", "write(to", "Keychain", "ASCredentialIdentityStore"] {
            XCTAssertFalse(code.contains(io), io)
        }
    }

    // MARK: fixtures

    static func icon(_ side: UInt32 = 64) -> IconImage {
        IconImage(width: side, height: side, rgba: Data(repeating: 0x7F, count: Int(side * side * 4)))
    }

    /// A synthetic stored icon: side×side 8-bit RGBA, one zlib IDAT, no ancillary chunks.
    static func pngIcon(_ side: Int, _ rgba: [UInt8]) -> Data {
        var raw = [UInt8]()
        let row = side * 4
        for y in 0 ..< side {
            raw.append(0)
            raw.append(contentsOf: rgba[(y * row) ..< (y * row + row)])
        }
        var deflated = [UInt8](repeating: 0, count: 65536)
        let n = compression_encode_buffer(&deflated, deflated.count, raw, raw.count, nil, COMPRESSION_ZLIB)
        let adler = adler32(raw)
        let zdata = [0x78, 0x9C] + Array(deflated[0 ..< n]) + be(adler)
        var out = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        func chunk(_ type: String, _ data: [UInt8]) {
            let td = Array(type.utf8) + data
            out.append(contentsOf: be(UInt32(data.count)))
            out.append(contentsOf: td)
            out.append(contentsOf: be(crc32(td)))
        }
        chunk("IHDR", be(UInt32(side)) + be(UInt32(side)) + [8, 6, 0, 0, 0])
        chunk("IDAT", zdata)
        chunk("IEND", [])
        return out
    }

    static func adler32(_ d: [UInt8]) -> UInt32 {
        var a: UInt32 = 1, b: UInt32 = 0
        for x in d {
            a = (a + UInt32(x)) % 65521
            b = (b + a) % 65521
        }
        return b << 16 | a
    }

    static func crc32(_ d: [UInt8]) -> UInt32 {
        var c: UInt32 = 0xFFFF_FFFF
        for x in d {
            c ^= UInt32(x)
            for _ in 0 ..< 8 { c = c & 1 != 0 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 }
        }
        return c ^ 0xFFFF_FFFF
    }

    static func be(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8(v >> 16 & 0xFF), UInt8(v >> 8 & 0xFF), UInt8(v & 0xFF)] }
}
