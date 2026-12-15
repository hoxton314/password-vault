import CoreGraphics
import SwiftUI
import VaultKit

// Item icons (data-model §2.4 `icon`, §17): a login's stored website icon, shown in the vault list
// (iPhone list, iPad items column) and the item view header only. Everything here is in the app
// target on purpose: the AutoFill extension (credential and passkey sheets, its unlock and D24
// re-auth) can't even compile a call to it, and keeps the letter tile (`PVTile`). Icons live in RAM
// only (never on disk, the identity store or the app group) and go at every lock.

/// The core's pixels → a `CGImage`. The core hands out square RGBA at the stored size: 64×64, or
/// 32×32 for a legacy icon written before 2026-11-19 (never assume 32). 8 bits per channel,
/// **straight** (non-premultiplied) alpha, rows top to bottom. Core Graphics draws 8-bit RGBA as
/// `premultipliedLast` (bitmap contexts and the renderers don't take straight-alpha RGBA), so the
/// colour channels are multiplied by alpha here, once. The image keeps its stored size; `ItemTile`
/// scales it to the tile in device pixels with high-quality interpolation, never nearest neighbour.
enum IconRaster {
    /// The stored icon size (core `ICON_SIZE`).
    static let size = 64
    /// A legacy icon's size (core `LEGACY_ICON_SIZE`), still shown, scaled smoothly.
    static let legacySize = 32

    /// The only shapes the core hands out: square, 64 or 32, `w·h·4` bytes. Anything else is
    /// malformed, never drawn.
    static func validShape(width: UInt64, height: UInt64, count: Int) -> Bool {
        width == height && (width == UInt64(size) || width == UInt64(legacySize)) && UInt64(count) == width * height * 4
    }

    /// Straight → premultiplied, rounded to nearest (`c * a / 255`).
    static func premultiplied(_ rgba: [UInt8]) -> [UInt8] {
        var out = rgba
        var i = 0
        while i + 3 < out.count {
            let a = UInt32(out[i + 3])
            if a != 255 {
                for c in 0 ..< 3 { out[i + c] = UInt8((UInt32(out[i + c]) * a + 127) / 255) }
            }
            i += 4
        }
        return out
    }

    /// `nil` when the shape isn't one the core hands out (the letter tile shows instead).
    static func cgImage(width: Int, height: Int, rgba: [UInt8]) -> CGImage? {
        guard width > 0, height > 0, validShape(width: UInt64(width), height: UInt64(height), count: rgba.count) else { return nil }
        let data = Data(premultiplied(rgba)) as CFData
        guard let provider = CGDataProvider(data: data) else { return nil }
        return CGImage(width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: width * 4,
                       space: CGColorSpace(name: CGColorSpace.sRGB) ?? CGColorSpaceCreateDeviceRGB(),
                       bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue),
                       provider: provider, decode: nil, shouldInterpolate: true, intent: .defaultIntent)
    }

    static func cgImage(_ icon: IconImage) -> CGImage? {
        guard validShape(width: UInt64(icon.width), height: UInt64(icon.height), count: icon.rgba.count) else { return nil }
        return cgImage(width: Int(icon.width), height: Int(icon.height), rgba: [UInt8](icon.rgba))
    }
}

/// The decoded icons, in RAM, keyed by the summary's `iconKey` (hex SHA-256 of the stored icon): a
/// changed icon is a new key, and logins sharing a favicon share one image. A key whose item has no
/// drawable icon is remembered as a miss (letter tile, not asked again). Cleared at every lock
/// (`RootView`, `lockGeneration`); a fetch still running across a lock is dropped, not stored.
@MainActor
final class ItemIconCache {
    static let shared = ItemIconCache()

    enum Lookup: Equatable {
        /// The stored favicon.
        case icon(CGImage)
        /// The letter tile: no icon key, or nothing drawable.
        case letter
        /// Not fetched yet: the letter for now, then `load`.
        case unknown
    }

    /// At most 1,000 entries; a long list keeps only what was scrolled past.
    static let defaultCapacity = 1000
    /// One 64×64 RGBA image (the largest the core hands out): 16 KiB.
    static let maxImageBytes = IconRaster.size * IconRaster.size * 4
    /// The cache's bound: `defaultCapacity` full-size images, 16,000 KiB, stays within 16 MiB.
    static let maxTotalBytes = 16 * 1024 * 1024

    let capacity: Int
    private var images: [String: CGImage] = [:]
    private var misses: Set<String> = []
    /// Insertion order, for eviction.
    private var order: [String] = []
    private var inflight: [String: Task<CGImage?, Never>] = [:]
    private var generation = 0

    init(capacity: Int = ItemIconCache.defaultCapacity) {
        self.capacity = capacity
    }

    var count: Int { images.count + misses.count }

    func lookup(_ key: String?) -> Lookup {
        guard let key else { return .letter }
        if let img = images[key] { return .icon(img) }
        return misses.contains(key) ? .letter : .unknown
    }

    /// The image for `key`, fetched once with `fetch` (the core's `itemIcon(itemId:)`) when unknown.
    /// Concurrent calls for one key share one fetch; any failure is a miss. The conversion runs off
    /// the main actor.
    func load(itemId: String, key: String, fetch: @escaping @Sendable (String) async throws -> IconImage?) async -> CGImage? {
        switch lookup(key) {
        case let .icon(img): return img
        case .letter: return nil
        case .unknown: break
        }
        if let running = inflight[key] {
            let gen = generation
            let img = await running.value
            return gen == generation ? img : nil // locked meanwhile
        }
        let gen = generation
        let task = Task.detached(priority: .utility) { () -> CGImage? in
            guard let icon = try? await fetch(itemId) else { return nil }
            return IconRaster.cgImage(icon)
        }
        inflight[key] = task
        let img = await task.value
        if inflight[key] == task { inflight[key] = nil }
        guard gen == generation else { return nil } // locked meanwhile
        if let img { images[key] = img } else { misses.insert(key) }
        order.append(key)
        while order.count > capacity {
            let old = order.removeFirst()
            images[old] = nil
            misses.remove(old)
        }
        return img
    }

    /// Drops one key (its icon was removed): rows showing it fetch again and get the letter.
    func forget(_ key: String) {
        images[key] = nil
        misses.remove(key)
        order.removeAll { $0 == key }
    }

    /// Lock / sign-out: drops every image; a fetch still running loses its result.
    func clear() {
        generation += 1
        images = [:]
        misses = []
        order = []
        inflight = [:]
    }

    /// Render tests: an icon without a client.
    func insertForTesting(_ key: String, _ image: CGImage) {
        images[key] = image
        order.append(key)
    }
}

/// An item's tile in the **vault list and the item view header only**: the stored website icon on
/// a `raised` tile of the letter tile's size and corner radius, else `PVTile`. The title and the
/// mono host / username line stay next to it. Security surfaces never use this (`ItemIconTests`).
@MainActor
struct ItemTile: View {
    @EnvironmentObject var session: VaultSession
    let summary: ItemSummary
    var size: CGFloat = 32
    @State private var image: CGImage?

    /// The icon's size inside the tile: 24 pt in a 32 pt row tile, 32 pt in the 52 / 60 pt header.
    /// The 64 px image (or a legacy 32 px one) is scaled to that size in device pixels (points ×
    /// `displayScale`, e.g. 72 or 96 px at 3×) with high-quality interpolation.
    static func inner(_ size: CGFloat) -> CGFloat { min(size - 8, 32) }

    var body: some View {
        Group {
            if let img = image ?? cached {
                Image(decorative: img, scale: 1)
                    .resizable()
                    .interpolation(.high) // smooth; never .none (nearest neighbour)
                    .antialiased(true)
                    .frame(width: Self.inner(size), height: Self.inner(size))
                    .frame(width: size, height: size)
                    .background(PV.raised, in: RoundedRectangle(cornerRadius: size > 40 ? PV.radiusCard : PV.radiusMd))
                    .accessibilityHidden(true)
            } else {
                PVTile(title: summary.title, size: size)
            }
        }
        .task(id: summary.iconKey) { await load() }
    }

    private var cached: CGImage? {
        if case let .icon(img) = ItemIconCache.shared.lookup(summary.iconKey) { return img }
        return nil
    }

    private func load() async {
        image = nil
        guard let key = summary.iconKey, ItemIconCache.shared.lookup(key) == .unknown,
              case .unlocked = session.phase, let client = session.client else { return }
        let s = session
        image = await ItemIconCache.shared.load(itemId: summary.itemId, key: key) { id in
            do {
                return try await client.itemIcon(itemId: id)
            } catch {
                // A lost session or a verification failure locks (and alerts) as elsewhere;
                // anything else is only the letter tile.
                await s.backgroundCallFailed(error, client: client)
                return nil
            }
        }
    }
}
