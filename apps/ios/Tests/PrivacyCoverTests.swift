// D22: the privacy cover hides everything in the app-switcher snapshot, presented sheets included
// (it is its own window above the app's). Synthetic data.
import SwiftUI
import XCTest
@testable import PasswordVault
@testable import VaultKit

@MainActor
final class PrivacyCoverTests: XCTestCase {
    func testCoverFollowsScenePhase() throws {
        guard PrivacyCoverWindow.firstScene() != nil else { throw XCTSkip("no window scene in this test host") }
        let cover = PrivacyCoverWindow()
        let model = AppModel(cover: cover)
        model.scenePhase(.inactive)
        XCTAssertTrue(cover.isShown, "inactive (app switcher)")
        model.scenePhase(.active)
        XCTAssertFalse(cover.isShown, "active: no extra layer over the app")
        model.scenePhase(.background)
        XCTAssertTrue(cover.isShown, "background")
        XCTAssertEqual(cover.window?.windowLevel, .alert + 1)
        XCTAssertFalse(cover.window?.isKeyWindow ?? true, "never the key window")
        cover.set(false)
        XCTAssertFalse(cover.isShown)
    }

    func testLockKeepsTheCoverUntilItHasFinished() async throws {
        guard PrivacyCoverWindow.firstScene() != nil else { throw XCTSkip("no window scene in this test host") }
        let cover = PrivacyCoverWindow()
        let model = AppModel(cover: cover)
        model.scenePhase(.active)
        model.lockNow()
        XCTAssertTrue(cover.isShown, "covered while the lock runs")
        for _ in 0..<50 where cover.isShown {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertFalse(cover.isShown, "uncovered once locked, app in front")
    }

    /// A presented sheet (scanner, editor, item detail) sits under the cover: sampled pixels of the
    /// composited windows are the cover's colour.
    func testCoverHidesPresentedSheets() throws {
        guard let scene = PrivacyCoverWindow.firstScene() else { throw XCTSkip("no window scene in this test host") }
        let keys = PlatformKeys(backing: KeyBacking.current ?? .secureEnclave, accessGroup: nil, namespace: "pvault.cover.\(UUID().uuidString)")
        let session = VaultSession(store: VaultStore(MemoryKeychain()), keys: keys,
                                   settings: VaultSettings(defaults: UserDefaults(suiteName: "pvault.cover.\(UUID().uuidString)")))
        let sheets: [(String, AnyView)] = [
            ("scanner", AnyView(NavigationStack { QRScanView(onCode: { _ in }, onTypeInstead: {}, camera: StubCamera(.denied)) })),
            ("editor", AnyView(NavigationStack { ItemEditorView(mode: .edit(Fixtures.forgeDetail), onSaved: {}) })),
            ("detail", AnyView(NavigationStack {
                ItemDetailView(summary: Fixtures.forgeDetail.summary, onChange: {}, preloaded: Fixtures.forgeDetail)
            })),
        ]
        for (name, view) in sheets {
            let base = UIWindow(windowScene: scene)
            base.rootViewController = UIViewController()
            base.isHidden = false
            let sheet = UIHostingController(rootView: view.environmentObject(session).environmentObject(ItemsModel())
                .preferredColorScheme(.dark).pvScreen())
            base.rootViewController?.present(sheet, animated: false)
            RunLoop.main.run(until: Date().addingTimeInterval(0.2))
            XCTAssertNotNil(base.rootViewController?.presentedViewController, name)

            // Without the cover the sheet is visible (else this test proves nothing).
            let bare = Self.composite(scene)
            XCTAssertFalse(Self.isCoverColour(bare, at: CGPoint(x: bare.size.width * 0.5, y: bare.size.height * 0.25)), name)

            let cover = PrivacyCoverWindow(scene: { scene })
            cover.set(true)
            RunLoop.main.run(until: Date().addingTimeInterval(0.1))
            let img = Self.composite(scene)
            if let dir = ProcessInfo.processInfo.environment["PVAULT_SNAPSHOTS"], !dir.isEmpty {
                try? img.pngData()?.write(to: URL(fileURLWithPath: dir).appendingPathComponent("cover-over-\(name).png"))
            }
            let size = img.size
            // Away from the mark in the middle: the sheet's title bar, its body, its bottom.
            for p in [CGPoint(x: size.width * 0.15, y: size.height * 0.12), CGPoint(x: size.width * 0.5, y: size.height * 0.25),
                      CGPoint(x: size.width * 0.85, y: size.height * 0.85)]
            {
                XCTAssertTrue(Self.isCoverColour(img, at: p), "\(name) shows through at \(p)")
            }
            cover.set(false)
            base.rootViewController?.dismiss(animated: false)
            base.isHidden = true
            base.rootViewController = nil
        }
    }

    /// The scene's visible windows drawn bottom to top, like the app-switcher snapshot.
    static func composite(_ scene: UIWindowScene) -> UIImage {
        let bounds = scene.coordinateSpace.bounds
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        return UIGraphicsImageRenderer(bounds: bounds, format: format).image { _ in
            for w in scene.windows.filter({ !$0.isHidden }).sorted(by: { $0.windowLevel < $1.windowLevel }) {
                w.drawHierarchy(in: w.frame, afterScreenUpdates: true)
            }
        }
    }

    static func isCoverColour(_ img: UIImage, at p: CGPoint) -> Bool {
        guard let cg = img.cgImage else { return false }
        var px = [UInt8](repeating: 0, count: 4)
        let ok = px.withUnsafeMutableBytes { buf -> Bool in
            guard let ctx = CGContext(data: buf.baseAddress, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4,
                                      space: CGColorSpaceCreateDeviceRGB(),
                                      bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return false }
            ctx.draw(cg, in: CGRect(x: -p.x, y: p.y - CGFloat(cg.height) + 1, width: CGFloat(cg.width), height: CGFloat(cg.height)))
            return true
        }
        guard ok else { return false }
        // PV.selection = #262145.
        let want: [Int] = [0x26, 0x21, 0x45]
        return zip(px.prefix(3), want).allSatisfy { abs(Int($0) - $1) <= 6 }
    }
}
