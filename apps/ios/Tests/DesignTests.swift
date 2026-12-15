// Design v3 (boards 16 M-iPhone / M-iPad): the system C theme (tokens 1:1 with design/tokens.css,
// the bundled fonts, Fira Code without ligatures), the path reader behind the mark and icons, the
// small pure helpers the screens use, and one render of every built screen state. With
// `TEST_RUNNER_PVAULT_SNAPSHOTS=<dir>` the renders are also written there as PNGs (synthetic data).
import CoreText
import SwiftUI
import XCTest
@testable import PasswordVault
@testable import VaultKit

final class ThemeTests: XCTestCase {
    /// Every colour token of design/tokens.css, same value, and nothing extra.
    func testTokensMatchTokensCss() throws {
        let css = URL(fileURLWithPath: #filePath).deletingLastPathComponent() // Tests
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent() // repo
            .appendingPathComponent("design/tokens.css")
        guard let text = try? String(contentsOf: css, encoding: .utf8) else {
            throw XCTSkip("design/tokens.css not readable from the simulator here")
        }
        let re = try NSRegularExpression(pattern: "--([a-z-]+):#([0-9A-Fa-f]{6})")
        var found: [String: UInt32] = [:]
        for m in re.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
            let name = String(text[Range(m.range(at: 1), in: text)!])
            let hex = String(text[Range(m.range(at: 2), in: text)!])
            found[name] = UInt32(hex, radix: 16)
        }
        XCTAssertFalse(found.isEmpty)
        XCTAssertEqual(found, PV.tokenHex)
    }

    func testFontsRegisterFromTheBundle() {
        XCTAssertTrue(PVFonts.register(), "only \(PVFonts.registered) of \(PVFonts.files.count) fonts")
        for name in PVFonts.files {
            XCTAssertNotNil(UIFont(name: name, size: 12), name)
        }
    }

    /// Fira Code's ligatures must never change how a secret reads.
    func testMonoFontHasLigaturesOff() {
        let f = PVType.monoUIFont(16, category: .large)
        XCTAssertEqual(f.fontName, "FiraCode-Regular")
        // Shaped glyphs of code-ligature pairs = the characters' own glyphs (no substitution).
        func shaped(_ s: String, _ font: UIFont) -> [CGGlyph] {
            let line = CTLineCreateWithAttributedString(NSAttributedString(string: s, attributes: [.font: font]))
            return (CTLineGetGlyphRuns(line) as! [CTRun]).flatMap { run -> [CGGlyph] in
                var g = [CGGlyph](repeating: 0, count: CTRunGetGlyphCount(run))
                CTRunGetGlyphs(run, CFRange(location: 0, length: 0), &g)
                return g
            }
        }
        func cmap(_ s: String, _ font: UIFont) -> [CGGlyph] {
            let u = Array(s.utf16)
            var g = [CGGlyph](repeating: 0, count: u.count)
            XCTAssertTrue(CTFontGetGlyphsForCharacters(font as CTFont, u, &g, u.count))
            return g
        }
        let plain = UIFont(name: "FiraCode-Regular", size: 16)!
        var substitutedByDefault = false
        for s in ["->", "==", "!=", "<=", "www", "0x1", "::"] {
            XCTAssertEqual(shaped(s, f), cmap(s, f), "ligature in \(s)")
            if shaped(s, plain) != cmap(s, plain) { substitutedByDefault = true }
        }
        XCTAssertTrue(substitutedByDefault, "the plain font should ligate one of these, else this test proves nothing")
        // Dynamic Type scales it.
        XCTAssertGreaterThan(PVType.monoUIFont(16, category: .accessibilityExtraLarge).pointSize, f.pointSize)
    }

    func testTileHueIsStableAndLetterKeepsDiacritics() {
        XCTAssertEqual(PV.tileLetter(for: "łódź"), "Ł")
        XCTAssertEqual(PV.tileLetter(for: "  forge"), "F")
        XCTAssertEqual(PV.tileLetter(for: "—"), "?")
        let a = PV.tileHue(for: "Forge"), b = PV.tileHue(for: "forge")
        XCTAssertEqual(a.bg, b.bg)
        XCTAssertEqual(a.fg, b.fg)
    }

    func testSecretTextClasses() {
        XCTAssertEqual(PVSecretText.classify("7"), .digit)
        XCTAssertEqual(PVSecretText.classify("k"), .letter)
        XCTAssertEqual(PVSecretText.classify("ą"), .letter)
        XCTAssertEqual(PVSecretText.classify("#"), .symbol)
        XCTAssertEqual(PVSecretText.classify("-"), .symbol)
        XCTAssertEqual(PVSecretText.classify("٣"), .symbol, "only ASCII digits are coloured as digits")
        XCTAssertEqual(PVSecretText.attributed("a1-").characters.count, 3)
    }

    func testIconStrokeWidths() {
        XCTAssertEqual(PVIcon.strokeWidth(at: 20), 1.5, accuracy: 0.001)
        XCTAssertEqual(PVIcon.strokeWidth(at: 16), 1.75 * 16 / 20, accuracy: 0.001)
        XCTAssertEqual(PVIcon.strokeWidth(at: 40), 3, accuracy: 0.001)
    }
}

final class PathTests: XCTestCase {
    func testMarkParsesInsideItsGrid() throws {
        // The master cut's head arc tops out at 1.64 (r 11.47 over a 16.22 chord).
        let m = try PVPath.parse(PVShapes.mark).boundingBoxOfPath
        XCTAssertEqual(m.minX, 1.641, accuracy: 0.01)
        XCTAssertEqual(m.minY, 1.641, accuracy: 0.01)
        XCTAssertEqual(m.maxX, 59.03, accuracy: 0.05)
        XCTAssertEqual(m.maxY, 59.03, accuracy: 0.05)
        // The small cut is heavier and bleeds past the grid at the head (r 13.02 over 18.41: -2.81).
        let s = try PVPath.parse(PVShapes.markSmall).boundingBoxOfPath
        XCTAssertEqual(s.minY, -2.81, accuracy: 0.01)
        XCTAssertEqual(s.maxX, 63.0, accuracy: 0.6)
    }

    func testEveryIconParses() throws {
        for i in PVShapes.Icon.allCases {
            let b = try PVPath.parse(i.d).boundingBoxOfPath
            XCTAssertFalse(b.isEmpty, i.rawValue)
            XCTAssertLessThanOrEqual(b.maxX, 20.5, i.rawValue)
        }
    }

    func testRelativePackedNumbersAndArcs() throws {
        // `.75.75` = two numbers; relative lines; a packed arc (flags "0 1").
        let p = try PVPath.parse("M1 1l.5.5h1v-1.5Z")
        XCTAssertEqual(p.boundingBoxOfPath, CGRect(x: 1, y: 0, width: 1.5, height: 1.5))
        // A half circle of radius 3 from (0,3) to (6,3), sweep 1: reaches y = 0.
        let arc = try PVPath.parse("M0 3a3 3 0 0 1 6 0")
        XCTAssertEqual(arc.boundingBoxOfPath.minY, 0, accuracy: 0.01)
        XCTAssertEqual(arc.boundingBoxOfPath.maxX, 6, accuracy: 0.01)
        XCTAssertThrowsError(try PVPath.parse("1 2"))
        XCTAssertThrowsError(try PVPath.parse("M1 2Q3 4 5 6"))
    }
}

final class ScreenLogicTests: XCTestCase {
    func testOtpGrouping() {
        XCTAssertEqual(OtpRow.grouped("482913"), "482 913")
        XCTAssertEqual(OtpRow.grouped("48291307"), "4829 1307")
        XCTAssertEqual(OtpRow.grouped("1234"), "1234")
        XCTAssertEqual(OtpRow.grouped("ab12cd"), "ab12cd")
    }

    func testDueAndCountdown() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertEqual(DueFormat.relative(now.addingTimeInterval(9 * 86400 + 60), now: now), "in 9 days")
        XCTAssertEqual(DueFormat.relative(now.addingTimeInterval(5 * 3600), now: now), "in 5 h")
        XCTAssertEqual(DueFormat.relative(now.addingTimeInterval(-1), now: now), "now")
        XCTAssertEqual(DueFormat.countdown(to: now.addingTimeInterval(21 * 3600 + 14 * 60), now: now), "21 h 14 m")
        XCTAssertEqual(DueFormat.countdown(to: now.addingTimeInterval(2 * 86400 + 3600), now: now), "2 d 1 h")
    }

    /// The desktop generator's verdict thresholds.
    func testGeneratorVerdict() {
        XCTAssertEqual(GeneratorView.verdict(150).tone, .safe)
        XCTAssertEqual(GeneratorView.verdict(90).tone, .safe)
        XCTAssertEqual(GeneratorView.verdict(64.6).tone, .attention)
        XCTAssertEqual(GeneratorView.verdict(40).tone, .danger)
    }

    func testGeneratorBoundsAreAcceptedByTheCore() throws {
        XCTAssertGreaterThan(try generatePassphrase(words: UInt32(GeneratorView.wordCounts.lowerBound), separator: .hyphen).entropyBits, 64)
        XCTAssertNoThrow(try generatePassword(options: PasswordOptions(length: UInt32(GeneratorView.lengths.lowerBound), digits: true, symbols: true, rules: nil)))
        XCTAssertNoThrow(try generatePassword(options: PasswordOptions(length: UInt32(GeneratorView.lengths.upperBound), digits: false, symbols: false, rules: nil)))
        for sep in [PassphraseSeparator.hyphen, .space, .dot, .underscore] {
            XCTAssertFalse(GeneratorView.separatorLabel(sep).isEmpty)
            XCTAssertNoThrow(try generatePassphrase(words: 7, separator: sep))
        }
    }

    func testUrlModeLabels() {
        XCTAssertEqual(UrlModes.label(""), "Exact host")
        XCTAssertEqual(UrlModes.label("host"), "Exact host")
        for m in ["host+port", "domain", "prefix", "regex", "never"] {
            XCTAssertNotEqual(UrlModes.label(m), m)
        }
    }

    func testItemsFilter() {
        let login = Fixtures.summary("Forge", kind: "login", rotation: true)
        let note = Fixtures.summary("Paszport", kind: "secure_note")
        XCTAssertTrue(ItemsFilter.all.matches(note))
        XCTAssertTrue(ItemsFilter.kind("login").matches(login))
        XCTAssertFalse(ItemsFilter.kind("login").matches(note))
        XCTAssertTrue(ItemsFilter.rotation.matches(login))
        XCTAssertFalse(ItemsFilter.rotation.matches(note))
        for k in ItemKinds.sidebar {
            XCTAssertNotEqual(ItemKinds.plural(k), k)
        }
    }

    @MainActor
    func testConnectionStates() {
        let c = Connection()
        c.apply(routeUp: true)
        XCTAssertEqual(c.state, .connected)
        c.report(PvaultError.Network(code: "unreachable", detail: "x"))
        XCTAssertEqual(c.state, .unreachable)
        c.apply(routeUp: true)
        XCTAssertEqual(c.state, .unreachable, "a route check doesn't hide a failed request")
        c.report(PvaultError.Network(code: "tailscale_not_connected", detail: "x"))
        XCTAssertEqual(c.state, .tailscaleOff)
        c.report(PvaultError.Locked(code: "locked", detail: "x"))
        XCTAssertEqual(c.state, .tailscaleOff, "only network errors change it")
        c.apply(routeUp: true)
        XCTAssertEqual(c.state, .connected)
        c.apply(routeUp: false)
        XCTAssertEqual(c.state, .tailscaleOff)
    }

    func testCopyNoticeFollowsClipboardPolicy() {
        let n = CopyNotice.now("x")
        XCTAssertEqual(n.until.timeIntervalSinceNow, ClipboardPolicy.default.lifetime, accuracy: 1)
    }
}

enum Fixtures {
    static func summary(_ title: String, kind: String = "login", subtitle: String? = nil, rotation: Bool = false,
                        sensitive: Bool = false, urls: [UrlRule] = [], iconKey: String? = nil) -> ItemSummary
    {
        ItemSummary(itemId: "id-\(title)", vaultId: "v1", kind: kind, title: title, subtitle: subtitle,
                    urls: urls.map(\.value), urlRules: urls, favorite: false, trashed: false, archived: false,
                    revision: 1, sensitive: sensitive, tags: [], needsRotation: rotation, conflictOf: nil,
                    otpKind: nil, updatedMs: Int64(Date().timeIntervalSince1970 * 1000) - 3 * 86_400_000, attachmentCount: 0,
                    iconKey: iconKey)
    }

    static let rows: [ItemSummary] = [
        summary("Allegro", subtitle: "alice.k · allegro.example.com", rotation: true),
        summary("Example Bank", subtitle: "alice.k · bank.example.com", sensitive: true),
        summary("Forge", subtitle: "alice · git.example.com", rotation: true),
        summary("Grafana", subtitle: "admin · grafana.home.example.net"),
        summary("Łódź — zgłoszenia do repozytorium gminnego", subtitle: "a.kowalska · git.lodz.example.com"),
        summary("Paszport — numer i daty", kind: "identity", subtitle: "Identity", sensitive: true),
        summary("Deploy key (homelab)", kind: "ssh_key", subtitle: "ed25519 · git@git.example.com"),
    ]

    static var forgeDetail: ItemDetail {
        ItemDetail(summary: summary("Forge", subtitle: "alice · git.example.com", rotation: true,
                                    urls: [UrlRule(value: "https://git.example.com", mode: "", certSha256: [])]),
                   fields: [
                       ItemField(fieldId: "username", label: "Username", kind: "text", concealed: false, value: "alice"),
                       ItemField(fieldId: "password", label: "Password", kind: "hidden", concealed: true, value: nil),
                       ItemField(fieldId: "otp", label: "One-time code", kind: "otp", concealed: true, value: nil),
                   ],
                   attachments: [])
    }
}

/// One render of every built screen state (the board's `screen` enum), in a window at the board's
/// size: iPhone 390 × 844, iPad 1180 × 820 in the regular size class.
@MainActor
final class ScreenRenderTests: XCTestCase {
    var session: VaultSession!

    override func setUp() async throws {
        let keys = PlatformKeys(backing: KeyBacking.current ?? .secureEnclave, accessGroup: nil, namespace: "pvault.render.\(UUID().uuidString)")
        session = VaultSession(store: VaultStore(MemoryKeychain()), keys: keys,
                               settings: VaultSettings(defaults: UserDefaults(suiteName: "pvault.render.\(UUID().uuidString)")))
    }

    nonisolated static let phone = CGSize(width: 390, height: 844)
    nonisolated static let pad = CGSize(width: 1180, height: 820)

    func render<V: View>(_ name: String, _ view: V, size: CGSize = phone, regular: Bool = false) {
        let root = view
            .environmentObject(session)
            .environmentObject(ItemsModel())
            .environment(\.horizontalSizeClass, regular ? .regular : .compact)
            .preferredColorScheme(.dark)
            .tint(PV.accentHover)
            .pvScreen()
        let host = UIHostingController(rootView: root)
        let window = UIWindow(frame: CGRect(origin: .zero, size: size))
        window.overrideUserInterfaceStyle = .dark
        window.rootViewController = host
        window.makeKeyAndVisible()
        host.view.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.15))
        host.view.layoutIfNeeded()
        XCTAssertEqual(host.view.bounds.size, size, name)
        if let dir = ProcessInfo.processInfo.environment["PVAULT_SNAPSHOTS"], !dir.isEmpty {
            let img = UIGraphicsImageRenderer(bounds: host.view.bounds).image { _ in
                host.view.drawHierarchy(in: host.view.bounds, afterScreenUpdates: true)
            }
            try? img.pngData()?.write(to: URL(fileURLWithPath: dir).appendingPathComponent("\(name).png"))
        }
        window.isHidden = true
        window.rootViewController = nil
    }

    func testOnboardingStates() {
        render("01-welcome", OnboardingView())
        render("02-turn-on-autofill", AutoFillSetupView {})
        render("03-setup-account", NavigationStack { EnrolView() })
        render("07-tailscale", TailscaleView())
        render("06-locked", UnlockView())
    }

    func testVaultStates() {
        let items = ItemsModel()
        items.setForTesting(Fixtures.rows)
        render("08-vault-list", NavigationStack { VaultListView(items: items) })
        render("09-recovery-banner", ScrollView {
            RecoveryBanner(info: RecoveryBannerInfo(recoveryId: Data([1, 2]), state: "pending", startedAtMs: 0,
                                                    notBeforeMs: Int64(Date().timeIntervalSince1970 * 1000) + 76_440_000,
                                                    claimUntilMs: 0, nodeName: nil, deviceName: "win-vm", platform: "windows"))
                .padding(16)
        })
        render("10-item-detail", NavigationStack {
            ItemDetailView(summary: Fixtures.forgeDetail.summary, onChange: {}, preloaded: Fixtures.forgeDetail)
        })
        render("11-item-editor", NavigationStack { ItemEditorView(mode: .edit(Fixtures.forgeDetail), onSaved: {}) })
        // Scan QR: the simulator has no camera, so the stub picks each permission state.
        render("12-scan-qr", NavigationStack { QRScanView(onCode: { _ in }, onTypeInstead: {}, camera: StubCamera(.authorized)) })
        render("12b-scan-qr-denied", NavigationStack { QRScanView(onCode: { _ in }, onTypeInstead: {}, camera: StubCamera(.denied)) })
        render("12c-scan-qr-restricted", NavigationStack { QRScanView(onCode: { _ in }, onTypeInstead: {}, camera: StubCamera(.restricted)) })
        render("12d-scan-qr-no-camera", NavigationStack { QRScanView(onCode: { _ in }, onTypeInstead: {}, camera: StubCamera(.noCamera)) })
        render("13-generator", NavigationStack { GeneratorView() })
        render("17-privacy-cover", PrivacyCover())
    }

    /// Item icons (data-model §17): list rows and the item header with a stored icon (the rest
    /// keep their letter); the editor's "Website icon" section.
    func testIconRows() throws {
        var rgba = [UInt8](repeating: 0, count: 32 * 32 * 4)
        for i in stride(from: 0, to: rgba.count, by: 4) {
            let inside = (i / 4 % 32 - 16) * (i / 4 % 32 - 16) + (i / 128 - 16) * (i / 128 - 16) < 196
            rgba[i] = 0xF0; rgba[i + 1] = 0x50; rgba[i + 2] = 0x32; rgba[i + 3] = inside ? 255 : 0
        }
        ItemIconCache.shared.insertForTesting("key-forge", try XCTUnwrap(IconRaster.cgImage(width: 32, height: 32, rgba: rgba)))
        defer { ItemIconCache.shared.clear() }
        let forge = Fixtures.forgeDetail
        var s = forge.summary
        s.iconKey = "key-forge"
        let detail = ItemDetail(summary: s, fields: forge.fields, attachments: forge.attachments)
        let items = ItemsModel()
        items.setForTesting([s] + Fixtures.rows.filter { $0.title != "Forge" })
        render("08c-vault-list-icons", NavigationStack { VaultListView(items: items) })
        render("10b-item-detail-icon", NavigationStack { ItemDetailView(summary: s, onChange: {}, preloaded: detail) })
        render("11b-item-editor-icon", NavigationStack { ItemEditorView(mode: .edit(detail), onSaved: {}) })
        items.selected = s.itemId
        render("ipad-split-icons", SplitMainView(items: items), size: Self.pad, regular: true)
    }

    func testSettingsStates() {
        render("14-settings", NavigationStack { SettingsView() })
        render("18-devices", NavigationStack { DevicesView() })
        render("19-security-keys", NavigationStack { SecurityKeysView() })
        render("19b-answered-key", ScrollView {
            AnsweredKeyCard(title: "Is this the key you just touched?", model: "YubiKey 5C NFC",
                            fingerprint: "3F9A 1C07 88E2 B415", note: "Added today as YubiKey 3.",
                            confirm: "That's my key", stop: "It isn't. Remove it", onConfirm: {}, onStop: {})
                .padding(16)
        })
        render("20-restore", NavigationStack { RestoreView(onStop: {}) })
        render("20b-restore-facts", NavigationStack {
            RestoreView(onStop: {}, preloaded: RestoreInfo(lostChanges: 17, lostVaultChanges: 4, restoredSeq: 2041,
                                                         restoredAtMs: UInt64(Date().timeIntervalSince1970 * 1000) - 4 * 86_400_000))
        })
    }

    func testIPadSplitView() {
        let items = ItemsModel()
        items.setForTesting(Fixtures.rows)
        items.selected = "id-Forge"
        render("ipad-split", SplitMainView(items: items), size: Self.pad, regular: true)
        render("ipad-detail", NavigationStack {
            ItemDetailView(summary: Fixtures.forgeDetail.summary, onChange: {}, wide: true, preloaded: Fixtures.forgeDetail)
        }, size: CGSize(width: 540, height: 820), regular: true)
    }

    /// The extension's building blocks (the extension target itself isn't linkable from here).
    func testSharedComponents() {
        render("components", ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                PVMark(size: 20)
                PVMark(size: 64, dot: PV.accent)
                ItemRow(summary: Fixtures.rows[1])
                PVToast("Code copied", trailing: "clears in 27 s")
                PVBanner(.attention) { Text("Needs rotation.") }
                Button("Primary") {}.pvButton()
                Button("Secondary") {}.pvButton(.secondary)
                Button("It isn't. Stop.") {}.pvButton(.danger)
                Toggle("On", isOn: .constant(true)).toggleStyle(PVToggleStyle())
                Toggle("Off", isOn: .constant(false)).toggleStyle(PVToggleStyle())
                PVSecretText("kQ7v-mPx2WtLr#zN8hYc")
                PVRing(fraction: 0.6)
                PVSteps(2, of: 3)
            }
            .padding(16)
        })
    }
}
