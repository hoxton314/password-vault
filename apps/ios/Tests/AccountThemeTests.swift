// The three account themes (data-model §2.9, design/themes.json): the palettes equal the JSON, every
// text token clears WCAG AA in each, the cache is read only through the core, the security screens
// (unlock, approvals, the sensitive re-auth, onboarding's key step) build in each theme, re-theming
// live when the theme changes, and Kreatura's look besides colour (fonts, titles, square corners,
// cut paper) applies in Kreatura only.
import AuthenticationServices
import SwiftUI
import XCTest
@testable import PasswordVault
@testable import VaultKit

final class AccountThemeTests: XCTestCase {
    static let themes: [ThemeId] = [.graphite, .signal, .kreatura]

    func testPalettesEqualThemesJson() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent() // Tests
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent() // repo
            .appendingPathComponent("design/themes.json")
        guard let data = try? Data(contentsOf: url) else { throw XCTSkip("design/themes.json not readable here") }
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(json["default"] as? String, "graphite")
        let themes = try XCTUnwrap(json["themes"] as? [String: [String: String]])
        for t in Self.themes {
            let name = themeCacheValue(theme: t)
            let want = try XCTUnwrap(themes[name], name)
            let p = PVPalette.of(t)
            XCTAssertEqual(p.id, t)
            let alpha = PVPalette.alphaTokens[t] ?? [:]
            XCTAssertEqual(Set(p.tokens.keys).union(alpha.keys), Set(want.keys).subtracting(["label"]), name)
            for (k, v) in p.tokens {
                XCTAssertEqual(String(format: "#%06X", v), want[k]?.uppercased(), "\(name).\(k)")
            }
            for (k, (rgb, a)) in alpha {
                XCTAssertEqual(String(format: "#%06X%02X", Int(rgb), Int(a)), want[k]?.uppercased(), "\(name).\(k)")
            }
            XCTAssertEqual(SettingsView.themeChoices.first { $0.0 == t }?.1, want["label"])
        }
        // Graphite's split tokens equal the ones they split from: graphite draws as before.
        let g = PVPalette.graphite
        XCTAssertEqual(g["selection_busy"], g["selection"])
        XCTAssertEqual(g["on_selection_muted"], g["text_muted"])
        XCTAssertEqual(g["on_selection"], 0xFFFFFF)
        XCTAssertEqual(g["selection_icon"], 0xC4B5FF)
        for (css, json) in [("bg", "bg"), ("text-muted", "text_muted"), ("accent", "accent"), ("danger", "danger")] {
            XCTAssertEqual(PV.tokenHex[css], g[json])
        }
    }

    /// WCAG AA (4.5:1) for every text token on every surface it sits on, in both themes
    /// (text_disabled is exempt).
    func testTextTokensReachAAInBothThemes() {
        for t in Self.themes {
            let p = PVPalette.of(t)
            let accentText = t == .signal ? p["accent_hover"] : p["accent"]
            var pairs: [(String, UInt32, UInt32)] = []
            for fg in ["text", "text_muted", "text_subtle", "accent_hover", "attention", "safe", "danger", "secret_digit", "secret_symbol"] {
                for bg in ["bg", "surface", "raised", "sunken"] { pairs.append(("\(fg) on \(bg)", p[fg], p[bg])) }
            }
            for bg in ["bg", "surface", "raised", "sunken"] { pairs.append(("accent as text on \(bg)", accentText, p[bg])) }
            for (fg, bg) in [("attention", "attention_bg"), ("safe", "safe_bg"), ("danger", "danger_bg"),
                             ("text", "attention_bg"), ("text", "safe_bg"), ("text", "danger_bg"),
                             ("text_muted", "danger_bg"), ("on_accent", "accent"), ("on_accent", "accent_pressed"),
                             ("on_danger", "danger"), ("on_selection", "selection"), ("on_selection", "selection_busy"),
                             ("on_selection_muted", "selection"), ("on_selection_muted", "selection_busy"),
                             ("selection_icon", "selection"), ("selection_icon", "selection_busy"),
                             ("on_highlight", "highlight"), ("text", "touch_panel"), ("text_muted", "touch_panel")]
            {
                pairs.append(("\(fg) on \(bg)", p[fg], p[bg]))
            }
            for (what, fg, bg) in pairs {
                XCTAssertGreaterThanOrEqual(PV.contrast(fg, bg), 4.5, "\(t): \(what)")
            }
        }
    }

    func testCacheIsReadThroughTheCore() {
        let defaults = UserDefaults(suiteName: "pvault.theme.\(UUID().uuidString)")!
        let s = VaultSettings(defaults: defaults)
        XCTAssertEqual(s.cachedTheme, .graphite) // no cache: the default
        s.cacheTheme(.signal)
        XCTAssertEqual(defaults.string(forKey: "theme"), "signal")
        XCTAssertEqual(s.cachedTheme, .signal)
        s.cacheTheme(.kreatura)
        XCTAssertEqual(defaults.string(forKey: "theme"), "kreatura")
        XCTAssertEqual(s.cachedTheme, .kreatura)
        for bad in ["Kreatura", "kreatura ", "Signal", " signal", "signal\u{0}", "solarized", "", "graphite;signal"] {
            defaults.set(bad, forKey: "theme")
            XCTAssertEqual(s.cachedTheme, .graphite, bad)
        }
        defaults.set(42, forKey: "theme")
        XCTAssertEqual(s.cachedTheme, .graphite)
        s.cacheTheme(nil)
        XCTAssertNil(defaults.object(forKey: "theme"))
    }

    @MainActor
    func testOnSelectionOrKeepsGraphiteAndFixesSignal() {
        defer { PVThemeState.shared.apply(.graphite) }
        PVThemeState.shared.apply(.graphite)
        XCTAssertEqual(PV.onSelectionOr("attention", on: "selection_busy"), PV.attention)
        XCTAssertEqual(PV.accentText, PV.accent)
        PVThemeState.shared.apply(.signal)
        XCTAssertEqual(PV.onSelectionOr("attention", on: "selection_busy"), PV.onSelection)
        XCTAssertEqual(PV.accentText, PV.accentHover)
        XCTAssertEqual(PV.bg, PV.hex(0x1F2A8A))
        // Kreatura: a dark plum selection like graphite's, cream accent readable as text.
        PVThemeState.shared.apply(.kreatura)
        XCTAssertEqual(PV.onSelectionOr("attention", on: "selection_busy"), PV.attention)
        XCTAssertEqual(PV.accentText, PV.accent)
        XCTAssertEqual(PV.bg, PV.hex(0x251E2D))
        XCTAssertEqual(PV.scrim, PV.hex(0x110D15, opacity: Double(0xD1) / 255))
    }

    /// Every meaning colour (and text) drawn on either selection fill ends up ≥ 4.5:1 through
    /// `onSelectionOr`: itself when it already is, `on_selection` otherwise; graphite never changes.
    @MainActor
    func testOnSelectionOrFallbackReachesAA() {
        defer { PVThemeState.shared.apply(.graphite) }
        for t in Self.themes {
            PVThemeState.shared.apply(t)
            let p = PVPalette.of(t)
            for fill in ["selection", "selection_busy"] {
                for fg in ["text", "text_muted", "attention", "safe", "danger", "selection_icon", "accent_hover"] {
                    let passes = PV.contrast(p[fg], p[fill]) >= 4.5
                    let want = passes ? p[fg] : p["on_selection"]
                    XCTAssertEqual(PV.onSelectionOr(fg, on: fill), PV.hex(want), "\(t): \(fg) on \(fill)")
                    XCTAssertGreaterThanOrEqual(PV.contrast(want, p[fill]), 4.5, "\(t): \(fg) on \(fill)")
                    if t != .signal, fg != "text_muted" { XCTAssertTrue(passes, "\(t) \(fg) on \(fill)") }
                }
            }
        }
        // Signal's orange and cream fills do swap the faint ones.
        PVThemeState.shared.apply(.signal)
        XCTAssertEqual(PV.onSelectionOr("attention", on: "selection"), PV.onSelection)
        XCTAssertEqual(PV.onSelectionOr("safe", on: "selection_busy"), PV.onSelection)
        XCTAssertEqual(PV.onSelectionOr("text", on: "selection"), PV.onSelection)
    }
}

/// The Kreatura look besides colour (docs/KREATURA-THEME-HANDOFF.md, "The Kreatura look"): fonts,
/// the title rule, square corners and the cut-paper polygon, in Kreatura only.
final class KreaturaLookTests: XCTestCase {
    /// Space Grotesk + Fira Code in graphite and Signal, IBM Plex Mono for both in Kreatura (same weights).
    func testFontsPerTheme() {
        for t in [ThemeId.graphite, .signal] {
            XCTAssertEqual(PVType.sansName(.regular, theme: t), "SpaceGrotesk-Regular")
            XCTAssertEqual(PVType.sansName(.medium, theme: t), "SpaceGrotesk-Medium")
            XCTAssertEqual(PVType.sansName(.bold, theme: t), "SpaceGrotesk-Bold")
            XCTAssertEqual(PVType.monoName(.regular, theme: t), "FiraCode-Regular")
            XCTAssertEqual(PVType.monoName(.medium, theme: t), "FiraCode-Medium")
            XCTAssertEqual(PVType.monoName(.bold, theme: t), "FiraCode-SemiBold")
        }
        XCTAssertEqual(PVType.sansName(.regular, theme: .kreatura), "IBMPlexMono")
        XCTAssertEqual(PVType.sansName(.medium, theme: .kreatura), "IBMPlexMono-Medm")
        XCTAssertEqual(PVType.sansName(.bold, theme: .kreatura), "IBMPlexMono-Bold")
        XCTAssertEqual(PVType.monoName(.regular, theme: .kreatura), "IBMPlexMono")
        XCTAssertEqual(PVType.monoName(.medium, theme: .kreatura), "IBMPlexMono-Medm")
        XCTAssertEqual(PVType.monoName(.bold, theme: .kreatura), "IBMPlexMono-SmBld")
        // Every name is one of the bundled fonts, and it resolves to the family it claims.
        XCTAssertTrue(PVFonts.register())
        for t in AccountThemeTests.themes {
            for w in [PVType.Weight.regular, .medium, .bold] {
                for name in [PVType.sansName(w, theme: t), PVType.monoName(w, theme: t)] {
                    XCTAssertTrue(PVFonts.files.contains(name), name)
                    XCTAssertNotNil(UIFont(name: name, size: 12), name)
                }
            }
        }
        XCTAssertEqual(UIFont(name: "IBMPlexMono-SmBld", size: 12)?.familyName, "IBM Plex Mono")
        XCTAssertEqual(UIFont(name: "AmaticSC-Bold", size: 12)?.familyName, "Amatic SC")
    }

    /// The mono font the screens build follows the live theme (ligatures stay off in both).
    @MainActor
    func testMonoFontFollowsTheTheme() {
        defer { PVThemeState.shared.apply(.graphite) }
        PVThemeState.shared.apply(.kreatura)
        XCTAssertEqual(PVType.monoUIFont(16, category: .large).fontName, "IBMPlexMono")
        XCTAssertEqual(PVType.monoUIFont(16, .bold, category: .large).fontName, "IBMPlexMono-SmBld")
        PVThemeState.shared.apply(.signal)
        XCTAssertEqual(PVType.monoUIFont(16, category: .large).fontName, "FiraCode-Regular")
    }

    /// Bold headings of 20 pt and up: Amatic SC 700 at round(1.55 x), +0.02 em, in Kreatura only.
    func testTitleRule() {
        let want: [CGFloat: CGFloat] = [20: 31, 22: 34, 24: 37, 26: 40, 28: 43, 30: 46, 32: 50, 36: 56, 40: 62]
        for (size, k) in want { XCTAssertEqual(PVType.titleSize(size), k, "\(size)") }
        for size: CGFloat in [20, 22, 26, 28, 32] {
            let k = PVType.title(size, theme: .kreatura)
            XCTAssertEqual(k.name, "AmaticSC-Bold")
            XCTAssertEqual(k.size, PVType.titleSize(size))
            XCTAssertEqual(k.tracking, 0.02, accuracy: 1e-9)
            for t in [ThemeId.graphite, .signal] {
                let g = PVType.title(size, theme: t)
                XCTAssertEqual(g.name, "SpaceGrotesk-Bold")
                XCTAssertEqual(g.size, size)
                XCTAssertEqual(g.tracking, 0)
            }
        }
        let small = PVType.title(19, theme: .kreatura)
        XCTAssertEqual(small.name, "IBMPlexMono-Bold")
        XCTAssertEqual(small.size, 19)
        XCTAssertEqual(small.tracking, 0)
    }

    /// Radii of 8 pt or less are 0 in Kreatura only; 10 and up stay.
    @MainActor
    func testRadiusZeroInKreaturaOnly() {
        defer { PVThemeState.shared.apply(.graphite) }
        for r: CGFloat in [2, 3, 4, 6, 8] {
            XCTAssertEqual(PV.radius(r, theme: .kreatura), 0)
            XCTAssertEqual(PV.radius(r, theme: .graphite), r)
            XCTAssertEqual(PV.radius(r, theme: .signal), r)
        }
        for r: CGFloat in [10, 12, 16, 22] {
            for t in AccountThemeTests.themes { XCTAssertEqual(PV.radius(r, theme: t), r) }
        }
        for t in [ThemeId.graphite, .signal] {
            PVThemeState.shared.apply(t)
            XCTAssertEqual([PV.radiusSm, PV.radiusMd, PV.radiusCard], [4, 6, 8])
            XCTAssertFalse(PV.isKreatura)
        }
        PVThemeState.shared.apply(.kreatura)
        XCTAssertEqual([PV.radiusSm, PV.radiusMd, PV.radiusCard], [0, 0, 0])
        XCTAssertTrue(PV.isKreatura)
    }

    /// The cut-paper polygon: the boards' four points, scaled into the box, cutting at most 6 % of
    /// the height and 1 % of the width.
    func testCutPaperPath() {
        XCTAssertEqual(PVCutPaper.points, [CGPoint(x: 0.008, y: 0.06), CGPoint(x: 0.99, y: 0), CGPoint(x: 1, y: 0.94), CGPoint(x: 0, y: 1)])
        let box = CGRect(x: 10, y: 20, width: 200, height: 50)
        let path = PVCutPaper().path(in: box)
        XCTAssertEqual(path.boundingRect.minX, 10, accuracy: 1e-6)
        XCTAssertEqual(path.boundingRect.minY, 20, accuracy: 1e-6)
        XCTAssertEqual(path.boundingRect.maxX, 210, accuracy: 1e-6)
        XCTAssertEqual(path.boundingRect.maxY, 70, accuracy: 1e-6)
        var corners: [CGPoint] = []
        path.forEach { e in
            switch e {
            case .move(to: let p), .line(to: let p): corners.append(p)
            default: break
            }
        }
        let want = [CGPoint(x: 11.6, y: 23), CGPoint(x: 208, y: 20), CGPoint(x: 210, y: 67), CGPoint(x: 10, y: 70)]
        XCTAssertEqual(corners.count, want.count)
        for (a, b) in zip(corners, want) {
            XCTAssertEqual(a.x, b.x, accuracy: 1e-6)
            XCTAssertEqual(a.y, b.y, accuracy: 1e-6)
        }
        XCTAssertTrue(path.contains(CGPoint(x: 110, y: 45)))
        XCTAssertFalse(path.contains(CGPoint(x: 11, y: 21)), "top-left corner is cut")
        XCTAssertFalse(path.contains(CGPoint(x: 209.5, y: 69.5)), "bottom-right corner is cut")
        XCTAssertTrue(path.contains(CGPoint(x: 15, y: 25)), "the cut is a sliver")
    }

    /// The fonts and their OFL texts ship in VaultKit's bundle (shared by the app and AutoFill).
    func testBundledFontsAndLicences() {
        let bundle = Bundle(for: PVThemeState.self)
        for name in PVFonts.files {
            XCTAssertNotNil(bundle.url(forResource: PVFonts.fileName(name), withExtension: "ttf"), name)
        }
        for f in ["IBMPlexMono-Regular", "IBMPlexMono-Medium", "IBMPlexMono-SemiBold", "IBMPlexMono-Bold", "AmaticSC-Bold"] {
            XCTAssertTrue(PVFonts.files.map(PVFonts.fileName).contains(f), f)
        }
        for l in PVFonts.licences {
            XCTAssertNotNil(bundle.url(forResource: l, withExtension: "txt"), l)
        }
        XCTAssertTrue(PVFonts.licences.contains("OFL-IBMPlexMono") && PVFonts.licences.contains("OFL-AmaticSC"))
    }
}

/// The security screens built and laid out in a window with each palette, and a live re-theme.
@MainActor
final class ThemedScreenTests: XCTestCase {
    var session: VaultSession!

    override func setUp() async throws {
        let keys = PlatformKeys(backing: KeyBacking.current ?? .secureEnclave, accessGroup: nil, namespace: "pvault.theme.\(UUID().uuidString)")
        session = VaultSession(store: VaultStore(MemoryKeychain()), keys: keys,
                               settings: VaultSettings(defaults: UserDefaults(suiteName: "pvault.theme.\(UUID().uuidString)")))
    }

    override func tearDown() async throws {
        PVThemeState.shared.apply(.graphite)
    }

    func host<V: View>(_ view: V, size: CGSize = CGSize(width: 390, height: 844)) -> (UIWindow, UIHostingController<AnyView>) {
        let root = AnyView(view.environmentObject(session).environmentObject(ItemsModel())
            .preferredColorScheme(.dark).tint(PV.accentHover).pvScreen())
        let h = UIHostingController(rootView: root)
        let w = UIWindow(frame: CGRect(origin: .zero, size: size))
        w.rootViewController = h
        w.makeKeyAndVisible()
        h.view.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.15))
        h.view.layoutIfNeeded()
        return (w, h)
    }

    func pixel(_ v: UIView, at p: CGPoint) -> UInt32 {
        let fmt = UIGraphicsImageRendererFormat()
        fmt.scale = 1
        let img = UIGraphicsImageRenderer(bounds: v.bounds, format: fmt).image { _ in
            v.drawHierarchy(in: v.bounds, afterScreenUpdates: true)
        }
        var px = [UInt8](repeating: 0, count: 4)
        px.withUnsafeMutableBytes { buf in
            let ctx = CGContext(data: buf.baseAddress, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4,
                                space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
            ctx.draw(img.cgImage!, in: CGRect(x: -p.x, y: p.y - CGFloat(img.cgImage!.height) + 1,
                                               width: CGFloat(img.cgImage!.width), height: CGFloat(img.cgImage!.height)))
        }
        return UInt32(px[0]) << 16 | UInt32(px[1]) << 8 | UInt32(px[2])
    }

    func close(_ a: UInt32, _ b: UInt32, _ what: String) {
        for s in [16, 8, 0] {
            XCTAssertLessThanOrEqual(abs(Int((a >> s) & 0xFF) - Int((b >> s) & 0xFF)), 6,
                                     String(format: "%@: #%06X vs #%06X", what, a, b))
        }
    }

    /// Unlock, onboarding (the security-key step), the key-answer approval card, the master-password
    /// re-auth sheet and a sensitive item's detail (its D24 gate) build in both themes, on that
    /// theme's background.
    func testSecurityScreensBuildInBothThemes() {
        let sensitive = ItemDetail(summary: Fixtures.summary("Example Bank", subtitle: "alice.k · bank.example.com", sensitive: true),
                                   fields: [ItemField(fieldId: "password", label: "Password", kind: "hidden", concealed: true, value: nil)],
                                   attachments: [])
        for t in AccountThemeTests.themes {
            PVThemeState.shared.apply(t)
            let screens: [(String, AnyView)] = [
                ("unlock", AnyView(UnlockView())),
                ("onboarding", AnyView(OnboardingView())),
                ("approval", AnyView(ScrollView {
                    AnsweredKeyCard(title: "Is this the key you just touched?", model: "YubiKey 5C NFC",
                                    fingerprint: "3F9A 1C07 88E2 B415", note: "Added today as YubiKey 3.",
                                    confirm: "That's my key", stop: "It isn't. Remove it", onConfirm: {}, onStop: {})
                        .padding(16)
                })),
                ("reauth", AnyView(ReauthSheet())),
                ("sensitive item", AnyView(NavigationStack {
                    ItemDetailView(summary: sensitive.summary, onChange: {}, preloaded: sensitive)
                })),
                ("settings", AnyView(NavigationStack { SettingsView() })),
            ]
            for (name, view) in screens {
                let (w, h) = host(view)
                XCTAssertEqual(h.view.bounds.size, CGSize(width: 390, height: 844), "\(t) \(name)")
                close(pixel(h.view, at: CGPoint(x: 1, y: 1)), PVPalette.of(t)["bg"], "\(t) \(name) background")
                w.isHidden = true
                w.rootViewController = nil
            }
        }
    }

    /// The AutoFill sheet (`ExtensionRootView`) in each theme: locked, an error, and candidates
    /// (a sensitive login), on that theme's `surface`.
    func testAutoFillSheetBuildsInBothThemes() {
        let rows = [Candidate(summary: Fixtures.summary("Example Bank", subtitle: "alice.k · bank.example.com", sensitive: true),
                              flags: [], sibling: false),
                    Candidate(summary: Fixtures.summary("Forge", subtitle: "alice · git.example.com"), flags: [], sibling: false)]
        let screens: [(String, ExtensionModel.Screen)] = [
            ("locked", .locked),
            ("error", .error("Can't reach the vault. Is Tailscale on?")),
            ("candidates", .candidates(rows, [], passkeys: [])),
        ]
        for t in AccountThemeTests.themes {
            PVThemeState.shared.apply(t)
            for (name, screen) in screens {
                let model = ExtensionModel(context: ASCredentialProviderExtensionContext())
                model.screen = screen
                let (w, h) = host(ExtensionRootView(model: model))
                XCTAssertEqual(h.view.bounds.size, CGSize(width: 390, height: 844), "\(t) \(name)")
                close(pixel(h.view, at: CGPoint(x: 2, y: 840)), PVPalette.of(t)["surface"], "\(t) autofill \(name)")
                w.isHidden = true
                w.rootViewController = nil
            }
        }
    }

    /// A theme change re-renders what is already on screen (no relaunch), and goes back.
    func testLiveRetheme() {
        PVThemeState.shared.apply(.graphite)
        let (w, h) = host(Swatch(), size: CGSize(width: 100, height: 200))
        close(pixel(h.view, at: CGPoint(x: 50, y: 50)), 0x0F1115, "graphite bg")
        close(pixel(h.view, at: CGPoint(x: 50, y: 150)), 0x262145, "graphite selection")
        PVThemeState.shared.apply(.signal)
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        h.view.layoutIfNeeded()
        close(pixel(h.view, at: CGPoint(x: 50, y: 50)), 0x1F2A8A, "signal bg")
        close(pixel(h.view, at: CGPoint(x: 50, y: 150)), 0xFF6A00, "signal selection")
        PVThemeState.shared.apply(.graphite)
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        close(pixel(h.view, at: CGPoint(x: 50, y: 50)), 0x0F1115, "graphite again")
        w.isHidden = true
    }

    /// A primary button is cut paper in Kreatura only: its bottom-right edge shows the background
    /// there, the cream fill in graphite and Signal (whose 6 pt corner is further right).
    func testPrimaryButtonIsCutPaperInKreaturaOnly() {
        for t in AccountThemeTests.themes {
            PVThemeState.shared.apply(t)
            let button = Button("Go") {}.pvButton().frame(width: 200)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading).ignoresSafeArea()
            let (w, h) = host(button, size: CGSize(width: 240, height: 120))
            let p = PVPalette.of(t)
            close(pixel(h.view, at: CGPoint(x: 20, y: 26)), p["accent"], "\(t) button fill")
            close(pixel(h.view, at: CGPoint(x: 190, y: 51)), t == .kreatura ? p["bg"] : p["accent"], "\(t) bottom-right edge")
            close(pixel(h.view, at: CGPoint(x: 100, y: 80)), p["bg"], "\(t) under the button")
            w.isHidden = true
            w.rootViewController = nil
        }
    }

    /// Reads the tokens in its body, as every screen does (not when the view value is made).
    struct Swatch: View {
        var body: some View {
            VStack(spacing: 0) {
                PV.bg.frame(height: 100)
                PV.selection.frame(height: 100)
            }
        }
    }

    /// The privacy cover is the app icon's field in both themes (icons don't follow the theme).
    func testPrivacyCoverKeepsTheIconField() {
        for t in AccountThemeTests.themes {
            PVThemeState.shared.apply(t)
            let (w, h) = host(PrivacyCover())
            close(pixel(h.view, at: CGPoint(x: 4, y: 4)), 0x262145, "\(t) cover")
            w.isHidden = true
        }
    }
}
