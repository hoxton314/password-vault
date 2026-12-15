import CoreText
import Observation
import SwiftUI
import UIKit

/// One account theme's colour tokens (`design/themes.json`, data-model §2.9) as 0xRRGGBB:
/// graphite (system C v2, the default), Signal (blue ground, orange action) or Kreatura (plum ground,
/// cream action). Token swap only: layout, wording and icons are the same in all. A test checks each
/// against the JSON.
public struct PVPalette: Equatable {
    public let id: ThemeId
    public let tokens: [String: UInt32]

    public subscript(_ name: String) -> UInt32 {
        guard let v = tokens[name] else { preconditionFailure("no token \(name)") }
        return v
    }

    /// `scrim` is black at 62 % in graphite and Signal (`#0000009E`); Kreatura's is plum-black at 82 %
    /// (`#110D15D1`, K-C-Tokens), see `PV.scrim`.
    public static let scrimOpacity = 0x9E / 255.0

    public static let graphite = PVPalette(id: .graphite, tokens: [
        "bg": 0x0F1115, "surface": 0x151820, "raised": 0x1C2029, "sunken": 0x0A0C0F, "selection": 0x262145,
        "selection_busy": 0x262145, "border": 0x2A2F38, "border_strong": 0x434A57, "text": 0xECEEF2,
        "text_muted": 0xA7AEBA, "text_subtle": 0x8A93A1, "text_disabled": 0x6B7380, "on_selection": 0xFFFFFF,
        "on_selection_muted": 0xA7AEBA, "selection_icon": 0xC4B5FF, "on_highlight": 0xFFFFFF, "accent": 0x9D8BFF,
        "accent_hover": 0xB3A5FF, "accent_pressed": 0x8775F0, "link_hover": 0xD0C7FF, "on_accent": 0x0F0B24,
        "highlight": 0x4A3F99, "attention": 0xFFB547, "attention_bg": 0x2E2412, "attention_border": 0x6B5220,
        "safe": 0x4FD1C5, "safe_bg": 0x0F2A28, "safe_border": 0x1E4A45, "danger": 0xFF6B7A, "danger_bg": 0x331820,
        "danger_border": 0x7A2F3A, "on_danger": 0x2A0A10, "secret_digit": 0x7FD3FF, "secret_symbol": 0xFF9ED2,
        "secondary_hover": 0x252A34, "secondary_hover_border": 0x535B69, "kbd_hover": 0x2F3540, "pressed": 0x13161B,
        "disabled_fill": 0x23262E, "danger_hover": 0xFF8794, "danger_pressed": 0xE85A69, "touch_panel": 0x1D1A33,
        "working_dialog": 0x171A20, "stage": 0x08090B,
    ])

    public static let signal = PVPalette(id: .signal, tokens: [
        "bg": 0x1F2A8A, "surface": 0x25319C, "raised": 0x2833A3, "sunken": 0x131B63, "selection": 0xFF6A00,
        "selection_busy": 0xFFE3CC, "border": 0x3B49C2, "border_strong": 0x7B88EC, "text": 0xF4F5FF,
        "text_muted": 0xC5CAF2, "text_subtle": 0xB3B9EF, "text_disabled": 0x7C86CC, "on_selection": 0x1A0B00,
        "on_selection_muted": 0x3F1A00, "selection_icon": 0x1A0B00, "on_highlight": 0xFFFFFF, "accent": 0xFF6A00,
        "accent_hover": 0xFFA54F, "accent_pressed": 0xE65F00, "link_hover": 0xFFC48C, "on_accent": 0x1A0B00,
        "highlight": 0x5B3DFF, "attention": 0xFFD84A, "attention_bg": 0x434680, "attention_border": 0x9A8A67,
        "safe": 0x3DEBB8, "safe_bg": 0x244991, "safe_border": 0x2B779C, "danger": 0xFF9EC1, "danger_bg": 0x473F94,
        "danger_border": 0x845EA3, "on_danger": 0x2A0016, "secret_digit": 0x8CEBFF, "secret_symbol": 0xFFB8E2,
        "secondary_hover": 0x3846BE, "secondary_hover_border": 0x8592F0, "kbd_hover": 0x3E4CC4, "pressed": 0x1B257F,
        "disabled_fill": 0x2A3598, "danger_hover": 0xFFB5D0, "danger_pressed": 0xF087AE, "touch_panel": 0x2B22B8,
        "working_dialog": 0x2834A2, "stage": 0xF06400,
    ])

    public static let kreatura = PVPalette(id: .kreatura, tokens: [
        "bg": 0x251E2D, "surface": 0x2B2333, "raised": 0x332A3C, "sunken": 0x1D1724, "selection": 0x40354A,
        "selection_busy": 0x40354A, "border": 0x3A3043, "border_strong": 0x86788E, "text": 0xF4E6C2,
        "text_muted": 0xC9B88E, "text_subtle": 0xA79878, "text_disabled": 0x7C6E84, "on_selection": 0xFFFFFF,
        "on_selection_muted": 0xC9B88E, "selection_icon": 0xE2CFA0, "on_highlight": 0xF4E6C2, "accent": 0xE2CFA0,
        "accent_hover": 0xF4E6C2, "accent_pressed": 0xC9B88E, "link_hover": 0xFBF1D6, "on_accent": 0x251E2D,
        "highlight": 0x6E5A35, "attention": 0xE6B970, "attention_bg": 0x443738, "attention_border": 0x866C4E,
        "safe": 0x9FD0AE, "safe_bg": 0x393A42, "safe_border": 0x566561, "danger": 0xF0A08C, "danger_bg": 0x4A353E,
        "danger_border": 0x805858, "on_danger": 0x251E2D, "secret_digit": 0xB9B4E8, "secret_symbol": 0xE6B970,
        "secondary_hover": 0x3A3043, "secondary_hover_border": 0x6A5C73, "kbd_hover": 0x433850, "pressed": 0x211A28,
        "disabled_fill": 0x2F2738, "danger_hover": 0xF6B8A8, "danger_pressed": 0xE08A74, "touch_panel": 0x2F2738,
        "working_dialog": 0x2D2535, "stage": 0x17121D,
    ])

    /// The tokens themes.json has with an alpha channel (#RRGGBBAA), as (rgb, alpha).
    public static let alphaTokens: [ThemeId: [String: (UInt32, UInt8)]] = [
        .graphite: ["scrim": (0x000000, 0x9E), "kbd_on_accent": (0x0F0B24, 0x29), "kbd_on_danger": (0x2A0A10, 0x29)],
        .signal: ["scrim": (0x000000, 0x9E), "kbd_on_accent": (0x1A0B00, 0x2E), "kbd_on_danger": (0x2A0016, 0x29)],
        .kreatura: ["scrim": (0x110D15, 0xD1), "kbd_on_accent": (0x251E2D, 0x2E), "kbd_on_danger": (0x2A0A10, 0x29)],
    ]

    public static func of(_ id: ThemeId) -> PVPalette {
        switch id {
        case .graphite: return graphite
        case .signal: return signal
        case .kreatura: return kreatura
        }
    }
}

/// The one theme switch of the process (the app, or the AutoFill extension). `@Observable`, so a
/// SwiftUI body that reads any `PV` colour re-renders when it changes. Set from the account
/// (`VaultClient.theme()` after an unlock and every sync) or, before an unlock, from the non-secret
/// cache through `themeFromCache` (`VaultSettings.themeCache`).
@Observable
public final class PVThemeState {
    public static let shared = PVThemeState()

    public private(set) var id: ThemeId = .graphite
    @ObservationIgnored public private(set) var palette: PVPalette = .graphite

    public func apply(_ t: ThemeId) {
        guard t != id else { return }
        palette = .of(t)
        id = t
        if Thread.isMainThread {
            MainActor.assumeIsolated { PVAppearance.refresh() }
        } else {
            DispatchQueue.main.async { PVAppearance.refresh() }
        }
    }
}

/// System C v2 for iOS: the tokens of `design/tokens.css` (a test compares graphite with the
/// file) and `design/themes.json`, read from the current theme ([`PVThemeState`]), plus the
/// bundled font families (Space Grotesk, Fira Code; IBM Plex Mono and Amatic SC in Kreatura;
/// `crates/pvault-ui/fonts/`, OFL). Shared by the app and the AutoFill extension. Dark only (D25).
public enum PV {
    // MARK: tokens (design/tokens.css, design/themes.json)

    /// Graphite's tokens by their CSS name (without `--`), as 0xRRGGBB: `design/tokens.css`.
    public static let tokenHex: [String: UInt32] = [
        "bg": 0x0F1115, "surface": 0x151820, "raised": 0x1C2029, "sunken": 0x0A0C0F, "selection": 0x262145,
        "border": 0x2A2F38, "border-strong": 0x434A57, "text": 0xECEEF2, "text-muted": 0xA7AEBA,
        "text-subtle": 0x8A93A1, "text-disabled": 0x6B7380, "accent": 0x9D8BFF, "accent-hover": 0xB3A5FF,
        "accent-pressed": 0x8775F0, "on-accent": 0x0F0B24, "highlight": 0x4A3F99,
        "attention": 0xFFB547, "attention-bg": 0x2E2412, "safe": 0x4FD1C5, "safe-bg": 0x0F2A28,
        "danger": 0xFF6B7A, "danger-bg": 0x331820, "on-danger": 0x2A0A10,
        "secret-digit": 0x7FD3FF, "secret-symbol": 0xFF9ED2,
    ]

    /// The current theme's palette (reading it inside a SwiftUI body subscribes to theme changes).
    public static var palette: PVPalette {
        _ = PVThemeState.shared.id // observation: re-render on a theme change
        return PVThemeState.shared.palette
    }

    static func t(_ name: String) -> Color { hex(palette[name]) }

    public static var bg: Color { t("bg") }
    public static var surface: Color { t("surface") }
    public static var raised: Color { t("raised") }
    public static var sunken: Color { t("sunken") }
    public static var selection: Color { t("selection") }
    /// The selection fill on a busy screen (iPad sidebar + list): Signal cream, graphite and
    /// Kreatura = selection.
    public static var selectionBusy: Color { t("selection_busy") }
    public static var border: Color { t("border") }
    public static var borderStrong: Color { t("border_strong") }
    public static var text: Color { t("text") }
    public static var textMuted: Color { t("text_muted") }
    public static var textSubtle: Color { t("text_subtle") }
    public static var textDisabled: Color { t("text_disabled") }
    /// Text on a selection fill (graphite white, Signal dark).
    public static var onSelection: Color { t("on_selection") }
    /// Sub-lines on a selection fill.
    public static var onSelectionMuted: Color { t("on_selection_muted") }
    /// Icons on a selection fill (graphite lilac #C4B5FF, Signal dark).
    public static var selectionIcon: Color { t("selection_icon") }
    public static var accent: Color { t("accent") }
    public static var accentHover: Color { t("accent_hover") }
    public static var accentPressed: Color { t("accent_pressed") }
    public static var onAccent: Color { t("on_accent") }
    public static var highlight: Color { t("highlight") }
    public static var onHighlight: Color { t("on_highlight") }
    public static var attention: Color { t("attention") }
    public static var attentionBg: Color { t("attention_bg") }
    public static var safe: Color { t("safe") }
    public static var safeBg: Color { t("safe_bg") }
    public static var danger: Color { t("danger") }
    public static var dangerBg: Color { t("danger_bg") }
    public static var onDanger: Color { t("on_danger") }
    public static var secretDigit: Color { t("secret_digit") }
    public static var secretSymbol: Color { t("secret_symbol") }
    /// The security-key step's active row (M-iPhone "Touch your security key").
    public static var touchPanel: Color { t("touch_panel") }
    /// The modal backdrop of the current theme (`scrim` in `PVPalette.alphaTokens`).
    public static var scrim: Color {
        guard let (rgb, a) = PVPalette.alphaTokens[palette.id]?["scrim"] else {
            return Color.black.opacity(PVPalette.scrimOpacity)
        }
        return hex(rgb, opacity: Double(a) / 255)
    }

    /// The accent **as text**: graphite's and Kreatura's accent (Kreatura's cream is 8.9:1,
    /// `K-C-Tokens`); Signal's accent is a non-text colour (`T-C-Tokens`: 3.5:1), so its text form
    /// is `accent_hover` (as the desktop does).
    public static var accentText: Color { palette.id == .signal ? accentHover : accent }

    /// `fg` (0xRRGGBB, an icon or a meaning colour) on the selection fill `fill`: itself when it
    /// clears 4.5:1 there, else `on_selection`. Graphite's and Kreatura's colours all clear it on
    /// their dark selections, so only Signal's orange and cream fills change anything.
    public static func onSelectionOr(_ fg: String, on fill: String = "selection") -> Color {
        let p = palette
        return hex(contrast(p[fg], p[fill]) >= 4.5 ? p[fg] : p["on_selection"])
    }

    /// WCAG 2 contrast ratio of two opaque colours (0xRRGGBB).
    public static func contrast(_ a: UInt32, _ b: UInt32) -> Double {
        func lum(_ v: UInt32) -> Double {
            func ch(_ c: UInt32) -> Double {
                let s = Double(c & 0xFF) / 255
                return s <= 0.03928 ? s / 12.92 : pow((s + 0.055) / 1.055, 2.4)
            }
            return 0.2126 * ch(v >> 16) + 0.7152 * ch(v >> 8) + 0.0722 * ch(v)
        }
        let x = lum(a) + 0.05, y = lum(b) + 0.05
        return max(x, y) / min(x, y)
    }

    // MARK: the theme's look besides colour (docs/KREATURA-THEME-HANDOFF.md, "The Kreatura look")

    /// Kreatura: IBM Plex Mono, Amatic SC titles, square corners, cut-paper cream fills. Graphite and
    /// Signal keep Space Grotesk + Fira Code, their radii and no cut.
    public static var isKreatura: Bool { palette.id == .kreatura }

    /// A corner radius in the current theme: 8 pt or less is square (0) in Kreatura; 10 pt and up
    /// (switch tracks, pills) stay.
    public static func radius(_ r: CGFloat) -> CGFloat { radius(r, theme: palette.id) }

    public static func radius(_ r: CGFloat, theme: ThemeId) -> CGFloat { theme == .kreatura && r <= 8 ? 0 : r }

    public static var radiusSm: CGFloat { radius(4) }
    public static var radiusMd: CGFloat { radius(6) }

    // MARK: board-only values (M-iPhone / M-iPad)

    /// Cards on the phone boards are rounded 8 (the desktop's `--r-md` is 6); square in Kreatura.
    public static var radiusCard: CGFloat { radius(8) }
    /// The danger outline (Revoke, "It isn't. Stop.", the recovery banner).
    public static var dangerBorder: Color { t("danger_border") }
    /// The attention banner's border ("Needs rotation").
    public static var attentionBorder: Color { t("attention_border") }
    /// The safe banner's border.
    public static var safeBorder: Color { t("safe_border") }
    /// The app icon's tile (L-Icons) and the privacy cover: graphite's selection violet in every
    /// theme, because app icons don't change with the theme.
    public static let iconTile = hex(0x262145)
    /// Touch target (44 pt, HIG).
    public static let touch: CGFloat = 44

    /// The six letter-tile hues of the item lists (background, letter).
    public static let tileHues: [(bg: UInt32, fg: UInt32)] = [
        (0x1B2A3D, 0x6CB8FF), // sky
        (0x27321A, 0xB8E06A), // lime
        (0x3A2030, 0xFF8FC7), // rose
        (0x173238, 0x56D4E8), // cyan
        (0x33291F, 0xE6C9A0), // sand
        (0x2C2347, 0xC4B5FF), // lilac
    ]

    public static func hex(_ v: UInt32, opacity: Double = 1) -> Color {
        Color(.sRGB, red: Double((v >> 16) & 0xFF) / 255, green: Double((v >> 8) & 0xFF) / 255,
              blue: Double(v & 0xFF) / 255, opacity: opacity)
    }

    public static func uiColor(_ v: UInt32) -> UIColor {
        UIColor(red: CGFloat((v >> 16) & 0xFF) / 255, green: CGFloat((v >> 8) & 0xFF) / 255,
                blue: CGFloat(v & 0xFF) / 255, alpha: 1)
    }

    /// A stable hue for an item tile (FNV-1a of the lower-cased title), so a title keeps its colour
    /// across the list, the detail and the AutoFill sheet.
    public static func tileHue(for title: String) -> (bg: Color, fg: Color) {
        var h: UInt32 = 2_166_136_261
        for b in title.lowercased().utf8 {
            h ^= UInt32(b)
            h = h &* 16_777_619
        }
        let pair = tileHues[Int(h % UInt32(tileHues.count))]
        return (hex(pair.bg), hex(pair.fg))
    }

    /// The tile's letter: the title's first letter or digit, upper-cased ("Ł" stays "Ł").
    public static func tileLetter(for title: String) -> String {
        guard let c = title.first(where: { $0.isLetter || $0.isNumber }) else { return "?" }
        return String(c).uppercased()
    }
}

// MARK: fonts

/// The bundled fonts, registered once per process (app or extension) from VaultKit's bundle
/// (`CTFontManagerRegisterFontsForURL`, process scope: the files are mapped, not copied, which
/// keeps the extension's footprint small).
public enum PVFonts {
    /// The PostScript name of each bundled font, which is also how `UIFont(name:)` finds it.
    public static let files = [
        "SpaceGrotesk-Regular", "SpaceGrotesk-Medium", "SpaceGrotesk-Bold",
        "FiraCode-Regular", "FiraCode-Medium", "FiraCode-SemiBold",
        // Kreatura (unmodified upstream files; IBM Plex reserves its name, so the files keep
        // theirs and the PostScript names differ from the file names).
        "IBMPlexMono", "IBMPlexMono-Medm", "IBMPlexMono-SmBld", "IBMPlexMono-Bold",
        "AmaticSC-Bold",
    ]

    /// The bundled `.ttf` (without the extension) that holds the font named `name`.
    public static func fileName(_ name: String) -> String {
        switch name {
        case "IBMPlexMono": return "IBMPlexMono-Regular"
        case "IBMPlexMono-Medm": return "IBMPlexMono-Medium"
        case "IBMPlexMono-SmBld": return "IBMPlexMono-SemiBold"
        default: return name
        }
    }

    /// The SIL OFL texts bundled next to the fonts.
    public static let licences = ["OFL-SpaceGrotesk", "OFL-FiraCode", "OFL-IBMPlexMono", "OFL-AmaticSC"]

    private final class Token {}

    /// How many of `files` are usable (registered now or already).
    public static let registered: Int = {
        let bundle = Bundle(for: Token.self)
        var ok = 0
        for name in files {
            if UIFont(name: name, size: 12) != nil {
                ok += 1
                continue
            }
            guard let url = bundle.url(forResource: fileName(name), withExtension: "ttf") else {
                Log.app.error("font missing from the bundle: \(name, privacy: .public)")
                continue
            }
            var err: Unmanaged<CFError>?
            if CTFontManagerRegisterFontsForURL(url as CFURL, .process, &err) || UIFont(name: name, size: 12) != nil {
                ok += 1
            } else {
                Log.app.error("font not registered: \(name, privacy: .public)")
            }
        }
        return ok
    }()

    @discardableResult
    public static func register() -> Bool { registered == files.count }
}

/// Text styles of the boards. Sizes are the boards' points at the default Dynamic Type size and
/// scale with it (`relativeTo`).
public enum PVType {
    public enum Weight { case regular, medium, bold }

    /// UI text's font (Space Grotesk; IBM Plex Mono in Kreatura, same weight).
    public static func sansName(_ w: Weight, theme: ThemeId) -> String {
        switch (theme, w) {
        case (.kreatura, .regular): return "IBMPlexMono"
        case (.kreatura, .medium): return "IBMPlexMono-Medm"
        case (.kreatura, .bold): return "IBMPlexMono-Bold"
        case (_, .regular): return "SpaceGrotesk-Regular"
        case (_, .medium): return "SpaceGrotesk-Medium"
        case (_, .bold): return "SpaceGrotesk-Bold"
        }
    }

    /// Exact text's font (Fira Code; IBM Plex Mono in Kreatura, same weight: `.bold` is SemiBold).
    public static func monoName(_ w: Weight, theme: ThemeId) -> String {
        switch (theme, w) {
        case (.kreatura, .regular): return "IBMPlexMono"
        case (.kreatura, .medium): return "IBMPlexMono-Medm"
        case (.kreatura, .bold): return "IBMPlexMono-SmBld"
        case (_, .regular): return "FiraCode-Regular"
        case (_, .medium): return "FiraCode-Medium"
        case (_, .bold): return "FiraCode-SemiBold"
        }
    }

    /// Kreatura's title face (Amatic SC 700).
    public static let titleName = "AmaticSC-Bold"

    /// The title rule's size: `round(1.55 × size)`, except the boards' 30 → 46.
    public static func titleSize(_ size: CGFloat) -> CGFloat {
        size == 30 ? 46 : (size * 1.55).rounded()
    }

    /// A bold heading of `size` pt in `theme`: (font name, point size, letter spacing as a fraction
    /// of the size). Graphite / Signal: the UI family's bold, as before. Kreatura from 20 pt: Amatic
    /// SC 700 at `titleSize`, +0.02 em; under 20 pt: IBM Plex Mono Bold.
    public static func title(_ size: CGFloat, theme: ThemeId) -> (name: String, size: CGFloat, tracking: CGFloat) {
        if theme == .kreatura, size >= 20 { return (titleName, titleSize(size), 0.02) }
        return (sansName(.bold, theme: theme), size, 0)
    }

    public static func sans(_ size: CGFloat, _ w: Weight = .regular, relativeTo style: Font.TextStyle = .body) -> Font {
        PVFonts.register()
        // Reading the theme here makes the calling body follow a theme change.
        return .custom(sansName(w, theme: PV.palette.id), size: size, relativeTo: style)
    }

    /// Fira Code with its programming ligatures and contextual alternates **off** (a secret must
    /// read exactly as stored: `->`, `==`, `0x` stay separate glyphs; `crates/pvault-ui/src/fonts.rs`),
    /// scaled for `category`.
    public static func monoUIFont(_ size: CGFloat, _ w: Weight = .regular, relativeTo style: UIFont.TextStyle = .body,
                                  category: UIContentSizeCategory) -> UIFont
    {
        PVFonts.register()
        let name = monoName(w, theme: PV.palette.id)
        // Scale the size first and build the font at it: `UIFontMetrics.scaledFont` would rebuild
        // the descriptor and could drop the feature settings.
        let scaled = UIFontMetrics(forTextStyle: style)
            .scaledValue(for: size, compatibleWith: UITraitCollection(preferredContentSizeCategory: category))
        let base = UIFont(name: name, size: scaled) ?? .monospacedSystemFont(ofSize: scaled, weight: .regular)
        // OpenType tags (Fira Code's code ligatures are `calt`; `liga` / `clig` / `dlig` for safety).
        let features: [[String: Any]] = ["calt", "liga", "clig", "dlig"].map {
            [kCTFontOpenTypeFeatureTag as String: $0, kCTFontOpenTypeFeatureValue as String: 0]
        }
        let desc = base.fontDescriptor.addingAttributes([.featureSettings: features])
        return UIFont(descriptor: desc, size: scaled)
    }

    /// The UIKit text style a SwiftUI one scales like.
    static func uiStyle(_ s: Font.TextStyle) -> UIFont.TextStyle {
        switch s {
        case .largeTitle: return .largeTitle
        case .title: return .title1
        case .title2: return .title2
        case .title3: return .title3
        case .headline: return .headline
        case .subheadline: return .subheadline
        case .callout: return .callout
        case .footnote: return .footnote
        case .caption: return .caption1
        case .caption2: return .caption2
        default: return .body
        }
    }

    static func category(_ d: DynamicTypeSize) -> UIContentSizeCategory {
        switch d {
        case .xSmall: return .extraSmall
        case .small: return .small
        case .medium: return .medium
        case .large: return .large
        case .xLarge: return .extraLarge
        case .xxLarge: return .extraExtraLarge
        case .xxxLarge: return .extraExtraExtraLarge
        case .accessibility1: return .accessibilityMedium
        case .accessibility2: return .accessibilityLarge
        case .accessibility3: return .accessibilityExtraLarge
        case .accessibility4: return .accessibilityExtraExtraLarge
        case .accessibility5: return .accessibilityExtraExtraExtraLarge
        @unknown default: return .large
        }
    }
}

/// `.pvMono(16)`: Fira Code without ligatures, following Dynamic Type.
struct PVMonoModifier: ViewModifier {
    let size: CGFloat
    let weight: PVType.Weight
    let style: UIFont.TextStyle
    @Environment(\.dynamicTypeSize) private var dynamicType

    func body(content: Content) -> some View {
        content.font(Font(PVType.monoUIFont(size, weight, relativeTo: style, category: PVType.category(dynamicType)) as CTFont))
    }
}

/// `.pvTitle(28, relativeTo: .title)`: a bold screen heading. Graphite / Signal: exactly
/// `.font(PVType.sans(size, .bold, relativeTo:))`. Kreatura (20 pt and up): Amatic SC 700 at
/// `round(1.55 × size)`, tracked +0.02 em, both following Dynamic Type.
struct PVTitleModifier: ViewModifier {
    let size: CGFloat
    let style: Font.TextStyle
    @Environment(\.dynamicTypeSize) private var dynamicType

    @ViewBuilder
    func body(content: Content) -> some View {
        let _ = PVFonts.register()
        let t = PVType.title(size, theme: PV.palette.id)
        if t.name != PVType.titleName {
            content.font(PVType.sans(size, .bold, relativeTo: style))
        } else {
            let scaled = UIFontMetrics(forTextStyle: PVType.uiStyle(style))
                .scaledValue(for: t.size, compatibleWith: UITraitCollection(preferredContentSizeCategory: PVType.category(dynamicType)))
            content.font(.custom(t.name, size: t.size, relativeTo: style)).tracking(t.tracking * scaled)
        }
    }
}

public extension View {
    /// A bold heading of `size` pt (the title rule in Kreatura, see `PVTitleModifier`).
    func pvTitle(_ size: CGFloat, relativeTo style: Font.TextStyle = .title) -> some View {
        modifier(PVTitleModifier(size: size, style: style))
    }

    func pvMono(_ size: CGFloat, _ weight: PVType.Weight = .regular, relativeTo style: UIFont.TextStyle = .body) -> some View {
        modifier(PVMonoModifier(size: size, weight: weight, style: style))
    }

    func pvSans(_ size: CGFloat, _ weight: PVType.Weight = .regular, relativeTo style: Font.TextStyle = .body) -> some View {
        font(PVType.sans(size, weight, relativeTo: style))
    }

    /// A full-screen surface of the boards: `bg`, body text, Space Grotesk 16.
    func pvScreen() -> some View {
        background(PV.bg.ignoresSafeArea())
            .foregroundStyle(PV.text)
            .font(PVType.sans(16))
    }

    /// The older list / form screens: the boards' background and type over the system grouped
    /// list (rows keep the system's grouped style).
    func pvForm() -> some View {
        scrollContentBackground(.hidden)
            .background(PV.bg.ignoresSafeArea())
            .font(PVType.sans(16))
            .tint(PV.accentHover)
    }
}

/// UIKit appearance for the bars SwiftUI still draws with UIKit (tab bar, navigation bar), in the
/// current theme.
public enum PVAppearance {
    @MainActor
    public static func apply() {
        PVFonts.register()
        let p = PV.palette
        let tab = UITabBarAppearance()
        tab.configureWithOpaqueBackground()
        tab.backgroundColor = PV.uiColor(p["surface"])
        tab.shadowColor = PV.uiColor(p["border"])
        let item = UITabBarItemAppearance()
        let tabFont = UIFont(name: PVType.sansName(.medium, theme: p.id), size: 11) ?? .systemFont(ofSize: 11, weight: .medium)
        item.normal.iconColor = PV.uiColor(p["text_muted"])
        item.normal.titleTextAttributes = [.foregroundColor: PV.uiColor(p["text_muted"]), .font: tabFont]
        item.selected.iconColor = PV.uiColor(p["accent_hover"])
        item.selected.titleTextAttributes = [.foregroundColor: PV.uiColor(p["accent_hover"]), .font: tabFont]
        tab.stackedLayoutAppearance = item
        tab.inlineLayoutAppearance = item
        tab.compactInlineLayoutAppearance = item
        UITabBar.appearance().standardAppearance = tab
        UITabBar.appearance().scrollEdgeAppearance = tab

        let nav = UINavigationBarAppearance()
        nav.configureWithOpaqueBackground()
        nav.backgroundColor = PV.uiColor(p["bg"])
        nav.shadowColor = .clear
        let titleFont = UIFont(name: PVType.sansName(.bold, theme: p.id), size: 17) ?? .boldSystemFont(ofSize: 17)
        // The large title is a bold 32 pt heading: Amatic SC 50 pt, +0.02 em in Kreatura (title rule).
        let large = PVType.title(32, theme: p.id)
        let largeFont = UIFont(name: large.name, size: large.size) ?? .boldSystemFont(ofSize: 32)
        nav.titleTextAttributes = [.foregroundColor: PV.uiColor(p["text"]), .font: UIFontMetrics(forTextStyle: .headline).scaledFont(for: titleFont)]
        var largeAttributes: [NSAttributedString.Key: Any] = [
            .foregroundColor: PV.uiColor(p["text"]), .font: UIFontMetrics(forTextStyle: .largeTitle).scaledFont(for: largeFont),
        ]
        if large.tracking != 0 { largeAttributes[.kern] = large.tracking * large.size }
        nav.largeTitleTextAttributes = largeAttributes
        let bodyFont = UIFont(name: PVType.sansName(.regular, theme: p.id), size: 17) ?? .systemFont(ofSize: 17)
        let button = UIBarButtonItemAppearance()
        button.normal.titleTextAttributes = [.foregroundColor: PV.uiColor(p["accent_hover"]), .font: UIFontMetrics(forTextStyle: .body).scaledFont(for: bodyFont)]
        nav.buttonAppearance = button
        nav.backButtonAppearance = button
        UINavigationBar.appearance().standardAppearance = nav
        UINavigationBar.appearance().compactAppearance = nav
        UINavigationBar.appearance().scrollEdgeAppearance = nav
        UINavigationBar.appearance().tintColor = PV.uiColor(p["accent_hover"])
        lastApplied = p.id
    }

    @MainActor private static var lastApplied: ThemeId?

    /// After a theme change: the appearance proxies only reach bars created later, so the bars
    /// already on screen get the new appearance too. A no-op before `apply()` ran once (the
    /// extension doesn't use the proxies).
    @MainActor
    public static func refresh() {
        guard let last = lastApplied, last != PV.palette.id else { return }
        apply()
        let tabProxy = UITabBar.appearance(), navProxy = UINavigationBar.appearance()
        func walk(_ v: UIView) {
            if let t = v as? UITabBar {
                t.standardAppearance = tabProxy.standardAppearance
                t.scrollEdgeAppearance = tabProxy.scrollEdgeAppearance
            } else if let n = v as? UINavigationBar {
                n.standardAppearance = navProxy.standardAppearance
                n.compactAppearance = navProxy.compactAppearance
                n.scrollEdgeAppearance = navProxy.scrollEdgeAppearance
                n.tintColor = navProxy.tintColor
            }
            v.subviews.forEach(walk)
        }
        for w in windows?() ?? [] { walk(w) }
    }

    /// The app's windows, for [`refresh`] (set by the app; VaultKit is extension-safe and can't
    /// reach `UIApplication`).
    @MainActor public static var windows: (() -> [UIWindow])?
}
