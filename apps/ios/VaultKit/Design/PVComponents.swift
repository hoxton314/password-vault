import SwiftUI

// The boards' building blocks (M-iPhone, M-iPad, L-Components), shared by the app and the AutoFill
// extension. Purely visual: none of these decides what a tap does.

// MARK: shapes

/// A path from `PVShapes`, scaled from its `grid` (20 for icons, 64 for the mark) into the frame.
public struct PVPathShape: Shape {
    public let d: String
    public let grid: CGFloat

    public init(_ d: String, grid: CGFloat) {
        self.d = d
        self.grid = grid
    }

    public func path(in rect: CGRect) -> Path {
        let s = min(rect.width, rect.height) / grid
        var t = CGAffineTransform(translationX: rect.minX + (rect.width - grid * s) / 2,
                                  y: rect.minY + (rect.height - grid * s) / 2).scaledBy(x: s, y: s)
        return Path(PVPath.cgPath(d).copy(using: &t) ?? CGMutablePath())
    }
}

/// Kreatura's "cut paper": the polygon `(0.8 % 6 %, 99 % 0 %, 100 % 94 %, 0 % 100 %)` of the box
/// (the boards' `clip-path`), which clips every solid cream fill in that theme (`pvCutPaper`).
public struct PVCutPaper: Shape {
    /// The corners as fractions of the box, clockwise from the top left.
    public static var points: [CGPoint] {
        [CGPoint(x: 0.008, y: 0.06), CGPoint(x: 0.99, y: 0), CGPoint(x: 1, y: 0.94), CGPoint(x: 0, y: 1)]
    }

    public init() {}

    public func path(in rect: CGRect) -> Path {
        var p = Path()
        p.addLines(Self.points.map { CGPoint(x: rect.minX + $0.x * rect.width, y: rect.minY + $0.y * rect.height) })
        p.closeSubpath()
        return p
    }
}

/// Clips a solid cream fill to `PVCutPaper` in Kreatura while `active`; draws it unchanged in
/// graphite and Signal. Only the drawing is clipped: layout and hit areas stay the box. In Kreatura
/// an inactive fill (a switch's off track) gets a clip wider than its box, so toggling `active`
/// doesn't replace the view (its animation stays) and an outside stroke isn't cut.
struct PVCutPaperModifier: ViewModifier {
    let active: Bool

    @ViewBuilder
    func body(content: Content) -> some View {
        if PV.isKreatura {
            content.clipShape(active ? AnyShape(PVCutPaper()) : AnyShape(Rectangle().inset(by: -8)))
        } else {
            content
        }
    }
}

public extension View {
    func pvCutPaper(_ active: Bool = true) -> some View { modifier(PVCutPaperModifier(active: active)) }
}

/// One stroked icon of the set: 1.5 grid units at 20 pt and above, 1.75 at 16 and below.
public struct PVIcon: View {
    let icon: PVShapes.Icon
    let size: CGFloat
    let color: Color?

    public init(_ icon: PVShapes.Icon, size: CGFloat = 20, color: Color? = nil) {
        self.icon = icon
        self.size = size
        self.color = color
    }

    public static func strokeWidth(at size: CGFloat) -> CGFloat {
        let units: CGFloat = size >= 20 ? 1.5 : (size <= 16 ? 1.75 : 1.75 - (size - 16) / 4 * 0.25)
        return units * size / 20
    }

    public var body: some View {
        let shape = PVPathShape(icon.d, grid: 20)
            .stroke(style: StrokeStyle(lineWidth: Self.strokeWidth(at: size), lineCap: .round, lineJoin: .round))
        Group {
            if let color { shape.foregroundStyle(color) } else { shape }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// The key mark (even-odd fill), small cut at 20 pt and below, with the accent dot when `dot`.
public struct PVMark: View {
    let size: CGFloat
    let color: Color
    let dot: Color?

    public init(size: CGFloat, color: Color = PV.text, dot: Color? = nil) {
        self.size = size
        self.color = color
        self.dot = dot
    }

    public var body: some View {
        ZStack {
            if let dot {
                Circle().fill(dot)
                    .frame(width: PVShapes.markDotRadius * 2 * size / 64, height: PVShapes.markDotRadius * 2 * size / 64)
                    .position(x: PVShapes.markDotCenter.x * size / 64, y: PVShapes.markDotCenter.y * size / 64)
            }
            PVPathShape(size <= 20 ? PVShapes.markSmall : PVShapes.mark, grid: 64)
                .fill(color, style: FillStyle(eoFill: true))
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// The status dot (connected = safe, not connected = danger, unknown = muted).
public struct PVDot: View {
    let color: Color
    let size: CGFloat
    public init(_ color: Color, size: CGFloat = 8) {
        self.color = color
        self.size = size
    }

    public var body: some View {
        Circle().fill(color).frame(width: size, height: size).accessibilityHidden(true)
    }
}

/// The filled "safe" glyph (circle with a cut-out check), the boards' done / registered mark.
public struct PVSafeGlyph: View {
    let size: CGFloat
    let on: Color
    public init(size: CGFloat = 16, on: Color = PV.bg) {
        self.size = size
        self.on = on
    }

    public var body: some View {
        ZStack {
            Circle().fill(PV.safe)
            PVPathShape("M4.8 8.2 7 10.4 11.2 6", grid: 16)
                .stroke(on, style: StrokeStyle(lineWidth: 1.8 * size / 16))
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// The filled attention triangle ("Needs rotation" tag and banner).
public struct PVAttentionGlyph: View {
    let size: CGFloat
    let cut: Color?
    public init(size: CGFloat = 16, cut: Color? = nil) {
        self.size = size
        self.cut = cut
    }

    public var body: some View {
        ZStack {
            PVPathShape("M8 1.5 15.5 14.5H.5Z", grid: 16).fill(PV.attention)
            if let cut {
                Rectangle().fill(cut).frame(width: 1.6 * size / 16, height: 4.5 * size / 16)
                    .position(x: 8 * size / 16, y: 8.25 * size / 16)
                Rectangle().fill(cut).frame(width: 1.6 * size / 16, height: 1.6 * size / 16)
                    .position(x: 8 * size / 16, y: 12.3 * size / 16)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// The filled danger square.
public struct PVDangerGlyph: View {
    let size: CGFloat
    let cross: Bool
    public init(size: CGFloat = 16, cross: Bool = true) {
        self.size = size
        self.cross = cross
    }

    public var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 2 * size / 16).fill(PV.danger).padding(size / 16)
            if cross {
                PVPathShape("M5.5 5.5 10.5 10.5M10.5 5.5 5.5 10.5", grid: 16)
                    .stroke(PV.bg, style: StrokeStyle(lineWidth: 1.6 * size / 16))
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

// MARK: buttons

public enum PVButtonKind {
    /// Accent fill (the screen's one main action).
    case primary
    /// Raised fill, strong border.
    case secondary
    /// Danger outline ("It isn't. Stop.", Revoke).
    case danger
    /// Danger fill (the recovery banner's cancel).
    case dangerFill
    /// Text only, accent ("Later", "Use master password").
    case link
}

public struct PVButtonStyle: ButtonStyle {
    let kind: PVButtonKind
    let height: CGFloat
    let fullWidth: Bool
    @Environment(\.isEnabled) private var enabled

    public init(_ kind: PVButtonKind = .primary, height: CGFloat? = nil, fullWidth: Bool = true) {
        self.kind = kind
        switch kind {
        case .primary: self.height = height ?? 52
        case .secondary, .danger: self.height = height ?? 48
        case .dangerFill: self.height = height ?? 40
        case .link: self.height = height ?? 44
        }
        self.fullWidth = fullWidth
    }

    public func makeBody(configuration: Configuration) -> some View {
        let pressed = configuration.isPressed
        let label = configuration.label
            .multilineTextAlignment(.center)
            .padding(.horizontal, kind == .link ? 0 : 14)
            .frame(maxWidth: fullWidth ? .infinity : nil, minHeight: height)
            .contentShape(Rectangle())
        return Group {
            switch kind {
            case .primary:
                // Cut paper in Kreatura, in every state (the fill only; the label's tap area is the box).
                label.font(PVType.sans(17, .bold)).foregroundStyle(PV.onAccent)
                    .background {
                        RoundedRectangle(cornerRadius: PV.radiusMd).fill(pressed ? PV.accentPressed : PV.accent).pvCutPaper()
                    }
            case .secondary:
                label.font(PVType.sans(16, .medium)).foregroundStyle(PV.text)
                    .background(pressed ? PV.border : PV.raised, in: RoundedRectangle(cornerRadius: PV.radiusMd))
                    .overlay(RoundedRectangle(cornerRadius: PV.radiusMd).stroke(PV.borderStrong, lineWidth: 1))
            case .danger:
                label.font(PVType.sans(16, .medium)).foregroundStyle(PV.danger)
                    .background(pressed ? PV.dangerBg : Color.clear, in: RoundedRectangle(cornerRadius: PV.radiusMd))
                    .overlay(RoundedRectangle(cornerRadius: PV.radiusMd).stroke(PV.dangerBorder, lineWidth: 1))
            case .dangerFill:
                label.font(PVType.sans(15, .bold)).foregroundStyle(PV.onDanger)
                    .background(PV.danger.opacity(pressed ? 0.8 : 1), in: RoundedRectangle(cornerRadius: PV.radiusSm))
            case .link:
                label.font(PVType.sans(15, .medium)).foregroundStyle(pressed ? PV.text : PV.accentHover)
            }
        }
        .opacity(enabled ? 1 : 0.45)
    }
}

public extension View {
    func pvButton(_ kind: PVButtonKind = .primary, height: CGFloat? = nil, fullWidth: Bool = true) -> some View {
        buttonStyle(PVButtonStyle(kind, height: height, fullWidth: fullWidth))
    }
}

/// An icon-only 44 × 44 button (copy, generate, add); `label` is its accessibility label.
public struct PVIconButton: View {
    let icon: PVShapes.Icon
    let label: String
    let size: CGFloat
    let action: () -> Void

    public init(_ icon: PVShapes.Icon, label: String, size: CGFloat = 20, action: @escaping () -> Void) {
        self.icon = icon
        self.label = label
        self.size = size
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            PVIcon(icon, size: size).frame(width: PV.touch, height: PV.touch).contentShape(Rectangle())
        }
        .foregroundStyle(PV.accentHover)
        .accessibilityLabel(label)
    }
}

// MARK: containers

/// A grouped card: surface fill, 1 px border, radius 8; put `PVDivider`s between rows.
public struct PVCard<Content: View>: View {
    let background: Color
    let content: Content
    public init(background: Color = PV.surface, @ViewBuilder content: () -> Content) {
        self.background = background
        self.content = content()
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(background, in: RoundedRectangle(cornerRadius: PV.radiusCard))
            .overlay(RoundedRectangle(cornerRadius: PV.radiusCard).stroke(PV.border, lineWidth: 1))
    }
}

public struct PVDivider: View {
    public init() {}
    public var body: some View { Rectangle().fill(PV.border).frame(height: 1) }
}

/// "WEBSITE", "THIS IPHONE": 13 pt bold, tracked, muted.
public struct PVSectionLabel: View {
    let text: String
    public init(_ text: String) { self.text = text }
    public var body: some View {
        Text(text.uppercased()).font(PVType.sans(13, .bold, relativeTo: .footnote)).tracking(0.78)
            .foregroundStyle(PV.textMuted).accessibilityAddTraits(.isHeader)
    }
}

/// The 1 / 3 progress bars of the setup steps.
public struct PVSteps: View {
    let current: Int
    let total: Int
    public init(_ current: Int, of total: Int) {
        self.current = current
        self.total = total
    }

    public var body: some View {
        HStack(spacing: 10) {
            HStack(spacing: 4) {
                ForEach(1 ... total, id: \.self) { i in
                    Rectangle().fill(i < current ? PV.text : (i == current ? PV.accent : PV.border)).frame(width: 28, height: 4)
                        .pvCutPaper(i == current)
                }
            }
            Text("\(current) / \(total)").pvMono(12, relativeTo: .caption1).foregroundStyle(PV.textMuted)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Step \(current) of \(total)")
    }
}

/// A banner: attention (amber), danger (red) or info (neutral).
public struct PVBanner<Content: View>: View {
    public enum Kind { case attention, danger, info }
    let kind: Kind
    let content: Content
    public init(_ kind: Kind, @ViewBuilder content: () -> Content) {
        self.kind = kind
        self.content = content()
    }

    public var body: some View {
        let (bg, line): (Color, Color) = {
            switch kind {
            case .attention: return (PV.attentionBg, PV.attentionBorder)
            case .danger: return (PV.dangerBg, PV.dangerBorder)
            case .info: return (Color.clear, PV.borderStrong)
            }
        }()
        VStack(alignment: .leading, spacing: 10) { content }
            .padding(.horizontal, 14).padding(.vertical, 12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(bg, in: RoundedRectangle(cornerRadius: PV.radiusMd))
            .overlay(RoundedRectangle(cornerRadius: PV.radiusMd).stroke(line, lineWidth: 1))
    }
}

/// The floating status toast ("Code copied · clears in 27 s").
public struct PVToast: View {
    let text: String
    let trailing: String?
    public init(_ text: String, trailing: String? = nil) {
        self.text = text
        self.trailing = trailing
    }

    public var body: some View {
        HStack(spacing: 10) {
            PVSafeGlyph(size: 14, on: PV.raised)
            Text(text).font(PVType.sans(14, relativeTo: .subheadline)).frame(maxWidth: .infinity, alignment: .leading)
            if let trailing { Text(trailing).pvMono(12, relativeTo: .caption1).foregroundStyle(PV.textMuted) }
        }
        .padding(.horizontal, 14)
        .frame(minHeight: 44)
        .background(PV.raised, in: RoundedRectangle(cornerRadius: PV.radiusCard))
        .overlay(RoundedRectangle(cornerRadius: PV.radiusCard).stroke(PV.borderStrong, lineWidth: 1))
        .shadow(color: .black.opacity(0.45), radius: 6, y: 4)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.updatesFrequently)
    }
}

// MARK: item pieces

/// The letter tile of an item row (32 pt) or header (52 / 60 pt).
public struct PVTile: View {
    let title: String
    let size: CGFloat
    public init(title: String, size: CGFloat = 32) {
        self.title = title
        self.size = size
    }

    public var body: some View {
        let hue = PV.tileHue(for: title)
        Text(PV.tileLetter(for: title))
            .font(PVType.sans(size * 0.46, .bold))
            .foregroundStyle(hue.fg)
            .frame(width: size, height: size)
            .background(hue.bg, in: RoundedRectangle(cornerRadius: size > 40 ? PV.radiusCard : PV.radiusMd))
            .accessibilityHidden(true)
    }
}

/// A secret in Fira Code (IBM Plex Mono in Kreatura) with the boards' colouring: digits `secret-digit`, symbols
/// `secret-symbol`, letters plain (so `0` / `O` and `l` / `1` can't be confused).
public struct PVSecretText: View {
    let value: String
    let size: CGFloat
    let weight: PVType.Weight
    let selectable: Bool

    /// `selectable`: only for non-secret values (fingerprints), so they can be copied to compare.
    public init(_ value: String, size: CGFloat = 16, weight: PVType.Weight = .regular, selectable: Bool = false) {
        self.value = value
        self.size = size
        self.weight = weight
        self.selectable = selectable
    }

    public enum Class: Equatable { case letter, digit, symbol }

    /// How each character is coloured (XCTest-able).
    public static func classify(_ c: Character) -> Class {
        if c.isASCII, c.isNumber { return .digit }
        if c.isLetter || c.isWhitespace { return .letter }
        return .symbol
    }

    public static func attributed(_ value: String) -> AttributedString {
        var out = AttributedString()
        for c in value {
            var piece = AttributedString(String(c))
            switch classify(c) {
            case .digit: piece.foregroundColor = PV.secretDigit
            case .symbol: piece.foregroundColor = PV.secretSymbol
            case .letter: piece.foregroundColor = PV.text
            }
            out += piece
        }
        return out
    }

    public var body: some View {
        if selectable {
            Text(Self.attributed(value)).pvMono(size, weight).textSelection(.enabled)
        } else {
            Text(Self.attributed(value)).pvMono(size, weight).textSelection(.disabled)
        }
    }
}

/// The TOTP countdown ring: `fraction` of the period left.
public struct PVRing: View {
    let fraction: Double
    let size: CGFloat
    public init(fraction: Double, size: CGFloat = 18) {
        self.fraction = fraction
        self.size = size
    }

    public var body: some View {
        ZStack {
            Circle().stroke(PV.border, lineWidth: 2.5 * size / 16).padding(1.25 * size / 16)
            Circle().trim(from: 0, to: max(0, min(1, fraction)))
                .stroke(PV.text, style: StrokeStyle(lineWidth: 2.5 * size / 16))
                .rotationEffect(.degrees(-90))
                .padding(1.25 * size / 16)
        }
        .frame(width: size, height: size)
    }
}

// MARK: inputs

/// A labelled field of the setup screens: label above, 48 pt box, accent outline while focused.
public struct PVField<Field: View>: View {
    let label: String
    let hint: String?
    let focused: Bool
    let mono: Bool
    let field: Field

    public init(_ label: String, hint: String? = nil, focused: Bool = false, mono: Bool = false, @ViewBuilder field: () -> Field) {
        self.label = label
        self.hint = hint
        self.focused = focused
        self.mono = mono
        self.field = field()
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label).font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
            field
                .accessibilityLabel(Text(label))
                .padding(.horizontal, 14)
                .frame(minHeight: 48)
                .background(mono ? PV.sunken : PV.raised, in: RoundedRectangle(cornerRadius: PV.radiusMd))
                .overlay(RoundedRectangle(cornerRadius: PV.radiusMd).stroke(focused ? PV.accent : PV.border, lineWidth: 1))
            if let hint { Text(hint).font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted) }
        }
    }
}

/// The boards' switch: on = accent track, dark knob; off = sunken track, strong border, muted knob.
public struct PVToggleStyle: ToggleStyle {
    public init() {}
    public func makeBody(configuration: Configuration) -> some View {
        Button { configuration.isOn.toggle() } label: {
            HStack(spacing: 12) {
                configuration.label.frame(maxWidth: .infinity, alignment: .leading)
                ZStack(alignment: configuration.isOn ? .trailing : .leading) {
                    Capsule().fill(configuration.isOn ? PV.accent : PV.sunken)
                        .overlay(Capsule().stroke(configuration.isOn ? Color.clear : PV.borderStrong, lineWidth: 1))
                        .pvCutPaper(configuration.isOn) // the cream "on" track, Kreatura only
                    Circle().fill(configuration.isOn ? PV.onAccent : PV.textMuted).padding(3)
                }
                .frame(width: 51, height: 31)
                .animation(.easeOut(duration: 0.15), value: configuration.isOn)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityRepresentation { Toggle(isOn: configuration.$isOn) { configuration.label } }
    }
}

/// A segmented control in the boards' style (Generator mode).
public struct PVSegmented<T: Hashable>: View {
    let options: [(T, String)]
    @Binding var selection: T
    public init(_ options: [(T, String)], selection: Binding<T>) {
        self.options = options
        _selection = selection
    }

    public var body: some View {
        HStack(spacing: 0) {
            ForEach(options.indices, id: \.self) { i in
                let (value, title) = options[i]
                let on = value == selection
                Button { selection = value } label: {
                    Text(title).font(PVType.sans(14, .medium, relativeTo: .subheadline))
                        .foregroundStyle(on ? PV.onSelection : PV.textMuted)
                        .frame(maxWidth: .infinity, minHeight: 32)
                        .background(on ? PV.selection : Color.clear, in: RoundedRectangle(cornerRadius: PV.radiusMd))
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        .padding(2)
        .background(PV.raised, in: RoundedRectangle(cornerRadius: PV.radiusCard))
    }
}

/// The search field of the lists.
public struct PVSearchField: View {
    let prompt: String
    @Binding var text: String
    public init(_ prompt: String, text: Binding<String>) {
        self.prompt = prompt
        _text = text
    }

    public var body: some View {
        HStack(spacing: 8) {
            PVIcon(.search, size: 16, color: PV.textMuted)
            TextField("", text: $text, prompt: Text(prompt).foregroundStyle(PV.textSubtle))
                .font(PVType.sans(16))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityLabel("Search")
            if !text.isEmpty {
                Button { text = "" } label: { PVIcon(.close, size: 14, color: PV.textMuted).frame(width: 32, height: 40) }
                    .accessibilityLabel("Clear search")
            }
        }
        .padding(.horizontal, 12)
        .frame(minHeight: 40)
        .background(PV.raised, in: RoundedRectangle(cornerRadius: PV.radiusMd))
    }
}

/// A plain row of a settings card: title left, value / chevron right, ≥ 48 pt.
public struct PVRow<Trailing: View>: View {
    let title: String
    let subtitle: String?
    let trailing: Trailing
    public init(_ title: String, subtitle: String? = nil, @ViewBuilder trailing: () -> Trailing) {
        self.title = title
        self.subtitle = subtitle
        self.trailing = trailing()
    }

    public var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(PVType.sans(16))
                if let subtitle {
                    Text(subtitle).font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            trailing
        }
        .padding(.horizontal, 14).padding(.vertical, 8)
        .frame(minHeight: 48)
        .contentShape(Rectangle())
    }
}

public extension PVRow where Trailing == EmptyView {
    init(_ title: String, subtitle: String? = nil) {
        self.init(title, subtitle: subtitle) { EmptyView() }
    }
}
