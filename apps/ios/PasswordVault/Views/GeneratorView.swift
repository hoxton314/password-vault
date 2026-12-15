import SwiftUI
import VaultKit

/// M-iPhone "Generator" (pure functions in the core): random password or passphrase, the value
/// with coloured digits and symbols, its entropy with the desktop's verdict, the options, Again /
/// Copy. (The board's third mode, "PIN", has no generator in the core and isn't built.)
struct GeneratorView: View {
    enum Mode: Hashable { case random, passphrase }

    @State private var mode = Mode.random
    /// The core's defaults (`generator::DEFAULT_LENGTH` 24, `MP_DICEWARE_WORDS` 7) and floors
    /// (`MIN_LENGTH` 12, 5 words ≈ 64.6 bits, as the desktop's slider).
    @State private var length = 24
    @State private var digits = true
    @State private var symbols = true
    @State private var words = 7
    @State private var separator = PassphraseSeparator.hyphen
    @State private var value: GeneratedSecret?
    @State private var error: String?
    @State private var copied: CopyNotice?

    static let lengths = 12 ... 64
    static let wordCounts = 5 ... 12

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Generator").pvTitle(32, relativeTo: .largeTitle).accessibilityAddTraits(.isHeader)
                    .padding(.top, 44)
                PVSegmented([(Mode.random, "Random"), (Mode.passphrase, "Passphrase")], selection: $mode)
                    .accessibilityLabel("Generator mode")
                Group {
                    if let value {
                        PVSecretText(value.value, size: 19)
                            .lineSpacing(6)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(" ").pvMono(19)
                    }
                }
                .padding(.horizontal, 16).padding(.vertical, 18)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(PV.sunken, in: RoundedRectangle(cornerRadius: PV.radiusCard))
                .overlay(RoundedRectangle(cornerRadius: PV.radiusCard).stroke(PV.border, lineWidth: 1))
                if let value { verdictLine(value.entropyBits) }
                options
                ErrorLine(text: error)
                HStack(spacing: 10) {
                    Button("Again") { generate() }.pvButton(.secondary, height: 50)
                    Button("Copy") {
                        guard let v = value?.value else { return }
                        Clipboard.copySecret(v)
                        copied = .now("Copied")
                    }
                    .pvButton(.primary, height: 50).disabled(value == nil)
                }
                if let c = copied {
                    TimelineView(.periodic(from: .now, by: 1)) { ctx in
                        let left = Int(c.until.timeIntervalSince(ctx.date).rounded(.up))
                        if left > 0 { PVToast(c.what, trailing: "clears in \(left) s") }
                    }
                }
            }
            .padding(.horizontal, 16).padding(.bottom, 24)
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .pvScreen()
        .toolbar(.hidden, for: .navigationBar)
        .onAppear { if value == nil { generate() } }
        .onDisappear { value = nil; copied = nil }
        .onChange(of: mode) { _, _ in generate() }
        .onChange(of: length) { _, _ in generate() }
        .onChange(of: digits) { _, _ in generate() }
        .onChange(of: symbols) { _, _ in generate() }
        .onChange(of: words) { _, _ in generate() }
        .onChange(of: separator) { _, _ in generate() }
    }

    /// The desktop generator's verdict (`pvault-desktop` `generator::verdict`).
    enum Tone: Equatable { case safe, attention, danger }

    static func verdict(_ bits: Double) -> (tone: Tone, word: String) {
        if bits >= 100 { return (.safe, "very strong") }
        if bits >= 80 { return (.safe, "strong") }
        if bits >= 64 { return (.attention, "acceptable for a site password") }
        return (.danger, "too weak")
    }

    func verdictLine(_ bits: Double) -> some View {
        let v = Self.verdict(bits)
        let color: Color = v.tone == .safe ? PV.safe : (v.tone == .attention ? PV.attention : PV.danger)
        let detail = mode == .passphrase ? "\(words) words" : "\(length) characters"
        return HStack(spacing: 8) {
            if v.tone == .safe { PVSafeGlyph(size: 14) } else if v.tone == .attention { PVAttentionGlyph(size: 14) } else { PVDangerGlyph(size: 14) }
            Text(String(format: "≈ %.0f bits", bits)).pvMono(14).foregroundStyle(color)
            Text("· \(detail) · \(v.word)").font(PVType.sans(14, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder var options: some View {
        PVCard {
            if mode == .passphrase {
                stepper("Words", value: $words, range: Self.wordCounts)
                PVDivider()
                HStack {
                    Text("Separator")
                    Spacer()
                    Menu {
                        Picker("Separator", selection: $separator) {
                            Text("Hyphen  -").tag(PassphraseSeparator.hyphen)
                            Text("Space").tag(PassphraseSeparator.space)
                            Text("Dot  .").tag(PassphraseSeparator.dot)
                            Text("Underscore  _").tag(PassphraseSeparator.underscore)
                        }
                    } label: {
                        Text(Self.separatorLabel(separator)).pvMono(16).foregroundStyle(PV.textMuted)
                            .frame(minWidth: 44, minHeight: 44, alignment: .trailing)
                    }
                    .accessibilityLabel("Separator, \(Self.separatorName(separator))")
                }
                .padding(.horizontal, 14).frame(minHeight: 52)
            } else {
                stepper("Length", value: $length, range: Self.lengths)
                PVDivider()
                Toggle("Digits", isOn: $digits).toggleStyle(PVToggleStyle()).padding(.horizontal, 14).frame(minHeight: 52)
                PVDivider()
                Toggle("Symbols", isOn: $symbols).toggleStyle(PVToggleStyle()).padding(.horizontal, 14).frame(minHeight: 52)
            }
        }
    }

    static func separatorLabel(_ s: PassphraseSeparator) -> String {
        switch s {
        case .hyphen: return "-"
        case .space: return "␣"
        case .dot: return "."
        case .underscore: return "_"
        }
    }

    static func separatorName(_ s: PassphraseSeparator) -> String {
        switch s {
        case .hyphen: return "hyphen"
        case .space: return "space"
        case .dot: return "dot"
        case .underscore: return "underscore"
        }
    }

    func stepper(_ title: String, value: Binding<Int>, range: ClosedRange<Int>) -> some View {
        HStack {
            Text(title)
            Spacer()
            HStack(spacing: 14) {
                Button { value.wrappedValue = max(range.lowerBound, value.wrappedValue - 1) } label: { Text("−") }
                    .buttonStyle(StepButton()).disabled(value.wrappedValue <= range.lowerBound)
                    .accessibilityLabel(title == "Words" ? "Fewer words" : "Shorter")
                Text("\(value.wrappedValue)").pvMono(16).frame(minWidth: 24)
                Button { value.wrappedValue = min(range.upperBound, value.wrappedValue + 1) } label: { Text("+") }
                    .buttonStyle(StepButton()).disabled(value.wrappedValue >= range.upperBound)
                    .accessibilityLabel(title == "Words" ? "More words" : "Longer")
            }
        }
        .padding(.horizontal, 14).frame(minHeight: 52)
        .accessibilityElement(children: .contain)
    }

    func generate() {
        do {
            value = mode == .passphrase
                ? try generatePassphrase(words: UInt32(words), separator: separator)
                : try generatePassword(options: PasswordOptions(length: UInt32(length), digits: digits, symbols: symbols, rules: nil))
            error = nil
        } catch {
            self.error = VaultSession.message(error)
        }
    }
}

/// The − / + of the generator's options: 36 × 32 drawn, 44 × 44 to tap.
struct StepButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(PVType.sans(18, .medium))
            .foregroundStyle(PV.text)
            .frame(width: 36, height: 32)
            .background(configuration.isPressed ? PV.border : PV.raised, in: RoundedRectangle(cornerRadius: PV.radiusMd))
            .overlay(RoundedRectangle(cornerRadius: PV.radiusMd).stroke(PV.borderStrong, lineWidth: 1))
            .frame(width: 44, height: 44)
            .contentShape(Rectangle())
            .opacity(enabled ? 1 : 0.4)
    }
}
