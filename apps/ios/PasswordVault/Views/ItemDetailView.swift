import SwiftUI
import UniformTypeIdentifiers
import VaultKit

/// Values revealed in this view. Dropped when the view goes away and on every lock (D22).
@MainActor
final class Revealed: ObservableObject {
    @Published var values: [String: String] = [:]
    @Published var otp: OtpCode?

    func clear() {
        values = [:]
        otp = nil
    }
}

/// The D24 gate for one action (review P78A-1): the library refuses a sensitive item's secrets
/// until the app answers its single-use challenge, so every reveal, copy, code, attachment and
/// "Sensitive" switch-off asks again (one Face ID = one use). Face ID with the separate
/// sensitive-gate key first; if that is cancelled or unavailable, the master password (Argon2id in
/// the library, compared with this unlock's KEK).
@MainActor
final class GateRunner: ObservableObject {
    @Published var askMp = false
    @Published var mp = ""
    private var pending: (itemId: String, purpose: SensitivePurpose, work: () async throws -> Void)?

    /// Runs `work` (one secret call of `purpose` on `itemId`) after a proof when `sensitive`.
    func run(_ session: VaultSession, busy: Busy, itemId: String, sensitive: Bool, purpose: SensitivePurpose,
             reason: String, work: @escaping () async throws -> Void)
    {
        guard sensitive else { return busy.run(work) }
        guard let c = session.client else { return }
        busy.run {
            do {
                try await SensitiveGate(keys: session.keys).prove(client: c, itemId: itemId, purpose: purpose, reason: reason)
            } catch {
                Log.keys.info("sensitive gate: \(VaultSession.code(error), privacy: .public); asking for the master password")
                self.pending = (itemId, purpose, work)
                self.askMp = true
                return
            }
            try await work()
        }
    }

    func confirmWithMp(_ session: VaultSession, busy: Busy) {
        let pw = mp
        mp = ""
        guard let c = session.client, let p = pending else { return }
        pending = nil
        busy.run {
            try await SensitiveGate.proveWithPassword(client: c, itemId: p.itemId, purpose: p.purpose, masterPassword: pw)
            try await p.work()
        }
    }

    func cancel() {
        mp = ""
        pending = nil
    }
}

extension View {
    /// The master-password fallback of a `GateRunner`.
    func sensitiveMpAlert(_ gate: GateRunner, session: VaultSession, busy: Busy) -> some View {
        alert("Master password", isPresented: Binding(get: { gate.askMp }, set: { gate.askMp = $0 })) {
            SecureField("Master password", text: Binding(get: { gate.mp }, set: { gate.mp = $0 }))
            Button("Confirm") { gate.confirmWithMp(session, busy: busy) }
            Button("Cancel", role: .cancel) { gate.cancel() }
        } message: {
            Text("This entry is sensitive.")
        }
    }
}

/// "Code copied · clears in 27 s": what was copied and when the pasteboard drops it (the D22
/// clipboard policy's expiry, `ClipboardPolicy.default.lifetime`).
struct CopyNotice: Equatable {
    let what: String
    let until: Date

    static func now(_ what: String) -> CopyNotice {
        CopyNotice(what: what, until: Date().addingTimeInterval(ClipboardPolicy.default.lifetime))
    }
}

/// How a URL rule matches (url-matching modes), as the detail and editor show it.
enum UrlModes {
    static func label(_ mode: String) -> String {
        switch mode {
        case "", "host": return "Exact host"
        case "host+port": return "Exact host and port"
        case "domain": return "Domain and its subdomains"
        case "prefix": return "URL prefix"
        case "regex": return "Regular expression"
        case "never": return "Never offered"
        default: return mode
        }
    }
}

/// M-iPhone "Item detail" / M-iPad detail column: tile + title, "Needs rotation" (changed on a
/// computer with the extension, D12/D38), the fields with copy buttons (concealed ones: tap to
/// show; the one-time code with its ring), passkeys, websites with their match mode, attachments,
/// history, trash.
struct ItemDetailView: View {
    @EnvironmentObject var session: VaultSession
    let summary: ItemSummary
    var onChange: () -> Void
    /// The iPad's detail column (label column beside the value).
    var wide = false
    @StateObject private var busy = Busy()
    @StateObject private var revealed = Revealed()
    @StateObject private var gate = GateRunner()
    @State private var detail: ItemDetail?
    /// This login's passkeys (metadata only: rp id, user name, created; no key material).
    @State private var passkeys: [PasskeyIdentity] = []
    @State private var editing = false
    @State private var importing = false
    @State private var copied: CopyNotice?
    @State private var confirmDelete = false
    @Environment(\.dismiss) private var dismiss

    /// `preloaded`: a detail to show before (or without) `load()`, for the render tests.
    init(summary: ItemSummary, onChange: @escaping () -> Void, wide: Bool = false, preloaded: ItemDetail? = nil) {
        self.summary = summary
        self.onChange = onChange
        self.wide = wide
        _detail = State(initialValue: preloaded)
    }

    /// The item's current flag (the detail's, once loaded).
    var sensitive: Bool { detail?.summary.sensitive ?? summary.sensitive }
    var current: ItemSummary { detail?.summary ?? summary }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header
                if current.needsRotation {
                    PVBanner(.attention) {
                        HStack(alignment: .firstTextBaseline, spacing: 12) {
                            PVAttentionGlyph(size: 16, cut: PV.attentionBg)
                            (Text("Needs rotation. ").bold().foregroundColor(PV.attention)
                                + Text("Change it on a computer with the extension."))
                                .font(PVType.sans(15, relativeTo: .subheadline))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
                if sensitive {
                    HStack(spacing: 8) {
                        PVIcon(.lock, size: 16, color: PV.textMuted)
                        Text("Sensitive: every show, copy or fill asks for \(Biometry.name)").font(PVType.sans(13, relativeTo: .footnote))
                            .foregroundStyle(PV.textMuted)
                    }
                }
                if let d = detail {
                    fieldsCard(d)
                    if let notes = d.fields.first(where: { $0.fieldId == "notes" }) {
                        PVSectionLabel("Notes")
                        PVCard { fieldRow(notes, last: true) }
                    }
                    if !d.summary.urlRules.isEmpty { websites(d) }
                    if d.summary.kind == "login", !passkeys.isEmpty {
                        Text("Signs in on these sites through the AutoFill passkey sheet. Removing a single passkey isn't possible yet; moving the login to the trash stops all of them.")
                            .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    attachments(d)
                    actions(d)
                }
                ErrorLine(text: busy.error)
                if busy.running, detail == nil { ProgressView().tint(PV.textMuted).frame(maxWidth: .infinity) }
            }
            .padding(.horizontal, wide ? 32 : 16)
            .padding(.top, 8)
            .padding(.bottom, copied == nil ? 24 : 80)
            .frame(maxWidth: wide ? 760 : .infinity, alignment: .leading)
        }
        .pvScreen()
        .overlay(alignment: .bottom) { toast }
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if let d = detail, !d.summary.trashed {
                Button("Edit") { editing = true }.foregroundStyle(PV.accentHover)
            }
        }
        .sheet(isPresented: $editing) {
            if let d = detail {
                NavigationStack { ItemEditorView(mode: .edit(d), onSaved: { load(); onChange() }) }
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
            if case let .success(url) = result { addAttachment(url) }
        }
        .confirmationDialog("Delete this item forever?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete forever", role: .destructive) { act { try await $0.deleteItem(itemId: summary.itemId) } }
        }
        .sensitiveMpAlert(gate, session: session, busy: busy)
        .task { load() }
        .onDisappear { revealed.clear() }
        .onChange(of: session.lockGeneration) { _, _ in revealed.clear() }
    }

    var header: some View {
        HStack(spacing: 14) {
            ItemTile(summary: current, size: wide ? 60 : 52)
            VStack(alignment: .leading, spacing: 4) {
                Text(current.title).pvTitle(wide ? 28 : 26, relativeTo: .title)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                if current.needsRotation { rotationTag }
                Text("\(ItemKinds.name(current.kind)) · edited \(Self.relative(current.updatedMs))")
                    .font(PVType.sans(14, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
            }
        }
    }

    var rotationTag: some View {
        HStack(spacing: 5) {
            PVAttentionGlyph(size: 11)
            Text("Needs rotation").font(PVType.sans(12, .bold, relativeTo: .caption))
        }
        .foregroundStyle(PV.attention)
        .padding(.horizontal, 7)
        .frame(minHeight: 22)
        .overlay(RoundedRectangle(cornerRadius: PV.radius(3)).stroke(PV.attention, lineWidth: 1))
    }

    static func relative(_ ms: Int64) -> String {
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .full
        return f.localizedString(for: Date(timeIntervalSince1970: Double(ms) / 1000), relativeTo: Date())
    }

    func fieldsCard(_ d: ItemDetail) -> some View {
        let fields = d.fields.filter { $0.fieldId != "notes" }
        return PVCard {
            ForEach(Array(fields.enumerated()), id: \.element.fieldId) { i, f in
                fieldRow(f, last: i == fields.count - 1 && passkeys.isEmpty)
            }
            if d.summary.kind == "login" {
                ForEach(Array(passkeys.enumerated()), id: \.element.credentialId) { i, p in
                    passkeyRow(p)
                    if i < passkeys.count - 1 { PVDivider() }
                }
            }
        }
    }

    @ViewBuilder
    func fieldRow(_ f: ItemField, last: Bool) -> some View {
        let value = f.value ?? revealed.values[f.fieldId]
        let label = f.concealed && f.kind != "otp" ? (value == nil ? "\(f.label) · tap to show" : "\(f.label) · tap to hide") : f.label
        HStack(spacing: 12) {
            if wide {
                Text(f.label).font(PVType.sans(14, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
                    .frame(width: 150, alignment: .leading)
            }
            VStack(alignment: .leading, spacing: 2) {
                if !wide { Text(label).font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted) }
                if f.kind == "otp" {
                    OtpRow(itemId: summary.itemId, sensitive: sensitive, revealed: revealed, gated: gated) { code in
                        Clipboard.copySecret(code)
                        copied = .now("Code copied")
                    }
                } else if let value {
                    if f.concealed {
                        PVSecretText(value, size: 16)
                    } else if f.fieldId == "notes" || value.contains("\n") {
                        Text(value).font(PVType.sans(16)).textSelection(.disabled)
                    } else {
                        Text(value).pvMono(16).textSelection(.disabled)
                    }
                } else {
                    Text("••••••••••••••").pvMono(16).tracking(2.5).foregroundStyle(PV.textMuted)
                        .accessibilityLabel("Hidden")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
            .onTapGesture { toggleReveal(f) }
            .accessibilityElement(children: f.kind == "otp" ? .contain : .combine)
            .accessibilityAddTraits(f.concealed && f.kind != "otp" ? .isButton : [])
            .accessibilityAction { toggleReveal(f) }
            if f.kind != "otp" {
                PVIconButton(.copy, label: "Copy \(f.label.lowercased())") { copy(f) }
            }
        }
        .padding(.leading, wide ? 16 : 14).padding(.trailing, 8).padding(.vertical, 6)
        .frame(minHeight: f.kind == "otp" ? 64 : 60)
        if !last { PVDivider() }
    }

    func passkeyRow(_ p: PasskeyIdentity) -> some View {
        HStack(spacing: 12) {
            if wide {
                Text("Passkey").font(PVType.sans(14)).foregroundStyle(PV.textMuted).frame(width: 150, alignment: .leading)
            }
            PVSafeGlyph(size: 16, on: PV.surface)
            VStack(alignment: .leading, spacing: 2) {
                (Text("Passkey for ") + Text(p.rpId).font(Font(PVType.monoUIFont(13, category: .large) as CTFont)).foregroundColor(PV.textMuted))
                    .font(PVType.sans(15, relativeTo: .subheadline))
                Text("\(p.displayName.map { "\(p.userName) (\($0))" } ?? p.userName) · created \(Date(timeIntervalSince1970: Double(p.createdAtMs) / 1000).formatted(date: .abbreviated, time: .omitted))")
                    .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 14)
        .frame(minHeight: 52)
        .accessibilityElement(children: .combine)
    }

    func websites(_ d: ItemDetail) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            PVSectionLabel(d.summary.urlRules.count == 1 ? "Website" : "Websites")
            PVCard {
                ForEach(Array(d.summary.urlRules.enumerated()), id: \.offset) { i, r in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(r.value).pvMono(14).lineLimit(2)
                        Text(UrlModes.label(r.mode)).font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                    }
                    .padding(.horizontal, 14).padding(.vertical, 12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityElement(children: .combine)
                    if i < d.summary.urlRules.count - 1 { PVDivider() }
                }
            }
        }
    }

    func attachments(_ d: ItemDetail) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if !d.attachments.isEmpty || !d.summary.trashed { PVSectionLabel("Attachments") }
            if !d.attachments.isEmpty || !d.summary.trashed {
                PVCard {
                    ForEach(d.attachments, id: \.attachmentId) { a in
                        NavigationLink {
                            AttachmentView(itemId: summary.itemId, attachment: a, sensitive: d.summary.sensitive)
                        } label: {
                            HStack(spacing: 12) {
                                PVIcon(.attach, size: 18, color: PV.textMuted)
                                Text(a.name).lineLimit(1).frame(maxWidth: .infinity, alignment: .leading)
                                Text(ByteCountFormatter.string(fromByteCount: Int64(a.size), countStyle: .file))
                                    .pvMono(13).foregroundStyle(PV.textMuted)
                                PVIcon(.chevronRight, size: 14, color: PV.borderStrong)
                            }
                            .padding(.horizontal, 14).frame(minHeight: 52).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .contextMenu {
                            Button("Remove", role: .destructive) { removeAttachment(a) }
                        }
                        .accessibilityAction(named: "Remove") { removeAttachment(a) }
                        PVDivider()
                    }
                    if !d.summary.trashed {
                        Button { importing = true } label: {
                            HStack(spacing: 12) {
                                PVIcon(.add, size: 20)
                                Text("Add attachment")
                            }
                            .padding(.horizontal, 14).frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(PV.accentHover)
                    }
                }
            }
        }
    }

    func actions(_ d: ItemDetail) -> some View {
        VStack(spacing: 10) {
            if d.summary.kind == "login" {
                NavigationLink { HistoryView(summary: d.summary) } label: { Text("Password history") }.pvButton(.secondary)
            }
            if d.summary.trashed {
                Button("Restore") { act { try await $0.restoreItem(itemId: summary.itemId) } }.pvButton(.secondary)
                Button("Delete forever") { confirmDelete = true }.pvButton(.danger)
            } else {
                Button("Move to trash") { act { try await $0.trashItem(itemId: summary.itemId) } }.pvButton(.danger)
            }
        }
        .padding(.top, 8)
        .disabled(busy.running)
    }

    @ViewBuilder var toast: some View {
        if let c = copied {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let left = Int(c.until.timeIntervalSince(ctx.date).rounded(.up))
                if left > 0 {
                    PVToast(c.what, trailing: "clears in \(left) s")
                        .onTapGesture { copied = nil }
                } else {
                    Color.clear.frame(height: 0).onAppear { copied = nil }
                }
            }
            .padding(.horizontal, 16).padding(.bottom, 16)
            .transition(.opacity)
        }
    }

    func load() {
        guard let c = session.client else { return }
        busy.run {
            detail = try await c.item(itemId: summary.itemId)
            // Passkeys of this login (the core lists those of logins offered for passkeys: not
            // trashed or archived).
            passkeys = (detail?.summary.kind == "login")
                ? try await c.allPasskeyRefs().filter { $0.itemId == summary.itemId } : []
        }
    }

    /// Runs `work` (one secret call) after the D24 proof when the item is sensitive.
    func gated(_ purpose: SensitivePurpose, _ reason: String, _ work: @escaping () async throws -> Void) {
        gate.run(session, busy: busy, itemId: summary.itemId, sensitive: sensitive, purpose: purpose, reason: reason, work: work)
    }

    /// A tap on a concealed value: show it (one D24 proof when sensitive) or hide it again.
    func toggleReveal(_ f: ItemField) {
        guard f.concealed, f.kind != "otp" else { return }
        if revealed.values[f.fieldId] != nil {
            revealed.values[f.fieldId] = nil
        } else {
            reveal(f.fieldId)
        }
    }

    func reveal(_ fieldId: String) {
        guard let c = session.client else { return }
        gated(.reveal, "Show a sensitive entry") {
            revealed.values[fieldId] = try await c.revealField(itemId: summary.itemId, fieldId: fieldId)
        }
    }

    func copy(_ f: ItemField) {
        let what = "\(f.label) copied"
        if let v = f.value {
            Clipboard.copySecret(v)
            copied = .now(what)
            return
        }
        guard let c = session.client else { return }
        gated(.reveal, "Copy from a sensitive entry") {
            Clipboard.copySecret(try await c.revealField(itemId: summary.itemId, fieldId: f.fieldId))
            copied = .now(what)
        }
    }

    func act(_ op: @escaping (VaultClient) async throws -> Void) {
        guard let c = session.client else { return }
        busy.run {
            try await op(c)
            await session.persistState(force: false)
            onChange()
            dismiss()
        }
    }

    func addAttachment(_ url: URL) {
        guard let c = session.client else { return }
        busy.run {
            let ok = url.startAccessingSecurityScopedResource()
            defer { if ok { url.stopAccessingSecurityScopedResource() } }
            let data = try Data(contentsOf: url)
            let mime = UTType(filenameExtension: url.pathExtension)?.preferredMIMEType ?? "application/octet-stream"
            _ = try await c.addAttachment(itemId: summary.itemId, name: url.lastPathComponent, mime: mime, content: data)
            load()
        }
    }

    func removeAttachment(_ a: AttachmentInfo) {
        guard let c = session.client else { return }
        busy.run {
            _ = try await c.removeAttachment(itemId: summary.itemId, attachmentId: a.attachmentId)
            load()
        }
    }
}

/// A TOTP code (`otpCode`, same gate as a reveal) with the countdown ring. Refreshed when its
/// period ends, except on a sensitive item: there each code is one proof, so it hides and "Show
/// code" asks again.
struct OtpRow: View {
    @EnvironmentObject var session: VaultSession
    let itemId: String
    let sensitive: Bool
    @ObservedObject var revealed: Revealed
    let gated: (SensitivePurpose, String, @escaping () async throws -> Void) -> Void
    let copy: (String) -> Void
    @State private var fetchedAt = Date()

    /// "482913" → "482 913" (groups of three from the left; 8 digits → "4829 1307").
    static func grouped(_ code: String) -> String {
        guard code.count > 4, code.allSatisfy(\.isNumber) else { return code }
        let size = code.count % 3 == 0 ? 3 : (code.count % 4 == 0 ? 4 : 3)
        var out = ""
        for (i, ch) in code.enumerated() {
            if i > 0, i % size == 0 { out.append(" ") }
            out.append(ch)
        }
        return out
    }

    var body: some View {
        if let code = revealed.otp {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let left = Int(code.secondsRemaining) - Int(ctx.date.timeIntervalSince(fetchedAt))
                HStack(spacing: 10) {
                    Text(Self.grouped(code.code)).pvMono(22, .medium, relativeTo: .title2)
                        .accessibilityLabel(code.code.map(String.init).joined(separator: " "))
                    PVRing(fraction: Double(max(left, 0)) / Double(max(code.period, 1)))
                        .accessibilityLabel("\(max(left, 0)) seconds left")
                    Spacer()
                    PVIconButton(.copy, label: "Copy code") { copy(code.code) }
                }
                .onChange(of: left <= 0) { _, expired in
                    guard expired else { return }
                    if sensitive { revealed.otp = nil } else { Task { try? await fetch() } }
                }
            }
        } else {
            Button("Show code") { gated(.reveal, "Show a one-time code") { try await fetch() } }
                .pvButton(.link, fullWidth: false)
        }
    }

    func fetch() async throws {
        guard let c = session.client else { return }
        let code = try await c.otpCode(itemId: itemId)
        fetchedAt = Date()
        revealed.otp = code
    }
}

struct HistoryView: View {
    @EnvironmentObject var session: VaultSession
    let summary: ItemSummary
    @StateObject private var busy = Busy()
    @StateObject private var revealed = Revealed()
    @StateObject private var gate = GateRunner()
    @State private var entries: [PasswordHistoryEntry] = []

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Password history").pvTitle(28, relativeTo: .title).accessibilityAddTraits(.isHeader)
                if entries.isEmpty, !busy.running {
                    Text("No earlier passwords.").foregroundStyle(PV.textMuted)
                } else {
                    PVCard {
                        ForEach(Array(entries.enumerated()), id: \.element.index) { i, e in
                            HStack(spacing: 8) {
                                VStack(alignment: .leading, spacing: 4) {
                                    if let v = revealed.values["history:\(e.index)"] {
                                        PVSecretText(v)
                                    } else {
                                        Text("••••••••").pvMono(16).foregroundStyle(PV.textMuted)
                                    }
                                    Text("\(e.reason) · \(Date(timeIntervalSince1970: Double(e.retiredMs) / 1000).formatted())")
                                        .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                PVIconButton(.reveal, label: "Show earlier password") { reveal(e.index, copy: false) }
                                PVIconButton(.copy, label: "Copy earlier password") { reveal(e.index, copy: true) }
                            }
                            .padding(.leading, 14).padding(.trailing, 4).padding(.vertical, 6)
                            if i < entries.count - 1 { PVDivider() }
                        }
                    }
                }
                ErrorLine(text: busy.error)
            }
            .padding(16)
        }
        .pvScreen()
        .navigationBarTitleDisplayMode(.inline)
        .sensitiveMpAlert(gate, session: session, busy: busy)
        .task {
            guard let c = session.client else { return }
            busy.run { entries = try await c.passwordHistory(itemId: summary.itemId) }
        }
        .onDisappear { revealed.clear() }
        .onChange(of: session.lockGeneration) { _, _ in revealed.clear() }
    }

    func reveal(_ i: UInt32, copy: Bool) {
        guard let c = session.client else { return }
        gate.run(session, busy: busy, itemId: summary.itemId, sensitive: summary.sensitive, purpose: .reveal,
                 reason: "Show an earlier password")
        {
            let v = try await c.revealField(itemId: summary.itemId, fieldId: "history:\(i)")
            if copy { Clipboard.copySecret(v) } else { revealed.values["history:\(i)"] = v }
        }
    }
}

/// Shows an attachment in memory only (D3: nothing decrypted is written to disk).
struct AttachmentView: View {
    @EnvironmentObject var session: VaultSession
    let itemId: String
    let attachment: AttachmentInfo
    let sensitive: Bool
    @StateObject private var busy = Busy()
    @StateObject private var gate = GateRunner()
    @State private var data: Data?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text(attachment.name).pvTitle(22, relativeTo: .title2)
                if let data {
                    if let img = UIImage(data: data) {
                        Image(uiImage: img).resizable().scaledToFit()
                    } else if let text = String(data: data, encoding: .utf8) {
                        Text(text).pvMono(14).frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        Text("No preview for \(attachment.mime ?? "this type"). Nothing is saved to the device.")
                            .foregroundStyle(PV.textMuted)
                    }
                } else {
                    Button("Open") { open() }.pvButton().disabled(busy.running)
                }
                ErrorLine(text: busy.error)
            }
            .padding(16)
        }
        .pvScreen()
        .navigationBarTitleDisplayMode(.inline)
        .sensitiveMpAlert(gate, session: session, busy: busy)
        .onDisappear { data = nil }
        .onChange(of: session.lockGeneration) { _, _ in data = nil }
    }

    func open() {
        guard let c = session.client else { return }
        gate.run(session, busy: busy, itemId: itemId, sensitive: sensitive, purpose: .reveal, reason: "Open a sensitive attachment") {
            data = try await c.readAttachment(itemId: itemId, attachmentId: attachment.attachmentId)
        }
    }
}
