import SwiftUI
import VaultKit

/// One field in the editor. Existing values are never revealed to edit (`keep`), ffi README.
struct EditField: Identifiable {
    let id = UUID()
    var fieldId: String?
    var label: String
    /// Draft kind: the built-in name (`username`, …) or `custom_text` / `custom_hidden`.
    var kind: String
    var value = ""
    var keep = false
    var concealed = false
}

/// M-iPhone "Item editor": create or edit any item type (drafts list the whole item; ffi README /
/// `items/model.rs`). System C over the grouped form: secrets in Fira Code with coloured digits and
/// symbols, generate next to each password, website rows with their match mode, the boards' switch.
/// "Scan one-time code QR" (M-iPhone "Scan QR", `QRScanView`) fills the login's one-time-code field.
struct ItemEditorView: View {
    enum Mode {
        case create(vaults: [VaultInfo])
        case edit(ItemDetail)
    }

    @EnvironmentObject var session: VaultSession
    let mode: Mode
    var onSaved: () -> Void
    @Environment(\.dismiss) private var dismiss
    @StateObject private var busy = Busy()
    @StateObject private var gate = GateRunner()
    /// The revision `beginEdit` opened (P78A-8: the library keeps the merge base only while this
    /// editor is open).
    @State private var baseRevision: UInt64?
    @State private var saved = false

    @State private var kind = "login"
    @State private var vaultId = ""
    @State private var title = ""
    @State private var fields: [EditField] = []
    @State private var urls: [UrlRule] = []
    @State private var notes = ""
    @State private var keepNotes = false
    @State private var hadNotes = false
    @State private var favorite = false
    @State private var sensitive = false
    /// "Remove icon" went through (data-model §17).
    @State private var iconRemoved = false
    @State private var loaded = false
    /// The one-time-code field the scanner is open for.
    @State private var scanningField: UUID?
    /// "Type the otpauth:// link instead": focus this field once the scanner has closed.
    @State private var focusAfterScan: UUID?
    @FocusState private var focused: UUID?
    /// Kept ("Unchanged") one-time-code fields opened for typing by "Type the otpauth:// link
    /// instead": left empty, they stay kept on Save (the stored code isn't deleted by a detour).
    @State private var typingInsteadOfKept: Set<UUID> = []

    var isEdit: Bool { if case .edit = mode { return true } else { return false } }

    var body: some View {
        Form {
            if case let .create(vaults) = mode {
                Section {
                    Picker("Type", selection: $kind) {
                        ForEach(itemKinds().filter { $0 != "unknown" }, id: \.self) { Text(ItemKinds.name($0)).tag($0) }
                    }
                    .onChange(of: kind) { _, k in fields = template(k) }
                    if vaults.count > 1 {
                        Picker("Vault", selection: $vaultId) {
                            ForEach(vaults, id: \.vaultId) { Text($0.name).tag($0.vaultId) }
                        }
                    }
                }
            }
            Section { TextField("Title", text: $title).font(PVType.sans(16)) } header: { PVSectionLabel("Title") }
            Section {
                ForEach($fields) { $f in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(f.label).font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                        if f.keep {
                            HStack {
                                Text("Unchanged").foregroundStyle(Theme.secondaryText)
                                Spacer()
                                Button("Replace") { f.keep = false }.buttonStyle(.borderless)
                            }
                        } else if f.concealed {
                            HStack {
                                SecureField(f.label, text: $f.value).pvMono(15)
                                    .focused($focused, equals: f.id)
                                if f.kind == "password" || f.kind == "custom_hidden" {
                                    PVIconButton(.generate, label: "Generate a new password") {
                                        f.value = (try? generatePassword(options: PasswordOptions(length: 20, digits: true, symbols: true, rules: nil)).value) ?? ""
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        } else {
                            TextField(f.label, text: $f.value)
                                .textInputAutocapitalization(.never).autocorrectionDisabled()
                                .pvMono(15)
                                .focused($focused, equals: f.id)
                        }
                        if f.kind == "otp", !(f.fieldId ?? "").hasPrefix("cf:") {
                            Button { scanningField = f.id } label: {
                                HStack(spacing: 12) {
                                    PVIcon(.qr, size: 20)
                                    Text("Scan one-time code QR").font(PVType.sans(16, relativeTo: .body))
                                }
                                .frame(maxWidth: .infinity, minHeight: PV.touch, alignment: .leading)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.borderless)
                            .foregroundStyle(PV.accentHover)
                        }
                    }
                }
                .onDelete { fields.remove(atOffsets: $0) }
                Menu("Add field") {
                    Button("Text") { fields.append(EditField(label: "Field", kind: "custom_text")) }
                    Button("Hidden") { fields.append(EditField(label: "Secret", kind: "custom_hidden", concealed: true)) }
                }
            } header: { PVSectionLabel("Fields") }
            if kind == "login" {
                Section {
                    ForEach(urls.indices, id: \.self) { i in
                        VStack {
                            TextField("https://example.com", text: $urls[i].value)
                                .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                                .pvMono(15)
                            Picker("Match", selection: $urls[i].mode) {
                                Text("Exact host (default)").tag("")
                                Text(UrlModes.label("host")).tag("host")
                                Text(UrlModes.label("host+port")).tag("host+port")
                                Text(UrlModes.label("domain")).tag("domain")
                                Text(UrlModes.label("prefix")).tag("prefix")
                                Text(UrlModes.label("regex")).tag("regex")
                                Text(UrlModes.label("never")).tag("never")
                            }
                            .font(PVType.sans(14))
                        }
                    }
                    .onDelete { urls.remove(atOffsets: $0) }
                    Button("Add website") { urls.append(UrlRule(value: "", mode: "", certSha256: [])) }
                } header: { PVSectionLabel("Websites") }
                // data-model §17: the stored website icon can only be removed here (no upload). Its
                // own edit at once, not part of Save (as on the desktop).
                if case let .edit(d) = mode, d.summary.iconKey != nil {
                    Section {
                        Text(iconRemoved ? "Removed. Lists show the letter again until the browser saves a new one."
                            : "Saved from the site when you filled or saved this login in the browser.")
                            .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                        if !iconRemoved {
                            Button("Remove icon", role: .destructive) { removeIcon(d.summary.itemId) }.disabled(busy.running)
                        }
                    } header: { PVSectionLabel("Website icon") }
                }
            }
            Section {
                if keepNotes {
                    HStack {
                        Text("Unchanged").foregroundStyle(Theme.secondaryText)
                        Spacer()
                        Button("Replace") { keepNotes = false }.buttonStyle(.borderless)
                    }
                } else {
                    TextField("Notes", text: $notes, axis: .vertical)
                }
            } header: { PVSectionLabel("Notes") }
            Section {
                Toggle("Favorite", isOn: $favorite).toggleStyle(PVToggleStyle())
                Toggle(isOn: $sensitive) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Sensitive")
                        Text("\(Biometry.name) again to show or fill").font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                    }
                }
                .toggleStyle(PVToggleStyle())
                if wasSensitive, !sensitive {
                    Text("Turning this off asks for \(Biometry.name) or your master password when you save.")
                        .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                }
            }
            ErrorLine(text: busy.error)
        }
        .pvForm()
        .navigationTitle(isEdit ? "Edit \(ItemKinds.name(kind).lowercased())" : "New item")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) { Button("Save") { save() }.bold().disabled(busy.running || title.isEmpty) }
        }
        .sheet(isPresented: Binding(get: { scanningField != nil }, set: { if !$0 { scanningField = nil } }),
               onDismiss: {
                   if let id = focusAfterScan {
                       focusAfterScan = nil
                       focused = id
                   }
               }) {
            if let id = scanningField {
                NavigationStack {
                    QRScanView(onCode: { uri in fillOtp(id, uri) },
                               onTypeInstead: {
                                   if let i = fields.firstIndex(where: { $0.id == id }), fields[i].keep {
                                       fields[i].keep = false
                                       typingInsteadOfKept.insert(id)
                                   }
                                   focusAfterScan = id
                                   scanningField = nil
                               })
                }
            }
        }
        .onAppear(perform: setUp)
        .onDisappear(perform: endEdit)
        .sensitiveMpAlert(gate, session: session, busy: busy)
        .onChange(of: session.lockGeneration) { _, _ in dismiss() }
    }

    /// A scanned `otpauth://` URI (already accepted by the core, `CoreOtpUriChecker`) replaces the
    /// field's value, as if typed: saved only by Save, shown only as a SecureField.
    func fillOtp(_ id: UUID, _ uri: String) {
        guard let i = fields.firstIndex(where: { $0.id == id }) else { return }
        typingInsteadOfKept.remove(id)
        fields[i].keep = false
        fields[i].concealed = true
        fields[i].value = uri
    }

    /// The item is sensitive now (clearing the flag needs a D24 proof, P78A-1).
    var wasSensitive: Bool { if case let .edit(d) = mode { return d.summary.sensitive } else { return false } }

    /// The form of a new item: the core's template (`itemTemplate`, the desktop's fields).
    func template(_ k: String) -> [EditField] {
        itemTemplate(kind: k).map { EditField(label: $0.label, kind: $0.kind, value: $0.value, concealed: $0.concealed) }
    }

    func endEdit() {
        guard !saved, case let .edit(d) = mode, let c = session.client else { return }
        Task { try? await c.endEdit(itemId: d.summary.itemId) }
    }

    func setUp() {
        guard !loaded else { return }
        loaded = true
        switch mode {
        case let .create(vaults):
            vaultId = vaults.first?.vaultId ?? ""
            fields = template(kind)
            urls = [UrlRule(value: "", mode: "", certSha256: [])]
        case let .edit(d):
            if let c = session.client {
                Task { baseRevision = try? await c.beginEdit(itemId: d.summary.itemId) }
            }
            kind = d.summary.kind
            title = d.summary.title
            favorite = d.summary.favorite
            sensitive = d.summary.sensitive
            urls = d.summary.urlRules
            hadNotes = d.fields.contains { $0.fieldId == "notes" }
            keepNotes = hadNotes
            fields = d.fields.filter { $0.fieldId != "notes" && !["public_key", "fingerprint", "key_type", "site"].contains($0.fieldId) }.map { f in
                let custom = f.fieldId.hasPrefix("cf:")
                // A built-in keeps its id as its kind; a custom field keeps its display kind.
                let k = custom ? f.kind : f.fieldId
                if let v = f.value {
                    return EditField(fieldId: f.fieldId, label: f.label, kind: k, value: v, keep: false, concealed: false)
                }
                return EditField(fieldId: f.fieldId, label: f.label, kind: k, keep: true, concealed: true)
            }
        }
    }

    func draft() -> ItemDraft {
        let fs = fields.compactMap { f -> FieldDraft? in
            if !f.keep, f.value.isEmpty, f.fieldId == nil { return nil } // empty new field: leave out
            let keep = f.keep || (f.value.isEmpty && typingInsteadOfKept.contains(f.id))
            return FieldDraft(fieldId: f.fieldId, label: f.label, kind: f.kind, value: keep ? "" : f.value, keep: keep)
        }
        return ItemDraft(
            kind: kind, title: title, fields: fs,
            urlRules: kind == "login" ? urls.filter { !$0.value.isEmpty } : [],
            notes: keepNotes ? nil : (notes.isEmpty ? nil : notes), keepNotes: keepNotes,
            favorite: favorite, tags: nil, sensitive: sensitive
        )
    }

    /// Removes the login's stored website icon: one commit of its own, kept by a later Save (the
    /// editor's base merges with it, api.md §5.5).
    func removeIcon(_ itemId: String) {
        guard let c = session.client else { return }
        busy.run {
            _ = try await c.removeItemIcon(itemId: itemId)
            await session.persistState(force: false)
            if case let .edit(d) = mode, let k = d.summary.iconKey { ItemIconCache.shared.forget(k) }
            iconRemoved = true
            onSaved()
        }
    }

    func save() {
        guard let c = session.client else { return }
        let d = draft()
        let done = {
            await session.persistState(force: false)
            saved = true
            fields = []
            notes = ""
            onSaved()
            dismiss()
        }
        switch mode {
        case .create:
            busy.run {
                _ = try await c.createItem(vaultId: vaultId, draft: d)
                await done()
            }
        case let .edit(detail):
            let rev = baseRevision ?? detail.summary.revision
            // Switching "Sensitive" off is one D24 proof (Unprotect); the library refuses it without.
            gate.run(session, busy: busy, itemId: detail.summary.itemId, sensitive: wasSensitive && !sensitive,
                     purpose: .unprotect, reason: "Stop treating this entry as sensitive")
            {
                _ = try await c.updateItem(itemId: detail.summary.itemId, baseRevision: rev, draft: d)
                await done()
            }
        }
    }
}

