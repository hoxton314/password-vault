import SwiftUI
import VaultKit

// Account management (D38), reached from Settings → Account: devices, security keys, MP change,
// recovery kit, restore, fork detection, sign-out. Every operation that changes who can reach the
// account does a YubiKey step-up first (crypto §8.2); several also need the MP of this unlock
// (`mp_entry_required` after a quick unlock: Settings → "Enter master password" re-unlocks with it).

/// The MP again while unlocked (for operations that need it after a Face ID unlock): upgrades the
/// session in place (`enterMasterPassword`); a typo doesn't lock the vault.
struct ReauthSheet: View {
    @EnvironmentObject var session: VaultSession
    @Environment(\.dismiss) private var dismiss
    @StateObject private var busy = Busy()
    @State private var mp = ""
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 18) {
                Text("This needs the master password of this unlock: you unlocked with \(Biometry.name).")
                    .foregroundStyle(PV.textMuted).fixedSize(horizontal: false, vertical: true)
                PVField("Master password", focused: focused, mono: true) {
                    SecureField("", text: $mp).textContentType(.password).pvMono(17, .medium).focused($focused)
                        .onSubmit { go() }
                }
                Button("Continue") { go() }.pvButton().disabled(mp.isEmpty || busy.running)
                ErrorLine(text: busy.error)
                Spacer()
            }
            .padding(20)
            .pvScreen()
            .navigationTitle("Master password")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
            .onAppear { focused = true }
        }
    }

    func go() {
        let pw = mp
        mp = ""
        busy.run {
            try await session.enterMasterPassword(pw)
            dismiss()
        }
    }
}

/// M-iPhone "Settings · Devices": every device with platform and last seen, "This iPhone", Revoke
/// (a YubiKey step-up bound to that device), rename, and signing this device out.
struct DevicesView: View {
    @EnvironmentObject var session: VaultSession
    @StateObject private var busy = Busy()
    @State private var devices: [DeviceInfo] = []
    @State private var renaming: DeviceInfo?
    @State private var newName = ""
    @State private var confirmForget = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Devices").pvTitle(32, relativeTo: .largeTitle).accessibilityAddTraits(.isHeader)
                if !devices.isEmpty {
                    PVCard {
                        ForEach(Array(devices.enumerated()), id: \.element.deviceId) { i, d in
                            row(d)
                            if i < devices.count - 1 { PVDivider() }
                        }
                    }
                }
                Text("Revoking another device needs your security key. It loses access at once.")
                    .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                ErrorLine(text: busy.error)
                Button("Sign this \(DeviceWord.name) out") { confirmForget = true }.pvButton(.secondary)
            }
            .padding(.horizontal, 16).padding(.bottom, 24)
            .frame(maxWidth: 640, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .pvScreen()
        .navigationBarTitleDisplayMode(.inline)
        .task { load() }
        .alert("Rename device", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
            TextField("Name", text: $newName)
            Button("Save") { rename() }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Sign this \(DeviceWord.name) out?", isPresented: $confirmForget, titleVisibility: .visible) {
            Button("Sign out", role: .destructive) { busy.run { await session.forget() } }
        } message: {
            Text("This device is revoked and its keys deleted. Setting it up again needs the master password and a security key. \(VaultSession.rollbackMemoryNote)")
        }
    }

    func row(_ d: DeviceInfo) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(d.name).font(PVType.sans(16, .medium))
                Text(Self.detail(d)).font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if d.current {
                Text("This \(DeviceWord.name)").font(PVType.sans(12, relativeTo: .caption)).foregroundStyle(PV.textMuted)
                    .padding(.horizontal, 7).frame(minHeight: 22)
                    .overlay(RoundedRectangle(cornerRadius: PV.radius(3)).stroke(PV.borderStrong, lineWidth: 1))
            } else if d.revokedAtMs != nil {
                Text("Revoked").font(PVType.sans(12, relativeTo: .caption)).foregroundStyle(PV.danger)
            } else {
                Button("Revoke") { revoke(d) }.pvButton(.danger, height: 36, fullWidth: false)
                    .font(PVType.sans(14, .medium)).disabled(busy.running)
            }
            if d.revokedAtMs == nil {
                Menu {
                    Button("Rename") { renaming = d; newName = d.name }
                } label: {
                    PVIcon(.more, size: 20).frame(width: 36, height: 44).contentShape(Rectangle())
                }
                .foregroundStyle(PV.accentHover)
                .accessibilityLabel("More for \(d.name)")
            }
        }
        .padding(.leading, 14).padding(.trailing, 6).padding(.vertical, 8)
        .frame(minHeight: 64)
    }

    static func detail(_ d: DeviceInfo) -> String {
        var parts = [d.platform]
        if let seen = d.lastSeenAtMs {
            let f = RelativeDateTimeFormatter()
            f.unitsStyle = .full
            parts.append(d.current ? "now" : f.localizedString(for: Date(timeIntervalSince1970: Double(seen) / 1000), relativeTo: Date()))
        } else {
            parts.append("enrolled \(Date(timeIntervalSince1970: Double(d.enrolledAtMs) / 1000).formatted(date: .abbreviated, time: .omitted))")
        }
        return parts.joined(separator: " · ")
    }

    func load() {
        guard let c = session.client else { return }
        busy.run { devices = try await c.devices() }
    }

    func rename() {
        guard let c = session.client, let d = renaming else { return }
        busy.run {
            _ = try await c.renameDevice(deviceId: d.deviceId, name: newName)
            load()
        }
    }

    /// Revoking another device needs a YubiKey step-up bound to that device's id (crypto §8.2).
    func revoke(_ d: DeviceInfo) {
        guard let c = session.client else { return }
        busy.run {
            try await Ceremonies.stepUp(c, .revoke, target: try deviceIdBytes(deviceId: d.deviceId))
            try await c.revokeDevice(deviceId: d.deviceId)
            load()
        }
    }
}

/// M-iPhone "Settings · Security keys": each key with its fingerprint and date; the D18 minimum of
/// two (the server refuses a removal below it, `min_security_keys`); "Add a key". The answering
/// key of a registration is shown on the board's "Is this the key in your hand?" card (api.md §4.5
/// "Who answered a registration").
struct SecurityKeysView: View {
    @EnvironmentObject var session: VaultSession
    @StateObject private var busy = Busy()
    @State private var keys: [SecurityKeyInfo] = []
    @State private var loaded = false
    @State private var nickname = "YubiKey"
    @State private var added: SecurityKeyInfo?
    @State private var pendingHandoff: (Ceremony, CeremonyStatusInfo)?
    @State private var renaming: SecurityKeyInfo?
    @State private var newName = ""
    @FocusState private var nickFocused: Bool

    /// D18 / TM-R17: never fewer than two keys.
    static let minimum = 2

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Security keys").pvTitle(32, relativeTo: .largeTitle).accessibilityAddTraits(.isHeader)
                if let k = added {
                    AnsweredKeyCard(title: "Is this the key you just touched?", model: k.model, fingerprint: k.credentialFingerprint,
                                    note: "Added \(Self.date(k.createdAtMs)) as \(k.nickname). If it isn't the key in your hand, remove it now: someone else's key answered.",
                                    confirm: "That's my key", stop: "It isn't. Remove it", busy: busy.running,
                                    onConfirm: { added = nil }, onStop: { remove(k); added = nil })
                } else if let p = pendingHandoff, let r = p.1.registered {
                    // "Who answered a registration" (api.md §4.5, TM-R53): the page showed these two
                    // values after its POST; the app shows them from its own GET and finishes only on a
                    // confirmed match.
                    AnsweredKeyCard(title: "Is this the key the page showed?", model: r.model.isEmpty ? "unknown model" : r.model,
                                    fingerprint: r.credentialFingerprint,
                                    note: "Compare with what the ceremony page showed after you touched the key. Nothing has been added yet.",
                                    confirm: "It matches: add it", stop: "It doesn't match. Stop.", busy: busy.running,
                                    onConfirm: { finishHandoff(p.0, p.1) },
                                    onStop: {
                                        pendingHandoff = nil
                                        busy.error = "Not added. Someone else's key may have answered: add your key again."
                                    })
                }
                if !keys.isEmpty {
                    PVCard {
                        ForEach(Array(keys.enumerated()), id: \.element.credentialId) { i, k in
                            keyRow(k)
                            if i < keys.count - 1 { PVDivider() }
                        }
                    }
                }
                if loaded, keys.count <= Self.minimum {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "info.circle").font(.system(size: 15)).foregroundStyle(PV.text)
                            .accessibilityHidden(true)
                        Text("You need at least \(Self.minimum) keys, so \(keys.count == 2 ? "neither" : "none") can be removed now. Add another to replace one.")
                            .font(PVType.sans(14, relativeTo: .subheadline)).fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.horizontal, 14).padding(.vertical, 12)
                    .overlay(RoundedRectangle(cornerRadius: PV.radiusCard).stroke(PV.borderStrong, lineWidth: 1))
                }
                PVField("Nickname for the new key", focused: nickFocused) {
                    TextField("", text: $nickname).font(PVType.sans(17)).focused($nickFocused)
                }
                Button("Add a key · NFC or USB-C") { add() }.pvButton().disabled(busy.running || nickname.isEmpty)
                Text("First touch a key you already have, then the new key. Both need their PIN.")
                    .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                ErrorLine(text: busy.error)
            }
            .padding(.horizontal, 16).padding(.bottom, 24)
            .frame(maxWidth: 640, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .pvScreen()
        .navigationBarTitleDisplayMode(.inline)
        .task { load() }
        .alert("Rename key", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
            TextField("Nickname", text: $newName)
            Button("Save") { rename() }
            Button("Cancel", role: .cancel) {}
        }
    }

    static func date(_ ms: Int64) -> String {
        Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .abbreviated, time: .omitted)
    }

    func keyRow(_ k: SecurityKeyInfo) -> some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                Text(k.model.isEmpty ? k.nickname : "\(k.nickname) · \(k.model)").font(PVType.sans(16, .medium))
                PVSecretText(k.credentialFingerprint, size: 15)
                Text("Added \(Self.date(k.createdAtMs))").font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .combine)
            Menu {
                Button("Rename") { renaming = k; newName = k.nickname }
                Button("Remove", role: .destructive) { remove(k) }.disabled(keys.count <= Self.minimum)
            } label: {
                PVIcon(.more, size: 20).frame(width: 44, height: 44).contentShape(Rectangle())
            }
            .foregroundStyle(PV.accentHover)
            .accessibilityLabel("More for \(k.nickname)")
        }
        .padding(.leading, 14).padding(.trailing, 4).padding(.vertical, 10)
    }

    func load() {
        guard let c = session.client else { return }
        busy.run {
            keys = try await c.securityKeys()
            loaded = true
        }
    }

    /// One step-up (`key_add`), then the registration; the FFI checks this key answered (§4.5).
    func add() {
        guard let c = session.client else { return }
        let nick = nickname
        added = nil
        pendingHandoff = nil
        busy.run {
            try await Ceremonies.stepUp(c, .keyAdd)
            let ceremony = try await c.beginKeyAdd()
            switch try await Ceremonies.registration(ceremony, status: { try await c.ceremonyStatus(ceremony: ceremony) }) {
            case let .native(json):
                added = try await c.finishKeyAdd(ceremony: ceremony, credentialJson: json, nickname: nick)
                load()
            case let .handoff(st):
                // The fresh GET names the key that answered (HandoffFlow checked it is there); the
                // user confirms it against the page before anything is finished (api.md §4.5).
                pendingHandoff = (ceremony, st)
            }
        }
    }

    func finishHandoff(_ ceremony: Ceremony, _ st: CeremonyStatusInfo) {
        guard let c = session.client, let fp = st.registered?.credentialFingerprint else { return }
        busy.run {
            added = try await c.finishKeyAddHandoff(ceremony: ceremony, confirmedFingerprint: fp, nickname: nickname)
            pendingHandoff = nil
            load()
        }
    }

    /// Needs a step-up for exactly this credential, answered by another key.
    func remove(_ k: SecurityKeyInfo) {
        guard let c = session.client else { return }
        busy.run {
            try await Ceremonies.stepUp(c, .keyRemove, target: k.credentialId)
            try await c.removeSecurityKey(credentialId: k.credentialId)
            load()
        }
    }

    func rename() {
        guard let c = session.client, let k = renaming else { return }
        busy.run {
            try await c.renameSecurityKey(credentialId: k.credentialId, nickname: newName)
            load()
        }
    }
}

/// M-iPhone "Set up · fingerprint", used for the key that answered a registration: its model and
/// credential fingerprint, a confirm and a stop.
struct AnsweredKeyCard: View {
    let title: String
    let model: String
    let fingerprint: String
    let note: String
    let confirm: String
    let stop: String
    /// A step is running: both answers wait (no double finish, no stop during a finish).
    var busy = false
    let onConfirm: () -> Void
    let onStop: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(title).pvTitle(22, relativeTo: .title2).accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 10) {
                Text("The key that answered").font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                Text(model).font(PVType.sans(18, .medium))
                PVSecretText(fingerprint, size: 22, weight: .medium)
            }
            .padding(18)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(PV.sunken, in: RoundedRectangle(cornerRadius: PV.radiusMd))
            .overlay(RoundedRectangle(cornerRadius: PV.radiusMd).stroke(PV.border, lineWidth: 1))
            .accessibilityElement(children: .combine)
            Text(note).font(PVType.sans(15, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            Button(confirm, action: onConfirm).pvButton().disabled(busy)
            Button(stop, action: onStop).pvButton(.danger).disabled(busy)
        }
        .padding(.vertical, 8)
    }
}

struct ChangeMpView: View {
    @EnvironmentObject var session: VaultSession
    @StateObject private var busy = Busy()
    @State private var mp = ""
    @State private var mp2 = ""
    @State private var done = false

    var body: some View {
        Form {
            Section {
                SecureField("New master password", text: $mp).pvMono(16)
                SecureField("Again", text: $mp2).pvMono(16)
                StrengthView(mp: mp, inputs: [session.status?.username ?? ""])
            }
            Section {
                Button("Change · needs your key") { change() }.disabled(busy.running || mp.isEmpty || mp != mp2)
                Text("Every other device has to sign in with the new master password.")
                    .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
            }
            if done { Text("Changed.").foregroundStyle(PV.safe) }
            ErrorLine(text: busy.error)
        }
        .pvForm()
        .navigationTitle("Master password")
    }

    func change() {
        guard let c = session.client else { return }
        let pw = mp
        busy.run {
            try await Ceremonies.stepUp(c, .mpChange)
            // A master-password entry: the new quick-unlock record (new KEK) is sealed in the
            // change and replaces the old one, which no longer opens (crypto §8.3).
            try await session.changeMasterPassword(pw)
            mp = ""; mp2 = ""
            done = true
        }
    }
}

struct KitRegenView: View {
    @EnvironmentObject var session: VaultSession
    @StateObject private var busy = Busy()
    @State private var kit: String?
    @State private var typed = ""
    @State private var done = false

    var body: some View {
        Form {
            if let kit {
                Section {
                    PVSecretText(kit)
                    Text("Don't screenshot or copy it. Type it back to make it the active kit; the old one stops working.")
                        .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                    TextField("Type the kit", text: $typed, axis: .vertical).pvMono(16)
                        .textInputAutocapitalization(.characters).autocorrectionDisabled()
                    Button("Activate · needs your key") { commit() }.disabled(busy.running || typed.isEmpty)
                } header: { PVSectionLabel("New recovery kit · write it down") }
            } else {
                Button("Make a new kit") { busy.run { kit = try await session.client?.prepareKitRegen() } }
            }
            if done { Text("The new kit is active.").foregroundStyle(PV.safe) }
            ErrorLine(text: busy.error)
        }
        .pvForm()
        .navigationTitle("Recovery kit")
        .onDisappear { kit = nil; typed = "" }
        .onChange(of: session.lockGeneration) { _, _ in kit = nil; typed = "" }
    }

    func commit() {
        guard let c = session.client else { return }
        busy.run {
            try await Ceremonies.stepUp(c, .kitRegen)
            try await c.commitKitRegen(typedKit: typed)
            kit = nil; typed = ""
            done = true
        }
    }
}

/// Fork detection (crypto OPEN-6): the head fingerprints of the last verified sync, to compare
/// with another device's.
struct HeadFingerprintsView: View {
    @EnvironmentObject var session: VaultSession
    @StateObject private var busy = Busy()
    @State private var heads: HeadFingerprints?

    var body: some View {
        List {
            if let h = heads {
                Section { FingerprintRow(label: "Head #\(h.account.seq)", value: h.account.fingerprint) } header: { PVSectionLabel("Account") }
                Section {
                    ForEach(h.vaults, id: \.vaultId) { v in
                        FingerprintRow(label: "\(v.vaultId.prefix(8))… head #\(v.head.seq)", value: v.head.fingerprint)
                    }
                } header: { PVSectionLabel("Vaults") }
                Text("Compare these with another device right after both synced. A difference means the server showed the two devices different histories.")
                    .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
            }
            ErrorLine(text: busy.error)
        }
        .pvForm()
        .navigationTitle("Fork detection")
        .task { busy.run { heads = try await session.client?.headFingerprints() } }
    }
}

/// M-iPhone "Restored from backup" (api.md §5.2a, crypto §5.5 step 1): a sync refused a server
/// older than this device's high-water mark while the server has a restore pending. Shows when the
/// backup is from, the restored head and what is lost, then the spec's acknowledgement: the master
/// password of this unlock if it was Face ID (an `mp` session is required), typed `RESTORE`, and a
/// `restore` step-up with a security key. (The board shows only a master-password field; the spec's
/// typed confirmation and key are kept, orchestrator 2026-11-18.)
struct RestoreView: View {
    @EnvironmentObject var session: VaultSession
    /// "Stop and check on a computer" (the full-screen use); nil when opened from Settings.
    var onStop: (() -> Void)?
    @StateObject private var busy = Busy()
    @State private var pending: Bool?
    @State private var info: RestoreInfo?
    @State private var typed = ""
    @State private var reauth = false

    /// `preloaded`: what `prepareRestore` returned, for the render tests (no client).
    init(onStop: (() -> Void)? = nil, preloaded: RestoreInfo? = nil) {
        self.onStop = onStop
        _info = State(initialValue: preloaded)
        _pending = State(initialValue: preloaded == nil ? nil : true)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Image(systemName: "clock.arrow.circlepath").font(.system(size: 34)).foregroundStyle(PV.attention)
                    .accessibilityHidden(true)
                Text("INTEGRITY · ACTION NEEDED").pvMono(12, relativeTo: .caption1).tracking(0.7).foregroundStyle(PV.attention)
                Text(pending == false ? "Server restore" : "Your server was restored from a backup").pvTitle(28, relativeTo: .title)
                    .fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
                if pending == false {
                    Text("No server restore is waiting for acknowledgement.").foregroundStyle(PV.textMuted)
                    if let onStop { Button("Close") { onStop() }.pvButton(.secondary) }
                } else if let i = info {
                    explained(i)
                    facts(i)
                    if session.status?.mpEntered == false {
                        Text("Acknowledging needs the master password of this unlock: you unlocked with \(Biometry.name).")
                            .font(PVType.sans(14, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
                        Button("Enter master password") { reauth = true }.pvButton(.secondary)
                    } else {
                        PVField("Type RESTORE to acknowledge") {
                            TextField("", text: $typed).textInputAutocapitalization(.characters).autocorrectionDisabled()
                                .pvMono(17, .medium)
                        }
                    }
                    ErrorLine(text: busy.error)
                    Spacer(minLength: 16)
                    Button("I understand, sync from the backup · needs your key") { ack() }.pvButton()
                        .disabled(typed != "RESTORE" || busy.running || session.status?.mpEntered == false)
                    if let onStop { Button("Stop and check on a computer") { onStop() }.pvButton(.link) }
                    if onStop != nil { Button("Lock now") { Task { await session.lock() } }.pvButton(.link) }
                } else {
                    Text("Changes made after the backup are gone from the server. This \(DeviceWord.name) saw newer changes, so it stops syncing until you confirm.")
                        .foregroundStyle(PV.textMuted).fixedSize(horizontal: false, vertical: true)
                    ErrorLine(text: busy.error)
                    Button("Show what the restore drops") { busy.run { info = try await session.client?.prepareRestore() } }
                        .pvButton().disabled(busy.running)
                    if let onStop { Button("Stop and check on a computer") { onStop() }.pvButton(.link) }
                    if onStop != nil { Button("Lock now") { Task { await session.lock() } }.pvButton(.link) }
                }
            }
            .padding(.horizontal, 24).padding(.top, 24).padding(.bottom, 32)
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .pvScreen()
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $reauth) { ReauthSheet() }
        .task {
            await session.refreshStatus()
            guard info == nil else { return }
            busy.run { pending = (try await session.client?.meta())?.restorePending ?? false }
        }
    }

    func explained(_ i: RestoreInfo) -> some View {
        (Text("The backup is from ")
            + Text(Date(timeIntervalSince1970: Double(i.restoredAtMs) / 1000).formatted(date: .abbreviated, time: .shortened)).bold().foregroundColor(PV.text)
            + Text(". Changes made after that are gone from the server. This \(DeviceWord.name) saw newer changes, so it stops syncing until you confirm."))
            .foregroundStyle(PV.textMuted).fixedSize(horizontal: false, vertical: true)
    }

    func facts(_ i: RestoreInfo) -> some View {
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 8) {
            GridRow {
                Text("Server is at").foregroundStyle(PV.textMuted)
                Text("change \(i.restoredSeq)").pvMono(14)
            }
            GridRow {
                Text("Account changes lost").foregroundStyle(PV.textMuted)
                Text("\(i.lostChanges)").pvMono(14)
            }
            GridRow {
                Text("Vault changes lost").foregroundStyle(PV.textMuted)
                Text("\(i.lostVaultChanges)").pvMono(14)
            }
        }
        .font(PVType.sans(14, relativeTo: .subheadline))
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(PV.sunken, in: RoundedRectangle(cornerRadius: PV.radiusCard))
        .overlay(RoundedRectangle(cornerRadius: PV.radiusCard).stroke(PV.border, lineWidth: 1))
    }

    func ack() {
        guard let c = session.client else { return }
        busy.run {
            try await Ceremonies.stepUp(c, .restore)
            try await c.acknowledgeRestore(confirmation: typed)
            await session.persistState(force: true)
            session.restoreAcknowledged()
            pending = false
        }
    }
}
