import AuthenticationServices
import SwiftUI
import VaultKit

/// M-iPhone "Settings": this device (Face ID unlock, background lock, master password due, the age
/// limit), AutoFill (QuickType suggestions, D40 default off; the iOS switch; the ceremony fallback),
/// the account (devices, security keys, master password, kit, fork detection, restore, server) and
/// About. The earlier Account tab lives here now (the board has three tabs).
struct SettingsView: View {
    @EnvironmentObject var session: VaultSession
    @State private var lockSeconds = VaultSettings.shared.lockPolicy.backgroundLockSeconds
    @State private var quickUnlock = VaultSettings.shared.quickUnlockEnabled
    @State private var identityStore = VaultSettings.shared.identityStoreEnabled
    @State private var fallback = VaultSettings.shared.ceremonyFallback
    @State private var maxAgeDays = 14
    @State private var deviceCount: Int?
    @State private var autofillOn: Bool?
    @State private var showAutoFill = false
    @State private var reauth = false
    @State private var themeError: String?
    @State private var themeSaving = false
    @StateObject private var busy = Busy()

    static let lockChoices: [(TimeInterval, String)] = [
        (0.5, "immediately"), (60, "after 1 min"), (300, "after 5 min"), (900, "after 15 min"),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Settings").pvTitle(32, relativeTo: .largeTitle).accessibilityAddTraits(.isHeader)
                    .padding(.top, 44)
                thisDevice
#if !PVAULT_PERSONAL
                autofill
#endif
                account
                appearance
                about
                ErrorLine(text: busy.error)
            }
            .padding(.horizontal, 16).padding(.bottom, 32)
            .frame(maxWidth: 640, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .pvScreen()
        .toolbar(.hidden, for: .navigationBar)
        .sheet(isPresented: $reauth) { ReauthSheet() }
        .sheet(isPresented: $showAutoFill) { AutoFillSetupView { showAutoFill = false } }
        .task {
            if let s = session.status?.mpMaxAgeS { maxAgeDays = max(1, Int(s / 86400)) }
#if !PVAULT_PERSONAL
            autofillOn = await ASCredentialIdentityStore.shared.state().isEnabled
#endif
            await session.refreshStatus()
            if let c = session.client, let d = try? await c.devices() {
                deviceCount = d.filter { $0.revokedAtMs == nil }.count
            }
        }
    }

    var thisDevice: some View {
        VStack(alignment: .leading, spacing: 8) {
            PVSectionLabel("This \(DeviceWord.name)")
            PVCard {
                Toggle("Unlock with \(Biometry.name)", isOn: $quickUnlock)
                    .toggleStyle(PVToggleStyle()).padding(.horizontal, 14).frame(minHeight: 48)
                    .onChange(of: quickUnlock) { _, v in
                        VaultSettings.shared.quickUnlockEnabled = v
                        if !v { session.store.deleteQuickUnlock() }
                    }
                PVDivider()
                PVRow("Lock in background") {
                    Menu {
                        Picker("Lock in background", selection: $lockSeconds) {
                            ForEach(Self.lockChoices, id: \.0) { Text($0.1).tag($0.0) }
                        }
                    } label: {
                        Text(Self.lockChoices.first { $0.0 == lockSeconds }?.1 ?? "\(Int(lockSeconds)) s")
                            .foregroundStyle(PV.textMuted).frame(minHeight: 44)
                    }
                }
                .onChange(of: lockSeconds) { _, v in VaultSettings.shared.lockPolicy = LockPolicy(backgroundLockSeconds: v) }
                if let due = session.masterPasswordDue {
                    PVDivider()
                    PVRow("Master password due") { Text(DueFormat.relative(due)).foregroundStyle(PV.textMuted) }
                }
                PVDivider()
                PVRow("Master password age limit", subtitle: "Asked again after this, and after a restart. Saving needs your security key.") {
                    HStack(spacing: 6) {
                        Button { maxAgeDays = max(1, maxAgeDays - 1) } label: { Text("−") }.buttonStyle(StepButton())
                            .accessibilityLabel("Fewer days")
                        Text("\(maxAgeDays) d").pvMono(15).frame(minWidth: 36)
                        Button { maxAgeDays = min(30, maxAgeDays + 1) } label: { Text("+") }.buttonStyle(StepButton())
                            .accessibilityLabel("More days")
                    }
                }
                Button("Save the limit · needs your key") { saveMaxAge() }
                    .pvButton(.link, fullWidth: false).padding(.horizontal, 14).disabled(busy.running)
                if let s = session.status {
                    PVDivider()
                    PVRow("Unlocked with") {
                        Text(s.mpEntered ? "master password" : Biometry.name).foregroundStyle(PV.textMuted)
                    }
                    if !s.mpEntered {
                        Button("Enter master password") { reauth = true }
                            .pvButton(.link, fullWidth: false).padding(.horizontal, 14)
                    }
                    PVDivider()
                    VStack(alignment: .leading, spacing: 0) {
                        FingerprintRow(label: "This device's key · \(s.deviceName)", value: s.keyFingerprint)
                    }
                    .padding(.horizontal, 14).padding(.vertical, 12)
                }
            }
        }
    }

    var autofill: some View {
        VStack(alignment: .leading, spacing: 8) {
            PVSectionLabel("AutoFill")
            PVCard {
                Toggle(isOn: $identityStore) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Suggest logins above the keyboard")
                        Text("Off: you pick from the key icon, so nothing is offered on a page you didn't choose. Passkeys follow this switch; sensitive entries are never suggested.")
                            .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .toggleStyle(PVToggleStyle())
                .padding(.horizontal, 14).padding(.vertical, 8).frame(minHeight: 64)
                .onChange(of: identityStore) { _, v in
                    VaultSettings.shared.identityStoreEnabled = v
                    guard let c = session.client else { return }
                    Task { await IdentityIndex.refresh(client: c) }
                }
                PVDivider()
                Button { showAutoFill = true } label: {
                    PVRow("Password Vault in iOS AutoFill") {
                        Text(autofillOn == true ? "on" : (autofillOn == false ? "off" : "")).foregroundStyle(PV.textMuted)
                        PVIcon(.chevronRight, size: 14, color: PV.borderStrong)
                    }
                }
                .buttonStyle(.plain)
                PVDivider()
                Toggle(isOn: $fallback) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Use the browser sheet for security-key steps")
                        // Default off (D29: the native prompt is primary). On: YubiKey steps open the
                        // server's /ceremony page in an ephemeral browser sheet (api.md §4.5 "iOS
                        // fallback"); sign-up registrations stay native.
                        Text(Ceremonies.fallbackAvailable
                            ? "Off by default. Only if the native security-key prompt doesn't work on this phone. When you add a key that way, compare the fingerprint the page shows with the one the app shows next."
                            : "Not available in this build. Security-key steps use the native prompt.")
                            .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .toggleStyle(PVToggleStyle())
                .padding(.horizontal, 14).padding(.vertical, 8)
                .disabled(!Ceremonies.fallbackAvailable)
                .onChange(of: fallback) { _, v in VaultSettings.shared.ceremonyFallback = v }
            }
        }
    }

    var account: some View {
        VStack(alignment: .leading, spacing: 8) {
            PVSectionLabel("Account")
            PVCard {
                link("Devices", value: deviceCount.map(String.init)) { DevicesView() }
                PVDivider()
                link("Security keys", value: session.status?.securityKeyCount.map { String($0) }) { SecurityKeysView() }
                PVDivider()
                link("Change master password") { ChangeMpView() }
                PVDivider()
                link("New recovery kit") { KitRegenView() }
                PVDivider()
                link("Fork detection") { HeadFingerprintsView() }
                PVDivider()
                link("Server restore") { RestoreView() }
                PVDivider()
                PVRow("Server") {
                    ConnectionDotHost()
                }
                if let at = session.status?.lastSyncMs {
                    PVDivider()
                    PVRow("Last sync") {
                        Text(Date(timeIntervalSince1970: Double(at) / 1000).formatted(date: .abbreviated, time: .shortened))
                            .foregroundStyle(PV.textMuted)
                    }
                }
                HStack(spacing: 20) {
                    Button("Sync now") { busy.run { try await session.sync() } }
                        .pvButton(.link, fullWidth: false).disabled(busy.running)
                    Button("Lock now") { Task { await session.lock() } }.pvButton(.link, fullWidth: false)
                }
                .padding(.horizontal, 14)
            }
        }
    }

    /// Appearance → Theme (data-model §2.9): a section of its own before About, because the
    /// M-iPhone / M-iPad Settings boards have no slot for it (the desktop does the same). A choice
    /// re-themes at once and is saved on the account; if that fails the previous theme comes back.
    var appearance: some View {
        VStack(alignment: .leading, spacing: 8) {
            PVSectionLabel("Appearance")
            PVCard {
                // Three choices since Kreatura (2026-11-25) don't fit next to the title on a phone:
                // the control sits under it, full width.
                PVRow("Theme", subtitle: "Saved on your account: your other devices follow")
                PVSegmented(Self.themeChoices, selection: Binding(
                    get: { PVThemeState.shared.id },
                    set: { chooseTheme($0) }
                ))
                .disabled(themeSaving)
                .padding(.horizontal, 14).padding(.bottom, 10)
                if let themeError {
                    ErrorLine(text: themeError).padding(.horizontal, 14).padding(.bottom, 10)
                }
            }
        }
    }

    /// The themes offered, in order, with their labels (`design/themes.json` "label").
    static let themeChoices: [(ThemeId, String)] = [(.graphite, "Graphite"), (.signal, "Signal"), (.kreatura, "Kreatura")]
    static let themeNotSaved = "Couldn't save the theme"

    func chooseTheme(_ t: ThemeId) {
        guard !themeSaving, t != PVThemeState.shared.id else { return }
        themeSaving = true
        themeError = nil
        Task {
            do {
                try await session.chooseTheme(t)
            } catch {
                Connection.shared.report(error)
                themeError = "\(Self.themeNotSaved). \(VaultSession.message(error))"
            }
            themeSaving = false
        }
    }

    var about: some View {
        VStack(alignment: .leading, spacing: 8) {
            PVSectionLabel("About")
            PVCard {
                PVRow("App") { Text(AppConfig.appVersion).pvMono(14).foregroundStyle(PV.textMuted) }
                PVDivider()
                // TM-R49: the build hash, to compare with the signed release manifest.
                PVRow("Build") { Text(AppConfig.buildCommit).pvMono(14).foregroundStyle(PV.textMuted) }
                PVDivider()
                PVRow("Core") { Text(libraryVersion()).pvMono(14).foregroundStyle(PV.textMuted) }
            }
        }
    }

    func link<D: View>(_ title: String, value: String? = nil, @ViewBuilder _ dest: @escaping () -> D) -> some View {
        NavigationLink { dest() } label: {
            PVRow(title) {
                if let value { Text(value).foregroundStyle(PV.textMuted) }
                PVIcon(.chevronRight, size: 14, color: PV.borderStrong)
            }
        }
        .buttonStyle(.plain)
    }

    func saveMaxAge() {
        guard let c = session.client else { return }
        let days = maxAgeDays
        busy.run {
            try await Ceremonies.stepUp(c, .policy)
            _ = try await c.setMpMaxAge(seconds: Int64(days * 86400))
            await session.refreshStatus()
        }
    }
}

/// "● <server host>" with the connection's colour.
struct ConnectionDotHost: View {
    @ObservedObject var connection = Connection.shared
    var body: some View {
        HStack(spacing: 6) {
            PVDot(connection.color)
            Text(AppStrings.serverHost).pvMono(13).foregroundStyle(PV.textMuted)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(AppStrings.serverHost), \(connection.label)")
    }
}
