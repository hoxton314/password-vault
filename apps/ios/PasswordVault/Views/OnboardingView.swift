import AuthenticationServices
import SwiftUI
import VaultKit

/// "iPhone" or "iPad", for the setup copy.
enum DeviceWord {
    static var name: String { UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone" }
}

/// Non-secret, app-only flags.
enum AppFlags {
    private static let autofillKey = "show-autofill-after-setup"
    /// Set when a setup flow (enrol, sign-up, recovery) finished: the main screen then shows "Turn
    /// on AutoFill" once.
    static var showAutoFillAfterSetup: Bool {
        get {
#if PVAULT_PERSONAL
            return false
#else
            return UserDefaults.standard.bool(forKey: autofillKey)
#endif
        }
        set { UserDefaults.standard.set(newValue, forKey: autofillKey) }
    }
}

/// M-iPhone "Welcome": no device state yet. The main path is **enrolling this device on an
/// existing account** (MP + security key, api.md §4.4); recovery and sign-up (closed on the real
/// server, D41) stay secondary links.
struct OnboardingView: View {
    @EnvironmentObject var session: VaultSession
    @ObservedObject private var connection = Connection.shared

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 28) {
                    PVMark(size: 88)
                    VStack(alignment: .leading, spacing: 10) {
                        Text("password vault").font(PVType.sans(30, .medium, relativeTo: .largeTitle)).tracking(-1)
                            .accessibilityAddTraits(.isHeader)
                        Text("Your vault lives on your own server. This app keeps nothing on the \(DeviceWord.name) and opens the vault only while it can reach the server.")
                            .foregroundStyle(PV.textMuted).fixedSize(horizontal: false, vertical: true)
                    }
                    VStack(spacing: 0) {
                        PVDivider()
                        needRow(connection.state == .tailscaleOff ? .offline : .online, connection.state == .tailscaleOff ? "Tailscale, not connected" : (connection.state == .connected ? "Tailscale, connected" : "Tailscale"),
                                sub: Text("to reach ") + Text(AppStrings.serverHost).font(Font(PVType.monoUIFont(14, category: .large) as CTFont)))
                        needRow(.securityKey, "One of your security keys", sub: Text("with NFC or USB-C, and its PIN"))
                        needRow(.lock, "Your master password", sub: Text("the account is created on a computer"))
                    }
                    VStack(spacing: 12) {
                        NavigationLink { EnrolView() } label: { Text("Set up this \(DeviceWord.name)") }.pvButton()
                        NavigationLink { RecoveryView() } label: {
                            Text(session.store.pendingDeviceId == nil ? "Recover with the recovery kit" : "Continue recovery")
                        }.pvButton(.link)
#if !PVAULT_PERSONAL
                        NavigationLink { SignUpView() } label: { Text("No account yet? Create one") }.pvButton(.link)
#endif
                    }
                    .padding(.top, 8)
                }
                .padding(.horizontal, 24).padding(.top, 32).padding(.bottom, 32)
                .frame(maxWidth: 560, alignment: .leading)
                .frame(maxWidth: .infinity)
            }
            .pvScreen()
            .toolbar(.hidden, for: .navigationBar)
        }
    }

    func needRow(_ icon: PVShapes.Icon, _ title: String, sub: Text) -> some View {
        VStack(spacing: 0) {
            HStack(alignment: .top, spacing: 14) {
                PVIcon(icon, size: 22, color: PV.text)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(PVType.sans(16, .medium))
                    sub.font(PVType.sans(14, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 14)
            .accessibilityElement(children: .combine)
            PVDivider()
        }
    }
}

/// M-iPhone "Set up · account" → "Set up · key": enrolment (api.md §4.4). Step 1: account, MP
/// (Argon2id here, in the app) and device name. Step 2: this device's fingerprint (TM-R53, the
/// same one other devices and the ceremony page show), then the security key on the native prompt
/// (NFC or USB-C; iOS asks the PIN), or the browser-sheet fallback when turned on (api.md §4.5).
/// Done: the vault opens; "Turn on AutoFill" follows once.
struct EnrolView: View {
    @EnvironmentObject var session: VaultSession
    @Environment(\.dismiss) private var dismiss
    @StateObject private var busy = Busy()
    @State private var deviceName = UIDevice.current.name
    @State private var username = ""
    @State private var mp = ""
    @State private var setup: SetupSession?
    @State private var status: EnrolStatus?
#if PVAULT_PERSONAL
    @State private var computer = false
#endif
    @State private var fallback = VaultSettings.shared.ceremonyFallback
    @ObservedObject private var connection = Connection.shared
    @FocusState private var focus: Field?

    enum Field { case user, mp, name }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack {
                    if status == nil {
                        Button("Cancel") { dismiss() }.pvButton(.link, fullWidth: false).disabled(busy.running)
                    } else {
                        Button("Back") { back() }.pvButton(.link, fullWidth: false).disabled(busy.running)
                    }
                    Spacer()
                }
                if let status { keyStep(status) } else { accountStep }
                ErrorLine(text: busy.error)
                if busy.running { ProgressView().tint(PV.textMuted).frame(maxWidth: .infinity) }
            }
            .padding(.horizontal, 20).padding(.top, 8).padding(.bottom, 32)
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .pvScreen()
        .toolbar(.hidden, for: .navigationBar)
    }

    var accountStep: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 8) {
                PVSteps(1, of: 3)
                Text("Set up this \(DeviceWord.name)").pvTitle(28, relativeTo: .title).accessibilityAddTraits(.isHeader)
            }
            PVField("Username", focused: focus == .user) {
                TextField("", text: $username)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .textContentType(.username)
                    .font(PVType.sans(17)).focused($focus, equals: .user)
            }
            PVField("Master password", focused: focus == .mp, mono: true) {
                SecureField("", text: $mp).textContentType(.password)
                    .pvMono(17, .medium).focused($focus, equals: .mp)
            }
            PVField("Name for this device", hint: "Shown in Devices on your other devices.", focused: focus == .name) {
                TextField("", text: $deviceName).font(PVType.sans(17)).focused($focus, equals: .name)
            }
            HStack(spacing: 10) {
                PVDot(connection.color, size: 10)
                Text("Server").font(PVType.sans(14)).frame(maxWidth: .infinity, alignment: .leading)
                Text(AppStrings.serverHost).pvMono(13).foregroundStyle(PV.textMuted)
            }
            .padding(.horizontal, 14).padding(.vertical, 12)
            .overlay(RoundedRectangle(cornerRadius: PV.radiusMd).stroke(PV.border, lineWidth: 1))
            .accessibilityElement(children: .combine)
            Button("Continue") { begin() }.pvButton()
                .disabled(busy.running || username.isEmpty || mp.isEmpty || deviceName.isEmpty)
                .padding(.top, 8)
        }
    }

    func keyStep(_ st: EnrolStatus) -> some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 8) {
                PVSteps(2, of: 3)
                Text("Your security key").pvTitle(28, relativeTo: .title).accessibilityAddTraits(.isHeader)
            }
            PVCard(background: PV.sunken) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("This device's key").font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                    PVSecretText(st.fingerprint, size: 22, weight: .medium)
                    Text("Your other devices show this fingerprint in Devices once this \(DeviceWord.name) is added.")
                        .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(18)
                .accessibilityElement(children: .combine)
            }
            PVCard {
                stepRow(done: true, "Master password", trailing: "checked")
                PVDivider()
                HStack(spacing: 12) {
                    activeDot
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Touch your security key").font(PVType.sans(15, .bold))
                        Text("Hold it to the top of the \(DeviceWord.name), or plug it in. Enter the key’s PIN if prompted.")
                            .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
                .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
                .background(PV.touchPanel)
            }
            if st.kdfChanged {
                Text("Your account's key-derivation settings changed since this app last saw them.")
                    .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.attention)
            }
            Button("Use security key") { finish(st) }.pvButton().disabled(busy.running)
#if PVAULT_PERSONAL
            if st.ceremony.kind == "enrol", let url = HandoffFlow.checkedHandoffURL(st.ceremony) {
                DisclosureGroup("Use key on a computer", isExpanded: $computer) {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("1. On your trusted computer, open this address in a private browser window. Keep this screen open.")
                        Text(verbatim: url.absoluteString)
                            .pvMono(15).textSelection(.enabled).privacySensitive()
                            .fixedSize(horizontal: false, vertical: true)
                        Text("2. Compare the fingerprint with “This device’s key” above. If they match, use your key on the computer. Never enter your master password on that page.")
                        Text("3. When the page confirms success, return here. You can dismiss any request to open an app on the computer.")
                        Button("Check approval") { finishOnComputer(st) }
                            .pvButton().disabled(busy.running)
                    }
                    .padding(.top, 12)
                }
            }
#endif
            // The same switch as in Settings (default off, D29), here too because Settings is only
            // reachable after the first enrolment.
            if Ceremonies.fallbackAvailable {
                Toggle(isOn: $fallback) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Use the browser sheet instead").font(PVType.sans(15))
                        Text("Only if the security-key prompt doesn't work on this phone: the step then runs on Password Vault's ceremony page in a browser sheet.")
                            .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .toggleStyle(PVToggleStyle())
                .onChange(of: fallback) { _, v in VaultSettings.shared.ceremonyFallback = v }
            }
        }
    }

    var activeDot: some View {
        ZStack {
            Circle().stroke(PV.accent, lineWidth: 2).frame(width: 12, height: 12)
            Circle().fill(PV.accent).frame(width: 5, height: 5)
        }
        .frame(width: 16, height: 16)
    }

    func stepRow(done: Bool, _ title: String, trailing: String?) -> some View {
        HStack(spacing: 12) {
            PVSafeGlyph(size: 16, on: PV.surface)
            Text(title).font(PVType.sans(15)).foregroundStyle(PV.textMuted).frame(maxWidth: .infinity, alignment: .leading)
            if let trailing { Text(trailing).pvMono(13).foregroundStyle(PV.textMuted) }
        }
        .padding(.horizontal, 14)
        .frame(minHeight: 48)
    }

    func back() {
        let s = setup
        status = nil
        setup = nil
        Task { await s?.cancel() }
    }

    func begin() {
        busy.run {
            let s = try await session.setupSession(deviceName: deviceName, resumeRecovery: false)
            let pw = mp
            mp = ""
            status = try await s.enrolBegin(username: username, masterPassword: pw)
            setup = s
        }
    }

#if PVAULT_PERSONAL
    // Only enrolment may finish here. Key registration requires the original callback.
    func finishOnComputer(_ st: EnrolStatus) {
        let c = st.ceremony
        guard let setup, c.kind == "enrol", HandoffFlow.checkedHandoffURL(c) != nil else { return }
        busy.run {
            let current = try await setup.ceremonyStatus(ceremony: c)
            guard current.satisfied else {
                throw SecurityKeyError.stopped("Waiting for your security key. Finish on the computer, then check again.")
            }
            _ = try HandoffFlow.verdict(c, current, closed: true, deviceFingerprint: setup.fingerprint())
            let client = try await setup.enrolFinishHandoff()
            await session.adopt(client)
        }
    }
#endif

    func finish(_ st: EnrolStatus) {
        guard let setup else { return }
        busy.run {
            let client: VaultClient
            let c = st.ceremony
            switch try await Ceremonies.assertion(c, status: { try await setup.ceremonyStatus(ceremony: c) },
                                                  deviceFingerprint: setup.fingerprint()) {
            case let .native(json):
                client = try await setup.enrolFinish(credentialJson: json)
            case .handoff:
                // The page answered for this device's key (HandoffFlow compared the fingerprint);
                // the server binds the result to this device's signature.
                client = try await setup.enrolFinishHandoff()
            }
            AppFlags.showAutoFillAfterSetup = true
            await session.adopt(client)
        }
    }
}

/// M-iPhone "Turn on AutoFill": where the switch is, a button that opens that Settings page
/// (`ASSettingsHelper`), and the provider's state (`ASCredentialIdentityStore.state().isEnabled`),
/// rechecked every 2 s while shown.
struct AutoFillSetupView: View {
    var onDone: () -> Void
    @State private var enabled: Bool?
    @State private var error: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                Text("ALMOST DONE").pvMono(12, relativeTo: .caption1).foregroundStyle(PV.textMuted)
                Text("Turn on AutoFill").pvTitle(28, relativeTo: .title).accessibilityAddTraits(.isHeader)
                Text("So logins, one-time codes and passkeys come from Password Vault in Safari and other apps. One switch covers all three.")
                    .foregroundStyle(PV.textMuted).fixedSize(horizontal: false, vertical: true)
                NumberedSteps(steps: [
                    "Open **Settings**",
                    "**General** › **AutoFill & Passwords**",
                    "Under **AutoFill From**, turn on **Password Vault**",
                    "Optional: turn the others off so only one list appears",
                ], lastMuted: true)
                HStack(spacing: 10) {
                    if enabled == true {
                        PVSafeGlyph(size: 12)
                        Text("On · Password Vault fills in Safari and apps").font(PVType.sans(14))
                    } else {
                        Circle().stroke(PV.textMuted, lineWidth: 2).frame(width: 9, height: 9)
                        Text(enabled == nil ? "Checking…" : "Not on yet · this screen updates by itself").font(PVType.sans(14))
                            .foregroundStyle(PV.textMuted)
                    }
                }
                .accessibilityElement(children: .combine)
                ErrorLine(text: error)
                Spacer(minLength: 24)
                if enabled == true {
                    Button("Done") { onDone() }.pvButton()
                } else {
                    Button("Open Settings") { open() }.pvButton()
                    Button("Later") { onDone() }.pvButton(.link)
                }
            }
            .padding(.horizontal, 24).padding(.top, 24).padding(.bottom, 32)
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .pvScreen()
        .task {
            while !Task.isCancelled {
                enabled = await ASCredentialIdentityStore.shared.state().isEnabled
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    func open() {
        Task {
            do { try await ASSettingsHelper.openCredentialProviderAppSettings() } catch {
                self.error = "Settings didn't open. Open it yourself: General › AutoFill & Passwords."
            }
        }
    }
}

/// Sign-up (api.md §3). Closed on the real server (D41: the owner's account exists); kept for a
/// fresh server with a setup token.
struct SignUpView: View {
    @EnvironmentObject var session: VaultSession
    @StateObject private var busy = Busy()
    @State private var token = ""
    @State private var username = ""
    @State private var setup: SetupSession?
    @State private var status: SignupStatus?
    @State private var mp = ""
    @State private var mp2 = ""
    @State private var kit: String?
    @State private var typedKit = ""
    @State private var vaultName = "Personal"
    @State private var nicknames: [String] = []
    @State private var nextNickname = "YubiKey"

    var body: some View {
        Form {
            Section {
                Text("Sign-up is closed on \(AppConfig.serverHost) (the account exists). Use \"Set up this device\" instead.")
                    .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(Theme.secondaryText)
            }
            if let kit {
                Section("Recovery kit — write it down now") {
                    PVSecretText(kit)
                    Text("It is shown once. Type it back to finish.").font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(Theme.secondaryText)
                    TextField("Type the kit", text: $typedKit, axis: .vertical)
                        .pvMono(16).textInputAutocapitalization(.characters).autocorrectionDisabled()
                    TextField("Vault name", text: $vaultName)
                    Button("Finish sign-up") { finish() }.disabled(busy.running || typedKit.isEmpty)
                }
            } else if let status {
                Section("Security keys (\(status.registered.count) of 2+)") {
                    ForEach(Array(status.registered.enumerated()), id: \.offset) { i, k in
                        VStack(alignment: .leading) {
                            Text(i < nicknames.count ? nicknames[i] : "Key \(i + 1)")
                            Text(k.model).font(PVType.sans(12, relativeTo: .caption)).foregroundStyle(Theme.secondaryText)
                            FingerprintRow(label: "Credential", value: k.credentialFingerprint)
                        }
                    }
                    if status.ceremony != nil {
                        TextField("Nickname of the next key", text: $nextNickname)
                        Button("Register a YubiKey") { register() }.disabled(busy.running)
                    }
                }
                if status.canFinish {
                    Section("Master password") {
                        SecureField("Master password", text: $mp)
                        SecureField("Again", text: $mp2)
                        StrengthView(mp: mp, inputs: [username])
                        Button("Create the recovery kit") { prepare() }
                            .disabled(busy.running || mp.isEmpty || mp != mp2)
                    }
                }
            } else {
                Section {
                    SecureField("Setup token", text: $token)
                    TextField("Username", text: $username).textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("Start") { begin() }.disabled(busy.running || token.isEmpty || username.isEmpty)
                }
            }
            ErrorLine(text: busy.error)
            if busy.running { ProgressView() }
        }
        .pvForm()
        .navigationTitle("Create an account")
    }

    func begin() {
        busy.run {
            let s = try await session.setupSession(deviceName: UIDevice.current.name, resumeRecovery: false)
            let t = token
            token = ""
            status = try await s.signupBegin(setupToken: t, username: username)
            setup = s
        }
    }

    func register() {
        guard let setup, let c = status?.ceremony else { return }
        busy.run {
            // Always the native prompt: the FFI has no handoff finish for a sign-up registration.
            let json = try await Ceremonies.nativeRegistration(c)
            // The FFI checks that this key answered (api.md §4.5); a mismatch stops here.
            status = try await setup.signupRegisterKey(credentialJson: json)
            nicknames.append(nextNickname)
            nextNickname = "YubiKey \(nicknames.count + 1)"
        }
    }

    func prepare() {
        guard let setup else { return }
        busy.run {
            let pw = mp
            mp = ""; mp2 = ""
            kit = try await setup.signupPrepare(masterPassword: pw)
        }
    }

    func finish() {
        guard let setup else { return }
        busy.run {
            let client = try await setup.signupFinish(typedKit: typedKit, vaultName: vaultName, keyNicknames: nicknames)
            kit = nil
            typedKit = ""
            AppFlags.showAutoFillAfterSetup = true
            await session.adopt(client)
        }
    }
}

/// D56 strength meter (`masterPasswordStrength`, pure, in the core).
struct StrengthView: View {
    let mp: String
    let inputs: [String]
    var body: some View {
        if !mp.isEmpty {
            let r = masterPasswordStrength(masterPassword: mp, userInputs: inputs)
            VStack(alignment: .leading, spacing: 4) {
                Text(r.accepted ? String(format: "Strong enough (%.0f bits)", r.bits) : (r.refused ?? "Too weak"))
                    .foregroundStyle(r.accepted ? PV.safe : PV.danger)
                if let w = r.warning { Text(w).font(PVType.sans(12, relativeTo: .caption)) }
                ForEach(r.suggestions, id: \.self) { Text($0).font(PVType.sans(12, relativeTo: .caption)).foregroundStyle(Theme.secondaryText) }
            }
        }
    }
}

/// Recovery with the kit (api.md §4.12): start on this device, wait out the delay (24 h, others
/// are told and can cancel), then claim with the kit and a new MP, then add two keys.
struct RecoveryView: View {
    @EnvironmentObject var session: VaultSession
    @StateObject private var busy = Busy()
    @State private var username = ""
    @State private var typedKit = ""
    @State private var gen = "1"
    @State private var newMp = ""
    @State private var newMp2 = ""
    @State private var claim: RecoveryClaimInfo?
    @State private var setup: SetupSession?
    @State private var newKit: String?
    @State private var typedNewKit = ""

    var started: RecoveryStartedInfo? { session.store.recoveryStarted.flatMap(RecoveryRecord.decode) }

    var body: some View {
        Form {
            if let newKit {
                Section("New recovery kit — write it down now") {
                    PVSecretText(newKit)
                    TextField("Type the new kit", text: $typedNewKit, axis: .vertical).pvMono(16)
                        .textInputAutocapitalization(.characters).autocorrectionDisabled()
                    Button("Finish recovery") { finish() }.disabled(busy.running || typedNewKit.isEmpty)
                }
            } else if let claim {
                // api.md §4.12 / crypto §7.3 step 3: the served head, shown before the user confirms.
                Section("Latest signed state") {
                    Text(RecoveryHead.warning)
                        .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(Theme.secondaryText)
                    ForEach(RecoveryHead.facts(claim), id: \.label) { f in
                        LabeledContent(f.label, value: f.value)
                    }
                }
                Section("Recovered vault") {
                    LabeledContent("Claim until", value: Date(timeIntervalSince1970: Double(claim.claimUntilMs) / 1000).formatted())
                    SecureField("New master password", text: $newMp)
                    SecureField("Again", text: $newMp2)
                    StrengthView(mp: newMp, inputs: [username])
                    Button("Set the new master password") { prepare() }.disabled(busy.running || newMp.isEmpty || newMp != newMp2)
                }
            } else {
                Section("Account") {
                    TextField("Username", text: $username).textInputAutocapitalization(.never).autocorrectionDisabled()
                    TextField("Recovery kit", text: $typedKit, axis: .vertical).pvMono(16)
                        .textInputAutocapitalization(.characters).autocorrectionDisabled()
                    TextField("Kit generation", text: $gen).keyboardType(.numberPad)
                }
                if let started {
                    Section("Recovery in progress") {
                        LabeledContent("Claim from", value: Date(timeIntervalSince1970: Double(started.notBeforeMs) / 1000).formatted())
                        LabeledContent("Claim until", value: Date(timeIntervalSince1970: Double(started.claimUntilMs) / 1000).formatted())
                        Button("Claim now") { claimNow(started) }.disabled(busy.running || typedKit.isEmpty)
                    }
                } else {
                    Section {
                        Button("Start recovery") { start() }.disabled(busy.running || typedKit.isEmpty || username.isEmpty)
                        Text("Your other devices are told and can cancel it. You can claim after the waiting period.")
                            .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(Theme.secondaryText)
                    }
                }
            }
            ErrorLine(text: busy.error)
            if busy.running { ProgressView() }
        }
        .pvForm()
        .navigationTitle("Recovery")
    }

    func start() {
        busy.run {
            let s = try await session.setupSession(deviceName: UIDevice.current.name, resumeRecovery: false)
            let r = try await s.recoveryStart(username: username, typedKit: typedKit, recoveryGen: UInt32(gen) ?? 1)
            typedKit = ""
            try session.store.savePendingDeviceId(s.deviceId())
            try session.store.saveRecoveryStarted(RecoveryRecord.encode(r))
        }
    }

    func claimNow(_ st: RecoveryStartedInfo) {
        busy.run {
            let s = try await session.setupSession(deviceName: UIDevice.current.name, resumeRecovery: true)
            claim = try await s.recoveryClaim(username: username, started: st, typedKit: typedKit, recoveryGen: UInt32(gen) ?? 1)
            typedKit = ""
            setup = s
        }
    }

    func prepare() {
        guard let setup else { return }
        busy.run {
            let pw = newMp
            newMp = ""; newMp2 = ""
            newKit = try await setup.recoveryPrepare(username: username, newMasterPassword: pw)
        }
    }

    func finish() {
        guard let setup else { return }
        busy.run {
            let c = try await setup.recoveryFinish(typedNewKit: typedNewKit)
            newKit = nil
            typedNewKit = ""
            AppFlags.showAutoFillAfterSetup = true
            await session.adopt(c)
        }
    }
}

/// The served account head of a claimed recovery (`RecoveryClaimInfo`), as the rows the user
/// checks before setting the new master password (api.md §4.12, crypto §7.3 step 3): seq, time,
/// writer device and key epoch, with the desktop's wording.
enum RecoveryHead {
    struct Fact: Equatable {
        let label: String
        let value: String
    }

    static let warning = "The server sent the account's latest signed state. Check it matches what you expect "
        + "(the last change you remember making). If it looks older, stop: the server may be serving an old copy."

    /// The time is in the user's locale and time zone. The writer is the device id in the short
    /// form of the fork-detection screen: before the claim is finished there is no device list
    /// to take a name from.
    static func facts(_ c: RecoveryClaimInfo) -> [Fact] {
        [
            Fact(label: "Change", value: "#\(c.headSeq)"),
            Fact(label: "Made at", value: Date(timeIntervalSince1970: Double(c.headCreatedAtMs) / 1000)
                .formatted(date: .abbreviated, time: .shortened)),
            Fact(label: "By device", value: "\(c.writerDeviceId.prefix(8))…"),
            Fact(label: "Key epoch", value: "\(c.userKeyEpoch)"),
        ]
    }
}

/// `RecoveryStartedInfo` as JSON for the keychain (non-secret ids and times).
enum RecoveryRecord {
    static func encode(_ r: RecoveryStartedInfo) -> Data {
        let o: [String: Any] = [
            "account_id": r.accountId, "recovery_id": Base64URL.encode(r.recoveryId),
            "not_before_ms": r.notBeforeMs, "claim_until_ms": r.claimUntilMs,
        ]
        return (try? JSONSerialization.data(withJSONObject: o)) ?? Data()
    }

    static func decode(_ d: Data) -> RecoveryStartedInfo? {
        guard let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              let a = o["account_id"] as? String, let r = (o["recovery_id"] as? String).flatMap(Base64URL.decode),
              let nb = (o["not_before_ms"] as? NSNumber)?.int64Value, let cu = (o["claim_until_ms"] as? NSNumber)?.int64Value
        else { return nil }
        return RecoveryStartedInfo(accountId: a, recoveryId: r, notBeforeMs: nb, claimUntilMs: cu)
    }
}
