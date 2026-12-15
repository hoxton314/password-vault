import AuthenticationServices
import SwiftUI
import VaultKit

/// The AutoFill credential provider (PLAN §4 iOS, url-matching §7.3).
///
/// - **Never runs Argon2id** (the extension's memory limit): it unlocks only with Face ID (quick
///   unlock, api.md §4.6); when the master password is needed it says "Open Password Vault to
///   unlock". `VaultSession.unlockWithPassword` / `setupSession` are unavailable to extensions at
///   compile time.
/// - Matching is the core's (`fillCandidates` with the service identifiers, exact host by default,
///   D7); siblings and `copy_only` hits are never filled automatically, and every flag's reason is
///   shown. QuickType fills re-check the item against the identity's service identifier (P78A-11).
/// - D24: a sensitive item needs one Face ID proof per fill or copy (the FFI's single-use
///   challenge, P78A-1), even right after the unlock. No master-password fallback here (no
///   Argon2id in the extension): "open the app".
/// - Never writes the device state (the app is its only writer, P78A-3); reloads it at the start of
///   every request while locked.
/// - Passkeys (iOS 17+, D5b): the core makes and signs (`passkeyCreatePrepare` + `passkeyCreateCommit`
///   / `passkeyAssert`); the
///   extension maps the request, runs the D24 proof the UV rule asks for (`PasskeyUV.plan`: one
///   Face ID = one proof = one call; the FFI sets UV only when a proof was consumed), and hands the
///   result to iOS. Creating a passkey commits to the server from here, unless the user cancelled
///   before the commit (review P78D-3: the prepared passkey is discarded) (the one write the
///   extension makes); it still never persists the device state (P78A-3), the app's next sync
///   catches up.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private lazy var model = ExtensionModel(context: extensionContext)
    private var host: UIHostingController<AnyView>?

    override func viewDidLoad() {
        super.viewDidLoad()
        PVFonts.register()
        // The cached account theme (non-secret, written by the app): the sheet draws in it.
        PVThemeState.shared.apply(VaultSettings.shared.cachedTheme)
        let h = UIHostingController(rootView: AnyView(ExtensionRootView(model: model).preferredColorScheme(.dark)))
        h.view.backgroundColor = PV.uiColor(PV.palette["surface"])
        addChild(h)
        h.view.frame = view.bounds
        h.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(h.view)
        h.didMove(toParent: self)
        host = h
    }

    // MARK: passwords

    /// The AutoFill sheet: unlock (Face ID), then the matching logins for these identifiers.
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.start(.list(serviceIdentifiers, oneTimeCode: false))
    }

    /// QuickType without UI: only when this extension process is still unlocked and the item may
    /// fill without a prompt; otherwise iOS shows our UI (`userInteractionRequired`). A passkey
    /// goes without UI only when no proof is due (`PasskeyUV.allowsNoUI`).
    override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
        if credentialRequest.type == .passkeyAssertion {
            guard let picked = PasskeyPickedIdentity(credentialRequest) else { return model.fail(.credentialIdentityNotFound) }
            Task { @MainActor in await model.passkeyWithoutUI(picked) }
            return
        }
        guard credentialRequest.type == .password,
              let id = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity,
              let recordId = id.recordIdentifier
        else {
            return model.fail(.userInteractionRequired)
        }
        let service = id.serviceIdentifier
        Task { @MainActor in
            await model.fillWithoutUI(itemId: recordId, service: service)
        }
    }

    /// QuickType with UI: unlock, then fill that one item if it still matches its identity.
    override func prepareInterfaceToProvideCredential(for credentialRequest: ASCredentialRequest) {
        if credentialRequest.type == .password, let recordId = credentialRequest.credentialIdentity.recordIdentifier {
            model.start(.single(recordId, credentialRequest.credentialIdentity.serviceIdentifier))
        } else if credentialRequest.type == .passkeyAssertion {
            guard let picked = PasskeyPickedIdentity(credentialRequest) else { return model.fail(.credentialIdentityNotFound) }
            model.start(.passkey(picked))
        } else {
            model.unsupported()
        }
    }

    // MARK: one-time codes (iOS 18+)

    @available(iOS 18.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.start(.list(serviceIdentifiers, oneTimeCode: true))
    }

    // MARK: passkeys (iOS 17+)

    /// The sheet for a passkey request: this RP's passkeys (filtered by `allowCredentials`) next to
    /// the matching passwords; the user picks the login.
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters) {
        model.start(.list(serviceIdentifiers, oneTimeCode: false, passkey: PasskeyAssertionInput(requestParameters)))
    }

    /// Creating a passkey: the user confirms where it goes (the login that already holds this
    /// account's passkey, or a new login, in a vault they choose when there are several).
    override func prepareInterface(forPasskeyRegistration registrationRequest: ASCredentialRequest) {
        guard let input = PasskeyRegistrationInput(registrationRequest) else { return model.fail(.failed) }
        // ES256 only: refuse before any prompt (the core can't make another key type).
        guard input.acceptsES256 else {
            Log.autofill.info("passkey registration: RP doesn't accept ES256")
            return model.fail(.failed)
        }
        model.start(.register(input))
    }

    override func prepareInterfaceForExtensionConfiguration() {
        model.start(.configuration)
    }
}

/// What the sheet is for.
enum ExtensionTask {
    /// The sheet; with `passkey` (a passkey request) the RP's passkeys are listed too.
    case list([ASCredentialServiceIdentifier], oneTimeCode: Bool, passkey: PasskeyAssertionInput? = nil)
    /// A QuickType identity: its record id and its own service identifier.
    case single(String, ASCredentialServiceIdentifier)
    /// A passkey identity iOS offered (QuickType / the system passkey sheet).
    case passkey(PasskeyPickedIdentity)
    /// A passkey registration.
    case register(PasskeyRegistrationInput)
    case configuration
}

struct Candidate: Identifiable {
    let summary: ItemSummary
    let flags: [String]
    let sibling: Bool
    /// A sibling's stored host (url-matching §8: the confirmation names both hosts).
    var storedHost: String?
    var id: String { summary.itemId }
    var copyOnly: Bool { flags.contains("copy_only") }
    var reasons: [String] { MatchFlags.reasons(flags.filter { $0 != "copy_only" }) }
}

@MainActor
final class ExtensionModel: ObservableObject {
    enum Screen {
        case working
        case needsApp(String)
        case locked
        case candidates([Candidate], [Candidate], passkeys: [PasskeyIdentity])
        case register(PasskeyRegistrationInput, PasskeyTargetChoice)
        case configuration
        case error(String)
    }

    /// One session per extension process. iOS may keep the process for the next request, so a
    /// Face ID unlock can serve QuickType without UI for a while; it locks when the process goes.
    static let shared: VaultSession? = VaultSession.makeDefault(isExtension: true)

    weak var context: ASCredentialProviderExtensionContext?
    @Published var screen: Screen = .working
    @Published var message: String?
    var task: ExtensionTask = .configuration
    /// The host of the page that asked (the identifier the candidates came from).
    @Published var pageHost = ""
    /// When this process last unlocked, on `MonotonicClock` (audit run 1, N5: the wall clock can be
    /// set back). The extension has no background phase of its own, so D22 applies from the unlock:
    /// past the lock policy's time, the next request locks first.
    static var unlockedAt: TimeInterval?

    /// Locks a session older than the D22 background limit (the extension's stand-in for it).
    func expireIfStale() async {
        guard let s = session, s.phase == .unlocked else { return }
        if !s.settings.lockPolicy.shouldLock(backgroundedAt: Self.unlockedAt, now: MonotonicClock.now()),
           Self.unlockedAt != nil {
            return
        }
        await s.lock()
        Self.unlockedAt = nil
    }

    init(context: ASCredentialProviderExtensionContext) { self.context = context }

    var session: VaultSession? { Self.shared }

    func start(_ t: ExtensionTask) {
        task = t
        message = nil
        if case .configuration = t { screen = .configuration; return }
        Task {
            await expireIfStale()
            // The app is the only writer of the device state: start from its newest copy.
            session?.refreshFromStore()
            begin()
        }
    }

    private func begin() {
        if case .loadFailed = session?.phase {
            screen = .needsApp("Open Password Vault: it couldn't load this device's data.")
            return
        }
        if session?.phase == .keyGone {
            screen = .needsApp("Open Password Vault: this device's key is no longer usable.")
            return
        }
        guard let s = session, s.phase != .noAccount else {
            screen = .needsApp("Set up Password Vault in the app first.")
            return
        }
        if s.phase == .unlocked {
            Task { await proceed() }
        } else if s.canQuickUnlock {
            screen = .locked
            Task { await unlock() }
        } else {
            screen = .needsApp("Open Password Vault to unlock.")
        }
    }

    func unlock() async {
        guard let s = session else { return }
        screen = .working
        do {
            try await s.quickUnlock(reason: "Unlock Password Vault to fill")
            Self.unlockedAt = MonotonicClock.now()
            await proceed()
        } catch {
            switch VaultSession.reaction(error) {
            case .needMasterPassword, .reenrol:
                screen = .needsApp("Open Password Vault to unlock.")
            case let .retry(t), let .alarm(t):
                screen = .error(t)
            }
        }
    }

    func proceed() async {
        guard let c = session?.client else { return }
        switch task {
        case let .list(ids, otp, passkey):
            do {
                var passkeys: [PasskeyIdentity] = []
                if let p = passkey {
                    passkeys = try await c.passkeyRefs(rpId: p.rpId, allowCredentials: p.allowList)
                }
                guard let found = try await ServiceMatch.candidates(client: c, for: ids) else {
                    pageHost = passkey?.rpId ?? ids.first.map { MatchFlags.host(of: $0) } ?? ""
                    screen = .candidates([], [], passkeys: passkeys)
                    return
                }
                let (fc, service) = found
                pageHost = MatchFlags.host(of: service)
                let byId = Dictionary(fc.items.map { ($0.itemId, $0) }, uniquingKeysWith: { a, _ in a })
                var matches = fc.outcome.matches.compactMap { h in byId[h.itemId].map { Candidate(summary: $0, flags: h.flags, sibling: false) } }
                var siblings = fc.outcome.siblings.compactMap { h in
                    byId[h.itemId].map { Candidate(summary: $0, flags: h.flags, sibling: true, storedHost: h.storedHost) }
                }
                if otp {
                    matches = matches.filter { $0.summary.otpKind != nil }
                    siblings = siblings.filter { $0.summary.otpKind != nil }
                }
                screen = .candidates(matches, siblings, passkeys: passkeys)
            } catch {
                screen = .error(VaultSession.message(error))
            }
        case let .single(itemId, service):
            // The stored identity may be stale (URLs edited elsewhere): fill only a flag-free match
            // for its own service identifier, else show the list for it (P78A-11).
            if await ServiceMatch.stillMatches(client: c, itemId: itemId, service: service) {
                await fill(itemId: itemId, sensitive: nil)
            } else {
                task = .list([service], oneTimeCode: false)
                await proceed()
            }
        case let .passkey(picked):
            do {
                let refs = try await c.passkeyRefs(rpId: picked.input.rpId, allowCredentials: [picked.credentialId])
                guard let id = picked.match(in: refs) else { return fail(.credentialIdentityNotFound) }
                await assertPasskey(id, picked.input)
            } catch {
                passkeyFailed(error)
            }
        case let .register(input):
            do {
                if !input.excludeCredentials.isEmpty,
                   try await !c.passkeyRefs(rpId: input.rpId, allowCredentials: input.excludeCredentials).isEmpty
                {
                    return passkeyFailed(PvaultError.InvalidInput(code: "passkey_excluded", detail: "excluded"))
                }
                let existing = try await c.passkeyAccount(rpId: input.rpId, userHandle: input.userHandle)
                let choice = try await PasskeyTargetChoice(existing: existing, vaults: c.vaults())
                if choice.existing == nil, choice.vaults.isEmpty {
                    screen = .error("No vault you can save to.")
                    return
                }
                screen = .register(input, choice)
            } catch {
                passkeyFailed(error)
            }
        case .configuration:
            screen = .configuration
        }
    }

    /// One D24 proof (Face ID, the separate gate key) for one call on a sensitive item.
    func prove(_ s: VaultSession, _ c: VaultClient, _ itemId: String, _ purpose: SensitivePurpose, _ reason: String,
               clientDataHash: Data? = nil) async throws
    {
        try await SensitiveGate(keys: s.keys).prove(client: c, itemId: itemId, purpose: purpose, reason: reason,
                                                    clientDataHash: clientDataHash)
    }

    /// Fills the chosen login (a D24 proof first for a sensitive one: one Face ID per fill).
    func fill(itemId: String, sensitive: Bool?) async {
        guard let s = session, let c = s.client else { return }
        do {
            let isSensitive: Bool
            if let sensitive {
                isSensitive = sensitive
            } else {
                isSensitive = try await c.item(itemId: itemId).summary.sensitive
            }
            if case .list(_, oneTimeCode: true, _) = task {
                if #available(iOS 18.0, *) {
                    if isSensitive { try await prove(s, c, itemId, .reveal, "Fill a code from a sensitive entry") }
                    let code = try await c.otpCode(itemId: itemId)
                    await context?.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code.code))
                }
                return
            }
            if isSensitive { try await prove(s, c, itemId, .fill, "Fill a sensitive entry") }
            let cred = try await c.fillCredential(itemId: itemId)
            guard let pw = cred.password else {
                screen = .error("This login has no password.")
                return
            }
            context?.completeRequest(withSelectedCredential: ASPasswordCredential(user: cred.username ?? "", password: pw))
        } catch {
            screen = .error(VaultSession.message(error))
        }
    }

    /// QuickType without UI: only while unlocked, only a non-sensitive item that is still a
    /// flag-free match for the identity's own service identifier (P78A-11).
    func fillWithoutUI(itemId: String, service: ASCredentialServiceIdentifier) async {
        await expireIfStale()
        guard let s = session, s.phase == .unlocked, let c = s.client else { return fail(.userInteractionRequired) }
        do {
            // D24 items never fill without a prompt (the FFI refuses them anyway).
            guard try await !c.item(itemId: itemId).summary.sensitive else { return fail(.userInteractionRequired) }
            guard await ServiceMatch.stillMatches(client: c, itemId: itemId, service: service) else {
                return fail(.userInteractionRequired)
            }
            let cred = try await c.fillCredential(itemId: itemId)
            guard let pw = cred.password else { return fail(.credentialIdentityNotFound) }
            context?.completeRequest(withSelectedCredential: ASPasswordCredential(user: cred.username ?? "", password: pw))
        } catch {
            fail(.userInteractionRequired)
        }
    }

    /// A `copy_only` match: copy, never fill (a D24 proof first for a sensitive one).
    func copyPassword(_ c0: Candidate) async {
        guard let s = session, let c = s.client else { return }
        do {
            if c0.summary.sensitive { try await prove(s, c, c0.id, .fill, "Copy a sensitive password") }
            if let pw = try await c.fillCredential(itemId: c0.id).password {
                Clipboard.copySecret(pw)
                message = "Password copied (cleared after 30 s)."
            }
        } catch {
            message = VaultSession.message(error)
        }
    }

    // MARK: passkeys

    /// The D24 proof for one passkey call per `plan`; false (with the screen set) when a proof is
    /// due but this process can't give one.
    private func passkeyProof(_ s: VaultSession, _ c: VaultClient, uv: PasskeyUserVerification, sensitive: Bool,
                              clientDataHash: Data, proofId: () throws -> String, reason: String) async throws
        -> (proceed: Bool, binding: String?)
    {
        switch PasskeyUV.plan(uv, sensitive: sensitive, proofAvailable: PasskeyUV.proofAvailable(keys: s.keys)) {
        case .withoutProof:
            return (true, nil)
        case .unavailable:
            screen = .error(sensitive
                ? "This login is sensitive and needs Face ID, which isn't available right now. Unlock the iPhone with its passcode and try again, or open Password Vault if Face ID was changed."
                : "This site requires Face ID, which isn't available right now. Unlock the iPhone with its passcode and try again, or open Password Vault if Face ID was changed.")
            return (false, nil)
        case .prove:
            let id = try proofId()
            // Bound to this request (review P78D owner note): the proof counts only for its hash.
            try await prove(s, c, id, .passkey, reason, clientDataHash: clientDataHash)
            return (true, id)
        }
    }

    /// Signs in with the passkey the user (or iOS) picked: the proof the UV rule asks for, then the
    /// assertion, then iOS gets it.
    func assertPasskey(_ id: PasskeyIdentity, _ input: PasskeyAssertionInput) async {
        guard let s = session, let c = s.client else { return }
        screen = .working
        do {
            let p = try await passkeyProof(s, c, uv: input.userVerification, sensitive: id.sensitive,
                                           clientDataHash: input.clientDataHash,
                                           proofId: { id.itemId }, reason: "Sign in to \(input.rpId) with a passkey")
            guard p.proceed else { return }
            let a = try await c.passkeyAssert(request: input.request(for: id))
            _ = await context?.completeAssertionRequest(using: PasskeyResponses.assertion(a, rpId: input.rpId, clientDataHash: input.clientDataHash))
        } catch {
            passkeyFailed(error)
        }
    }

    /// QuickType without UI (`PasskeyUV.allowsNoUI`): unlocked, not sensitive, the RP said
    /// `discouraged`, the identity still current. Anything else: `userInteractionRequired`.
    func passkeyWithoutUI(_ picked: PasskeyPickedIdentity) async {
        await expireIfStale()
        guard let s = session, s.phase == .unlocked, let c = s.client else { return fail(.userInteractionRequired) }
        do {
            let refs = try await c.passkeyRefs(rpId: picked.input.rpId, allowCredentials: [picked.credentialId])
            guard let id = picked.match(in: refs) else { return fail(.credentialIdentityNotFound) }
            guard PasskeyUV.allowsNoUI(picked.input.userVerification, sensitive: id.sensitive, unlocked: true) else {
                return fail(.userInteractionRequired)
            }
            let a = try await c.passkeyAssert(request: picked.input.request(for: id))
            _ = await context?.completeAssertionRequest(using: PasskeyResponses.assertion(a, rpId: picked.input.rpId, clientDataHash: picked.input.clientDataHash))
        } catch {
            fail(PasskeyErrors.noUICode(error))
        }
    }

    /// A registration is running ("Save passkey" was tapped): a second tap does nothing.
    @Published private(set) var registering = false
    /// Its commit has started: Cancel no longer ends the request, the credential is delivered.
    @Published private(set) var committing = false
    /// The user cancelled while a registration was running (before its commit).
    private var cancelled = false

    /// The "Save passkey" tap, synchronously on the main actor (review P78D-3): false when a
    /// registration is already running, so a double tap starts one create, not two.
    func beginRegistering() -> Bool {
        guard !registering else { return false }
        registering = true
        cancelled = false
        return true
    }

    /// Creates the passkey where the user chose (`existing` = the suggested login, else a new
    /// login in `vaultId`), committed before iOS gets it. Two steps (review P78D-3): Swift's task
    /// cancellation doesn't reach the library, so the passkey is prepared (nothing written), the
    /// cancel flag checked, and only then committed; a Cancel before the commit discards it. Call
    /// after `beginRegistering()` returned true.
    func registerPasskey(_ input: PasskeyRegistrationInput, existing: PasskeyIdentity?, vaultId: String?, title: String) async {
        defer { registering = false; committing = false }
        guard let s = session, let c = s.client else { return }
        screen = .working
        do {
            let p = try await passkeyProof(s, c, uv: input.userVerification, sensitive: existing?.sensitive ?? false,
                                           clientDataHash: input.clientDataHash,
                                           proofId: { try existing?.itemId ?? c.passkeyNewLoginBinding() },
                                           reason: "Save a passkey for \(input.rpId)")
            guard p.proceed, !cancelled else { return }
            let target: PasskeyTarget = existing.map { .item(vaultId: $0.vaultId, itemId: $0.itemId) }
                ?? .newLogin(vaultId: vaultId, binding: p.binding)
            let pending = try await c.passkeyCreatePrepare(request: input.request(target: target, title: existing == nil ? title : nil))
            guard !cancelled else {
                await c.passkeyCreateDiscard(pendingId: pending)
                Log.autofill.info("passkey registration cancelled before the commit: nothing stored")
                return
            }
            committing = true
            let created = try await c.passkeyCreateCommit(pendingId: pending)
            Log.autofill.info("passkey created (uv \(created.userVerified, privacy: .public))")
            await IdentityIndex.refresh(client: c, settings: s.settings)
            _ = await context?.completeRegistrationRequest(using: PasskeyResponses.registration(created, rpId: input.rpId, clientDataHash: input.clientDataHash))
        } catch {
            guard !cancelled else { return }
            passkeyFailed(error)
        }
    }

    func passkeyFailed(_ e: Error) {
        Log.autofill.info("passkey request failed: \(VaultSession.code(e), privacy: .public)")
        switch PasskeyErrors.failure(e) {
        case let .cancel(code): fail(code)
        case let .retry(text): screen = .error(text)
        }
    }

    /// The toolbar's Cancel. While a passkey is being committed it does nothing (the credential is
    /// delivered when the commit returns, review P78D-3); before that it ends the request and the
    /// running registration discards what it prepared.
    func cancel() {
        guard !committing else { return }
        if registering { cancelled = true }
        fail(.userCanceled)
    }

    func unsupported() {
        Log.autofill.info("credential request type not supported")
        fail(.failed)
    }

    func fail(_ code: ASExtensionError.Code) {
        context?.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }
}

/// M-iPhone "AutoFill sheet" (and the extension's own steps around the system's passkey sheets):
/// the mark + Cancel header, the page's host, the matching logins with tiles (sensitive ones say
/// Face ID), the sibling row that fills once after the url-matching §8 confirmation, passkeys for
/// the RP, and the locked / error / working states. System C, sharing VaultKit's theme (fonts are
/// registered once per process, no image assets).
struct ExtensionRootView: View {
    @ObservedObject var model: ExtensionModel
    @State private var confirmSibling: Candidate?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 8) {
                    PVMark(size: 20)
                    Text("Password Vault").font(PVType.sans(17, .bold, relativeTo: .headline))
                }
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(.isHeader)
                Spacer()
                Button("Cancel") { model.cancel() }
                    .font(PVType.sans(17)).foregroundStyle(PV.accentHover)
                    .frame(minHeight: PV.touch)
                    .disabled(model.committing)
            }
            content
        }
        .padding(.horizontal, 16).padding(.top, 8)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .background(PV.surface.ignoresSafeArea())
        .foregroundStyle(PV.text)
        .font(PVType.sans(16))
        .tint(PV.accentHover)
    }

    @ViewBuilder var content: some View {
        switch model.screen {
        case .working:
            ProgressView().tint(PV.textMuted).frame(maxWidth: .infinity).padding(.top, 40)
        case let .needsApp(text):
            VStack(alignment: .leading, spacing: 14) {
                PVIcon(.lock, size: 28, color: PV.textMuted)
                Text(text).fixedSize(horizontal: false, vertical: true)
            }
            .padding(.top, 20)
        case .locked:
            VStack(spacing: 14) {
                Text("Locked").pvTitle(22, relativeTo: .title2)
                Button("Unlock with Face ID") { Task { await model.unlock() } }.pvButton()
            }
            .padding(.top, 20)
        case let .error(text):
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    PVDangerGlyph(size: 14)
                    Text(text).fixedSize(horizontal: false, vertical: true)
                }
                Button("Try again") { model.start(model.task) }.pvButton(.secondary)
            }
            .padding(.top, 12)
        case .configuration:
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("Password Vault fills logins from your vault. Set up and manage it in the app.")
                        .foregroundStyle(PV.textMuted)
                    #if DEBUG
                        MeasureView(model: model)
                    #endif
                    Button("Done") { model.context?.completeExtensionConfigurationRequest() }.pvButton()
                }
            }
        case let .register(input, choice):
            RegisterPasskeyView(model: model, input: input, choice: choice)
        case let .candidates(matches, siblings, passkeys):
            candidates(matches, siblings, passkeys)
        }
    }

    func candidates(_ matches: [Candidate], _ siblings: [Candidate], _ passkeys: [PasskeyIdentity]) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if !model.pageHost.isEmpty {
                    (Text("For ") + Text(model.pageHost).font(Font(PVType.monoUIFont(14, category: .large) as CTFont)).foregroundColor(PV.text))
                        .font(PVType.sans(14, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
                }
                if matches.isEmpty, siblings.isEmpty, passkeys.isEmpty {
                    Text("No login for this site.").foregroundStyle(PV.textMuted)
                }
                if !passkeys.isEmpty, case let .list(_, _, input?) = model.task {
                    PVSectionLabel("Passkeys")
                    rows(passkeys.map { p in AnyView(passkeyRow(p, input)) })
                }
                if !matches.isEmpty {
                    if !passkeys.isEmpty { PVSectionLabel("Logins") }
                    rows(matches.map { c in AnyView(row(c)) })
                }
                ForEach(siblings) { c in siblingRow(c) }
                if !siblings.isEmpty {
                    Text("A login saved for another host fills once and doesn't change the item.")
                        .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let m = model.message {
                    PVToast(m)
                }
                #if DEBUG
                    PVSectionLabel("DEBUG")
                    MeasureView(model: model)
                #endif
            }
            .padding(.bottom, 24)
        }
        .confirmationDialog("Fill a login saved for another site?", isPresented: Binding(get: { confirmSibling != nil }, set: { if !$0 { confirmSibling = nil } }), titleVisibility: .visible, presenting: confirmSibling) { c in
            Button("Fill once") { Task { await model.fill(itemId: c.id, sensitive: c.summary.sensitive) } }
        } message: { c in
            // url-matching §8: the sheet names both full hosts.
            Text("This login is for \(c.storedHost ?? "another site"). You are on \(model.pageHost.isEmpty ? "another site" : model.pageHost).")
        }
    }

    func rows(_ views: [AnyView]) -> some View {
        VStack(spacing: 0) {
            ForEach(views.indices, id: \.self) { i in
                views[i]
                if i < views.count - 1 { PVDivider() }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: PV.radiusCard))
        .overlay(RoundedRectangle(cornerRadius: PV.radiusCard).stroke(PV.border, lineWidth: 1))
    }

    func passkeyRow(_ p: PasskeyIdentity, _ input: PasskeyAssertionInput) -> some View {
        Button {
            Task { await model.assertPasskey(p, input) }
        } label: {
            HStack(spacing: 12) {
                PVIcon(.passkey, size: 22, color: PV.selectionIcon)
                    .frame(width: 32, height: 32)
                    .background(PV.selection, in: RoundedRectangle(cornerRadius: PV.radiusMd))
                VStack(alignment: .leading, spacing: 1) {
                    Text(p.title).font(PVType.sans(16, .medium)).lineLimit(1)
                    Text(p.userName).pvMono(12, relativeTo: .caption1).foregroundStyle(PV.textMuted).lineLimit(1)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if p.sensitive { faceIdTag }
            }
            .padding(.horizontal, 14).frame(minHeight: 60).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    var faceIdTag: some View {
        HStack(spacing: 4) {
            PVIcon(.lock, size: 13)
            Text("Face ID").font(PVType.sans(12, relativeTo: .caption))
        }
        .foregroundStyle(PV.textMuted)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Sensitive, asks for Face ID")
    }

    func row(_ c: Candidate) -> some View {
        Button {
            if c.copyOnly {
                Task { await model.copyPassword(c) }
            } else if c.sibling {
                confirmSibling = c // url-matching §8, also if a sibling ever lands here
            } else {
                Task { await model.fill(itemId: c.id, sensitive: c.summary.sensitive) }
            }
        } label: {
            HStack(spacing: 12) {
                PVTile(title: c.summary.title)
                VStack(alignment: .leading, spacing: 1) {
                    Text(c.summary.title).font(PVType.sans(16, .medium)).lineLimit(1)
                    if let sub = c.summary.subtitle {
                        Text(sub).pvMono(12, relativeTo: .caption1).foregroundStyle(PV.textMuted).lineLimit(1)
                    }
                    if c.copyOnly {
                        Text("copy only").font(PVType.sans(12, relativeTo: .caption)).foregroundStyle(PV.attention)
                    }
                    // url-matching §8: a flagged match fills only on this deliberate tap, reason shown.
                    ForEach(c.reasons, id: \.self) { r in
                        Text(r).font(PVType.sans(12, relativeTo: .caption)).foregroundStyle(PV.attention)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if c.summary.sensitive { faceIdTag }
            }
            .padding(.horizontal, 14).padding(.vertical, 8).frame(minHeight: 60).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
    }

    /// A sibling (url-matching §8): never filled by a single tap; the button opens the
    /// confirmation that names both hosts, then fills once.
    func siblingRow(_ c: Candidate) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("\(c.summary.title) · for another host").font(PVType.sans(14, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
                    .lineLimit(1)
                Text(c.storedHost ?? c.summary.subtitle ?? "").pvMono(13).lineLimit(1)
                ForEach(c.reasons, id: \.self) { r in
                    Text(r).font(PVType.sans(12, relativeTo: .caption)).foregroundStyle(PV.attention)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if c.summary.sensitive { faceIdTag }
            if c.copyOnly {
                // A copy-only hit is never filled, sibling or not (as before the restyle).
                Button("Copy password") { Task { await model.copyPassword(c) } }
                    .pvButton(.secondary, height: 36, fullWidth: false)
            } else {
                Button("Fill once here") { confirmSibling = c }
                    .pvButton(.secondary, height: 36, fullWidth: false)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .overlay(RoundedRectangle(cornerRadius: PV.radiusCard).strokeBorder(PV.borderStrong, style: StrokeStyle(lineWidth: 1, dash: [4, 3])))
    }
}

/// Where a new passkey goes (the extension's step after iOS's "Save a passkey" sheet). The RP's
/// `rp.name` is never shown as a title or used for one (P4C C2): the screen names the RP by its ID,
/// which iOS has checked against the caller.
struct RegisterPasskeyView: View {
    @ObservedObject var model: ExtensionModel
    let input: PasskeyRegistrationInput
    let choice: PasskeyTargetChoice
    @State private var useExisting = true
    @State private var vaultId = ""
    @State private var title = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Save a passkey").pvTitle(22, relativeTo: .title2).accessibilityAddTraits(.isHeader)
                PVCard {
                    PVRow("Site") { Text(input.rpId).pvMono(14).foregroundStyle(PV.textMuted) }
                    PVDivider()
                    // RP-supplied text, cleaned by the library (one line, no bidi, ≤ 256 characters).
                    PVRow("Account") { Text(passkeyDisplayText(text: input.userName)).pvMono(14).foregroundStyle(PV.textMuted).lineLimit(1) }
                }
                if let e = choice.existing {
                    PVSectionLabel("Save to")
                    PVCard {
                        choiceRow(on: useExisting, title: e.title, sub: "has a passkey for this account") { useExisting = true }
                        PVDivider()
                        choiceRow(on: !useExisting, title: "A new login", sub: nil) { useExisting = false }
                    }
                }
                if choice.existing == nil || !useExisting {
                    PVSectionLabel("New login")
                    PVField("Title", hint: "Titled with the site unless you type a title.") {
                        TextField("", text: $title, prompt: Text(input.rpId).foregroundStyle(PV.textSubtle)).font(PVType.sans(17))
                    }
                    if choice.needsVaultChoice {
                        PVCard {
                            PVRow("Vault") {
                                Picker("Vault", selection: $vaultId) {
                                    ForEach(choice.vaults, id: \.vaultId) { v in Text(v.name).tag(v.vaultId) }
                                }
                                .labelsHidden()
                            }
                        }
                    }
                }
                Button("Save passkey") {
                    // The busy flag is set here, synchronously, before any await (review P78D-3).
                    guard model.beginRegistering() else { return }
                    let existing = useExisting ? choice.existing : nil
                    let vault = choice.needsVaultChoice ? vaultId : nil
                    Task { await model.registerPasskey(input, existing: existing, vaultId: vault, title: title) }
                }
                .pvButton()
                .disabled(model.registering || (choice.needsVaultChoice && (choice.existing == nil || !useExisting) && vaultId.isEmpty))
                Text(input.userVerification == .required || (useExisting && choice.existing?.sensitive == true)
                    ? "Face ID confirms it's you. Saved only once the server has it."
                    : "Saved only once the server has it.")
                    .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
            }
            .padding(.bottom, 24)
        }
        .onAppear {
            useExisting = choice.existing != nil
            if vaultId.isEmpty { vaultId = choice.vaults.first?.vaultId ?? "" }
        }
    }

    func choiceRow(on: Bool, title: String, sub: String?, select: @escaping () -> Void) -> some View {
        Button(action: select) {
            HStack(spacing: 12) {
                ZStack {
                    Circle().stroke(on ? PV.accent : PV.borderStrong, lineWidth: 2).frame(width: 18, height: 18)
                    if on { Circle().fill(PV.accent).frame(width: 8, height: 8) }
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).lineLimit(1)
                    if let sub { Text(sub).font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, 14).frame(minHeight: 52).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(on ? .isSelected : [])
    }
}

#if DEBUG
    /// DEBUG only (README "g"): Argon2id at the account's real parameters **inside this extension
    /// process**, via `verifyMasterPassword` (it re-derives KEK locally; no network), with the
    /// memory numbers jetsam goes by. Needs a Face ID unlock first. The simulator doesn't enforce
    /// the extension limit; run it on the iPhone.
    struct MeasureView: View {
        @ObservedObject var model: ExtensionModel
        @State private var mp = ""
        @State private var report: String?

        var body: some View {
            VStack(alignment: .leading, spacing: 8) {
                Text("Argon2id memory measurement").font(PVType.sans(16, .bold))
                Text("Now: \(MemorySample.now().description)").pvMono(12)
                SecureField("Master password", text: $mp)
                Button("Run Argon2id here") { run() }.disabled(mp.isEmpty || model.session?.phase != .unlocked)
                if let report { Text(report).font(.caption.monospaced()).textSelection(.enabled) }
            }
        }

        func run() {
            guard let c = model.session?.client else { return }
            let pw = mp
            mp = ""
            Task {
                var ok = false
                let r = await MemoryReport.measure {
                    ok = (try? await c.verifyMasterPassword(masterPassword: pw)) ?? false
                }
                report = "\(r.description)\nresult: \(ok ? "MP ok" : "MP wrong or failed")"
                Log.autofill.notice("argon2 measurement: peak \(r.peakFootprint / 1_048_576, privacy: .public) MiB, min available \(r.minAvailable / 1_048_576, privacy: .public) MiB")
            }
        }
    }
#endif
