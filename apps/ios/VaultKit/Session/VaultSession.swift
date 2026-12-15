import Combine
import Foundation

/// Where the app (or the extension) stands.
public enum VaultPhase: Equatable {
    /// No device state: onboarding (enrol this device, sign up, recovery).
    case noAccount
    /// The stored device couldn't be loaded for a reason that may pass (a keychain error, a state
    /// this build can't read): nothing was deleted; try again (review P78A-6).
    case loadFailed(String)
    /// The stored device's key is gone for good (`VaultSession.isDefinitelyGone`): the device has
    /// to be set up again. Nothing was deleted; the app offers the confirmed "forget this
    /// device" (D106: no silent wipe on this path either).
    case keyGone
    /// Enrolled, locked: quick unlock (Face ID) or the master password.
    case locked
    case unlocked
}

/// What the UI should do after a failed unlock / call (PvaultError → reaction, ffi README table).
public enum Reaction: Equatable {
    case retry(String)
    case needMasterPassword(String)
    /// The device key is gone (biometrics changed) or the server says the device is revoked: the
    /// UI offers "forget this device" behind a confirmation (`VaultSession.forgetWarning`); a
    /// later enrolment starts as a fresh device (D105 (g)).
    case reenrol(String)
    /// Verification failure on sync (rollback / fork): lock and alert; restore flow if pending.
    case alarm(String)
}

/// One enrolled device's vault: the FFI `VaultClient`, its persisted state, the unlock context and
/// the platform keys. Shared by the app and the AutoFill extension (each process has its own).
///
/// **One writer of `DeviceState` (review P78A-3).** Only the app persists the device state. The
/// extension (`isExtension`) never writes it: it reloads the stored bytes at the start of every
/// request while it is locked (`refreshFromStore`), so it always starts from the app's newest
/// rollback floor (HWMs, epoch keys, `remembered_kdf`), and whatever its own syncs learn stays in
/// its RAM until the process goes. Nothing the extension does needs persisting: it only reads and
/// fills (no commits), and the app's next sync sees the same server heads. The one record the
/// extension may still delete is the quick-unlock record, and only on a definite answer (expired,
/// other boot, `mp_required`, its key invalidated), never when the stored state changed under it.
@MainActor
public final class VaultSession: ObservableObject {
    public let store: VaultStore
    public let keys: PlatformKeys
    public let settings: VaultSettings
    public let unlockContext = UnlockContext()
    public let info = ClientInfo(platform: .ios, appVersion: AppConfig.appVersion)
    let endpointFactory: () throws -> Endpoint

    @Published public private(set) var phase: VaultPhase = .noAccount
    @Published public private(set) var client: VaultClient?
    @Published public private(set) var status: ClientStatus?
    /// Bumped on every lock: views drop revealed values they still hold when it changes, and an
    /// unlock that was in flight when it changed doesn't open the UI (P78A-7).
    @Published public private(set) var lockGeneration = 0
    /// Set when a sync failed verification (rollback / fork) or a restore must be acknowledged.
    @Published public var alarm: String?
    /// A sync was refused with `rollback` while the server has a restore pending (api.md §5.2a):
    /// the app shows the restore acknowledgement. Cleared by `restoreAcknowledged()` and on lock.
    @Published public private(set) var restorePending = false

    /// The AutoFill extension: never writes the device state, never wipes the enrolment.
    public let isExtension: Bool
    /// The stored device-state bytes the current client was built from.
    private var loadedState: Data?

    public init(store: VaultStore = VaultStore(), keys: PlatformKeys, settings: VaultSettings = .shared,
                isExtension: Bool = false, endpoint: @escaping () throws -> Endpoint = VaultSession.defaultEndpoint)
    {
        self.store = store
        self.keys = keys
        self.settings = settings
        self.isExtension = isExtension
        endpointFactory = endpoint
        reload()
    }

    /// The app's and the extension's session: Secure Enclave keys (the software stand-in only in
    /// a DEBUG simulator build).
    public static func makeDefault(isExtension: Bool = false) -> VaultSession? {
        guard let backing = KeyBacking.current else { return nil }
        return VaultSession(keys: PlatformKeys(backing: backing), isExtension: isExtension)
    }

    /// `Endpoint.production(routeCheck:)` (TM-R34 pin) with the process's `TailnetRouteCheck`
    /// (api.md §2 check (3): every request first checks that the path to the server's tailnet
    /// address goes over the VPN). A DEBUG simulator build compiled against the `dev-server`
    /// bindings (`PVAULT_DEV_SERVER`) uses `PVAULT_DEV_SOCKET` when it is set.
    public nonisolated static func defaultEndpoint() throws -> Endpoint {
        #if PVAULT_DEV_SERVER && DEBUG && targetEnvironment(simulator)
            let env = ProcessInfo.processInfo.environment
            if let s = env["PVAULT_DEV_SOCKET"], !s.isEmpty {
                return Endpoint.devUnixSocket(socketPath: s, peer: env["PVAULT_DEV_PEER"] ?? "")
            }
        #endif
        return try Endpoint.production(routeCheck: TailnetRouteCheck.shared)
    }

    public func endpoint() throws -> Endpoint { try endpointFactory() }

    /// Whether a load error means this device's enrolment is gone for good (its device key was
    /// deleted or invalidated by a biometric change, or doesn't match the state). Only then does
    /// the app offer the forget (review P78A-6; `phaseAfterLoadFailure`); anything else is a
    /// "try again". Nothing is wiped before the user confirms (D106).
    public nonisolated static func isDefinitelyGone(_ e: Error) -> Bool {
        switch e {
        case PlatformKeyError.invalidated, KeyError.Invalidated: return true
        case let PvaultError.DeviceKey(code, _): return code == "device_key_mismatch" || code == "key_invalidated"
        default: return false
        }
    }

    /// Where a failed load of the stored device leaves the app and the extension: `.keyGone` on a
    /// definite loss of the device key, else `.loadFailed`. Neither deletes anything.
    public nonisolated static func phaseAfterLoadFailure(_ e: Error) -> VaultPhase {
        if isDefinitelyGone(e) { return .keyGone }
        return .loadFailed("Password Vault can't load this device's data right now (\(code(e))). Nothing was deleted. Try again.")
    }

    /// Rebuilds the locked client from the stored device state (launch, after a wipe, "try again").
    public func reload() {
        let state = store.deviceState
        loadedState = state
        guard let state else {
            client = nil
            phase = .noAccount
            return
        }
        do {
            let key = try EnclaveDeviceKey(keys: keys, context: unlockContext)
            let c = try VaultClient(endpoint: endpoint(), info: info, deviceState: state, key: key)
            registerGateKey(c)
            client = c
            phase = .locked
        } catch {
            client = nil
            // A gone device key (crypto §8.1) means this device has to enrol again, but only the
            // user's confirmed forget wipes (D106, api.md §4.10).
            Log.app.error("stored device can't be loaded: \(Self.code(error), privacy: .public)")
            phase = Self.phaseAfterLoadFailure(error)
        }
    }

    /// The extension, at the start of a request: when locked and the app has stored a newer
    /// device state since this process loaded it, start from that one (P78A-3).
    public func refreshFromStore() {
        guard phase != .unlocked else { return }
        if store.deviceState != loadedState || phase != .locked { reload() }
    }

    /// Registers the D24 sensitive-gate key with a new client (P78A-1). Without it, sensitive
    /// items can still be opened with the master password.
    func registerGateKey(_ c: VaultClient) {
        // The extension never creates keys (the app makes the gate key at enrolment or launch).
        if isExtension, !keys.exists(.sensitiveGate) { return }
        do {
            try c.setSensitiveGateKey(publicKey: SensitiveGate(keys: keys).publicKey())
        } catch {
            Log.keys.error("sensitive-gate key not registered: \(Self.code(error), privacy: .public)")
        }
    }

    // MARK: setup

    /// A setup session for onboarding with a **fresh** device key (enrolment, sign-up, recovery
    /// start), or the existing key for a pending recovery's `deviceId`. Evaluates the unlock
    /// context first so the key can sign.
    @available(iOSApplicationExtension, unavailable)
    public func setupSession(deviceName: String, resumeRecovery: Bool) async throws -> SetupSession {
        try await unlockContext.evaluate(reason: "Set up Password Vault on this device", backing: keys.backing)
        let key: EnclaveDeviceKey
        var deviceId: Data?
        if resumeRecovery, let id = store.pendingDeviceId {
            key = try EnclaveDeviceKey(keys: keys, context: unlockContext)
            deviceId = id
        } else {
            key = try EnclaveDeviceKey.makeNew(keys: keys, context: unlockContext)
        }
        try SensitiveGate(keys: keys).ensureKey()
        return try SetupSession(endpoint: endpoint(), info: info, deviceName: deviceName, key: key, deviceId: deviceId)
    }

    /// After enrolment / sign-up / recovery: the client is unlocked with the MP just typed. These
    /// setup flows send no boot marker (api.md), so a record sealed now would always be refused
    /// (`mp_required` / `restart`): any old record is deleted and quick unlock starts at the next
    /// master-password unlock (crypto §8.3 implementation feedback, interim).
    @available(iOSApplicationExtension, unavailable)
    public func adopt(_ c: VaultClient) async {
        registerGateKey(c)
        client = c
        store.clearRecovery()
        await persistState(force: true)
        loadedState = store.deviceState
        store.deleteQuickUnlock()
        phase = .unlocked
        await refreshStatus()
        await IdentityIndex.refresh(client: c, settings: settings)
    }

    // MARK: unlock

    /// Whether a quick-unlock record exists and still passes the boot / expiry checks.
    public var canQuickUnlock: Bool {
        guard settings.quickUnlockEnabled, let rec = store.quickUnlockRecord, let boot = try? BootId.current() else {
            return false
        }
        let c = checkLocalUnlock(stored: rec, bootId: boot, nowMs: nowMs())
        if !c.usable {
            store.deleteQuickUnlock()
            return false
        }
        return true
    }

    /// Throws `locked` when a lock happened since `gen` (an unlock that finished after the user,
    /// or the D22 timer, locked must not open the UI; the library already dropped its keys).
    func ensureNotLocked(since gen: Int) throws {
        guard gen == lockGeneration else {
            throw PvaultError.Locked(code: "locked", detail: "locked while unlocking")
        }
    }

    /// The master-password unlock. **Never from the extension** (Argon2id, PLAN §4): unavailable
    /// to app extensions at compile time.
    @available(iOSApplicationExtension, unavailable)
    public func unlockWithPassword(_ mp: String) async throws {
        guard let client else { throw PvaultError.Locked(code: "not_signed_in", detail: "no device") }
        let gen = lockGeneration
        try await unlockContext.evaluate(reason: "Unlock Password Vault", backing: keys.backing)
        let boot = try BootId.current()
        // The library hands the new record (or "delete") to the sink once the login was accepted,
        // also when the sync after it then fails (P78E-3).
        do {
            _ = try await client.unlockWithPassword(masterPassword: mp, bootId: boot, wrapper: quickUnlockWrapper(),
                                                    sink: quickUnlockSink())
        } catch {
            // P78F-1, `VaultClient.unlockWithPassword`'s contract: after a failure the client is
            // locked, except a `rollback` while a restore is pending (it stays signed in so the
            // restore can be acknowledged, as after `sync()`). A login the server accepted before
            // the sync failed (e.g. Tailscale dropped) otherwise leaves KEK / AuthKey / the vault in
            // the library while the UI shows locked. Before a login, `lock` changes nothing.
            await persistState(force: false)
            if Self.failedUnlockMayStaySignedIn(error), gen == lockGeneration,
               (try? await client.meta())?.restorePending ?? false
            {
                alarm = Self.message(error)
                restorePending = true
                phase = .unlocked
                await refreshStatus()
                return
            }
            await client.lock()
            throw error
        }
        try ensureNotLocked(since: gen)
        await persistState(force: true)
        phase = .unlocked
        await refreshStatus()
        await IdentityIndex.refresh(client: client, settings: settings)
    }

    /// After a Face ID unlock: the master password again, for the operations that need the
    /// `AuthKey` (`mp_entry_required`), without locking (`VaultClient.enterMasterPassword`). A
    /// wrong password leaves the unlock as it was. A master-password entry: the library seals the
    /// new quick-unlock record in the call (crypto §8.3) and it replaces the old one.
    @available(iOSApplicationExtension, unavailable)
    public func enterMasterPassword(_ mp: String) async throws {
        guard let client, phase == .unlocked else { throw PvaultError.Locked(code: "locked", detail: "unlock first") }
        let gen = lockGeneration
        let boot = try BootId.current()
        _ = try await client.enterMasterPassword(masterPassword: mp, bootId: boot, wrapper: quickUnlockWrapper(),
                                                 sink: quickUnlockSink())
        try ensureNotLocked(since: gen)
        await persistState(force: true)
        await refreshStatus()
    }

    /// Changes the master password (the `MpChange` step-up is done). A master-password entry: the
    /// new quick-unlock record, under the new `KEK`, is sealed in the call (crypto §8.3).
    @available(iOSApplicationExtension, unavailable)
    @discardableResult
    public func changeMasterPassword(_ newMp: String) async throws -> MpChangeOutcome {
        guard let client, phase == .unlocked else { throw PvaultError.Locked(code: "locked", detail: "unlock first") }
        let boot = try BootId.current()
        let out = try await client.changeMasterPassword(newMasterPassword: newMp, bootId: boot, wrapper: quickUnlockWrapper(),
                                                        sink: quickUnlockSink())
        await persistState(force: true)
        return out
    }

    /// Whether a failed quick unlock means the stored record can never work (delete it): its own
    /// checks (`QuickUnlock` errors), the server's `mp_required`, or its key invalidated. Not a
    /// cancelled prompt, a network error, a concurrent lock or an expired context (P78A-6).
    nonisolated static func recordIsDead(_ e: Error) -> Bool {
        switch e {
        case PvaultError.QuickUnlock: return true
        case let PvaultError.Server(code, _, _, _, _): return code == "mp_required"
        case let PvaultError.DeviceKey(code, _): return code == "key_invalidated"
        case PlatformKeyError.invalidated, KeyError.Invalidated: return true
        default: return false
        }
    }

    /// Face ID quick unlock (api.md §4.6, crypto §8.3). On a record that can never work, deletes
    /// it; the caller then asks for the master password.
    public func quickUnlock(reason: String = "Unlock Password Vault") async throws {
        guard let client else { throw PvaultError.Locked(code: "not_signed_in", detail: "no device") }
        guard let rec = store.quickUnlockRecord else {
            throw PvaultError.QuickUnlock(code: "no_quick_unlock", detail: "no record")
        }
        let gen = lockGeneration
        let boot = try BootId.current()
        let check = checkLocalUnlock(stored: rec, bootId: boot, nowMs: nowMs())
        guard check.usable else {
            store.deleteQuickUnlock()
            throw PvaultError.QuickUnlock(code: check.reason ?? "malformed", detail: "record unusable")
        }
        try await unlockContext.evaluate(reason: reason, backing: keys.backing)
        do {
            _ = try await client.quickUnlock(stored: rec, bootId: boot, wrapper: EnclaveLocalKeyWrapper(keys: keys, context: unlockContext))
        } catch {
            unlockContext.invalidate()
            // A record sealed for a newer state than this process loaded fails to open here
            // (`decrypt_failed`): the record is fine, this process is stale (P78A-3).
            let stale = store.deviceState != loadedState
            if Self.recordIsDead(error), !stale, store.quickUnlockRecord == rec {
                store.deleteQuickUnlock()
            }
            if stale { reload() }
            throw error
        }
        do {
            try ensureNotLocked(since: gen)
        } catch {
            await client.lock()
            throw error
        }
        await persistState(force: false)
        phase = .unlocked
        await refreshStatus()
    }

    /// The wrap for the new quick-unlock record of a master-password entry, or nil when quick
    /// unlock is off (the library then says "delete the old record"). The Secure Enclave wrap uses
    /// the public key only: no Face ID prompt.
    func quickUnlockWrapper() -> LocalKeyWrapper? {
        guard !isExtension, settings.quickUnlockEnabled else { return nil }
        return EnclaveLocalKeyWrapper(keys: keys, context: unlockContext)
    }

    /// Where every master-password entry puts its quick-unlock record (crypto §8.3): the library
    /// calls it as soon as the entry took effect, on success and on a failure after the login
    /// (P78E-3). App only (the extension makes no master-password entries).
    func quickUnlockSink() -> QuickUnlockSink {
        QuickUnlockStoreSink(store: store)
    }

    /// Applies the library's verdict on the stored record after a master-password entry (crypto
    /// §8.3: the old record is always replaced or deleted). Runs on a library thread (Keychain
    /// calls are thread-safe). A record that can't be saved deletes the old one.
    nonisolated static func applyQuickUnlock(_ seal: QuickUnlockSeal, to store: VaultStore) {
        switch quickUnlockAction(seal) {
        case let .store(rec):
            do {
                try store.saveQuickUnlock(rec)
            } catch {
                Log.keys.error("quick-unlock record not saved: \(Self.code(error), privacy: .public)")
                store.deleteQuickUnlock()
            }
        case let .delete(reason):
            if let reason { Log.keys.error("quick unlock not sealed: \(reason, privacy: .public)") }
            store.deleteQuickUnlock()
        }
    }

    /// What `applyQuickUnlock` does with the stored record (XCTest-able).
    public enum QuickUnlockAction: Equatable {
        case store(Data)
        case delete(String?)
    }

    public nonisolated static func quickUnlockAction(_ seal: QuickUnlockSeal) -> QuickUnlockAction {
        switch seal {
        case let .replace(record, _): return .store(record)
        case let .delete(reason): return .delete(reason)
        }
    }

    /// D22 lock. The UI locks first, synchronously (phase, revealed values via `lockGeneration`,
    /// the unlock context), then the library drops every key, then ends the server session (up to
    /// 5 s, P78A-5). Always calls the library, even while an unlock is still running: its lock
    /// wins over that unlock (P78A-7).
    public func lock() async {
        unlockContext.invalidate()
        lockGeneration += 1
        restorePending = false
        if phase == .unlocked { phase = client == nil ? .noAccount : .locked }
        if let client { await client.lock() }
    }

    /// Persists the device state when the library says it changed (or always with `force`).
    /// **The app only** (P78A-3): in the extension this does nothing.
    public func persistState(force: Bool) async {
        guard !isExtension, let client else { return }
        do {
            if force {
                try store.saveDeviceState(try await client.deviceState())
            } else if let upd = try await client.takeDeviceStateUpdate() {
                try store.saveDeviceState(upd)
            }
            loadedState = store.deviceState
        } catch {
            Log.app.error("device state not saved: \(Self.code(error), privacy: .public)")
        }
    }

    /// The restore was acknowledged (api.md §5.2a): the alarm and the restore screen go.
    public func restoreAcknowledged() {
        restorePending = false
        alarm = nil
    }

    /// When the master password is due again on this device: the quick-unlock record's
    /// `not_after` (crypto §8.3), nil without a usable record (no Face ID unlock offered).
    public var masterPasswordDue: Date? {
        guard let rec = store.quickUnlockRecord, let boot = try? BootId.current() else { return nil }
        let c = checkLocalUnlock(stored: rec, bootId: boot, nowMs: nowMs())
        guard c.usable, let ms = c.notAfterMs else { return nil }
        return Date(timeIntervalSince1970: Double(ms) / 1000)
    }

    /// Refreshes the status, and the account theme with it: this runs after every unlock, every
    /// sync and the account operations.
    public func refreshStatus() async {
        guard let client else { return }
        status = try? await client.status()
        await refreshTheme()
    }

    // MARK: theme (data-model §2.9)

    /// A theme chosen in Settings is being saved: a sync meanwhile doesn't put the old one back.
    private var themeSaving = false

    /// Reads the account theme from the synced vault and shows it; the app also caches it
    /// (non-secret) for the screens before the next unlock. Quiet when locked or unreadable.
    public func refreshTheme() async {
        guard let client, phase == .unlocked, !themeSaving else { return }
        let gen = lockGeneration
        guard let t = try? await client.theme() else { return }
        // Dropped when the session moved on during the read (lock, wipe, another client, a save).
        guard self.client === client, gen == lockGeneration, phase == .unlocked, !themeSaving else { return }
        PVThemeState.shared.apply(t)
        if !isExtension { settings.cacheTheme(t) }
    }

    /// Settings → Theme: re-themes at once, then saves it on the account (`setTheme`, an ordinary
    /// commit, online only) and persists the device state as after any commit. On a failure the
    /// previous theme comes back and the error is rethrown (Settings says "Couldn't save the theme").
    @available(iOSApplicationExtension, unavailable)
    public func chooseTheme(_ t: ThemeId) async throws {
        let before = PVThemeState.shared.id
        guard t != before else { return }
        guard let client, phase == .unlocked else { throw PvaultError.Locked(code: "locked", detail: "unlock first") }
        themeSaving = true
        defer { themeSaving = false }
        PVThemeState.shared.apply(t)
        do {
            _ = try await client.setTheme(theme: t)
        } catch {
            PVThemeState.shared.apply(before)
            await persistState(force: false)
            throw error
        }
        await persistState(force: false)
        // data-model §2.9: first written wins. If another device's edit won the merge, the vault
        // now says its theme: show and cache that, not the choice.
        let actual = (try? await client.theme()) ?? t
        guard self.client === client, phase == .unlocked else { return }
        PVThemeState.shared.apply(actual)
        settings.cacheTheme(actual)
    }

    /// A call no screen is waiting on (e.g. a list row's decoration) failed: a verification failure
    /// locks and raises the alarm, a lost session locks (ffi README "lock and alert"); anything else
    /// is the caller's to ignore. Only for the current, unlocked client.
    public func backgroundCallFailed(_ error: Error, client: VaultClient) async {
        guard self.client === client, phase == .unlocked else { return }
        switch error {
        case PvaultError.Verification:
            alarm = Self.message(error)
            await lock()
        case let PvaultError.Locked(code, _) where !Self.keepsUnlocked.contains(code):
            await lock()
        default:
            break
        }
    }

    /// `Locked` codes that leave the session as it is (a step for one entry, not a lost session).
    public nonisolated static let keepsUnlocked: Set<String> = ["mp_entry_required", "reauth_required", "no_challenge", "challenge_expired"]

    /// A manual or periodic sync. Verification failures lock and raise the alarm.
    public func sync() async throws {
        guard let client else { return }
        do {
            _ = try await client.sync()
            await persistState(force: false)
            await refreshStatus()
            await IdentityIndex.refresh(client: client, settings: settings)
        } catch {
            if case let .alarm(text) = Self.reaction(error) {
                alarm = text
                let restore = (try? await client.meta())?.restorePending ?? false
                // Only a refused rollback can be a restore (P78F-1); a fork stays an alarm.
                restorePending = restore && Self.failedUnlockMayStaySignedIn(error)
                if !restore { await lock() }
            }
            throw error
        }
    }

    /// Sign-out ("forget this device") or a revoked device: drop everything local.
    public func forget() async {
        if let client { try? await client.signOut() }
        wipeLocal()
        await IdentityIndex.clear()
    }

    /// Deletes this device's enrolment: the stored state, the quick-unlock record and all three
    /// Secure Enclave keys. The app only, and only on the user's own, confirmed "forget this
    /// device" (also after a definite loss of the device key, D106). It also deletes the verifier state (the
    /// rollback memory, crypto §5.3): the next enrolment is a fresh device (D105 (g)).
    public func wipeLocal() {
        guard !isExtension else { return }
        unlockContext.invalidate()
        store.wipe()
        keys.deleteAll()
        settings.cacheTheme(nil)
        PVThemeState.shared.apply(.graphite)
        client = nil
        status = nil
        loadedState = nil
        phase = .noAccount
        lockGeneration += 1
    }

    // MARK: errors

    public nonisolated static func code(_ e: Error) -> String {
        switch e {
        case let PvaultError.Network(code, _), let PvaultError.Locked(code, _), let PvaultError.WrongCredentials(code, _),
             let PvaultError.DeviceKey(code, _), let PvaultError.Ceremony(code, _), let PvaultError.QuickUnlock(code, _),
             let PvaultError.Verification(code, _), let PvaultError.Conflict(code, _), let PvaultError.InvalidInput(code, _),
             let PvaultError.Internal(code, _):
            return code
        case let PvaultError.Server(code, _, _, _, _): return code
        case let e as PlatformKeyError: return "\(e)"
        case let e as SecurityKeyError: return "\(e)"
        default: return "error"
        }
    }

    /// P78F-1 (`VaultClient.unlockWithPassword`): only a sync refused with `rollback` may leave a
    /// failed master-password unlock signed in, and only while the server has a restore pending.
    /// Any other failure (wrong master password, Tailscale dropped after the accepted login,
    /// `fork`, a device-key error, …) locks the client.
    public nonisolated static func failedUnlockMayStaySignedIn(_ e: Error) -> Bool {
        if case let PvaultError.Verification(code, _) = e { return code == "rollback" }
        return false
    }

    /// The UI's reaction to an error (ffi README table). Texts are English and carry no secrets.
    public nonisolated static func reaction(_ e: Error) -> Reaction {
        switch e {
        case let PvaultError.Network(code, _):
            if code == "tailscale_not_connected" {
                return .retry("Tailscale isn't connected. Turn on Tailscale, then try again.")
            }
            return .retry("Can't reach the vault. Is Tailscale on?")
        case let PvaultError.Server(code, _, reason, retry, _):
            switch code {
            case "mp_required": return .needMasterPassword("Enter your master password (\(reason ?? "required")).")
            case "device_revoked", "unknown_device": return .reenrol("The server says this device was signed out. To use it again, forget this device and set it up as a new one.")
            case "rate_limited": return .retry("Too many attempts. Try again in \(retry ?? 60) s.")
            default: return .retry("The server refused: \(code).")
            }
        case let PvaultError.Locked(code, _):
            switch code {
            case "mp_entry_required": return .needMasterPassword("This needs your master password.")
            case "reauth_required", "no_challenge", "challenge_expired":
                return .retry("This entry is sensitive: confirm with Face ID or your master password.")
            default: return .needMasterPassword("Unlock first.")
            }
        case let PvaultError.WrongCredentials(code, _):
            return .retry(code == "wrong_master_password" ? "Wrong master password." : "That doesn't match (\(code)).")
        case let PvaultError.DeviceKey(code, _):
            switch code {
            case "key_cancelled": return .retry("Cancelled.")
            case "key_not_authenticated": return .retry("Face ID is needed again. Try again.")
            case "key_invalidated", "device_key_mismatch": return .reenrol("This device's key changed (Face ID enrolment changed?). To use it again, forget this device and set it up as a new one.")
            default: return .retry("The device key failed (\(code)).")
            }
        case let PvaultError.QuickUnlock(code, _):
            return .needMasterPassword(code == "stale_boot_id" ? "The iPhone restarted: enter your master password." : "Enter your master password.")
        case let PvaultError.Verification(code, _):
            return .alarm("The vault failed verification (\(code)). It was locked; check Fork detection before using it.")
        case let PvaultError.Ceremony(code, _):
            return .retry(code == "registration_mismatch"
                ? "A different security key answered. Stopped: nothing was added."
                : "Security key step failed (\(code)).")
        case let PvaultError.Conflict(code, _):
            return .retry("The item changed elsewhere (\(code)). Reopen it.")
        case let PvaultError.InvalidInput(code, detail):
            return .retry(code == "weak_master_password" ? "That master password is too weak." : "Invalid: \(detail)")
        case PvaultError.Internal:
            return .retry("Something went wrong (internal).")
        case PlatformKeyError.cancelled, SecurityKeyError.cancelled:
            return .retry("Cancelled.")
        case PlatformKeyError.invalidated:
            return .reenrol("This device's key is gone. To use it again, forget this device and set it up as a new one.")
        case PlatformKeyError.notAuthenticated:
            return .retry("Face ID is needed again. Try again.")
        case PlatformKeyError.biometryUnavailable:
            return .retry("Face ID is locked or unavailable right now. Unlock the iPhone with its passcode, then try again.")
        case let SecurityKeyError.wrongRelyingParty(rp):
            return .retry("The ceremony names \(rp), not \(AppConfig.serverHost). Stopped.")
        case let SecurityKeyError.stopped(why):
            return .retry(why)
        default:
            return .retry("Failed: \(code(e)).")
        }
    }

    /// Whether a `.reenrol` reaction rests only on the server's answer (`device_revoked`,
    /// `unknown_device`). That answer is not authenticated: the app can't tell a real sign-out
    /// from a server that only claims one (audit run 2, D105 (g)).
    public nonisolated static func signedOutByServerClaim(_ e: Error) -> Bool {
        if case let PvaultError.Server(code, _, _, _, _) = e { return code == "device_revoked" || code == "unknown_device" }
        return false
    }

    /// The sentence every sign-out / forget confirmation carries (api.md §4.10, data-model §7;
    /// D105 (g)), in the words of the Linux CLI and desktop.
    public nonisolated static let rollbackMemoryNote =
        "This device's rollback memory (what it has already seen of your account) is reset too: its next enrolment starts as a new device."

    /// The text of the "forget this device" confirmation on the unlock screen: what is deleted,
    /// that the rollback memory is reset, for a server-claimed sign-out that the claim is
    /// unverified, and for a lost device key (`keyGone`) why the device must be set up again.
    public nonisolated static func forgetWarning(serverClaimed: Bool, keyGone: Bool = false) -> String {
        let deleted = (keyGone ? "This device's key is no longer usable, so it must be set up again. " : "")
            + "This deletes this device's vault key and local data."
        let fresh = "After you set it up again, it starts as a new device, and its protection against the server showing an older state of your vault is reset."
        guard serverClaimed else { return "\(deleted) \(fresh)" }
        return "\(deleted) The server reported that this device was signed out; the app cannot verify that. \(fresh) "
            + "If you did not sign this device out yourself, check your other devices first."
    }

    public nonisolated static func message(_ e: Error) -> String {
        switch reaction(e) {
        case let .retry(s), let .needMasterPassword(s), let .reenrol(s), let .alarm(s): return s
        }
    }
}

/// The app's `QuickUnlockSink` (crypto §8.3, review P78E-3): the library calls it on one of its
/// threads during a master-password entry; it writes the Keychain record or deletes it.
final class QuickUnlockStoreSink: QuickUnlockSink, @unchecked Sendable {
    let store: VaultStore
    init(store: VaultStore) { self.store = store }
    func applySeal(seal: QuickUnlockSeal) {
        VaultSession.applyQuickUnlock(seal, to: store)
    }
}
