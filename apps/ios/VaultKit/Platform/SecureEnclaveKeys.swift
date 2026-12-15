import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Where the platform keys live.
public enum KeyBacking: Equatable {
    /// Secure Enclave P-256 (crypto §8.1, §8.3). Every device build.
    case secureEnclave
    /// **DEBUG SIMULATOR ONLY.** The simulator has no Secure Enclave, so a software P-256 `SecKey`
    /// in the simulator's keychain stands in, with no biometric access control. Never compiled
    /// into a device or release build (`AppConfig.isDebugSimulator`), never used when an enclave
    /// exists.
    case softwareDebugSimulator

    /// The backing for this build: the enclave when present; the software stand-in only in a DEBUG
    /// simulator build; otherwise nil (the app refuses to set up).
    public static var current: KeyBacking? {
        #if targetEnvironment(simulator)
            // On Apple silicon the simulator reports `SecureEnclave.isAvailable`, but enclave keys
            // with biometric access control can't be made there (errSecAuthFailed): the simulator
            // always uses the stand-in, and only in DEBUG.
            return AppConfig.isDebugSimulator ? .softwareDebugSimulator : nil
        #else
            return SecureEnclave.isAvailable ? .secureEnclave : nil
        #endif
    }
}

/// The three Secure Enclave keys of this device.
public enum KeyRole: String, CaseIterable {
    /// `DeviceSignKP` (crypto §8.1): signs every device op. `WhenUnlockedThisDeviceOnly`.
    case device = "device-sign"
    /// `DeviceUnlockKey` (crypto §8.3): ECIES-wraps the `LocalWrapKey`. `WhenPasscodeSetThisDeviceOnly`.
    case localUnlock = "local-unlock"
    /// The D24 re-auth key (crypto §10: "a per-use hardware key, separate from DeviceUnlockKey"):
    /// its signature over the FFI's single-use challenge, under a fresh `LAContext`, is the proof
    /// for one call on a sensitive item (`VaultClient.answerSensitiveChallenge`).
    case sensitiveGate = "sensitive-gate"

    var protection: CFString {
        switch self {
        case .localUnlock: return kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        case .device, .sensitiveGate: return kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
    }
}

/// Errors from the key layer, mapped onto the FFI's `KeyError` by the callbacks.
public enum PlatformKeyError: Error, Equatable {
    case cancelled
    /// The key is gone for good (deleted, or invalidated by a biometric enrolment change). The
    /// only error that may lead to wiping the enrolment (review P78A-6).
    case invalidated
    case unavailable
    /// The unlock's `LAContext` can't be used any more (expired / invalidated): authenticate
    /// again. Never a reason to delete anything.
    case notAuthenticated
    /// Biometrics are enrolled but temporarily unusable (lockout after failed attempts, not
    /// available right now): no key is created with passcode-capable access control because of
    /// it (review P78A-10). Retry after unlocking the iPhone with the passcode.
    case biometryUnavailable
    case failed(String)

    public var asKeyError: KeyError {
        switch self {
        case .cancelled: return .Cancelled
        case .invalidated: return .Invalidated
        case .notAuthenticated: return .NotAuthenticated
        case .unavailable: return .Failed(detail: "no secure enclave")
        case .biometryUnavailable: return .Failed(detail: "biometry unavailable")
        case let .failed(d): return .Failed(detail: d)
        }
    }

    /// Classifies a Security / LocalAuthentication error. Only codes reach the log, no data.
    static func from(_ err: Error?) -> PlatformKeyError {
        guard let ns = err as NSError? else { return .failed("unknown") }
        if ns.domain == LAErrorDomain {
            switch LAError.Code(rawValue: ns.code) {
            case .userCancel, .systemCancel, .appCancel, .userFallback: return .cancelled
            case .biometryLockout, .biometryNotAvailable: return .biometryUnavailable
            case .invalidContext, .notInteractive: return .notAuthenticated
            default: return .failed("la \(ns.code)")
            }
        }
        switch OSStatus(ns.code) {
        case errSecUserCanceled: return .cancelled
        case errSecItemNotFound: return .invalidated
        case errSecInteractionNotAllowed, errSecAuthFailed: return .notAuthenticated
        default: return .failed("os \(ns.code)")
        }
    }
}

/// Creates, loads and deletes the Secure Enclave keys (crypto §8.1/§8.3), in the shared keychain
/// access group so the AutoFill extension uses the same keys as the app.
public final class PlatformKeys: @unchecked Sendable {
    public let backing: KeyBacking
    let accessGroup: String?
    /// Distinguishes test keys from the app's own (tests use a random namespace).
    let namespace: String

    public init(backing: KeyBacking, accessGroup: String? = AppConfig.keychainGroup, namespace: String = AppConfig.appId + ".key") {
        self.backing = backing
        self.accessGroup = accessGroup
        self.namespace = namespace
    }

    func tag(_ role: KeyRole) -> Data { Data("\(namespace).\(role.rawValue)".utf8) }

    /// `.biometryCurrentSet` when biometrics are enrolled; `.userPresence` (which accepts the
    /// passcode) **only** on a device with no biometrics at all: no hardware, or none enrolled
    /// (crypto §8.1). A temporary state (Face ID locked out after failed attempts, not available
    /// right now) throws `biometryUnavailable` instead of silently creating a passcode-capable key
    /// for the key's whole life (review P78A-10). A change to the enrolled faces/fingers
    /// invalidates a `.biometryCurrentSet` key (the device enrols again).
    public static func userAuthFlag(context: LAContext = LAContext()) throws -> SecAccessControlCreateFlags {
        var err: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) {
            return .biometryCurrentSet
        }
        return try flagWithoutBiometrics(errorCode: err?.code, biometryType: context.biometryType)
    }

    /// The decision for a device where biometrics can't be evaluated now (testable without a
    /// device): `.userPresence` only when none are enrolled or there is no biometric hardware.
    static func flagWithoutBiometrics(errorCode: Int?, biometryType: LABiometryType) throws -> SecAccessControlCreateFlags {
        if errorCode == LAError.biometryNotEnrolled.rawValue { return .userPresence }
        if biometryType == .none, errorCode == LAError.biometryNotAvailable.rawValue { return .userPresence }
        if errorCode == LAError.passcodeNotSet.rawValue { throw PlatformKeyError.failed("passcode not set") }
        throw PlatformKeyError.biometryUnavailable
    }

    /// Makes a new key for `role`, replacing any old one.
    @discardableResult
    public func create(_ role: KeyRole) throws -> SecKey {
        delete(role)
        var error: Unmanaged<CFError>?
        var privateAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag(role),
        ]
        var attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecUseDataProtectionKeychain as String: true,
        ]
        switch backing {
        case .secureEnclave:
            let flag = try Self.userAuthFlag()
            guard let ac = SecAccessControlCreateWithFlags(
                nil, role.protection, [.privateKeyUsage, flag], &error
            ) else {
                throw PlatformKeyError.from(error?.takeRetainedValue())
            }
            privateAttrs[kSecAttrAccessControl as String] = ac
            attrs[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        case .softwareDebugSimulator:
            // DEBUG SIMULATOR ONLY (see KeyBacking): a plain software key, no access control.
            privateAttrs[kSecAttrAccessible as String] = role.protection
        }
        if let accessGroup { attrs[kSecAttrAccessGroup as String] = accessGroup }
        attrs[kSecPrivateKeyAttrs as String] = privateAttrs
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            throw PlatformKeyError.from(error?.takeRetainedValue())
        }
        return key
    }

    /// The private key for `role` bound to `context` (`kSecUseAuthenticationContext`), or nil if it
    /// doesn't exist (deleted, or invalidated by a biometric change).
    public func load(_ role: KeyRole, context: LAContext?) throws -> SecKey? {
        var q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag(role),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        if let context { q[kSecUseAuthenticationContext as String] = context }
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecItemNotFound { return nil }
        guard st == errSecSuccess, let out else { throw PlatformKeyError.failed("os \(st)") }
        return (out as! SecKey) // swiftlint:disable:this force_cast — CF type, checked by the query
    }

    public func exists(_ role: KeyRole) -> Bool { ((try? load(role, context: nil)) ?? nil) != nil }

    public func delete(_ role: KeyRole) {
        var q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag(role),
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        SecItemDelete(q as CFDictionary)
    }

    public func deleteAll() { KeyRole.allCases.forEach(delete) }

    /// 65 B SEC1 uncompressed public key (`SecKeyCopyExternalRepresentation`).
    public static func publicKeyBytes(_ key: SecKey) throws -> Data {
        guard let pub = SecKeyCopyPublicKey(key) else { throw PlatformKeyError.failed("no public key") }
        var error: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(pub, &error) as Data? else {
            throw PlatformKeyError.from(error?.takeRetainedValue())
        }
        return raw
    }
}

/// One `LAContext` per unlock (crypto §8.1): evaluated once (one Face ID prompt), passed to the
/// device key and the local-unlock key, reused by background refreshes until lock, then
/// invalidated. After evaluation it is set to `interactionNotAllowed`, so a key operation on a
/// library thread never shows a prompt of its own: it fails, and the app evaluates again.
public final class UnlockContext: @unchecked Sendable {
    private let lock = NSLock()
    private var ctx: LAContext?

    public init() {}

    /// The evaluated context of this unlock, if any.
    public var current: LAContext? {
        lock.withLock { ctx }
    }

    /// Prompts (Face ID / Touch ID, or the passcode when no biometrics are enrolled) and keeps the
    /// context for this unlock.
    @discardableResult
    public func evaluate(reason: String, backing: KeyBacking) async throws -> LAContext {
        let c = LAContext()
        c.localizedCancelTitle = "Cancel"
        switch backing {
        case .secureEnclave:
            try await Self.evaluate(c, reason: reason)
        case .softwareDebugSimulator:
            // DEBUG SIMULATOR ONLY: evaluate when the simulator can (Features > Face ID >
            // Enrolled), otherwise go on without a prompt (the software key has no access control).
            var e: NSError?
            if c.canEvaluatePolicy(.deviceOwnerAuthentication, error: &e) {
                try await Self.evaluate(c, reason: reason)
            } else {
                Log.keys.notice("DEBUG simulator: no biometrics or passcode, skipping the prompt")
            }
        }
        c.interactionNotAllowed = true
        lock.withLock {
            ctx?.invalidate()
            ctx = c
        }
        return c
    }

    static func evaluate(_ c: LAContext, reason: String) async throws {
        var e: NSError?
        let policy: LAPolicy = c.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &e)
            ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
        do {
            _ = try await c.evaluatePolicy(policy, localizedReason: reason)
        } catch {
            throw PlatformKeyError.from(error)
        }
    }

    /// On lock: the context can't be used again.
    public func invalidate() {
        lock.withLock {
            ctx?.invalidate()
            ctx = nil
        }
    }
}

/// `DeviceSignKP` behind the FFI's `DeviceKey` callback. `sign` runs synchronously on a library
/// thread with the unlock's evaluated `LAContext`; it never prompts.
public final class EnclaveDeviceKey: DeviceKey, @unchecked Sendable {
    let keys: PlatformKeys
    let context: UnlockContext
    let pub: Data

    /// The existing device key (an enrolled device).
    public init(keys: PlatformKeys, context: UnlockContext) throws {
        guard let k = try keys.load(.device, context: nil) else { throw PlatformKeyError.invalidated }
        self.keys = keys
        self.context = context
        pub = try PlatformKeys.publicKeyBytes(k)
    }

    /// A fresh device key (onboarding: enrolment, sign-up, recovery). Replaces any old one.
    public static func makeNew(keys: PlatformKeys, context: UnlockContext) throws -> EnclaveDeviceKey {
        try keys.create(.device)
        return try EnclaveDeviceKey(keys: keys, context: context)
    }

    public func publicKey() -> Data { pub }

    public func sign(message: Data) throws -> Data {
        let ctx = context.current
        if keys.backing == .secureEnclave, ctx == nil {
            // No unlock context: the flow wasn't preceded by an evaluation. Fail rather than prompt
            // from a library thread; the app evaluates again and retries.
            throw KeyError.NotAuthenticated
        }
        let key: SecKey?
        do {
            key = try keys.load(.device, context: ctx)
        } catch let e as PlatformKeyError {
            throw e.asKeyError
        }
        guard let key else { throw KeyError.Invalidated }
        var error: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error) as Data? else {
            throw PlatformKeyError.from(error?.takeRetainedValue()).asKeyError
        }
        return sig
    }
}

/// The crypto §8.3 platform wrap: Secure Enclave ECIES of the 32 B `LocalWrapKey`
/// (`.eciesEncryptionCofactorVariableIVX963SHA256AESGCM`). `aad` is unused on iOS (the core's own
/// AEAD binds it). Wrapping needs only the public key (no prompt); unwrapping needs the unlock's
/// evaluated context.
public final class EnclaveLocalKeyWrapper: LocalKeyWrapper, @unchecked Sendable {
    static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
    let keys: PlatformKeys
    let context: UnlockContext

    public init(keys: PlatformKeys, context: UnlockContext) {
        self.keys = keys
        self.context = context
    }

    public func wrap(key: Data, aad _: Data) throws -> Data {
        // A missing (or invalidated) unlock key is made here: wrapping happens right after an MP
        // unlock, the only time a new record is written.
        let priv: SecKey
        do {
            priv = try keys.load(.localUnlock, context: nil) ?? keys.create(.localUnlock)
        } catch let e as PlatformKeyError {
            throw e.asKeyError
        }
        guard let pub = SecKeyCopyPublicKey(priv), SecKeyIsAlgorithmSupported(pub, .encrypt, Self.algorithm) else {
            throw KeyError.Failed(detail: "ecies unsupported")
        }
        var error: Unmanaged<CFError>?
        guard let out = SecKeyCreateEncryptedData(pub, Self.algorithm, key as CFData, &error) as Data? else {
            throw PlatformKeyError.from(error?.takeRetainedValue()).asKeyError
        }
        return out
    }

    public func unwrap(wrapped: Data, aad _: Data) throws -> Data {
        let ctx = context.current
        if keys.backing == .secureEnclave, ctx == nil { throw KeyError.NotAuthenticated }
        let priv: SecKey?
        do {
            priv = try keys.load(.localUnlock, context: ctx)
        } catch let e as PlatformKeyError {
            throw e.asKeyError
        }
        guard let priv else { throw KeyError.Invalidated }
        var error: Unmanaged<CFError>?
        guard let out = SecKeyCreateDecryptedData(priv, Self.algorithm, wrapped as CFData, &error) as Data? else {
            throw PlatformKeyError.from(error?.takeRetainedValue()).asKeyError
        }
        return out
    }
}

/// The D24 gate (crypto §10, TM-R37), as the FFI implements it (review P78A-1): the library
/// refuses a sensitive item's secrets (`reauth_required`) until the app answers a **single-use
/// challenge** bound to (item, purpose). Here: a fresh `LAContext` per proof (no reuse of the
/// unlock's, `touchIDAuthenticationAllowableReuseDuration = 0`), and a signature over the
/// challenge with the separate `sensitive-gate` Secure Enclave key, whose public key the session
/// registered with the client (`setSensitiveGateKey`). **One Face ID = one use**: every reveal,
/// copy, fill, attachment open or "Sensitive" switch-off asks again. The master password is the
/// fallback (`answerSensitiveChallengeWithPassword`, `proveWithPassword`).
public final class SensitiveGate: @unchecked Sendable {
    let keys: PlatformKeys
    /// The prompt (tests replace it; the app uses LocalAuthentication).
    let prompt: (LAContext, String) async throws -> Void

    public init(keys: PlatformKeys, prompt: @escaping (LAContext, String) async throws -> Void = SensitiveGate.systemPrompt) {
        self.keys = keys
        self.prompt = prompt
    }

    /// Face ID / Touch ID (passcode only when the device has no biometrics). In a DEBUG simulator
    /// build with nothing to evaluate, goes on without a prompt (the software key has no access
    /// control).
    public static func systemPrompt(_ c: LAContext, _ reason: String) async throws {
        var e: NSError?
        if AppConfig.isDebugSimulator, !c.canEvaluatePolicy(.deviceOwnerAuthentication, error: &e) {
            Log.keys.notice("DEBUG simulator: sensitive gate without a prompt")
            return
        }
        try await UnlockContext.evaluate(c, reason: reason)
    }

    /// Made at enrolment (and again if a biometric change invalidated it). Creating it never
    /// prompts; during a Face ID lockout it fails (P78A-10).
    public func ensureKey() throws {
        if !keys.exists(.sensitiveGate) { try keys.create(.sensitiveGate) }
    }

    /// The gate key's public key (65 B SEC1), for `VaultClient.setSensitiveGateKey`. Creates the key
    /// if it is missing.
    public func publicKey() throws -> Data {
        try ensureKey()
        guard let key = try keys.load(.sensitiveGate, context: nil) else { throw PlatformKeyError.invalidated }
        return try PlatformKeys.publicKeyBytes(key)
    }

    /// Signs `challenge` after a fresh prompt (one prompt, one signature).
    public func sign(challenge: Data, reason: String) async throws -> Data {
        let c = LAContext()
        c.touchIDAuthenticationAllowableReuseDuration = 0
        try await prompt(c, reason)
        c.interactionNotAllowed = true
        defer { c.invalidate() }
        guard let key = try keys.load(.sensitiveGate, context: c) else {
            throw PlatformKeyError.invalidated
        }
        var error: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, challenge as CFData, &error) as Data? else {
            throw PlatformKeyError.from(error?.takeRetainedValue())
        }
        return sig
    }

    /// One D24 proof for `purpose` on `itemId` with Face ID: challenge → prompt → signature →
    /// answer. The next secret call of that purpose on that item then succeeds, once. A `.passkey`
    /// proof needs the request's `clientDataHash`: its challenge (`passkeyChallenge`) is bound to it,
    /// so the proof counts only for that ceremony.
    public func prove(client: VaultClient, itemId: String, purpose: SensitivePurpose, reason: String,
                      clientDataHash: Data? = nil) async throws
    {
        let challenge = try Self.challenge(client: client, itemId: itemId, purpose: purpose, clientDataHash: clientDataHash)
        let sig = try await sign(challenge: challenge, reason: reason)
        try client.answerSensitiveChallenge(itemId: itemId, purpose: purpose, signature: sig)
    }

    /// The master-password fallback for one proof (Argon2id in the library; the app only, never
    /// the extension).
    @available(iOSApplicationExtension, unavailable)
    public static func proveWithPassword(client: VaultClient, itemId: String, purpose: SensitivePurpose, masterPassword: String,
                                         clientDataHash: Data? = nil) async throws
    {
        _ = try challenge(client: client, itemId: itemId, purpose: purpose, clientDataHash: clientDataHash)
        try await client.answerSensitiveChallengeWithPassword(itemId: itemId, purpose: purpose, masterPassword: masterPassword)
    }
}

extension SensitiveGate {
    /// `passkeyChallenge` for a passkey proof (bound to the ceremony), `sensitiveChallenge` otherwise.
    static func challenge(client: VaultClient, itemId: String, purpose: SensitivePurpose, clientDataHash: Data?) throws -> Data {
        if let h = clientDataHash { return try client.passkeyChallenge(itemId: itemId, clientDataHash: h) }
        return try client.sensitiveChallenge(itemId: itemId, purpose: purpose)
    }
}

/// The boot id for crypto §8.3: sysctl `kern.bootsessionuuid` through the FFI's `iosBootId`.
public enum BootId {
    public static func current() throws -> Data {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 0 else {
            throw PlatformKeyError.failed("sysctl size")
        }
        var buf = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buf, &size, nil, 0) == 0 else {
            throw PlatformKeyError.failed("sysctl")
        }
        return try iosBootId(bootSessionUuid: String(cString: buf))
    }
}
