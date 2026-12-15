// Unit tests of the iOS platform layer that run in the simulator: keychain wrapper, the software
// key stand-in (DEBUG simulator) as DeviceKey / LocalKeyWrapper through the FFI, ceremony JSON
// conversion, lock timer, clipboard policy, matcher wiring, the identity-store gate, error
// reactions and the memory probe. Synthetic data only.
import AuthenticationServices
import CryptoKit
import LocalAuthentication
import XCTest
@testable import VaultKit

final class KeychainTests: XCTestCase {
    func testMemoryStoreRoundTrip() throws {
        let s = VaultStore(MemoryKeychain())
        XCTAssertNil(s.deviceState)
        try s.saveDeviceState(Data([1, 2, 3]))
        try s.saveQuickUnlock(Data([4]))
        try s.savePendingDeviceId(Data(repeating: 7, count: 16))
        XCTAssertEqual(s.deviceState, Data([1, 2, 3]))
        XCTAssertEqual(s.quickUnlockRecord, Data([4]))
        s.clearRecovery()
        XCTAssertNil(s.pendingDeviceId)
        XCTAssertEqual(s.deviceState, Data([1, 2, 3]))
        s.wipe()
        XCTAssertNil(s.deviceState)
        XCTAssertNil(s.quickUnlockRecord)
    }

    /// The real keychain in the simulator (no access group: unsigned build).
    func testSystemKeychainRoundTrip() throws {
        let kc = SystemKeychain(service: "pvault-test-\(UUID().uuidString)", accessGroup: nil)
        defer { try? kc.delete("k") }
        do {
            try kc.set("k", Data([1]))
        } catch KeychainError.status(errSecMissingEntitlement) {
            throw XCTSkip("simulator keychain needs an entitlement in this build")
        }
        XCTAssertEqual(try kc.get("k"), Data([1]))
        try kc.set("k", Data([2, 3]))
        XCTAssertEqual(try kc.get("k"), Data([2, 3]), "set overwrites")
        try kc.delete("k")
        XCTAssertNil(try kc.get("k"))
        XCTAssertNoThrow(try kc.delete("k"), "deleting a missing item is fine")
    }

    func testTeamPrefixDetection() {
        XCTAssertTrue(AppConfig.hasTeamPrefix("ABCDE12345.org.example.pvault.shared"))
        XCTAssertFalse(AppConfig.hasTeamPrefix("org.example.pvault.shared"))
        XCTAssertFalse(AppConfig.hasTeamPrefix("abcde12345.org.example.pvault.shared"))
        XCTAssertNil(AppConfig.nonEmpty("$(AppIdentifierPrefix)x"))
    }
}

/// The software stand-in for the Secure Enclave (DEBUG simulator builds only), driven through the
/// FFI callbacks exactly like the enclave key.
final class SoftwareKeyTests: XCTestCase {
    var keys: PlatformKeys!
    let ctx = UnlockContext()

    override func setUpWithError() throws {
        guard KeyBacking.current == .softwareDebugSimulator else {
            throw XCTSkip("these tests use the DEBUG simulator software key")
        }
        keys = PlatformKeys(backing: .softwareDebugSimulator, accessGroup: nil, namespace: "pvault.test.\(UUID().uuidString)")
    }

    override func tearDown() {
        keys?.deleteAll()
    }

    func testBackingIsSoftwareOnlyInDebugSimulator() {
        XCTAssertTrue(AppConfig.isDebugSimulator)
        // Apple-silicon simulators report an enclave, but can't make biometric enclave keys; the
        // stand-in is chosen by build type, never by `SecureEnclave.isAvailable` here.
        XCTAssertEqual(KeyBacking.current, .softwareDebugSimulator)
    }

    func testDeviceKeySignsAndTheFFIAcceptsIt() throws {
        let key = try EnclaveDeviceKey.makeNew(keys: keys, context: ctx)
        let pub = key.publicKey()
        XCTAssertEqual(pub.count, 65)
        XCTAssertEqual(pub.first, 0x04)
        let msg = Data("pvault test message".utf8)
        let sig = try key.sign(message: msg)
        // DER signature over SHA-256(msg), as the FFI expects (it converts to low-S P1363).
        let pk = try P256.Signing.PublicKey(x963Representation: pub)
        XCTAssertTrue(pk.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: sig), for: msg))
        // The FFI accepts the key: fingerprint and a setup session built on it.
        let fp = try keyFingerprint(publicKey: pub)
        let s = try SetupSession(endpoint: Endpoint.production(routeCheck: FixedRoute(false)), info: ClientInfo(platform: .ios, appVersion: "0.7.0"),
                                 deviceName: "test", key: key, deviceId: nil)
        XCTAssertEqual(s.fingerprint(), fp)
        XCTAssertEqual(s.deviceId().count, 16)
        // Loading it again gives the same public key; deleting it invalidates it.
        XCTAssertEqual(try EnclaveDeviceKey(keys: keys, context: ctx).publicKey(), pub)
        keys.delete(.device)
        XCTAssertThrowsError(try key.sign(message: msg)) { e in
            XCTAssertEqual(e as? KeyError, .Invalidated)
        }
    }

    func testLocalKeyWrapperRoundTrip() throws {
        let w = EnclaveLocalKeyWrapper(keys: keys, context: ctx)
        let k = Data((0 ..< 32).map { UInt8($0) })
        let wrapped = try w.wrap(key: k, aad: Data("aad".utf8))
        XCTAssertNotEqual(wrapped, k)
        XCTAssertGreaterThan(wrapped.count, 32 + 65, "ECIES: ephemeral key + ciphertext + tag")
        XCTAssertEqual(try w.unwrap(wrapped: wrapped, aad: Data()), k)
        // A new unlock key can't open an old wrap.
        try keys.create(.localUnlock)
        XCTAssertThrowsError(try w.unwrap(wrapped: wrapped, aad: Data()))
        keys.delete(.localUnlock)
        XCTAssertThrowsError(try w.unwrap(wrapped: wrapped, aad: Data())) { e in
            XCTAssertEqual(e as? KeyError, .Invalidated)
        }
    }

    func testSensitiveGateSignsAfterThePrompt() async throws {
        var prompts = 0
        let g = SensitiveGate(keys: keys) { _, _ in prompts += 1 }
        let pub = try g.publicKey()
        XCTAssertEqual(pub.count, 65)
        XCTAssertTrue(keys.exists(.sensitiveGate))
        let challenge = Data("challenge".utf8)
        let sig = try await g.sign(challenge: challenge, reason: "test")
        _ = try await g.sign(challenge: challenge, reason: "test")
        XCTAssertEqual(prompts, 2, "a fresh prompt for every proof (no reuse)")
        let key = try P256.Signing.PublicKey(x963Representation: pub)
        XCTAssertTrue(key.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: sig), for: challenge))
    }

    func testSensitiveGateStopsWhenThePromptFails() async throws {
        let g = SensitiveGate(keys: keys) { _, _ in throw PlatformKeyError.cancelled }
        try g.ensureKey()
        do {
            _ = try await g.sign(challenge: Data([1]), reason: "test")
            XCTFail("gate signed without the prompt")
        } catch {
            XCTAssertEqual(error as? PlatformKeyError, .cancelled)
        }
    }

    /// P78A-10: `.userPresence` (passcode-capable) only without biometrics; a lockout refuses.
    func testPasscodeCapableKeysOnlyWithoutBiometrics() throws {
        XCTAssertEqual(try PlatformKeys.flagWithoutBiometrics(errorCode: LAError.biometryNotEnrolled.rawValue, biometryType: .faceID), .userPresence)
        XCTAssertEqual(try PlatformKeys.flagWithoutBiometrics(errorCode: LAError.biometryNotAvailable.rawValue, biometryType: .none), .userPresence)
        XCTAssertThrowsError(try PlatformKeys.flagWithoutBiometrics(errorCode: LAError.biometryLockout.rawValue, biometryType: .faceID)) {
            XCTAssertEqual($0 as? PlatformKeyError, .biometryUnavailable)
        }
        XCTAssertThrowsError(try PlatformKeys.flagWithoutBiometrics(errorCode: LAError.biometryNotAvailable.rawValue, biometryType: .faceID))
        XCTAssertThrowsError(try PlatformKeys.flagWithoutBiometrics(errorCode: nil, biometryType: .faceID))
    }

    func testBootIdIsStable() throws {
        let a = try BootId.current()
        XCTAssertEqual(a.count, 16)
        XCTAssertEqual(a, try BootId.current())
        // A quick-unlock record from nowhere is refused before any key is touched.
        let c = checkLocalUnlock(stored: Data(repeating: 1, count: 10), bootId: a, nowMs: nowMs())
        XCTAssertFalse(c.usable)
        XCTAssertEqual(c.reason, "malformed")
    }
}


final class WebAuthnJSONTests: XCTestCase {
    let creation = """
    {"publicKey":{"rp":{"id":"vault.example.com","name":"Password Vault"},
     "user":{"id":"AAECAw","name":"owner","displayName":"Owner"},
     "challenge":"q83v","pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-8}],
     "excludeCredentials":[{"type":"public-key","id":"BAUG"}],
     "authenticatorSelection":{"userVerification":"required"}}}
    """

    func testParseCreationOptions() throws {
        let o = try WebAuthnOptions.creation(creation)
        XCTAssertEqual(o.rpId, "vault.example.com")
        XCTAssertEqual(o.challenge, Data([0xAB, 0xCD, 0xEF]))
        XCTAssertEqual(o.userId, Data([0, 1, 2, 3]))
        XCTAssertEqual(o.userName, "owner")
        XCTAssertEqual(o.userDisplayName, "Owner")
        XCTAssertEqual(o.algorithms, [-7, -8])
        XCTAssertEqual(o.excludeCredentials, [Data([4, 5, 6])])
    }

    func testParseRequestOptionsWithoutWrapper() throws {
        let o = try WebAuthnOptions.request(#"{"rpId":"vault.example.com","challenge":"AQID","allowCredentials":[{"type":"public-key","id":"CQ"}],"userVerification":"required"}"#)
        XCTAssertEqual(o.rpId, "vault.example.com")
        XCTAssertEqual(o.challenge, Data([1, 2, 3]))
        XCTAssertEqual(o.allowCredentials, [Data([9])])
    }

    func testParseErrors() {
        XCTAssertThrowsError(try WebAuthnOptions.creation("nope")) { XCTAssertEqual($0 as? WebAuthnOptions.ParseError, .notJSON) }
        XCTAssertThrowsError(try WebAuthnOptions.request(#"{"challenge":"AQID"}"#)) {
            XCTAssertEqual($0 as? WebAuthnOptions.ParseError, .missing("rpId"))
        }
        // Standard base64 (with + / =) is not base64url.
        XCTAssertThrowsError(try WebAuthnOptions.request(#"{"rpId":"x","challenge":"a+b/"}"#))
    }

    func testBase64URL() {
        let d = Data([0xFB, 0xFF, 0xBF, 0x00])
        XCTAssertEqual(Base64URL.encode(d), "-_-_AA")
        XCTAssertEqual(Base64URL.decode("-_-_AA"), d)
        XCTAssertNil(Base64URL.decode("-_-_AA=="))
        XCTAssertNil(Base64URL.decode("A"))
        XCTAssertEqual(Base64URL.decode(""), Data())
    }

    func json(_ s: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(s.utf8)) as? [String: Any])
    }

    func testRegistrationJSONShape() throws {
        let s = CredentialJSON.registration(credentialId: Data([1, 2, 3]), clientDataJSON: Data("{}".utf8), attestationObject: Data([0xA0]))
        let o = try json(s)
        XCTAssertEqual(o["id"] as? String, "AQID")
        XCTAssertEqual(o["rawId"] as? String, "AQID")
        XCTAssertEqual(o["type"] as? String, "public-key")
        let r = try XCTUnwrap(o["response"] as? [String: Any])
        XCTAssertEqual(r["attestationObject"] as? String, "oA")
        XCTAssertEqual(r["clientDataJSON"] as? String, "e30")
        XCTAssertNotNil(o["clientExtensionResults"] as? [String: Any])
        XCTAssertEqual(CredentialJSON.credentialId(s), Data([1, 2, 3]))
    }

    func testAssertionJSONShape() throws {
        let o = try json(CredentialJSON.assertion(credentialId: Data([9]), clientDataJSON: Data("{}".utf8),
                                                  authenticatorData: Data([1]), signature: Data([2]), userHandle: nil))
        let r = try XCTUnwrap(o["response"] as? [String: Any])
        XCTAssertEqual(r["authenticatorData"] as? String, "AQ")
        XCTAssertEqual(r["signature"] as? String, "Ag")
        XCTAssertTrue(r["userHandle"] is NSNull)
        let o2 = try json(CredentialJSON.assertion(credentialId: Data([9]), clientDataJSON: Data(), authenticatorData: Data(),
                                                   signature: Data(), userHandle: Data([7])))
        XCTAssertEqual((o2["response"] as? [String: Any])?["userHandle"] as? String, "Bw")
    }
}

final class PolicyTests: XCTestCase {
    func testLockPolicy() {
        let p = LockPolicy.default
        XCTAssertEqual(p.backgroundLockSeconds, 60, "D22: one minute in the background")
        let t0: TimeInterval = 1000
        XCTAssertFalse(p.shouldLock(backgroundedAt: nil, now: t0))
        XCTAssertFalse(p.shouldLock(backgroundedAt: t0, now: t0 + 59.9))
        XCTAssertTrue(p.shouldLock(backgroundedAt: t0, now: t0 + 60))
        // Audit run 1, N5: a clock that went backwards locks (fail safe), as on Android.
        XCTAssertTrue(p.shouldLock(backgroundedAt: t0, now: t0 - 3600))
    }

    func testLockTimerOnForeground() {
        var now: TimeInterval = 1000
        var locks = 0
        let t = LockTimer(policy: LockPolicy(backgroundLockSeconds: 60), clock: { now }) { locks += 1 }
        t.didEnterBackground()
        now += 30
        XCTAssertFalse(t.willEnterForeground())
        XCTAssertEqual(locks, 0)
        t.didEnterBackground()
        now += 61
        XCTAssertTrue(t.willEnterForeground())
        XCTAssertEqual(locks, 1)
        XCTAssertFalse(t.willEnterForeground(), "foreground without background doesn't lock")
        t.didEnterBackground()
        now -= 600
        XCTAssertTrue(t.willEnterForeground(), "a clock that went back locks")
    }

    /// Audit run 1, N5: the background timer's clock is monotonic and counts sleep, not the
    /// settable wall clock.
    func testMonotonicClockIsNotTheWallClock() {
        let a = MonotonicClock.now()
        let b = MonotonicClock.now()
        XCTAssertGreaterThanOrEqual(b, a)
        // Seconds since boot, not since 1970.
        XCTAssertLessThan(a, Date().timeIntervalSince1970 / 2)
        XCTAssertGreaterThan(a, 0)
    }

    func testLockTimerFiresInBackground() {
        let exp = expectation(description: "locked")
        let t = LockTimer(policy: LockPolicy(backgroundLockSeconds: 0.2)) { exp.fulfill() }
        t.didEnterBackground()
        wait(for: [exp], timeout: 2)
        t.cancel()
    }

    func testClipboardPolicy() {
        let now = Date(timeIntervalSince1970: 5000)
        let o = ClipboardPolicy.default.options(now: now)
        XCTAssertEqual(o[.expirationDate] as? Date, now.addingTimeInterval(30), "D22: 30 s")
        XCTAssertEqual(o[.localOnly] as? Bool, true, "no Universal Clipboard")
    }

    func testClipboardCopyUsesThePolicy() throws {
        let pb = try XCTUnwrap(UIPasteboard(name: UIPasteboard.Name("pvault-test-\(UUID().uuidString)"), create: true))
        defer { UIPasteboard.remove(withName: pb.name) }
        Clipboard.copySecret("synthetic-secret", pasteboard: pb)
        XCTAssertEqual(pb.string, "synthetic-secret")
    }

    func testSettingsDefaults() throws {
        let d = try XCTUnwrap(UserDefaults(suiteName: "pvault-test-\(UUID().uuidString)"))
        let s = VaultSettings(defaults: d)
        XCTAssertFalse(s.identityStoreEnabled, "D40: QuickType identities off until verified on device")
        XCTAssertTrue(s.quickUnlockEnabled)
        XCTAssertFalse(s.ceremonyFallback)
        XCTAssertEqual(s.lockPolicy, .default)
        s.lockPolicy = LockPolicy(backgroundLockSeconds: 300)
        XCTAssertEqual(s.lockPolicy.backgroundLockSeconds, 300)
    }
}

final class MatcherWiringTests: XCTestCase {
    func item(_ c: Character, _ url: String, mode: String = "") -> MatchItem {
        MatchItem(itemId: "A\(c)" + String(repeating: "A", count: 20), title: "t", lastUsed: nil,
                  rules: [UrlRule(value: url, mode: mode, certSha256: [])])
    }

    func testServiceIdentifierContexts() throws {
        XCTAssertEqual(ServiceMatch.context(ASCredentialServiceIdentifier(identifier: "git.example.com", type: .domain)),
                       .iosService(isUrl: false, identifier: "git.example.com"))
        XCTAssertEqual(ServiceMatch.context(ASCredentialServiceIdentifier(identifier: "https://git.example.com/login", type: .URL)),
                       .iosService(isUrl: true, identifier: "https://git.example.com/login"))
    }

    func testExactHostThroughTheFFIMatcher() throws {
        let items = [item("B", "https://git.example.com/"), item("C", "https://example.com/")]
        func match(_ id: ASCredentialServiceIdentifier) throws -> [String] {
            try matchItems(items: items, context: ServiceMatch.context(id), noSiblingHosts: []).matches.map(\.itemId)
        }
        XCTAssertEqual(try match(.init(identifier: "git.example.com", type: .domain)), [items[0].itemId])
        XCTAssertEqual(try match(.init(identifier: "https://git.example.com/x", type: .URL)), [items[0].itemId])
        XCTAssertEqual(try match(.init(identifier: "drive.example.com", type: .domain)), [], "D7: no sibling fill")
        XCTAssertEqual(try match(.init(identifier: "login.example.com", type: .domain)), [], "D7: no parent-domain fill")
    }

    func ident(_ id: String, _ url: String, _ mode: String = "host", sensitive: Bool = false) -> CredentialIdentity {
        CredentialIdentity(itemId: id, title: "t", username: "u", rule: UrlRule(value: url, mode: mode, certSha256: []), sensitive: sensitive)
    }

    /// The core's §7.3 gate as the app uses it (P78A-2; the full case list is in the Rust tests).
    func testIdentityStoreGate() {
        let ids = [
            ident("a", "https://git.example.com/"),
            ident("b", "http://plain.example.com/"), // http: never
            ident("c", "https://dom.example.com/", "domain"), // domain: never
            ident("d", "https://p.example.com/x", "prefix"),
            ident("e", "^https://r", "regex"),
            ident("f", "https://shared.example.com/"), // two items on one host: never
            ident("g", "https://shared.example.com/"),
            ident("h", "https://sensitive.example.com/", sensitive: true), // D24: never
            ident("i", "https://port.example.com:8443/", "host+port"), // a .domain has no port: never
            ident("j", "https://default.example.com/", ""), // empty mode = host
        ]
        let kept = IdentityIndex.eligible(ids).map(\.itemId)
        XCTAssertEqual(kept, ["a", "j"])
        let store = IdentityIndex.passwordIdentities(IdentityIndex.eligible(ids))
        XCTAssertEqual(store.map(\.serviceIdentifier.identifier), ["git.example.com", "default.example.com"])
        XCTAssertTrue(store.allSatisfy { $0.serviceIdentifier.type == .domain })
        XCTAssertEqual(store.first?.recordIdentifier, "a")
    }

    func testMatchFlagReasonsAndHosts() {
        XCTAssertEqual(MatchFlags.reasons([]), [])
        XCTAssertEqual(MatchFlags.reasons(["non_unique_host"]).count, 1)
        XCTAssertEqual(MatchFlags.host(of: .init(identifier: "https://drive.example.com/x", type: .URL)), "drive.example.com")
        XCTAssertEqual(MatchFlags.host(of: .init(identifier: "drive.example.com", type: .domain)), "drive.example.com")
    }
}

final class ReactionTests: XCTestCase {
    /// Audit run 2, D105 (g): a server-claimed sign-out is told apart from a lost device key, and
    /// the "forget this device" confirmation says what is deleted and that rollback memory is reset.
    func testForgetWarning() {
        for code in ["device_revoked", "unknown_device"] {
            XCTAssertTrue(VaultSession.signedOutByServerClaim(PvaultError.Server(code: code, status: 401, reason: nil, retryAfterS: nil, detail: "")))
        }
        XCTAssertFalse(VaultSession.signedOutByServerClaim(PvaultError.Server(code: "mp_required", status: 401, reason: nil, retryAfterS: nil, detail: "")))
        XCTAssertFalse(VaultSession.signedOutByServerClaim(PvaultError.DeviceKey(code: "key_invalidated", detail: "")))
        XCTAssertFalse(VaultSession.signedOutByServerClaim(PlatformKeyError.invalidated))

        let claimed = VaultSession.forgetWarning(serverClaimed: true)
        let local = VaultSession.forgetWarning(serverClaimed: false)
        for t in [claimed, local] {
            XCTAssertTrue(t.contains("deletes this device's vault key and local data"))
            XCTAssertTrue(t.contains("starts as a new device"))
            XCTAssertTrue(t.contains("showing an older state of your vault is reset"))
        }
        XCTAssertTrue(claimed.contains("the app cannot verify that"))
        XCTAssertTrue(claimed.contains("check your other devices first"))
        XCTAssertFalse(local.contains("server reported"))
        // The normal sign-out's confirmation ends with this sentence (AccountView).
        XCTAssertTrue(VaultSession.rollbackMemoryNote.contains("rollback memory"))
        XCTAssertTrue(VaultSession.rollbackMemoryNote.contains("starts as a new device"))
    }

    func testReactions() {
        XCTAssertEqual(VaultSession.reaction(PvaultError.Network(code: "transport_connect", detail: "")),
                       .retry("Can't reach the vault. Is Tailscale on?"))
        if case .needMasterPassword = VaultSession.reaction(PvaultError.Server(code: "mp_required", status: 401, reason: "mp_age", retryAfterS: nil, detail: "")) {} else { XCTFail() }
        if case .needMasterPassword = VaultSession.reaction(PvaultError.QuickUnlock(code: "stale_boot_id", detail: "")) {} else { XCTFail() }
        if case .reenrol = VaultSession.reaction(PvaultError.DeviceKey(code: "key_invalidated", detail: "")) {} else { XCTFail() }
        if case .alarm = VaultSession.reaction(PvaultError.Verification(code: "rollback", detail: "")) {} else { XCTFail() }
        if case .retry = VaultSession.reaction(PvaultError.Locked(code: "reauth_required", detail: "")) {} else { XCTFail() }
        if case .retry = VaultSession.reaction(PvaultError.DeviceKey(code: "key_not_authenticated", detail: "")) {} else { XCTFail() }
        if case .reenrol = VaultSession.reaction(PvaultError.Server(code: "device_revoked", status: 401, reason: nil, retryAfterS: nil, detail: "")) {} else { XCTFail() }
        XCTAssertEqual(VaultSession.code(PvaultError.Ceremony(code: "registration_mismatch", detail: "")), "registration_mismatch")
        XCTAssertEqual(VaultSession.message(PvaultError.Ceremony(code: "registration_mismatch", detail: "")),
                       "A different security key answered. Stopped: nothing was added.")
    }
}

/// P78A-6, D106: only a definite loss of the device key offers the forget; only a dead record is deleted.
final class WipeRuleTests: XCTestCase {
    func testOnlyDefiniteErrorsWipe() {
        XCTAssertTrue(VaultSession.isDefinitelyGone(PlatformKeyError.invalidated))
        XCTAssertTrue(VaultSession.isDefinitelyGone(PvaultError.DeviceKey(code: "device_key_mismatch", detail: "")))
        XCTAssertFalse(VaultSession.isDefinitelyGone(KeychainError.status(-25308)))
        XCTAssertFalse(VaultSession.isDefinitelyGone(PvaultError.InvalidInput(code: "unsupported_version", detail: "")))
        XCTAssertFalse(VaultSession.isDefinitelyGone(PlatformKeyError.failed("os -34018")))
        XCTAssertFalse(VaultSession.isDefinitelyGone(PvaultError.Network(code: "transport_connect", detail: "")))
    }

    /// D106: a definite loss of the device key ends in `.keyGone` (the confirmed forget), never in
    /// a wipe; anything else is "try again".
    func testKeyLossLeadsToTheConfirmedForget() {
        XCTAssertEqual(VaultSession.phaseAfterLoadFailure(PlatformKeyError.invalidated), .keyGone)
        XCTAssertEqual(VaultSession.phaseAfterLoadFailure(PvaultError.DeviceKey(code: "key_invalidated", detail: "")), .keyGone)
        XCTAssertEqual(VaultSession.phaseAfterLoadFailure(PvaultError.DeviceKey(code: "device_key_mismatch", detail: "")), .keyGone)
        if case .loadFailed = VaultSession.phaseAfterLoadFailure(KeychainError.status(-25308)) {} else { XCTFail() }
        if case .loadFailed = VaultSession.phaseAfterLoadFailure(PlatformKeyError.failed("os -34018")) {} else { XCTFail() }

        let t = VaultSession.forgetWarning(serverClaimed: false, keyGone: true)
        XCTAssertTrue(t.hasPrefix("This device's key is no longer usable, so it must be set up again."))
        XCTAssertTrue(t.contains("deletes this device's vault key and local data"))
        XCTAssertTrue(t.contains("showing an older state of your vault is reset"))
        XCTAssertFalse(t.contains("server reported"))
    }

    func testOnlyDeadRecordsAreDeleted() {
        XCTAssertTrue(VaultSession.recordIsDead(PvaultError.QuickUnlock(code: "expired", detail: "")))
        XCTAssertTrue(VaultSession.recordIsDead(PvaultError.Server(code: "mp_required", status: 401, reason: "restart", retryAfterS: nil, detail: "")))
        XCTAssertTrue(VaultSession.recordIsDead(PvaultError.DeviceKey(code: "key_invalidated", detail: "")))
        XCTAssertFalse(VaultSession.recordIsDead(PvaultError.Locked(code: "locked", detail: "")))
        XCTAssertFalse(VaultSession.recordIsDead(PvaultError.DeviceKey(code: "key_cancelled", detail: "")))
        XCTAssertFalse(VaultSession.recordIsDead(PvaultError.DeviceKey(code: "key_not_authenticated", detail: "")))
        XCTAssertFalse(VaultSession.recordIsDead(PvaultError.Network(code: "transport_timeout", detail: "")))
    }
}

final class MemoryProbeTests: XCTestCase {
    func testSamplesAndPeak() async throws {
        let s = MemorySample.now()
        XCTAssertGreaterThan(s.footprint, 0)
        let r = await MemoryReport.measure {
            // 32 MiB touched, so the footprint really grows.
            var buf = [UInt8](repeating: 1, count: 32 << 20)
            for i in stride(from: 0, to: buf.count, by: 4096) { buf[i] = UInt8(i & 0xFF) }
            try? await Task.sleep(nanoseconds: 50_000_000)
            XCTAssertEqual(buf[4096], 0)
        }
        XCTAssertGreaterThanOrEqual(r.peakFootprint, r.before.footprint + (24 << 20))
        XCTAssertFalse(r.description.isEmpty)
    }
}
