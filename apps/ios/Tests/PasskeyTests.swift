// The passkey provider's platform side (VaultKit/Platform/Passkeys.swift): the UV → proof decision
// table, iOS requests → FFI requests, FFI-shaped results → iOS credentials, error mapping and the
// identity-store gate. The keys, signatures and the UV flag itself are the core's
// (`cargo test -p pvault-ffi --test passkeys` runs them end to end). Synthetic data only.
import AuthenticationServices
import CryptoKit
import XCTest
@testable import VaultKit

final class PasskeyUVTests: XCTestCase {
    func testPreferenceMapping() {
        XCTAssertEqual(PasskeyUV.verification(.required), .required)
        XCTAssertEqual(PasskeyUV.verification(.preferred), .preferred)
        XCTAssertEqual(PasskeyUV.verification(.discouraged), .discouraged)
        XCTAssertEqual(PasskeyUV.verification(.init(rawValue: "something-new")), .preferred, "unknown = WebAuthn's default")
    }

    /// The whole table: (RP asks, sensitive, proof available) → plan.
    func testProofDecisionTable() {
        let cases: [(PasskeyUserVerification, Bool, Bool, PasskeyProofPlan)] = [
            (.required, false, true, .prove),
            (.required, false, false, .unavailable),
            (.required, true, true, .prove),
            (.required, true, false, .unavailable),
            (.preferred, false, true, .prove),
            (.preferred, false, false, .withoutProof),
            (.preferred, true, true, .prove),
            (.preferred, true, false, .unavailable),
            (.discouraged, false, true, .withoutProof),
            (.discouraged, false, false, .withoutProof),
            (.discouraged, true, true, .prove),
            (.discouraged, true, false, .unavailable),
        ]
        for (uv, sensitive, available, want) in cases {
            XCTAssertEqual(PasskeyUV.plan(uv, sensitive: sensitive, proofAvailable: available), want,
                           "\(uv) sensitive=\(sensitive) available=\(available)")
        }
    }

    func testNoUIOnlyWhenNoProofIsDue() {
        XCTAssertTrue(PasskeyUV.allowsNoUI(.discouraged, sensitive: false, unlocked: true))
        XCTAssertFalse(PasskeyUV.allowsNoUI(.discouraged, sensitive: false, unlocked: false), "locked: the UI unlocks")
        XCTAssertFalse(PasskeyUV.allowsNoUI(.discouraged, sensitive: true, unlocked: true), "D24: always a prompt")
        XCTAssertFalse(PasskeyUV.allowsNoUI(.preferred, sensitive: false, unlocked: true), "preferred: Face ID in the UI")
        XCTAssertFalse(PasskeyUV.allowsNoUI(.required, sensitive: false, unlocked: true))
    }

    /// The gate key is the proof's precondition (DEBUG simulator: the software stand-in).
    func testProofAvailableNeedsTheGateKey() throws {
        guard KeyBacking.current == .softwareDebugSimulator else { throw XCTSkip("DEBUG simulator only") }
        let keys = PlatformKeys(backing: .softwareDebugSimulator, accessGroup: nil, namespace: "pvault.test.\(UUID().uuidString)")
        defer { keys.deleteAll() }
        XCTAssertFalse(PasskeyUV.proofAvailable(keys: keys))
        try SensitiveGate(keys: keys).ensureKey()
        XCTAssertTrue(PasskeyUV.proofAvailable(keys: keys))
    }
}

final class PasskeyRequestTests: XCTestCase {
    let cdHash = Data(repeating: 0xC1, count: 32)

    func identity(item: String = "item-a", cred: Data = Data([1, 2, 3]), rp: String = "example.com",
                  sensitive: Bool = false) -> PasskeyIdentity
    {
        PasskeyIdentity(vaultId: "vault-1", itemId: item, title: "Example", sensitive: sensitive, credentialId: cred,
                        rpId: rp, userHandle: Data([9, 9]), userName: "alice", displayName: "Alice", createdAtMs: 1_700_000_000_000)
    }

    func testAssertRequestUsesThePickedLogin() {
        let input = PasskeyAssertionInput(rpId: "example.com", clientDataHash: cdHash, userVerification: .required, allowList: [Data([7])])
        let r = input.request(for: identity())
        XCTAssertEqual(r.vaultId, "vault-1")
        XCTAssertEqual(r.itemId, "item-a")
        XCTAssertEqual(r.credentialId, Data([1, 2, 3]))
        XCTAssertEqual(r.allowCredentials, [Data([7])])
        XCTAssertEqual(r.clientDataHash, cdHash)
        XCTAssertEqual(r.userVerification, .required)
    }

    /// An identity request (QuickType / the system sheet) names its login and credential.
    func testPickedIdentityFromTheSystemRequest() throws {
        let id = ASPasskeyCredentialIdentity(relyingPartyIdentifier: "example.com", userName: "alice", credentialID: Data([1, 2, 3]),
                                             userHandle: Data([9, 9]), recordIdentifier: "item-a")
        let req = ASPasskeyCredentialRequest(credentialIdentity: id, clientDataHash: cdHash, userVerificationPreference: .discouraged,
                                             supportedAlgorithms: [.ES256])
        let picked = try XCTUnwrap(PasskeyPickedIdentity(req))
        XCTAssertEqual(picked.itemId, "item-a")
        XCTAssertEqual(picked.credentialId, Data([1, 2, 3]))
        XCTAssertEqual(picked.input.rpId, "example.com")
        XCTAssertEqual(picked.input.userVerification, .discouraged)
        XCTAssertEqual(picked.input.allowList, [Data([1, 2, 3])])
        // Matched against the current refs: same login + credential + RP only.
        XCTAssertEqual(picked.match(in: [identity(item: "item-b"), identity()])?.itemId, "item-a")
        XCTAssertNil(picked.match(in: [identity(item: "item-b")]), "another login holding the id never signs (P4C-5)")
        XCTAssertNil(picked.match(in: [identity(rp: "other.example")]))
        // An identity without our record id isn't ours.
        let foreign = ASPasskeyCredentialIdentity(relyingPartyIdentifier: "example.com", userName: "alice", credentialID: Data([1]),
                                                  userHandle: Data([9]), recordIdentifier: nil)
        XCTAssertNil(PasskeyPickedIdentity(ASPasskeyCredentialRequest(credentialIdentity: foreign, clientDataHash: cdHash,
                                                                      userVerificationPreference: .preferred, supportedAlgorithms: [.ES256])))
    }

    func testRegistrationInputFromTheSystemRequest() throws {
        let id = ASPasskeyCredentialIdentity(relyingPartyIdentifier: "example.com", userName: "alice", credentialID: Data(),
                                             userHandle: Data([4, 5]), recordIdentifier: nil)
        let req = ASPasskeyCredentialRequest(credentialIdentity: id, clientDataHash: cdHash, userVerificationPreference: .required,
                                             supportedAlgorithms: [ASCOSEAlgorithmIdentifier(rawValue: -8), .ES256])
        let input = try XCTUnwrap(PasskeyRegistrationInput(req))
        XCTAssertEqual(input.rpId, "example.com")
        XCTAssertEqual(input.userName, "alice")
        XCTAssertEqual(input.userHandle, Data([4, 5]))
        XCTAssertEqual(input.algorithms, [-8, -7])
        XCTAssertEqual(input.userVerification, .required)
        XCTAssertTrue(input.acceptsES256)
        XCTAssertTrue(input.excludeCredentials.isEmpty)
    }

    func testRegistrationRequestAndES256() {
        var input = PasskeyRegistrationInput(rpId: "example.com", userName: "alice", userHandle: Data([4]), clientDataHash: cdHash,
                                             userVerification: .preferred, algorithms: [], excludeCredentials: [Data([8])])
        XCTAssertTrue(input.acceptsES256, "empty = ES256 + RS256")
        input.algorithms = [-257]
        XCTAssertFalse(input.acceptsES256, "RS256 only: refused before any prompt")
        input.algorithms = [-7]

        let r = input.request(target: .newLogin(vaultId: nil, binding: "b"), title: "  My site  ")
        XCTAssertEqual(r.title, "My site")
        XCTAssertNil(r.displayName, "page-controlled text isn't passed (P4C C2)")
        XCTAssertEqual(r.excludeCredentials, [Data([8])])
        XCTAssertEqual(r.target, .newLogin(vaultId: nil, binding: "b"))
        XCTAssertNil(input.request(target: .newLogin(vaultId: nil, binding: nil), title: "   ").title, "blank = the RP id")
        XCTAssertNil(input.request(target: .item(vaultId: "v", itemId: "i"), title: nil).title)
    }

    func testTargetChoiceOnlyOffersWritableVaults() {
        let vaults = [VaultInfo(vaultId: "a", name: "Personal", role: "owner", itemCount: 3),
                      VaultInfo(vaultId: "b", name: "Shared", role: "read", itemCount: 1),
                      VaultInfo(vaultId: "c", name: "Team", role: "write", itemCount: 0)]
        let c = PasskeyTargetChoice(existing: nil, vaults: vaults)
        XCTAssertEqual(c.vaults.map(\.vaultId), ["a", "c"])
        XCTAssertTrue(c.needsVaultChoice)
        XCTAssertFalse(PasskeyTargetChoice(existing: identity(), vaults: [vaults[0], vaults[1]]).needsVaultChoice)
    }
}

final class PasskeyResponseTests: XCTestCase {
    /// An FFI-shaped assertion (DER signature over authenticatorData ‖ clientDataHash) goes to iOS
    /// unchanged, and verifies as WebAuthn ES256 expects.
    func testAssertionCredential() throws {
        let key = P256.Signing.PrivateKey()
        let authData = Data(SHA256.hash(data: Data("example.com".utf8))) + Data([0x1D, 0, 0, 0, 0]) // UP UV BE BS, count 0
        let hash = Data(SHA256.hash(data: Data(#"{"type":"webauthn.get"}"#.utf8)))
        let der = try key.signature(for: authData + hash).derRepresentation
        let a = PasskeyAssertion(vaultId: "v", itemId: "i", credentialId: Data([1, 2, 3]), userHandle: Data([9]),
                                 authenticatorData: authData, signature: der, userVerified: true)
        let cred = PasskeyResponses.assertion(a, rpId: "example.com", clientDataHash: hash)
        XCTAssertEqual(cred.relyingParty, "example.com")
        XCTAssertEqual(cred.credentialID, Data([1, 2, 3]))
        XCTAssertEqual(cred.userHandle, Data([9]))
        XCTAssertEqual(cred.clientDataHash, hash)
        XCTAssertEqual(cred.authenticatorData, authData)
        XCTAssertEqual(cred.signature, der, "DER, not converted")
        let sig = try P256.Signing.ECDSASignature(derRepresentation: cred.signature)
        XCTAssertTrue(key.publicKey.isValidSignature(sig, for: cred.authenticatorData + cred.clientDataHash))
        // The same data through the FFI's L3 JSON builder (Android's path) carries the same parts.
        let json = passkeyAssertionResponseJson(clientDataJson: "", assertion: a)
        XCTAssertTrue(json.contains(Base64URL.encode(der)))
    }

    func testRegistrationCredential() {
        let c = PasskeyCreated(vaultId: "v", itemId: "i", credentialId: Data(repeating: 4, count: 32),
                               attestationObject: Data([0xA3, 0x63]), authenticatorData: Data([1]),
                               publicKeySpki: Data([0x30]), publicKeyAlgorithm: -7, userVerified: false)
        let hash = Data(repeating: 2, count: 32)
        let cred = PasskeyResponses.registration(c, rpId: "example.com", clientDataHash: hash)
        XCTAssertEqual(cred.relyingParty, "example.com")
        XCTAssertEqual(cred.credentialID, Data(repeating: 4, count: 32))
        XCTAssertEqual(cred.attestationObject, Data([0xA3, 0x63]))
        XCTAssertEqual(cred.clientDataHash, hash)
    }
}

final class PasskeyErrorTests: XCTestCase {
    func inv(_ c: String) -> Error { PvaultError.InvalidInput(code: c, detail: "") }

    func testFailureMapping() {
        if #available(iOS 18.0, *) {
            XCTAssertEqual(PasskeyErrors.failure(inv("passkey_excluded")), .cancel(.matchedExcludedCredential))
        } else {
            XCTAssertEqual(PasskeyErrors.failure(inv("passkey_excluded")), .cancel(.failed))
        }
        XCTAssertEqual(PasskeyErrors.failure(inv("passkey_no_credential")), .cancel(.credentialIdentityNotFound))
        XCTAssertEqual(PasskeyErrors.failure(inv("not_found")), .cancel(.credentialIdentityNotFound))
        for c in ["passkey_unsupported_algorithm", "passkey_bad_options", "passkey_inconsistent", "passkey_bad_key",
                  "not_a_login", "not_writable", "no_writable_vault"]
        {
            XCTAssertEqual(PasskeyErrors.failure(inv(c)), .cancel(.failed), c)
        }
        if case .retry = PasskeyErrors.failure(inv("vault_choice_required")) {} else { XCTFail() }
        for c in ["uv_required", "reauth_required", "challenge_expired", "locked"] {
            if case .retry = PasskeyErrors.failure(PvaultError.Locked(code: c, detail: "")) {} else { XCTFail(c) }
        }
        if case .retry = PasskeyErrors.failure(PlatformKeyError.cancelled) {} else { XCTFail() }
        if case .retry = PasskeyErrors.failure(PvaultError.Network(code: "transport_connect", detail: "")) {} else { XCTFail() }
    }

    func testNoUIPathAsksForTheUI() {
        XCTAssertEqual(PasskeyErrors.noUICode(PvaultError.Locked(code: "reauth_required", detail: "")), .userInteractionRequired)
        XCTAssertEqual(PasskeyErrors.noUICode(PvaultError.Network(code: "transport_timeout", detail: "")), .userInteractionRequired)
        XCTAssertEqual(PasskeyErrors.noUICode(inv("passkey_bad_key")), .userInteractionRequired)
        XCTAssertEqual(PasskeyErrors.noUICode(inv("passkey_no_credential")), .credentialIdentityNotFound)
    }
}

final class PasskeyIdentityStoreTests: XCTestCase {
    func ref(_ item: String, sensitive: Bool) -> PasskeyIdentity {
        PasskeyIdentity(vaultId: "v", itemId: item, title: "t", sensitive: sensitive, credentialId: Data(item.utf8), rpId: "example.com",
                        userHandle: Data([1]), userName: "u-\(item)", displayName: nil, createdAtMs: 0)
    }

    /// D45 metadata only, `recordIdentifier` = item id, never a D24 login (url-matching §7.3).
    func testPasskeyIdentities() {
        let ids = PasskeyIdentities.identities([ref("a", sensitive: false), ref("s", sensitive: true)])
        XCTAssertEqual(ids.count, 1)
        XCTAssertEqual(ids[0].relyingPartyIdentifier, "example.com")
        XCTAssertEqual(ids[0].userName, "u-a")
        XCTAssertEqual(ids[0].credentialID, Data("a".utf8))
        XCTAssertEqual(ids[0].userHandle, Data([1]))
        XCTAssertEqual(ids[0].recordIdentifier, "a")
    }

    func testStoreEntriesCombinePasswordsAndPasskeys() {
        let pw = [QuickTypeIdentity(itemId: "p", username: "u", domain: "git.example.com")]
        let entries = IdentityIndex.storeEntries(passwords: pw, passkeys: [ref("a", sensitive: false), ref("s", sensitive: true)])
        XCTAssertEqual(entries.count, 2)
        XCTAssertTrue(entries[0] is ASPasswordCredentialIdentity)
        XCTAssertTrue(entries[1] is ASPasskeyCredentialIdentity)
        XCTAssertEqual(entries.map(\.recordIdentifier), ["p", "a"])
    }

    /// D40 / D45: passkey identities ride on the same switch, default off; turning it off clears
    /// the store whatever iOS reports (`IdentityIndex.refresh` returns before touching the client).
    func testSettingGatesPasskeysToo() throws {
        let d = try XCTUnwrap(UserDefaults(suiteName: "pvault-test-\(UUID().uuidString)"))
        XCTAssertFalse(VaultSettings(defaults: d).identityStoreEnabled)
    }
}
