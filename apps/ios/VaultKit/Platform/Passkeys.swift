import AuthenticationServices
import Foundation
import LocalAuthentication

// The passkey provider's platform side (PLAN §4 "Passkeys (D5b)", data-model.md §2.4, iOS 17+).
// Every key, signature and check is the core's (`VaultClient.passkeyCreate` / `passkeyAssert`,
// crates/pvault-ffi README "Passkeys"); this file turns iOS requests into FFI requests, decides
// when to run the D24 proof (UV), and turns FFI results into iOS credentials and errors.

// MARK: - User verification (review C1, D24)

/// What to do about user verification before one passkey call.
public enum PasskeyProofPlan: Equatable {
    /// One Face ID proof (`SensitivePurpose.passkey`) right before the call: UV = 1, and the D24
    /// re-auth of a sensitive login. One Face ID = one proof = one call.
    case prove
    /// No proof: the call runs with UV = 0 (user presence only).
    case withoutProof
    /// A proof is needed (the RP requires UV, or the login is sensitive) but this process can't
    /// give one (no Face ID right now, no gate key). Stop and say why: the extension has no
    /// master-password fallback (no Argon2id there).
    case unavailable
}

/// UV policy. The FFI sets the UV flag only when the call consumed a fresh proof, so the app can't
/// claim UV the user didn't give; this decides when to ask for one.
public enum PasskeyUV {
    /// The RP's `userVerification` as the FFI takes it. Anything iOS hands over that isn't
    /// `required` / `discouraged` is `preferred` (WebAuthn's default).
    public static func verification(_ p: ASAuthorizationPublicKeyCredentialUserVerificationPreference) -> PasskeyUserVerification {
        switch p {
        case .required: return .required
        case .discouraged: return .discouraged
        default: return .preferred
        }
    }

    /// The decision table:
    ///
    /// | RP asks | login | proof available | plan |
    /// |---|---|---|---|
    /// | `required` | any | yes / no | prove / unavailable |
    /// | any | sensitive (D24) | yes / no | prove / unavailable |
    /// | `preferred` | normal | yes / no | prove / without proof (UV = 0) |
    /// | `discouraged` | normal | any | without proof (UV = 0) |
    public static func plan(_ uv: PasskeyUserVerification, sensitive: Bool, proofAvailable: Bool) -> PasskeyProofPlan {
        if uv == .required || sensitive { return proofAvailable ? .prove : .unavailable }
        if uv == .preferred, proofAvailable { return .prove }
        return .withoutProof
    }

    /// QuickType without UI (`provideCredentialWithoutUserInteraction`): only for an assertion that
    /// needs no proof and whose RP said `discouraged`, on a non-sensitive login, in a process that
    /// is still unlocked. Everything else goes through the UI (conservative: a `preferred` RP gets
    /// its Face ID in the UI rather than a silent UV = 0 answer).
    public static func allowsNoUI(_ uv: PasskeyUserVerification, sensitive: Bool, unlocked: Bool) -> Bool {
        unlocked && !sensitive && uv == .discouraged
    }

    /// Whether this process can give a proof now: the gate key exists and its prompt can run
    /// (Face ID / Touch ID; the passcode only on a device with no biometrics, as the key was
    /// made). A Face ID lockout is "no" (retry after a passcode unlock).
    public static func proofAvailable(keys: PlatformKeys, context: LAContext = LAContext()) -> Bool {
        guard keys.exists(.sensitiveGate) else { return false }
        if keys.backing == .softwareDebugSimulator { return true }
        return (try? PlatformKeys.userAuthFlag(context: context)) != nil
    }
}

// MARK: - Requests

/// An assertion request as the provider needs it, from either iOS entry point.
public struct PasskeyAssertionInput: Equatable {
    public var rpId: String
    public var clientDataHash: Data
    public var userVerification: PasskeyUserVerification
    /// `allowCredentials` (empty = any).
    public var allowList: [Data]

    public init(rpId: String, clientDataHash: Data, userVerification: PasskeyUserVerification, allowList: [Data]) {
        self.rpId = rpId
        self.clientDataHash = clientDataHash
        self.userVerification = userVerification
        self.allowList = allowList
    }

    /// The list sheet (`prepareCredentialList(for:requestParameters:)`).
    public init(_ p: ASPasskeyCredentialRequestParameters) {
        self.init(rpId: p.relyingPartyIdentifier, clientDataHash: p.clientDataHash,
                  userVerification: PasskeyUV.verification(p.userVerificationPreference), allowList: p.allowedCredentials)
    }

    /// The FFI request for the identity the user picked.
    public func request(for id: PasskeyIdentity) -> PasskeyAssertRequest {
        PasskeyAssertRequest(vaultId: id.vaultId, itemId: id.itemId, rpId: rpId, credentialId: id.credentialId,
                             allowCredentials: allowList, clientDataHash: clientDataHash, userVerification: userVerification)
    }
}

/// A QuickType / identity assertion (`ASPasskeyCredentialRequest` with a stored identity): which
/// login (`recordIdentifier` = item id) and credential iOS picked.
public struct PasskeyPickedIdentity: Equatable {
    public var itemId: String
    public var credentialId: Data
    public var input: PasskeyAssertionInput

    public init(itemId: String, credentialId: Data, input: PasskeyAssertionInput) {
        self.itemId = itemId
        self.credentialId = credentialId
        self.input = input
    }

    /// Nil when the request isn't a passkey assertion with one of our identities.
    public init?(_ r: ASCredentialRequest) {
        guard r.type == .passkeyAssertion, let pr = r as? ASPasskeyCredentialRequest,
              let id = pr.credentialIdentity as? ASPasskeyCredentialIdentity, let item = id.recordIdentifier
        else { return nil }
        // An identity assertion names its credential: the allow list is that one id.
        self.init(itemId: item, credentialId: id.credentialID,
                  input: PasskeyAssertionInput(rpId: id.relyingPartyIdentifier, clientDataHash: pr.clientDataHash,
                                               userVerification: PasskeyUV.verification(pr.userVerificationPreference),
                                               allowList: [id.credentialID]))
    }

    /// The current entry for this identity among `refs` (the login and credential iOS named);
    /// nil when it's gone (deleted, trashed, moved): `credentialIdentityNotFound`.
    public func match(in refs: [PasskeyIdentity]) -> PasskeyIdentity? {
        refs.first { $0.itemId == itemId && $0.credentialId == credentialId && $0.rpId == input.rpId }
    }
}

/// A registration request (`prepareInterface(forPasskeyRegistration:)`).
public struct PasskeyRegistrationInput: Equatable {
    public var rpId: String
    public var userName: String
    public var userHandle: Data
    public var clientDataHash: Data
    public var userVerification: PasskeyUserVerification
    /// `pubKeyCredParams` (COSE ids; empty = WebAuthn's default ES256 + RS256).
    public var algorithms: [Int64]
    /// `excludeCredentials` (iOS 18+ hands them over; empty before).
    public var excludeCredentials: [Data]

    public init(rpId: String, userName: String, userHandle: Data, clientDataHash: Data,
                userVerification: PasskeyUserVerification, algorithms: [Int64], excludeCredentials: [Data])
    {
        self.rpId = rpId
        self.userName = userName
        self.userHandle = userHandle
        self.clientDataHash = clientDataHash
        self.userVerification = userVerification
        self.algorithms = algorithms
        self.excludeCredentials = excludeCredentials
    }

    public init?(_ r: ASCredentialRequest) {
        guard let pr = r as? ASPasskeyCredentialRequest, let id = pr.credentialIdentity as? ASPasskeyCredentialIdentity else {
            return nil
        }
        var exclude: [Data] = []
        if #available(iOS 18.0, *) { exclude = (pr.excludedCredentials ?? []).map(\.credentialID) }
        self.init(rpId: id.relyingPartyIdentifier, userName: id.userName, userHandle: id.userHandle,
                  clientDataHash: pr.clientDataHash, userVerification: PasskeyUV.verification(pr.userVerificationPreference),
                  algorithms: pr.supportedAlgorithms.map { Int64($0.rawValue) }, excludeCredentials: exclude)
    }

    /// Our passkeys are ES256 only (the core makes P-256 keys): an RP that doesn't accept −7 is
    /// refused before any prompt. (The FFI checks it again: `passkey_unsupported_algorithm`.)
    public var acceptsES256: Bool { algorithms.isEmpty || algorithms.contains(-7) }

    /// The FFI request. `title` is only what the user typed (never `rp.name`, P4C C2).
    public func request(target: PasskeyTarget, title: String?) -> PasskeyCreateRequest {
        let t = title?.trimmingCharacters(in: .whitespacesAndNewlines)
        return PasskeyCreateRequest(rpId: rpId, userHandle: userHandle, userName: userName, displayName: nil,
                                    clientDataHash: clientDataHash, algorithms: algorithms,
                                    excludeCredentials: excludeCredentials, userVerification: userVerification,
                                    target: target, title: (t?.isEmpty ?? true) ? nil : t)
    }
}

// MARK: - Responses

/// FFI results → iOS credentials. The FFI's assertion signature is DER (ECDSA P-256 / SHA-256 over
/// `authenticatorData ‖ clientDataHash`), which is what WebAuthn's ES256 assertion signature is
/// (WebAuthn L3 §6.5.5: ASN.1 DER `Ecdsa-Sig-Value`) and what `ASPasskeyAssertionCredential`
/// passes to the RP: no conversion.
public enum PasskeyResponses {
    public static func assertion(_ a: PasskeyAssertion, rpId: String, clientDataHash: Data) -> ASPasskeyAssertionCredential {
        ASPasskeyAssertionCredential(userHandle: a.userHandle, relyingParty: rpId, signature: a.signature,
                                     clientDataHash: clientDataHash, authenticatorData: a.authenticatorData,
                                     credentialID: a.credentialId)
    }

    public static func registration(_ c: PasskeyCreated, rpId: String, clientDataHash: Data) -> ASPasskeyRegistrationCredential {
        ASPasskeyRegistrationCredential(relyingParty: rpId, clientDataHash: clientDataHash,
                                        credentialID: c.credentialId, attestationObject: c.attestationObject)
    }
}

// MARK: - Errors

/// How a failed passkey call ends the request.
public enum PasskeyFailure: Equatable {
    /// Cancel the request with this `ASExtensionError` code (the RP sees the matching
    /// `ASAuthorizationError` / DOMException).
    case cancel(ASExtensionError.Code)
    /// Show this message with "Try again" (the user may fix it: Face ID cancelled, network, …).
    case retry(String)
}

public enum PasskeyErrors {
    static func code(_ e: Error) -> String { VaultSession.code(e) }

    /// The FFI's stable codes → the request's end.
    ///
    /// - `passkey_excluded` (the vault already holds an excluded credential for this RP):
    ///   `matchedExcludedCredential` on iOS 18+ (the RP gets `ASAuthorizationError
    ///   .matchedExcludedCredential` / `InvalidStateError`), `failed` before.
    /// - `passkey_no_credential`, `not_found`: `credentialIdentityNotFound` (the identity iOS
    ///   offered is gone; the next sync replaces the store).
    /// - `passkey_unsupported_algorithm`, `passkey_bad_options`, `passkey_inconsistent`,
    ///   `passkey_bad_key`, `not_a_login`, `not_writable`, `no_writable_vault`: `failed`.
    /// - `uv_required`, `reauth_required`, `challenge_expired`, `no_challenge`: the proof didn't
    ///   reach the call (expired between the prompt and the call); retry.
    /// - Face ID cancelled: `userCanceled` in the no-UI path, retry in the UI.
    /// - Everything else (network, locked, server): retry with the session's message.
    public static func failure(_ e: Error) -> PasskeyFailure {
        switch e {
        case let PvaultError.InvalidInput(code, _):
            switch code {
            case "passkey_excluded":
                if #available(iOS 18.0, *) { return .cancel(.matchedExcludedCredential) }
                return .cancel(.failed)
            case "passkey_no_credential", "not_found":
                return .cancel(.credentialIdentityNotFound)
            case "vault_choice_required":
                return .retry("Choose the vault for the new login.")
            default:
                return .cancel(.failed)
            }
        case let PvaultError.Locked(code, _) where code == "uv_required":
            return .retry("This site requires Face ID. Try again and confirm with Face ID.")
        default:
            return .retry(VaultSession.message(e))
        }
    }

    /// The no-UI path: anything but a definite answer means "show the UI".
    public static func noUICode(_ e: Error) -> ASExtensionError.Code {
        if case let .cancel(c) = failure(e), c != .failed { return c }
        return .userInteractionRequired
    }
}

// MARK: - Identity store (D45, subject to D40)

/// Passkey identities for `ASCredentialIdentityStore` (D45: rp id, user name, credential id, user
/// handle; `recordIdentifier` = the login's item id). Registered only behind the same setting as
/// the password identities (D40, default off) and never for D24 logins (url-matching §7.3:
/// "never register D24 items").
public enum PasskeyIdentities {
    public static func eligible(_ refs: [PasskeyIdentity]) -> [PasskeyIdentity] {
        refs.filter { !$0.sensitive }
    }

    public static func identities(_ refs: [PasskeyIdentity]) -> [ASPasskeyCredentialIdentity] {
        eligible(refs).map {
            ASPasskeyCredentialIdentity(relyingPartyIdentifier: $0.rpId, userName: $0.userName,
                                        credentialID: $0.credentialId, userHandle: $0.userHandle,
                                        recordIdentifier: $0.itemId)
        }
    }
}

// MARK: - Registration targets

/// Where a new passkey may go, as the registration screen offers it: the login that already holds
/// this account's passkey (`passkeyAccount`, WebAuthn's "same account"), or a new login in a
/// writable vault.
public struct PasskeyTargetChoice: Equatable {
    /// The login already holding a passkey of (`rpId`, `userHandle`), if any (suggested first).
    public var existing: PasskeyIdentity?
    /// Writable vaults for a new login (`owner` / `write`), in the client's order.
    public var vaults: [VaultInfo]

    public init(existing: PasskeyIdentity?, vaults: [VaultInfo]) {
        self.existing = existing
        self.vaults = vaults.filter { $0.role == "owner" || $0.role == "write" }
    }

    /// A new login needs a vault choice only with more than one writable vault (the FFI picks the
    /// only one otherwise).
    public var needsVaultChoice: Bool { vaults.count > 1 }
}
