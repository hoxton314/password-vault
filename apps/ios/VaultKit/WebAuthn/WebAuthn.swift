import AuthenticationServices
import Foundation

/// The server's WebAuthn options (`Ceremony.optionsJson`, the JSON form of
/// `PublicKeyCredentialCreationOptions` / `…RequestOptions`, optionally under `publicKey`).
public enum WebAuthnOptions {
    public struct Creation: Equatable {
        public var rpId: String
        public var challenge: Data
        public var userId: Data
        public var userName: String
        public var userDisplayName: String
        /// COSE algorithms the server accepts, in its order (ES256 = -7, EdDSA = -8).
        public var algorithms: [Int]
        public var excludeCredentials: [Data]
    }

    public struct Request: Equatable {
        public var rpId: String
        public var challenge: Data
        public var allowCredentials: [Data]
    }

    public enum ParseError: Error, Equatable {
        case notJSON
        case missing(String)
    }

    static func root(_ json: String) throws -> [String: Any] {
        guard let d = json.data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any]
        else { throw ParseError.notJSON }
        return (o["publicKey"] as? [String: Any]) ?? o
    }

    static func b64(_ o: [String: Any], _ key: String) throws -> Data {
        guard let s = o[key] as? String, let d = Base64URL.decode(s) else { throw ParseError.missing(key) }
        return d
    }

    static func ids(_ v: Any?) throws -> [Data] {
        guard let list = v as? [[String: Any]] else { return [] }
        return try list.map { try b64($0, "id") }
    }

    public static func creation(_ json: String) throws -> Creation {
        let o = try root(json)
        guard let rp = o["rp"] as? [String: Any], let rpId = rp["id"] as? String else { throw ParseError.missing("rp.id") }
        guard let user = o["user"] as? [String: Any] else { throw ParseError.missing("user") }
        let name = (user["name"] as? String) ?? "pvault"
        let algs = (o["pubKeyCredParams"] as? [[String: Any]])?.compactMap { $0["alg"] as? Int } ?? []
        return Creation(
            rpId: rpId,
            challenge: try b64(o, "challenge"),
            userId: try b64(user, "id"),
            userName: name,
            userDisplayName: (user["displayName"] as? String) ?? name,
            algorithms: algs,
            excludeCredentials: try ids(o["excludeCredentials"])
        )
    }

    public static func request(_ json: String) throws -> Request {
        let o = try root(json)
        guard let rpId = o["rpId"] as? String else { throw ParseError.missing("rpId") }
        return Request(rpId: rpId, challenge: try b64(o, "challenge"), allowCredentials: try ids(o["allowCredentials"]))
    }
}

/// The `PublicKeyCredential.toJSON()` forms the FFI expects (`credentialJson`), the same shape the
/// Linux CTAP client and the test authenticator write.
public enum CredentialJSON {
    public static func registration(credentialId: Data, clientDataJSON: Data, attestationObject: Data) -> String {
        let id = Base64URL.encode(credentialId)
        return encode([
            "id": id, "rawId": id, "type": "public-key",
            "response": [
                "attestationObject": Base64URL.encode(attestationObject),
                "clientDataJSON": Base64URL.encode(clientDataJSON),
                "transports": ["nfc", "usb"],
            ] as [String: Any],
            "authenticatorAttachment": "cross-platform",
            "clientExtensionResults": [String: Any](),
        ])
    }

    public static func assertion(credentialId: Data, clientDataJSON: Data, authenticatorData: Data, signature: Data, userHandle: Data?) -> String {
        let id = Base64URL.encode(credentialId)
        return encode([
            "id": id, "rawId": id, "type": "public-key",
            "response": [
                "authenticatorData": Base64URL.encode(authenticatorData),
                "clientDataJSON": Base64URL.encode(clientDataJSON),
                "signature": Base64URL.encode(signature),
                "userHandle": userHandle.map(Base64URL.encode) ?? NSNull(),
            ] as [String: Any],
            "authenticatorAttachment": "cross-platform",
            "clientExtensionResults": [String: Any](),
        ])
    }

    static func encode(_ o: [String: Any]) -> String {
        // Only fixed keys and base64url values: serialisation can't fail.
        let d = (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])) ?? Data("{}".utf8)
        return String(decoding: d, as: UTF8.self)
    }

    /// The credential id a registration JSON names (`rawId`), for the "who answered" display.
    public static func credentialId(_ json: String) -> Data? {
        guard let d = json.data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              let s = o["rawId"] as? String
        else { return nil }
        return Base64URL.decode(s)
    }
}

public enum SecurityKeyError: Error, Equatable {
    case cancelled
    case wrongRelyingParty(String)
    case failed(String)
    /// A stop whose text the user must read as is (no secrets in it): e.g. the fallback's "don't
    /// confirm a key in the app" for a registration that came back without the page's callback
    /// (review P78G-2).
    case stopped(String)
}

/// Runs a WebAuthn ceremony with a YubiKey through iOS's native security-key prompt
/// (`ASAuthorizationSecurityKeyPublicKeyCredentialProvider`, D29), with user verification required
/// (D52: the key's PIN), and returns the credential JSON for the FFI. Only works when the app's
/// `webcredentials:<server host>?mode=developer` association verified (api.md §4.5a);
/// otherwise iOS refuses the request and the B-1 fallback applies (README).
@MainActor
public final class SecurityKeyCeremony: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    /// The RP ID every ceremony must name (api.md §2).
    public static var rpId: String { AppConfig.serverHost }

    let anchor: ASPresentationAnchor
    private var continuation: CheckedContinuation<ASAuthorization, Error>?
    private var controller: ASAuthorizationController?

    public init(anchor: ASPresentationAnchor) {
        self.anchor = anchor
    }

    /// A registration (sign-up key, key add). Returns the credential JSON.
    public func register(optionsJSON: String) async throws -> String {
        let o = try WebAuthnOptions.creation(optionsJSON)
        guard o.rpId == Self.rpId else { throw SecurityKeyError.wrongRelyingParty(o.rpId) }
        let provider = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(relyingPartyIdentifier: o.rpId)
        let req = provider.createCredentialRegistrationRequest(
            challenge: o.challenge, displayName: o.userDisplayName, name: o.userName, userID: o.userId
        )
        let algs = o.algorithms.isEmpty ? [-7] : o.algorithms
        req.credentialParameters = algs.map {
            ASAuthorizationPublicKeyCredentialParameters(algorithm: ASCOSEAlgorithmIdentifier(rawValue: $0))
        }
        req.excludedCredentials = o.excludeCredentials.map {
            ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor(credentialID: $0, transports: ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport.allSupported)
        }
        req.userVerificationPreference = .required
        req.attestationPreference = .direct
        req.residentKeyPreference = .discouraged
        let auth = try await perform(req)
        guard let r = auth.credential as? ASAuthorizationSecurityKeyPublicKeyCredentialRegistration,
              let att = r.rawAttestationObject
        else { throw SecurityKeyError.failed("not a security-key registration") }
        return CredentialJSON.registration(credentialId: r.credentialID, clientDataJSON: r.rawClientDataJSON, attestationObject: att)
    }

    /// An assertion (enrolment, step-up). Returns the credential JSON.
    public func assert(optionsJSON: String) async throws -> String {
        let o = try WebAuthnOptions.request(optionsJSON)
        guard o.rpId == Self.rpId else { throw SecurityKeyError.wrongRelyingParty(o.rpId) }
        let provider = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(relyingPartyIdentifier: o.rpId)
        let req = provider.createCredentialAssertionRequest(challenge: o.challenge)
        req.allowedCredentials = o.allowCredentials.map {
            ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor(credentialID: $0, transports: ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport.allSupported)
        }
        req.userVerificationPreference = .required
        let auth = try await perform(req)
        guard let a = auth.credential as? ASAuthorizationSecurityKeyPublicKeyCredentialAssertion else {
            throw SecurityKeyError.failed("not a security-key assertion")
        }
        return CredentialJSON.assertion(
            credentialId: a.credentialID, clientDataJSON: a.rawClientDataJSON,
            authenticatorData: a.rawAuthenticatorData, signature: a.signature, userHandle: a.userID
        )
    }

    func perform(_ req: ASAuthorizationRequest) async throws -> ASAuthorization {
        try await withCheckedThrowingContinuation { cont in
            self.continuation = cont
            let c = ASAuthorizationController(authorizationRequests: [req])
            c.delegate = self
            c.presentationContextProvider = self
            self.controller = c
            c.performRequests()
        }
    }

    public func authorizationController(controller _: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        continuation?.resume(returning: authorization)
        continuation = nil
        controller = nil
    }

    public func authorizationController(controller _: ASAuthorizationController, didCompleteWithError error: Error) {
        let ns = error as NSError
        Log.webauthn.notice("security-key prompt ended: \(ns.domain, privacy: .public) \(ns.code, privacy: .public)")
        if ns.domain == ASAuthorizationError.errorDomain, ns.code == ASAuthorizationError.canceled.rawValue {
            continuation?.resume(throwing: SecurityKeyError.cancelled)
        } else {
            continuation?.resume(throwing: SecurityKeyError.failed("\(ns.domain) \(ns.code)"))
        }
        continuation = nil
        controller = nil
    }

    public func presentationAnchor(for _: ASAuthorizationController) -> ASPresentationAnchor { anchor }
}
