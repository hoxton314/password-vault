import AuthenticationServices
import SwiftUI
import VaultKit

/// Runs the YubiKey step of a ceremony (api.md §4.5): the native security-key prompt (D29), or,
/// when the user turned it on in Settings, the browser-sheet fallback.
///
/// The fallback (api.md §4.5 "iOS fallback", client-platforms B1, review P78A-9) opens the server's
/// `/ceremony` page (`web/ceremony/`) in an ephemeral `ASWebAuthenticationSession`. The page runs
/// WebAuthn in Safari and posts the answer itself; the app then `GET`s the ceremony and finishes
/// through the handoff calls. Off by default (`VaultSettings.ceremonyFallback`): the native prompt
/// stays primary (D29), the switch is for a phone where `?mode=developer` doesn't verify (B-1 spike).
/// Sign-up registrations always use the native prompt (the FFI has no handoff finish for them).
@MainActor
enum Ceremonies {
    enum Answer {
        /// The native prompt's credential JSON, to post through the FFI.
        case native(String)
        /// The page answered (fallback): the fresh `GET` of the ceremony, satisfied and of the
        /// ceremony's kind. For a registration (only after the page's own callback, review P78G-2)
        /// it names the key that answered; the user must confirm its fingerprint + model against the
        /// page before the app finishes (api.md §4.5 "Who answered a registration").
        case handoff(CeremonyStatusInfo)
    }

    /// `GET /v1/ceremonies/{id}` through the flow object that started the ceremony.
    typealias StatusCheck = () async throws -> CeremonyStatusInfo

#if PVAULT_PERSONAL
    // No Associated Domains. The browser sheet is mandatory, so hide its switch.
    nonisolated static let fallbackAvailable = false
    static var useFallback: Bool { true }
#else
    nonisolated static let fallbackAvailable = true
    static var useFallback: Bool { useFallback(settingOn: VaultSettings.shared.ceremonyFallback) }
    nonisolated static func useFallback(settingOn: Bool) -> Bool { fallbackAvailable && settingOn }
#endif

    /// The tests swap in a stub; the app shows the real sheet.
    static var presenter: () -> HandoffPresenter = { WebSessionRunner() }

    static func assertion(_ c: Ceremony, status: @escaping StatusCheck, deviceFingerprint: String? = nil) async throws -> Answer {
        if useFallback {
            return .handoff(try await HandoffFlow.run(c, presenter: presenter(), status: status, deviceFingerprint: deviceFingerprint))
        }
        return .native(try await SecurityKeyCeremony(anchor: keyWindow()).assert(optionsJSON: c.optionsJson))
    }

    static func registration(_ c: Ceremony, status: @escaping StatusCheck) async throws -> Answer {
        if useFallback {
            return .handoff(try await HandoffFlow.run(c, presenter: presenter(), status: status))
        }
        return .native(try await nativeRegistration(c))
    }

    /// The native prompt only: sign-up (`signupRegisterKey` takes the credential JSON; there is no
    /// handoff finish for a sign-up registration in the FFI).
    static func nativeRegistration(_ c: Ceremony) async throws -> String {
        try await SecurityKeyCeremony(anchor: keyWindow()).register(optionsJSON: c.optionsJson)
    }

    /// A step-up (api.md §4.9) for `purpose` / `target`, answered by a YubiKey. Run right before
    /// the operation it authorises (5-minute window, single use).
    static func stepUp(_ client: VaultClient, _ purpose: StepUpPurpose, target: Data? = nil) async throws {
        let c = try await client.beginStepup(purpose: purpose, target: target)
        switch try await assertion(c, status: { try await client.ceremonyStatus(ceremony: c) }) {
        case let .native(json):
            let r = try await client.answerCeremony(ceremony: c, credentialJson: json)
            guard r.satisfied else { throw SecurityKeyError.failed("step-up not satisfied") }
        case .handoff:
            break // HandoffFlow checked the fresh GET: satisfied, kind `stepup`.
        }
    }
}

/// How the handoff sheet ended.
enum HandoffEnd: Equatable {
    /// The page navigated to the custom scheme (not yet checked).
    case callback(URL)
    /// The user closed the sheet. For an assertion the page may still have answered, so this leads
    /// to a status check, not to "cancelled" (P78A-9). For a registration it is a stop when the
    /// ceremony is satisfied: the page showed no key to compare (review P78G-2).
    case closed
}

/// Shows the handoff page. `WebSessionRunner` in the app, a stub in the tests.
@MainActor
protocol HandoffPresenter {
    func present(_ url: URL) async throws -> HandoffEnd
}

/// The fallback flow, without UIKit (api.md §4.5 handoff rules, "Who answered a registration").
enum HandoffFlow {
    static var host: String { AppConfig.serverHost }
    static let callbackScheme = "pvault-auth"
    static let callbackHost = "ceremony-done"

    /// Opens the checked page, checks how it came back, then `GET`s the ceremony. Returns that
    /// status only if it is satisfied, of the ceremony's kind, bound to this device (enrolment,
    /// when `deviceFingerprint` is given) and, for a registration, came back through this
    /// ceremony's callback and names the key that answered.
    @MainActor
    static func run(_ c: Ceremony, presenter: HandoffPresenter, status: Ceremonies.StatusCheck,
                    deviceFingerprint: String? = nil) async throws -> CeremonyStatusInfo {
        guard let url = checkedHandoffURL(c) else { throw SecurityKeyError.failed("unexpected handoff url") }
        let end = try await presenter.present(url)
        if case let .callback(cb) = end, !isDoneCallback(cb, ceremonyId: c.ceremonyId) {
            throw SecurityKeyError.failed("unexpected callback")
        }
        return try verdict(c, try await status(), closed: end == .closed, deviceFingerprint: deviceFingerprint)
    }

    /// The stop for a registration that came back without the page's callback (review P78G-2): the
    /// page refused its own answer (another key may have answered), found the request already
    /// answered when it loaded (P78G-1), or the sheet was closed. Same words as the page and Android
    /// (`CeremonyChecks.DONT_CONFIRM`).
    static let dontConfirm =
        "The security-key page didn't return to the app with its key. Don't confirm a key in the app for this request; start again."

    /// What the fresh `GET` must show before the app finishes anything. `closed`: the sheet ended
    /// without a callback (a callback reaching here is already this ceremony's exact one).
    static func verdict(_ c: Ceremony, _ st: CeremonyStatusInfo, closed: Bool, deviceFingerprint: String? = nil) throws -> CeremonyStatusInfo {
        guard st.satisfied else {
            // Closed before the page posted (or the post was refused): nothing happened.
            throw closed ? SecurityKeyError.cancelled : SecurityKeyError.failed("the page didn't answer")
        }
        guard st.kind == c.kind else { throw SecurityKeyError.failed("ceremony kind changed") }
        if let fp = deviceFingerprint, !sameFingerprint(fp, st.fingerprint) {
            throw SecurityKeyError.failed("the ceremony belongs to another device key")
        }
        if isRegistration(c.kind) {
            // P78G-2: only the page's own callback means it showed this key; never offer "It matches"
            // without it.
            if closed { throw SecurityKeyError.stopped(dontConfirm) }
            if st.registered == nil { throw SecurityKeyError.failed("the server named no registered key") }
        }
        return st
    }

    static func isRegistration(_ kind: String) -> Bool { kind == "key_add" || kind == "signup_register" }

    /// Fingerprints compare without spaces and case (`"1a2b 3c4d"` == `"1A2B3C4D"`).
    static func sameFingerprint(_ a: String?, _ b: String?) -> Bool {
        func n(_ s: String) -> String { s.filter { !$0.isWhitespace }.lowercased() }
        guard let a, let b else { return false }
        return !n(a).isEmpty && n(a) == n(b)
    }

    /// A ceremony id: 22 base64url characters (16 bytes, api.md §1.3), as the page's `parseFragment`.
    static func isCeremonyId(_ id: String) -> Bool {
        guard id.count == 22, id.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") })
        else { return false }
        // 22 chars = 132 bits: the last char carries 2 bits, the rest must be zero (canonical form).
        return "AQgw".contains(id.last!)
    }

    /// The only page the fallback opens: `https://<server host>/ceremony#id=<id>`, built from
    /// the ceremony id (P78A-9). The server's `handoff_url` must say exactly that (scheme, host, no
    /// port or user, path, no query, fragment); nil for anything else.
    static func checkedHandoffURL(_ c: Ceremony) -> URL? {
        guard isCeremonyId(c.ceremonyId), let s = c.handoffUrl, let u = URLComponents(string: s),
              u.scheme == "https", u.host == host, u.port == nil,
              u.user == nil, u.password == nil, u.path == "/ceremony", u.query == nil,
              u.fragment == "id=\(c.ceremonyId)"
        else { return nil }
        return URL(string: "https://\(host)/ceremony#id=\(c.ceremonyId)")
    }

    /// The page's return, exactly as `web/ceremony/src/logic.ts` `callbackUrl` builds it:
    /// `pvault-auth://ceremony-done?id=<id>` with this ceremony's id, nothing else (no port, user,
    /// path, other query items or fragment).
    static func isDoneCallback(_ cb: URL, ceremonyId: String) -> Bool {
        guard isCeremonyId(ceremonyId), let u = URLComponents(url: cb, resolvingAgainstBaseURL: false) else { return false }
        return u.scheme == callbackScheme && u.host == callbackHost && u.port == nil
            && u.user == nil && u.password == nil && u.path.isEmpty && u.fragment == nil
            && u.percentEncodedQuery == "id=\(ceremonyId)"
    }
}

/// The B-1 fallback sheet: ephemeral (no cookies, no consent alert), custom-scheme callback
/// delivered only to this app (client-platforms B1). It uses the system resolver and TLS, not the
/// TM-R34 pin (review N2).
@MainActor
final class WebSessionRunner: NSObject, HandoffPresenter, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    /// Opens `url`; `.callback` when the page returned to `pvault-auth:`, `.closed` when the user
    /// closed the sheet (the caller checks the ceremony either way).
    func present(_ url: URL) async throws -> HandoffEnd {
        defer { session = nil }
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<HandoffEnd, Error>) in
            var resumed = false
            func finish(_ r: Result<HandoffEnd, Error>) {
                guard !resumed else { return }
                resumed = true
                cont.resume(with: r)
            }
            let done: ASWebAuthenticationSession.CompletionHandler = { cb, err in
                if let err {
                    let ns = err as NSError
                    if ns.domain == ASWebAuthenticationSessionError.errorDomain, ns.code == ASWebAuthenticationSessionError.canceledLogin.rawValue {
                        finish(.success(.closed))
                    } else {
                        finish(.failure(SecurityKeyError.failed("web session \(ns.code)")))
                    }
                } else if let cb {
                    finish(.success(.callback(cb)))
                } else {
                    finish(.failure(SecurityKeyError.failed("no callback")))
                }
            }
            let s: ASWebAuthenticationSession
            if #available(iOS 17.4, *) {
                s = ASWebAuthenticationSession(url: url, callback: .customScheme(HandoffFlow.callbackScheme), completionHandler: done)
            } else {
                s = ASWebAuthenticationSession(url: url, callbackURLScheme: HandoffFlow.callbackScheme, completionHandler: done)
            }
            s.prefersEphemeralWebBrowserSession = true
            s.presentationContextProvider = self
            session = s
            if !s.start() { finish(.failure(SecurityKeyError.failed("web session didn't start"))) }
        }
    }

    nonisolated func presentationAnchor(for _: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated { keyWindow() }
    }
}

/// Shows a fingerprint in the spec's grouping (TM-R53: the user compares it with what the other
/// side shows before and after a ceremony). Fira Code, digits coloured (system C).
struct FingerprintRow: View {
    let label: String
    let value: String
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
            PVSecretText(value, size: 16, selectable: true)
        }
        .accessibilityElement(children: .combine)
    }
}

/// A uniform error line for forms.
struct ErrorLine: View {
    let text: String?
    var body: some View {
        if let text {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                PVDangerGlyph(size: 12, cross: false)
                Text(text).font(PVType.sans(14, relativeTo: .footnote)).foregroundStyle(PV.danger)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
        }
    }
}

/// Runs an async action with a busy flag and a user-facing error (no secrets in it). A refused
/// route (`tailscale_not_connected`) or an unreachable server also updates the connection status.
@MainActor
final class Busy: ObservableObject {
    @Published var running = false
    @Published var error: String?

    func run(_ work: @escaping () async throws -> Void) {
        guard !running else { return }
        running = true
        error = nil
        Task {
            do {
                try await work()
            } catch {
                Connection.shared.report(error)
                self.error = VaultSession.message(error)
            }
            self.running = false
        }
    }
}
