// The iOS browser-sheet fallback (api.md §4.5 "iOS fallback", review P78A-9): the URL checks against
// the exact forms the server and the /ceremony page use (`ceremony.rs` handoff_url,
// `web/ceremony/src/logic.ts` callbackUrl), the Settings switch, and the flow with a stubbed sheet
// (no ASWebAuthenticationSession), including "Who answered a registration".
import XCTest
@testable import PasswordVault
@testable import VaultKit

/// The deployment profile's server host (Info.plist), which the fallback's page URL must name.
private let H = AppConfig.serverHost

@MainActor
final class StubPresenter: HandoffPresenter {
    var end: HandoffEnd
    var opened: [URL] = []
    init(_ end: HandoffEnd) { self.end = end }
    func present(_ url: URL) async throws -> HandoffEnd {
        opened.append(url)
        return end
    }
}

@MainActor
final class CeremonyFallbackTests: XCTestCase {
    /// A ceremony id the way the server makes one: 16 bytes, base64url, no padding (22 chars).
    static func newId(_ byte: UInt8 = 0xA7) -> String {
        Data((0 ..< 16).map { byte &+ UInt8($0) }).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    let id = newId()
    let otherId = newId(0x11)

    func ceremony(_ kind: String, handoff: String? = nil) -> Ceremony {
        Ceremony(ceremonyId: id, kind: kind, purpose: kind == "stepup" ? "key_add" : nil, optionsJson: "{}",
                 expiresAtMs: 0, handoffUrl: handoff ?? "https://\(H)/ceremony#id=\(id)")
    }

    func status(_ kind: String, satisfied: Bool = true, fingerprint: String? = nil, registered: Bool = false) -> CeremonyStatusInfo {
        CeremonyStatusInfo(kind: kind, satisfied: satisfied, deviceName: nil, fingerprint: fingerprint,
                           registered: registered
                               ? RegisteredKeyInfo(credentialId: Data([1, 2, 3]), credentialFingerprint: "1a2b 3c4d 5e6f 7a8b",
                                                   aaguid: "00000000-0000-0000-0000-000000000000", model: "YubiKey 5 Series with NFC")
                               : nil)
    }

    func expect(_ want: SecurityKeyError, _ body: () async throws -> Void, file: StaticString = #filePath, line: UInt = #line) async {
        do {
            try await body()
            XCTFail("no error, wanted \(want)", file: file, line: line)
        } catch let e as SecurityKeyError {
            XCTAssertEqual(e, want, file: file, line: line)
        } catch {
            XCTFail("unexpected \(error)", file: file, line: line)
        }
    }

    // ---- callback: exactly `pvault-auth://ceremony-done?id=<id>` (logic.ts callbackUrl) -----------

    func testCallbackAcceptsExactlyThePagesForm() throws {
        XCTAssertEqual(id.count, 22)
        let ok = try XCTUnwrap(URL(string: "pvault-auth://ceremony-done?id=\(id)"))
        XCTAssertTrue(HandoffFlow.isDoneCallback(ok, ceremonyId: id))
        for bad in [
            "pvault-auth://ceremony-done?id=\(otherId)", // another ceremony
            "pvault-auth://ceremony-done", // no id
            "pvault-auth://ceremony-done?id=", // empty id
            "pvault-auth://ceremony-done?id=\(id)&id=\(id)", // two ids
            "pvault-auth://ceremony-done?id=\(id)&x=1", // extra query
            "pvault-auth://ceremony-done?x=1&id=\(id)",
            "pvault-auth://ceremony-done?id=\(id)#f", // fragment
            "pvault-auth://ceremony-done/?id=\(id)", // path
            "pvault-auth://ceremony-done/x?id=\(id)",
            "pvault-auth://ceremony-done:1?id=\(id)", // port
            "pvault-auth://u@ceremony-done?id=\(id)", // user
            "pvault-auth://other?id=\(id)", // host
            "pvault-auth:ceremony-done?id=\(id)", // no authority
            "https://ceremony-done?id=\(id)", // scheme
            "pvault-authx://ceremony-done?id=\(id)",
        ] {
            let u = try XCTUnwrap(URL(string: bad), bad)
            XCTAssertFalse(HandoffFlow.isDoneCallback(u, ceremonyId: id), bad)
        }
        // A malformed expected id never matches, even if the URL carries the same text.
        XCTAssertFalse(HandoffFlow.isDoneCallback(try XCTUnwrap(URL(string: "pvault-auth://ceremony-done?id=abc")), ceremonyId: "abc"))
    }

    func testCeremonyIdIsStrict() {
        XCTAssertTrue(HandoffFlow.isCeremonyId(id))
        XCTAssertFalse(HandoffFlow.isCeremonyId(String(id.dropLast()))) // 21
        XCTAssertFalse(HandoffFlow.isCeremonyId(id + "A")) // 23
        XCTAssertFalse(HandoffFlow.isCeremonyId(String(id.dropLast()) + "B")) // non-canonical tail
        XCTAssertFalse(HandoffFlow.isCeremonyId(String(id.dropLast()) + "=")) // padding / not base64url
        XCTAssertFalse(HandoffFlow.isCeremonyId(String(id.dropLast(2)) + "+A"))
        XCTAssertFalse(HandoffFlow.isCeremonyId(""))
    }

    // ---- the page URL: only `https://<server host>/ceremony#id=<id>` (ceremony.rs) ---------

    func testHandoffURLIsBuiltFromTheIdAndMustMatchTheServers() {
        let url = HandoffFlow.checkedHandoffURL(ceremony("key_add"))
        XCTAssertEqual(url?.absoluteString, "https://\(H)/ceremony#id=\(id)")
        for bad: String? in [
            nil,
            "http://\(H)/ceremony#id=\(id)",
            "https://\(H).evil.example/ceremony#id=\(id)",
            "https://evil.example/ceremony#id=\(id)",
            "https://\(H):443/ceremony#id=\(id)",
            "https://\(H):8443/ceremony#id=\(id)",
            "https://u:p@\(H)/ceremony#id=\(id)",
            "https://\(H)/ceremony/#id=\(id)",
            "https://\(H)/other#id=\(id)",
            "https://\(H)/ceremony?id=\(id)",
            "https://\(H)/ceremony?x=1#id=\(id)",
            "https://\(H)/ceremony#id=\(otherId)",
            "https://\(H)/ceremony#id=\(id)&x=1",
            "https://\(H)/ceremony",
        ] {
            let c = Ceremony(ceremonyId: id, kind: "key_add", purpose: nil, optionsJson: "{}", expiresAtMs: 0, handoffUrl: bad)
            XCTAssertNil(HandoffFlow.checkedHandoffURL(c), bad ?? "nil")
        }
        let badId = Ceremony(ceremonyId: "abc", kind: "key_add", purpose: nil, optionsJson: "{}", expiresAtMs: 0,
                             handoffUrl: "https://\(H)/ceremony#id=abc")
        XCTAssertNil(HandoffFlow.checkedHandoffURL(badId))
    }

    // ---- the Settings switch: built, default off (D29) --------------------------------------------

    func testFallbackIsAvailableButOffByDefault() throws {
        XCTAssertTrue(Ceremonies.fallbackAvailable)
        let d = try XCTUnwrap(UserDefaults(suiteName: "pvault-test-\(UUID().uuidString)"))
        let s = VaultSettings(defaults: d)
        XCTAssertFalse(s.ceremonyFallback)
        XCTAssertFalse(Ceremonies.useFallback(settingOn: s.ceremonyFallback))
        s.ceremonyFallback = true
        XCTAssertTrue(Ceremonies.useFallback(settingOn: s.ceremonyFallback))
        s.ceremonyFallback = false
        XCTAssertFalse(Ceremonies.useFallback(settingOn: s.ceremonyFallback))
    }

    // ---- the flow with a stubbed sheet ------------------------------------------------------------

    func testStepUpReturnsOnTheCallback() async throws {
        let c = ceremony("stepup")
        let p = StubPresenter(.callback(URL(string: "pvault-auth://ceremony-done?id=\(id)")!))
        var gets = 0
        let st = try await HandoffFlow.run(c, presenter: p, status: { gets += 1; return self.status("stepup") })
        XCTAssertTrue(st.satisfied)
        XCTAssertEqual(gets, 1)
        XCTAssertEqual(p.opened.map(\.absoluteString), ["https://\(H)/ceremony#id=\(id)"])
    }

    func testForeignCallbackStopsBeforeTheStatusCheck() async {
        let p = StubPresenter(.callback(URL(string: "pvault-auth://ceremony-done?id=\(otherId)")!))
        var gets = 0
        await expect(.failed("unexpected callback")) {
            _ = try await HandoffFlow.run(ceremony("stepup"), presenter: p, status: { gets += 1; return self.status("stepup") })
        }
        XCTAssertEqual(gets, 0)
    }

    func testBadPageURLIsNeverOpened() async {
        let p = StubPresenter(.closed)
        await expect(.failed("unexpected handoff url")) {
            _ = try await HandoffFlow.run(ceremony("stepup", handoff: "http://\(H)/ceremony#id=\(id)"),
                                          presenter: p, status: { self.status("stepup") })
        }
        XCTAssertTrue(p.opened.isEmpty)
    }

    /// P78A-9: for an assertion a closed sheet is a status check, not "cancelled" (the page may
    /// have posted before the user closed it).
    func testClosedSheetChecksTheStatusForAssertions() async throws {
        for kind in ["stepup", "enrol"] {
            var gets = 0
            let st = try await HandoffFlow.run(ceremony(kind), presenter: StubPresenter(.closed),
                                               status: { gets += 1; return self.status(kind) })
            XCTAssertTrue(st.satisfied, kind)
            XCTAssertEqual(gets, 1, kind)
            await expect(.cancelled) {
                _ = try await HandoffFlow.run(self.ceremony(kind), presenter: StubPresenter(.closed),
                                              status: { self.status(kind, satisfied: false) })
            }
        }
    }

    /// P78G-2: a registration that comes back without the page's callback never offers "It
    /// matches": satisfied → the page's "don't confirm" stop (no key facts in it); not satisfied →
    /// cancelled, as before.
    func testClosedSheetStopsASatisfiedRegistration() async {
        await expect(.stopped(HandoffFlow.dontConfirm)) {
            _ = try await HandoffFlow.run(self.ceremony("key_add"), presenter: StubPresenter(.closed),
                                          status: { self.status("key_add", registered: true) })
        }
        XCTAssertTrue(HandoffFlow.dontConfirm.contains("Don't confirm a key in the app for this request; start again."))
        XCTAssertFalse(HandoffFlow.dontConfirm.contains("1a2b"))
        XCTAssertEqual(VaultSession.message(SecurityKeyError.stopped(HandoffFlow.dontConfirm)), HandoffFlow.dontConfirm)
        await expect(.cancelled) {
            _ = try await HandoffFlow.run(self.ceremony("key_add"), presenter: StubPresenter(.closed),
                                          status: { self.status("key_add", satisfied: false) })
        }
        XCTAssertThrowsError(try HandoffFlow.verdict(ceremony("key_add"), status("key_add", registered: true), closed: true)) {
            XCTAssertEqual($0 as? SecurityKeyError, .stopped(HandoffFlow.dontConfirm))
        }
        XCTAssertThrowsError(try HandoffFlow.verdict(ceremony("signup_register"), status("signup_register", registered: true), closed: true))
    }

    /// The page's exact callback + a satisfied key add → the key to confirm (fingerprint + model).
    func testCallbackRegistrationAsksToConfirm() async throws {
        let p = StubPresenter(.callback(URL(string: "pvault-auth://ceremony-done?id=\(id)")!))
        let st = try await HandoffFlow.run(ceremony("key_add"), presenter: p, status: { self.status("key_add", registered: true) })
        XCTAssertEqual(st.registered?.credentialFingerprint, "1a2b 3c4d 5e6f 7a8b")
        XCTAssertEqual(st.registered?.model, "YubiKey 5 Series with NFC")
    }

    func testUnsatisfiedAfterTheCallbackFails() async {
        await expect(.failed("the page didn't answer")) {
            _ = try await HandoffFlow.run(ceremony("stepup"), presenter: StubPresenter(.callback(URL(string: "pvault-auth://ceremony-done?id=\(self.id)")!)),
                                          status: { self.status("stepup", satisfied: false) })
        }
    }

    /// "Who answered a registration": a satisfied registration without `registered` can't be confirmed.
    func testRegistrationNeedsTheKeyThatAnswered() {
        XCTAssertThrowsError(try HandoffFlow.verdict(ceremony("key_add"), status("key_add"), closed: false))
        XCTAssertNoThrow(try HandoffFlow.verdict(ceremony("key_add"), status("key_add", registered: true), closed: false))
        XCTAssertNoThrow(try HandoffFlow.verdict(ceremony("stepup"), status("stepup"), closed: false))
    }

    func testKindMustMatch() {
        XCTAssertThrowsError(try HandoffFlow.verdict(ceremony("key_add"), status("stepup", registered: true), closed: false))
    }

    /// Enrolment: the ceremony must be bound to this device's key (as Android's verdict).
    func testEnrolmentIsBoundToThisDevice() {
        let c = ceremony("enrol")
        XCTAssertNoThrow(try HandoffFlow.verdict(c, status("enrol", fingerprint: "1A2B 3C4D 5E6F 7A8B"), closed: false,
                                                 deviceFingerprint: "1a2b3c4d5e6f7a8b"))
        XCTAssertThrowsError(try HandoffFlow.verdict(c, status("enrol", fingerprint: "ffff ffff ffff ffff"), closed: false,
                                                     deviceFingerprint: "1a2b 3c4d 5e6f 7a8b"))
        XCTAssertThrowsError(try HandoffFlow.verdict(c, status("enrol"), closed: false, deviceFingerprint: "1a2b 3c4d 5e6f 7a8b"))
    }

    /// The app's entry point with the switch on and the sheet stubbed: a key add comes back as
    /// `.handoff` with the key to confirm; the native prompt is never shown.
    func testRegistrationGoesThroughTheSheetWhenTheSwitchIsOn() async throws {
        let saved = VaultSettings.shared.ceremonyFallback
        let savedPresenter = Ceremonies.presenter
        defer {
            VaultSettings.shared.ceremonyFallback = saved
            Ceremonies.presenter = savedPresenter
        }
        let stub = StubPresenter(.callback(URL(string: "pvault-auth://ceremony-done?id=\(id)")!))
        Ceremonies.presenter = { stub }
        VaultSettings.shared.ceremonyFallback = true
        guard case let .handoff(st) = try await Ceremonies.registration(ceremony("key_add"), status: { self.status("key_add", registered: true) })
        else { return XCTFail("not a handoff") }
        XCTAssertEqual(st.registered?.model, "YubiKey 5 Series with NFC")
        XCTAssertEqual(stub.opened.count, 1)
    }
}
