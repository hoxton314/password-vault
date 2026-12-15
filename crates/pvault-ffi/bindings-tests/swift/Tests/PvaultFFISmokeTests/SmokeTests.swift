// Smoke test of the generated Swift bindings on macOS: the pure functions (generator, TOTP vector,
// matcher, master-password strength, boot ids, fingerprints), a Swift DeviceKey on CryptoKit P-256
// (the Secure Enclave key has the same shape), and async flows through the dev-server transport.
// Synthetic data only.
import CryptoKit
import Foundation
import PvaultFFI
import XCTest

/// A CryptoKit P-256 key standing in for the Secure Enclave key: x9.63 public key, DER signatures.
final class SoftKey: DeviceKey, @unchecked Sendable {
    let key = P256.Signing.PrivateKey()

    func publicKey() -> Data {
        key.publicKey.x963Representation
    }

    func sign(message: Data) throws -> Data {
        try key.signature(for: message).derRepresentation
    }
}

/// The app's route check (api.md §2 check (3)) with a fixed answer.
final class FixedRoute: RouteCheck, @unchecked Sendable {
    let up: Bool
    var asked = 0
    init(_ up: Bool) { self.up = up }
    func vpnActive() -> Bool {
        asked += 1
        return up
    }
}

final class SmokeTests: XCTestCase {
    func testVersion() {
        XCTAssertTrue(libraryVersion().hasPrefix("pvault-ffi "))
    }

    func testGenerator() throws {
        let p = try generatePassword(options: PasswordOptions(length: 24, digits: true, symbols: false, rules: nil))
        XCTAssertEqual(p.value.count, 24)
        XCTAssertTrue(p.value.allSatisfy { $0.isLetter || $0.isNumber })
        let w = try generatePassphrase(words: 7, separator: .hyphen)
        XCTAssertEqual(w.value.split(separator: "-").count, 7)
        XCTAssertThrowsError(try generatePassphrase(words: 0, separator: .space))
    }

    func testTotpRfc6238() throws {
        // RFC 6238 appendix B, SHA-1, T = 59 s.
        let c = try totpFromUri(uri: "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30", unixTimeS: 59)
        XCTAssertEqual(c.code, "94287082")
        XCTAssertEqual(c.secondsRemaining, 1)
    }

    func testMasterPasswordStrength() {
        XCTAssertFalse(masterPasswordStrength(masterPassword: "password123", userInputs: ["owner"]).accepted)
        let ok = masterPasswordStrength(masterPassword: "plaza unbounded oxidize rumble tadpole smirk overdue", userInputs: ["owner"])
        XCTAssertTrue(ok.accepted)
        XCTAssertEqual(ok.method, "diceware")
    }

    func testMatcher() throws {
        func item(_ n: Character, _ url: String) -> MatchItem {
            MatchItem(itemId: "A\(n)" + String(repeating: "A", count: 20), title: "t\(n)", lastUsed: nil, rules: [UrlRule(value: url, mode: "", certSha256: [])])
        }
        let items = [item("B", "https://git.example.com/"), item("C", "https://drive.example.com/")]
        let web = try matchItems(items: items, context: .web(url: "https://git.example.com/login", topUrl: nil), noSiblingHosts: [])
        XCTAssertEqual(web.matches.map(\.itemId), [items[0].itemId])
        XCTAssertEqual(web.matches.first?.tier, "host")
        // An iOS credential-provider service identifier (domain form).
        let ios = try matchItems(items: items, context: .iosService(isUrl: false, identifier: "drive.example.com"), noSiblingHosts: [])
        XCTAssertEqual(ios.matches.map(\.itemId), [items[1].itemId])
        let none = try matchItems(items: items, context: .iosService(isUrl: false, identifier: "example.com"), noSiblingHosts: [])
        XCTAssertTrue(none.matches.isEmpty, "D7: exact host by default")
    }

    func testBootIdsAndLocalUnlockChecks() throws {
        let b = try iosBootId(bootSessionUuid: "A1B2C3D4-0000-1111-2222-333344445555")
        XCTAssertEqual(b.count, 16)
        XCTAssertEqual(b.first, 0xA1)
        XCTAssertThrowsError(try iosBootId(bootSessionUuid: "nope"))
        let c = checkLocalUnlock(stored: Data([1, 2, 3]), bootId: b, nowMs: 0)
        XCTAssertFalse(c.usable)
        XCTAssertEqual(c.reason, "malformed")
    }

    func testSwiftDeviceKey() throws {
        let key = SoftKey()
        let fp = try keyFingerprint(publicKey: key.publicKey())
        XCTAssertEqual(fp.count, 19)
        let ep = try Endpoint.production(routeCheck: FixedRoute(false))
        XCTAssertTrue(ep.isProduction())
        let s = try SetupSession(endpoint: ep, info: ClientInfo(platform: .ios, appVersion: "0.7.0"), deviceName: "Swift smoke", key: key, deviceId: nil)
        XCTAssertEqual(s.fingerprint(), fp)
        XCTAssertEqual(s.deviceId().count, 16)
    }

    func testProductionRefusesWithoutTheVpn() async throws {
        // The VPN is "down": the request is refused before anything is sent (no network here).
        let route = FixedRoute(false)
        let s = try SetupSession(endpoint: Endpoint.production(routeCheck: route), info: ClientInfo(platform: .ios, appVersion: "0.7.0"), deviceName: "Swift smoke", key: SoftKey(), deviceId: nil)
        do {
            _ = try await s.meta()
            XCTFail("expected tailscale_not_connected")
        } catch let PvaultError.Network(code, _) {
            XCTAssertEqual(code, "tailscale_not_connected")
        }
        XCTAssertEqual(route.asked, 1)
    }

    func testAsyncFlowsOverTheDevServer() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let socket = env["PVAULT_DEV_SOCKET"], !socket.isEmpty else {
            throw XCTSkip("no PVAULT_DEV_SOCKET (run scripts/swift-smoke.sh with a dev server)")
        }
        let ep = Endpoint.devUnixSocket(socketPath: socket, peer: env["PVAULT_DEV_PEER"] ?? "")
        XCTAssertFalse(ep.isProduction())
        let s = try SetupSession(endpoint: ep, info: ClientInfo(platform: .ios, appVersion: "0.7.0"), deviceName: "Swift smoke", key: SoftKey(), deviceId: nil)
        let meta = try await s.meta()
        // The dev server's RP ID: the deployment profile's host (mac-smoke.sh passes it).
        XCTAssertEqual(meta.rpId, ProcessInfo.processInfo.environment["PVAULT_SERVER_HOST"] ?? "vault.example.com")
        // An enrolment for an account that doesn't exist: pre-login, Argon2id, refused AuthKey.
        do {
            _ = try await s.enrolBegin(username: "nobody", masterPassword: "plaza unbounded oxidize rumble tadpole smirk overdue")
            XCTFail("an unknown account enrolled")
        } catch let PvaultError.WrongCredentials(code, _) {
            XCTAssertEqual(code, "wrong_master_password")
        }
        do {
            _ = try await s.signupBegin(setupToken: "not-a-token", username: "owner")
            XCTFail("a wrong setup token was accepted")
        } catch let PvaultError.Server(code, status, _, _, _) {
            XCTAssertEqual(code, "setup_token_invalid")
            XCTAssertEqual(status, 403)
        }
    }
}
