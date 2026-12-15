// M-iPhone "Scan QR": the decisions behind the scanner (the simulator has no camera). Every URI here
// is synthetic (the RFC 6238 test seed).
import XCTest
@testable import PasswordVault
@testable import VaultKit

final class OtpScanCheckerTests: XCTestCase {
    let checker = CoreOtpUriChecker()
    static let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    func testTotpIsAccepted() {
        XCTAssertEqual(checker.decide("otpauth://totp/Example:alice?secret=\(Self.seed)&issuer=Example"), .accept)
        XCTAssertEqual(checker.decide("OTPAUTH://TOTP/x?secret=\(Self.seed)&digits=8&period=60&algorithm=SHA256"), .accept)
    }

    /// The editor's save accepts HOTP, so the scanner fills it too (totpFromUri says `unsupported`
    /// only after parsing it).
    func testHotpIsAcceptedLikeTheEditor() {
        XCTAssertEqual(checker.decide("otpauth://hotp/Example:alice?secret=\(Self.seed)&counter=3"), .accept)
        XCTAssertEqual(checker.decide("otpauth://hotp/Example:alice?secret=\(Self.seed)"), .reject(.unreadable),
                       "no counter: the editor's save refuses it as well")
    }

    func testOtherKindsAreRefused() {
        XCTAssertEqual(checker.decide("https://example.com/2fa?secret=\(Self.seed)"), .reject(.notOtp))
        XCTAssertEqual(checker.decide("just some text"), .reject(.notOtp))
        XCTAssertEqual(checker.decide("WIFI:S:home;T:WPA;P:x;;"), .reject(.notOtp))
        XCTAssertEqual(checker.decide("otpauth-migration://offline?data=CjEKCkhlbGxvIQ%3D%3D"), .reject(.migrationExport))
        XCTAssertEqual(checker.decide("otpauth://totp/Steam:alice?secret=\(Self.seed)&encoder=steam"), .reject(.steam))
        XCTAssertEqual(checker.decide("otpauth://totp/x?issuer=Example"), .reject(.unreadable), "no secret")
        XCTAssertEqual(checker.decide("otpauth://totp/x?secret=not*base32"), .reject(.unreadable))
        XCTAssertEqual(checker.decide("otpauth://yotp/x?secret=\(Self.seed)"), .reject(.unreadable))
        XCTAssertEqual(checker.decide(""), .reject(.notOtp))
    }

    /// The error text names the kind of code, never its content.
    func testMessagesNeverEchoTheContent() {
        let inputs = [
            "https://example.com/2fa?secret=\(Self.seed)",
            "otpauth-migration://offline?data=CjEKCkhlbGxvIQ%3D%3D",
            "otpauth://totp/Steam:alice?secret=\(Self.seed)&encoder=steam",
            "otpauth://totp/Example:alice?issuer=Example",
        ]
        for input in inputs {
            guard case let .reject(p) = checker.decide(input) else { return XCTFail("accepted") }
            for piece in [Self.seed, "alice", "CjEKCkhlbGxvIQ", "example.com", input] {
                XCTAssertFalse(p.message.contains(piece))
            }
        }
    }

    func testSchemeOnlyReadsTheHead() {
        XCTAssertEqual(CoreOtpUriChecker.scheme(of: "OtpAuth-Migration://x"), "otpauth-migration")
        XCTAssertEqual(CoreOtpUriChecker.scheme(of: "no scheme here"), "")
        XCTAssertEqual(CoreOtpUriChecker.scheme(of: String(repeating: "a", count: 40) + ":x"), "")
        XCTAssertEqual(CoreOtpUriChecker.decision(forCode: "unsupported", scheme: "otpauth"), .accept)
        XCTAssertEqual(CoreOtpUriChecker.decision(forCode: "malformed", scheme: "otpauth"), .reject(.unreadable))
    }
}

final class StubCamera: CameraAccessing {
    var status: CameraAccess
    var grant: Bool
    private(set) var requests = 0
    init(_ status: CameraAccess, grant: Bool = true) {
        self.status = status
        self.grant = grant
    }

    func request() async -> Bool {
        requests += 1
        return grant
    }
}

struct StubChecker: OtpUriChecking {
    func decide(_ scanned: String) -> OtpScanDecision {
        scanned.hasPrefix("good") ? .accept : .reject(.notOtp)
    }
}

@MainActor
final class QRScanModelTests: XCTestCase {
    func screen(after camera: StubCamera) async -> QRScanModel.Screen {
        let m = QRScanModel(camera: camera, checker: StubChecker()) { _ in }
        await m.open()
        return m.screen
    }

    func testPermissionStatesPickTheScreen() async {
        let authorized = StubCamera(.authorized)
        let s1 = await screen(after: authorized)
        XCTAssertEqual(s1, .scanning)
        XCTAssertEqual(authorized.requests, 0, "no prompt when already allowed")
        let s2 = await screen(after: StubCamera(.denied))
        XCTAssertEqual(s2, .denied)
        let s3 = await screen(after: StubCamera(.restricted))
        XCTAssertEqual(s3, .restricted)
        let s4 = await screen(after: StubCamera(.noCamera))
        XCTAssertEqual(s4, .noCamera)
    }

    /// Asked only when the scanner opens, and the answer decides the screen.
    func testFirstUseAsks() async {
        let yes = StubCamera(.notDetermined, grant: true)
        let s1 = await screen(after: yes)
        XCTAssertEqual(s1, .scanning)
        XCTAssertEqual(yes.requests, 1)
        let no = StubCamera(.notDetermined, grant: false)
        let s2 = await screen(after: no)
        XCTAssertEqual(s2, .denied)
    }

    func testOneValidCodeFillsOnceAndFinishes() async {
        var filled: [String] = []
        let m = QRScanModel(camera: StubCamera(.authorized), checker: StubChecker()) { filled.append($0) }
        XCTAssertFalse(m.handle("good-1"), "nothing is taken before the permission is known")
        await m.open()
        XCTAssertFalse(m.handle("bad"))
        XCTAssertEqual(m.problem, .notOtp)
        XCTAssertTrue(filled.isEmpty)
        XCTAssertFalse(m.finished)
        XCTAssertTrue(m.handle("good-2"))
        XCTAssertTrue(m.finished)
        XCTAssertNil(m.problem)
        XCTAssertFalse(m.handle("good-3"), "after one code the scanner takes nothing more")
        XCTAssertEqual(filled, ["good-2"])
    }

    /// A session that can't start (camera busy) shows that instead of a blank viewfinder.
    func testCameraFailureShowsUnavailable() async {
        let m = QRScanModel(camera: StubCamera(.authorized), checker: StubChecker()) { _ in }
        m.cameraFailed()
        XCTAssertEqual(m.screen, .starting, "only a running scanner can fail")
        await m.open()
        m.cameraFailed()
        XCTAssertEqual(m.screen, .unavailable)
        XCTAssertFalse(m.handle("good"))
    }

    func testNothingIsTakenWithoutTheCamera() async {
        var filled = 0
        let m = QRScanModel(camera: StubCamera(.denied), checker: StubChecker()) { _ in filled += 1 }
        await m.open()
        XCTAssertFalse(m.handle("good"))
        XCTAssertEqual(filled, 0)
    }
}
