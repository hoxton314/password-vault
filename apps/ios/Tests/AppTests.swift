// App-level pieces that don't need a UI: the recovery record, the recovery head and the item templates.
import XCTest
@testable import PasswordVault
@testable import VaultKit

final class AppTests: XCTestCase {
    func testRecoveryRecordRoundTrip() throws {
        let r = RecoveryStartedInfo(accountId: "acct", recoveryId: Data([1, 2, 3, 250]), notBeforeMs: 1_700_000_000_000,
                                    claimUntilMs: 1_700_086_400_000)
        XCTAssertEqual(RecoveryRecord.decode(RecoveryRecord.encode(r)), r)
        XCTAssertNil(RecoveryRecord.decode(Data("{}".utf8)))
    }

    /// The recovery claim shows all four head fields before the user confirms (api.md §4.12;
    /// audit run 2, D105 (h)).
    func testRecoveryHeadShowsSeqTimeWriterAndEpoch() {
        let c = RecoveryClaimInfo(headSeq: 42, headCreatedAtMs: 1_700_000_000_000, writerDeviceId: "AAECAwQFBgcICQoLDA0ODw",
                                  userKeyEpoch: 3, claimUntilMs: 1_700_086_400_000)
        let facts = RecoveryHead.facts(c)
        XCTAssertEqual(facts.map(\.label), ["Change", "Made at", "By device", "Key epoch"])
        XCTAssertEqual(facts[0].value, "#42")
        XCTAssertEqual(facts[1].value, Date(timeIntervalSince1970: 1_700_000_000).formatted(date: .abbreviated, time: .shortened))
        XCTAssertEqual(facts[2].value, "AAECAwQF…")
        XCTAssertEqual(facts[3].value, "3")
        XCTAssertTrue(RecoveryHead.warning.contains("If it looks older, stop"))
    }

    /// Every kind the core lists (except `unknown`) has an editor template from the core
    /// (`itemTemplate`, the desktop's fields) and a display name.
    func testTemplatesCoverEveryKind() {
        for k in itemKinds() where k != "unknown" {
            XCTAssertFalse(itemTemplate(kind: k).isEmpty, "no template for \(k)")
            XCTAssertNotEqual(ItemKinds.name(k), k, "no display name for \(k)")
        }
        XCTAssertTrue(itemTemplate(kind: "login").contains { $0.kind == "password" && $0.concealed })
    }
}
