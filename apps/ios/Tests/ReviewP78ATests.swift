// Security review A of Phases 7–8 (docs/spec/review/phase7-8-ffi-ios.md): proofs for the iOS
// findings that a unit test can show. They were skipped while the findings were open; since the
// fixes they run in every test pass.
import AuthenticationServices
import XCTest
@testable import VaultKit

final class ReviewP78ATests: XCTestCase {
    func ident(_ id: String, _ url: String, _ mode: String = "host") -> CredentialIdentity {
        CredentialIdentity(itemId: id, title: "t", username: "u", rule: UrlRule(value: url, mode: mode, certSha256: []), sensitive: false)
    }

    /// P78A-2 (url-matching §2, §5, §7.3, DC-15): "never register … entries on non-unique hosts".
    /// A non-unique host is a name or address that means different machines on different networks
    /// (private IPv4 ranges incl. 100.64/10, single-label hosts, `.local` / `.lan` / `.internal` /
    /// `.home.arpa`, non-PSL TLDs), not "a host two items share". And a `.domain` identity carries no
    /// port, so a port-strict host or a `host+port` entry registered by its host alone is offered on
    /// every port of that host (the spec's own example: a fake page on 192.0.2.64:9999). The gate
    /// is the core's (`iosQuicktypeIdentities`).
    func testQuickTypeNeverRegistersNonUniqueOrPortBoundHosts() throws {
        let ids = [
            ident("router", "https://192.168.1.1/"),
            ident("cgnat", "https://100.64.0.10/"),
            ident("nas", "https://nas.local/"),
            ident("single", "https://router/"),
            ident("lan", "https://printer.lan:8443/"),
            ident("jf", "https://192.0.2.64:8096/"),
            ident("hp", "https://shop.example.com:8443/", "host+port"),
            ident("ok", "https://git.example.com/"),
        ]
        let kept = IdentityIndex.passwordIdentities(IdentityIndex.eligible(ids))
        XCTAssertEqual(kept.compactMap(\.recordIdentifier), ["ok"],
                       "registered: \(kept.map { "\($0.recordIdentifier ?? "-")→\($0.serviceIdentifier.identifier)" })")
    }
}
