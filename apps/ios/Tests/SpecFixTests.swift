// Post-handoff spec fixes: C3 (api.md §2 check (3): the VPN is checked before every request) and
// C4 (crypto §8.3: a new quick-unlock record at every master-password entry). Synthetic data only.
import CryptoKit
import XCTest
@testable import VaultKit

/// A CryptoKit P-256 key standing in for the device key (x9.63 public key, DER signatures).
final class SoftwareTestKey: DeviceKey, @unchecked Sendable {
    let key = P256.Signing.PrivateKey()
    func publicKey() -> Data { key.publicKey.x963Representation }
    func sign(message: Data) throws -> Data { try key.signature(for: message).derRepresentation }
}

/// A route check with a fixed answer that counts how often it is asked.
final class FixedRoute: RouteCheck, @unchecked Sendable {
    let up: Bool
    private let lock = NSLock()
    private var n = 0
    init(_ up: Bool) { self.up = up }
    var asked: Int { lock.withLock { n } }
    func vpnActive() -> Bool {
        lock.withLock { n += 1 }
        return up
    }
}

struct FakePath: RoutePathFacts {
    var isSatisfied: Bool
    var viaTunnel: Bool
}

/// A path source that answers from a script, one entry per evaluation.
final class ScriptedPaths: RoutePathSource, @unchecked Sendable {
    private let lock = NSLock()
    private var script: [FakePath?]
    private(set) var evaluations = 0
    private var waits: [TimeInterval] = []
    init(_ script: [FakePath?]) { self.script = script }
    var timeouts: [TimeInterval] { lock.withLock { Array(Set(waits)) } }
    func currentPath(timeout: TimeInterval) -> RoutePathFacts? {
        lock.withLock {
            evaluations += 1
            waits.append(timeout)
            return script.isEmpty ? nil : script.removeFirst()
        }
    }
}

/// A path source that takes `delay` (ignoring its timeout, like a misbehaving evaluation).
final class SlowPath: RoutePathSource, @unchecked Sendable {
    let delay: TimeInterval
    let path: FakePath
    init(_ delay: TimeInterval, _ path: FakePath) { self.delay = delay; self.path = path }
    func currentPath(timeout _: TimeInterval) -> RoutePathFacts? {
        Thread.sleep(forTimeInterval: delay)
        return path
    }
}

final class RouteCheckTests: XCTestCase {
    func testDecision() {
        XCTAssertTrue(TailnetRouteDecision.vpnActive(FakePath(isSatisfied: true, viaTunnel: true)))
        // Tailscale off: the path to the pinned IPv4 goes over Wi-Fi / cellular.
        XCTAssertFalse(TailnetRouteDecision.vpnActive(FakePath(isSatisfied: true, viaTunnel: false)))
        XCTAssertFalse(TailnetRouteDecision.vpnActive(FakePath(isSatisfied: false, viaTunnel: true)))
        // No path known yet: no.
        XCTAssertFalse(TailnetRouteDecision.vpnActive(nil))
    }

    func testProductionRefusesBeforeSendingWithoutTheVpn() async throws {
        let route = FixedRoute(false)
        let s = try SetupSession(endpoint: Endpoint.production(routeCheck: route), info: ClientInfo(platform: .ios, appVersion: "0.7.0"),
                                 deviceName: "test", key: SoftwareTestKey(), deviceId: nil)
        do {
            _ = try await s.meta()
            XCTFail("a request went out without the VPN")
        } catch let PvaultError.Network(code, _) {
            XCTAssertEqual(code, "tailscale_not_connected")
        }
        XCTAssertEqual(route.asked, 1)
        XCTAssertEqual(VaultSession.reaction(PvaultError.Network(code: "tailscale_not_connected", detail: "")),
                       .retry("Tailscale isn't connected. Turn on Tailscale, then try again."))
    }

    /// The real check answers (whatever the simulator's network is) without hanging.
    func testRealCheckAnswersQuickly() {
        let start = Date()
        _ = TailnetRouteCheck.shared.vpnActive()
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
    }

    /// P78E-1: every call evaluates a fresh path, so the answer follows the route of the moment:
    /// Tailscale off → on → off in one process gives no → yes → no (the old long-lived probe kept
    /// its first "no"). A source with nothing in time is "no".
    func testEveryCallEvaluatesTheRouteOfTheMoment() {
        let source = ScriptedPaths([
            FakePath(isSatisfied: true, viaTunnel: false), // Tailscale off: Wi-Fi
            FakePath(isSatisfied: true, viaTunnel: true), // turned on
            FakePath(isSatisfied: true, viaTunnel: true),
            nil, // no path within the wait (e.g. right after a resume)
            FakePath(isSatisfied: true, viaTunnel: false), // turned off again
        ])
        let v6 = ScriptedPaths(Array(repeating: FakePath(isSatisfied: true, viaTunnel: true), count: 5))
        let check = TailnetRouteCheck(sources: [source, v6])
        XCTAssertEqual((0..<5).map { _ in check.vpnActive() }, [false, true, true, false, false])
        XCTAssertEqual(source.evaluations, 5, "one fresh evaluation per call, nothing cached")
        XCTAssertEqual(v6.evaluations, 5)
        XCTAssertEqual(source.timeouts, [TailnetRouteCheck.pathWait], "bounded wait")
    }

    /// Both pinned addresses must go over the tunnel (the transport may use either family; the
    /// same rule as Android's `VpnRouteDecision`, review P78E-2).
    func testBothPinnedAddressesMustUseTheTunnel() {
        XCTAssertEqual(TailnetRouteCheck.pinnedHosts, AppConfig.serverAddresses)
        let up = FakePath(isSatisfied: true, viaTunnel: true)
        let wifi = FakePath(isSatisfied: true, viaTunnel: false)
        XCTAssertTrue(TailnetRouteDecision.vpnActive(all: [up, up]))
        XCTAssertFalse(TailnetRouteDecision.vpnActive(all: [up, wifi]), "IPv6 off the tunnel")
        XCTAssertFalse(TailnetRouteDecision.vpnActive(all: [wifi, up]), "IPv4 off the tunnel")
        XCTAssertFalse(TailnetRouteDecision.vpnActive(all: [up, nil]), "no IPv6 path in time")
        XCTAssertFalse(TailnetRouteDecision.vpnActive(all: [up, FakePath(isSatisfied: false, viaTunnel: true)]))
        XCTAssertFalse(TailnetRouteDecision.vpnActive(all: []))
        let check = TailnetRouteCheck(sources: [ScriptedPaths([up, up]), ScriptedPaths([wifi, up])])
        XCTAssertEqual([check.vpnActive(), check.vpnActive()], [false, true])
    }

    /// The addresses are evaluated concurrently: two sources that each take most of the wait still
    /// finish within one `pathWait`, and a source that overruns it counts as no.
    func testPathsAreEvaluatedConcurrentlyWithinTheBound() {
        let up = FakePath(isSatisfied: true, viaTunnel: true)
        let slow = TailnetRouteCheck(sources: [SlowPath(0.35, up), SlowPath(0.35, up)])
        var start = Date()
        XCTAssertTrue(slow.vpnActive())
        XCTAssertLessThan(Date().timeIntervalSince(start), TailnetRouteCheck.pathWait + 0.1)
        let stuck = TailnetRouteCheck(sources: [SlowPath(0, up), SlowPath(2, up)])
        start = Date()
        XCTAssertFalse(stuck.vpnActive(), "a path not back in time is no")
        XCTAssertLessThan(Date().timeIntervalSince(start), TailnetRouteCheck.pathWait + 0.3)
    }

    /// The real source evaluates a destination's path on the spot and doesn't hang: loopback is
    /// satisfied and not the tunnel, so the decision is no.
    func testRealSourceReadsAFreshPath() {
        let src = NWConnectionPathSource(host: "127.0.0.1", port: 443)
        for _ in 0..<3 {
            let start = Date()
            let p = src.currentPath(timeout: 2)
            XCTAssertLessThan(Date().timeIntervalSince(start), 2.5)
            XCTAssertNotNil(p)
            XCTAssertEqual(p?.viaTunnel, false)
            XCTAssertFalse(TailnetRouteDecision.vpnActive(p))
        }
    }
}

/// P78F-1: a failed master-password unlock locks the client, except a `rollback` sync failure
/// while a restore is pending (`VaultClient.unlockWithPassword`'s contract).
final class FailedUnlockTests: XCTestCase {
    func testOnlyARollbackMayStaySignedIn() {
        XCTAssertTrue(VaultSession.failedUnlockMayStaySignedIn(PvaultError.Verification(code: "rollback", detail: "")))
        let locks: [Error] = [
            PvaultError.Network(code: "tailscale_not_connected", detail: ""), // accepted login, sync refused
            PvaultError.Network(code: "transport_timeout", detail: ""),
            PvaultError.WrongCredentials(code: "wrong_master_password", detail: ""),
            PvaultError.Verification(code: "fork", detail: ""),
            PvaultError.Locked(code: "locked", detail: ""),
            PvaultError.DeviceKey(code: "key_failed", detail: ""),
            PlatformKeyError.cancelled,
            CancellationError(),
        ]
        for e in locks {
            XCTAssertFalse(VaultSession.failedUnlockMayStaySignedIn(e), "\(e)")
        }
    }
}

final class QuickUnlockSealTests: XCTestCase {
    func testMpEntryReplacesOrDeletes() {
        let rec = Data([1, 2, 3])
        XCTAssertEqual(VaultSession.quickUnlockAction(.replace(record: rec, notAfterMs: 42)), .store(rec))
        XCTAssertEqual(VaultSession.quickUnlockAction(.delete(reason: nil)), .delete(nil))
        XCTAssertEqual(VaultSession.quickUnlockAction(.delete(reason: "key_invalidated")), .delete("key_invalidated"))
    }

    /// P78E-3: the sink the library calls (on success and on a failure after the login) writes
    /// the Keychain record or deletes it.
    func testSinkStoresOrDeletesTheRecord() {
        let store = VaultStore(MemoryKeychain())
        try? store.saveQuickUnlock(Data([1]))
        let sink = QuickUnlockStoreSink(store: store)
        sink.applySeal(seal: .replace(record: Data([2]), notAfterMs: 1))
        XCTAssertEqual(store.quickUnlockRecord, Data([2]))
        sink.applySeal(seal: .delete(reason: "key_failed"))
        XCTAssertNil(store.quickUnlockRecord)
    }
}
