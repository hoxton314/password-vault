import Foundation
import Network

/// What the route check needs from a path (`NWPath` in the app, a fake in tests).
public protocol RoutePathFacts {
    /// The path can carry traffic (`NWPath.status == .satisfied`).
    var isSatisfied: Bool { get }
    /// The path to the server goes over a virtual interface: the VPN tunnel
    /// (`NWPath.usesInterfaceType(.other)`).
    var viaTunnel: Bool { get }
}

extension NWPath: RoutePathFacts {
    public var isSatisfied: Bool { status == .satisfied }
    public var viaTunnel: Bool { usesInterfaceType(.other) }
}

/// The decision of api.md §2 check (3), apart from the platform (XCTest-able). Unsure = no.
public enum TailnetRouteDecision {
    /// `path` = the path to one of the server's tailnet addresses, `nil` when none was known.
    public static func vpnActive(_ path: RoutePathFacts?) -> Bool {
        guard let path else { return false }
        return path.isSatisfied && path.viaTunnel
    }

    /// `paths` = the path to **each** pinned address (`TailnetRouteCheck.pinnedHosts`): yes only if
    /// every one is satisfied and goes over the tunnel (the transport may use either family on any
    /// connection, review P78E-2). No paths = no.
    public static func vpnActive(all paths: [RoutePathFacts?]) -> Bool {
        !paths.isEmpty && paths.allSatisfy(vpnActive)
    }
}

/// A fresh evaluation of the system's current path to one destination (`NWConnectionPathSource` in
/// the app, a fake in tests).
public protocol RoutePathSource: Sendable {
    /// The path to the destination **now**, or `nil` when none was reported within `timeout`
    /// (or the evaluation failed). Blocks the calling thread up to `timeout`.
    func currentPath(timeout: TimeInterval) -> RoutePathFacts?
}

/// api.md §2 check (3) on iOS ("VPN active"): before every request the library asks
/// `vpnActive()`, and a "no" refuses the request with nothing sent (`tailscale_not_connected`).
/// Without the VPN, the pinned IPv4 address is CGNAT space a mobile carrier may route.
///
/// Tailscale is a split tunnel (only `100.64.0.0/10` and its IPv6 prefix), so the device-wide
/// default path stays on Wi-Fi / cellular and says nothing; utun interfaces also exist without any
/// VPN. Apple DTS: whether traffic uses a VPN is a per-connection question. So the check looks at
/// the path to **each destination** the transport may connect to, the server's two pinned tailnet
/// addresses (the deployment profile's IPv4 and IPv6, port 443): yes only while both are
/// satisfied and go over a virtual interface (`usesInterfaceType(.other)`, the tunnel). Both,
/// because the transport may use either family on any connection (review P78E-2; the same rule as
/// Android's `VpnRouteDecision`). Orchestrator decision 2026-11-17 (api.md §2 implementation
/// feedback).
///
/// **Every call evaluates new paths** (review P78E-1): a new UDP `NWConnection` per address and
/// call, read its first path, cancel it. The two addresses are evaluated concurrently, so a call
/// still takes at most `pathWait` (plus scheduling); a path not known by then counts as no. A long-lived connection's path can't be trusted:
/// once ready, a flow stays on the interface it became ready on (a tunnel that appears later is
/// only offered through `betterPathUpdateHandler`), and after the process was suspended its cached
/// path is stale until the queued update arrives. Restarting a long-lived probe on lifecycle events
/// doesn't fit either: the AutoFill extension has no `willEnterForeground`, and a request right
/// after a resume could still read the pre-suspension value. A fresh connection is evaluated
/// against the routes of this moment, in whichever process asks, at the cost of one path
/// evaluation (milliseconds, no packets) per request. UDP has no handshake: starting the connection
/// sends nothing. Unsure (no path in time, a failed evaluation) = no.
public final class TailnetRouteCheck: RouteCheck, @unchecked Sendable {
    /// The check of the process (the app and the extension each have their own); stateless.
    public static let shared = TailnetRouteCheck()

    /// How long a call waits for the fresh paths (calls run on a library thread, never the main one).
    static let pathWait: TimeInterval = 0.5

    /// The transport's pinned addresses (TM-R34, `Endpoint.production`): the check covers both.
    public static var pinnedHosts: [String] { AppConfig.serverAddresses }

    private let sources: [RoutePathSource]

    /// `sources`: one per destination the transport may connect to (default: both pinned
    /// addresses, port 443).
    public init(sources: [RoutePathSource] = TailnetRouteCheck.pinnedHosts.map { NWConnectionPathSource(host: $0, port: 443) }) {
        self.sources = sources
    }

    public func vpnActive() -> Bool {
        TailnetRouteDecision.vpnActive(all: Self.evaluate(sources, timeout: Self.pathWait))
    }

    /// Each source's fresh path, evaluated concurrently (the first on the calling thread, the
    /// others on GCD threads) so the whole call is bounded by `timeout` plus a little scheduling
    /// slack: a path not back by then is `nil` (no), whatever the source does later.
    static func evaluate(_ sources: [RoutePathSource], timeout: TimeInterval) -> [RoutePathFacts?] {
        guard let first = sources.first else { return [] }
        let deadline = DispatchTime.now() + timeout + 0.05
        let results = Results(count: sources.count)
        let group = DispatchGroup()
        for (i, source) in sources.enumerated().dropFirst() {
            DispatchQueue.global(qos: .userInitiated).async(group: group) {
                results.set(i, source.currentPath(timeout: timeout))
            }
        }
        results.set(0, first.currentPath(timeout: timeout))
        _ = group.wait(timeout: deadline)
        return results.snapshot()
    }

    /// The paths of one call, written from several threads; a write after the snapshot is lost.
    private final class Results: @unchecked Sendable {
        private let lock = NSLock()
        private var paths: [RoutePathFacts?]
        private var closed = false
        init(count: Int) { paths = Array(repeating: nil, count: count) }
        func set(_ i: Int, _ p: RoutePathFacts?) {
            lock.withLock { if !closed { paths[i] = p } }
        }

        func snapshot() -> [RoutePathFacts?] {
            lock.withLock {
                closed = true
                return paths
            }
        }
    }
}

/// The real path source: one UDP `NWConnection` per evaluation, cancelled as soon as its first path
/// (or a terminal state) is known. Nothing is sent on it.
public final class NWConnectionPathSource: RoutePathSource, @unchecked Sendable {
    private let host: NWEndpoint.Host
    private let port: NWEndpoint.Port

    public init(host: String, port: UInt16) {
        self.host = NWEndpoint.Host(host)
        self.port = NWEndpoint.Port(rawValue: port) ?? .https
    }

    public func currentPath(timeout: TimeInterval) -> RoutePathFacts? {
        let probe = Probe(NWConnection(host: host, port: port, using: .udp))
        return probe.run(timeout: timeout)
    }

    /// One evaluation. `path` / `settled` are touched only on `queue`.
    private final class Probe: @unchecked Sendable {
        let queue = DispatchQueue(label: AppConfig.appId + ".route-check")
        let connection: NWConnection
        let first = DispatchSemaphore(value: 0)
        var path: NWPath?
        var settled = false

        init(_ connection: NWConnection) { self.connection = connection }

        /// On `queue`: the first answer wins.
        func settle(_ p: NWPath?) {
            guard !settled else { return }
            settled = true
            path = p
            first.signal()
        }

        func run(timeout: TimeInterval) -> NWPath? {
            connection.pathUpdateHandler = { [self] p in settle(p) }
            connection.stateUpdateHandler = { [self] state in
                switch state {
                case .ready, .waiting: settle(connection.currentPath)
                case .failed, .cancelled: settle(nil)
                default: break
                }
            }
            connection.start(queue: queue)
            _ = first.wait(timeout: .now() + timeout)
            return queue.sync {
                settled = true
                connection.pathUpdateHandler = nil
                connection.stateUpdateHandler = nil
                connection.cancel()
                return path
            }
        }
    }
}
