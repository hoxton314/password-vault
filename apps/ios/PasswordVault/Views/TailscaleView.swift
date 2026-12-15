import SwiftUI
import VaultKit

/// The "one quiet status element" of every screen (design prompt v3): whether the vault's server
/// can be reached. Fed by the same route check the library runs before every request (api.md §2
/// check (3), `TailnetRouteCheck`: a fresh path evaluation, no packet sent) and by request errors.
@MainActor
final class Connection: ObservableObject {
    static let shared = Connection()

    enum State: Equatable {
        /// Not checked yet.
        case unknown
        /// The paths to both pinned addresses go over the tunnel.
        case connected
        /// They don't (Tailscale off), or a request was refused with `tailscale_not_connected`.
        case tailscaleOff
        /// The tunnel is up but the last request couldn't reach the server.
        case unreachable
    }

    @Published private(set) var state: State = .unknown
    private var checking = false
    private var poll: Task<Void, Never>?

    /// The route check, off the main thread (it waits up to 0.5 s for the paths).
    func check() {
        guard !checking else { return }
        checking = true
        Task.detached(priority: .userInitiated) {
            let up = TailnetRouteCheck.shared.vpnActive()
            await MainActor.run {
                self.checking = false
                self.apply(routeUp: up)
            }
        }
    }

    func apply(routeUp: Bool) {
        if !routeUp {
            state = .tailscaleOff
        } else if state != .unreachable {
            state = .connected
        }
        updatePolling()
    }

    /// A failed call: `tailscale_not_connected` → off; any other network error → unreachable.
    func report(_ error: Error) {
        guard case let PvaultError.Network(code, _) = error else { return }
        state = code == "tailscale_not_connected" ? .tailscaleOff : .unreachable
        updatePolling()
    }

    /// "Try again now": forget an earlier "unreachable" and check the route again.
    func retry() {
        if state == .unreachable { state = .unknown }
        check()
    }

    /// While not connected, the route is checked every 5 s (the board's "this screen retries every
    /// 5 s"): local path evaluations only, nothing is sent.
    private func updatePolling() {
        if state == .tailscaleOff {
            guard poll == nil else { return }
            poll = Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(5))
                    guard !Task.isCancelled else { return }
                    self?.check()
                }
            }
        } else {
            poll?.cancel()
            poll = nil
        }
    }

    var label: String {
        switch state {
        case .unknown: return "Checking…"
        case .connected: return "Connected"
        case .tailscaleOff: return "Tailscale isn't connected"
        case .unreachable: return "Server unreachable"
        }
    }

    var color: Color {
        switch state {
        case .unknown: return PV.textMuted
        case .connected: return PV.safe
        case .tailscaleOff, .unreachable: return PV.danger
        }
    }
}

/// The status line: dot + label.
struct ConnectionLine: View {
    @ObservedObject var connection = Connection.shared
    var trailing: String?

    var body: some View {
        HStack(spacing: 6) {
            PVDot(connection.color)
            Text(trailing.map { "\(connection.label) · \($0)" } ?? connection.label)
                .font(PVType.sans(13, relativeTo: .footnote)).foregroundStyle(PV.textMuted)
        }
        .accessibilityElement(children: .combine)
    }
}

/// M-iPhone "Tailscale not connected": the route check said no (api.md §2 check (3)). Shown
/// instead of the unlock screen; retries by itself every 5 s.
struct TailscaleView: View {
    @ObservedObject var connection = Connection.shared
    var onClose: (() -> Void)?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PVDangerGlyph(size: 40)
                Text("Tailscale isn't connected").pvTitle(28, relativeTo: .title)
                    .accessibilityAddTraits(.isHeader)
                (Text("Nothing is stored on this iPhone, so the vault can't open without reaching ")
                    + Text(AppStrings.serverHost).font(Font(PVType.monoUIFont(16, category: .large) as CTFont)).foregroundColor(PV.text)
                    + Text(". AutoFill is paused too."))
                    .foregroundStyle(PV.textMuted).fixedSize(horizontal: false, vertical: true)
                NumberedSteps(steps: [
                    "Open Tailscale and connect",
                    "Check the server is running at home",
                    "Come back: this screen retries every 5 s",
                ])
                Spacer(minLength: 24)
                Button("Try again now") { connection.retry() }.pvButton(.secondary)
                if let onClose { Button("Close") { onClose() }.pvButton(.link) }
            }
            .padding(.horizontal, 24).padding(.top, 56).padding(.bottom, 24)
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .pvScreen()
    }
}

/// The boards' numbered instruction list (Turn on AutoFill, Tailscale).
struct NumberedSteps: View {
    let steps: [LocalizedStringKey]
    var lastMuted = false

    var body: some View {
        PVCard {
            ForEach(steps.indices, id: \.self) { i in
                if i > 0 { PVDivider() }
                HStack(alignment: .firstTextBaseline, spacing: 14) {
                    Text("\(i + 1)").pvMono(15).foregroundStyle(PV.textMuted)
                    Text(steps[i]).font(PVType.sans(15, relativeTo: .subheadline))
                        .foregroundStyle(lastMuted && i == steps.count - 1 ? PV.textMuted : PV.text)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 16).padding(.vertical, 14)
            }
        }
    }
}

/// Fixed strings shared by several screens.
enum AppStrings {
    /// The server (TM-R34: the apps connect only to its pinned tailnet addresses under this name).
    static var serverHost: String { AppConfig.serverHost }
}
