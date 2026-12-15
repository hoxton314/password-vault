import AuthenticationServices
import SwiftUI
import VaultKit

@main
struct PasswordVaultApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var model = AppModel()

    init() {
        // Before an unlock the app draws in the theme the vault last said (non-secret cache, read
        // through the core: unknown → graphite); the session follows the vault after unlocking.
        PVThemeState.shared.apply(VaultSettings.shared.cachedTheme)
        PVAppearance.apply()
        PVAppearance.windows = {
            UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows)
        }
    }

    var body: some Scene {
        WindowGroup {
            Group {
                if let session = model.session {
                    RootView()
                        .environmentObject(session)
                        .environmentObject(model)
                } else {
                    UnsupportedView()
                }
            }
            .preferredColorScheme(.dark) // D25: dark only
            .tint(PV.accentHover)
            .pvScreen()
            // D22: the app-switcher snapshot never shows vault content. The cover is its own window
            // above everything the app presents (`PrivacyCoverWindow`); this overlay only backs it
            // up over the root view should no window scene be connected yet.
            .overlay { if model.covered { PrivacyCover() } }
            .onOpenURL { model.handle(url: $0) }
        }
        .onChange(of: scenePhase) { _, phase in model.scenePhase(phase) }
    }
}

/// App-wide state that isn't the vault: the D22 lock timer and the privacy cover.
@MainActor
final class AppModel: ObservableObject {
    let session: VaultSession?
    /// Up while the app is inactive or in the background, and while a D22 lock is finishing.
    @Published var covered = false {
        didSet { cover.set(covered) }
    }
    private let cover: PrivacyCoverWindow
    private var timer: LockTimer?
    /// A D22 lock is running: the cover stays up until it has finished (P78A-5).
    private var locking = false
    private var active = false

    init(cover: PrivacyCoverWindow? = nil) {
        self.cover = cover ?? PrivacyCoverWindow()
        session = VaultSession.makeDefault()
        timer = LockTimer(policy: VaultSettings.shared.lockPolicy) { [weak self] in
            MainActor.assumeIsolated { self?.lockNow() }
        }
    }

    /// The D22 lock: cover first, lock (the UI synchronously, then the library), uncover only
    /// once it is done and the app is in front (review P78A-5).
    func lockNow() {
        guard let s = session else { return }
        covered = true
        locking = true
        Task {
            await s.lock()
            locking = false
            if active { covered = false }
        }
    }

    func scenePhase(_ p: ScenePhase) {
        switch p {
        case .active:
            active = true
            timer?.policy = VaultSettings.shared.lockPolicy
            // A lock that is due now runs before the cover comes off.
            let locked = timer?.willEnterForeground() ?? false
            if !locked, !locking { covered = false }
            Connection.shared.check()
            if let s = session, s.phase == .unlocked, let c = s.client {
                Task { try? await c.keepAlive() }
            }
        case .inactive:
            active = false
            covered = true
        case .background:
            active = false
            covered = true
            timer?.didEnterBackground()
            if let s = session { Task { await s.persistState(force: false) } }
        @unknown default:
            covered = true
        }
    }

    /// `pvault-auth://ceremony-done?id=…` outside the fallback sheet. `ASWebAuthenticationSession`
    /// delivers the page's callback to `WebSessionRunner` itself, so a URL arriving here (another app
    /// or a stray link) is only logged and never finishes anything.
    func handle(url: URL) {
        Log.app.info("ignored URL with scheme \(url.scheme ?? "-", privacy: .public)")
    }
}

/// Covers the window while the app is inactive (app switcher snapshot, D22). M-iPhone "Privacy
/// cover": the selection-violet field with the mark and its accent dot. The field is the app
/// icon's tile, which is the same in both themes (app icons don't follow the theme).
struct PrivacyCover: View {
    var body: some View {
        ZStack {
            PV.iconTile.ignoresSafeArea()
            PVMark(size: 120, color: PV.text, dot: PV.accent)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Password Vault")
    }
}

/// The D22 privacy cover as a window of its own at `.alert + 1`: SwiftUI sheets, full-screen
/// covers and alerts are presented above the root view (so an `.overlay` there doesn't reach them),
/// but never above this window, so the app-switcher snapshot shows only the cover.
/// It is never made key and is hidden whenever the app is active (except while a D22 lock is
/// finishing, when it blocks the vault on purpose), so it can't take a tap meant for a prompt.
/// System prompts (Face ID, the security-key sheet) are drawn by iOS above every app window.
@MainActor
final class PrivacyCoverWindow {
    private(set) var window: UIWindow?
    private let scene: () -> UIWindowScene?

    init(scene: (() -> UIWindowScene?)? = nil) {
        self.scene = scene ?? { PrivacyCoverWindow.firstScene() }
    }

    var isShown: Bool { window.map { !$0.isHidden } ?? false }

    func set(_ shown: Bool) {
        guard shown else {
            window?.isHidden = true
            return
        }
        guard let s = scene() else { return }
        if window?.windowScene !== s {
            let w = UIWindow(windowScene: s)
            w.windowLevel = .alert + 1
            w.overrideUserInterfaceStyle = .dark
            let host = UIHostingController(rootView: PrivacyCover().preferredColorScheme(.dark))
            host.view.backgroundColor = UIColor(PV.iconTile)
            w.rootViewController = host
            window = w
        }
        window?.isHidden = false
    }

    static func firstScene() -> UIWindowScene? {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
    }
}

/// The stored device couldn't be loaded for a reason that may pass (P78A-6): nothing was deleted.
struct LoadFailedView: View {
    @EnvironmentObject var session: VaultSession
    let text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            PVAttentionGlyph(size: 40, cut: PV.bg)
            Text("Can't load this device").pvTitle(28, relativeTo: .title)
            Text(text).foregroundStyle(PV.textMuted).fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button("Try again") { session.reload() }.pvButton()
        }
        .padding(.horizontal, 24).padding(.top, 56).padding(.bottom, 24)
        .frame(maxWidth: 560)
    }
}

/// The stored device's key is gone for good (`VaultPhase.keyGone`): nothing was deleted, and only
/// the confirmed forget wipes (D106; api.md §4.10).
struct KeyGoneView: View {
    @EnvironmentObject var session: VaultSession
    @State private var confirmForget = false

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            PVAttentionGlyph(size: 40, cut: PV.bg)
            Text("This \(DeviceWord.name)'s key is no longer usable").pvTitle(28, relativeTo: .title)
            Text("The key that identifies this \(DeviceWord.name) to your vault was deleted or invalidated (a change of the Face ID or Touch ID enrolment can do that). Nothing was deleted. To use the vault here again, forget this \(DeviceWord.name) and set it up as a new one.")
                .foregroundStyle(PV.textMuted).fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button("Try again") { session.reload() }.pvButton(.secondary)
            Button("Forget this \(DeviceWord.name)…") { confirmForget = true }.pvButton(.danger)
        }
        .padding(.horizontal, 24).padding(.top, 56).padding(.bottom, 24)
        .frame(maxWidth: 560)
        .confirmationDialog("Forget this \(DeviceWord.name)?", isPresented: $confirmForget, titleVisibility: .visible) {
            Button("Forget this \(DeviceWord.name)", role: .destructive) { session.wipeLocal() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(VaultSession.forgetWarning(serverClaimed: false, keyGone: true))
        }
    }
}

struct UnsupportedView: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PVDangerGlyph(size: 40)
            Text("This device has no Secure Enclave.").pvTitle(24, relativeTo: .title2)
            Text("Password Vault keeps its device key in the Secure Enclave and can't run without it.")
                .foregroundStyle(PV.textMuted)
            Spacer()
        }
        .padding(24)
    }
}

struct RootView: View {
    @EnvironmentObject var session: VaultSession
    @ObservedObject private var connection = Connection.shared
    /// "Stop and check on a computer" on the restore screen: hidden until the next alarm.
    @State private var restoreDeferred = false

    var body: some View {
        Group {
            switch session.phase {
            case let .loadFailed(text): LoadFailedView(text: text)
            case .keyGone: KeyGoneView()
            case .noAccount: OnboardingView()
            case .locked:
                // api.md §2 check (3): nothing reaches the server without the tunnel, and a locked
                // vault can't open without the server, so this replaces the unlock screen.
                if connection.state == .tailscaleOff {
                    TailscaleView()
                } else {
                    UnlockView()
                }
            case .unlocked:
                if session.restorePending, !restoreDeferred {
                    // api.md §5.2a: a sync refused a restored server; acknowledge (RESTORE + key).
                    NavigationStack { RestoreView(onStop: { restoreDeferred = true }) }
                } else {
                    MainView()
                        .safeAreaInset(edge: .top) {
                            if session.restorePending {
                                // Deferred with "Stop and check on a computer": stays visible.
                                RestoreDeferredBanner { restoreDeferred = false }
                            }
                        }
                }
            }
        }
        .onChange(of: session.restorePending) { _, pending in if pending { restoreDeferred = false } }
        // Item icons (data-model §17) live in RAM for one unlock only.
        .onChange(of: session.lockGeneration) { _, _ in ItemIconCache.shared.clear() }
        .onChange(of: session.alarm) { _, _ in restoreDeferred = false }
        .alert("Vault alarm", isPresented: Binding(get: { session.alarm != nil && !session.restorePending },
                                                   set: { if !$0 { session.alarm = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(session.alarm ?? "")
        }
        .task { Connection.shared.check() }
    }
}

/// While a restore acknowledgement was put off: syncing stays stopped until it is acknowledged.
struct RestoreDeferredBanner: View {
    let review: () -> Void
    var body: some View {
        HStack(spacing: 10) {
            PVAttentionGlyph(size: 14, cut: PV.attentionBg)
            Text("Server restored from a backup: syncing is stopped.").font(PVType.sans(14, relativeTo: .subheadline))
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("Review", action: review).pvButton(.link, fullWidth: false)
        }
        .padding(.horizontal, 16)
        .background(PV.attentionBg)
        .overlay(alignment: .bottom) { Rectangle().fill(PV.attentionBorder).frame(height: 1) }
        .accessibilityElement(children: .combine)
    }
}

/// Compatibility names for the places that still ask for the old palette (now system C).
enum Theme {
    static var background: Color { PV.bg }
    static var surface: Color { PV.surface }
    static var accent: Color { PV.accentHover }
    static var secondaryText: Color { PV.textMuted }
    static var danger: Color { PV.danger }
}

/// The window to anchor the native security-key prompt on.
@MainActor
func keyWindow() -> UIWindow {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    return scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? scenes.first?.windows.first ?? UIWindow()
}
