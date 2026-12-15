import Foundation
import UIKit

/// The clock D22's background timer reads (audit run 1, N5): seconds on a monotonic clock that keeps
/// counting while the device sleeps (`CLOCK_MONOTONIC_RAW`, i.e. `mach_continuous_time`) and that the
/// person holding the phone can't set, unlike `Date()` (Settings → Date & Time). Only differences of
/// two readings mean anything.
public enum MonotonicClock {
    public static func now() -> TimeInterval {
        TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000
    }
}

/// D22 on mobile: lock after 1 minute in the background (adjustable), and the app-switcher
/// snapshot is covered while inactive. The master password again after 14 days or a restart is
/// enforced by the core/server (`mp_required`) and the quick-unlock record (`not_after`, boot id).
public struct LockPolicy: Equatable {
    /// Seconds in the background before the vault locks (D22 default 60).
    public var backgroundLockSeconds: TimeInterval
    public static let `default` = LockPolicy(backgroundLockSeconds: 60)

    public init(backgroundLockSeconds: TimeInterval) {
        self.backgroundLockSeconds = backgroundLockSeconds
    }

    /// Whether a vault that went to the background at `since` must be locked at `now`, both read
    /// from [`MonotonicClock`]. A clock that went backwards locks (fail safe).
    public func shouldLock(backgroundedAt since: TimeInterval?, now: TimeInterval) -> Bool {
        guard let since else { return false }
        return now < since || now - since >= backgroundLockSeconds
    }
}

/// Tracks background time and fires `onLock` (D22). The app calls `didEnterBackground` /
/// `willEnterForeground` from its scene phase; a timer also locks while the app keeps running in
/// the background (e.g. a ceremony sheet), and the foreground check covers a suspended process.
/// Background time is measured on [`MonotonicClock`] (audit run 1, N5).
public final class LockTimer {
    public var policy: LockPolicy
    public private(set) var backgroundedAt: TimeInterval?
    private var timer: Timer?
    private let onLock: () -> Void
    private let clock: () -> TimeInterval

    public init(
        policy: LockPolicy = .default,
        clock: @escaping () -> TimeInterval = MonotonicClock.now,
        onLock: @escaping () -> Void
    ) {
        self.policy = policy
        self.clock = clock
        self.onLock = onLock
    }

    public func didEnterBackground() {
        backgroundedAt = clock()
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: policy.backgroundLockSeconds, repeats: false) { [weak self] _ in
            self?.fire()
        }
    }

    /// Returns true when it locked.
    @discardableResult
    public func willEnterForeground() -> Bool {
        timer?.invalidate()
        timer = nil
        defer { backgroundedAt = nil }
        if policy.shouldLock(backgroundedAt: backgroundedAt, now: clock()) {
            onLock()
            return true
        }
        return false
    }

    func fire() {
        timer = nil
        if backgroundedAt != nil { onLock() }
    }

    public func cancel() {
        timer?.invalidate()
        timer = nil
        backgroundedAt = nil
    }
}

/// D22: a copied secret expires after 30 s and never leaves the device (no Universal Clipboard).
public struct ClipboardPolicy: Equatable {
    public var lifetime: TimeInterval = 30
    public var localOnly = true
    public static let `default` = ClipboardPolicy()

    public init() {}

    /// The `UIPasteboard.setItems` options for a copy at `now`.
    public func options(now: Date) -> [UIPasteboard.OptionsKey: Any] {
        [.expirationDate: now.addingTimeInterval(lifetime), .localOnly: localOnly]
    }
}

public enum Clipboard {
    /// Copies a secret with the D22 options. The value isn't kept anywhere else.
    public static func copySecret(_ value: String, policy: ClipboardPolicy = .default, pasteboard: UIPasteboard = .general) {
        pasteboard.setItems([[UIPasteboard.typeAutomatic: value]], options: policy.options(now: Date()))
    }
}

/// Settings shared by the app and the extension (app group defaults; standard defaults in an
/// unsigned simulator build). Nothing secret.
public final class VaultSettings {
    public static let shared = VaultSettings()
    let defaults: UserDefaults

    public init(defaults: UserDefaults? = nil) {
        self.defaults = defaults ?? AppConfig.appGroup.flatMap { UserDefaults(suiteName: $0) } ?? .standard
    }

    enum K: String {
        case identityStore = "identity-store-enabled"
        case backgroundLock = "background-lock-seconds"
        case quickUnlock = "quick-unlock-enabled"
        case ceremonyFallback = "ceremony-fallback"
        case theme
    }

    /// The account theme (data-model §2.9) as the vault last said, for screens before an unlock
    /// (the app's lock screen and onboarding, the AutoFill extension). Non-secret. The stored
    /// string is untrusted input: it is only read back through the core's `themeFromCache`
    /// (anything but an exact known id, or nothing, is graphite).
    public var cachedTheme: ThemeId {
        themeFromCache(value: defaults.string(forKey: K.theme.rawValue))
    }

    /// Caches `theme` (the app, after an unlock / sync / a saved choice); `nil` forgets it.
    public func cacheTheme(_ theme: ThemeId?) {
        if let theme {
            defaults.set(themeCacheValue(theme: theme), forKey: K.theme.rawValue)
        } else {
            defaults.removeObject(forKey: K.theme.rawValue)
        }
    }

    /// D40: register QuickType identities only after the owner verified on the device that iOS
    /// doesn't match more broadly than exact host. **Default off.**
    public var identityStoreEnabled: Bool {
        get { defaults.bool(forKey: K.identityStore.rawValue) }
        set { defaults.set(newValue, forKey: K.identityStore.rawValue) }
    }

    public var lockPolicy: LockPolicy {
        get {
            let s = defaults.double(forKey: K.backgroundLock.rawValue)
            return s > 0 ? LockPolicy(backgroundLockSeconds: s) : .default
        }
        set { defaults.set(newValue.backgroundLockSeconds, forKey: K.backgroundLock.rawValue) }
    }

    /// Face ID quick unlock after the first MP unlock (default on).
    public var quickUnlockEnabled: Bool {
        get { defaults.object(forKey: K.quickUnlock.rawValue) as? Bool ?? true }
        set { defaults.set(newValue, forKey: K.quickUnlock.rawValue) }
    }

    /// Use the browser-sheet handoff (`ASWebAuthenticationSession` on the server's `/ceremony`
    /// page) for YubiKey ceremonies instead of the native prompt (api.md §4.5 "iOS fallback").
    /// Default **off**: the native prompt is primary (D29); the user turns this on only if the B-1
    /// spike shows `?mode=developer` failing on their phone.
    public var ceremonyFallback: Bool {
        get { defaults.bool(forKey: K.ceremonyFallback.rawValue) }
        set { defaults.set(newValue, forKey: K.ceremonyFallback.rawValue) }
    }
}
