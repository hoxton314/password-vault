import Foundation
import Security

/// What the app and the extension persist (D3: no secrets on disk). Every value is a keychain
/// generic password, `ThisDeviceOnly` (never in a backup, never on another device), in the shared
/// access group so the extension reads what the app wrote:
///
/// | key | what | secret? |
/// |---|---|---|
/// | `device-state` | `VaultClient.deviceState()` bytes: non-secret state + a KEK-wrapped key blob | no |
/// | `quick-unlock` | the crypto §8.3 record (`sealLocalUnlock`): ciphertext + SE-wrapped key | no (wrapped) |
/// | `pending-device-id` | a recovery started on this device (`SetupSession.deviceId()`) | no |
/// | `recovery-started` | the `RecoveryStartedInfo` of that recovery, JSON | no |
public protocol KeychainStore: AnyObject {
    func get(_ key: String) throws -> Data?
    func set(_ key: String, _ value: Data) throws
    func delete(_ key: String) throws
}

public enum KeychainError: Error, Equatable {
    /// `OSStatus` of the failing call (no values).
    case status(OSStatus)
}

/// Keychain generic passwords under one service.
public final class SystemKeychain: KeychainStore {
    public let service: String
    public let accessGroup: String?
    /// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: readable while the device is unlocked (the
    /// app and the extension only run then), never synced or backed up.
    let accessible = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

    public init(service: String = AppConfig.appId, accessGroup: String? = AppConfig.keychainGroup) {
        self.service = service
        self.accessGroup = accessGroup
    }

    func base(_ key: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    public func get(_ key: String) throws -> Data? {
        var q = base(key)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecItemNotFound { return nil }
        guard st == errSecSuccess else { throw KeychainError.status(st) }
        return out as? Data
    }

    public func set(_ key: String, _ value: Data) throws {
        let q = base(key)
        let attrs: [String: Any] = [
            kSecValueData as String: value,
            kSecAttrAccessible as String: accessible,
        ]
        var st = SecItemUpdate(q as CFDictionary, attrs as CFDictionary)
        if st == errSecItemNotFound {
            var add = q
            add.merge(attrs) { $1 }
            st = SecItemAdd(add as CFDictionary, nil)
        }
        guard st == errSecSuccess else { throw KeychainError.status(st) }
    }

    public func delete(_ key: String) throws {
        let st = SecItemDelete(base(key) as CFDictionary)
        guard st == errSecSuccess || st == errSecItemNotFound else { throw KeychainError.status(st) }
    }
}

/// An in-memory store for tests and previews.
public final class MemoryKeychain: KeychainStore {
    var values: [String: Data] = [:]
    public init() {}
    public func get(_ key: String) throws -> Data? { values[key] }
    public func set(_ key: String, _ value: Data) throws { values[key] = value }
    public func delete(_ key: String) throws { values[key] = nil }
}

/// Typed access to the persisted values (keys above).
public final class VaultStore {
    public enum Key: String, CaseIterable {
        case deviceState = "device-state"
        case quickUnlock = "quick-unlock"
        case pendingDeviceId = "pending-device-id"
        case recoveryStarted = "recovery-started"
    }

    let kc: KeychainStore
    public init(_ kc: KeychainStore = SystemKeychain()) { self.kc = kc }

    public var deviceState: Data? { (try? kc.get(Key.deviceState.rawValue)) ?? nil }
    public func saveDeviceState(_ d: Data) throws { try kc.set(Key.deviceState.rawValue, d) }

    public var quickUnlockRecord: Data? { (try? kc.get(Key.quickUnlock.rawValue)) ?? nil }
    public func saveQuickUnlock(_ d: Data) throws { try kc.set(Key.quickUnlock.rawValue, d) }
    public func deleteQuickUnlock() { try? kc.delete(Key.quickUnlock.rawValue) }

    public var pendingDeviceId: Data? { (try? kc.get(Key.pendingDeviceId.rawValue)) ?? nil }
    public func savePendingDeviceId(_ d: Data) throws { try kc.set(Key.pendingDeviceId.rawValue, d) }

    public var recoveryStarted: Data? { (try? kc.get(Key.recoveryStarted.rawValue)) ?? nil }
    public func saveRecoveryStarted(_ d: Data) throws { try kc.set(Key.recoveryStarted.rawValue, d) }

    public func clearRecovery() {
        try? kc.delete(Key.pendingDeviceId.rawValue)
        try? kc.delete(Key.recoveryStarted.rawValue)
    }

    /// Sign-out / revoked / key invalidated: forget everything this device stored.
    public func wipe() {
        for k in Key.allCases { try? kc.delete(k.rawValue) }
    }
}
