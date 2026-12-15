import Foundation
import os

/// Logging for the app and the extension. **Never log a secret** (master password, item values,
/// kits, tokens, key material): pass only codes and counts, and keep every interpolation
/// `privacy: .public` only for values that are known to be non-secret (error codes, counts).
public enum Log {
    public static let app = Logger(subsystem: AppConfig.appId, category: "app")
    public static let keys = Logger(subsystem: AppConfig.appId, category: "keys")
    public static let autofill = Logger(subsystem: AppConfig.appId, category: "autofill")
    public static let webauthn = Logger(subsystem: AppConfig.appId, category: "webauthn")
}

/// base64url without padding (WebAuthn's JSON forms, api.md §1).
public enum Base64URL {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ text: String) -> Data? {
        // Only the base64url alphabet; standard base64's `+` `/` `=` are refused.
        guard text.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else {
            return nil
        }
        var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let rem = s.count % 4
        if rem == 1 { return nil }
        if rem > 0 { s += String(repeating: "=", count: 4 - rem) }
        return Data(base64Encoded: s)
    }
}

/// Where the app and the extension keep what they share, read from Info.plist (set from
/// Config/Base.xcconfig). In an unsigned simulator build there is no team prefix, so the shared
/// keychain group can't be used: the items then live in the process's default group (the app's
/// tests and the app itself; the extension can't be exercised without signing anyway).
public enum AppConfig {
    /// The deployment profile (Rust/Profile.xcconfig, written by scripts/build-rust.sh from
    /// deploy/profile.env; docs/SELF-HOSTING.md), through Info.plist. The same values are compiled
    /// into the Rust core; the placeholders mean a build that reaches no server.
    public static var serverHost: String {
        nonEmpty(Bundle.main.object(forInfoDictionaryKey: "PvaultServerHost") as? String) ?? "vault.example.com"
    }

    /// The server's Tailscale IPv4 and IPv6 addresses (api.md §2, TM-R34).
    public static var serverAddresses: [String] {
        [
            nonEmpty(Bundle.main.object(forInfoDictionaryKey: "PvaultServerIPv4") as? String) ?? "100.64.0.10",
            nonEmpty(Bundle.main.object(forInfoDictionaryKey: "PvaultServerIPv6") as? String) ?? "fd7a:115c:a1e0::a",
        ]
    }

    /// The bundle id prefix (`PVAULT_APP_ID` of the profile): keychain service, key namespace, logs.
    public static var appId: String {
        nonEmpty(Bundle.main.object(forInfoDictionaryKey: "PvaultAppId") as? String) ?? "org.example.pvault"
    }

    public static var appGroup: String? {
        nonEmpty(Bundle.main.object(forInfoDictionaryKey: "PvaultAppGroup") as? String)
    }

    /// `<TeamID>.<prefix>.shared` when signed with a team, else nil.
    public static var keychainGroup: String? {
        guard let g = nonEmpty(Bundle.main.object(forInfoDictionaryKey: "PvaultKeychainGroup") as? String) else {
            return nil
        }
        return hasTeamPrefix(g) ? g : nil
    }

    /// A Team ID is 10 of `A-Z0-9`, followed by a dot.
    public static func hasTeamPrefix(_ group: String) -> Bool {
        let parts = group.split(separator: ".", maxSplits: 1)
        guard parts.count == 2, parts[0].count == 10 else { return false }
        return parts[0].allSatisfy { ($0.isUppercase || $0.isNumber) && $0.isASCII }
    }

    /// The commit this build was made from (`PvaultBuildCommit` in Info.plist, from
    /// `Rust/BuildInfo.xcconfig` written by `scripts/build-rust.sh`; `-dirty` = uncommitted
    /// changes), shown in Settings (TM-R49).
    public static var buildCommit: String {
        nonEmpty(Bundle.main.object(forInfoDictionaryKey: "PvaultBuildCommit") as? String) ?? "unknown"
    }

    public static var appVersion: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.0.0"
    }

    /// The software key fallback is allowed only in DEBUG simulator builds (see `KeyBacking`).
    public static var isDebugSimulator: Bool {
        #if DEBUG && targetEnvironment(simulator)
            return true
        #else
            return false
        #endif
    }

    static func nonEmpty(_ s: String?) -> String? {
        guard let s, !s.isEmpty, !s.hasPrefix("$(") else { return nil }
        return s
    }
}

/// The current time in ms since the epoch (the FFI's clock unit).
public func nowMs() -> UInt64 {
    UInt64(Date().timeIntervalSince1970 * 1000)
}
