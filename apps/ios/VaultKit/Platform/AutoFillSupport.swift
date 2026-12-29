import AuthenticationServices
import Foundation
import os

/// iOS service identifiers → the core matcher's context (url-matching §7.3). The matcher does the
/// rest (exact host by default, D7).
public enum ServiceMatch {
    public static func context(_ id: ASCredentialServiceIdentifier) -> MatchContext {
        .iosService(isUrl: id.type == .URL, identifier: id.identifier)
    }

    /// Candidates for a list of identifiers, first identifier with matches wins; iOS hands the
    /// most specific one first. Items that are `copy_only` or siblings come back flagged; the UI
    /// never fills those automatically.
    public static func candidates(client: VaultClient, for ids: [ASCredentialServiceIdentifier]) async throws -> (FillCandidates, ASCredentialServiceIdentifier)? {
        for id in ids {
            let c = try await client.fillCandidates(context: context(id))
            if !c.items.isEmpty { return (c, id) }
        }
        return nil
    }

    /// A QuickType fill re-checked (review P78A-11): the stored identity's item must still be a
    /// **flag-free match** for the identity's own service identifier under the core matcher (its
    /// URLs may have been edited elsewhere since the index was built). Anything else: the sheet.
    public static func stillMatches(client: VaultClient, itemId: String, service: ASCredentialServiceIdentifier) async -> Bool {
        guard let c = try? await client.fillCandidates(context: context(service)) else { return false }
        return c.outcome.matches.contains { $0.itemId == itemId && $0.flags.isEmpty }
    }
}

/// The QuickType index (`ASCredentialIdentityStore`, D20/D45) under the url-matching §7.3 gate:
/// the setting defaults to **off** (D40) until the owner has run the on-device test in the README.
/// When on, the **core** decides what may be registered (`iosQuicktypeIdentities`, review P78A-2):
/// only `https` `host` entries on unique, non-port-strict hostnames named by one item, never D24
/// items, never IP literals, `.local` / `.lan` / single-label hosts, `host+port`, `domain`,
/// `prefix` or `regex` entries (a `.domain` identifier has no port and no scheme).
public enum IdentityIndex {
    /// iOS may hand over IDNA deviations folded (DC-17, url-matching §7.4): until the owner's
    /// measurement shows it doesn't, hosts with `ss` or an `xn--` label aren't registered.
    public static let foldsIdnaDeviations = true

    /// What may be registered, decided by the core.
    public static func eligible(_ ids: [CredentialIdentity]) -> [QuickTypeIdentity] {
        iosQuicktypeIdentities(identities: ids, foldsIdnaDeviations: foldsIdnaDeviations)
    }

    /// Password identities for the store: `.domain` service identifiers (the host the core
    /// normalised), record id = the item id, so `provideCredentialWithoutUserInteraction` gets the
    /// item back.
    public static func passwordIdentities(_ ids: [QuickTypeIdentity]) -> [ASPasswordCredentialIdentity] {
        ids.map { id in
            ASPasswordCredentialIdentity(
                serviceIdentifier: ASCredentialServiceIdentifier(identifier: id.domain, type: .domain),
                user: id.username,
                recordIdentifier: id.itemId
            )
        }
    }

    /// Everything registered, passwords then passkeys (D45: passkey identities ride on the same D40
    /// setting; D24 logins are never registered, url-matching §7.3).
    public static func storeEntries(passwords: [QuickTypeIdentity], passkeys: [PasskeyIdentity]) -> [ASCredentialIdentity] {
        passwordIdentities(passwords) + PasskeyIdentities.identities(passkeys)
    }

    /// Replaces the whole index after a sync. With the setting off it always empties the store,
    /// whatever iOS reports about the provider (turning it off must remove what was registered).
    public static func refresh(client: VaultClient, settings: VaultSettings = .shared) async {
#if !PVAULT_PERSONAL
        let store = ASCredentialIdentityStore.shared
        guard settings.identityStoreEnabled else {
            try? await store.removeAllCredentialIdentities()
            return
        }
        guard await store.state().isEnabled else { return }
        do {
            let all = try await client.credentialIdentities()
            let passkeys = try await client.allPasskeyRefs()
            let entries = storeEntries(passwords: eligible(all), passkeys: passkeys)
            try await store.replaceCredentialIdentities(entries)
            Log.autofill.info("identity store: \(entries.count, privacy: .public) of \(all.count + passkeys.count, privacy: .public)")
        } catch {
            Log.autofill.error("identity store refresh failed")
        }
#endif
    }

    /// Sign-out, lock-out, or the setting turned off.
    public static func clear() async {
#if !PVAULT_PERSONAL
        try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
#endif
    }
}

/// The url-matching §8 flags as the extension's list shows them (the reason, never hidden).
public enum MatchFlags {
    /// A short reason for each flag the matcher set (empty for a plain match).
    public static func reasons(_ flags: [String]) -> [String] {
        flags.map { f in
            switch f {
            case "copy_only": return "copy only: this site's name may be a look-alike"
            case "non_unique_host": return "local address: the same name can be another device on another network"
            case "insecure_page": return "the page isn't https"
            case "app_unpinned": return "app not pinned to its signing certificate"
            case "cross_origin_frame": return "asked from an embedded frame"
            case "possibly_framed": return "the page may be framed"
            default: return f.replacingOccurrences(of: "_", with: " ")
            }
        }
    }

    /// The host a service identifier names (`.domain`: itself; `.URL`: its host), for the sibling
    /// confirmation.
    public static func host(of id: ASCredentialServiceIdentifier) -> String {
        if id.type == .URL, let h = URLComponents(string: id.identifier)?.host { return h }
        return id.identifier
    }
}

// MARK: - Memory measurement (PLAN §4: the extension's memory limit)

/// Memory numbers for the Argon2id measurement (crypto §11, client-platforms A1): what the process
/// may still allocate before jetsam (`os_proc_available_memory`) and its footprint as jetsam counts
/// it (`phys_footprint`, task_info TASK_VM_INFO).
public struct MemorySample: Equatable, CustomStringConvertible {
    public var available: UInt64
    public var footprint: UInt64

    public static func now() -> MemorySample {
        MemorySample(available: UInt64(os_proc_available_memory()), footprint: physFootprint())
    }

    static func physFootprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return kr == KERN_SUCCESS ? info.phys_footprint : 0
    }

    public var description: String {
        "footprint \(footprint / 1_048_576) MiB, available \(available / 1_048_576) MiB"
    }
}

/// Samples memory every 5 ms while `work` runs and reports before / peak / after. Used by the
/// DEBUG measurement (extension) and the simulator test.
public struct MemoryReport: Equatable, CustomStringConvertible {
    public var before: MemorySample
    public var peakFootprint: UInt64
    public var minAvailable: UInt64
    public var after: MemorySample
    public var seconds: Double

    public var description: String {
        String(format: "before: %@\npeak footprint: %llu MiB (+%llu)\nmin available: %llu MiB\nafter: %@\ntime: %.2f s",
               before.description, peakFootprint / 1_048_576,
               (peakFootprint &- before.footprint) / 1_048_576, minAvailable / 1_048_576, after.description, seconds)
    }

    public static func measure(_ work: () async throws -> Void) async rethrows -> MemoryReport {
        let before = MemorySample.now()
        let peak = PeakTracker(before)
        let sampler = Thread { peak.run() }
        sampler.start()
        let t0 = Date()
        defer { peak.stop() }
        try await work()
        let secs = Date().timeIntervalSince(t0)
        peak.stop()
        let (pf, ma) = peak.result
        return MemoryReport(before: before, peakFootprint: pf, minAvailable: ma, after: .now(), seconds: secs)
    }
}

final class PeakTracker: @unchecked Sendable {
    private let lock = NSLock()
    private var peak: UInt64
    private var minAvail: UInt64
    private var running = true

    init(_ s: MemorySample) {
        peak = s.footprint
        minAvail = s.available
    }

    func run() {
        while true {
            let s = MemorySample.now()
            lock.lock()
            peak = max(peak, s.footprint)
            minAvail = min(minAvail, s.available)
            let go = running
            lock.unlock()
            if !go { return }
            usleep(5000)
        }
    }

    func stop() {
        lock.lock(); running = false; lock.unlock()
    }

    var result: (UInt64, UInt64) {
        lock.lock(); defer { lock.unlock() }
        return (peak, minAvail)
    }
}
