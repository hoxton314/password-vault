import LocalAuthentication
import SwiftUI
import VaultKit

/// M-iPhone "Locked · Face ID": Face ID quick unlock when a record exists for this boot (api.md
/// §4.6), else the master password ("Use master password" shows the field either way).
struct UnlockView: View {
    @EnvironmentObject var session: VaultSession
    @StateObject private var busy = Busy()
    @State private var mp = ""
    @State private var triedQuick = false
    @State private var showPassword = false
    @State private var reenrol: String?
    /// The `reenrol` text rests on the server's unauthenticated answer (`signedOutByServerClaim`).
    @State private var serverClaimed = false
    @State private var confirmForget = false
    @FocusState private var mpFocused: Bool

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                PVMark(size: 72)
                    .padding(.top, 80)
                Text("Locked").pvTitle(26, relativeTo: .title).accessibilityAddTraits(.isHeader)
                if let s = session.status {
                    Text("\(s.username) · \(s.deviceName)").font(PVType.sans(15, relativeTo: .subheadline))
                        .foregroundStyle(PV.textMuted)
                }
                Spacer(minLength: 40)
                VStack(spacing: 12) {
                    if showPassword || !session.canQuickUnlock {
                        PVField("Master password", focused: mpFocused, mono: true) {
                            SecureField("", text: $mp)
                                .textContentType(.password)
                                .pvMono(17, .medium)
                                .focused($mpFocused)
                                .submitLabel(.go)
                                .onSubmit { unlock() }
                        }
                        Button("Unlock") { unlock() }.pvButton().disabled(busy.running || mp.isEmpty)
                        if session.canQuickUnlock {
                            Button("Unlock with \(Biometry.name)") { showPassword = false; quick() }
                                .pvButton(.link).disabled(busy.running)
                        }
                    } else {
                        Button("Unlock with \(Biometry.name)") { quick() }.pvButton().disabled(busy.running)
                        Button("Use master password") { showPassword = true; mpFocused = true }.pvButton(.link)
                    }
                    ErrorLine(text: busy.error)
                    if busy.running { ProgressView().tint(PV.textMuted) }
                    if let reenrol {
                        VStack(spacing: 8) {
                            Text(reenrol).font(PVType.sans(14)).multilineTextAlignment(.center)
                            // Never a wipe on one tap (audit run 2, D105 (g)): the dialog below confirms.
                            Button("Forget this \(DeviceWord.name)…") { confirmForget = true }.pvButton(.danger)
                        }
                    }
                    ConnectionLine(trailing: dueText)
                        .padding(.top, 4)
                }
            }
            .padding(.horizontal, 24).padding(.bottom, 24)
            .frame(maxWidth: 480)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .confirmationDialog("Forget this \(DeviceWord.name)?", isPresented: $confirmForget, titleVisibility: .visible) {
            Button("Forget this \(DeviceWord.name)", role: .destructive) { session.wipeLocal() }
            Button("Cancel", role: .cancel) {}
        } message: {
            // Every other cause of the offer is a lost or changed device key.
            Text(VaultSession.forgetWarning(serverClaimed: serverClaimed, keyGone: !serverClaimed))
        }
        .task {
            await session.refreshStatus()
            // Offer Face ID at once, the way the system apps do.
            if !triedQuick, session.canQuickUnlock {
                triedQuick = true
                quick()
            }
        }
    }

    /// "master password due in 9 days" from the quick-unlock record's `not_after`.
    var dueText: String? {
        guard let due = session.masterPasswordDue else { return nil }
        return "master password due \(DueFormat.relative(due))"
    }

    func quick() {
        busy.run {
            do {
                try await session.quickUnlock()
            } catch {
                if case let .reenrol(t) = VaultSession.reaction(error) {
                    reenrol = t
                    // Once a server-claimed sign-out was seen, its warning stays.
                    if VaultSession.signedOutByServerClaim(error) { serverClaimed = true }
                }
                if case .needMasterPassword = VaultSession.reaction(error) { showPassword = true }
                throw error
            }
        }
    }

    func unlock() {
        let pw = mp
        mp = ""
        busy.run {
            do {
                try await session.unlockWithPassword(pw)
            } catch {
                if case let .reenrol(t) = VaultSession.reaction(error) {
                    reenrol = t
                    // Once a server-claimed sign-out was seen, its warning stays.
                    if VaultSession.signedOutByServerClaim(error) { serverClaimed = true }
                }
                throw error
            }
        }
    }
}

/// The biometry this device has, for button titles ("Face ID" on iPhones, "Touch ID" on some iPads).
enum Biometry {
    static var name: String {
        let c = LAContext()
        _ = c.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch c.biometryType {
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return "Face ID"
        }
    }
}

/// "in 9 days", "in 5 h", "now".
enum DueFormat {
    static func relative(_ date: Date, now: Date = Date()) -> String {
        let s = date.timeIntervalSince(now)
        if s <= 0 { return "now" }
        let days = Int(s / 86400)
        if days >= 2 { return "in \(days) days" }
        let hours = Int(s / 3600)
        if hours >= 1 { return "in \(hours) h" }
        return "in \(max(1, Int(s / 60))) min"
    }

    /// "21 h 14 m" (the recovery banner's countdown).
    static func countdown(to date: Date, now: Date = Date()) -> String {
        let s = max(0, Int(date.timeIntervalSince(now)))
        let d = s / 86400, h = (s % 86400) / 3600, m = (s % 3600) / 60
        if d > 0 { return "\(d) d \(h) h" }
        return "\(h) h \(m) m"
    }
}
