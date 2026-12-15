package org.example.pvault.session

import android.security.keystore.KeyProperties
import org.example.pvault.ffi.ActionBoard
import org.example.pvault.ffi.ActionInfo
import org.example.pvault.ffi.androidKeyEvidenceJson
import org.example.pvault.ffi.approvalCodeNormalise
import org.example.pvault.ffi.cleanDisplayText
import org.example.pvault.ffi.pinnedAddresses
import org.example.pvault.ffi.routeCheck
import org.example.pvault.ffi.serverPinned
import org.example.pvault.passkey.Json
import org.example.pvault.platform.ApprovalKeyPolicy
import org.example.pvault.platform.PendingApprovalKey
import org.example.pvault.platform.VpnRoute
import org.example.pvault.platform.VpnRouteDecision
import org.example.pvault.ui.ApprovalText
import org.example.pvault.ui.KeylessBannerText
import org.example.pvault.ui.RecoveryCancel
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** IP-6: keyless mode on Android (approval key, D89 banners, route check without a pin). */
class KeylessTest {
    private fun action(
        kind: String = "revoke",
        state: String = "pending",
        open: Boolean = true,
        startedHere: Boolean = false,
        canCancel: Boolean = false,
        frozenClaim: Boolean = false,
        endReason: String? = null,
        summary: String = "{}",
        id: Byte = 1,
    ) = ActionInfo(
        actionId = ByteArray(16) { id }, kind = kind, state = state, target = null,
        startedAtMs = 1, notBeforeMs = 2, claimUntilMs = null, startedByName = "Laptop", startedByPlatform = "linux",
        summaryJson = summary, open = open, startedHere = startedHere, canCancel = canCancel, canFinish = false,
        frozenClaim = frozenClaim, endReason = endReason, endedAtMs = if (open) null else 3,
    )

    @Test
    fun approvalKeyIsPerUseBiometricOrCredential() {
        // crypto §26.5 Android row: timeout 0, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL.
        assertEquals(0, ApprovalKeyPolicy.KEY_AUTH_TIMEOUT_S)
        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL, ApprovalKeyPolicy.KEY_AUTH_TYPES)
        assertEquals("secp256r1", ApprovalKeyPolicy.CURVE)
        assertTrue(ApprovalKeyPolicy.aliasFor(7).startsWith(ApprovalKeyPolicy.ALIAS_PREFIX))
    }

    @Test
    fun pendingKeyRoundTripsAndSettles() {
        val p = PendingApprovalKey("pvault.approval.7", Keyless.hex(ByteArray(16) { 5 }))
        assertEquals(p, PendingApprovalKey.decode(p.encode()))
        assertNull(PendingApprovalKey.decode("only-one-part"))
        val mine = { state: String -> listOf(action(kind = "approval_key", state = state, id = 5)) }
        assertEquals(ApprovalKeySettle.Outcome.PROMOTE, ApprovalKeySettle.of(p, mine("applied")))
        assertEquals(ApprovalKeySettle.Outcome.DROP, ApprovalKeySettle.of(p, mine("cancelled")))
        assertEquals(ApprovalKeySettle.Outcome.DROP, ApprovalKeySettle.of(p, mine("expired")))
        assertEquals(ApprovalKeySettle.Outcome.WAIT, ApprovalKeySettle.of(p, mine("pending")))
        // Another action, or none: wait.
        assertEquals(ApprovalKeySettle.Outcome.WAIT, ApprovalKeySettle.of(p, listOf(action(state = "applied", id = 6))))
    }

    @Test
    fun d89StatesAreShownFromTheLibraryFlags() {
        // D89 item 3: a key add cancels open actions.
        val keyAdded = action(state = "cancelled", open = false, endReason = "key_added")
        assertEquals("Cancelled, key added", ActionText.state(keyAdded))
        assertTrue(ActionText.note(keyAdded)!!.startsWith("Cancelled because a security key was added"))
        // D89 item 2: this phone's claim expired because it was frozen.
        val frozen = action(kind = "mp_change", state = "expired", open = false, startedHere = true, endReason = "frozen")
        assertEquals("Expired, frozen", ActionText.state(frozen))
        assertTrue(ActionText.note(frozen)!!.contains("removing this phone"))
        // An open claim of a frozen phone.
        assertTrue(ActionText.note(action(kind = "mp_change", startedHere = true, frozenClaim = true))!!.contains("can't finish"))
        assertNull(ActionText.note(action()))
        assertEquals("Pending", ActionText.state(action()))
    }

    @Test
    fun summariesUseTheServerSummary() {
        assertEquals("remove device Old phone", ActionText.summary(action(summary = """{"device_name":"Old phone"}""")))
        assertEquals(
            "add security key YubiKey 5 (1a2b 3c4d)",
            ActionText.summary(action(kind = "key_add", summary = """{"model":"YubiKey 5","fingerprint":"1a2b 3c4d"}""")),
        )
        assertEquals("lower the delay to 24 h", ActionText.summary(action(kind = "delay_lower", summary = """{"action_delay_s":86400}""")))
        assertEquals("master password every 90 min", ActionText.summary(action(kind = "policy", summary = """{"mp_max_age_s":5400}""")))
        // Malformed or hostile text: no crash, no control or bidi characters (a line break is a space).
        assertEquals("remove device ?", ActionText.summary(action(summary = "not json")))
        assertEquals("remove device ab ", ActionText.summary(action(summary = "{\"device_name\":\"a\\u202eb\\n\"}")))
    }

    @Test
    fun bannerFollowsTheBoard() {
        val empty = ActionBoard(emptyList(), emptyList(), false)
        assertNull(KeylessBannerText.of(empty, 0))
        assertNull(KeylessBannerText.of(null, 0))
        assertTrue(KeylessBannerText.of(empty, 2)!!.text.startsWith("2 devices waiting"))
        assertTrue(KeylessBannerText.of(ActionBoard(listOf(action()), emptyList(), false), 0)!!.text.startsWith("1 change waiting"))
        val frozen = KeylessBannerText.of(ActionBoard(listOf(action()), emptyList(), true), 3)!!
        assertTrue(frozen.danger && frozen.text.contains("removing this phone"))
    }

    @Test
    fun approvalKeySurvivesBiometricEnrolment() {
        // Review M4 / IP-6 choice 1: the key also allows the screen lock, so a new fingerprint keeps it.
        assertFalse(ApprovalKeyPolicy.INVALIDATED_BY_BIOMETRIC_ENROLMENT)
    }

    @Test
    fun frozenPhoneIsNotOfferedACancel() {
        // Review L6: a frozen phone can't cancel the removal, so the banner doesn't offer it.
        val frozen = KeylessBannerText.of(ActionBoard(emptyList(), emptyList(), true), 0)!!
        assertFalse(frozen.text.contains("see or cancel"))
        assertTrue(frozen.text.contains("another device"))
        assertTrue(KeylessBannerText.FROZEN_LONG.contains("deny"))
    }

    @Test
    fun approvalCardLabelsWhatTheNewDeviceReports() {
        // D94: the name and platform come from the new device; the address is the server's.
        assertTrue(ApprovalText.REPORTED_LABEL.contains("reported by the new device"))
        assertTrue(ApprovalText.FROM_LABEL.contains("network address"))
        assertEquals("Requested A · expires B", ApprovalText.requested("A", "B"))
        assertTrue(ApprovalText.heading("web_login").startsWith("Web sign-in"))
        assertTrue(ApprovalText.codePrompt("100.64.0.10", "Laptop").contains("100.64.0.10"))
    }

    @Test
    fun recoveryCancelOnlyOnAKeyedAccount() {
        // crypto §26.3.2: no Cancel for a kit recovery on a keyless account; unknown mode → hidden.
        assertTrue(RecoveryCancel.offered(false))
        assertFalse(RecoveryCancel.offered(true))
        assertFalse(RecoveryCancel.offered(null))
    }

    @Test
    fun cleanIsTheCoresCleaning() {
        // D95: ActionText.clean is the core's clean_display_text (FFI cleanDisplayText), capped at 200;
        // no list of its own. The full table is tested in pvault-core, pvault-ffi and pvault-wasm.
        val samples = listOf(
            "Alice's phone", "pay\u202Efdp.exe", "a\u2066b\u2069c", "a\u200Bb\u200Cc\u200Dd\u2060e\uFEFFf",
            "l\u200Er\u200Fa\u061C", "c1\u0080\u009F\u007F", "a\u001B]0;x\u0007b", "two\nlines\r\tand\u0085nel",
            "Zażółć 電話 café", "a‐b", "",
        )
        for (s in samples) assertEquals(s, cleanDisplayText(s), ActionText.clean(s))
        // A few cases through the binding: bidi, zero-width and C1 out, ordinary text kept.
        assertEquals("payfdp.exe", ActionText.clean("pay\u202Efdp.exe"))
        assertEquals("abcdef", ActionText.clean("a\u200Bb\u200Cc\u200Dd\u2060e\uFEFFf"))
        assertEquals("c1", ActionText.clean("c1\u0080\u009F\u007F"))
        assertEquals("Zażółć 電話 café", ActionText.clean("Zażółć 電話 café"))
        // The core turns a tab or line break into a space (before D95 this app removed it).
        assertEquals("two lines  and nel", ActionText.clean("two\nlines\r\tand\u0085nel"))
        // The cap applies to the cleaned text.
        assertEquals("n".repeat(200), ActionText.clean("\u202E" + "n".repeat(300)))
    }

    @Test
    fun approvalCodesAreNormalisedByTheLibrary() {
        assertEquals("7Q2M9XKD", approvalCodeNormalise("7q2m-9xkd"))
        assertEquals(approvalCodeNormalise("7Q2M 9XKD"), approvalCodeNormalise("7q2m9xkd"))
    }

    @Test
    fun androidEvidenceIsTheLibrarysFormat() {
        val j = Json.obj(androidKeyEvidenceJson(listOf(byteArrayOf(1, 2), byteArrayOf(3)), listOf(byteArrayOf(4))))
        assertEquals("android-key", j["format"])
        assertEquals(listOf("AQI", "Aw"), j["sign_key_chain"])
        assertEquals(listOf("BA"), j["approval_key_chain"])
        assertFalse(Json.obj(androidKeyEvidenceJson(listOf(byteArrayOf(1)), null)).containsKey("approval_key_chain"))
    }

    @Test
    fun routeCheckWithoutAPin() {
        // api.md §21.3: the library's profile values; no address → route check none.
        assertEquals(serverPinned(), pinnedAddresses().isNotEmpty())
        if (!serverPinned()) assertEquals("none", routeCheck())
        // No pinned address: nothing to check a route for, so the check (never called then) says no.
        assertFalse(VpnRouteDecision.vpnActive(emptyList()) { listOf(VpnRoute(InetAddress.getByName("0.0.0.0"), 0)) })
        // One pinned address (a WireGuard v4 address, vpn:wg0): only it must be routed.
        val wg = listOf(InetAddress.getByName("10.8.0.1"))
        assertTrue(VpnRouteDecision.vpnActive(wg) { listOf(VpnRoute(InetAddress.getByName("10.8.0.0"), 24)) })
        assertFalse(VpnRouteDecision.vpnActive(wg) { listOf(VpnRoute(InetAddress.getByName("10.9.0.0"), 24)) })
        // The words.
        assertEquals("Tailscale", RouteText.vpnName("tailscale"))
        assertEquals("the VPN", RouteText.vpnName("vpn:wg0"))
        assertTrue(RouteText.about("vault.example.com", "none", pinned = false).contains("DNS and normal TLS"))
        assertTrue(RouteText.about("vault.example.com", "vpn:wg0", pinned = true).contains("through the VPN"))
        assertTrue(RouteText.about("vault.example.com", "tailscale", pinned = true).contains("Tailscale"))
    }

    @Test
    fun aFailedKeyReplacementDeletesTheNewKeyOnlyWhenTheServerKeptTheOldOne() {
        // The library checked the device list: its own errors mean "not applied".
        assertTrue(KeyReplacementFailure.notApplied(org.example.pvault.ffi.PvaultException.Network("transport_timeout", "x")))
        assertTrue(KeyReplacementFailure.notApplied(org.example.pvault.ffi.PvaultException.Verification("protocol", "x")))
        assertTrue(KeyReplacementFailure.notApplied(org.example.pvault.ffi.KeyException.Failed("keystore")))
        // Undecided: keep both keys.
        assertFalse(KeyReplacementFailure.notApplied(org.example.pvault.ffi.PvaultException.Network("device_key_swap_unknown", "x")))
        assertFalse(KeyReplacementFailure.notApplied(org.example.pvault.ffi.PvaultException.Locked("locked", "x")))
        assertFalse(KeyReplacementFailure.notApplied(kotlinx.coroutines.CancellationException("cut")))
        assertFalse(KeyReplacementFailure.notApplied(IllegalStateException("other")))
    }

    @Test
    fun onlyTheServersAnswerSettlesAPendingDeviceKey() {
        // Round 4: an old key listed within the window, a server naming neither key, or a failed
        // check keep both keys; the strings the user sees offer a way out for each.
        assertEquals(PendingKeyCheck.APPLIED, PendingKeyCheck.of(org.example.pvault.ffi.KeySwapOutcome.APPLIED))
        assertEquals(PendingKeyCheck.NOT_APPLIED, PendingKeyCheck.of(org.example.pvault.ffi.KeySwapOutcome.NOT_APPLIED))
        assertEquals(PendingKeyCheck.UNDECIDED, PendingKeyCheck.of(org.example.pvault.ffi.KeySwapOutcome.UNDECIDED))
        assertEquals(PendingKeyCheck.NEITHER, PendingKeyCheck.of(org.example.pvault.ffi.KeySwapOutcome.NEITHER))
        assertEquals(PendingKeyCheck.UNREACHABLE, PendingKeyCheck.of(null))
        assertEquals(PendingKeyCheck.UNDECIDED, PendingKeyReplacement(PendingKeyCheck.UNDECIDED).check)
        assertTrue(org.example.pvault.ui.PendingKeyText.text(PendingKeyCheck.NEITHER).contains("drop the new key"))
        assertTrue(org.example.pvault.ui.PendingKeyText.text(PendingKeyCheck.UNDECIDED).contains("Check again"))
    }

    @Test
    fun enrolmentApprovalWaitsOnlyWhileWaiting() {
        assertEquals(org.example.pvault.ui.ApprovalWait.Next.WAIT, org.example.pvault.ui.ApprovalWait.of("waiting"))
        assertEquals(org.example.pvault.ui.ApprovalWait.Next.DONE, org.example.pvault.ui.ApprovalWait.of("approved"))
        for (s in listOf("denied", "expired", "used", "")) {
            assertEquals(org.example.pvault.ui.ApprovalWait.Next.STOP, org.example.pvault.ui.ApprovalWait.of(s))
        }
    }
}
