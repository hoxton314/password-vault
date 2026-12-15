package org.example.pvault.review

import org.example.pvault.ffi.pinnedAddresses
import org.example.pvault.ffi.AppPlatform
import org.example.pvault.ffi.ClientInfo
import org.example.pvault.ffi.Endpoint
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.QuickUnlockSeal
import org.example.pvault.ffi.SetupSession
import org.example.pvault.platform.SignatureDeviceKey
import org.example.pvault.platform.VpnRoute
import org.example.pvault.platform.VpnRouteCheck
import org.example.pvault.platform.VpnRouteDecision
import org.example.pvault.session.ErrorText
import org.example.pvault.session.QuickUnlockRecord
import org.example.pvault.session.QuickUnlockStoreSink
import org.example.pvault.session.VaultSession
import java.net.InetAddress
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Post-handoff spec fixes: C3 (api.md §2 check (3), "VPN active" before every request) and C4
 * (crypto §8.3, a new quick-unlock record at every master-password entry).
 */
class SpecFixC3C4Test {
    // --- C3 ---------------------------------------------------------------------------------------
    private fun ip(s: String) = InetAddress.getByName(s)

    // The profile's pinned addresses, from the library (api.md §21.3; the test build has both).
    private val v4 = pinnedAddresses().first { !it.contains(':') }
    private val v6 = pinnedAddresses().first { it.contains(':') }
    private fun route(prefix: String, len: Int, unicast: Boolean = true) = VpnRoute(ip(prefix), len, unicast)

    /** Tailscale without an exit node: the tailnet's two prefixes. */
    private val tailscale = listOf(route("100.64.0.0", 10), route("fd7a:115c:a1e0::", 48))

    @Test
    fun vpnDecisionNeedsTheVpnToRouteBothServerAddresses() {
        // Route present (Tailscale, also with an exit node: default routes on top).
        assertTrue(VpnRouteDecision.vpnActive { tailscale })
        assertTrue(VpnRouteDecision.vpnActive { tailscale + route("0.0.0.0", 0) + route("::", 0) })
        // Exact host routes are enough.
        assertTrue(VpnRouteDecision.vpnActive { listOf(route(v4, 32), route(v6, 128)) })
        // Only a default route (a full-tunnel VPN): it does route the address. Passes, the same
        // residual as iOS (api.md §16).
        assertTrue(VpnRouteDecision.vpnActive { listOf(route("0.0.0.0", 0), route("::", 0)) })
        // No route: a DNS-only VPN (routes only its DNS server) or one with no routes at all.
        assertFalse(VpnRouteDecision.vpnActive { listOf(route("10.111.222.1", 32), route("fd00:1:fd00::1", 128)) })
        assertFalse(VpnRouteDecision.vpnActive { emptyList() })
        // Unrelated prefixes (a work split tunnel), and a neighbouring prefix that misses by a bit.
        assertFalse(VpnRouteDecision.vpnActive { listOf(route("10.0.0.0", 8), route("192.168.0.0", 16), route("fd7a:115c:a1e0::", 48)) })
        assertFalse(VpnRouteDecision.vpnActive { listOf(route("100.0.0.0", 10), route("fd7a:115c:a1e0::", 48)) })
        // IPv6 only, or IPv4 only: the transport may use either family, so both are needed.
        assertFalse(VpnRouteDecision.vpnActive { listOf(route("fd7a:115c:a1e0::", 48)) })
        assertFalse(VpnRouteDecision.vpnActive { listOf(route("::", 0)) })
        assertFalse(VpnRouteDecision.vpnActive { listOf(route("100.64.0.0", 10)) })
        // An exclusion (RTN_THROW) more specific than the covering route wins: not routed.
        assertFalse(VpnRouteDecision.vpnActive { tailscale + route(v4, 24, unicast = false) })
        assertFalse(VpnRouteDecision.vpnActive { listOf(route("0.0.0.0", 0), route("::", 0), route("100.64.0.0", 10, unicast = false)) })
        // A less specific exclusion doesn't override the more specific route into the VPN.
        assertTrue(VpnRouteDecision.vpnActive { tailscale + route("100.0.0.0", 8, unicast = false) })
        // Not a VPN / unreadable / a failing probe: no.
        assertFalse(VpnRouteDecision.vpnActive { null })
        assertFalse(VpnRouteDecision.vpnActive { throw SecurityException("no ACCESS_NETWORK_STATE") })
        assertTrue(VpnRouteCheck { tailscale }.vpnActive())
        assertFalse(VpnRouteCheck { throw IllegalStateException("binder died") }.vpnActive())
    }

    @Test
    fun prefixMatching() {
        assertTrue(VpnRouteDecision.covers(route("100.64.0.0", 10), ip("100.127.255.255")))
        assertFalse(VpnRouteDecision.covers(route("100.64.0.0", 10), ip("100.128.0.0")))
        assertFalse(VpnRouteDecision.covers(route("100.64.0.0", 10), ip("fd7a:115c:a1e0::a")))
        assertTrue(VpnRouteDecision.covers(route("fd7a:115c:a1e0::", 48), ip("fd7a:115c:a1e0::a")))
        assertFalse(VpnRouteDecision.covers(route("fd7a:115c:a1e1::", 48), ip("fd7a:115c:a1e0::a")))
        assertFalse(VpnRouteDecision.covers(route("100.64.0.0", 33), ip("100.64.0.0")))
    }

    @Test
    fun productionRefusesBeforeSendingWhenTheVpnIsDown() = runBlocking {
        var asked = 0
        val ep = Endpoint.production(VpnRouteCheck { asked++; null })
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val s = SetupSession(ep, ClientInfo(AppPlatform.ANDROID, VaultSession.APP_VERSION), "JVM test", SignatureDeviceKey({ pair.private }, { pair.public }), null)
        try {
            s.meta()
            fail("a request went out without the VPN")
        } catch (e: PvaultException.Network) {
            assertEquals("tailscale_not_connected", e.code)
            assertTrue(ErrorText.of(e).startsWith("Tailscale isn't connected"))
        }
        assertEquals(1, asked)
        s.destroy()
        ep.destroy()
    }

    // --- C4 ---------------------------------------------------------------------------------------
    @Test
    fun anMpEntryReplacesOrDeletesTheRecord() {
        val new = byteArrayOf(4, 5, 6)
        assertArrayEquals(new, QuickUnlockRecord.apply(QuickUnlockSeal.Replace(new, 42uL)))
        assertNull(QuickUnlockRecord.apply(QuickUnlockSeal.Delete(null)))
        assertNull(QuickUnlockRecord.apply(QuickUnlockSeal.Delete("key_invalidated")))
    }

    /** P78E-3: the sink the library calls writes the record; a failed write deletes the old one. */
    @Test
    fun theSealSinkStoresOrDeletes() {
        var stored: ByteArray? = byteArrayOf(1, 2, 3)
        val sink = QuickUnlockStoreSink { stored = it }
        sink.applySeal(QuickUnlockSeal.Replace(byteArrayOf(7), 1uL))
        assertArrayEquals(byteArrayOf(7), stored)
        sink.applySeal(QuickUnlockSeal.Delete(null))
        assertNull(stored)
        stored = byteArrayOf(1, 2, 3)
        val failing = QuickUnlockStoreSink { if (it != null) throw java.io.IOException("disk full") else stored = null }
        failing.applySeal(QuickUnlockSeal.Replace(byteArrayOf(8), 1uL))
        assertNull(stored)
    }
}
