package org.example.pvault.platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.RouteInfo
import org.example.pvault.ffi.RouteCheck
import org.example.pvault.ffi.pinnedAddresses
import java.net.InetAddress

/**
 * api.md §2 check (3) on Android ("the system route for the IP is the Tailscale interface/VPN"):
 * the library asks [vpnActive] before every request to the pinned tailnet address and refuses it,
 * with nothing sent, on false (`tailscale_not_connected`). Without the VPN, `100.64.0.10` is
 * CGNAT space a mobile carrier may route.
 *
 * True only when this app's active (default) network is a VPN (`ConnectivityManager.activeNetwork`
 * with `NetworkCapabilities.TRANSPORT_VPN`) **and** that network's `LinkProperties` route both
 * pinned addresses, `100.64.0.10` and `fd7a:115c:a1e0::a` ([VpnRouteDecision]; review
 * P78E-2, orchestrator decision 2026-11-17). Android makes a `VpnService` the default network of
 * every app it covers whatever its routes are, and sends destinations outside them to the
 * underlying network, so "a VPN is up" alone would also pass a DNS-only or split-route VPN that
 * leaves the server's address on Wi-Fi / cellular. Both addresses are required because the
 * transport may use either family on any connection (IPv4 first, IPv6 after 300 ms) and this
 * check runs per request, not per connection. Tailscale routes `100.64.0.0/10` and
 * `fd7a:115c:a1e0::/48` (plus `0.0.0.0/0` and `::/0` with an exit node), so a normal setup passes.
 * Residual (api.md §16): another full-tunnel VPN (a default route) also passes, as on iOS.
 *
 * api.md §21.3 (IP-6): the addresses are the profile's, one or both ([VpnRouteDecision.SERVER_ADDRESSES]
 * from the library), and each pinned one must be routed into the VPN. `vpn:<iface>` (e.g. WireGuard)
 * runs this same check; a profile without addresses has route check `none` and the library never
 * calls this.
 *
 * A stopped Tailscale, or this app excluded from it in Tailscale's settings, reads false. Called
 * synchronously on a library thread (three binder calls, no I/O).
 */
class VpnRouteCheck(private val activeVpnRoutes: () -> List<VpnRoute>?) : RouteCheck {
    override fun vpnActive(): Boolean = VpnRouteDecision.vpnActive(activeVpnRoutes = activeVpnRoutes)

    companion object {
        /** The real check (needs `ACCESS_NETWORK_STATE`). */
        fun of(context: Context): VpnRouteCheck {
            val cm = context.applicationContext.getSystemService(ConnectivityManager::class.java)
            return VpnRouteCheck {
                val network = cm?.activeNetwork ?: return@VpnRouteCheck null
                val caps = cm.getNetworkCapabilities(network) ?: return@VpnRouteCheck null
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@VpnRouteCheck null
                val lp = cm.getLinkProperties(network) ?: return@VpnRouteCheck null
                lp.routes.map { r ->
                    VpnRoute(r.destination.address, r.destination.prefixLength, r.type == RouteInfo.RTN_UNICAST)
                }
            }
        }
    }
}

/**
 * One route of the VPN network: `prefix/prefixLength`. [unicast] = traffic to it goes through the
 * VPN; false for `RTN_THROW` (an excluded route, `VpnService.Builder.excludeRoute`: it falls through
 * to the underlying network) and `RTN_UNREACHABLE`.
 */
data class VpnRoute(val prefix: InetAddress, val prefixLength: Int, val unicast: Boolean = true)

/** The decision, apart from the platform calls (JVM-testable). Anything unsure is "no". */
object VpnRouteDecision {
    /**
     * The server's pinned addresses (TM-R34, api.md §21.3: one or both, from the library, which
     * compiled them in from the deployment profile): every request goes to one of them. Empty when
     * the profile pins none; the route check is then `none` and the library never asks.
     */
    val SERVER_ADDRESSES: List<InetAddress> by lazy {
        // Numeric literals only: getByName never resolves them through DNS.
        pinnedAddresses().map { InetAddress.getByName(it) }
    }

    /**
     * [activeVpnRoutes]: null = no active network, it isn't a VPN, or its state can't be read;
     * else the routes of the active VPN network. Yes only when each pinned address is routed into
     * the VPN (none pinned: "no", there is nothing to check a route for). A failing probe (a
     * `SecurityException`, a dead binder) is "no". `tailscale` and `vpn:<iface>` use the same check:
     * Android doesn't expose which interface a VPN app runs (api.md §21.3, "interface-agnostic").
     */
    fun vpnActive(addresses: List<InetAddress> = SERVER_ADDRESSES, activeVpnRoutes: () -> List<VpnRoute>?): Boolean =
        try {
            val routes = activeVpnRoutes()
            routes != null && addresses.isNotEmpty() && addresses.all { routesInto(routes, it) }
        } catch (_: Exception) {
            false
        }

    /**
     * Whether [address] goes into the VPN per [routes]: the longest prefix covering it (as the
     * kernel picks) must be a unicast route. No covering route = it isn't routed there.
     */
    fun routesInto(routes: List<VpnRoute>, address: InetAddress): Boolean =
        routes.filter { covers(it, address) }.maxByOrNull { it.prefixLength }?.unicast == true

    /** [route]'s prefix contains [address] (same family, first `prefixLength` bits equal). */
    fun covers(route: VpnRoute, address: InetAddress): Boolean {
        val p = route.prefix.address
        val a = address.address
        if (p.size != a.size || route.prefixLength < 0 || route.prefixLength > a.size * 8) return false
        val full = route.prefixLength / 8
        for (i in 0 until full) if (p[i] != a[i]) return false
        val rest = route.prefixLength % 8
        if (rest == 0) return true
        val mask = (0xff shl (8 - rest)) and 0xff
        return (p[full].toInt() and mask) == (a[full].toInt() and mask)
    }
}
