package org.example.pvault.session

import org.example.pvault.ffi.pinnedAddresses
import org.example.pvault.ffi.routeCheck

/**
 * How this build reaches the server (api.md §21.3), in words: the route check and the pinned
 * addresses come from the library (compiled in from the deployment profile), never from here.
 * `tailscale` names Tailscale; `vpn:<iface>` says "the VPN" (mobile route checks don't see interface
 * names); `none` has no route check, and without a pinned address the app uses DNS and normal TLS.
 */
object RouteText {
    /** The library's route check: `tailscale`, `vpn:<iface>` or `none`. */
    val check: String by lazy { routeCheck() }

    /** "Tailscale" or "the VPN": what must be on for `tailscale_not_connected` to clear. */
    fun vpnName(check: String = this.check): String = if (check == "tailscale") "Tailscale" else "the VPN"

    /** The About line. */
    fun about(host: String, check: String = this.check, pinned: Boolean = pinnedAddresses().isNotEmpty()): String = when {
        check == "tailscale" -> "Connects only to $host at its Tailscale address (TM-R34)."
        check.startsWith("vpn:") -> "Connects only to $host at its pinned address, through the VPN."
        pinned -> "Connects only to $host at its pinned address."
        else -> "Connects to $host through DNS and normal TLS (this build pins no address)."
    }
}
