package org.example.pvault.autofill

import java.security.SecureRandom

/**
 * One-time tickets that bind a dataset's authentication intent to the fill request it was made for
 * (review P78B-2). The autofill framework hands a dataset's `IntentSender` to the **filled app's
 * process**, and the PendingIntent behind it must be mutable (the framework fills in the assist
 * structure), so nothing in that intent is trusted: it carries only a random nonce. Everything the
 * fill depends on (package, web domain, fields, the item offered directly or "pick") stays here, in
 * memory, and is handed out at most once, for the same package and web domain, before it expires.
 *
 * Unknown, used, expired or mismatched nonces get nothing (fail closed): after process death or a
 * cancelled fill the user taps the field again for a fresh request. Pure and unit-tested; [T] is the
 * platform payload (a [FillTarget]) so the rules run on the JVM.
 */
class FillTickets<T>(
    private val ttlMs: Long = TTL_MS,
    private val capacity: Int = CAPACITY,
    private val random: () -> String = ::randomNonce,
) {
    data class Ticket<T>(
        val packageName: String,
        val webDomain: String?,
        /** The item offered directly, or null for the picker. */
        val itemId: String?,
        val payload: T,
        val expiresAtMs: Long,
    )

    private val tickets = LinkedHashMap<String, Ticket<T>>()

    /** Forgets every ticket of [packageName]: a new fill request replaces the datasets shown before. */
    @Synchronized
    fun newRequest(packageName: String) {
        tickets.values.removeAll { it.packageName == packageName }
    }

    /** A nonce for one dataset of one request. */
    @Synchronized
    fun issue(packageName: String, webDomain: String?, itemId: String?, payload: T, nowMs: Long): String {
        tickets.values.removeAll { it.expiresAtMs <= nowMs }
        while (tickets.size >= capacity) tickets.remove(tickets.keys.first())
        val nonce = random()
        tickets[nonce] = Ticket(packageName, webDomain, itemId, payload, nowMs + ttlMs)
        return nonce
    }

    /**
     * Removes and returns the ticket for [nonce] if it exists, hasn't expired, and was issued for
     * [observedPackages] / [observedDomain]. Every non-null observed package (the activity that will
     * receive the result, the assist structure's activity) must equal the ticket's package. The
     * ticket is consumed even when a check fails, so a probe can't be repeated.
     */
    @Synchronized
    fun redeem(
        nonce: String?,
        observedPackages: List<String?>,
        observedDomain: Observed<String?>,
        nowMs: Long,
    ): Ticket<T>? {
        if (nonce == null) return null
        val t = tickets.remove(nonce) ?: return null
        if (nowMs >= t.expiresAtMs) return null
        if (observedPackages.any { it != null && it != t.packageName }) return null
        if (observedDomain is Observed.Seen && observedDomain.value != t.webDomain) return null
        return t
    }

    /** A value read from the auth intent's assist structure, when the framework supplied one. */
    sealed interface Observed<out V> {
        data object Unknown : Observed<Nothing>
        data class Seen<V>(val value: V) : Observed<V>
    }

    @get:Synchronized
    val size: Int get() = tickets.size

    companion object {
        /** How long a dataset row stays usable (review P78B-2: "~2 min"). */
        const val TTL_MS = 2 * 60_000L
        const val CAPACITY = 64

        private val rng = SecureRandom()

        fun randomNonce(): String {
            val b = ByteArray(16).also(rng::nextBytes)
            return b.joinToString("") { "%02x".format(it) }
        }
    }
}
