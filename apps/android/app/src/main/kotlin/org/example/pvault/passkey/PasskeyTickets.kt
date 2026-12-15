package org.example.pvault.passkey

import java.security.SecureRandom

/**
 * Binds each selector entry's PendingIntent to the request it was made for (the autofill tickets'
 * pattern, review P78B-2). Credential Manager requires the entries' PendingIntents to be mutable
 * (the system adds the final request to the intent) and not one-shot (the user may go back and pick
 * again), so the intent carries only a random nonce. What the entry stands for (the calling package,
 * the RP ID, the picked passkey or "create") stays here, in memory, and is handed out only for the
 * same package and RP ID as the request the system appends, before it expires.
 *
 * Unlike the autofill tickets, a redeemed ticket stays until it expires or [complete] removes it
 * (the reselect case above); a mismatched redeem removes it (fail closed, no probing). Unknown,
 * expired or mismatched nonces get nothing; after process death the user starts again. Pure.
 */
class PasskeyTickets<T>(
    private val ttlMs: Long = TTL_MS,
    private val capacity: Int = CAPACITY,
    private val random: () -> String = ::randomNonce,
) {
    data class Ticket<T>(val packageName: String, val rpId: String, val payload: T, val expiresAtMs: Long)

    private val tickets = LinkedHashMap<String, Ticket<T>>()

    /** A nonce for one entry of one request from [packageName] for [rpId]. */
    @Synchronized
    fun issue(packageName: String, rpId: String, payload: T, nowMs: Long): String {
        tickets.values.removeAll { it.expiresAtMs <= nowMs }
        while (tickets.size >= capacity) tickets.remove(tickets.keys.first())
        val nonce = random()
        tickets[nonce] = Ticket(packageName, rpId, payload, nowMs + ttlMs)
        return nonce
    }

    /**
     * The ticket for [nonce] if it exists, hasn't expired, and was issued for [packageName] (from
     * the request the system appended: `callingAppInfo.packageName`) and one of [rpIds] (from that
     * request's options JSON; the caller then uses the option with the ticket's RP ID). A mismatch
     * or expiry removes it.
     */
    @Synchronized
    fun redeem(nonce: String?, packageName: String?, rpIds: Collection<String>, nowMs: Long): Ticket<T>? {
        if (nonce == null) return null
        val t = tickets[nonce] ?: return null
        if (nowMs >= t.expiresAtMs || packageName != t.packageName || t.rpId !in rpIds) {
            tickets.remove(nonce)
            return null
        }
        return t
    }

    /** The entry was used (a response was returned): it can't be used again. */
    @Synchronized
    fun complete(nonce: String?) {
        if (nonce != null) tickets.remove(nonce)
    }

    @get:Synchronized
    val size: Int get() = tickets.size

    companion object {
        /** The system selector's lifetime is about this; a slow pick starts again. */
        const val TTL_MS = 5 * 60_000L
        const val CAPACITY = 128

        private val rng = SecureRandom()

        fun randomNonce(): String = ByteArray(16).also(rng::nextBytes).joinToString("") { "%02x".format(it) }
    }
}
