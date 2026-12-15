package org.example.pvault.session

/**
 * D22 on mobile: lock after [backgroundLimitMs] in the background (default 1 minute). While a
 * WebAuthn handoff is open (the browser tab is in front, the user is in our own flow), the limit is
 * the ceremony's lifetime instead ([HANDOFF_LIMIT_MS], api.md §4.5 TTL), so a slow YubiKey touch
 * doesn't lock the vault under the step-up. Pure state, unit-tested; [VaultSession] drives it from
 * the activity lifecycle and also schedules a lock at the deadline while the process lives.
 *
 * Times are `SystemClock.elapsedRealtime()` milliseconds (audit run 1, N5): monotonic, counting deep
 * sleep, not settable by the person holding the phone. The wall clock could be set back to keep a
 * backgrounded vault open.
 */
class LockPolicy(val backgroundLimitMs: Long = DEFAULT_BACKGROUND_LIMIT_MS) {
    private var since: Long? = null
    private var limit: Long = backgroundLimitMs

    /** The app went to the background at [nowMs]; returns the lock deadline. */
    fun onBackground(nowMs: Long, inHandoff: Boolean = false): Long {
        if (since == null) {
            since = nowMs
            limit = if (inHandoff) HANDOFF_LIMIT_MS else backgroundLimitMs
        }
        return since!! + limit
    }

    /** The app came back at [nowMs]: true if it must lock (it was away too long). */
    fun onForeground(nowMs: Long): Boolean {
        val due = dueInBackground(nowMs)
        since = null
        return due
    }

    /** True if, still in the background at [nowMs], the deadline has passed (or the clock went back). */
    fun dueInBackground(nowMs: Long): Boolean {
        val s = since ?: return false
        return nowMs - s >= limit || nowMs < s
    }

    val inBackground: Boolean get() = since != null

    companion object {
        const val DEFAULT_BACKGROUND_LIMIT_MS = 60_000L
        const val HANDOFF_LIMIT_MS = 5 * 60_000L
    }
}
