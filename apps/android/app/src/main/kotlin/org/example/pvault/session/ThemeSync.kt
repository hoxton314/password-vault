package org.example.pvault.session

import org.example.pvault.ffi.ThemeId

/**
 * The account theme's flow between the vault, the screen and the cache (data-model §2.9), without
 * the session around it so the JVM tests drive it with fakes. [VaultSession] supplies the library
 * reads and writes and whether the client it read from is still the unlocked one.
 *
 * - [refresh]: after an unlock and after library calls. Skipped while a choice is being saved, and
 *   a read that finishes after the session moved on (locked, another client, "forget this device",
 *   a save started) is dropped, so a stale value never flips the screen or re-fills the cache.
 * - [choose]: Settings. Shows the choice at once, saves it, then re-reads the vault: if another
 *   device's edit won the merge (first written wins), the account's real theme is shown and cached.
 *   On a failed save the previous theme comes back and the error is rethrown.
 * - [forget]: "Forget this device": clears the cache, back to graphite.
 */
class ThemeSync(
    private val cache: ThemeCache,
    private val show: (ThemeId) -> Unit,
    private val shown: () -> ThemeId,
) {
    @Volatile
    var saving = false
        private set

    /** Bumped by [choose] and [forget]: a read started before either is stale. */
    @Volatile
    private var epoch = 0

    suspend fun refresh(read: suspend () -> ThemeId, current: () -> Boolean) {
        if (saving || !current()) return
        val at = epoch
        val t = runCatching { read() }.getOrNull() ?: return
        if (saving || at != epoch || !current()) return
        show(t)
        cache.store(t)
    }

    suspend fun choose(t: ThemeId, save: suspend (ThemeId) -> Unit, read: suspend () -> ThemeId, current: () -> Boolean) {
        val before = shown()
        if (t == before || saving) return
        saving = true
        epoch++
        show(t)
        try {
            try {
                save(t)
            } catch (e: Throwable) {
                show(before)
                throw e
            }
            if (!current()) return
            val actual = runCatching { read() }.getOrDefault(t)
            if (!current()) return
            show(actual)
            cache.store(actual)
        } finally {
            saving = false
        }
    }

    fun forget() {
        epoch++
        cache.clear()
        show(ThemeId.GRAPHITE)
    }
}
