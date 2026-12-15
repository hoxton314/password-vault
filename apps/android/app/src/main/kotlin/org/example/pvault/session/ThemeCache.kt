package org.example.pvault.session

import android.content.Context
import org.example.pvault.ffi.ThemeId
import org.example.pvault.ffi.themeCacheValue
import org.example.pvault.ffi.themeFromCache

/**
 * The account theme (data-model §2.9) kept on the phone as a **non-secret preference**, so screens
 * before an unlock (unlock, enrolment, the autofill and passkey activities) draw in the theme the
 * vault last said. The cached value is untrusted input: it is only ever read back through the
 * core's `themeFromCache` (anything but an exact known id is graphite).
 *
 * Stored in the app's private SharedPreferences (`pvault_prefs`, key `theme`); the app has
 * `allowBackup=false`. [of] binds it to a [Context]; the plain constructor is for the JVM tests.
 */
class ThemeCache(private val read: () -> String?, private val write: (String?) -> Unit) {
    /** The theme to show before an unlock (graphite with no cache). */
    fun startup(): ThemeId = themeFromCache(runCatching { read() }.getOrNull())

    /** The vault's theme, after an unlock, a sync or a saved choice. */
    fun store(t: ThemeId) = write(themeCacheValue(t))

    /** "Forget this phone": the account's preference goes with it. */
    fun clear() = write(null)

    companion object {
        const val PREFS = "pvault_prefs"
        const val KEY = "theme"

        fun of(context: Context): ThemeCache {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            return ThemeCache(
                read = { prefs.getString(KEY, null) },
                write = { v -> prefs.edit().apply { if (v == null) remove(KEY) else putString(KEY, v) }.apply() },
            )
        }
    }
}
