package org.example.pvault.platform

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * D22 clipboard policy, pure: clear our copy after [CLEAR_AFTER_MS] unless the user has copied
 * something else since. When the platform won't tell us what is on the clipboard (Android 10+ hides
 * it from apps in the background), clear anyway: failing towards clearing is the safe side.
 */
object ClipboardPolicy {
    const val CLEAR_AFTER_MS = 30_000L
    const val LABEL = "Password Vault"

    /** `currentTimestamp` = the clip description's timestamp now, `null` if unreadable. */
    fun shouldClear(ourTimestamp: Long, currentLabel: CharSequence?, currentTimestamp: Long?): Boolean {
        if (currentTimestamp == null) return true
        return currentLabel == LABEL && currentTimestamp == ourTimestamp
    }
}

/** Copies secrets marked sensitive (`EXTRA_IS_SENSITIVE`: hidden from the clipboard preview) and clears them. */
class SecureClipboard(private val context: Context, private val scope: CoroutineScope) {
    private var clearJob: Job? = null

    fun copy(value: String, sensitive: Boolean = true) {
        val cm = context.getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText(ClipboardPolicy.LABEL, value)
        if (sensitive) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        cm.setPrimaryClip(clip)
        val stamp = runCatching { cm.primaryClipDescription?.timestamp }.getOrNull() ?: 0L
        clearJob?.cancel()
        clearJob = scope.launch {
            delay(ClipboardPolicy.CLEAR_AFTER_MS)
            clearIfOurs(stamp)
        }
    }

    private fun clearIfOurs(stamp: Long) {
        val cm = context.getSystemService(ClipboardManager::class.java) ?: return
        val desc = runCatching { cm.primaryClipDescription }.getOrNull()
        if (ClipboardPolicy.shouldClear(stamp, desc?.label, desc?.timestamp)) {
            runCatching { cm.clearPrimaryClip() }
        }
    }
}
