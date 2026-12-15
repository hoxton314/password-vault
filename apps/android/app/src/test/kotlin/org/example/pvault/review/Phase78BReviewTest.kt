package org.example.pvault.review

import org.example.pvault.BuildConfig
import org.example.pvault.autofill.FieldClassifier
import org.example.pvault.autofill.NodeInfo
import org.example.pvault.autofill.Suggestions
import org.example.pvault.ffi.MatchContext
import org.example.pvault.platform.IndexEntry
import org.example.pvault.session.Handoff
import org.example.pvault.session.LockPolicy
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Phase 7-8 Android security review, reviewer B (docs/spec/review/phase7-8-android.md). Each test
 * states the behaviour the review asks for; the ones that failed on the reviewed code were @Ignore'd
 * with their finding id and are now active (fixed). Synthetic data only.
 */
class Phase78BReviewTest {
    @After
    fun resetHandoff() {
        Handoff.opener = null
        Handoff.returned()
    }

    // --- P78B-3: a failed or abandoned handoff leaves the 5-minute lock limit on ------------------

    private val ceremonyUrl = "https://${BuildConfig.PVAULT_SERVER_HOST}/ceremony#id=AAAAAAAAAAAAAAAAAAAAAA"

    @Test
    fun handoffIsNotWaitingAfterTheOpenerFails() {
        // On a device: CustomTabsIntent.launchUrl -> ActivityNotFoundException (no browser). On the
        // JVM the android.net.Uri.parse stub returns null and openAndWait throws an NPE at the same
        // point (after `pending = d`, before `d.await()`), which is the same path. The other path,
        // MainActivity's lifecycleScope cancelled during d.await(), also never completes `pending`.
        Handoff.opener = { throw IllegalStateException("no browser") }
        runBlocking { runCatching { Handoff.openAndWait(ceremonyUrl) } }
        assertFalse("a handoff that never opened must not count as open", Handoff.waiting)
        // What the lock policy does with it: the next trip to the background gets 5 min, not 1.
        val deadline = LockPolicy().onBackground(0L, Handoff.waiting)
        assertEquals(LockPolicy.DEFAULT_BACKGROUND_LIMIT_MS, deadline)
    }

    // --- P78B-4: fields inside a WebView are filled in an app context -----------------------------

    private val TEXT = FieldClassifier.AUTOFILL_TYPE_TEXT
    private val signer = ByteArray(32) { 7 }
    private val itemId = "B1" + "A".repeat(20)
    private val index = listOf(
        IndexEntry(itemId, "Example app", "alice", false, "com.example.app", "android_app", listOf("07".repeat(32))),
    )

    @Test
    fun webviewFieldsAreNotTargetsOfAnAppFill() {
        // The app's own native login (focused username) next to a WebView that shows content with no
        // web domain (loadDataWithBaseURL(null, …), about:blank) and has a password <input>.
        val nodes = listOf(
            NodeInfo(0, -1, className = "android.widget.FrameLayout"),
            NodeInfo(1, 0, className = "android.widget.EditText", autofillHints = listOf("username"), autofillType = TEXT, inputType = 0x01, focused = true),
            NodeInfo(2, 0, className = "android.webkit.WebView"),
            NodeInfo(3, 2, className = "android.widget.EditText", autofillType = TEXT, htmlTag = "input", htmlAttrs = mapOf("type" to "password", "name" to "pw")),
        )
        val cls = FieldClassifier.classify(nodes)
        val ctx = MatchContext.AndroidApp("com.example.app", listOf(signer), emptyList(), cls.webDomain, cls.webScheme, cls.inWebview)
        val offered = Suggestions.evaluate(index, ctx, max = 5).direct.map { it.itemId }

        // Reviewed code: inWebview = false, the app's item is offered directly, and the password
        // field inside the WebView (node 3) is one of the dataset's targets, so FillOne writes the
        // app's password into the web content (DC-9 / AutoSpill).
        val webviewFieldTargeted = 3 in cls.passwords
        assertFalse(
            "an app-context dataset must not target fields under a WebView (offered=$offered, passwords=${cls.passwords})",
            offered.isNotEmpty() && webviewFieldTargeted,
        )
    }

    /** Control: the same form with focus inside the WebView is caught (DC-9 works for that case). */
    @Test
    fun focusInsideTheWebviewIsWebContent() {
        val nodes = listOf(
            NodeInfo(0, -1, className = "android.widget.FrameLayout"),
            NodeInfo(1, 0, className = "android.widget.EditText", autofillHints = listOf("username"), autofillType = TEXT, inputType = 0x01),
            NodeInfo(2, 0, className = "android.webkit.WebView"),
            NodeInfo(3, 2, className = "android.widget.EditText", autofillType = TEXT, htmlTag = "input", htmlAttrs = mapOf("type" to "password"), focused = true),
        )
        val cls = FieldClassifier.classify(nodes)
        assertTrue(cls.inWebview)
        val ctx = MatchContext.AndroidApp("com.example.app", listOf(signer), emptyList(), cls.webDomain, cls.webScheme, cls.inWebview)
        assertTrue(Suggestions.evaluate(index, ctx, max = 5).direct.isEmpty())
    }
}
