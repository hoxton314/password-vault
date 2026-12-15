package org.example.pvault.autofill

import org.example.pvault.ffi.MatchContext
import org.example.pvault.ffi.MatchHit
import org.example.pvault.ffi.MatchOutcome
import org.example.pvault.platform.IndexEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The locked-state suggestions: the D20 index through the **real core matcher** (host
 * libpvault_ffi.so via JNA), plus the inline-eligibility rule. Synthetic data only.
 */
class SuggestionsTest {
    private val signer = ByteArray(32) { 7 }
    private val signerHex = "07".repeat(32)
    private val id1 = "A1" + "A".repeat(20)
    private val id2 = "A2" + "A".repeat(20)
    private val id3 = "A3" + "A".repeat(20)

    private val index = listOf(
        IndexEntry(id1, "Example app", "alice", false, "com.example.app", "android_app", listOf(signerHex)),
        IndexEntry(id2, "Example web", "alice@example.com", false, "https://git.example.com/", "", emptyList()),
        IndexEntry(id3, "Unpinned app", "bob", false, "com.example.other", "android_app", emptyList()),
    )

    private fun app(pkg: String, signers: List<ByteArray> = listOf(signer), domain: String? = null, webview: Boolean = false) =
        MatchContext.AndroidApp(pkg, signers, emptyList(), domain, null, webview)

    @Test
    fun pinnedAppMatchIsOfferedDirectly() {
        val r = Suggestions.evaluate(index, app("com.example.app"), max = 5)
        assertEquals(listOf(id1), r.direct.map { it.itemId })
        assertEquals("com.example.app", r.direct[0].site)
        assertEquals("alice", r.direct[0].username)
        assertFalse(r.needsPicker)
    }

    @Test
    fun wrongSignerGetsNothing() {
        val r = Suggestions.evaluate(index, app("com.example.app", listOf(ByteArray(32) { 8 })), max = 5)
        assertTrue(r.direct.isEmpty())
    }

    @Test
    fun unpinnedAppGoesThroughThePickerOnly() {
        val r = Suggestions.evaluate(index, app("com.example.other"), max = 5)
        assertTrue(r.direct.isEmpty())
        assertTrue(r.needsPicker)
    }

    @Test
    fun webContentInANonBrowserAppIsNeverOffered() {
        // The trusted-browser list is empty (url-matching OPEN-12), so a claimed web domain is
        // web content in an app (DC-9): nothing direct, the picker only, with the warning.
        val r = Suggestions.evaluate(index, app("com.example.app", domain = "git.example.com", webview = true), max = 5)
        assertTrue(r.direct.isEmpty())
        assertTrue(r.needsPicker)
        assertEquals("web_content_in_app", r.warning)
    }

    @Test
    fun inlineEligibility() {
        fun hit(vararg f: String) = MatchHit(id1, "host", f.toList(), 0u)
        assertTrue(Suggestions.directlyOfferable(hit(), sensitive = true))
        assertTrue(Suggestions.directlyOfferable(hit("possibly_framed"), sensitive = false))
        assertFalse(Suggestions.directlyOfferable(hit("possibly_framed"), sensitive = true))
        assertFalse(Suggestions.directlyOfferable(hit("app_unpinned"), sensitive = false))
        assertFalse(Suggestions.directlyOfferable(hit("copy_only"), sensitive = false))
        assertFalse(Suggestions.directlyOfferable(hit("insecure_page"), sensitive = false))
    }

    @Test
    fun maxAndSiblingsSendTheRestToThePicker() {
        val outcome = MatchOutcome(
            matches = listOf(MatchHit(id1, "host", emptyList(), 0u), MatchHit(id2, "host", emptyList(), 0u)),
            siblings = emptyList(),
            warning = null,
        )
        val r = Suggestions.evaluate(index, outcome, max = 1)
        assertEquals(1, r.direct.size)
        assertTrue(r.needsPicker)
        assertEquals("git.example.com", Suggestions.siteLabel(index[1]))
    }

    @Test
    fun indexGroupsRulesPerItem() {
        val two = index + IndexEntry(id1, "Example app", "alice", false, "https://example.com/", "", emptyList())
        val items = Suggestions.matchItemsOf(two)
        assertEquals(3, items.size)
        assertEquals(2, items.first { it.itemId == id1 }.rules.size)
    }
}
