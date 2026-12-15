package org.example.pvault.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Synthetic AssistStructure-like trees (no device): what the classifier makes of them. */
class FieldClassifierTest {
    private val TEXT = FieldClassifier.AUTOFILL_TYPE_TEXT
    private val PASSWORD_INPUT = 0x01 or 0x80 // TYPE_CLASS_TEXT | TYPE_TEXT_VARIATION_PASSWORD
    private val EMAIL_INPUT = 0x01 or 0x20
    private val PLAIN_TEXT = 0x01

    private fun root() = NodeInfo(0, -1, className = "android.widget.FrameLayout")

    @Test
    fun nativeLoginWithHints() {
        val c = FieldClassifier.classify(listOf(
            root(),
            NodeInfo(1, 0, autofillHints = listOf("username"), autofillType = TEXT, inputType = PLAIN_TEXT),
            NodeInfo(2, 0, autofillHints = listOf("password"), autofillType = TEXT, inputType = PASSWORD_INPUT, focused = true),
        ))
        assertEquals(listOf(1), c.usernames)
        assertEquals(listOf(2), c.passwords)
        assertFalse(c.inWebview)
        assertNull(c.webDomain)
        assertEquals(2, c.focusedIndex)
    }

    @Test
    fun inputTypesAndWordsWithoutHints() {
        val c = FieldClassifier.classify(listOf(
            root(),
            NodeInfo(1, 0, autofillType = TEXT, inputType = EMAIL_INPUT, idEntry = "field_one"),
            NodeInfo(2, 0, autofillType = TEXT, inputType = PASSWORD_INPUT),
            NodeInfo(3, 0, autofillType = TEXT, inputType = PLAIN_TEXT, hint = "Search"),
        ))
        assertEquals(listOf(1), c.usernames)
        assertEquals(listOf(2), c.passwords)
        assertTrue(3 !in c.fields)
    }

    @Test
    fun passwordAloneTakesThePrecedingTextFieldAsUsername() {
        val c = FieldClassifier.classify(listOf(
            root(),
            NodeInfo(1, 0, autofillType = TEXT, inputType = PLAIN_TEXT, hint = "Your ID"),
            NodeInfo(2, 0, autofillType = TEXT, inputType = PASSWORD_INPUT),
        ))
        assertEquals(listOf(1), c.usernames)
    }

    @Test
    fun nonTextAndInvisibleNodesAreIgnored() {
        val c = FieldClassifier.classify(listOf(
            root(),
            NodeInfo(1, 0, autofillType = 2, autofillHints = listOf("password")), // toggle
            NodeInfo(2, 0, autofillType = TEXT, autofillHints = listOf("password"), visible = false),
        ))
        assertTrue(c.isEmpty)
    }

    @Test
    fun newPasswordFormsAreNotFilled() {
        val c = FieldClassifier.classify(listOf(
            root(),
            NodeInfo(1, 0, autofillType = TEXT, htmlTag = "input", htmlAttrs = mapOf("type" to "password", "autocomplete" to "new-password")),
            NodeInfo(2, 0, autofillType = TEXT, autofillHints = listOf("newPassword")),
        ))
        assertTrue(c.passwords.isEmpty())
    }

    @Test
    fun browserFormWithWebDomainAndOtp() {
        val c = FieldClassifier.classify(listOf(
            NodeInfo(0, -1, className = "android.widget.FrameLayout"),
            NodeInfo(1, 0, className = "android.webkit.WebView", webDomain = "git.example.com", webScheme = "https"),
            NodeInfo(2, 1, autofillType = TEXT, htmlTag = "input", htmlAttrs = mapOf("type" to "email", "name" to "login")),
            NodeInfo(3, 1, autofillType = TEXT, htmlTag = "input", htmlAttrs = mapOf("type" to "password"), focused = true),
            NodeInfo(4, 1, autofillType = TEXT, htmlTag = "input", htmlAttrs = mapOf("autocomplete" to "one-time-code")),
            NodeInfo(5, 1, autofillType = TEXT, htmlTag = "input", htmlAttrs = mapOf("type" to "hidden", "name" to "password")),
        ))
        assertEquals(listOf(2), c.usernames)
        assertEquals(listOf(3), c.passwords)
        assertEquals(listOf(4), c.otps)
        assertEquals("git.example.com", c.webDomain)
        assertEquals("https", c.webScheme)
        // DC-9: the focused node sits in a WebView, so the core gets in_webview = true.
        assertTrue(c.inWebview)
    }

    @Test
    fun ancestorWebDomainMarksWebContentEvenWithoutWebViewClass() {
        val c = FieldClassifier.classify(listOf(
            NodeInfo(0, -1),
            NodeInfo(1, 0, className = "org.mozilla.geckoview.GeckoView", webDomain = "example.com"),
            NodeInfo(2, 1, autofillType = TEXT, autofillHints = listOf("password"), focused = true),
        ))
        assertTrue(c.inWebview)
        assertEquals("example.com", c.webDomain)
    }
}
