package org.example.pvault.review

import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.security.keystore.KeyProperties
import android.text.InputType
import android.view.inputmethod.EditorInfo
import org.example.pvault.BuildConfig
import org.example.pvault.autofill.FieldClassifier
import org.example.pvault.autofill.FillPolicy
import org.example.pvault.autofill.FillTickets
import org.example.pvault.autofill.NodeInfo
import org.example.pvault.ffi.ItemDraft
import org.example.pvault.ffi.MatchHit
import org.example.pvault.ffi.MatchOutcome
import org.example.pvault.platform.AppIdentity
import org.example.pvault.platform.AppSigners
import org.example.pvault.platform.Biometrics
import org.example.pvault.platform.SensitiveGatePolicy
import org.example.pvault.platform.UserAuthMode
import org.example.pvault.session.Drafts
import org.example.pvault.session.Handoff
import org.example.pvault.session.LockPolicy
import org.example.pvault.ui.ImeHardening
import java.io.File
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The fixes for docs/spec/review/phase7-8-android.md (P78B-1 … P78B-9). Synthetic data only. */
class Phase78BFixTest {
    @After
    fun resetHandoff() {
        Handoff.opener = null
        Handoff.returned()
    }

    // --- P78B-1 -------------------------------------------------------------------------------

    private fun draft(sensitive: Boolean?) = ItemDraft(
        kind = "login", title = "t", fields = emptyList(), urlRules = emptyList(), notes = null,
        keepNotes = true, favorite = false, tags = null, sensitive = sensitive,
    )

    @Test
    fun p78b1_unmarkingASensitiveItemNeedsTheGate() {
        assertTrue(Drafts.weakensSensitive(storedSensitive = true, draft(false)))
        assertFalse(Drafts.weakensSensitive(true, draft(true)))
        assertFalse(Drafts.weakensSensitive(true, draft(null))) // keeps the stored flag
        assertFalse(Drafts.weakensSensitive(false, draft(false)))
        assertFalse(Drafts.weakensSensitive(false, draft(true))) // marking is never a weakening
    }

    // --- P78B-2: tickets ---------------------------------------------------------------------

    private var n = 0
    private fun tickets(ttl: Long = 1000) = FillTickets<String>(ttlMs = ttl, capacity = 4, random = { "nonce${n++}" })
    private val seenNull = FillTickets.Observed.Seen<String?>(null)

    @Test
    fun p78b2_aTicketIsRedeemedOnceForItsPackage() {
        val t = tickets()
        val a = t.issue("com.example.app", null, "item1", "target", 0)
        val got = t.redeem(a, listOf("com.example.app", "com.example.app"), seenNull, 10)
        assertEquals("item1", got?.itemId)
        assertEquals("target", got?.payload)
        assertNull("replay", t.redeem(a, listOf("com.example.app"), seenNull, 11))
    }

    @Test
    fun p78b2_unknownExpiredOrForeignTicketsGetNothing() {
        val t = tickets(ttl = 100)
        assertNull(t.redeem(null, emptyList(), FillTickets.Observed.Unknown, 0))
        assertNull(t.redeem("forged", emptyList(), FillTickets.Observed.Unknown, 0))
        val a = t.issue("com.example.app", null, null, "x", 0)
        assertNull("expired", t.redeem(a, listOf("com.example.app"), seenNull, 100))
        val b = t.issue("com.example.app", null, null, "x", 0)
        assertNull("other app", t.redeem(b, listOf("com.example.app", "com.evil"), seenNull, 1))
        assertNull("a failed probe spends it", t.redeem(b, listOf("com.example.app"), seenNull, 2))
        val c = t.issue("com.example.app", null, null, "x", 0)
        assertNull("web content appeared", t.redeem(c, listOf("com.example.app"), FillTickets.Observed.Seen("evil.example"), 1))
        val d = t.issue("com.example.app", "a.example", null, "x", 0)
        assertNull("another page", t.redeem(d, listOf("com.example.app"), FillTickets.Observed.Seen("b.example"), 1))
        val e = t.issue("com.example.app", "a.example", null, "x", 0)
        assertNotNull("same page, structure seen", t.redeem(e, listOf("com.example.app", null), FillTickets.Observed.Seen("a.example"), 1))
    }

    @Test
    fun p78b2_aNewRequestRetiresTheOldRowsAndCapacityIsBounded() {
        val t = tickets()
        val old = t.issue("com.example.app", null, "i", "x", 0)
        val other = t.issue("com.other", null, "i", "x", 0)
        t.newRequest("com.example.app")
        assertNull(t.redeem(old, listOf("com.example.app"), seenNull, 1))
        assertNotNull(t.redeem(other, listOf("com.other"), seenNull, 1))
        repeat(10) { t.issue("p$it", null, null, "x", 0) }
        assertTrue(t.size <= 4)
    }

    @Test
    fun p78b2_nonceIsRandom128Bits() {
        val a = FillTickets.randomNonce()
        assertEquals(32, a.length)
        assertFalse(a == FillTickets.randomNonce())
    }

    // --- P78B-2: fill-time decisions ---------------------------------------------------------

    private val id = "B1" + "A".repeat(20)
    private fun outcome(vararg flags: String, warning: String? = null) =
        MatchOutcome(listOf(MatchHit(id, "host", flags.toList(), 0u)), emptyList(), warning)

    @Test
    fun p78b2_fillOneRechecksTheMatch() {
        assertTrue(FillPolicy.directFillAllowed(outcome(), id, sensitive = false, webContent = false))
        assertFalse("not a match for this app", FillPolicy.directFillAllowed(outcome(), "other", false, false))
        assertFalse(FillPolicy.directFillAllowed(outcome("app_unpinned"), id, false, false))
        assertFalse(FillPolicy.directFillAllowed(outcome("copy_only"), id, false, false))
        assertFalse(FillPolicy.directFillAllowed(outcome(warning = "web_content_in_app"), id, false, false))
        assertFalse("web content in the target", FillPolicy.directFillAllowed(outcome(), id, false, webContent = true))
        assertTrue(FillPolicy.directFillAllowed(outcome("possibly_framed"), id, sensitive = false, webContent = false))
        assertFalse(FillPolicy.directFillAllowed(outcome("possibly_framed"), id, sensitive = true, webContent = false))
    }

    @Test
    fun p78b2_pickerCopyOnlyFailsClosed() {
        val loaded = FillPolicy.Candidates.Loaded(outcome())
        assertFalse(FillPolicy.copyOnly(false, loaded))
        assertTrue("loading", FillPolicy.copyOnly(false, FillPolicy.Candidates.Loading))
        assertTrue("failed", FillPolicy.copyOnly(false, FillPolicy.Candidates.Failed))
        assertTrue("target is web content", FillPolicy.copyOnly(FillPolicy.webContent("a.example", false), loaded))
        assertTrue(FillPolicy.copyOnly(FillPolicy.webContent(null, true), loaded))
        assertTrue(FillPolicy.copyOnly(false, FillPolicy.Candidates.Loaded(outcome(warning = "web_content_in_app"))))
    }

    // --- P78B-3: every exit path clears the handoff ------------------------------------------

    private val ceremonyUrl = "https://${BuildConfig.PVAULT_SERVER_HOST}/ceremony#id=AAAAAAAAAAAAAAAAAAAAAA"

    @Test
    fun p78b3_cancelledHandoffIsNotWaiting() = runBlocking {
        Handoff.opener = { }
        val job = async(start = CoroutineStart.UNDISPATCHED) { Handoff.openAndWait(ceremonyUrl) }
        assertTrue(Handoff.waiting)
        job.cancel()
        job.join()
        assertFalse(Handoff.waiting)
        assertEquals(LockPolicy.DEFAULT_BACKGROUND_LIMIT_MS, LockPolicy().onBackground(0L, Handoff.waiting))
    }

    @Test
    fun p78b3_timedOutHandoffIsNotWaiting() = runBlocking {
        Handoff.opener = { }
        Handoff.openAndWait(ceremonyUrl, timeoutMs = 20)
        assertFalse(Handoff.waiting)
    }

    @Test
    fun p78b3_returnedHandoffIsNotWaiting() = runBlocking {
        Handoff.opener = { Handoff.returned() }
        Handoff.openAndWait(ceremonyUrl)
        assertFalse(Handoff.waiting)
    }

    // --- P78B-4: see Phase78BReviewTest.webviewFieldsAreNotTargetsOfAnAppFill; and HTML nodes ---

    @Test
    fun p78b4_htmlFieldsWithoutAWebviewClassAreWebContent() {
        val text = FieldClassifier.AUTOFILL_TYPE_TEXT
        val nodes = listOf(
            NodeInfo(0, -1, className = "android.widget.FrameLayout"),
            NodeInfo(1, 0, className = "android.widget.EditText", autofillHints = listOf("username"), autofillType = text, inputType = 0x01, focused = true),
            NodeInfo(2, 0, className = "org.example.Renderer"), // a WebView-like view, no domain
            NodeInfo(3, 2, autofillType = text, htmlTag = "input", htmlAttrs = mapOf("type" to "password")),
            NodeInfo(4, 2, autofillType = text, htmlTag = "input", htmlAttrs = mapOf("type" to "email")),
        )
        val cls = FieldClassifier.classify(nodes)
        assertFalse(cls.inWebview)
        assertEquals(listOf(1), cls.usernames)
        assertTrue(cls.passwords.isEmpty())
    }

    // --- P78B-5 -------------------------------------------------------------------------------

    @Test
    fun p78b5_d24GateIsStrongBiometricsWithConfirmationOrTheMasterPassword() {
        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG, SensitiveGatePolicy.KEY_AUTH_TYPES)
        // Per use: every signature needs its own prompt (P78A-1's proof, one prompt = one use).
        assertEquals(0, SensitiveGatePolicy.KEY_AUTH_TIMEOUT_S)
        assertEquals("SHA256withECDSA", SensitiveGatePolicy.SIGNATURE_ALGORITHM)
        assertEquals("secp256r1", SensitiveGatePolicy.CURVE)
        assertEquals(0, SensitiveGatePolicy.KEY_AUTH_TYPES and KeyProperties.AUTH_DEVICE_CREDENTIAL)
        assertEquals(BIOMETRIC_STRONG, SensitiveGatePolicy.PROMPT_AUTHENTICATORS)
        assertEquals(0, SensitiveGatePolicy.PROMPT_AUTHENTICATORS and DEVICE_CREDENTIAL)
        assertTrue(SensitiveGatePolicy.CONFIRMATION_REQUIRED)
        assertTrue(SensitiveGatePolicy.biometricFirst(UserAuthMode.BIOMETRIC))
        // A phone without strong biometrics goes straight to the master password, never the PIN.
        assertFalse(SensitiveGatePolicy.biometricFirst(UserAuthMode.DEVICE_CREDENTIAL))
        assertEquals(BIOMETRIC_STRONG, Biometrics.authenticatorsFor(UserAuthMode.BIOMETRIC, allowCredential = false))
    }

    // --- P78B-6 -------------------------------------------------------------------------------

    @Test
    fun p78b6_manifestDeclaresHideOverlayWindows() {
        val manifest = listOf("src/main/AndroidManifest.xml", "app/src/main/AndroidManifest.xml").map(::File).first { it.exists() }
        assertTrue(manifest.readText().contains("android.permission.HIDE_OVERLAY_WINDOWS"))
    }

    // --- P78B-7 -------------------------------------------------------------------------------

    @Test
    fun p78b7_siblingConfirmationNamesBothHosts() {
        val (_, text) = FillPolicy.siblingConfirmation("git.example.com", "drive.example.com")!!
        assertTrue(text.contains("git.example.com") && text.contains("drive.example.com"))
        assertNull("no page host, no sibling fill", FillPolicy.siblingConfirmation("git.example.com", null))
        assertNull(FillPolicy.siblingConfirmation("git.example.com", " "))
    }

    // --- P78B-8 -------------------------------------------------------------------------------

    @Test
    fun p78b8_keyboardNeverLearnsAndSecretsGetNoSuggestions() {
        assertTrue(ImeHardening.imeOptions(EditorInfo.IME_ACTION_DONE) and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING != 0)
        val text = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_AUTO_CORRECT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        val secret = ImeHardening.inputType(text, noSuggestions = true)
        assertTrue(secret and InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS != 0)
        assertEquals(0, secret and InputType.TYPE_TEXT_FLAG_AUTO_CORRECT)
        assertTrue(secret and InputType.TYPE_TEXT_FLAG_MULTI_LINE != 0)
        assertEquals(text, ImeHardening.inputType(text, noSuggestions = false))
        assertEquals(InputType.TYPE_CLASS_NUMBER, ImeHardening.inputType(InputType.TYPE_CLASS_NUMBER, true))
    }

    // --- P78B-9 -------------------------------------------------------------------------------

    private fun app(installer: String?, initiator: String?) =
        AppIdentity("com.example.app", listOf(ByteArray(32)), emptyList(), installer, initiator, label = "Example")

    @Test
    fun p78b9_pinPromptChecksAndShowsTheInitiator() {
        val play = "com.android.vending"
        assertFalse(AppSigners.installerWarning(app(play, play)))
        // adb install -i com.android.vending: the claim says Play, the initiator is the shell.
        val faked = app(play, "com.android.shell")
        assertTrue(AppSigners.installerWarning(faked))
        assertTrue(AppSigners.installerWarning(app(play, null)))
        val text = AppSigners.pinPrompt(faked, listOf("00".repeat(32)))
        assertTrue(text.contains("com.android.shell"))
        assertTrue(text.contains("not proof"))
        assertTrue(text.contains("⚠"))
        assertTrue(text.contains("\"Example\" (com.example.app)"))
    }
}
