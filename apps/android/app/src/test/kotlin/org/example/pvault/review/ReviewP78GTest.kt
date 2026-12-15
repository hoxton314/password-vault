package org.example.pvault.review

import org.example.pvault.BuildConfig
import org.example.pvault.ffi.CeremonyStatusInfo
import org.example.pvault.ffi.RegisteredKeyInfo
import org.example.pvault.session.CeremonyChecks
import org.example.pvault.session.Handoff
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Review F of the /ceremony page, app half of P78G-2 (docs/spec/review/ceremony-page.md): a
 * registration handoff (`key_add`) that comes back **without** the page's `ceremony-done` callback
 * never offers the "They match" confirmation; it stops with the page's "don't confirm" words.
 */
class ReviewP78GTest {
    private val id = "AAECAwQFBgcICQoLDA0ODw"
    private val url = "https://${BuildConfig.PVAULT_SERVER_HOST}/ceremony#id=$id"
    private val callback = "pvault-auth://ceremony-done?id=$id"
    private val stranger = RegisteredKeyInfo(byteArrayOf(7), "dead beef 0bad f00d", "00000000-0000-0000-0000-000000000000", "YubiKey 5 NFC")
    private fun satisfied(reg: RegisteredKeyInfo? = stranger) = CeremonyStatusInfo("key_add", true, "Pixel", null, reg)

    @After
    fun clear() {
        Handoff.opener = null
        Handoff.returned()
    }

    @Test
    fun registrationWithoutTheCallbackStopsInsteadOfAskingToConfirm() {
        val v = CeremonyChecks.verdict(satisfied(), null, registration = true, viaCallback = false)
        assertTrue(v is CeremonyChecks.Verdict.Stop)
        val why = (v as CeremonyChecks.Verdict.Stop).why
        assertTrue(why, why.contains("Don't confirm a key in the app for this request; start again."))
        assertFalse("no key facts in the stop", why.contains(stranger.credentialFingerprint))
    }

    @Test
    fun registrationWithTheCallbackStillAsksToCompare() {
        assertEquals(
            CeremonyChecks.Verdict.ConfirmKey(stranger.credentialFingerprint, stranger.model),
            CeremonyChecks.verdict(satisfied(), null, registration = true, viaCallback = true),
        )
    }

    @Test
    fun unansweredRegistrationWaitsEitherWay() {
        val open = CeremonyStatusInfo("key_add", false, "Pixel", null, null)
        assertEquals(CeremonyChecks.Verdict.Waiting, CeremonyChecks.verdict(open, null, registration = true, viaCallback = false))
    }

    @Test
    fun assertionsDontNeedTheCallback() {
        val s = CeremonyStatusInfo("stepup", true, "Pixel", null, null)
        assertEquals(CeremonyChecks.Verdict.Ready, CeremonyChecks.verdict(s, null, registration = false, viaCallback = false))
    }

    @Test
    fun onlyThisCeremonysExactCallbackCounts() {
        assertTrue(CeremonyChecks.isCallbackFor(url, callback))
        listOf(
            null,
            "pvault-auth://ceremony-done?id=AAECAwQFBgcICQoLDA0OEA", // another ceremony
            "pvault-auth://ceremony-done",
            "pvault-auth://ceremony-done?id=$id&x=1",
            "pvault-auth://ceremony-done/x?id=$id",
            "pvault-auth://evil@ceremony-done?id=$id",
            "pvault-auth://ceremony-done:1?id=$id",
            "pvault-auth://ceremony-done?id=$id#f",
            "pvault-auth://other?id=$id",
            "https://ceremony-done?id=$id",
        ).forEach { assertFalse(it.toString(), CeremonyChecks.isCallbackFor(url, it)) }
        assertFalse("handoff URL without a valid id", CeremonyChecks.isCallbackFor("https://${BuildConfig.PVAULT_SERVER_HOST}/ceremony#id=AAAA", "pvault-auth://ceremony-done?id=AAAA"))
    }

    @Test
    fun handoffReportsHowTheVisitEnded() = runBlocking {
        Handoff.opener = { Handoff.returned(callback) }
        assertTrue("callback", Handoff.openAndWait(url))
        Handoff.opener = { Handoff.returned() }
        assertFalse("closed tab / resume", Handoff.openAndWait(url))
        Handoff.opener = { Handoff.returned("pvault-auth://ceremony-done?id=AAECAwQFBgcICQoLDA0OEA") }
        assertFalse("another ceremony's callback", Handoff.openAndWait(url))
        Handoff.opener = { }
        assertFalse("timeout", Handoff.openAndWait(url, timeoutMs = 20))
    }
}
