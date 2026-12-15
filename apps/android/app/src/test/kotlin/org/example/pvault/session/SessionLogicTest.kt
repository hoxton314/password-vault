package org.example.pvault.session

import org.example.pvault.BuildConfig
import org.example.pvault.ffi.AppPlatform
import org.example.pvault.ffi.CeremonyStatusInfo
import org.example.pvault.ffi.ClientInfo
import org.example.pvault.ffi.Endpoint
import org.example.pvault.ffi.ItemDetail
import org.example.pvault.ffi.ItemField
import org.example.pvault.ffi.ItemSummary
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.RegisteredKeyInfo
import org.example.pvault.ffi.SetupSession
import org.example.pvault.ffi.UrlRule
import org.example.pvault.ffi.keyFingerprint
import org.example.pvault.ffi.libraryVersion
import org.example.pvault.platform.ClipboardPolicy
import org.example.pvault.platform.SignatureDeviceKey
import org.example.pvault.platform.VpnRouteCheck
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionLogicTest {
    // --- D105 (g): the forget / sign-out confirmations say that the rollback memory is reset ----
    @Test
    fun forgetConfirmationsNameTheRollbackMemory() {
        assertTrue(ForgetText.ROLLBACK_MEMORY.contains("rollback memory"))
        assertTrue(ForgetText.ROLLBACK_MEMORY.contains("starts as a new device"))
    }

    // --- D22 lock timer -----------------------------------------------------------------------
    @Test
    fun locksAfterAMinuteInTheBackground() {
        val p = LockPolicy()
        assertFalse(p.onForeground(0))
        assertEquals(60_000L, p.onBackground(0))
        assertFalse(p.dueInBackground(59_999))
        assertTrue(p.dueInBackground(60_000))
        assertFalse(p.onForeground(30_000))
        p.onBackground(100_000)
        p.onBackground(110_000) // a second stop doesn't restart the clock
        assertTrue(p.onForeground(160_000))
        // A clock that went backwards locks (fail safe).
        p.onBackground(500_000)
        assertTrue(p.onForeground(400_000))
    }

    /**
     * Audit run 1, N5: the session feeds LockPolicy elapsedRealtime, which a clock change in
     * Settings doesn't move. Backgrounded at 5 s of uptime, then the wall clock is set back: what
     * counts is the 61 s of elapsed time, so it locks.
     */
    @Test
    fun aWallClockSetBackDoesntKeepTheVaultOpen() {
        val p = LockPolicy()
        val elapsedAtBackground = 5_000L
        p.onBackground(elapsedAtBackground)
        assertTrue(p.onForeground(elapsedAtBackground + 61_000))
        val src = java.io.File("src/main/kotlin/org/example/pvault/session/VaultSession.kt").readText()
        val lifecycle = src.substringAfter("fun onForeground()").substringBefore("private fun startKeepAlive")
        assertFalse("D22 must not read the wall clock", lifecycle.contains("currentTimeMillis"))
        assertTrue(lifecycle.contains("SystemClock.elapsedRealtime()"))
    }

    @Test
    fun aHandoffInTheBrowserGetsTheCeremonyLifetime() {
        val p = LockPolicy()
        assertEquals(LockPolicy.HANDOFF_LIMIT_MS, p.onBackground(0, inHandoff = true))
        assertFalse(p.onForeground(120_000))
        p.onBackground(0, inHandoff = true)
        assertTrue(p.onForeground(LockPolicy.HANDOFF_LIMIT_MS))
    }

    // --- D22 clipboard -------------------------------------------------------------------------
    @Test
    fun clipboardClearsOnlyOurCopyOrWhenUnreadable() {
        assertTrue(ClipboardPolicy.shouldClear(5, ClipboardPolicy.LABEL, 5))
        assertFalse(ClipboardPolicy.shouldClear(5, "Other app", 9))
        assertFalse(ClipboardPolicy.shouldClear(5, ClipboardPolicy.LABEL, 9))
        assertTrue(ClipboardPolicy.shouldClear(5, null, null))
        assertEquals(30_000L, ClipboardPolicy.CLEAR_AFTER_MS)
    }

    // --- handoff (api.md §4.5) -------------------------------------------------------------------
    @Test
    fun onlyTheServersCeremonyPageIsOpened() {
        assertTrue(CeremonyChecks.handoffUrlAllowed("https://${BuildConfig.PVAULT_SERVER_HOST}/ceremony#id=AAAA"))
        assertTrue(CeremonyChecks.handoffUrlAllowed("https://${BuildConfig.PVAULT_SERVER_HOST}:443/ceremony#id=AAAA"))
        listOf(
            null,
            "http://${BuildConfig.PVAULT_SERVER_HOST}/ceremony#id=AAAA",
            "https://${BuildConfig.PVAULT_SERVER_HOST}.evil.example/ceremony#id=AAAA",
            "https://evil.example/ceremony#id=AAAA",
            "https://${BuildConfig.PVAULT_SERVER_HOST}/ceremony?id=AAAA",
            "https://${BuildConfig.PVAULT_SERVER_HOST}/other#id=AAAA",
            "https://user@${BuildConfig.PVAULT_SERVER_HOST}/ceremony#id=AAAA",
            "https://${BuildConfig.PVAULT_SERVER_HOST}:8443/ceremony#id=AAAA",
            "javascript:alert(1)",
        ).forEach { assertFalse(it.toString(), CeremonyChecks.handoffUrlAllowed(it)) }
    }

    private fun status(satisfied: Boolean, fp: String? = null, reg: RegisteredKeyInfo? = null) =
        CeremonyStatusInfo("enrol", satisfied, "Pixel", fp, reg)

    @Test
    fun verdicts() {
        val mine = "1a2b 3c4d 5e6f 7a8b"
        assertEquals(CeremonyChecks.Verdict.Waiting, CeremonyChecks.verdict(status(false, mine), mine, false, viaCallback = false))
        assertEquals(CeremonyChecks.Verdict.Ready, CeremonyChecks.verdict(status(true, "1A2B3C4D5E6F7A8B"), mine, false, viaCallback = false))
        assertTrue(CeremonyChecks.verdict(status(true, "ffff ffff ffff ffff"), mine, false, viaCallback = true) is CeremonyChecks.Verdict.Stop)
        val reg = RegisteredKeyInfo(byteArrayOf(1), "aaaa bbbb cccc dddd", "00000000-0000-0000-0000-000000000000", "YubiKey 5 NFC")
        val v = CeremonyChecks.verdict(status(true, reg = reg), null, registration = true, viaCallback = true)
        assertEquals(CeremonyChecks.Verdict.ConfirmKey("aaaa bbbb cccc dddd", "YubiKey 5 NFC"), v)
        assertTrue(CeremonyChecks.verdict(status(true), null, registration = true, viaCallback = true) is CeremonyChecks.Verdict.Stop)
        assertFalse(CeremonyChecks.sameFingerprint("", ""))
    }

    // --- drafts --------------------------------------------------------------------------------
    private fun summary(rules: List<UrlRule>) = ItemSummary(
        itemId = "I", vaultId = "V", kind = "login", title = "T", subtitle = "alice", urls = emptyList(),
        urlRules = rules, favorite = true, trashed = false, archived = false, revision = 3uL, sensitive = false,
        tags = listOf("x"), needsRotation = false, conflictOf = null, otpKind = null, updatedMs = 0, attachmentCount = 0u, iconKey = null,
    )

    @Test
    fun editDraftsKeepEveryStoredValueWithoutRevealing() {
        val d = ItemDetail(
            summary(listOf(UrlRule("https://a.example/", "", emptyList()))),
            listOf(
                ItemField("username", "Username", "text", false, "alice"),
                ItemField("password", "Password", "hidden", true, null),
                ItemField("notes", "Notes", "hidden", true, null),
                ItemField("cf:abc", "PIN", "hidden", true, null),
            ),
            emptyList(),
        )
        val rows = Drafts.rowsFor(d)
        assertEquals(listOf("username", "password", "cf:abc"), rows.map { it.fieldId })
        assertTrue(rows.all { it.keep })
        val draft = Drafts.draft("login", " T ", rows + Drafts.Row(null, "Empty", "custom_text", false), d.summary.urlRules, null, true, true, null, null)
        assertEquals("T", draft.title)
        assertEquals(3, draft.fields.size) // the empty new row is dropped
        assertTrue(draft.fields.all { it.keep && it.value.isEmpty() })
        assertTrue(draft.keepNotes)

        val pinned = Drafts.pinned(d.summary.urlRules, "com.example", listOf("aa"))
        assertEquals(UrlRule("com.example", "android_app", listOf("aa")), pinned.last())
        val again = Drafts.pinned(pinned, "com.example", listOf("bb", "aa"))
        assertEquals(listOf("aa", "bb"), again.last().certSha256)
        val w = Drafts.withRules(d, again)
        assertEquals(again, w.urlRules)
        assertTrue(w.fields.all { it.keep })
        assertEquals(null, w.sensitive)
    }

    // --- error text never echoes library detail ------------------------------------------------
    @Test
    fun errorTextUsesCodesOnly() {
        val t = ErrorText.of(PvaultException.Network("transport_connect", "detail-XYZ"))
        assertTrue(t.contains("Tailscale"))
        assertFalse(t.contains("XYZ"))
        val s = ErrorText.of(PvaultException.Server("mp_required", 401u.toUShort(), "restart", null, "detail-XYZ"))
        assertTrue(s.contains("restarted"))
        assertFalse(s.contains("XYZ"))
    }

    // --- P78F-1: a failed master-password unlock locks the client ------------------------------
    @Test
    fun aFailedUnlockLocksExceptARollbackForAPendingRestore() {
        // Only a sync refused with `rollback` may stay signed in (and only with a restore pending).
        assertTrue(FailedUnlock.mayStaySignedIn(PvaultException.Verification("rollback", "")))
        // Everything else locks, notably the accepted login whose sync then failed (P78E-3 scenario).
        val locks = listOf(
            PvaultException.Network("tailscale_not_connected", ""),
            PvaultException.Network("transport_timeout", ""),
            PvaultException.WrongCredentials("wrong_master_password", ""),
            PvaultException.Verification("fork", ""),
            PvaultException.Server("mp_required", 401u.toUShort(), "restart", null, ""),
            PvaultException.DeviceKey("key_failed", ""),
            kotlinx.coroutines.CancellationException("left"),
            IllegalStateException("unexpected"),
        )
        for (e in locks) assertFalse(e.toString(), FailedUnlock.mayStaySignedIn(e))
    }

    // --- FFI wiring through the host library -------------------------------------------------------
    @Test
    fun aJcaKeyDrivesASetupSession() {
        assertTrue(libraryVersion().startsWith("pvault-ffi "))
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val key = SignatureDeviceKey({ pair.private }, { pair.public })
        val ep = Endpoint.production(VpnRouteCheck { null })
        assertTrue(ep.isProduction())
        val s = SetupSession(ep, ClientInfo(AppPlatform.ANDROID, VaultSession.APP_VERSION), "JVM test", key, null)
        assertEquals(keyFingerprint(key.publicKey()), s.fingerprint())
        assertEquals(16, s.deviceId().size)
        s.destroy()
        ep.destroy()
    }
}
