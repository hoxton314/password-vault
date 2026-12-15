package org.example.pvault.passkey

import org.example.pvault.ffi.PasskeyIdentity
import java.security.MessageDigest
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Review D (docs/spec/review/phase7-8-passkeys.md): the proof tests (they failed before the fixes)
 * and the fixes' cases. Pure JVM + the host `libpvault_ffi.so`, synthetic data.
 */
class ReviewP78DTest {
    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val challenge = b64.encodeToString(ByteArray(32) { it.toByte() })

    private fun identity(rp: String, item: String, cred: String = item) =
        PasskeyIdentity(
            vaultId = "V".repeat(22), itemId = item, title = "Login $item", sensitive = false,
            credentialId = cred.toByteArray(), rpId = rp, userHandle = byteArrayOf(1), userName = "alice",
            displayName = null, createdAtMs = 1uL,
        )

    /**
     * P78D-1 (fixed): the begin phase used to list the vault's passkeys of any RP for any app
     * ([PasskeyPolicy.caller] has no RP input, so an unrelated app is a full `App` caller). Now the
     * answer depends on the vault only through [PasskeyPolicy.pinnedEntries] (logins the caller is
     * pinned on): an app pinned on nothing gets the same constant action whether the vault is
     * locked, unlocked, empty, or holds passkeys of the RP it names (and whatever its
     * `allowCredentials` match).
     */
    @Test
    fun p78d_1_an_unpinned_app_gets_one_constant_answer_in_every_vault_state() {
        val attacker = MessageDigest.getInstance("SHA-256").digest("synthetic attacker cert".toByteArray())
        val rps = listOf("bank.example.com", "clinic.example.org", "dating.example.net")
        for (rp in rps) {
            // Still a native-app caller (its own origin goes into clientDataJSON)…
            assertTrue(PasskeyPolicy.caller("com.example.flashlight", listOf(attacker), false) { null } is PasskeyPolicy.Caller.App)
            // …but what it sees doesn't depend on the vault.
            val vaults = mapOf(
                "locked" to null,
                "unlocked, empty" to emptyList(),
                "unlocked, a passkey of $rp" to listOf(identity(rp, "i1")),
                "unlocked, several of $rp" to listOf(identity(rp, "i1"), identity(rp, "i2"), identity(rp, "i3", "c3")),
                "unlocked, passkeys of other RPs" to listOf(identity("other.example", "i9")),
            )
            for ((state, refs) in vaults) {
                // Pinned on nothing; or pinned on a login that has no passkey of this RP.
                for (linked in listOf(emptySet(), setOf("i9"))) {
                    val answer = PasskeyPolicy.beginAnswer(
                        callerRefused = false, hasOptions = true, enrolled = true,
                        pinned = refs?.let { PasskeyPolicy.pinnedEntries(it, rp, linked) },
                    )
                    assertEquals("$rp / $state / pinned on $linked", PasskeyPolicy.BeginAnswer.Constant, answer)
                }
            }
        }
    }

    /** P78D-1: a caller pinned on a login gets that login's rows (only), next to the constant action. */
    @Test
    fun p78d_1_a_pinned_app_gets_the_rows_of_its_pinned_logins_only() {
        val rp = "bank.example.com"
        val refs = listOf(identity(rp, "pinned"), identity(rp, "other"), identity("x.example", "pinned", "c2"))
        val answer = PasskeyPolicy.beginAnswer(false, true, true, PasskeyPolicy.pinnedEntries(refs, rp, setOf("pinned")))
        assertTrue(answer is PasskeyPolicy.BeginAnswer.Pinned)
        val rows = (answer as PasskeyPolicy.BeginAnswer.Pinned).entries
        assertEquals(listOf("pinned"), rows.map { it.identity.itemId })
        assertEquals(listOf(rp), rows.map { it.identity.rpId })
    }

    /** P78D-1: refused callers, no usable option and a phone without a device get nothing, as before. */
    @Test
    fun p78d_1_nothing_cases_are_vault_independent() {
        for (pinned in listOf(null, emptyList(), PasskeyPolicy.pinnedEntries(listOf(identity("a.example", "i")), "a.example", setOf("i")))) {
            assertEquals(PasskeyPolicy.BeginAnswer.Nothing, PasskeyPolicy.beginAnswer(true, true, true, pinned))
            assertEquals(PasskeyPolicy.BeginAnswer.Nothing, PasskeyPolicy.beginAnswer(false, false, true, pinned))
            assertEquals(PasskeyPolicy.BeginAnswer.Nothing, PasskeyPolicy.beginAnswer(false, true, false, pinned))
        }
    }

    /**
     * P78D-2: the RP ID check accepted what WebAuthn and the extension (`check_rp_id`) refuse: IP
     * literals, single labels and public suffixes. Now the parser runs the library's check
     * (`passkeyCheckRpId`), which create and assert run again.
     */
    @Test
    fun p78d_2_rp_id_accepts_ip_literals_single_labels_and_public_suffixes() {
        val accepted = listOf("192.168.1.1", "10.0.0.1", "localhost", "com", "co.uk", "github.io")
            .filter { runCatching { WebAuthnOptions.rpId(it) }.isSuccess }
        assertTrue("accepted as RP IDs: $accepted", accepted.isEmpty())
    }

    /**
     * P78D-2: `user.name` was taken raw (no length bound, newlines, bidi controls) and shown in the
     * "Save passkey?" dialog **before** the "isn't linked to this login" warning. Now it is cleaned
     * (`passkeyDisplayText`) and the dialog puts the warning first.
     */
    @Test
    fun p78d_2_user_name_is_taken_raw() {
        val name = "alice\n\nVerified: this app belongs to bank.example.com.‮" + "\n".repeat(8 * 1024)
        val json = """{"rp":{"id":"bank.example.com","name":"Bank"},"user":{"id":"${b64.encodeToString(byteArrayOf(1, 2, 3))}",""" +
            """"name":${Json.quote(name)},"displayName":"Alice"},"challenge":"$challenge",""" +
            """"pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""
        val got = WebAuthnOptions.create(json).userName
        val clean = got.length <= 256 && got.none { it == '\n' || it == '‮' || it.isISOControl() }
        assertTrue("user.name kept raw (${got.length} chars, newlines/U+202E included)", clean)
    }

    /** P78D-2: registrable domains and names under one still pass, lower-cased. */
    @Test
    fun p78d_2_rp_id_keeps_accepting_real_domains() {
        for (ok in listOf("example.com", "login.Example.com", "alice.github.io", "xn--bcher-kva.example")) {
            assertEquals(ok.lowercase(), WebAuthnOptions.rpId(ok))
        }
    }
}
