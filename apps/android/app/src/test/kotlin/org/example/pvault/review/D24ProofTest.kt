package org.example.pvault.review

import org.example.pvault.ffi.AppPlatform
import org.example.pvault.ffi.ClientInfo
import org.example.pvault.ffi.Endpoint
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.SensitivePurpose
import org.example.pvault.ffi.VaultClient
import org.example.pvault.ffi.itemTemplate
import org.example.pvault.platform.SensitiveGateKey
import org.example.pvault.platform.SignatureDeviceKey
import org.example.pvault.platform.VpnRouteCheck
import org.example.pvault.session.Drafts
import org.example.pvault.session.ErrorText
import org.example.pvault.session.SensitiveProof
import org.example.pvault.session.VaultSession
import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * D24 through the FFI's proof flow (review P78A-1; crates/pvault-ffi README "D24"): the app's
 * [SensitiveProof] driving a real [VaultClient] from the host `libpvault_ffi.so`, with JDK P-256
 * keys standing in for the Keystore device key and the sensitive-gate key (same JCA
 * `SHA256withECDSA` path as the Keystore).
 *
 * The app's bindings have no dev-server transport, so the client here is a **locked** client of a
 * synthetic fresh device (no account data, no network). That covers the gate's state machine
 * (register, challenge, sign, answer, single use, replay, wrong key, missing key, master-password
 * fallback using the challenge up) and that a proof never bypasses the lock. "The proven call
 * succeeds once, the next one needs another proof" needs an unlocked vault: it is
 * `crates/pvault-ffi/tests/review_p78a.rs` (`p78a_1_proofs_are_single_use_…`, against an
 * in-process server). Synthetic data only.
 */
class D24ProofTest {
    private val item = "A".repeat(22)
    private val other = "B".repeat(21) + "A"
    private lateinit var endpoint: Endpoint
    private lateinit var gateKey: KeyPair
    private lateinit var client: VaultClient

    private fun p256(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun sign(key: KeyPair, message: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(message)
            sign()
        }

    @Before
    fun setUp() {
        val device = p256()
        gateKey = p256()
        endpoint = Endpoint.production(VpnRouteCheck { null }) // constructing a client connects nowhere
        client = VaultClient(
            endpoint, ClientInfo(AppPlatform.ANDROID, VaultSession.APP_VERSION),
            SyntheticState.deviceState(device.public as ECPublicKey),
            SignatureDeviceKey({ device.private }, { device.public }),
        )
    }

    @After
    fun tearDown() {
        client.destroy()
        endpoint.destroy()
    }

    /** The real client behind the app's [SensitiveProof.GateCalls] (the app goes through VaultSession.call). */
    private inner class ClientCalls : SensitiveProof.GateCalls {
        val issued = mutableListOf<ByteArray>()
        override suspend fun challenge(itemId: String, purpose: SensitivePurpose, context: ByteArray?) =
            (if (context != null) client.passkeyChallenge(itemId, context) else client.sensitiveChallenge(itemId, purpose))
                .also { issued += it }

        override suspend fun answer(itemId: String, purpose: SensitivePurpose, signature: ByteArray) =
            client.answerSensitiveChallenge(itemId, purpose, signature)

        override suspend fun answerWithPassword(itemId: String, purpose: SensitivePurpose, masterPassword: String) =
            client.answerSensitiveChallengeWithPassword(itemId, purpose, masterPassword)
    }

    /** A biometric prompt that "passes" and signs with [key]; records what it was asked. */
    private class Ui(var key: KeyPair?, private val mp: String? = null, private val cancel: Boolean = false) :
        SensitiveProof.ProofUi {
        var prompts = 0
        var mpAsked = 0
        val told = mutableListOf<String>()
        var lastSignature: ByteArray? = null

        override suspend fun sign(challenge: ByteArray, purpose: SensitivePurpose): SensitiveProof.Signed {
            prompts++
            if (cancel) return SensitiveProof.Signed.Cancelled
            val k = key ?: return SensitiveProof.Signed.UsePassword
            return SensitiveProof.Signed.Signature(
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(k.private)
                    update(challenge)
                    sign()
                }.also { lastSignature = it },
            )
        }

        override suspend fun masterPassword(purpose: SensitivePurpose): String? {
            mpAsked++
            return mp
        }

        override suspend fun tell(title: String, text: String) {
            told += title
        }
    }

    private inline fun <reified E : PvaultException> expect(code: String, block: () -> Unit) {
        try {
            block()
            fail("expected $code")
        } catch (e: PvaultException) {
            assertTrue("${e::class.simpleName} ${e.code()}", e is E)
            assertEquals(code, e.code())
        }
    }

    private fun PvaultException.code(): String = when (this) {
        is PvaultException.Locked -> code
        is PvaultException.DeviceKey -> code
        is PvaultException.InvalidInput -> code
        is PvaultException.WrongCredentials -> code
        is PvaultException.Internal -> code
        else -> this::class.simpleName.orEmpty()
    }

    @Test
    fun gateKeyRegistersOncePerClient() {
        client.setSensitiveGateKey(gateKey.public.encoded) // SPKI DER, as the Keystore's getEncoded()
        client.setSensitiveGateKey(gateKey.public.encoded) // the same key again: no-op
        expect<PvaultException.DeviceKey>("gate_key_mismatch") { client.setSensitiveGateKey(p256().public.encoded) }
        expect<PvaultException.DeviceKey>("bad_public_key") { client.setSensitiveGateKey(byteArrayOf(1, 2, 3)) }
    }

    @Test
    fun aSignedChallengeIsOneProofAndCantBeReplayed() = runBlocking {
        client.setSensitiveGateKey(gateKey.public.encoded)
        val calls = ClientCalls()
        val ui = Ui(gateKey)
        assertTrue(SensitiveProof.prove(calls, ui, item, SensitivePurpose.REVEAL, biometricFirst = true))
        assertEquals("one prompt", 1, ui.prompts)
        assertEquals(0, ui.mpAsked)
        // The challenge binds the item and the purpose (domain tag, device id, item id, purpose, nonce).
        val msg = calls.issued.single()
        assertTrue(String(msg, Charsets.ISO_8859_1).contains(item))
        assertTrue(String(msg, Charsets.ISO_8859_1).contains("reveal"))
        // Replay of the same signature: the challenge is used up.
        expect<PvaultException.Locked>("no_challenge") { client.answerSensitiveChallenge(item, SensitivePurpose.REVEAL, ui.lastSignature!!) }
        // Two challenges never repeat (fresh nonce).
        val a = client.sensitiveChallenge(item, SensitivePurpose.FILL)
        val b = client.sensitiveChallenge(item, SensitivePurpose.FILL)
        assertFalse(a.contentEquals(b))
        // A signature over another item's / purpose's challenge doesn't answer this one.
        val forOther = client.sensitiveChallenge(other, SensitivePurpose.REVEAL)
        expect<PvaultException.DeviceKey>("bad_signature") { client.answerSensitiveChallenge(item, SensitivePurpose.FILL, sign(gateKey, forOther)) }
        // …and that attempt used the FILL challenge up.
        expect<PvaultException.Locked>("no_challenge") { client.answerSensitiveChallenge(item, SensitivePurpose.FILL, sign(gateKey, b)) }
    }

    @Test
    fun aProofNeverOpensALockedVault() = runBlocking {
        client.setSensitiveGateKey(gateKey.public.encoded)
        assertTrue(SensitiveProof.prove(ClientCalls(), Ui(gateKey), item, SensitivePurpose.REVEAL, true))
        expect<PvaultException.Locked>("locked") { client.revealField(item, "password") }
        expect<PvaultException.Locked>("locked") { client.fillCredential(item) }
        // …and the app treats that as a lock, but never a D24 code.
        assertTrue(VaultSession.locksSession(PvaultException.Locked("locked", "")))
        for (c in listOf("reauth_required", "no_challenge", "challenge_expired", "mp_entry_required")) {
            assertFalse(c, VaultSession.locksSession(PvaultException.Locked(c, "")))
        }
    }

    @Test
    fun aKeyTheLibraryRefusesFallsBackToTheMasterPassword() = runBlocking {
        client.setSensitiveGateKey(gateKey.public.encoded)
        val calls = ClientCalls()
        val ui = Ui(key = p256(), mp = "synthetic master password")
        // The wrong key signs → bad_signature → the master password, on a fresh challenge. The
        // client is locked, so the Argon2id compare can't run: `locked`. The fresh challenge was
        // used up all the same (README: "used up whether the answer is right or wrong").
        expect<PvaultException.Locked>("locked") { SensitiveProof.prove(calls, ui, item, SensitivePurpose.FILL, true) }
        assertEquals(1, ui.prompts)
        assertEquals(1, ui.mpAsked)
        assertEquals("a fresh challenge for the master password", 2, calls.issued.size)
        expect<PvaultException.Locked>("no_challenge") { client.answerSensitiveChallenge(item, SensitivePurpose.FILL, sign(gateKey, calls.issued[1])) }
    }

    @Test
    fun noRegisteredKeyMeansTheMasterPassword() = runBlocking {
        // A client without a gate key (DEVICE_CREDENTIAL phone, or a key that couldn't be made).
        val ch = client.sensitiveChallenge(item, SensitivePurpose.REVEAL)
        try {
            client.answerSensitiveChallenge(item, SensitivePurpose.REVEAL, sign(gateKey, ch))
            fail()
        } catch (e: PvaultException.DeviceKey) {
            assertEquals("gate_key_missing", e.code)
            assertEquals(SensitiveProof.Outcome.UsePassword, SensitiveProof.outcome(e))
        }
        // biometricFirst = false (DEVICE_CREDENTIAL phone): no prompt at all, straight to the MP.
        val ui = Ui(gateKey, mp = null)
        assertFalse(SensitiveProof.prove(ClientCalls(), ui, item, SensitivePurpose.REVEAL, biometricFirst = false))
        assertEquals(0, ui.prompts)
        assertEquals(1, ui.mpAsked)
    }

    @Test
    fun cancellingThePromptDoesNothing() = runBlocking {
        client.setSensitiveGateKey(gateKey.public.encoded)
        val ui = Ui(gateKey, mp = "never asked", cancel = true)
        assertFalse(SensitiveProof.prove(ClientCalls(), ui, item, SensitivePurpose.UNPROTECT, true))
        assertEquals(0, ui.mpAsked)
    }

    // --- the app's rules around the proof (pure) -----------------------------------------------

    /** Fake library: a sensitive call needs one grant, which one proof gives. */
    private class FakeGate(var sensitive: Boolean) {
        var grants = 0
        var proofs = 0
        var calls = 0
        var userAgrees = true
        suspend fun prove(): Boolean {
            proofs++
            if (userAgrees) grants++
            return userAgrees
        }

        fun secret(): String {
            if (sensitive) {
                if (grants == 0) throw PvaultException.Locked("reauth_required", "")
                grants--
            }
            calls++
            return "value"
        }
    }

    @Test
    fun gatedRunsOneProofPerCall() = runBlocking {
        val g = FakeGate(sensitive = true)
        repeat(3) { assertEquals("value", SensitiveProof.gated(true, g::prove) { g.secret() }) }
        assertEquals("one prompt = one use", 3, g.proofs)
        // Not sensitive: no prompt.
        val n = FakeGate(sensitive = false)
        assertEquals("value", SensitiveProof.gated(false, n::prove) { n.secret() })
        assertEquals(0, n.proofs)
        // Became sensitive elsewhere since the screen loaded: reauth_required → one proof, one retry.
        val late = FakeGate(sensitive = true)
        assertEquals("value", SensitiveProof.gated(false, late::prove) { late.secret() })
        assertEquals(1, late.proofs)
        // The user backs out: nothing is called, nothing returned.
        val no = FakeGate(sensitive = true).apply { userAgrees = false }
        assertNull(SensitiveProof.gated(true, no::prove) { no.secret() })
        assertEquals(0, no.calls)
    }

    @Test
    fun d24ErrorsHaveSensibleTextAndOutcomes() {
        assertEquals(SensitiveProof.Outcome.TryAgain, SensitiveProof.outcome(PvaultException.Locked("challenge_expired", "x")))
        assertEquals(SensitiveProof.Outcome.TryAgain, SensitiveProof.outcome(PvaultException.Locked("no_challenge", "x")))
        assertEquals(SensitiveProof.Outcome.UsePassword, SensitiveProof.outcome(PvaultException.DeviceKey("gate_key_mismatch", "x")))
        assertEquals(SensitiveProof.Outcome.Fail, SensitiveProof.outcome(PvaultException.Locked("locked", "x")))
        for (c in listOf("reauth_required", "no_challenge", "challenge_expired")) {
            val t = ErrorText.of(PvaultException.Locked(c, "detail-XYZ"))
            assertFalse(t.contains("XYZ"))
            assertFalse(c, t == "The vault is locked.")
        }
        for (c in listOf("gate_key_missing", "gate_key_mismatch")) {
            assertTrue(ErrorText.of(PvaultException.DeviceKey(c, "d")).contains("master password"))
        }
        // The old HMAC aliases are deleted on upgrade and are not the new key's.
        assertTrue("pvault.sensitive-gate.bio" in SensitiveGateKey.LEGACY_ALIASES)
        assertFalse(SensitiveGateKey.ALIAS in SensitiveGateKey.LEGACY_ALIASES)
    }

    @Test
    fun newItemFormsComeFromTheLibraryTemplate() {
        val rows = Drafts.template("login")
        assertEquals(itemTemplate("login").map { it.kind }, rows.map { it.kind })
        assertTrue(rows.any { it.kind == "password" && it.concealed })
        assertTrue(Drafts.template("secure_note").single().multiline)
        assertTrue(Drafts.template("nope").isEmpty())
    }
}

/**
 * A synthetic `DeviceState` (pvault-core `client/state.rs`, CBOR, version 1) for a fresh device:
 * no account data, no remembered KDF record, verifier state version 2 with nothing verified. Only
 * so a [VaultClient] can be constructed without a server; never written anywhere.
 */
internal object SyntheticState {
    fun deviceState(pk: ECPublicKey): ByteArray {
        val account = ByteArray(16) { 1 }
        val device = ByteArray(16) { 2 }
        val sec1 = byteArrayOf(4) + fixed32(pk.w.affineX.toByteArray()) + fixed32(pk.w.affineY.toByteArray())
        val b64 = Base64.getUrlEncoder().withoutPadding()
        return Cbor().map(
            "version" to 1,
            "username" to "jvm-test",
            "account_id" to account,
            "device_id" to device,
            "platform" to "android",
            "device_name" to "JVM test",
            "sign_alg" to 2, // P-256
            "sign_pk" to b64.encodeToString(sec1),
            "remembered_kdf" to null,
            "verifier" to Cbor.Nested(
                listOf(
                    "version" to 2, "account_id" to account, "account" to null, "current_epoch" to null,
                    "recovery_gen" to null, "epoch_keys" to emptyMap<String, Any>(), "transitions" to emptyMap<String, Any>(),
                    "vaults" to emptyMap<String, Any>(), "last_restore" to null, "restore_notice" to null,
                ),
            ),
            "device_key_blob" to null,
            "events_after" to 0,
        ).bytes()
    }

    private fun fixed32(b: ByteArray): ByteArray {
        val t = b.dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(32 - t.size) + t
    }

    /** Just enough CBOR (RFC 8949) for the state: uint, text, bytes, null, maps. */
    class Cbor {
        class Nested(val entries: List<Pair<String, Any?>>)

        private val out = ByteArrayOutputStream()

        private fun head(major: Int, n: Long) {
            val m = major shl 5
            when {
                n < 24 -> out.write(m or n.toInt())
                n < 0x100 -> { out.write(m or 24); out.write(n.toInt()) }
                n < 0x10000 -> { out.write(m or 25); out.write((n shr 8).toInt()); out.write(n.toInt() and 0xff) }
                else -> { out.write(m or 26); for (s in 24 downTo 0 step 8) out.write(((n shr s) and 0xff).toInt()) }
            }
        }

        private fun value(v: Any?) {
            when (v) {
                null -> out.write(0xf6)
                is Int -> head(0, v.toLong())
                is String -> v.toByteArray().let { head(3, it.size.toLong()); out.write(it) }
                is ByteArray -> { head(2, v.size.toLong()); out.write(v) }
                is Map<*, *> -> { require(v.isEmpty()); head(5, 0) }
                is Nested -> entries(v.entries)
                else -> error("unsupported ${v::class}")
            }
        }

        private fun entries(e: List<Pair<String, Any?>>) {
            head(5, e.size.toLong())
            for ((k, v) in e) {
                value(k)
                value(v)
            }
        }

        fun map(vararg e: Pair<String, Any?>): Cbor = apply { entries(e.toList()) }

        fun bytes(): ByteArray = out.toByteArray()
    }
}
