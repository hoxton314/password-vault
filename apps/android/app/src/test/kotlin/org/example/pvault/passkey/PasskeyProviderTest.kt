package org.example.pvault.passkey

import org.example.pvault.ffi.AppPlatform
import org.example.pvault.ffi.ClientInfo
import org.example.pvault.ffi.Endpoint
import org.example.pvault.ffi.MatchHit
import org.example.pvault.ffi.MatchOutcome
import org.example.pvault.ffi.PasskeyAssertRequest
import org.example.pvault.ffi.PasskeyAssertion
import org.example.pvault.ffi.PasskeyCreated
import org.example.pvault.ffi.PasskeyIdentity
import org.example.pvault.ffi.PasskeyUserVerification
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.VaultClient
import org.example.pvault.ffi.passkeyAssertionResponseJson
import org.example.pvault.ffi.passkeyRegistrationResponseJson
import org.example.pvault.platform.SignatureDeviceKey
import org.example.pvault.platform.VpnRouteCheck
import org.example.pvault.review.SyntheticState
import org.example.pvault.session.VaultSession
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The Credential Manager provider's pure rules (crates/pvault-ffi README "Passkeys"): options parsing,
 * caller classification and the empty trusted-browser list (OPEN-12), clientDataJSON for apps, the
 * UV → proof decision (review C1), selector rows, request/package binding, error mapping, and the
 * response JSON through the host `libpvault_ffi.so`. Synthetic data only.
 */
class PasskeyProviderTest {
    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val challenge = b64.encodeToString(ByteArray(32) { it.toByte() })

    // --- Json --------------------------------------------------------------------------------------

    @Test
    fun json_parses_and_refuses_malformed_input() {
        val o = Json.obj("""{"a":[1,-2.5e1,true,false,null],"b":{"c":"x\"\\\/\n\u00e9"}}""")
        assertEquals(listOf(1.0, -25.0, true, false, null), o["a"])
        assertEquals("x\"\\/\né", (o["b"] as Map<*, *>)["c"])
        for (bad in listOf(
            """{"a":1,"a":2}""", "{", "[1,]", "{\"a\":01}", "\"\u0001\"", "{} x", "nul", "{\"a\":\"\\x\"}",
            "[".repeat(40) + "]".repeat(40), "1.", "-",
        )) {
            try {
                Json.parse(bad)
                fail("accepted $bad")
            } catch (_: Json.Bad) {
            }
        }
        try {
            Json.parse("\"" + "a".repeat(Json.MAX_LEN) + "\"")
            fail("accepted an oversized document")
        } catch (_: Json.Bad) {
        }
    }

    @Test
    fun json_quote_round_trips() {
        val s = "a\"b\\c\nd\u0001e\u2028é"
        assertEquals(s, Json.parse(Json.quote(s)))
        assertEquals("\"\\u2028\"", Json.quote("\u2028"))
    }

    // --- options -----------------------------------------------------------------------------------

    @Test
    fun get_options_are_parsed() {
        val id1 = byteArrayOf(1, 2, 3)
        val json = """{"rpId":"Example.COM","challenge":"${challenge}==","timeout":60000,
            "allowCredentials":[{"type":"public-key","id":"${b64.encodeToString(id1)}","transports":["internal"]},
            {"type":"other","id":"AA"}],"userVerification":"required"}"""
        val g = WebAuthnOptions.get(json)
        assertEquals("example.com", g.rpId)
        assertEquals(challenge, g.challenge) // padding dropped, base64url re-encoded
        assertEquals(1, g.allowCredentials.size)
        assertArrayEquals(id1, g.allowCredentials[0])
        assertEquals(PasskeyUserVerification.REQUIRED, g.userVerification)
        assertEquals("example.com", WebAuthnOptions.getRpId(json))
        assertEquals(PasskeyUserVerification.PREFERRED, WebAuthnOptions.get("""{"rpId":"a.b","challenge":"$challenge"}""").userVerification)
        assertEquals(PasskeyUserVerification.PREFERRED, WebAuthnOptions.userVerification("bogus"))
        assertEquals(PasskeyUserVerification.DISCOURAGED, WebAuthnOptions.userVerification("discouraged"))
    }

    @Test
    fun get_options_refuse_what_an_app_request_cant_be() {
        for (bad in listOf(
            """{"challenge":"$challenge"}""", // no rpId: an app has no origin to default it from
            """{"rpId":"exa mple.com","challenge":"$challenge"}""",
            """{"rpId":"-x.com","challenge":"$challenge"}""",
            """{"rpId":"x..com","challenge":"$challenge"}""",
            """{"rpId":"example.com"}""",
            """{"rpId":"example.com","challenge":"AAAA"}""", // too short
            """{"rpId":"example.com","challenge":"a+b/${challenge}"}""", // standard alphabet
            """{"rpId":"example.com","challenge":"$challenge","allowCredentials":{}}""",
            "not json",
        )) {
            try {
                WebAuthnOptions.get(bad)
                fail("accepted $bad")
            } catch (_: WebAuthnOptions.Bad) {
            }
        }
        assertNull(WebAuthnOptions.getRpId("""{"challenge":"$challenge"}"""))
    }

    @Test
    fun create_options_are_parsed() {
        val user = byteArrayOf(9, 8, 7)
        val json = """{"rp":{"id":"example.com","name":"Evil <b>name</b>"},
            "user":{"id":"${b64.encodeToString(user)}","name":"alice@example.com","displayName":"Alice"},
            "challenge":"$challenge",
            "pubKeyCredParams":[{"type":"public-key","alg":-8},{"type":"public-key","alg":-7},{"type":"x","alg":-257}],
            "excludeCredentials":[{"type":"public-key","id":"AQI"}],
            "authenticatorSelection":{"residentKey":"required","userVerification":"discouraged"},
            "extensions":{"credProps":true}}"""
        val c = WebAuthnOptions.create(json)
        assertEquals("example.com", c.rpId)
        assertArrayEquals(user, c.userHandle)
        assertEquals("alice@example.com", c.userName)
        assertEquals("Alice", c.displayName)
        assertEquals(listOf(-8L, -7L), c.algorithms)
        assertArrayEquals(byteArrayOf(1, 2), c.excludeCredentials.single())
        assertEquals(PasskeyUserVerification.DISCOURAGED, c.userVerification)
        assertTrue(c.credProps)
        assertEquals("example.com", WebAuthnOptions.createRpId(json))

        val minimal = WebAuthnOptions.create(
            """{"rp":{"id":"example.com"},"user":{"id":"AQ","name":"a","displayName":""},"challenge":"$challenge"}""",
        )
        assertEquals(emptyList<Long>(), minimal.algorithms)
        assertNull(minimal.displayName)
        assertFalse(minimal.credProps)
        assertEquals(PasskeyUserVerification.PREFERRED, minimal.userVerification)
        for (bad in listOf(
            """{"rp":{"name":"x"},"user":{"id":"AQ","name":"a"},"challenge":"$challenge"}""",
            """{"rp":{"id":"example.com"},"user":{"name":"a"},"challenge":"$challenge"}""",
            """{"rp":{"id":"example.com"},"user":{"id":"AQ","name":"a"},"challenge":"$challenge","pubKeyCredParams":[{"type":"public-key","alg":-7.5}]}""",
        )) {
            try {
                WebAuthnOptions.create(bad)
                fail("accepted $bad")
            } catch (_: WebAuthnOptions.Bad) {
            }
        }
    }

    // --- callers -----------------------------------------------------------------------------------

    @Test
    fun apps_get_their_signing_cert_origin() {
        val cert = "synthetic certificate".toByteArray()
        val digest = PasskeyPolicy.certDigest(cert)
        val c = PasskeyPolicy.caller("com.example.app", listOf(digest), originPopulated = false) { fail("not asked"); null }
        assertEquals(
            PasskeyPolicy.Caller.App("com.example.app", "android:apk-key-hash:" + b64.encodeToString(MessageDigest.getInstance("SHA-256").digest(cert))),
            c,
        )
        // Known vector: SHA-256 of 32 zero bytes.
        assertEquals(
            "android:apk-key-hash:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU",
            PasskeyPolicy.appOrigin(MessageDigest.getInstance("SHA-256").digest(ByteArray(32))),
        )
    }

    @Test
    fun browsers_get_nothing_while_the_trusted_list_is_empty() {
        assertNull(PasskeyPolicy.PRIVILEGED_ALLOWLIST_JSON)
        var asked = false
        val c = PasskeyPolicy.caller("com.android.chrome", listOf(ByteArray(32)), originPopulated = true) { asked = true; "https://example.com" }
        assertTrue(c is PasskeyPolicy.Caller.Refused)
        assertFalse("the claimed origin is never read", asked)
        assertTrue(PasskeyPolicy.caller(null, listOf(ByteArray(32)), false) { null } is PasskeyPolicy.Caller.Refused)
        assertTrue(PasskeyPolicy.caller("com.example", emptyList(), false) { null } is PasskeyPolicy.Caller.Refused)
    }

    @Test
    fun client_data_for_apps_is_ours_and_ignores_the_request_hash() {
        val app = PasskeyPolicy.Caller.App("com.example.\"app", "android:apk-key-hash:AAAA")
        val json = PasskeyPolicy.clientDataJson(PasskeyPolicy.Ceremony.GET, challenge, app)
        assertEquals(
            """{"type":"webauthn.get","challenge":"$challenge","origin":"android:apk-key-hash:AAAA","crossOrigin":false,"androidPackageName":"com.example.\"app"}""",
            json,
        )
        val parsed = Json.obj(json)
        assertEquals("com.example.\"app", parsed["androidPackageName"])
        val (hash, cdj) = PasskeyPolicy.clientData(PasskeyPolicy.Ceremony.CREATE, challenge, app, ByteArray(32) { 7 })!!
        assertEquals("webauthn.create", Json.obj(cdj)["type"])
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(cdj.toByteArray()), hash)

        val priv = PasskeyPolicy.Caller.Privileged("com.android.chrome", "https://example.com")
        val given = ByteArray(32) { 3 }
        val (h2, j2) = PasskeyPolicy.clientData(PasskeyPolicy.Ceremony.GET, challenge, priv, given)!!
        assertArrayEquals(given, h2)
        assertEquals("", j2)
        assertNull(PasskeyPolicy.clientData(PasskeyPolicy.Ceremony.GET, challenge, priv, null))
        assertNull(PasskeyPolicy.clientData(PasskeyPolicy.Ceremony.GET, challenge, priv, ByteArray(31)))
        assertNull(PasskeyPolicy.clientData(PasskeyPolicy.Ceremony.GET, challenge, PasskeyPolicy.Caller.Refused("x"), given))
    }

    // --- user verification ---------------------------------------------------------------------------

    @Test
    fun uv_preference_decides_the_proof() {
        val r = PasskeyUserVerification.REQUIRED
        val p = PasskeyUserVerification.PREFERRED
        val d = PasskeyUserVerification.DISCOURAGED
        // required: always, biometrics or not (the master password then).
        assertTrue(PasskeyPolicy.needsProof(r, sensitive = false, strongBiometrics = true))
        assertTrue(PasskeyPolicy.needsProof(r, sensitive = false, strongBiometrics = false))
        // preferred: only when strong biometrics are there.
        assertTrue(PasskeyPolicy.needsProof(p, sensitive = false, strongBiometrics = true))
        assertFalse(PasskeyPolicy.needsProof(p, sensitive = false, strongBiometrics = false))
        // discouraged: no.
        assertFalse(PasskeyPolicy.needsProof(d, sensitive = false, strongBiometrics = true))
        // a sensitive login: always (D24 re-auth).
        for (uv in PasskeyUserVerification.entries) for (bio in listOf(true, false)) {
            assertTrue(PasskeyPolicy.needsProof(uv, sensitive = true, strongBiometrics = bio))
        }
    }

    // --- rows ----------------------------------------------------------------------------------------

    private fun identity(item: String, user: String, rp: String = "example.com", display: String? = null, title: String = "Example", created: Long = 1) =
        PasskeyIdentity(
            vaultId = "V".repeat(22), itemId = item, title = title, sensitive = false, credentialId = item.toByteArray(),
            rpId = rp, userHandle = byteArrayOf(1), userName = user, displayName = display, createdAtMs = created.toULong(),
        )

    @Test
    fun rows_are_this_rps_sorted_with_metadata_only() {
        val rows = PasskeyPolicy.entries(
            listOf(
                identity("i3", "zed@example.com"),
                identity("i1", "Alice", display = "Alice A."),
                identity("i2", "bob", title = "Work"),
                identity("i4", "eve", rp = "evil.example"),
                identity("i5", "", display = "No Name"),
            ),
            "example.com",
        )
        assertEquals(listOf("i5", "i1", "i2", "i3"), rows.map { it.identity.itemId })
        assertEquals("No Name", rows[0].title)
        assertEquals("Example", rows[0].subtitle)
        assertEquals("Alice", rows[1].title)
        assertEquals("Alice A. · Example", rows[1].subtitle)
        assertEquals("Work", rows[2].subtitle)
        assertTrue(PasskeyPolicy.entries(emptyList(), "example.com").isEmpty())
    }

    @Test
    fun only_a_pinned_app_entry_links_the_app() {
        val outcome = MatchOutcome(
            matches = listOf(
                MatchHit(itemId = "pinned", tier = "exact", flags = emptyList(), entryIndex = 0u),
                MatchHit(itemId = "unpinned", tier = "exact", flags = listOf("app_unpinned"), entryIndex = 0u),
            ),
            siblings = emptyList(),
            warning = null,
        )
        assertTrue(PasskeyPolicy.linked("pinned", outcome))
        assertFalse(PasskeyPolicy.linked("unpinned", outcome))
        assertFalse(PasskeyPolicy.linked("other", outcome))
        assertFalse(PasskeyPolicy.linked("pinned", null)) // lookup failed: ask
    }

    // --- tickets -------------------------------------------------------------------------------------

    @Test
    fun tickets_bind_package_and_rp_and_survive_a_reselect() {
        var n = 0
        val t = PasskeyTickets<String>(ttlMs = 1000, capacity = 3, random = { "n${n++}" })
        val a = t.issue("com.example.app", "example.com", "row", 0)
        assertEquals("row", t.redeem(a, "com.example.app", listOf("example.com"), 10)?.payload)
        // Not one-shot: the user may go back and pick the same row again.
        assertEquals("row", t.redeem(a, "com.example.app", listOf("other.com", "example.com"), 20)?.payload)
        t.complete(a)
        assertNull(t.redeem(a, "com.example.app", listOf("example.com"), 30))

        // Another app or another RP: refused, and the ticket is gone (no probing).
        val b = t.issue("com.example.app", "example.com", "row", 0)
        assertNull(t.redeem(b, "com.evil", listOf("example.com"), 10))
        assertNull(t.redeem(b, "com.example.app", listOf("example.com"), 11))
        val c = t.issue("com.example.app", "example.com", "row", 0)
        assertNull(t.redeem(c, "com.example.app", listOf("evil.com"), 10))
        assertNull(t.redeem(c, "com.example.app", listOf("example.com"), 11))
        // Expired; unknown; missing.
        val d = t.issue("p", "r", "row", 0)
        assertNull(t.redeem(d, "p", listOf("r"), 1000))
        assertNull(t.redeem("nope", "p", listOf("r"), 0))
        assertNull(t.redeem(null, "p", listOf("r"), 0))
        assertNull(t.redeem(t.issue("p", "r", "row", 0), null, listOf("r"), 0))
        // Capacity: the oldest goes first.
        val e1 = t.issue("p", "r", "1", 0)
        t.issue("p", "r", "2", 0)
        t.issue("p", "r", "3", 0)
        t.issue("p", "r", "4", 0)
        assertNull(t.redeem(e1, "p", listOf("r"), 1))
        assertEquals(3, t.size)
        assertEquals(32, PasskeyTickets.randomNonce().length)
    }

    // --- errors --------------------------------------------------------------------------------------

    @Test
    fun errors_map_to_webauthn_errors_without_secrets() {
        fun f(e: Throwable) = PasskeyPolicy.failureOf(e).first
        assertEquals(PasskeyPolicy.Failure.INVALID_STATE, f(PvaultException.InvalidInput("passkey_excluded", "d")))
        assertEquals(PasskeyPolicy.Failure.NO_CREDENTIAL, f(PvaultException.InvalidInput("passkey_no_credential", "d")))
        assertEquals(PasskeyPolicy.Failure.NOT_SUPPORTED, f(PvaultException.InvalidInput("passkey_unsupported_algorithm", "d")))
        assertEquals(PasskeyPolicy.Failure.DATA, f(PvaultException.InvalidInput("passkey_bad_options", "d")))
        assertEquals(PasskeyPolicy.Failure.UNKNOWN, f(PvaultException.InvalidInput("not_writable", "d")))
        for (code in listOf("uv_required", "reauth_required", "no_challenge", "challenge_expired")) {
            assertEquals(PasskeyPolicy.Failure.NOT_ALLOWED, f(PvaultException.Locked(code, "d")))
        }
        assertEquals(PasskeyPolicy.Failure.UNKNOWN, f(PvaultException.Locked("locked", "d")))
        assertEquals(PasskeyPolicy.Failure.DATA, f(WebAuthnOptions.Bad("x")))
        assertEquals(PasskeyPolicy.Failure.UNKNOWN, f(IllegalStateException("secret-looking text")))
        // The message is built from codes, never from the library's detail text.
        val (_, msg) = PasskeyPolicy.failureOf(PvaultException.InvalidInput("not_writable", "SECRET"))
        assertFalse(msg.contains("SECRET"))
    }

    // --- through the FFI (host .so) ------------------------------------------------------------------

    @Test
    fun assertion_response_json_from_the_library() {
        val cdj = PasskeyPolicy.clientDataJson(PasskeyPolicy.Ceremony.GET, challenge, PasskeyPolicy.Caller.App("com.example", "android:apk-key-hash:AA"))
        val a = PasskeyAssertion(
            vaultId = "V".repeat(22), itemId = "I".repeat(22), credentialId = byteArrayOf(1, 2, 3, 4),
            userHandle = byteArrayOf(5, 6), authenticatorData = ByteArray(37) { 9 }, signature = byteArrayOf(0x30, 1, 2),
            userVerified = true,
        )
        val o = Json.obj(passkeyAssertionResponseJson(cdj, a))
        assertEquals(b64.encodeToString(a.credentialId), o["id"])
        assertEquals(o["id"], o["rawId"])
        assertEquals("public-key", o["type"])
        val r = o["response"] as Map<*, *>
        assertEquals(cdj, String(Base64.getUrlDecoder().decode(r["clientDataJSON"] as String)))
        assertEquals(b64.encodeToString(a.authenticatorData), r["authenticatorData"])
        assertEquals(b64.encodeToString(a.signature), r["signature"])
        assertEquals(b64.encodeToString(a.userHandle), r["userHandle"])
    }

    @Test
    fun registration_response_json_from_the_library() {
        val cdj = PasskeyPolicy.clientDataJson(PasskeyPolicy.Ceremony.CREATE, challenge, PasskeyPolicy.Caller.App("com.example", "android:apk-key-hash:AA"))
        val c = PasskeyCreated(
            vaultId = "V".repeat(22), itemId = "I".repeat(22), credentialId = ByteArray(32) { 1 },
            attestationObject = byteArrayOf(0xa3.toByte()), authenticatorData = ByteArray(37) { 2 },
            publicKeySpki = byteArrayOf(0x30, 0x59), publicKeyAlgorithm = -7, userVerified = false,
        )
        val o = Json.obj(passkeyRegistrationResponseJson(cdj, c, true))
        val r = o["response"] as Map<*, *>
        assertEquals(cdj, String(Base64.getUrlDecoder().decode(r["clientDataJSON"] as String)))
        assertEquals(b64.encodeToString(c.attestationObject), r["attestationObject"])
        assertEquals(b64.encodeToString(c.publicKeySpki), r["publicKey"])
        assertEquals(-7.0, r["publicKeyAlgorithm"])
        assertEquals(mapOf("rk" to true), (o["clientExtensionResults"] as Map<*, *>)["credProps"])
        val noProps = Json.obj(passkeyRegistrationResponseJson(cdj, c, false))
        assertEquals(emptyMap<String, Any?>(), noProps["clientExtensionResults"])
    }

    @Test
    fun a_locked_client_signs_nothing_and_maps_to_errors() {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val endpoint = Endpoint.production(VpnRouteCheck { null }) // connects nowhere: the route check says no
        val client = VaultClient(
            endpoint, ClientInfo(AppPlatform.ANDROID, VaultSession.APP_VERSION),
            SyntheticState.deviceState(kp.public as ECPublicKey),
            SignatureDeviceKey({ kp.private }, { kp.public }),
        )
        try {
            runBlocking {
                val req = PasskeyAssertRequest(
                    vaultId = "A".repeat(22), itemId = "B".repeat(21) + "A", rpId = "example.com", credentialId = byteArrayOf(1),
                    allowCredentials = emptyList(), clientDataHash = ByteArray(32), userVerification = PasskeyUserVerification.REQUIRED,
                )
                try {
                    client.passkeyAssert(req)
                    fail("a locked client asserted")
                } catch (e: PvaultException.Locked) {
                    assertEquals(PasskeyPolicy.Failure.UNKNOWN, PasskeyPolicy.failureOf(e).first)
                }
                try {
                    client.passkeyRefs("example.com", emptyList())
                    fail("a locked client listed passkeys")
                } catch (_: PvaultException.Locked) {
                }
                try {
                    client.passkeyAssert(req.copy(clientDataHash = ByteArray(31)))
                    fail("a 31-byte hash was accepted")
                } catch (e: PvaultException.InvalidInput) {
                    assertEquals(PasskeyPolicy.Failure.UNKNOWN, PasskeyPolicy.failureOf(e).first)
                }
            }
        } finally {
            client.destroy()
            endpoint.destroy()
        }
    }
}
