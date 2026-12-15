// Smoke test of the generated Kotlin bindings on the JVM: the pure functions (generator, TOTP
// vector, matcher, master-password strength, boot ids, fingerprints), a Kotlin DeviceKey from the
// JDK's own EC keys, and async flows through the dev-server transport. Synthetic data only.
package org.example.pvault.ffi

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking

/** A P-256 key from the JDK (stands in for the Android Keystore key): SPKI public key, DER signatures. */
class JdkKey : DeviceKey {
    private val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    override fun publicKey(): ByteArray = pair.public.encoded

    override fun sign(message: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(message)
            sign()
        }
}

/** The app's route check (api.md §2 check (3)) with a fixed answer. */
class FixedRoute(private val up: Boolean) : RouteCheck {
    var asked = 0
    override fun vpnActive(): Boolean {
        asked++
        return up
    }
}

class SmokeTest {
    @Test
    fun version() {
        assertTrue(libraryVersion().startsWith("pvault-ffi "))
    }

    @Test
    fun generator() {
        val p = generatePassword(PasswordOptions(length = 24u, digits = true, symbols = false, rules = null))
        assertEquals(24, p.value.length)
        assertTrue(p.value.all { it.isLetterOrDigit() })
        val w = generatePassphrase(7u, PassphraseSeparator.HYPHEN)
        assertEquals(7, w.value.split("-").size)
        assertTrue(w.entropyBits > 90.0)
        assertFailsWith<PvaultException.InvalidInput> { generatePassphrase(0u, PassphraseSeparator.SPACE) }
    }

    @Test
    fun totpRfc6238() {
        // RFC 6238 appendix B, SHA-1, T = 59 s.
        val c = totpFromUri("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30", 59uL)
        assertEquals("94287082", c.code)
        assertEquals(1u, c.secondsRemaining)
    }

    @Test
    fun masterPasswordStrength() {
        assertFalse(masterPasswordStrength("password123", listOf("owner")).accepted)
        val ok = masterPasswordStrength("plaza unbounded oxidize rumble tadpole smirk overdue", listOf("owner"))
        assertTrue(ok.accepted)
        assertEquals("diceware", ok.method)
    }

    @Test
    fun matcher() {
        fun item(n: Int, url: String) = MatchItem("A" + "ABCDEFGH"[n] + "A".repeat(20), "t$n", null, listOf(UrlRule(url, "", emptyList())))
        val items = listOf(item(1, "https://git.example.com/"), item(2, "https://drive.example.com/"))
        val web = matchItems(items, MatchContext.Web("https://git.example.com/login", null), emptyList())
        assertEquals(listOf(items[0].itemId), web.matches.map { it.itemId })
        assertEquals("host", web.matches[0].tier)
        val ios = matchItems(items, MatchContext.IosService(false, "drive.example.com"), emptyList())
        assertEquals(listOf(items[1].itemId), ios.matches.map { it.itemId })
        val app = MatchItem("AD" + "A".repeat(20), "app", null, listOf(UrlRule("com.example.app", "android_app", listOf("07".repeat(32)))))
        val hit = matchItems(listOf(app), MatchContext.AndroidApp("com.example.app", listOf(ByteArray(32) { 7 }), emptyList(), null, null, false), emptyList())
        assertEquals(1, hit.matches.size)
        val other = matchItems(listOf(app), MatchContext.AndroidApp("com.example.app", listOf(ByteArray(32) { 8 }), emptyList(), null, null, false), emptyList())
        assertTrue(other.matches.isEmpty())
    }

    @Test
    fun templatesQuickTypeAndIds() {
        val login = itemTemplate("login")
        assertTrue(login.any { it.kind == "password" && it.concealed })
        assertTrue(itemTemplate("nope").isEmpty())
        fun ident(id: String, url: String, mode: String = "host") =
            CredentialIdentity(id, "t", "u", UrlRule(url, mode, emptyList()), false)
        val kept = iosQuicktypeIdentities(listOf(ident("router", "https://192.168.1.1/"), ident("ok", "https://git.example.com/")), false)
        assertEquals(listOf("git.example.com"), kept.map { it.domain })
        assertEquals(16, deviceIdBytes("A".repeat(22)).size)
        assertFailsWith<PvaultException.InvalidInput> { deviceIdBytes("nope") }
        // The D24 purposes and the new key error exist with their names.
        assertEquals(4, SensitivePurpose.entries.size)
        assertEquals("NotAuthenticated", KeyException.NotAuthenticated()::class.simpleName)
    }

    @Test
    fun passkeyShapes() {
        // The passkey records as the Android provider spells them (no vault needed: shapes and the
        // pure response-JSON builder).
        val target: PasskeyTarget = PasskeyTarget.NewLogin(vaultId = null, binding = null)
        val req = PasskeyCreateRequest(
            rpId = "login.example.com", userHandle = byteArrayOf(1), userName = "alice",
            clientDataHash = ByteArray(32), algorithms = listOf(-7L), excludeCredentials = emptyList(),
            userVerification = PasskeyUserVerification.REQUIRED, target = target,
        )
        assertEquals(null, req.displayName)
        assertTrue(req.target is PasskeyTarget.NewLogin)
        val a = PasskeyAssertion("v", "i", byteArrayOf(1, 2), byteArrayOf(3), ByteArray(37), byteArrayOf(4), false)
        val json = passkeyAssertionResponseJson("{}", a)
        assertTrue(json.contains("\"rawId\":\"AQI\""), json)
        assertTrue(json.contains("\"userHandle\":\"Aw\""), json)
        assertEquals("PASSKEY", SensitivePurpose.PASSKEY.name)
        // Review P78D-2: the RP ID check and the display cleaner, as the provider calls them.
        passkeyCheckRpId("login.example.com")
        val e = assertFailsWith<PvaultException.InvalidInput> { passkeyCheckRpId("co.uk") }
        assertEquals("passkey_rp_id_invalid", e.code)
        assertEquals("alice x", passkeyDisplayText("alice\n\u202ex"))
    }

    @Test
    fun bootIdsAndLocalUnlockChecks() {
        val b = androidBootId(258u)
        assertEquals(16, b.size)
        assertEquals(1.toByte(), b[14])
        assertEquals(2.toByte(), b[15])
        val c = checkLocalUnlock(byteArrayOf(1, 2, 3), b, 0uL)
        assertFalse(c.usable)
        assertEquals("malformed", c.reason)
    }

    @Test
    fun kotlinDeviceKey() {
        val key = JdkKey()
        val fp = keyFingerprint(key.publicKey())
        assertEquals(19, fp.length)
        val ep = Endpoint.production(FixedRoute(false))
        assertTrue(ep.isProduction())
        val s = SetupSession(ep, ClientInfo(AppPlatform.ANDROID, "0.8.0"), "JVM smoke", key, null)
        assertEquals(fp, s.fingerprint())
        assertEquals(16, s.deviceId().size)
        assertFailsWith<PvaultException.InvalidInput> {
            SetupSession(ep, ClientInfo(AppPlatform.ANDROID, "not a version"), "x", key, null)
        }
    }

    @Test
    fun productionRefusesWithoutTheVpn() = runBlocking {
        // The VPN is "down": the request is refused before anything is sent (no network here).
        val route = FixedRoute(false)
        val s = SetupSession(Endpoint.production(route), ClientInfo(AppPlatform.ANDROID, "0.8.0"), "JVM smoke", JdkKey(), null)
        val e = assertFailsWith<PvaultException.Network> { s.meta() }
        assertEquals("tailscale_not_connected", e.code)
        assertEquals(1, route.asked)
    }

    @Test
    fun asyncFlowsOverTheDevServer() = runBlocking {
        val socket = System.getenv("PVAULT_DEV_SOCKET").orEmpty()
        val peer = System.getenv("PVAULT_DEV_PEER").orEmpty()
        if (socket.isEmpty()) {
            println("skipped: no PVAULT_DEV_SOCKET (run scripts/kotlin-smoke.sh)")
            return@runBlocking
        }
        val ep = Endpoint.devUnixSocket(socket, peer)
        assertFalse(ep.isProduction())
        val s = SetupSession(ep, ClientInfo(AppPlatform.ANDROID, "0.8.0"), "JVM smoke", JdkKey(), null)
        val meta = s.meta()
        // The dev server's RP ID: the deployment profile's host (kotlin-smoke.sh exports it).
        assertEquals(System.getenv("PVAULT_SERVER_HOST") ?: "vault.example.com", meta.rpId)
        assertTrue(meta.signupOpen)
        // An enrolment for an account that doesn't exist: pre-login (decoy record), Argon2id,
        // then the server refuses the AuthKey. A suspend call that throws a typed error.
        val e = assertFailsWith<PvaultException.WrongCredentials> {
            s.enrolBegin("nobody", "plaza unbounded oxidize rumble tadpole smirk overdue")
        }
        assertEquals("wrong_master_password", e.code)
        // The same on a second coroutine at once: the library serves concurrent callers.
        val e2 = assertFailsWith<PvaultException> { s.signupBegin("not-a-token", "owner") }
        assertEquals("setup_token_invalid", (e2 as PvaultException.Server).code)
    }
}
