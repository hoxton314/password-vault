package org.example.pvault.passkey

import org.example.pvault.ffi.PasskeyUserVerification
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.passkeyCheckRpId
import org.example.pvault.ffi.passkeyDisplayText
import java.util.Base64

/**
 * The parts of a WebAuthn L3 `PublicKeyCredentialRequestOptionsJSON` /
 * `PublicKeyCredentialCreationOptionsJSON` the provider uses, read from Credential Manager's
 * `requestJson` (written by the calling app, so untrusted: Android checks neither the RP ID nor the
 * user fields against the caller for a third-party provider). The checks that matter (RP ID, ES256
 * allowed, excluded ids, user handle size, the picked credential in `allowCredentials`, UV) are the
 * library's; this extracts the values, refuses malformed input ([Bad], mapped to the WebAuthn
 * `DataError`) and cleans the user text for display (`passkeyDisplayText`, review P78D-2). `rp.name`
 * is never read (review P4C C2: page-controlled text).
 */
object WebAuthnOptions {
    class Bad(what: String) : IllegalArgumentException(what)

    /** `navigator.credentials.get()` options. */
    data class Get(
        val rpId: String,
        /** The challenge, base64url without padding (re-encoded from the decoded bytes). */
        val challenge: String,
        val allowCredentials: List<ByteArray>,
        val userVerification: PasskeyUserVerification,
    )

    /** `navigator.credentials.create()` options. */
    data class Create(
        val rpId: String,
        val userHandle: ByteArray,
        val userName: String,
        val displayName: String?,
        val challenge: String,
        /** `pubKeyCredParams` algorithms (COSE), public-key entries only; empty = the WebAuthn default. */
        val algorithms: List<Long>,
        val excludeCredentials: List<ByteArray>,
        val userVerification: PasskeyUserVerification,
        /** The RP asked for the `credProps` extension. */
        val credProps: Boolean,
    )

    fun get(json: String): Get {
        val o = parse(json)
        return Get(
            rpId = rpId(o["rpId"]),
            challenge = challenge(o["challenge"]),
            allowCredentials = descriptors(o["allowCredentials"]),
            userVerification = userVerification(o["userVerification"]),
        )
    }

    /** Just the RP ID of a get request (the begin phase), null if the JSON doesn't give a usable one. */
    fun getRpId(json: String): String? = runCatching { rpId(parse(json)["rpId"]) }.getOrNull()

    fun create(json: String): Create {
        val o = parse(json)
        val rp = o["rp"] as? Map<*, *> ?: throw Bad("rp missing")
        val user = o["user"] as? Map<*, *> ?: throw Bad("user missing")
        // Display text: controls and line breaks → one space, bidi / zero-width dropped, ≤ 256 chars
        // (the library stores the same cleaned text).
        val sel = o["authenticatorSelection"] as? Map<*, *>
        val ext = o["extensions"] as? Map<*, *>
        return Create(
            rpId = rpId(rp["id"]),
            userHandle = b64url(user["id"] as? String ?: throw Bad("user.id missing")),
            userName = passkeyDisplayText(user["name"] as? String ?: throw Bad("user.name missing")),
            displayName = (user["displayName"] as? String)?.let(::passkeyDisplayText)?.takeIf { it.isNotEmpty() },
            challenge = challenge(o["challenge"]),
            algorithms = algorithms(o["pubKeyCredParams"]),
            excludeCredentials = descriptors(o["excludeCredentials"]),
            userVerification = userVerification(sel?.get("userVerification")),
            credProps = ext?.get("credProps") == true,
        )
    }

    /** Just the RP ID of a create request (the begin phase), or null. */
    fun createRpId(json: String): String? =
        runCatching { rpId((parse(json)["rp"] as? Map<*, *>)?.get("id")) }.getOrNull()

    /** WebAuthn `userVerification`: unknown or missing values are `preferred` (L3 §5.8.6). */
    fun userVerification(v: Any?): PasskeyUserVerification = when (v) {
        "required" -> PasskeyUserVerification.REQUIRED
        "discouraged" -> PasskeyUserVerification.DISCOURAGED
        else -> PasskeyUserVerification.PREFERRED
    }

    /**
     * An RP ID as a host name: required here (an Android app has no origin to default it from),
     * ASCII (IDN already in A-labels), lowercased, labels of letters, digits and hyphens, then the
     * library's check (`passkeyCheckRpId`, review P78D-2): registrable or under a registrable domain
     * by the core's PSL, so no IP literal, single label (`localhost`) or public suffix (`com`,
     * `co.uk`, `github.io`). The library checks it again on create and assert.
     */
    fun rpId(v: Any?): String {
        val s = (v as? String)?.lowercase() ?: throw Bad("rp id missing")
        if (s.isEmpty() || s.length > 253) throw Bad("bad rp id")
        val labels = s.split('.')
        val ok = labels.all { l ->
            l.isNotEmpty() && l.length <= 63 && !l.startsWith('-') && !l.endsWith('-') &&
                l.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }
        }
        if (!ok) throw Bad("bad rp id")
        try {
            passkeyCheckRpId(s)
        } catch (_: PvaultException) {
            throw Bad("rp id isn't a registrable domain")
        }
        return s
    }

    private fun parse(json: String): Map<String, Any?> = try {
        Json.obj(json)
    } catch (e: Json.Bad) {
        throw Bad("malformed options JSON")
    }

    private fun challenge(v: Any?): String {
        val bytes = b64url(v as? String ?: throw Bad("challenge missing"))
        if (bytes.size < 16 || bytes.size > 1024) throw Bad("bad challenge length")
        return encode(bytes)
    }

    private fun descriptors(v: Any?): List<ByteArray> {
        if (v == null) return emptyList()
        val l = v as? List<*> ?: throw Bad("bad credential list")
        if (l.size > 256) throw Bad("too many credentials")
        return l.mapNotNull { d ->
            val m = d as? Map<*, *> ?: throw Bad("bad credential descriptor")
            if (m["type"] != null && m["type"] != "public-key") return@mapNotNull null
            b64url(m["id"] as? String ?: throw Bad("credential id missing"))
        }
    }

    private fun algorithms(v: Any?): List<Long> {
        if (v == null) return emptyList()
        val l = v as? List<*> ?: throw Bad("bad pubKeyCredParams")
        return l.mapNotNull { p ->
            val m = p as? Map<*, *> ?: throw Bad("bad pubKeyCredParams")
            if (m["type"] != "public-key") return@mapNotNull null
            val a = m["alg"] as? Double ?: throw Bad("bad alg")
            if (a != Math.rint(a) || a < Int.MIN_VALUE || a > Int.MAX_VALUE) throw Bad("bad alg")
            a.toLong()
        }
    }

    /** base64url, padding optional (some apps pad); the standard alphabet is refused. */
    fun b64url(s: String): ByteArray = try {
        Base64.getUrlDecoder().decode(s.trimEnd('='))
    } catch (_: IllegalArgumentException) {
        throw Bad("bad base64url")
    }

    fun encode(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
}
