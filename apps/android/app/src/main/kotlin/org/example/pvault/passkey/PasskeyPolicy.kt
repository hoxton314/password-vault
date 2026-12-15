package org.example.pvault.passkey

import org.example.pvault.ffi.MatchOutcome
import org.example.pvault.ffi.PasskeyIdentity
import org.example.pvault.ffi.PasskeyUserVerification
import org.example.pvault.ffi.PvaultException
import java.security.MessageDigest
import java.util.Base64

/**
 * The Credential Manager provider's rules (PLAN §4 "Passkeys (D5b)", url-matching §7.2, crates/pvault-ffi
 * README "Passkeys"), pure so they run in the JVM unit tests. The platform glue is
 * [PvaultCredentialProviderService] and [PasskeyActivity]; all WebAuthn crypto and the checks on the
 * options are the core's.
 */
object PasskeyPolicy {
    // --- who is calling ----------------------------------------------------------------------------

    /**
     * Callers whose `origin` we accept (browsers and other apps holding
     * `CREDENTIAL_MANAGER_SET_ORIGIN`), in the JSON format of
     * `androidx.credentials.provider.CallingAppInfo.getOrigin(privilegedAllowlist)` (Google's list:
     * gstatic.com/gpm-passkeys-privileged-apps/apps.json). **Empty, on purpose** (url-matching
     * OPEN-12: the trusted Android browser list stays empty until it is measured), so browsers get no
     * passkeys, as they get no password fill. null = no list (getOrigin is never called: it throws
     * on an empty one).
     */
    val PRIVILEGED_ALLOWLIST_JSON: String? = null

    /** How a request's caller is treated. */
    sealed interface Caller {
        /**
         * A native app: the provider builds `clientDataJSON` with [origin]
         * (`android:apk-key-hash:<base64url SHA-256 of its signing certificate>`) and
         * `androidPackageName`, the WebAuthn server-side check of an Android app's origin.
         */
        data class App(val packageName: String, val origin: String) : Caller

        /** A privileged caller on [PRIVILEGED_ALLOWLIST_JSON]: its origin and its `clientDataHash`. */
        data class Privileged(val packageName: String, val origin: String) : Caller

        /** Nothing is offered or answered. [why] is for the user, no secret. */
        data class Refused(val why: String) : Caller
    }

    /**
     * Classifies the caller. [originPopulated] = the platform carries an `origin` the caller set (a
     * browser's call on behalf of a web page); [privilegedOrigin] reads it through the allowlist
     * (only called when there is one). [signerCertDigests] = SHA-256 of the caller's current
     * signing certificates as the platform reports them (`apkContentsSigners`).
     */
    fun caller(
        packageName: String?,
        signerCertDigests: List<ByteArray>,
        originPopulated: Boolean,
        privilegedOrigin: () -> String?,
    ): Caller {
        if (packageName.isNullOrEmpty()) return Caller.Refused("The calling app is unknown.")
        if (originPopulated) {
            if (PRIVILEGED_ALLOWLIST_JSON == null) {
                return Caller.Refused(
                    "$packageName asks for a passkey on behalf of a web page. Browsers aren't trusted for " +
                        "passkeys yet (the trusted-browser list is empty), so Password Vault offers nothing there.",
                )
            }
            val origin = runCatching { privilegedOrigin() }.getOrNull()
                ?: return Caller.Refused("$packageName isn't a trusted browser.")
            return Caller.Privileged(packageName, origin)
        }
        // The docs' recipe: the first current signer (an app with several signers is rare; the RP
        // checks the origin it gets against its own list either way).
        val digest = signerCertDigests.firstOrNull() ?: return Caller.Refused("Can't read $packageName's signature.")
        return Caller.App(packageName, appOrigin(digest))
    }

    /** `android:apk-key-hash:` + base64url (no padding) of the signing certificate's SHA-256. */
    fun appOrigin(certSha256: ByteArray): String =
        "android:apk-key-hash:" + Base64.getUrlEncoder().withoutPadding().encodeToString(certSha256)

    /** SHA-256 of a signing certificate (DER). */
    fun certDigest(cert: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(cert)

    // --- clientDataJSON (apps) ----------------------------------------------------------------------

    enum class Ceremony(val type: String) { GET("webauthn.get"), CREATE("webauthn.create") }

    /**
     * `CollectedClientData` for a native app (WebAuthn L3 §5.8.1, member order type, challenge,
     * origin first as the "limited verification" algorithm expects), with `androidPackageName` as
     * Credential Manager providers add it. [challenge] is base64url without padding.
     */
    fun clientDataJson(ceremony: Ceremony, challenge: String, caller: Caller.App): String =
        "{\"type\":${Json.quote(ceremony.type)},\"challenge\":${Json.quote(challenge)}," +
            "\"origin\":${Json.quote(caller.origin)},\"crossOrigin\":false," +
            "\"androidPackageName\":${Json.quote(caller.packageName)}}"

    fun sha256(s: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))

    /**
     * What goes to the core and into the response: the hash to sign and the `clientDataJSON` the
     * response carries. An app: ours (the request's own hash is ignored: a non-privileged caller
     * doesn't get to choose what we sign). A privileged caller: its hash, and `""` (it fills in the
     * JSON it hashed; crates/pvault-ffi README "Response JSON").
     */
    fun clientData(ceremony: Ceremony, challenge: String, caller: Caller, requestHash: ByteArray?): Pair<ByteArray, String>? =
        when (caller) {
            is Caller.App -> clientDataJson(ceremony, challenge, caller).let { sha256(it) to it }
            is Caller.Privileged -> requestHash?.takeIf { it.size == 32 }?.let { it to "" }
            is Caller.Refused -> null
        }

    // --- user verification (review C1, D24) ---------------------------------------------------------

    /**
     * Whether to run the D24 proof (`SensitivePurpose.PASSKEY`) before the call. The library sets
     * UV = 1 only when the call consumes such a proof, and refuses `required` without one and a
     * sensitive login without one; one prompt = one call.
     * - `required`: always (biometrics, or the master password where there are none).
     * - `preferred`: when strong biometrics are set up (no master-password prompt just for "preferred").
     * - `discouraged`: no.
     * - a sensitive login: always (its D24 re-auth is the same proof).
     */
    fun needsProof(uv: PasskeyUserVerification, sensitive: Boolean, strongBiometrics: Boolean): Boolean =
        sensitive || when (uv) {
            PasskeyUserVerification.REQUIRED -> true
            PasskeyUserVerification.PREFERRED -> strongBiometrics
            PasskeyUserVerification.DISCOURAGED -> false
        }

    // --- candidates ---------------------------------------------------------------------------------

    /** One selector row (metadata only, D20/D45). */
    data class Entry(val identity: PasskeyIdentity, val title: String, val subtitle: String?)

    /**
     * The rows for a get request from `passkeyRefs(rpId, allowCredentials)`: only [rpId]'s (the core
     * already filters; defence in depth), sorted by user name then login title. Title = the account
     * (`user.name`, else the display name, else the login's title); subtitle = the display name if it
     * differs, and the login's title.
     */
    fun entries(identities: List<PasskeyIdentity>, rpId: String): List<Entry> =
        identities.filter { it.rpId == rpId }
            .sortedWith(compareBy({ it.userName.lowercase() }, { it.title.lowercase() }, { it.createdAtMs }))
            .map { id ->
                val title = id.userName.ifBlank { id.displayName?.takeIf { it.isNotBlank() } ?: id.title }
                val sub = listOfNotNull(id.displayName?.takeIf { it.isNotBlank() && it != title }, id.title.takeIf { it != title })
                Entry(id, title, sub.joinToString(" · ").ifEmpty { null })
            }

    // --- the begin phase of a get (review P78D-1) ---------------------------------------------------

    /**
     * What the begin phase answers a get request with. Credential Manager shows the caller whether
     * a provider answered with entries (a selector it can cancel at once, or with
     * `preferImmediatelyAvailableCredentials` an immediate `NoCredentialException` when nobody
     * did), so anything that depends on the vault would tell any installed app which RPs (and, with
     * `allowCredentials`, which accounts) the vault holds. So the answer depends on the vault only
     * for a caller **pinned** on the logins concerned ([linked]); everyone else gets [Constant],
     * whether the vault is locked, unlocked, empty or full.
     */
    sealed interface BeginAnswer {
        /** No entry: refused caller (a browser, OPEN-12), no usable option, phone not enrolled. */
        data object Nothing : BeginAnswer

        /**
         * One "Password Vault" action, the same in every vault state. Its activity unlocks if
         * needed and lists this RP's passkeys **after the user's tap** (the existing "isn't
         * linked" confirmation then applies to the pick).
         */
        data object Constant : BeginAnswer

        /** The constant action, plus rows for the passkeys of logins the caller is pinned on. */
        data class Pinned(val entries: List<Entry>) : BeginAnswer
    }

    /**
     * The begin answer. [pinned] = the rows the caller may get before the user acts
     * ([pinnedEntries]), or null while the vault is locked (no pin can be checked then).
     */
    fun beginAnswer(callerRefused: Boolean, hasOptions: Boolean, enrolled: Boolean, pinned: List<Entry>?): BeginAnswer =
        when {
            callerRefused || !hasOptions || !enrolled -> BeginAnswer.Nothing
            pinned.isNullOrEmpty() -> BeginAnswer.Constant
            else -> BeginAnswer.Pinned(pinned)
        }

    /**
     * The rows of [identities] (`passkeyRefs(rpId, allowCredentials)`) a caller may see before the
     * user acts: only those of logins in [linkedItems] (the caller is pinned on them, [linked]).
     */
    fun pinnedEntries(identities: List<PasskeyIdentity>, rpId: String, linkedItems: Set<String>): List<Entry> =
        entries(identities.filter { it.itemId in linkedItems }, rpId)

    /**
     * Whether the login [itemId] holds an `android_app` entry for the calling app **pinned** to its
     * signer (the core matcher's `fillCandidates` for the app: a match without `app_unpinned`). This is
     * the local stand-in for a Digital Asset Links check, which would need a request to the RP's
     * server (the app talks to the vault only, TM-R34): a pinned login is trusted without asking,
     * anything else asks the user to confirm the app (and offers to pin it).
     */
    fun linked(itemId: String, outcome: MatchOutcome?): Boolean = itemId in linkedItems(outcome)

    /** Every login of [outcome] the app is pinned on (see [linked]). */
    fun linkedItems(outcome: MatchOutcome?): Set<String> =
        outcome?.matches.orEmpty().filter { "app_unpinned" !in it.flags && "copy_only" !in it.flags }.map { it.itemId }.toSet()

    // --- errors ---------------------------------------------------------------------------------------

    /** How a failure is reported to the calling app (WebAuthn DOMException names). */
    enum class Failure { CANCELLED, NO_CREDENTIAL, INVALID_STATE, NOT_SUPPORTED, NOT_ALLOWED, DATA, SECURITY, UNKNOWN }

    /** A library error → the WebAuthn error the RP sees, and a message without secrets. */
    fun failureOf(e: Throwable): Pair<Failure, String> = when {
        e is WebAuthnOptions.Bad -> Failure.DATA to "Malformed request: ${e.message}"
        e is PvaultException.InvalidInput -> when (e.code) {
            "passkey_excluded" -> Failure.INVALID_STATE to "A passkey for this account is already in the vault."
            "passkey_no_credential" -> Failure.NO_CREDENTIAL to "That passkey isn't in the vault (or not for this site)."
            "passkey_unsupported_algorithm" -> Failure.NOT_SUPPORTED to "The site doesn't accept ES256 passkeys."
            "passkey_bad_options" -> Failure.DATA to "The site's request isn't valid."
            "passkey_rp_id_invalid" -> Failure.SECURITY to "The site's id isn't a valid domain."
            else -> Failure.UNKNOWN to "Not accepted (${e.code})."
        }
        e is PvaultException.Locked -> when (e.code) {
            "uv_required", "reauth_required", "no_challenge", "challenge_expired" ->
                Failure.NOT_ALLOWED to "User verification didn't complete."
            else -> Failure.UNKNOWN to "The vault is locked."
        }
        e is PvaultException.Network && e.code == "tailscale_not_connected" ->
            Failure.UNKNOWN to "Tailscale isn't connected."
        e is PvaultException.Network -> Failure.UNKNOWN to "Can't reach the vault."
        e is PvaultException -> Failure.UNKNOWN to "Password Vault couldn't complete it."
        else -> Failure.UNKNOWN to "Password Vault couldn't complete it."
    }
}
