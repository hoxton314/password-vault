package org.example.pvault.session

import org.example.pvault.BuildConfig
import org.example.pvault.ffi.CeremonyStatusInfo
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The checks around a WebAuthn handoff (api.md §4.5, Android): pure, unit-tested.
 */
object CeremonyChecks {
    /** The deployment profile's server host (BuildConfig, from deploy/profile.env). */
    const val HOST = BuildConfig.PVAULT_SERVER_HOST

    /**
     * Only open the server's own `/ceremony` page, with the id in the fragment (api.md §4.5 handoff
     * rules). Anything else from the server is refused rather than shown in a browser tab.
     */
    fun handoffUrlAllowed(url: String?): Boolean {
        if (url == null) return false
        val u = parse(url) ?: return false
        return u.scheme == "https" && u.host == HOST && u.port in setOf(-1, 443) &&
            u.path == "/ceremony" && u.query == null && (u.fragment?.startsWith("id=") == true) &&
            u.userInfo == null
    }

    data class Parsed(
        val scheme: String?,
        val userInfo: String?,
        val host: String?,
        val port: Int,
        val path: String?,
        val query: String?,
        val fragment: String?,
    )

    /** java.net.URI, not android.net.Uri, so this runs in JVM tests. */
    fun parse(url: String): Parsed? = try {
        val u = java.net.URI(url)
        Parsed(u.scheme?.lowercase(), u.rawUserInfo, u.host?.lowercase(), u.port, u.rawPath, u.rawQuery, u.rawFragment)
    } catch (_: Exception) {
        null
    }

    /** The return URI the ceremony page navigates to (api.md §4.5). */
    const val CALLBACK_SCHEME = "pvault-auth"
    const val CALLBACK_HOST = "ceremony-done"

    /**
     * True when [callbackUri] is exactly `pvault-auth://ceremony-done?id=<id>` for the ceremony of
     * [handoffUrl] (its `#id=` fragment). The page sends it only after its own answer was accepted
     * (and, for a registration, only from the "your key was registered" view, review P78G-1/2).
     * Anyone can fire the URI, so it never stands in for the server's state; it only tells the app
     * that the page's own flow ended normally.
     */
    fun isCallbackFor(handoffUrl: String?, callbackUri: String?): Boolean {
        if (handoffUrl == null || callbackUri == null) return false
        val id = parse(handoffUrl)?.fragment?.removePrefix("id=")?.takeIf { ID.matches(it) } ?: return false
        val u = parse(callbackUri) ?: return false
        return u.scheme == CALLBACK_SCHEME && u.host == CALLBACK_HOST && u.userInfo == null && u.port == -1 &&
            u.path.isNullOrEmpty() && u.query == "id=$id" && u.fragment == null
    }

    private val ID = Regex("^[A-Za-z0-9_-]{22}$")

    /**
     * The stop for a registration that came back without the page's callback (review P78G-2): the
     * page either refused its own answer (`410`: another key may have answered), found the request
     * already answered when it loaded (P78G-1), or was closed. Same words as the page.
     */
    const val DONT_CONFIRM =
        "The security-key page didn't return to the app with its key. Don't confirm a key in the app for this request; start again."

    /** Fingerprints are compared without spaces and case (`"1a2b 3c4d"` == `"1A2B3C4D"`). */
    fun sameFingerprint(a: String?, b: String?): Boolean {
        if (a == null || b == null) return false
        fun n(s: String) = s.filterNot { it.isWhitespace() }.lowercase()
        return n(a).isNotEmpty() && n(a) == n(b)
    }

    sealed interface Verdict {
        /** Not answered yet: open the page again or check again. */
        data object Waiting : Verdict

        /** Enrolment/step-up answered for this device: finish. */
        data object Ready : Verdict

        /** A registration was answered: the user must confirm these match the page before finish. */
        data class ConfirmKey(val fingerprint: String, val model: String) : Verdict

        /** Stop: the ceremony is bound to another device key, or the answer isn't a registration. */
        data class Stop(val why: String) : Verdict
    }

    /**
     * What to do after the user came back from the page. `deviceFingerprint`: this phone's key
     * fingerprint for an enrolment (the server binds the ceremony to it); `registration`: a
     * `key_add` / `signup_register` whose answering key must be confirmed (api.md §4.5 "Who answered
     * a registration"); `viaCallback`: the last page visit ended with the page's own
     * `ceremony-done` callback for this ceremony ([isCallbackFor]). A satisfied registration without
     * it never reaches [Verdict.ConfirmKey] (review P78G-2): the page showed no key to compare.
     */
    fun verdict(status: CeremonyStatusInfo, deviceFingerprint: String?, registration: Boolean, viaCallback: Boolean): Verdict {
        if (!status.satisfied) return Verdict.Waiting
        if (deviceFingerprint != null && !sameFingerprint(deviceFingerprint, status.fingerprint)) {
            return Verdict.Stop("The ceremony belongs to another device key. Nothing was finished.")
        }
        if (registration) {
            if (!viaCallback) return Verdict.Stop(DONT_CONFIRM)
            val r = status.registered ?: return Verdict.Stop("The server reported no registered key.")
            return Verdict.ConfirmKey(r.credentialFingerprint, r.model)
        }
        return Verdict.Ready
    }
}

/**
 * Bridges "open the handoff page, wait until the user is back" between suspend code and the activity
 * that owns the Auth Tab launcher. [MainActivity] registers [opener]; the Auth Tab result, the
 * `pvault-auth://ceremony-done` return activity and a resume after the tab all call [returned].
 */
object Handoff {
    /** Opens a checked ceremony URL (MainActivity: Auth Tab / Custom Tab). */
    @Volatile var opener: ((String) -> Unit)? = null
    @Volatile private var pending: CompletableDeferred<String?>? = null

    /**
     * Opens [url] (already checked with [CeremonyChecks.handoffUrlAllowed]) and waits for the
     * return, at most [timeoutMs] (the ceremony's lifetime, api.md §4.5). Whatever ends the wait
     * (return, a failing opener, cancellation, timeout), [waiting] is false afterwards, so D22's
     * 5-minute handoff exception never outlives the handoff (review P78B-3).
     *
     * Returns true only if the wait ended with the page's `ceremony-done` callback for this
     * ceremony ([CeremonyChecks.isCallbackFor]); a closed tab, a plain resume or a timeout is false.
     */
    suspend fun openAndWait(url: String, timeoutMs: Long = LockPolicy.HANDOFF_LIMIT_MS): Boolean {
        val open = opener ?: error("no activity to open the ceremony page")
        val d = CompletableDeferred<String?>()
        pending?.complete(null)
        pending = d
        try {
            open(url)
            val back = withTimeoutOrNull(timeoutMs) { d.await() }
            return CeremonyChecks.isCallbackFor(url, back)
        } finally {
            d.complete(null)
            if (pending === d) pending = null
        }
    }

    val waiting: Boolean get() = pending?.isActive == true

    /**
     * The user is back (or the activity that opened the page is gone): ends any wait. [callbackUri]
     * is the `pvault-auth://` URI when the page navigated to it (Auth Tab result, the return
     * activity); null for a closed tab or a resume. The first call wins.
     */
    fun returned(callbackUri: String? = null) {
        pending?.complete(callbackUri)
        pending = null
    }
}
