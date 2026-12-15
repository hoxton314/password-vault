package org.example.pvault.autofill

import org.example.pvault.ffi.MatchOutcome

/**
 * What [AutofillAuthActivity] may fill, decided at fill time from the request it was started for
 * (review P78B-2, P78B-7). Pure and unit-tested; the matcher itself is the core's.
 */
object FillPolicy {
    /** The picker's view of `fillCandidates` for the target. */
    sealed interface Candidates {
        data object Loading : Candidates
        data object Failed : Candidates
        data class Loaded(val outcome: MatchOutcome) : Candidates
    }

    /**
     * The request is web content (url-matching §7.2, DC-9): a reported web domain, or focus in /
     * under a WebView. SPEC-NOTE: with OPEN-12's trusted-browser list empty every web domain on
     * Android is web content in an app; when a browser is listed, this must become "web content in
     * a non-browser app" (the core's `web_content_in_app`), or browser fills turn copy-only.
     */
    fun webContent(webDomain: String?, inWebview: Boolean): Boolean = inWebview || webDomain != null

    /**
     * Copy only, failing closed: web content from the target itself, the matcher's
     * `web_content_in_app`, and also while the matches are loading or couldn't be loaded.
     */
    fun copyOnly(webContent: Boolean, candidates: Candidates): Boolean = when {
        webContent -> true
        candidates !is Candidates.Loaded -> true
        else -> candidates.outcome.warning == "web_content_in_app"
    }

    /**
     * A dataset offered directly (no picker) is filled only if the matcher, re-run now for the same
     * target, still offers that item directly: an unflagged match (or `possibly_framed` for an item
     * that isn't sensitive), no warning, not web content. Anything else goes to the picker.
     */
    fun directFillAllowed(outcome: MatchOutcome, itemId: String, sensitive: Boolean, webContent: Boolean): Boolean {
        if (webContent || outcome.warning != null) return false
        return outcome.matches.any { it.itemId == itemId && Suggestions.directlyOfferable(it, sensitive) }
    }

    /**
     * url-matching §8: a sibling is filled only after a confirmation naming both full hosts. Null
     * (refuse) when the page's host is unknown or empty.
     */
    fun siblingConfirmation(storedHost: String, pageHost: String?): Pair<String, String>? {
        if (pageHost.isNullOrBlank() || storedHost.isBlank()) return null
        return "Fill a login for another site?" to
            "This login is for $storedHost.\nThe page is $pageHost.\n\n" +
            "They share a domain but are different sites. Fill only if you trust $pageHost with the login for $storedHost."
    }
}
