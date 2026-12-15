package org.example.pvault.autofill

import org.example.pvault.ffi.MatchContext
import org.example.pvault.ffi.MatchHit
import org.example.pvault.ffi.MatchItem
import org.example.pvault.ffi.MatchOutcome
import org.example.pvault.ffi.UrlRule
import org.example.pvault.ffi.matchItems
import org.example.pvault.platform.IndexEntry

/**
 * What the autofill service offers before the vault is unlocked: the D20 index (site/app + username)
 * matched by the **core** matcher (`matchItems`, url-matching.md; exact host by default, D7), so the
 * same rules apply locked and unlocked. Secrets are fetched only after the user picks (dataset
 * authentication).
 */
object Suggestions {
    /** One inline / dropdown row: the item, the label parts (D20: site + username), its flags. */
    data class Offer(
        val itemId: String,
        val title: String,
        val username: String,
        val site: String,
        val flags: List<String>,
        val sensitive: Boolean,
    )

    data class Result(
        /** Rows that may be offered directly (inline chips / dropdown). */
        val direct: List<Offer>,
        /** Anything that needs the picker: flagged matches, siblings, the web-content warning. */
        val needsPicker: Boolean,
        val warning: String?,
    )

    /** The index grouped into the matcher's items (one item, several rules). */
    fun matchItemsOf(index: List<IndexEntry>): List<MatchItem> =
        index.groupBy { it.itemId }.map { (id, entries) ->
            MatchItem(
                itemId = id,
                title = entries.first().title,
                lastUsed = null,
                rules = entries.map { UrlRule(it.ruleValue, it.ruleMode, it.certSha256) },
            )
        }

    /**
     * Inline/dropdown eligibility (url-matching §7.2, §8): unflagged matches only, except that a
     * browser context's `possibly_framed` is allowed for items that aren't D24-sensitive.
     */
    fun directlyOfferable(hit: MatchHit, sensitive: Boolean): Boolean {
        val rest = hit.flags.filter { it != "possibly_framed" }
        if (rest.isNotEmpty()) return false
        if ("possibly_framed" in hit.flags && sensitive) return false
        return true
    }

    fun evaluate(index: List<IndexEntry>, context: MatchContext, max: Int): Result {
        val outcome: MatchOutcome = matchItems(matchItemsOf(index), context, emptyList())
        return evaluate(index, outcome, max)
    }

    fun evaluate(index: List<IndexEntry>, outcome: MatchOutcome, max: Int): Result {
        val byId = index.groupBy { it.itemId }
        val direct = mutableListOf<Offer>()
        var picker = outcome.siblings.isNotEmpty() || outcome.warning != null
        for (hit in outcome.matches) {
            val entries = byId[hit.itemId] ?: continue
            val e = entries.getOrNull(hit.entryIndex.toInt()) ?: entries.first()
            if (directlyOfferable(hit, e.sensitive) && direct.size < max) {
                direct += Offer(hit.itemId, e.title, e.username, siteLabel(e), hit.flags, e.sensitive)
            } else {
                picker = true
            }
        }
        return Result(direct, picker, outcome.warning)
    }

    /** The site part of a D20 label: the host of a URL rule, or the package of an app rule. */
    fun siteLabel(e: IndexEntry): String {
        if (e.ruleMode == "android_app") return e.ruleValue
        val v = e.ruleValue.trim()
        val host = runCatching { java.net.URI(if ("://" in v) v else "https://$v").host }.getOrNull()
        return host ?: e.title
    }
}

/**
 * What one dataset shows (M-Android "Autofill · keyboard chips" / "Autofill · dropdown"), pure so it
 * is unit-tested. Labels stay D20 (title, username; the site is the app being filled). A sensitive
 * item says the fill asks again (D24); the picker row is the accent "Search Password Vault" / "More…".
 */
object Rows {
    data class Row(
        val icon: Int,
        val title: String,
        val subtitle: String?,
        val description: String,
        val chipTitle: String,
        val chipSubtitle: String?,
        val chipIcon: Boolean,
        val accent: Boolean = false,
    )

    fun offer(o: Suggestions.Offer): Row {
        val user = o.username.ifBlank { null }
        val sub = when {
            o.sensitive && user != null -> "$user · fingerprint to fill"
            o.sensitive -> "fingerprint to fill"
            else -> user ?: o.site
        }
        return Row(
            icon = if (o.sensitive) org.example.pvault.R.drawable.ic_lock else org.example.pvault.R.drawable.ic_key_mark,
            title = o.title,
            subtitle = sub,
            description = listOfNotNull(o.title, user, o.site, if (o.sensitive) "sensitive, asks for your fingerprint" else null, "Password Vault")
                .joinToString(", "),
            chipTitle = user ?: o.title,
            chipSubtitle = null,
            chipIcon = true,
        )
    }

    fun search(label: String, copyOnly: Boolean): Row = Row(
        icon = org.example.pvault.R.drawable.ic_search,
        title = label,
        subtitle = if (copyOnly) "Search and copy only" else null,
        description = label + if (copyOnly) ", copy only" else "",
        chipTitle = "More…",
        chipSubtitle = if (copyOnly) "copy only" else null,
        chipIcon = false,
        accent = true,
    )
}
