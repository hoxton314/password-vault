package org.example.pvault.ui

import java.text.CollationKey
import java.text.Collator
import java.util.Locale

/**
 * The vault list's layout (M-Android "Vault list" and "Vault list · 2,000+ items"): rows sorted by
 * title with the locale's collation (Ł after L, Ż last), a header per first letter ("K · 214"), and
 * the letter index for the fast-scroll rail. Pure, so it is unit-tested and timed with thousands of
 * rows. Computed once per list change, off the composition path (the screen keys it on the list).
 */
object ListSections {
    sealed interface Row {
        val key: String
    }

    /** [at]: its index in the rows, so a letter that occurs twice still has unique keys. */
    data class Header(val letter: String, val count: Int, val at: Int) : Row {
        override val key get() = "h:$at:$letter"
    }

    data class Entry<T>(val item: T, val id: String) : Row {
        override val key get() = "i:$id"
    }

    data class Layout<T>(
        val rows: List<Row>,
        /** Letter → index in [rows] of its header (rail taps scroll there). */
        val letters: LinkedHashMap<String, Int>,
        val itemCount: Int,
    )

    /** First letter, upper-cased with its diacritic kept (Ł, Ż); anything else is "#". */
    fun letterOf(title: String): String {
        val c = title.trimStart().firstOrNull() ?: return "#"
        return if (c.isLetter()) c.uppercaseChar().toString() else "#"
    }

    /** A stable tile hue for [title] (decoration: same title, same colour on every run). */
    fun hueIndex(title: String, n: Int): Int = Math.floorMod(title.trim().lowercase().hashCode(), n)

    private fun sameGroup(primary: Collator, a: String, b: String) =
        if (a == "#" || b == "#") a == b else primary.compare(a, b) == 0

    /**
     * Sorts [items] by title (collation of [locale]) and adds a header before each first-letter
     * group. "#" (digits, symbols) sorts first, as the collator puts them.
     */
    fun <T> build(items: List<T>, title: (T) -> String, id: (T) -> String, locale: Locale = Locale.getDefault()): Layout<T> {
        val collator = Collator.getInstance(locale).apply { strength = Collator.SECONDARY }
        // Collation keys once per item: n log n comparisons on precomputed keys.
        val keyed: List<Pair<CollationKey, T>> = items.map { collator.getCollationKey(title(it).trim()) to it }
        val sorted = keyed.sortedWith { a, b -> a.first.compareTo(b.first) }
        // Groups = runs whose first letters are equal at primary strength (the same rule the sort
        // used), so a group is always contiguous: with a locale that treats Ł as a variant of L,
        // "Ł" titles sit in the L group; with Polish collation they get their own.
        val primary = Collator.getInstance(locale).apply { strength = Collator.PRIMARY }
        val rows = ArrayList<Row>(items.size + 40)
        val letters = LinkedHashMap<String, Int>()
        var i = 0
        while (i < sorted.size) {
            val letter = letterOf(title(sorted[i].second))
            var j = i + 1
            while (j < sorted.size && sameGroup(primary, letter, letterOf(title(sorted[j].second)))) j++
            letters.putIfAbsent(letter, rows.size)
            rows.add(Header(letter, j - i, rows.size))
            for (k in i until j) rows.add(Entry(sorted[k].second, id(sorted[k].second)))
            i = j
        }
        return Layout(rows, letters, items.size)
    }
}
