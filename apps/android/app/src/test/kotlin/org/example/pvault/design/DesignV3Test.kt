package org.example.pvault.design

import org.example.pvault.R
import org.example.pvault.autofill.Rows
import org.example.pvault.autofill.Suggestions
import org.example.pvault.ffi.PvaultException
import org.example.pvault.platform.StateStore
import org.example.pvault.ui.BoardTokens
import org.example.pvault.ui.ListSections
import org.example.pvault.ui.Tokens
import org.example.pvault.ui.UiRunner
import org.example.pvault.ui.colonHex
import org.example.pvault.ui.contrast
import org.example.pvault.ui.grouped
import org.example.pvault.ui.hostOf
import org.example.pvault.ui.relativeTime
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Design v3 (board 17 M-Android, L-Icons, C-Tokens): the logic behind the restyle. */
class DesignV3Test {
    // --- tokens ---------------------------------------------------------------------------------

    /** The theme's tokens are `design/tokens.css`, value for value. */
    @Test
    fun tokensMatchTokensCss() {
        val css = repoFile("design/tokens.css").readText()
        fun css(name: String): Long {
            val hex = Regex("--$name:#([0-9A-Fa-f]{6});").find(css)?.groupValues?.get(1) ?: error("no --$name")
            return 0xFF000000 or hex.toLong(16)
        }
        val map = mapOf(
            "bg" to Tokens.bg, "surface" to Tokens.surface, "raised" to Tokens.raised, "sunken" to Tokens.sunken,
            "selection" to Tokens.selection, "border" to Tokens.border, "border-strong" to Tokens.borderStrong,
            "text" to Tokens.text, "text-muted" to Tokens.textMuted, "text-subtle" to Tokens.textSubtle,
            "text-disabled" to Tokens.textDisabled, "accent" to Tokens.accent, "accent-hover" to Tokens.accentHover,
            "accent-pressed" to Tokens.accentPressed, "on-accent" to Tokens.onAccent, "highlight" to Tokens.highlight,
            "attention" to Tokens.attention, "attention-bg" to Tokens.attentionBg, "safe" to Tokens.safe,
            "safe-bg" to Tokens.safeBg, "danger" to Tokens.danger, "danger-bg" to Tokens.dangerBg,
            "on-danger" to Tokens.onDanger, "secret-digit" to Tokens.secretDigit, "secret-symbol" to Tokens.secretSymbol,
        )
        for ((name, color) in map) {
            val argb = (color.value shr 32).toLong() and 0xFFFFFFFFL
            assertEquals("--$name", css(name), argb)
        }
    }

    /** WCAG AA (4.5:1) for the text pairs the screens use. */
    @Test
    fun textContrast() {
        val pairs = listOf(
            Tokens.text to Tokens.bg, Tokens.textMuted to Tokens.bg, Tokens.textMuted to Tokens.surface,
            Tokens.textMuted to Tokens.raised, BoardTokens.link to Tokens.bg, BoardTokens.link to Tokens.surface,
            Tokens.onAccent to Tokens.accent, Tokens.danger to Tokens.bg, Tokens.attention to Tokens.bg,
            Tokens.safe to Tokens.safeBg, Tokens.text to Tokens.selection, Tokens.secretDigit to Tokens.sunken,
        )
        for ((fg, bg) in pairs) assertTrue("$fg on $bg", contrast(fg, bg) >= 4.5)
    }

    // --- fonts and icons --------------------------------------------------------------------------

    /** The bundled fonts are the repo's checked files (crates/pvault-ui/fonts, OFL-1.1), unmodified. */
    @Test
    fun fontsAreTheRepoFonts() {
        val pairs = mapOf(
            "space_grotesk_regular" to "SpaceGrotesk-Regular", "space_grotesk_medium" to "SpaceGrotesk-Medium",
            "space_grotesk_bold" to "SpaceGrotesk-Bold", "fira_code_regular" to "FiraCode-Regular",
            "fira_code_medium" to "FiraCode-Medium", "fira_code_semibold" to "FiraCode-SemiBold",
        )
        for ((res, src) in pairs) {
            assertEquals(res, sha(repoFile("crates/pvault-ui/fonts/$src.ttf")), sha(File("src/main/res/font/$res.ttf")))
        }
        assertTrue(File("src/main/assets/licenses/OFL-SpaceGrotesk.txt").isFile)
        assertTrue(File("src/main/assets/licenses/OFL-FiraCode.txt").isFile)
    }

    /** L-Icons: the launcher layers carry the mark's exact path (scripts/gen-icons.sh). */
    @Test
    fun launcherIconIsTheMark() {
        val key = svgPath("design/mark/key-master.svg")
        val small = svgPath("design/mark/key-small.svg")
        val fg = File("src/main/res/drawable/ic_launcher_foreground.xml").readText()
        val mono = File("src/main/res/drawable/ic_launcher_monochrome.xml").readText()
        val bg = File("src/main/res/drawable/ic_launcher_background.xml").readText()
        assertTrue(fg.contains("android:pathData=\"$key\""))
        assertTrue(fg.contains("#FF9D8BFF")) // accent disc behind the ring hole
        assertTrue(fg.contains("android:translateX=\"30\"") && fg.contains("android:scaleX=\"0.75\""))
        assertTrue(mono.contains("android:pathData=\"$key\"") && !mono.contains("9D8BFF")) // key alone
        assertTrue(mono.contains("evenOdd") && fg.contains("evenOdd")) // the hole stays a hole
        assertTrue(bg.contains("#FF262145"))
        assertTrue(File("src/main/res/drawable/ic_key_mark.xml").readText().contains(small))
        val adaptive = File("src/main/res/mipmap-anydpi/ic_launcher.xml").readText()
        assertTrue(adaptive.contains("@drawable/ic_launcher_monochrome"))
        // The Compose copy of the mark is the same path.
        assertEquals(key, org.example.pvault.ui.KEY_MARK_PATH)
    }

    // --- vault list (M-Android "Vault list · 2,000+ items") -----------------------------------------

    private data class It(val id: String, val title: String)

    @Test
    fun sectionsFollowPolishCollation() {
        val items = listOf("Łódź", "Lublin", "Allegro", "żabka", "Zoo", "10.0.0.1", "ćma", "Cebula").mapIndexed { i, t -> It("$i", t) }
        val l = ListSections.build(items, { it.title }, { it.id }, Locale.forLanguageTag("pl-PL"))
        val headers = l.rows.filterIsInstance<ListSections.Header>().map { it.letter }
        assertEquals(listOf("#", "A", "C", "Ć", "L", "Ł", "Z", "Ż"), headers)
        val titles = l.rows.filterIsInstance<ListSections.Entry<*>>().map { (it.item as It).title }
        assertEquals(listOf("10.0.0.1", "Allegro", "Cebula", "ćma", "Lublin", "Łódź", "Zoo", "żabka"), titles)
        for ((letter, at) in l.letters) assertEquals(letter, (l.rows[at] as ListSections.Header).letter)
        assertEquals(8, l.itemCount)
    }

    @Test
    fun keysAreUniqueAndGroupsContiguous() {
        val items = (0 until 300).map { It("id$it", listOf("ab", "Ab", "áb", "1x", "_y", "Éz", "ez")[it % 7] + it) }
        for (loc in listOf(Locale.ENGLISH, Locale.forLanguageTag("pl-PL"), Locale.ROOT)) {
            val l = ListSections.build(items, { it.title }, { it.id }, loc)
            assertEquals(l.rows.size, l.rows.map { it.key }.toSet().size)
            var count = 0
            for (r in l.rows) {
                if (r is ListSections.Header) {
                    assertEquals(0, count)
                    count = r.count
                } else {
                    count--
                }
            }
            assertEquals(0, count)
            assertEquals(300, l.rows.count { it is ListSections.Entry<*> })
        }
    }

    /**
     * Performance state: 2,500 rows are sorted and sectioned well under a frame budget's worth of
     * background work on the JVM (the screen does this off the main thread, keyed on the list; the
     * LazyColumn composes only visible rows, with stable keys and content types).
     */
    @Test
    fun twoThousandRowsBuildQuickly() {
        val rnd = java.util.Random(7)
        val alphabet = "AĄBCĆDEĘFGHIJKLŁMNŃOÓPRSŚTUWYZŹŻ"
        val items = (0 until 2500).map { i ->
            It("id$i", alphabet[rnd.nextInt(alphabet.length)] + (1..12).map { 'a' + rnd.nextInt(26) }.joinToString(""))
        }
        ListSections.build(items, { it.title }, { it.id }, Locale.forLanguageTag("pl-PL")) // warm-up (JIT)
        val t0 = System.nanoTime()
        val l = ListSections.build(items, { it.title }, { it.id }, Locale.forLanguageTag("pl-PL"))
        val ms = (System.nanoTime() - t0) / 1_000_000
        assertEquals(2500, l.itemCount)
        assertTrue("took $ms ms", ms < 500)
    }

    @Test
    fun smallHelpers() {
        assertEquals("412", grouped(412))
        assertEquals("2 418", grouped(2418))
        assertEquals("2 005", grouped(2005))
        assertEquals("git.example.com", hostOf("https://git.example.com/login"))
        assertEquals("git.example.com", hostOf("git.example.com"))
        assertNull(hostOf(""))
        assertEquals("4A:9F:02", colonHex("4a9f02"))
        assertEquals("now", relativeTime(1_000_000, 1_030_000))
        assertEquals("2 min ago", relativeTime(1_000_000, 1_000_000 + 125_000))
        assertEquals("1 h ago", relativeTime(1_000_000, 1_000_000 + 3_700_000))
        assertEquals(ListSections.hueIndex("Forge", 6), ListSections.hueIndex(" forge ", 6))
        assertEquals("#", ListSections.letterOf("  "))
        assertEquals("Ł", ListSections.letterOf("łódź"))
    }

    // --- autofill rows (M-Android chips / dropdown) -------------------------------------------------

    @Test
    fun autofillRowsKeepD20LabelsAndSayWhenAFillAsksAgain() {
        val plain = Rows.offer(Suggestions.Offer("i1", "Mail", "alice@example.com", "com.example.mail", emptyList(), false))
        assertEquals("Mail", plain.title)
        assertEquals("alice@example.com", plain.subtitle)
        assertEquals("alice@example.com", plain.chipTitle)
        assertEquals(R.drawable.ic_key_mark, plain.icon)
        val sens = Rows.offer(Suggestions.Offer("i2", "Mail — shared inbox", "biuro@example.com", "com.example.mail", emptyList(), true))
        assertEquals(R.drawable.ic_lock, sens.icon)
        assertEquals("biuro@example.com · fingerprint to fill", sens.subtitle)
        assertTrue(sens.description.contains("sensitive"))
        val noUser = Rows.offer(Suggestions.Offer("i3", "Router", "", "10.0.0.1", emptyList(), false))
        assertEquals("Router", noUser.chipTitle)
        assertEquals("10.0.0.1", noUser.subtitle)
        val search = Rows.search("Search Password Vault", copyOnly = true)
        assertEquals("More…", search.chipTitle)
        assertEquals("Search and copy only", search.subtitle)
        assertTrue(search.accent)
        assertFalse(search.chipIcon)
    }

    // --- Tailscale screen + one-time autofill screen ------------------------------------------------

    @Test
    fun onlyTheRouteCheckErrorOpensTheTailscaleScreen() {
        assertTrue(UiRunner.isTailscaleDown(PvaultException.Network("tailscale_not_connected", "")))
        assertFalse(UiRunner.isTailscaleDown(PvaultException.Network("transport_timeout", "")))
        assertFalse(UiRunner.isTailscaleDown(IllegalStateException("tailscale_not_connected")))
    }

    @Test
    fun autofillPromptFlagIsOneShotAndWiped() {
        val s = StateStore(Files.createTempDirectory("pvault-flag").toFile())
        assertFalse(s.autofillPromptPending)
        s.autofillPromptPending = true
        assertTrue(s.autofillPromptPending)
        s.autofillPromptPending = false
        assertFalse(s.autofillPromptPending)
        s.autofillPromptPending = true
        s.wipe()
        assertFalse(s.autofillPromptPending)
    }

    // --- helpers -----------------------------------------------------------------------------------

    private fun repoFile(rel: String) = File("../../..", rel).canonicalFile.also { require(it.isFile) { "missing $it" } }

    private fun svgPath(rel: String): String =
        Regex(" d=\"([^\"]+)\"").find(repoFile(rel).readText())?.groupValues?.get(1) ?: error("no path in $rel")

    private fun sha(f: File): String = MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) }
}
