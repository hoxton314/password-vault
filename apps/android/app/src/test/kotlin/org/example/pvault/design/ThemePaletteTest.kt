package org.example.pvault.design

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.example.pvault.R
import org.example.pvault.autofill.DropdownColors
import org.example.pvault.ffi.ThemeId
import org.example.pvault.ffi.themeCacheValue
import org.example.pvault.session.ThemeCache
import org.example.pvault.ui.AmaticSc
import org.example.pvault.ui.AppTheme
import org.example.pvault.ui.BoardTokens
import org.example.pvault.ui.CutPaper
import org.example.pvault.ui.FiraCode
import org.example.pvault.ui.Glyph
import org.example.pvault.ui.IbmPlexMono
import org.example.pvault.ui.Look
import org.example.pvault.ui.Mono
import org.example.pvault.ui.Roles
import org.example.pvault.ui.Sans
import org.example.pvault.ui.SpaceGrotesk
import org.example.pvault.ui.ThemeChoices
import org.example.pvault.ui.ThemePalette
import org.example.pvault.ui.Tokens
import org.example.pvault.ui.contrast
import org.example.pvault.ui.pvaultShapes
import org.example.pvault.ui.pvaultTypography
import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** The three account themes (data-model §2.9, `design/themes.json`) and what the screens draw with them. */
class ThemePaletteTest {
    private val themes = listOf(ThemeId.GRAPHITE, ThemeId.SIGNAL, ThemeId.KREATURA)

    private fun hex(c: Color): String {
        val argb = (c.value shr 32).toLong() and 0xFFFFFFFFL
        val rgb = "%06X".format(argb and 0xFFFFFF)
        val a = (argb shr 24) and 0xFF
        return if (a == 0xFFL) "#$rgb" else "#$rgb%02X".format(a)
    }

    /** Every palette is themes.json, token by token (no drift, no extra or missing token). */
    @Test
    fun palettesEqualThemesJson() {
        val json = repoFile("design/themes.json").readText()
        for (t in themes) {
            val name = themeCacheValue(t)
            val block = Regex("\"$name\": \\{([^}]*)\\}").find(json)?.groupValues?.get(1) ?: error("no $name")
            val want = Regex("\"([a-z_]+)\": \"([^\"]+)\"").findAll(block).associate { it.groupValues[1] to it.groupValues[2] }
            val have = ThemePalette.of(t).tokens()
            assertEquals("$name: token names", want.keys - "label", have.keys)
            for ((k, c) in have) assertEquals("$name.$k", want.getValue(k).uppercase(), hex(c))
            assertEquals(want.getValue("label"), ThemeChoices.first { it.first == t }.second)
        }
        assertTrue(json.contains("\"default\": \"graphite\""))
    }

    /** Graphite's split tokens equal the ones they split from: graphite draws exactly as before. */
    @Test
    fun graphiteIsTheOldLook() {
        val g = ThemePalette.Graphite
        assertEquals(g.selection, g.selectionBusy)
        assertEquals(g.textMuted, g.onSelectionMuted)
        assertEquals(Color.White, g.onSelection)
        assertEquals(Color(0xFFC4B5FF), g.selectionIcon)
        assertEquals(g.accent, g.accentText)
        for (fg in listOf(g.text, g.attention, g.safe, g.danger, g.accentHover)) assertEquals(fg, g.onSelectionOr(fg))
        assertEquals(ThemeId.GRAPHITE, AppTheme.id) // the default with no cache
    }

    /** Kreatura (K-C-Tokens): a dark plum selection like graphite's, cream accent readable as text. */
    @Test
    fun kreaturaKeepsItsColoursOnSelection() {
        val k = ThemePalette.Kreatura
        assertEquals(Color(0xFF251E2D), k.bg)
        assertEquals(k.selection, k.selectionBusy)
        assertEquals(k.accent, k.accentText)
        for (fg in listOf(k.text, k.textMuted, k.attention, k.safe, k.danger, k.accentHover)) assertEquals(fg, k.onSelectionOr(fg))
        assertEquals(listOf("Graphite", "Signal", "Kreatura"), ThemeChoices.map { it.second })
    }

    /** WCAG AA: every text token on every surface it sits on, both themes (text_disabled exempt). */
    @Test
    fun textTokensReach45to1InBothThemes() {
        for (t in themes) {
            val p = ThemePalette.of(t)
            val surfaces = mapOf("bg" to p.bg, "surface" to p.surface, "raised" to p.raised, "sunken" to p.sunken)
            val texts = mapOf(
                "text" to p.text, "text_muted" to p.textMuted, "text_subtle" to p.textSubtle, "link" to p.accentHover,
                "accent as text" to p.accentText, "attention" to p.attention, "safe" to p.safe, "danger" to p.danger,
                "secret_digit" to p.secretDigit, "secret_symbol" to p.secretSymbol,
            )
            for ((fn, fg) in texts) for ((bn, bg) in surfaces) check(t, "$fn on $bn", fg, bg)
            val pairs = listOf(
                Triple("attention on its banner", p.attention, p.attentionBg),
                Triple("safe on its banner", p.safe, p.safeBg),
                Triple("danger on its banner", p.danger, p.dangerBg),
                Triple("text on attention banner", p.text, p.attentionBg),
                Triple("text on safe banner", p.text, p.safeBg),
                Triple("text on danger banner", p.text, p.dangerBg),
                Triple("text_muted on danger banner", p.textMuted, p.dangerBg),
                Triple("on_accent on accent", p.onAccent, p.accent),
                Triple("on_accent on accent_pressed", p.onAccent, p.accentPressed),
                Triple("on_danger on danger", p.onDanger, p.danger),
                Triple("on_selection on selection", p.onSelection, p.selection),
                Triple("on_selection on selection_busy", p.onSelection, p.selectionBusy),
                Triple("on_selection_muted on selection", p.onSelectionMuted, p.selection),
                Triple("on_selection_muted on selection_busy", p.onSelectionMuted, p.selectionBusy),
                Triple("selection_icon on selection", p.selectionIcon, p.selection),
                Triple("on_highlight on highlight", p.onHighlight, p.highlight),
                Triple("text on touch_panel", p.text, p.touchPanel),
                Triple("link on touch_panel", p.accentHover, p.touchPanel),
            )
            for ((what, fg, bg) in pairs) check(t, what, fg, bg)
            // Meaning colours on a selection fill fall back to on_selection where they'd be too faint.
            for (fg in listOf(p.text, p.attention, p.safe, p.danger)) {
                for (fill in listOf(p.selection, p.selectionBusy)) check(t, "onSelectionOr", p.onSelectionOr(fg, fill), fill)
            }
        }
    }

    /**
     * The unlock screen, the approval screens (key check, signer pin, device requests), the D24
     * master-password re-auth dialog and the autofill dropdown, resolved with each palette through
     * the functions the composables call ([Roles], [Tokens], [DropdownColors]). The JVM unit tests
     * have no Compose host (no Robolectric), so this resolves the screens' styles rather than
     * composing them.
     */
    @Test
    fun securityScreensResolveInBothThemes() {
        for (t in themes) AppTheme.with(t) {
            val p = ThemePalette.of(t)
            assertEquals(p, AppTheme.palette)
            assertEquals(p.bg, Tokens.bg)
            // Unlock: muted notice on bg, primary + secondary + text actions, field label colours.
            check(t, "unlock notice", Tokens.textMuted, Tokens.bg)
            val primary = Roles.primary()
            check(t, "primary button", primary.content, primary.container)
            check(t, "secondary button", Roles.secondaryContent(false), Tokens.bg)
            check(t, "link action", Roles.textAction(danger = false, plain = false), Tokens.bg)
            // Approvals: "It didn't. Stop." / "Revoke" (danger outline), facts on sunken, banners.
            check(t, "danger button", Roles.secondaryContent(true), Tokens.bg)
            check(t, "danger text action", Roles.textAction(danger = true, plain = false), Tokens.bg)
            check(t, "fact label on sunken", Tokens.textMuted, Tokens.sunken)
            check(t, "fingerprint on sunken", Tokens.text, Tokens.sunken)
            for (g in Glyph.entries) {
                val (fill, border) = Roles.banner(g)
                check(t, "$g banner text", Tokens.text, fill)
                check(t, "$g banner glyph", Roles.meaning(g), fill, min = 3.0)
                assertTrue(border.alpha > 0f)
            }
            assertEquals(p.dangerBorder, BoardTokens.dangerBorder)
            // D24 re-auth (master-password dialog): title, body, field label, OK / Cancel on raised.
            check(t, "dialog title", Tokens.text, Tokens.raised)
            check(t, "dialog body", Tokens.textMuted, Tokens.raised)
            check(t, "dialog OK", Roles.textAction(danger = false, plain = false), Tokens.raised)
            check(t, "dialog Cancel", Roles.textAction(danger = false, plain = true), Tokens.raised)
            check(t, "scrim under dialog", Tokens.text, p.scrim.compositeOver(Tokens.bg))
            // Autofill dropdown rows (RemoteViews).
            val d = DropdownColors.current()
            for ((n, c) in listOf("title" to d.text, "search" to d.link, "sub-line" to d.muted)) {
                check(t, "dropdown $n", Color(c), Color(d.row))
            }
        }
        assertEquals(ThemeId.GRAPHITE, AppTheme.id)
    }

    /** The cache is untrusted input: anything but an exact known id is graphite. */
    @Test
    fun themeCacheReadsThroughTheCore() {
        var stored: String? = null
        val cache = ThemeCache(read = { stored }, write = { stored = it })
        assertEquals(ThemeId.GRAPHITE, cache.startup())
        cache.store(ThemeId.SIGNAL)
        assertEquals("signal", stored)
        assertEquals(ThemeId.SIGNAL, cache.startup())
        cache.store(ThemeId.KREATURA)
        assertEquals("kreatura", stored)
        assertEquals(ThemeId.KREATURA, cache.startup())
        for (bad in listOf("Kreatura", "kreatura ", "Signal", " signal", "signal\u0000", "solarized", "", "graphite;signal")) {
            stored = bad
            assertEquals(bad, ThemeId.GRAPHITE, cache.startup())
        }
        cache.clear()
        assertEquals(null, stored)
        assertEquals(ThemeId.GRAPHITE, ThemeCache(read = { error("unreadable") }, write = {}).startup())
    }

    // --- the Kreatura look besides colour (KREATURA-THEME-HANDOFF "The Kreatura look") ------------

    /** Fonts per theme: Space Grotesk + Fira Code in graphite and Signal, IBM Plex Mono for both in Kreatura; live through [AppTheme]. */
    @Test
    fun fontsFollowTheTheme() {
        for (t in listOf(ThemeId.GRAPHITE, ThemeId.SIGNAL)) {
            assertSame(SpaceGrotesk, Look.sans(t))
            assertSame(FiraCode, Look.mono(t))
            AppTheme.with(t) {
                assertSame(SpaceGrotesk, Sans)
                assertSame(FiraCode, Mono)
            }
        }
        assertSame(IbmPlexMono, Look.sans(ThemeId.KREATURA))
        assertSame(IbmPlexMono, Look.mono(ThemeId.KREATURA))
        AppTheme.with(ThemeId.KREATURA) {
            assertSame(IbmPlexMono, Sans)
            assertSame(IbmPlexMono, Mono)
        }
        assertSame(SpaceGrotesk, Sans) // back to graphite
        // Material's type scale: same sizes and weights; the UI family swaps.
        for (t in themes) {
            val ty = pvaultTypography(t)
            for (s in listOf(ty.bodyLarge, ty.bodyMedium, ty.labelLarge, ty.titleLarge, ty.headlineSmall, ty.titleSmall)) {
                assertSame("$t", Look.sans(t), s.fontFamily)
            }
            assertEquals(16.sp, ty.bodyLarge.fontSize)
            assertEquals(FontWeight.Medium, ty.headlineSmall.fontWeight) // 22 sp medium: not a title
        }
    }

    /** Bold headings of 20 sp or more are Amatic SC 700 at round(1.55 x), line height 0.95, +0.02 em, in Kreatura only. */
    @Test
    fun titleRule() {
        val sizes = mapOf(20 to 31, 22 to 34, 24 to 37, 26 to 40, 28 to 43, 30 to 46, 32 to 50, 36 to 56, 40 to 62)
        for ((size, want) in sizes) assertEquals("$size", want, Look.titleSize(size))
        for (size in listOf(20, 26, 28, 36)) {
            val k = Look.titleStyle(size, t = ThemeId.KREATURA)
            val want = Look.titleSize(size)
            assertSame(AmaticSc, k.fontFamily)
            assertEquals(FontWeight.Bold, k.fontWeight)
            assertEquals(want.sp, k.fontSize)
            assertEquals((want * 0.95).sp, k.lineHeight)
            assertEquals(0.02.em, k.letterSpacing)
        }
        // Under 20 sp a bold heading stays Plex Mono at its size.
        val small = Look.titleStyle(19, t = ThemeId.KREATURA)
        assertSame(IbmPlexMono, small.fontFamily)
        assertEquals(19.sp, small.fontSize)
        // Graphite and Signal: exactly the old heading (UI family, bold, same size and line height).
        for (t in listOf(ThemeId.GRAPHITE, ThemeId.SIGNAL)) {
            val g = Look.titleStyle(26, 32.sp, t)
            assertSame(SpaceGrotesk, g.fontFamily)
            assertEquals(FontWeight.Bold, g.fontWeight)
            assertEquals(26.sp, g.fontSize)
            assertEquals(32.sp, g.lineHeight)
            val ty = pvaultTypography(t)
            assertSame(SpaceGrotesk, ty.headlineLarge.fontFamily)
            assertEquals(28.sp, ty.headlineLarge.fontSize)
            assertEquals(35.sp, ty.headlineLarge.lineHeight)
            assertEquals(0.sp, ty.headlineLarge.letterSpacing)
        }
        // Kreatura's bold Material styles of 20 sp and up follow the rule; titleSmall (13 bold) doesn't.
        val ky = pvaultTypography(ThemeId.KREATURA)
        for ((style, size) in listOf(ky.displayLarge to 36, ky.displayMedium to 32, ky.displaySmall to 28, ky.headlineLarge to 28, ky.headlineMedium to 26)) {
            assertSame(AmaticSc, style.fontFamily)
            assertEquals(Look.titleSize(size).sp, style.fontSize)
            assertEquals(0.02.em, style.letterSpacing)
        }
        assertSame(IbmPlexMono, ky.titleSmall.fontFamily)
        assertEquals(13.sp, ky.titleSmall.fontSize)
    }

    /** Radii of 8 dp or less are square in Kreatura only; 10 dp and up (pills, cards, sheets) stay. */
    @Test
    fun radiusZeroInKreaturaOnly() {
        for (r in listOf(2.dp, 4.dp, 6.dp, 8.dp)) {
            assertEquals(0.dp, Look.corner(r, ThemeId.KREATURA))
            assertSame(RectangleShape, Look.rounded(r, ThemeId.KREATURA))
            for (t in listOf(ThemeId.GRAPHITE, ThemeId.SIGNAL)) {
                assertEquals(r, Look.corner(r, t))
                assertEquals(RoundedCornerShape(r), Look.rounded(r, t))
            }
        }
        for (r in listOf(10.dp, 12.dp, 16.dp, 20.dp, 24.dp, 28.dp)) for (t in themes) assertEquals(r, Look.corner(r, t))
        val k = pvaultShapes(ThemeId.KREATURA)
        assertEquals(RoundedCornerShape(0.dp), k.extraSmall)
        assertEquals(RoundedCornerShape(0.dp), k.small)
        assertEquals(RoundedCornerShape(16.dp), k.medium)
        assertEquals(RoundedCornerShape(28.dp), k.extraLarge)
        for (t in listOf(ThemeId.GRAPHITE, ThemeId.SIGNAL)) {
            val g = pvaultShapes(t)
            assertEquals(RoundedCornerShape(4.dp), g.extraSmall)
            assertEquals(RoundedCornerShape(8.dp), g.small)
            assertEquals(RoundedCornerShape(16.dp), g.medium)
        }
    }

    /** Cut paper: the boards' polygon, on cream fills in Kreatura only, intersected with the fill's own shape. */
    @Test
    fun cutPaperGeometry() {
        assertEquals(listOf(0.008f to 0.06f, 0.99f to 0f, 1f to 0.94f, 0f to 1f), CutPaper.POINTS)
        val c = CutPaper.corners(Size(200f, 50f))
        val want = listOf(Offset(1.6f, 3f), Offset(198f, 0f), Offset(200f, 47f), Offset(0f, 50f))
        for ((a, b) in c.zip(want)) {
            assertEquals(b.x, a.x, 1e-4f)
            assertEquals(b.y, a.y, 1e-4f)
        }
        // The cut is at most 6 % of the height and 1 % of the width.
        for (p in CutPaper.POINTS) assertTrue(p.first <= 0.01f || p.first >= 0.99f)
        for (p in CutPaper.POINTS) assertTrue(p.second <= 0.06f || p.second >= 0.94f)
        val pill = RoundedCornerShape(24.dp)
        assertEquals(CutPaper(pill), Look.cut(pill, ThemeId.KREATURA))
        assertSame(pill, Look.cut(pill, ThemeId.GRAPHITE))
        assertSame(pill, Look.cut(pill, ThemeId.SIGNAL))
    }

    /** The Kreatura fonts are the repo's unmodified files, with their licences; the autofill row uses them. */
    @Test
    fun kreaturaFontsAreBundled() {
        val pairs = mapOf(
            "ibm_plex_mono_regular" to "IBMPlexMono-Regular", "ibm_plex_mono_medium" to "IBMPlexMono-Medium",
            "ibm_plex_mono_semibold" to "IBMPlexMono-SemiBold", "ibm_plex_mono_bold" to "IBMPlexMono-Bold",
            "amatic_sc_bold" to "AmaticSC-Bold",
        )
        fun sha(f: File) = MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) }
        for ((res, src) in pairs) {
            assertEquals(res, sha(repoFile("crates/pvault-ui/fonts/$src.ttf")), sha(File("src/main/res/font/$res.ttf")))
        }
        for (l in listOf("OFL-IBMPlexMono", "OFL-AmaticSC")) {
            assertEquals(l, repoFile("crates/pvault-ui/fonts/$l.txt").readText(), File("src/main/assets/licenses/$l.txt").readText())
        }
        assertEquals(R.layout.autofill_dataset_kreatura, DropdownColors.layout(ThemeId.KREATURA))
        assertEquals(R.layout.autofill_dataset, DropdownColors.layout(ThemeId.GRAPHITE))
        assertEquals(R.layout.autofill_dataset, DropdownColors.layout(ThemeId.SIGNAL))
        val row = File("src/main/res/layout/autofill_dataset_kreatura.xml").readText()
        assertTrue(row.contains("@font/ibm_plex_mono_medium") && row.contains("@font/ibm_plex_mono_regular"))
    }

    private fun check(t: ThemeId, what: String, fg: Color, bg: Color, min: Double = 4.5) {
        val c = contrast(fg, bg)
        assertTrue("$t: $what ${hex(fg)} on ${hex(bg)} = $c", c >= min)
    }

    private fun repoFile(path: String): File {
        var d: File? = File("").absoluteFile
        while (d != null) {
            val f = File(d, path)
            if (f.isFile) return f
            d = d.parentFile
        }
        error("no $path")
    }
}
