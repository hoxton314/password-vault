package org.example.pvault.ui

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Outline
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathOperation
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.addOutline
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.example.pvault.ffi.ThemeId
import kotlin.math.roundToInt

/**
 * What a theme changes besides colour (`docs/KREATURA-THEME-HANDOFF.md`, "The Kreatura look").
 * Graphite and Signal keep Space Grotesk + Fira Code, their radii and no cut; Kreatura takes IBM
 * Plex Mono for all text, Amatic SC 700 for bold titles of 20 sp or more, square corners for radii
 * of 8 dp or less, and the cut-paper clip on solid cream fills. Every function takes the theme so
 * the JVM tests can resolve each one; the defaults read [AppTheme] (Compose state), so composables
 * that call them re-theme live.
 */
object Look {
    fun isKreatura(t: ThemeId = AppTheme.id) = t == ThemeId.KREATURA

    /** UI text (Space Grotesk in graphite / Signal). */
    fun sans(t: ThemeId = AppTheme.id): FontFamily = if (isKreatura(t)) IbmPlexMono else SpaceGrotesk

    /** Exact text (Fira Code in graphite / Signal). */
    fun mono(t: ThemeId = AppTheme.id): FontFamily = if (isKreatura(t)) IbmPlexMono else FiraCode

    /** Title size: `round(1.55 × size)`, except the boards' 30 → 46. */
    fun titleSize(size: Int): Int = if (size == 30) 46 else (size * 1.55).roundToInt()

    /**
     * A bold (700) heading of [size] sp with [lineHeight]. Graphite / Signal: the UI family, bold,
     * at that size and line height (as before). Kreatura, from 20 sp: Amatic SC 700 at
     * [titleSize], line height 0.95, letter spacing +0.02 em; under 20 sp: Plex Mono Bold.
     */
    fun titleStyle(size: Int, lineHeight: TextUnit = (size * 1.25).sp, t: ThemeId = AppTheme.id): TextStyle =
        if (isKreatura(t) && size >= 20) {
            val k = titleSize(size)
            TextStyle(fontFamily = AmaticSc, fontWeight = FontWeight.Bold, fontSize = k.sp, lineHeight = (k * 0.95).sp, letterSpacing = 0.02.em)
        } else {
            TextStyle(fontFamily = sans(t), fontWeight = FontWeight.Bold, fontSize = size.sp, lineHeight = lineHeight)
        }

    /** A corner radius: 8 dp or less is square in Kreatura; 10 dp and up stay. */
    fun corner(r: Dp, t: ThemeId = AppTheme.id): Dp = if (isKreatura(t) && r <= 8.dp) 0.dp else r

    /** `RoundedCornerShape(r)` with [corner] applied (a square corner is [RectangleShape]). */
    fun rounded(r: Dp, t: ThemeId = AppTheme.id): Shape = corner(r, t).let { if (it == 0.dp) RectangleShape else RoundedCornerShape(it) }

    /** The shape of a solid cream fill: [base] clipped to [CutPaper] in Kreatura, [base] otherwise. */
    fun cut(base: Shape, t: ThemeId = AppTheme.id): Shape = if (isKreatura(t)) CutPaper(base) else base
}

/**
 * Kreatura's "cut paper": [base] intersected with the polygon `(0.8 % 6 %, 99 % 0 %, 100 % 94 %,
 * 0 % 100 %)` of the box (the boards' `clip-path`). Used as a container shape (or with `clip`), so
 * only the drawing changes: layout bounds, touch targets and hit areas stay the box.
 */
class CutPaper(private val base: Shape = RectangleShape) : Shape {
    override fun createOutline(size: Size, layoutDirection: LayoutDirection, density: Density): Outline {
        val poly = Path().apply {
            val p = corners(size)
            moveTo(p[0].x, p[0].y)
            for (i in 1 until p.size) lineTo(p[i].x, p[i].y)
            close()
        }
        if (base == RectangleShape) return Outline.Generic(poly)
        val rounded = Path().apply { addOutline(base.createOutline(size, layoutDirection, density)) }
        return Outline.Generic(Path.combine(PathOperation.Intersect, poly, rounded))
    }

    override fun equals(other: Any?) = other is CutPaper && other.base == base
    override fun hashCode() = base.hashCode() * 31 + 7

    companion object {
        /** The polygon as fractions of the box (x, y), clockwise from the top left. */
        val POINTS: List<Pair<Float, Float>> = listOf(0.008f to 0.06f, 0.99f to 0f, 1f to 0.94f, 0f to 1f)

        /** The polygon's corners in a box of [size]. */
        fun corners(size: Size): List<Offset> = POINTS.map { (x, y) -> Offset(x * size.width, y * size.height) }
    }
}
