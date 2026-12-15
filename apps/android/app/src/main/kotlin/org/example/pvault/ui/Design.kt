package org.example.pvault.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextFieldColors
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// --- icons ------------------------------------------------------------------------------------------

/**
 * Stroke icons of system C v2 (20-unit grid, round caps/joins), the same paths as
 * `crates/pvault-ui/src/icons.rs` (only the ones this app draws).
 */
enum class PvIcon(val path: String) {
    Back("M16 10H4M9 5l-5 5 5 5"),
    Close("M4.5 4.5l11 11M15.5 4.5l-11 11"),
    Copy("M7 7h10.25v10.25H7ZM13 7V2.75H2.75V13H7"),
    Reveal("M1.75 10S4.75 4.5 10 4.5 18.25 10 18.25 10 15.25 15.5 10 15.5 1.75 10 1.75 10ZM10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z"),
    Hide("M1.75 10S4.75 4.5 10 4.5 18.25 10 18.25 10 15.25 15.5 10 15.5 1.75 10 1.75 10ZM10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM3 3l14 14"),
    Edit("M12.75 3.75l3.5 3.5L7.5 16H4v-3.5ZM10.75 5.75l3.5 3.5"),
    Add("M10 3.5v13M3.5 10h13"),
    Search("M8.75 14.5a5.75 5.75 0 1 0 0-11.5 5.75 5.75 0 0 0 0 11.5ZM13 13l4.25 4.25"),
    Lock("M4.25 9h11.5v8.25H4.25ZM6.75 9V6.25a3.25 3.25 0 0 1 6.5 0V9"),
    Open("M11.5 2.75h5.75V8.5M17.25 2.75 9.5 10.5M14.75 11.5v5.75H2.75V5.25H8.5"),
    Generate("M3.25 3.25h13.5v13.5H3.25ZM6.25 7a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM12.25 13a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0Z"),
    Settings("M3 5.5h8M14.5 5.5H17M3 14.5h2.5M9 14.5h8M12.75 3.5v4M7.25 12.5v4"),
    Menu("M3.25 5.5h13.5M3.25 10h13.5M3.25 14.5h13.5"),
    More("M4.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM9.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM14.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0Z"),
    Sync("M16.5 7.5A7 7 0 0 0 3.6 6.5M3.5 12.5a7 7 0 0 0 12.9 1M3.25 3v3.75H7M16.75 17v-3.75H13"),
    History("M3 10a7 7 0 1 0 2.05-4.95M3 3v3.5h3.5M10 6.5V10l2.5 1.5"),
    Delete("M3.5 5.5h13M8 5.5V3.25h4V5.5M5.25 5.5l.75 11.25h8l.75-11.25M8.5 8.75v5M11.5 8.75v5"),
    Passkey("M7.5 8.75a2.75 2.75 0 1 0 0-5.5 2.75 2.75 0 0 0 0 5.5ZM2.75 16.5c.6-2.8 2.4-4.5 4.75-4.5 1 0 1.9.3 2.6.8M14.5 12.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM14.5 12.5v4.75M14.5 15h1.75"),
    ChevronRight("M8 5.5 12.5 10 8 14.5"),
    ;

    /** Built once per icon (vectors are immutable). */
    val vector: ImageVector by lazy {
        ImageVector.Builder(name, 20.dp, 20.dp, 20f, 20f).addPath(
            pathData = PathParser().parsePathString(path).toNodes(),
            fill = null,
            stroke = SolidColor(Color.Black),
            strokeLineWidth = 1.6f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        ).build()
    }
}

/** The key mark (design/mark/key-master.svg; 64-unit grid, even-odd). */
const val KEY_MARK_PATH =
    "M12.43 5.0A11.47 11.47 0 0 1 28.65 5.0L35.12 11.47A2.79 2.79 0 0 1 35.12 15.41L32.76 17.78A1.67 1.67 0 0 0 32.76 20.14L58.64 46.03A1.34 1.34 0 0 1 59.0 47.28L56.99 55.99A1.34 1.34 0 0 1 55.99 56.99L47.28 59.0A1.34 1.34 0 0 1 46.03 58.64L43.71 56.32A0.89 0.89 0 0 1 43.46 55.58L44.43 48.1A0.89 0.89 0 0 0 43.43 47.1L35.95 48.07A0.89 0.89 0 0 1 35.21 47.82L34.22 46.83A0.89 0.89 0 0 1 33.96 46.16L34.29 39.26A0.89 0.89 0 0 0 33.35 38.32L26.45 38.65A0.89 0.89 0 0 1 25.78 38.39L20.14 32.76A1.67 1.67 0 0 0 17.78 32.76L15.41 35.12A2.79 2.79 0 0 1 11.47 35.12L5.0 28.65A11.47 11.47 0 0 1 5.0 12.43ZM21.33 21.33A6.13 6.13 0 1 0 12.65 12.65A6.13 6.13 0 1 0 21.33 21.33Z"

private val keyMarkVector: ImageVector by lazy {
    ImageVector.Builder("key", 64.dp, 64.dp, 64f, 64f).addPath(
        pathData = PathParser().parsePathString(KEY_MARK_PATH).toNodes(),
        pathFillType = PathFillType.EvenOdd,
        fill = SolidColor(Color.Black),
    ).build()
}

@Composable
fun PvIconView(icon: PvIcon, contentDescription: String?, modifier: Modifier = Modifier, size: Dp = 20.dp, tint: Color = Tokens.text) =
    Icon(icon.vector, contentDescription, modifier.size(size), tint = tint)

/** The key mark, optionally with the accent disc behind its ring hole (the app-icon signature). */
@Composable
fun KeyMark(size: Dp, modifier: Modifier = Modifier, tint: Color = Tokens.text, disc: Boolean = false) {
    Box(modifier.size(size)) {
        if (disc) {
            // Disc centre 16.99/64, radius 6.5/64 (L-Icons).
            val unit = size / 64
            Box(
                Modifier.padding(start = unit * (16.99f - 6.5f), top = unit * (16.99f - 6.5f))
                    .size(unit * 13f).clip(CircleShape).background(Tokens.accent),
            )
        }
        Icon(keyMarkVector, null, Modifier.size(size), tint = tint)
    }
}

/** Filled glyphs (16-unit grid): safe = circle + check, attention = triangle + !, danger = square + ×. */
enum class Glyph { Safe, Attention, Danger }

/** [fill]: the glyph's colour when it isn't its meaning colour (on a selection fill, [ThemePalette.onSelectionOr]). */
@Composable
fun GlyphView(glyph: Glyph, size: Dp = 16.dp, cutout: Color = Tokens.bg, contentDescription: String? = null, fill: Color? = null) {
    val meaning = Roles.meaning(glyph)
    val (path, fg) = when (glyph) {
        Glyph.Safe -> Pair("M8 1a7 7 0 1 0 0 14A7 7 0 1 0 8 1Z", "M4.8 8.2 7 10.4 11.2 6")
        Glyph.Attention -> Pair("M8 1.5 15.5 14.5H.5Z", "M8 6.25v3.75M8 12.1v.4")
        Glyph.Danger -> Pair("M3 1h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V3a2 2 0 0 1 2-2Z", "M5.5 5.5 10.5 10.5M10.5 5.5 5.5 10.5")
    }
    val bg = fill ?: meaning
    val v = remember(glyph, cutout, bg) {
        ImageVector.Builder(glyph.name, 16.dp, 16.dp, 16f, 16f)
            .addPath(PathParser().parsePathString(path).toNodes(), fill = SolidColor(bg))
            .addPath(
                PathParser().parsePathString(fg).toNodes(), fill = null, stroke = SolidColor(cutout),
                strokeLineWidth = 1.7f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round,
            ).build()
    }
    Icon(v, contentDescription, Modifier.size(size), tint = Color.Unspecified)
}

// --- buttons ---------------------------------------------------------------------------------------

private val Pill = RoundedCornerShape(24.dp)

/**
 * The colours the shared controls draw with, resolved from the current theme. Plain functions (not
 * composables) so the JVM tests resolve every screen's anatomy under both palettes.
 */
object Roles {
    /** Text / content colour on a filled control, with its fill. */
    data class Fill(val container: Color, val content: Color)

    fun primary() = Fill(Tokens.accent, Tokens.onAccent)
    fun primaryDisabled() = Fill(Tokens.raised, Tokens.textDisabled)

    /** Outlined button: border and content colour (on the screen's own background). */
    fun secondaryBorder(danger: Boolean) = if (danger) BoardTokens.dangerBorder else Tokens.borderStrong
    fun secondaryContent(danger: Boolean) = if (danger) Tokens.danger else Tokens.text

    fun textAction(danger: Boolean, plain: Boolean) = when {
        danger -> Tokens.danger
        plain -> Tokens.text
        else -> BoardTokens.link
    }

    /** A banner's fill and border ([Banner]); its text is `text`, its glyph the meaning colour. */
    fun banner(glyph: Glyph): Pair<Color, Color> = when (glyph) {
        Glyph.Safe -> Tokens.safeBg to BoardTokens.safeBorder
        Glyph.Attention -> Tokens.attentionBg to Tokens.attention.copy(alpha = 0.35f)
        Glyph.Danger -> Tokens.dangerBg to BoardTokens.dangerBorder
    }

    fun meaning(glyph: Glyph): Color = when (glyph) {
        Glyph.Safe -> Tokens.safe
        Glyph.Attention -> Tokens.attention
        Glyph.Danger -> Tokens.danger
    }
}

/** Filled accent pill, 48 dp (M-Android primary button); cut paper in Kreatura, in every state. */
@Composable
fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    trailing: PvIcon? = null,
) {
    Button(
        onClick = onClick, enabled = enabled, shape = Look.cut(Pill),
        colors = ButtonDefaults.buttonColors(
            containerColor = Roles.primary().container, contentColor = Roles.primary().content,
            disabledContainerColor = Roles.primaryDisabled().container, disabledContentColor = Roles.primaryDisabled().content,
        ),
        modifier = modifier.heightIn(min = 48.dp),
    ) {
        Text(text, fontWeight = FontWeight.Bold, fontSize = 16.sp)
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            Icon(trailing.vector, null, Modifier.size(16.dp))
        }
    }
}

/** Outlined pill (border-strong), or the danger variant ("It didn't. Stop.", "Revoke"). */
@Composable
fun SecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    danger: Boolean = false,
    compact: Boolean = false,
) {
    OutlinedButton(
        onClick = onClick, enabled = enabled, shape = Pill,
        border = BorderStroke(1.dp, Roles.secondaryBorder(danger)),
        colors = ButtonDefaults.outlinedButtonColors(
            contentColor = Roles.secondaryContent(danger), disabledContentColor = Tokens.textDisabled,
        ),
        contentPadding = if (compact) PaddingValues(horizontal = 14.dp) else ButtonDefaults.ContentPadding,
        modifier = modifier.heightIn(min = if (compact) 40.dp else 48.dp),
    ) { Text(text, fontWeight = FontWeight.Medium, fontSize = if (compact) 14.sp else 16.sp) }
}

/** Text-only pill in the link colour ("Later", "Use master password"), or [plain] text colour. */
@Composable
fun TextAction(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    plain: Boolean = false,
    danger: Boolean = false,
) {
    TextButton(
        onClick = onClick, enabled = enabled, shape = Pill,
        colors = ButtonDefaults.textButtonColors(
            contentColor = Roles.textAction(danger, plain),
        ),
        modifier = modifier.heightIn(min = 48.dp),
    ) { Text(text, fontWeight = FontWeight.Medium, fontSize = 16.sp) }
}

/** 48 dp round icon button (copy, show, edit, back). */
@Composable
fun IconAction(icon: PvIcon, label: String, onClick: () -> Unit, tint: Color = Tokens.text, enabled: Boolean = true) {
    IconButton(
        onClick = onClick, enabled = enabled, modifier = Modifier.size(48.dp),
        colors = IconButtonDefaults.iconButtonColors(contentColor = tint, disabledContentColor = Tokens.textDisabled),
    ) { Icon(icon.vector, label, Modifier.size(20.dp)) }
}

/** The button stack at the bottom of a full-screen step (M-Android: gap 8). */
@Composable
fun ColumnScope.BottomActions(content: @Composable ColumnScope.() -> Unit) {
    Spacer(Modifier.weight(1f).heightIn(min = 16.dp))
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
}

// --- surfaces --------------------------------------------------------------------------------------

/** Rounded surface group (16 dp, `surface`), rows separated by `border` hairlines. */
@Composable
fun Group(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Tokens.surface), content = content)
}

/** A row inside a [Group]: min 56 dp, 16 dp sides, a divider under it unless [last]. */
@Composable
fun GroupRow(
    modifier: Modifier = Modifier,
    last: Boolean = false,
    minHeight: Dp = 56.dp,
    endPadding: Dp = 16.dp,
    content: @Composable RowScope.() -> Unit,
) {
    Column {
        Row(
            modifier.fillMaxWidth().heightIn(min = minHeight).padding(start = 16.dp, end = endPadding),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            content = content,
        )
        if (!last) HorizontalDivider(color = Tokens.border, thickness = 1.dp)
    }
}

/** The sunken code box (fingerprints, generated values, signer facts). */
@Composable
fun SunkenBox(modifier: Modifier = Modifier, padding: Dp = 20.dp, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Tokens.sunken)
            .border(1.dp, Tokens.border, RoundedCornerShape(16.dp)).padding(padding),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        content = content,
    )
}

/** Numbered steps (M-Android "Set autofill service", "Tailscale not connected"). */
@Composable
fun NumberedSteps(steps: List<String>) {
    Group {
        steps.forEachIndexed { i, s ->
            GroupRow(last = i == steps.lastIndex) {
                Text("${i + 1}", fontFamily = Mono, color = Tokens.textMuted, fontSize = 15.sp)
                Text(s, fontSize = 15.sp, modifier = Modifier.padding(vertical = 16.dp))
            }
        }
    }
}

/** Safe / attention / danger banner (M-Android "Server: key check passed"). */
@Composable
fun Banner(glyph: Glyph, text: String) {
    val (bg, border) = Roles.banner(glyph)
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(bg)
            .border(1.dp, border, RoundedCornerShape(16.dp)).padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        GlyphView(glyph, cutout = bg)
        Text(text, fontSize = 15.sp)
    }
}

/** Section label above a [Group] (13 sp bold, link colour). */
@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) =
    Text(
        text, fontSize = 13.sp, fontWeight = FontWeight.Bold, color = BoardTokens.link,
        modifier = modifier.padding(horizontal = 4.dp).semantics { heading() },
    )

/** Big screen heading (26–28 sp bold; Amatic SC in Kreatura, [Look.titleStyle]). */
@Composable
fun Headline(text: String, size: Int = 28) =
    Text(text, style = LocalTextStyle.current.merge(Look.titleStyle(size)), modifier = Modifier.semantics { heading() })

/** Body text in muted colour, 16 sp / 1.5 (the boards' explanatory paragraphs). */
@Composable
fun Lead(text: String, color: Color = Tokens.textMuted, size: Int = 16) =
    Text(text, fontSize = size.sp, lineHeight = (size * 1.5).sp, color = color)

/** Progress dashes + "2 / 3 · security key" (M-Android enrolment). */
@Composable
fun Stepper(step: Int, of: Int, label: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
        modifier = Modifier.semantics(mergeDescendants = true) {}) {
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            for (i in 1..of) {
                val c = when {
                    i < step -> Tokens.text
                    i == step -> Tokens.accent
                    else -> Tokens.border
                }
                // Square in Kreatura; the current (cream) dash is cut paper there.
                val shape = Look.rounded(2.dp).let { if (i == step) Look.cut(it) else it }
                Box(Modifier.size(28.dp, 4.dp).clip(shape).background(c))
            }
        }
        Text("$step / $of · $label", fontFamily = Mono, fontSize = 12.sp, color = Tokens.textMuted)
    }
}

/** A device or key fingerprint, big and mono; digits that read like letters (0) in secret-digit. */
@Composable
fun FingerprintText(fp: String, size: Int = 28) =
    Text(
        zeroMarked(fp), fontFamily = Mono, fontSize = size.sp, fontWeight = FontWeight.Medium,
        letterSpacing = (size * 0.04).sp, lineHeight = (size * 1.3).sp,
    )

/** The vault list's letter tile: a stable hue per title (decoration only, not data). */
@Composable
fun LetterTile(title: String, size: Dp = 40.dp) {
    val (bg, fg) = BoardTokens.tileHues[ListSections.hueIndex(title, BoardTokens.tileHues.size)]
    Box(Modifier.size(size).clip(CircleShape).background(bg), contentAlignment = Alignment.Center) {
        Text(
            ListSections.letterOf(title), color = fg, fontWeight = FontWeight.Bold,
            fontSize = (size.value * 0.43f).sp, textAlign = TextAlign.Center,
        )
    }
}

/** Material colours for text fields: border-strong outline, accent when focused. */
@Composable
fun pvFieldColors(): TextFieldColors = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = Tokens.accent,
    unfocusedBorderColor = Tokens.borderStrong,
    focusedLabelColor = BoardTokens.link,
    unfocusedLabelColor = Tokens.textMuted,
    cursorColor = Tokens.accent,
    focusedTextColor = Tokens.text,
    unfocusedTextColor = Tokens.text,
)

@Composable
fun pvSwitchColors() = SwitchDefaults.colors(
    checkedThumbColor = Tokens.onAccent,
    checkedTrackColor = Tokens.accent,
    checkedBorderColor = Tokens.accent,
    uncheckedThumbColor = Tokens.textMuted,
    uncheckedTrackColor = Color.Transparent,
    uncheckedBorderColor = Tokens.borderStrong,
)

/** Used by previews / tests: whether a colour has at least [min] contrast on [bg] (WCAG). */
fun contrast(fg: Color, bg: Color): Double {
    fun l(c: Color): Double {
        fun ch(v: Float): Double = if (v <= 0.03928f) v / 12.92 else Math.pow((v + 0.055) / 1.055, 2.4)
        return 0.2126 * ch(c.red) + 0.7152 * ch(c.green) + 0.0722 * ch(c.blue)
    }
    val a = l(fg) + 0.05
    val b = l(bg) + 0.05
    return if (a > b) a / b else b / a
}
