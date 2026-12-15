package org.example.pvault.ui

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.example.pvault.R
import org.example.pvault.ffi.ThemeId

/**
 * One account theme's colour tokens (`design/themes.json`, data-model §2.9): graphite (system C v2,
 * the default), Signal (blue ground, orange action) or Kreatura (plum ground, cream action). Token
 * swap only: layout, wording and icons are the same in all. [ThemePaletteTest] checks each against
 * the JSON, token by token.
 */
data class ThemePalette(
    val id: ThemeId,
    val bg: Color,
    val surface: Color,
    val raised: Color,
    val sunken: Color,
    val selection: Color,
    val selectionBusy: Color,
    val border: Color,
    val borderStrong: Color,
    val text: Color,
    val textMuted: Color,
    val textSubtle: Color,
    val textDisabled: Color,
    val onSelection: Color,
    val onSelectionMuted: Color,
    val selectionIcon: Color,
    val onHighlight: Color,
    val accent: Color,
    val accentHover: Color,
    val accentPressed: Color,
    val linkHover: Color,
    val onAccent: Color,
    val highlight: Color,
    val attention: Color,
    val attentionBg: Color,
    val attentionBorder: Color,
    val safe: Color,
    val safeBg: Color,
    val safeBorder: Color,
    val danger: Color,
    val dangerBg: Color,
    val dangerBorder: Color,
    val onDanger: Color,
    val secretDigit: Color,
    val secretSymbol: Color,
    val scrim: Color,
    val secondaryHover: Color,
    val secondaryHoverBorder: Color,
    val kbdHover: Color,
    val pressed: Color,
    val disabledFill: Color,
    val dangerHover: Color,
    val dangerPressed: Color,
    val kbdOnAccent: Color,
    val kbdOnDanger: Color,
    val touchPanel: Color,
    val workingDialog: Color,
    val stage: Color,
) {
    /** Every token by its `design/themes.json` name (snake_case), for the tests. */
    fun tokens(): Map<String, Color> = mapOf(
        "bg" to bg, "surface" to surface, "raised" to raised, "sunken" to sunken, "selection" to selection,
        "selection_busy" to selectionBusy, "border" to border, "border_strong" to borderStrong, "text" to text,
        "text_muted" to textMuted, "text_subtle" to textSubtle, "text_disabled" to textDisabled,
        "on_selection" to onSelection, "on_selection_muted" to onSelectionMuted, "selection_icon" to selectionIcon,
        "on_highlight" to onHighlight, "accent" to accent, "accent_hover" to accentHover,
        "accent_pressed" to accentPressed, "link_hover" to linkHover, "on_accent" to onAccent,
        "highlight" to highlight, "attention" to attention, "attention_bg" to attentionBg,
        "attention_border" to attentionBorder, "safe" to safe, "safe_bg" to safeBg, "safe_border" to safeBorder,
        "danger" to danger, "danger_bg" to dangerBg, "danger_border" to dangerBorder, "on_danger" to onDanger,
        "secret_digit" to secretDigit, "secret_symbol" to secretSymbol, "scrim" to scrim,
        "secondary_hover" to secondaryHover, "secondary_hover_border" to secondaryHoverBorder,
        "kbd_hover" to kbdHover, "pressed" to pressed, "disabled_fill" to disabledFill,
        "danger_hover" to dangerHover, "danger_pressed" to dangerPressed, "kbd_on_accent" to kbdOnAccent,
        "kbd_on_danger" to kbdOnDanger, "touch_panel" to touchPanel, "working_dialog" to workingDialog,
        "stage" to stage,
    )

    /**
     * The accent **as text**: graphite's and Kreatura's accent (Kreatura's cream is 8.9:1,
     * `K-C-Tokens`); Signal's accent is a non-text colour
     * (`T-C-Tokens`: 3.5:1), so its text form is `accent_hover` (as the desktop does).
     */
    val accentText: Color get() = if (id == ThemeId.SIGNAL) accentHover else accent

    /**
     * [fg] (an icon, a meaning colour) drawn on the selection fill [on]: itself when it clears
     * 4.5:1 there, else [onSelection]. Graphite's and Kreatura's colours all clear it on their dark
     * selections, so only Signal's orange and cream fills change anything.
     */
    fun onSelectionOr(fg: Color, on: Color = selection): Color = if (contrast(fg, on) >= 4.5) fg else onSelection

    companion object {
        val Graphite = ThemePalette(
            id = ThemeId.GRAPHITE,
            bg = Color(0xFF0F1115), surface = Color(0xFF151820), raised = Color(0xFF1C2029),
            sunken = Color(0xFF0A0C0F), selection = Color(0xFF262145), selectionBusy = Color(0xFF262145),
            border = Color(0xFF2A2F38), borderStrong = Color(0xFF434A57), text = Color(0xFFECEEF2),
            textMuted = Color(0xFFA7AEBA), textSubtle = Color(0xFF8A93A1), textDisabled = Color(0xFF6B7380),
            onSelection = Color(0xFFFFFFFF), onSelectionMuted = Color(0xFFA7AEBA),
            selectionIcon = Color(0xFFC4B5FF), onHighlight = Color(0xFFFFFFFF),
            accent = Color(0xFF9D8BFF), accentHover = Color(0xFFB3A5FF), accentPressed = Color(0xFF8775F0),
            linkHover = Color(0xFFD0C7FF), onAccent = Color(0xFF0F0B24), highlight = Color(0xFF4A3F99),
            attention = Color(0xFFFFB547), attentionBg = Color(0xFF2E2412), attentionBorder = Color(0xFF6B5220),
            safe = Color(0xFF4FD1C5), safeBg = Color(0xFF0F2A28), safeBorder = Color(0xFF1E4A45),
            danger = Color(0xFFFF6B7A), dangerBg = Color(0xFF331820), dangerBorder = Color(0xFF7A2F3A),
            onDanger = Color(0xFF2A0A10), secretDigit = Color(0xFF7FD3FF), secretSymbol = Color(0xFFFF9ED2),
            scrim = Color(0x9E000000), secondaryHover = Color(0xFF252A34), secondaryHoverBorder = Color(0xFF535B69),
            kbdHover = Color(0xFF2F3540), pressed = Color(0xFF13161B), disabledFill = Color(0xFF23262E),
            dangerHover = Color(0xFFFF8794), dangerPressed = Color(0xFFE85A69), kbdOnAccent = Color(0x290F0B24),
            kbdOnDanger = Color(0x292A0A10), touchPanel = Color(0xFF1D1A33), workingDialog = Color(0xFF171A20),
            stage = Color(0xFF08090B),
        )

        val Signal = ThemePalette(
            id = ThemeId.SIGNAL,
            bg = Color(0xFF1F2A8A), surface = Color(0xFF25319C), raised = Color(0xFF2833A3),
            sunken = Color(0xFF131B63), selection = Color(0xFFFF6A00), selectionBusy = Color(0xFFFFE3CC),
            border = Color(0xFF3B49C2), borderStrong = Color(0xFF7B88EC), text = Color(0xFFF4F5FF),
            textMuted = Color(0xFFC5CAF2), textSubtle = Color(0xFFB3B9EF), textDisabled = Color(0xFF7C86CC),
            onSelection = Color(0xFF1A0B00), onSelectionMuted = Color(0xFF3F1A00),
            selectionIcon = Color(0xFF1A0B00), onHighlight = Color(0xFFFFFFFF),
            accent = Color(0xFFFF6A00), accentHover = Color(0xFFFFA54F), accentPressed = Color(0xFFE65F00),
            linkHover = Color(0xFFFFC48C), onAccent = Color(0xFF1A0B00), highlight = Color(0xFF5B3DFF),
            attention = Color(0xFFFFD84A), attentionBg = Color(0xFF434680), attentionBorder = Color(0xFF9A8A67),
            safe = Color(0xFF3DEBB8), safeBg = Color(0xFF244991), safeBorder = Color(0xFF2B779C),
            danger = Color(0xFFFF9EC1), dangerBg = Color(0xFF473F94), dangerBorder = Color(0xFF845EA3),
            onDanger = Color(0xFF2A0016), secretDigit = Color(0xFF8CEBFF), secretSymbol = Color(0xFFFFB8E2),
            scrim = Color(0x9E000000), secondaryHover = Color(0xFF3846BE), secondaryHoverBorder = Color(0xFF8592F0),
            kbdHover = Color(0xFF3E4CC4), pressed = Color(0xFF1B257F), disabledFill = Color(0xFF2A3598),
            dangerHover = Color(0xFFFFB5D0), dangerPressed = Color(0xFFF087AE), kbdOnAccent = Color(0x2E1A0B00),
            kbdOnDanger = Color(0x292A0016), touchPanel = Color(0xFF2B22B8), workingDialog = Color(0xFF2834A2),
            stage = Color(0xFFF06400),
        )

        /** Kreatura (`K-C-Tokens`, owner request 2026-11-25): plum ground, cream action. */
        val Kreatura = ThemePalette(
            id = ThemeId.KREATURA,
            bg = Color(0xFF251E2D), surface = Color(0xFF2B2333), raised = Color(0xFF332A3C),
            sunken = Color(0xFF1D1724), selection = Color(0xFF40354A), selectionBusy = Color(0xFF40354A),
            border = Color(0xFF3A3043), borderStrong = Color(0xFF86788E), text = Color(0xFFF4E6C2),
            textMuted = Color(0xFFC9B88E), textSubtle = Color(0xFFA79878), textDisabled = Color(0xFF7C6E84),
            onSelection = Color(0xFFFFFFFF), onSelectionMuted = Color(0xFFC9B88E), selectionIcon = Color(0xFFE2CFA0),
            onHighlight = Color(0xFFF4E6C2), accent = Color(0xFFE2CFA0), accentHover = Color(0xFFF4E6C2),
            accentPressed = Color(0xFFC9B88E), linkHover = Color(0xFFFBF1D6), onAccent = Color(0xFF251E2D),
            highlight = Color(0xFF6E5A35), attention = Color(0xFFE6B970), attentionBg = Color(0xFF443738),
            attentionBorder = Color(0xFF866C4E), safe = Color(0xFF9FD0AE), safeBg = Color(0xFF393A42),
            safeBorder = Color(0xFF566561), danger = Color(0xFFF0A08C), dangerBg = Color(0xFF4A353E),
            dangerBorder = Color(0xFF805858), onDanger = Color(0xFF251E2D), secretDigit = Color(0xFFB9B4E8),
            secretSymbol = Color(0xFFE6B970), scrim = Color(0xD1110D15), secondaryHover = Color(0xFF3A3043),
            secondaryHoverBorder = Color(0xFF6A5C73), kbdHover = Color(0xFF433850), pressed = Color(0xFF211A28),
            disabledFill = Color(0xFF2F2738), dangerHover = Color(0xFFF6B8A8), dangerPressed = Color(0xFFE08A74),
            kbdOnAccent = Color(0x2E251E2D), kbdOnDanger = Color(0x292A0A10), touchPanel = Color(0xFF2F2738),
            workingDialog = Color(0xFF2D2535), stage = Color(0xFF17121D),
        )

        fun of(t: ThemeId): ThemePalette = when (t) {
            ThemeId.GRAPHITE -> Graphite
            ThemeId.SIGNAL -> Signal
            ThemeId.KREATURA -> Kreatura
        }
    }
}

/**
 * The one theme switch of the process (app, autofill activity, passkey activity). Compose state, so
 * every screen that reads a [Tokens] value recomposes when it changes. Set from the account
 * (`VaultClient.theme()` after unlock and after calls that sync) or, before an unlock, from the
 * non-secret cache through `themeFromCache` (see [ThemeCache]).
 */
object AppTheme {
    private val current = mutableStateOf(ThemeId.GRAPHITE)

    val id: ThemeId get() = current.value
    val palette: ThemePalette get() = ThemePalette.of(current.value)

    fun apply(t: ThemeId) {
        if (current.value != t) current.value = t
    }

    /** Runs [block] with [t] applied, then puts the previous theme back (tests). */
    fun <T> with(t: ThemeId, block: () -> T): T {
        val before = current.value
        current.value = t
        try {
            return block()
        } finally {
            current.value = before
        }
    }
}

/**
 * Design system C v2 tokens by name (`design/tokens.css`, design v3 board C-Tokens), read from the
 * current theme ([AppTheme]). Dark only (D25). [PvaultTheme] maps them onto a Material 3 colour
 * scheme; screens use these names directly for what Material has no slot for (sunken, selection,
 * attention, safe, secret colours, …).
 */
object Tokens {
    private val p get() = AppTheme.palette
    val bg get() = p.bg
    val surface get() = p.surface
    val raised get() = p.raised
    val sunken get() = p.sunken
    val selection get() = p.selection

    /** The selection fill on a busy screen (Signal: cream; graphite and Kreatura: [selection]). */
    val selectionBusy get() = p.selectionBusy
    val border get() = p.border
    val borderStrong get() = p.borderStrong
    val text get() = p.text
    val textMuted get() = p.textMuted
    val textSubtle get() = p.textSubtle
    val textDisabled get() = p.textDisabled

    /** Text on a selection fill (graphite and Kreatura white, Signal dark). */
    val onSelection get() = p.onSelection

    /** Sub-lines on a selection fill. */
    val onSelectionMuted get() = p.onSelectionMuted

    /** Icons on a selection fill. */
    val selectionIcon get() = p.selectionIcon
    val accent get() = p.accent
    val accentHover get() = p.accentHover
    val accentPressed get() = p.accentPressed
    val onAccent get() = p.onAccent
    val highlight get() = p.highlight
    val onHighlight get() = p.onHighlight
    val attention get() = p.attention
    val attentionBg get() = p.attentionBg
    val safe get() = p.safe
    val safeBg get() = p.safeBg
    val danger get() = p.danger
    val dangerBg get() = p.dangerBg
    val onDanger get() = p.onDanger
    val secretDigit get() = p.secretDigit
    val secretSymbol get() = p.secretSymbol
    val scrim get() = p.scrim // rgb(0 0 0 / 62 %)
}

/**
 * Values the M-Android board uses that `tokens.css` has no name for (`design/themes.json` names
 * them; they follow the theme too, except the launcher icon and the letter tiles).
 */
object BoardTokens {
    /** Links and text actions on dark (`a { color: … }` on every board = accent-hover). */
    val link get() = Tokens.accentHover

    /** "Server: key check passed" banner border. */
    val safeBorder get() = AppTheme.palette.safeBorder

    /** Outlined danger buttons ("It didn't. Stop.", "Revoke"). */
    val dangerBorder get() = AppTheme.palette.dangerBorder

    /**
     * The launcher icon's tile (L-Icons, Android adaptive background): graphite's selection violet.
     * App icons don't change with the theme.
     */
    val iconTile = ThemePalette.Graphite.selection

    /** Letter tiles in the vault list (M-Android rows: tile background to letter colour). Same in both themes. */
    val tileHues: List<Pair<Color, Color>> = listOf(
        Color(0xFF1B2A3D) to Color(0xFF6CB8FF), // sky
        Color(0xFF27321A) to Color(0xFFB8E06A), // lime
        Color(0xFF3A2030) to Color(0xFFFF8FC7), // rose
        Color(0xFF173238) to Color(0xFF56D4E8), // cyan
        Color(0xFF33291F) to Color(0xFFE6C9A0), // sand
        Color(0xFF2C2347) to Color(0xFFC4B5FF), // lilac
    )
}

/** Space Grotesk (UI in graphite and Signal), bundled in `res/font` from `crates/pvault-ui/fonts` (OFL-1.1). */
val SpaceGrotesk = FontFamily(
    Font(R.font.space_grotesk_regular, FontWeight.Normal),
    Font(R.font.space_grotesk_medium, FontWeight.Medium),
    Font(R.font.space_grotesk_bold, FontWeight.Bold),
)

/** Fira Code (exact text in graphite and Signal). */
val FiraCode = FontFamily(
    Font(R.font.fira_code_regular, FontWeight.Normal),
    Font(R.font.fira_code_medium, FontWeight.Medium),
    Font(R.font.fira_code_semibold, FontWeight.SemiBold),
)

/** IBM Plex Mono: Kreatura's UI and exact text, same sizes and weights (OFL-1.1, unmodified). */
val IbmPlexMono = FontFamily(
    Font(R.font.ibm_plex_mono_regular, FontWeight.Normal),
    Font(R.font.ibm_plex_mono_medium, FontWeight.Medium),
    Font(R.font.ibm_plex_mono_semibold, FontWeight.SemiBold),
    Font(R.font.ibm_plex_mono_bold, FontWeight.Bold),
)

/** Amatic SC 700: Kreatura's titles (the title rule, [Look.titleStyle]; OFL-1.1, unmodified). */
val AmaticSc = FontFamily(Font(R.font.amatic_sc_bold, FontWeight.Bold))

/** UI text in the current theme: Space Grotesk, or IBM Plex Mono in Kreatura. Re-reads [AppTheme]. */
val Sans: FontFamily get() = Look.sans(AppTheme.id)

/** Anything exact (secrets, codes, hosts, fingerprints, usernames): Fira Code, or IBM Plex Mono in Kreatura. */
val Mono: FontFamily get() = Look.mono(AppTheme.id)

/**
 * Sizes from the M-Android board, in sp so they follow the system font scale. In Kreatura the UI
 * family is IBM Plex Mono and the bold styles of 20 sp or more follow the title rule ([Look.titleStyle]).
 */
internal fun pvaultTypography(t: ThemeId): Typography = Typography().let { m ->
    val family = Look.sans(t)
    fun TextStyle.sans(size: Int, weight: FontWeight, line: Double = 1.3): TextStyle {
        val base = copy(fontFamily = family, fontSize = size.sp, fontWeight = weight, lineHeight = (size * line).sp, letterSpacing = 0.sp)
        return if (weight == FontWeight.Bold) base.merge(Look.titleStyle(size, (size * line).sp, t)) else base
    }
    Typography(
        displayLarge = m.displayLarge.sans(36, FontWeight.Bold, 1.2),
        displayMedium = m.displayMedium.sans(32, FontWeight.Bold, 1.2),
        displaySmall = m.displaySmall.sans(28, FontWeight.Bold, 1.25),
        headlineLarge = m.headlineLarge.sans(28, FontWeight.Bold, 1.25),
        headlineMedium = m.headlineMedium.sans(26, FontWeight.Bold, 1.25),
        headlineSmall = m.headlineSmall.sans(22, FontWeight.Medium),
        titleLarge = m.titleLarge.sans(22, FontWeight.Medium),
        titleMedium = m.titleMedium.sans(20, FontWeight.Medium),
        titleSmall = m.titleSmall.sans(13, FontWeight.Bold),
        bodyLarge = m.bodyLarge.sans(16, FontWeight.Normal, 1.5),
        bodyMedium = m.bodyMedium.sans(15, FontWeight.Normal, 1.5),
        bodySmall = m.bodySmall.sans(13, FontWeight.Normal, 1.45),
        labelLarge = m.labelLarge.sans(16, FontWeight.Medium),
        labelMedium = m.labelMedium.sans(14, FontWeight.Medium),
        labelSmall = m.labelSmall.sans(12, FontWeight.Medium),
    )
}

/** The Material 3 scheme from a palette, for every slot Material components read. */
fun pvaultColors(p: ThemePalette) = with(p) { darkColorScheme(
    primary = accent,
    onPrimary = onAccent,
    primaryContainer = selection,
    onPrimaryContainer = onSelectionOr(text),
    inversePrimary = highlight,
    secondary = accentHover,
    onSecondary = onAccent,
    secondaryContainer = selection,
    onSecondaryContainer = onSelectionOr(text),
    tertiary = safe,
    onTertiary = bg,
    tertiaryContainer = safeBg,
    onTertiaryContainer = safe,
    background = bg,
    onBackground = text,
    surface = bg,
    onSurface = text,
    surfaceVariant = raised,
    onSurfaceVariant = textMuted,
    surfaceTint = accent,
    inverseSurface = text,
    inverseOnSurface = bg,
    error = danger,
    onError = onDanger,
    errorContainer = dangerBg,
    onErrorContainer = danger,
    outline = borderStrong,
    outlineVariant = border,
    scrim = scrim,
    surfaceBright = raised,
    surfaceDim = sunken,
    surfaceContainerLowest = sunken,
    surfaceContainerLow = surface,
    surfaceContainer = surface,
    surfaceContainerHigh = raised,
    surfaceContainerHighest = raised,
) }

/** Material's shape scale; the 4 and 8 dp steps are square in Kreatura ([Look.corner]). */
internal fun pvaultShapes(t: ThemeId) = Shapes(
    extraSmall = RoundedCornerShape(Look.corner(4.dp, t)),
    small = RoundedCornerShape(Look.corner(8.dp, t)),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

private val schemes = mapOf(
    ThemeId.GRAPHITE to pvaultColors(ThemePalette.Graphite),
    ThemeId.SIGNAL to pvaultColors(ThemePalette.Signal),
    ThemeId.KREATURA to pvaultColors(ThemePalette.Kreatura),
)

private val typographies = ThemeId.entries.associateWith(::pvaultTypography)
private val shapeScales = ThemeId.entries.associateWith(::pvaultShapes)

/**
 * The app's Material theme in the current account theme ([AppTheme]): colours, type and shapes;
 * re-themes when it changes.
 */
@Composable
fun PvaultTheme(content: @Composable () -> Unit) {
    // The window behind Compose follows a live theme change too (see [themeWindow]).
    val view = LocalView.current
    val id = AppTheme.id
    LaunchedEffect(id) { view.context.activity()?.window?.let(::themeWindow) }
    MaterialTheme(
        colorScheme = schemes.getValue(id), typography = typographies.getValue(id), shapes = shapeScales.getValue(id),
        content = content,
    )
}

/**
 * The window's own background (shown before Compose draws, and behind it) and the system bar colours
 * in the current theme; `res/values` keeps graphite's for the instant before `onCreate`. Called at
 * `onCreate` and again by [PvaultTheme] on every theme change. On Android 15+ (edge-to-edge, target
 * 36) the bar colours are ignored and the bars show Compose's own `bg` background, which follows the
 * theme anyway; on Android 14 they are what colours the status and navigation bar strips.
 */
@Suppress("DEPRECATION")
fun themeWindow(window: android.view.Window) {
    val bg = Tokens.bg.toArgb()
    window.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(bg))
    window.statusBarColor = bg
    window.navigationBarColor = bg
}

private tailrec fun android.content.Context.activity(): android.app.Activity? = when (this) {
    is android.app.Activity -> this
    is android.content.ContextWrapper -> baseContext.activity()
    else -> null
}
