package org.example.pvault.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.example.pvault.ffi.PvaultException
import org.example.pvault.platform.isDeviceAuthLapse
import org.example.pvault.session.ErrorText
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

/**
 * Runs a user action: one at a time, shows progress, turns errors into a dialog (no secret in it).
 * `tailscale_not_connected` (api.md §2 check (3)) gets its own full screen instead
 * ([TailscaleScreen], M-Android "Tailscale not connected"), whose "Try again now" reruns the action.
 */
class UiRunner(
    private val scope: CoroutineScope,
    private val prompts: Prompts,
    /** Re-opens the device key's window (crypto §8.1) when a call ran into its end; true = retry once. */
    private val reauth: (suspend () -> Boolean)? = null,
) {
    val busy = MutableStateFlow<String?>(null)

    /** The action that failed because Tailscale isn't connected (null = no such screen). */
    val offline = MutableStateFlow<Retry?>(null)

    /** [block] null = not kept for a rerun (it held the master password, review of the restyle). */
    class Retry(val label: String, val block: (suspend () -> Unit)?)

    /**
     * [retryable] false for actions whose closure holds a secret the user typed (master-password
     * unlock, enrolment): the Tailscale screen then doesn't keep the closure and offers no rerun.
     */
    fun run(label: String, retryable: Boolean = true, block: suspend () -> Unit) {
        if (busy.value != null) return
        scope.launch {
            busy.value = label
            try {
                try {
                    block()
                } catch (e: Throwable) {
                    if (e is CancellationException || !isDeviceAuthLapse(e) || reauth?.invoke() != true) throw e
                    block()
                }
                offline.value = null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (isTailscaleDown(e)) offline.value = Retry(label, if (retryable) block else null)
                else prompts.info("Couldn't finish", ErrorText.of(e))
            } finally {
                busy.value = null
            }
        }
    }

    /** "Try again now": the same action once more (no automatic retry, orchestrator 2026-11-18). */
    fun retryOffline() {
        val r = offline.value ?: return
        val block = r.block ?: return
        run(r.label, block = block)
    }

    fun dismissOffline() {
        offline.value = null
    }

    companion object {
        fun isTailscaleDown(e: Throwable) = e is PvaultException.Network && e.code == "tailscale_not_connected"
    }
}

/**
 * A screen (M-Android): a 64 dp top bar with a 48 dp back button and the title, a busy bar, then
 * scrolling content with 16 dp sides.
 */
@Composable
fun Screen(
    title: String,
    runner: UiRunner,
    onBack: (() -> Unit)? = null,
    scroll: Boolean = true,
    backIcon: PvIcon = PvIcon.Back,
    backLabel: String = "Back",
    actions: @Composable () -> Unit = {},
    content: @Composable ColumnScope.() -> Unit,
) {
    val busy by runner.busy.collectAsState()
    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(start = if (onBack != null) 4.dp else 16.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (onBack != null) IconAction(backIcon, backLabel, onBack)
            Text(
                title, fontSize = 22.sp, fontWeight = FontWeight.Medium, maxLines = 2, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f).padding(start = if (onBack != null) 4.dp else 0.dp).semantics { heading() },
            )
            actions()
        }
        BusyBar(busy)
        val m = Modifier.fillMaxSize().padding(horizontal = 16.dp)
        Column(
            if (scroll) m.verticalScroll(rememberScrollState()) else m,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Spacer(Modifier.height(0.dp))
            content()
            Spacer(Modifier.height(16.dp))
        }
    }
}

/** A full-screen step without a title bar (setup, unlock, autofill, signer): 24 dp sides, gap 20. */
@Composable
fun StepScreen(
    runner: UiRunner,
    top: Dp = 24.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val busy by runner.busy.collectAsState()
    Column(Modifier.fillMaxSize()) {
        BusyBar(busy)
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(start = 24.dp, end = 24.dp, top = top, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp),
            content = content,
        )
    }
}

@Composable
fun BusyBar(busy: String?) {
    if (busy != null) {
        // The cream bar is cut paper in Kreatura (the 4 dp track is clipped with it).
        LinearProgressIndicator(Modifier.fillMaxWidth().clip(Look.cut(RectangleShape)), color = Tokens.accent, trackColor = Tokens.border)
        if (busy.isNotEmpty()) {
            Text(busy, fontSize = 12.sp, color = Tokens.textMuted, modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp))
        }
    } else {
        Spacer(Modifier.height(4.dp))
    }
}

@Composable
fun Muted(text: String) = Text(text, color = Tokens.textMuted, fontSize = 13.sp, lineHeight = 19.sp)

@Composable
fun SectionTitle(text: String) = SectionLabel(text, Modifier.padding(top = 8.dp))

/** A revealed secret in mono, digits and symbols coloured (tokens `secret-digit` / `secret-symbol`). */
fun secretText(value: String): AnnotatedString = buildAnnotatedString {
    for (ch in value) {
        val color: Color? = when {
            ch.isDigit() -> Tokens.secretDigit
            !ch.isLetterOrDigit() && !ch.isWhitespace() -> Tokens.secretSymbol
            else -> null
        }
        if (color != null) withStyle(SpanStyle(color = color)) { append(ch) } else append(ch)
    }
}

/** A fingerprint / digest: only `0` in `secret-digit`, so it can't be read as `O` (M-Android). */
fun zeroMarked(value: String): AnnotatedString = buildAnnotatedString {
    for (ch in value) {
        if (ch == '0') withStyle(SpanStyle(color = Tokens.secretDigit)) { append(ch) } else append(ch)
    }
}

@Composable
fun SecretValue(value: String, size: Int = 16) =
    Text(secretText(value), fontFamily = Mono, fontSize = size.sp, lineHeight = (size * 1.5).sp)

fun formatTime(ms: Long?): String {
    if (ms == null || ms <= 0) return "—"
    return java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT)
        .format(java.util.Date(ms))
}

/** "2 min ago", "1 h ago", "now" (M-Android devices list); older = the date. */
fun relativeTime(ms: Long?, nowMs: Long = System.currentTimeMillis()): String {
    if (ms == null || ms <= 0) return "—"
    val d = (nowMs - ms) / 1000
    return when {
        d < 60 -> "now"
        d < 3600 -> "${d / 60} min ago"
        d < 86400 -> "${d / 3600} h ago"
        else -> java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM).format(java.util.Date(ms))
    }
}
