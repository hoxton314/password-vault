package org.example.pvault.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.example.pvault.platform.AppIdentity
import org.example.pvault.platform.AppSigners
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * Dialogs requested from suspend code (multi-step flows like a step-up read as straight code):
 * `if (!prompts.confirm(...)) return`. One dialog at a time; the host composable shows it. A secret
 * typed into [input] is handed back once and not kept here. [keyCheck] and [pinSigner] are
 * full-screen steps (M-Android "Enrol · back from browser" design for a key registration, and
 * "Pin this app's signer?"), drawn in the same hardened window.
 */
class Prompts {
    sealed interface Dialog {
        val title: String
        val text: String
    }

    class Choice(
        override val title: String,
        override val text: String,
        val options: List<String>,
        val answer: CompletableDeferred<Int>,
    ) : Dialog

    class Input(
        override val title: String,
        override val text: String,
        val label: String,
        val secret: Boolean,
        val initial: String,
        val answer: CompletableDeferred<String?>,
    ) : Dialog

    /** api.md §4.5 "Who answered a registration": the key the server recorded, to compare with the page. */
    class KeyCheck(
        val fingerprint: String,
        val model: String,
        val answer: CompletableDeferred<Boolean>,
    ) : Dialog {
        override val title = "Is this your key?"
        override val text = ""
    }

    /**
     * url-matching §6.3 / DC-33 / P78B-9: pin an app's signer after a use. [what] = what was just
     * done, ending before "an app" ("filled \"Mail\" into", "used a passkey in"); [note] = extra line (passkeys: pinning also lets
     * the password be filled into this app).
     */
    class SignerPin(
        val app: AppIdentity,
        val digestsHex: List<String>,
        val what: String,
        val note: String?,
        val answer: CompletableDeferred<Boolean>,
    ) : Dialog {
        override val title = "Pin this app?"
        override val text = ""
    }

    val current = MutableStateFlow<Dialog?>(null)

    private suspend fun <T> show(d: Dialog, answer: CompletableDeferred<T>): T {
        current.value = d
        try {
            return answer.await()
        } finally {
            if (current.value === d) current.value = null
        }
    }

    /** Index of the chosen option; the last option is the dismiss/cancel answer. */
    suspend fun choose(title: String, text: String, options: List<String>): Int {
        val a = CompletableDeferred<Int>()
        return show(Choice(title, text, options, a), a)
    }

    suspend fun confirm(title: String, text: String, ok: String = "Continue", cancel: String = "Cancel"): Boolean =
        choose(title, text, listOf(ok, cancel)) == 0

    suspend fun info(title: String, text: String) {
        choose(title, text, listOf("OK"))
    }

    suspend fun input(title: String, text: String, label: String, secret: Boolean = false, initial: String = ""): String? {
        val a = CompletableDeferred<String?>()
        return show(Input(title, text, label, secret, initial, a), a)
    }

    /** True only on "It matches"; back, "It didn't. Stop." = false. */
    suspend fun keyCheck(fingerprint: String, model: String): Boolean {
        val a = CompletableDeferred<Boolean>()
        return show(KeyCheck(fingerprint, model, a), a)
    }

    /** True only on "Pin this signer"; back, "Not now" = false. */
    suspend fun pinSigner(app: AppIdentity, digestsHex: List<String>, what: String, note: String? = null): Boolean {
        val a = CompletableDeferred<Boolean>()
        return show(SignerPin(app, digestsHex, what, note, a), a)
    }
}

@Composable
fun PromptHost(prompts: Prompts) {
    val d by prompts.current.collectAsState()
    when (val dialog = d) {
        null -> Unit
        is Prompts.Choice -> AlertDialog(
            onDismissRequest = { dialog.answer.complete(dialog.options.lastIndex) },
            containerColor = Tokens.raised,
            titleContentColor = Tokens.text,
            textContentColor = Tokens.textMuted,
            title = { HardenDialogWindow(); Text(dialog.title, fontSize = 22.sp) },
            text = { Text(dialog.text, fontSize = 15.sp, lineHeight = 22.sp, modifier = Modifier.verticalScroll(rememberScrollState())) },
            confirmButton = {
                Column(horizontalAlignment = androidx.compose.ui.Alignment.End) {
                    dialog.options.forEachIndexed { i, o ->
                        if (i < dialog.options.lastIndex || dialog.options.size == 1) {
                            TextAction(o, { dialog.answer.complete(i) })
                        }
                    }
                }
            },
            dismissButton = if (dialog.options.size > 1) {
                { TextAction(dialog.options.last(), { dialog.answer.complete(dialog.options.lastIndex) }, plain = true) }
            } else {
                null
            },
        )
        is Prompts.Input -> {
            var value by remember(dialog) { mutableStateOf(dialog.initial) }
            AlertDialog(
                onDismissRequest = { dialog.answer.complete(null) },
                containerColor = Tokens.raised,
                titleContentColor = Tokens.text,
                textContentColor = Tokens.textMuted,
                title = { HardenDialogWindow(); Text(dialog.title, fontSize = 22.sp) },
                text = {
                    HardenedTextInput(noSuggestions = dialog.secret) { Column {
                        if (dialog.text.isNotEmpty()) Text(dialog.text, fontSize = 15.sp, lineHeight = 22.sp)
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = value,
                            onValueChange = { value = it },
                            label = { Text(dialog.label) },
                            singleLine = true,
                            colors = pvFieldColors(),
                            visualTransformation = if (dialog.secret) PasswordVisualTransformation() else VisualTransformation.None,
                            keyboardOptions = if (dialog.secret) {
                                KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false)
                            } else {
                                KeyboardOptions.Default
                            },
                        )
                    } }
                },
                confirmButton = { TextAction("OK", { dialog.answer.complete(value); value = "" }) },
                dismissButton = { TextAction("Cancel", { dialog.answer.complete(null); value = "" }, plain = true) },
            )
        }
        is Prompts.KeyCheck -> KeyCheckScreen(dialog)
        is Prompts.SignerPin -> SignerPinScreen(dialog)
    }
}

/** A full-screen prompt over whatever is below (same window, so FLAG_SECURE etc. apply). */
@Composable
private fun FullScreen(onBack: () -> Unit, content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit) {
    BackHandler(onBack = onBack)
    Box(Modifier.fillMaxSize().background(Tokens.bg)) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(start = 24.dp, end = 24.dp, top = 24.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
            content = content,
        )
    }
}

/**
 * The "Who answered a registration" check (api.md §4.5) in the M-Android "back from browser"
 * design: the credential fingerprint and model the server recorded; the user says whether the page
 * showed the same. P78G-2's stops happen before this screen ([org.example.pvault.session.CeremonyChecks]).
 */
@Composable
private fun KeyCheckScreen(d: Prompts.KeyCheck) = FullScreen({ d.answer.complete(false) }) {
    Stepper(3, 3, "confirm")
    Headline("Did the page show this key?", 26)
    SunkenBox {
        Text("Key fingerprint", fontSize = 13.sp, color = Tokens.textMuted)
        FingerprintText(d.fingerprint)
        Text(d.model, fontSize = 13.sp, color = Tokens.textMuted)
    }
    Lead(
        "Continue only if both the fingerprint and the model match what the page showed. Otherwise someone else's key " +
            "answered, and nothing is added.",
        size = 15,
    )
    BottomActions {
        PrimaryButton("It matches", { d.answer.complete(true) }, Modifier.fillMaxWidth())
        SecondaryButton("It didn't. Stop.", { d.answer.complete(false) }, Modifier.fillMaxWidth(), danger = true)
    }
}

/** "AB:CD:…" for a digest in lowercase hex (the full value, never shortened). */
fun colonHex(hex: String): String = hex.uppercase().chunked(2).joinToString(":")

/**
 * "Pin this app's signer?" (M-Android), with every P78B-9 rule of [AppSigners.pinPrompt]: the claimed
 * installer **and** the system-recorded initiator, the warning when either isn't Google Play, the
 * full certificate digest(s), and no mark that would suggest the install record proves anything.
 */
@Composable
private fun SignerPinScreen(d: Prompts.SignerPin) = FullScreen({ d.answer.complete(false) }) {
    val app = d.app
    val warn = AppSigners.installerWarning(app)
    GlyphView(Glyph.Attention, 28.dp)
    val label = app.label?.takeIf { it.isNotBlank() && it != app.packageName }
    Headline(if (label != null) "Remember this app as \u201c$label\u201d?" else "Remember this app?", 26)
    Lead(
        "You just ${d.what} an app Password Vault didn't know. If you pin it, only an app signed with the same " +
            "key gets this login next time.",
    )
    if (d.note != null) Lead(d.note, color = Tokens.text, size = 15)
    SunkenBox(padding = 16.dp) {
        Fact("App", label ?: "(no name)", mono = false)
        Fact("Package", app.packageName, mono = true)
        Fact("Installer claimed", app.installer ?: "unknown", mono = true)
        Fact("Install started by", app.initiator ?: "unknown", mono = true)
        app.originator?.let { Fact("On behalf of", it, mono = true) }
        for (h in d.digestsHex) Fact("Signer SHA-256", colonHex(h), mono = true, small = true, digest = true)
    }
    Text(
        "The install record is what Android reports; it doesn't prove the app is genuine. What gets pinned is the certificate.",
        fontSize = 13.sp, lineHeight = 19.sp, color = Tokens.textMuted,
    )
    if (warn) {
        Banner(Glyph.Attention, "This doesn't look like a Google Play install. If you didn't install this app yourself on purpose, don't pin it.")
    }
    Lead("Pin only if this is the app you meant to sign in to.", color = Tokens.text, size = 15)
    BottomActions {
        PrimaryButton("Pin this signer", { d.answer.complete(true) }, Modifier.fillMaxWidth())
        SecondaryButton("Not now · ask next time", { d.answer.complete(false) }, Modifier.fillMaxWidth())
    }
}

@Composable
private fun Fact(label: String, value: String, mono: Boolean, small: Boolean = false, digest: Boolean = false) {
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(label, fontSize = 14.sp, color = Tokens.textMuted, modifier = Modifier.width(112.dp))
        val size = if (small) 13.sp else 14.sp
        if (digest) {
            Text(zeroMarked(value), fontFamily = Mono, fontSize = size, lineHeight = 19.sp, modifier = Modifier.weight(1f))
        } else {
            Text(value, fontFamily = if (mono) Mono else Sans, fontSize = size, modifier = Modifier.weight(1f))
        }
    }
}
