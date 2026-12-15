package org.example.pvault.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.background
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Screens of the activities the system starts for another app (autofill, Credential Manager), in
 * the M-Android "Autofill · unlock to fill" design: a caption naming who asked, a headline, the
 * buttons at the bottom.
 */
@Composable
fun RequestCaption(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        KeyMark(20.dp)
        Text(text, fontSize = 15.sp, color = Tokens.textMuted)
    }
}

/** "Will fill into" card: the app's label (its own claim), then the package and how it is known. */
@Composable
fun TargetCard(heading: String, name: String, detail: String) {
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Tokens.surface).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(heading, fontSize = 13.sp, color = Tokens.textMuted)
        Text(name, fontSize = 16.sp)
        Text(detail, fontFamily = Mono, fontSize = 12.sp, color = Tokens.textMuted)
    }
}

/**
 * The vault is locked while another app asks: quick unlock if this phone has a record (it starts
 * by itself, the button retries), else only the app can unlock (master password).
 */
@Composable
fun LockedForRequest(
    runner: UiRunner,
    caption: String,
    quick: Boolean,
    onFingerprint: () -> Unit,
    onOpenApp: () -> Unit,
    onCancel: () -> Unit,
) = StepScreen(runner) {
    RequestCaption(caption)
    Headline("Unlock Password Vault", 26)
    Lead(
        if (quick) "Use your fingerprint to unlock, then pick what to fill."
        else "Unlock with your master password in the app first (after a restart, or when it's due).",
    )
    BottomActions {
        if (quick) PrimaryButton("Use fingerprint", onFingerprint, Modifier.fillMaxWidth())
        if (quick) TextAction("Open Password Vault", onOpenApp, Modifier.fillMaxWidth())
        else PrimaryButton("Open Password Vault", onOpenApp, Modifier.fillMaxWidth())
        TextAction("Cancel", onCancel, Modifier.fillMaxWidth(), plain = true)
    }
}

@Composable
fun NotEnrolledForRequest(runner: UiRunner, caption: String, onOpenApp: () -> Unit, onCancel: () -> Unit) = StepScreen(runner) {
    RequestCaption(caption)
    Headline("This phone isn't enrolled yet", 26)
    Lead("Open Password Vault to enrol it.")
    BottomActions {
        PrimaryButton("Open Password Vault", onOpenApp, Modifier.fillMaxWidth())
        TextAction("Cancel", onCancel, Modifier.fillMaxWidth(), plain = true)
    }
}

/** A short "working" step (the flow's own prompts and the system sheets appear over it). */
@Composable
fun WorkingForRequest(runner: UiRunner, caption: String, headline: String, lead: String? = null) = StepScreen(runner) {
    RequestCaption(caption)
    Headline(headline, 26)
    if (lead != null) Lead(lead)
}
