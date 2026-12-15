package org.example.pvault.ui

import android.content.Intent
import androidx.core.net.toUri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.browser.auth.AuthTabIntent
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.lifecycleScope
import org.example.pvault.PvaultApp
import org.example.pvault.session.Handoff
import org.example.pvault.session.VaultSession
import kotlinx.coroutines.launch

/**
 * The app's one window. [SecureWindow] (D22 `FLAG_SECURE`, overlay and accessibility hardening), the Auth Tab
 * launcher for the WebAuthn handoff (api.md §4.5), and the screens by session state.
 */
class MainActivity : ComponentActivity() {
    private lateinit var authTab: ActivityResultLauncher<Intent>
    private var tabLaunched = false
    private var tabCovered = false
    private val opener: (String) -> Unit = { openCeremonyPage(it) }

    private val session get() = (application as PvaultApp).session

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SecureWindow.harden(window) // FLAG_SECURE, overlays hidden, touches, a11y, autofill (P78B-6/8)
        themeWindow(window)
        setRecentsScreenshotEnabled(false)
        authTab = AuthTabIntent.registerActivityResultLauncher(this) { r ->
            // RESULT_OK = the tab reached the pvault-auth:// redirect; anything else = closed.
            Handoff.returned(if (r.resultCode == AuthTabIntent.RESULT_OK) r.resultUri?.toString() else null)
        }
        Handoff.opener = opener

        val prompts = Prompts()
        val gates = Gates(this, session, prompts)
        val runner = UiRunner(lifecycleScope, prompts) { gates.deviceKey("Confirm it's you") }

        // The device key's window closed while in use (crypto §8.1, T): one prompt keeps the session.
        lifecycleScope.launch {
            session.deviceAuthNeeded.collect {
                if (gates.deviceKey("Stay unlocked")) session.keepAliveNow() else session.lock("Locked.")
            }
        }

        setContent {
            PvaultTheme { HardenedTextInput {
                Box(Modifier.fillMaxSize().background(Tokens.bg).safeDrawingPadding()) {
                    val state by session.state.collectAsState()
                    when (val s = state) {
                        VaultSession.State.NoDevice -> EnrolScreen(session, gates, runner, prompts)
                        is VaultSession.State.Locked -> UnlockScreen(session, gates, runner, prompts, s.notice)
                        is VaultSession.State.Unlocked ->
                            if (s.restorePending) RestoreScreen(session, gates, runner, prompts)
                            else VaultNav(session, gates, runner, prompts, s)
                    }
                    TailscaleHost(runner, state)
                    PromptHost(prompts)
                }
            } }
        }
    }

    /** Auth Tab when the browser has it (Chrome ≥ 137), else a Custom Tab (api.md §4.5). */
    private fun openCeremonyPage(url: String) {
        val uri = url.toUri()
        tabLaunched = true
        tabCovered = false
        val browser = CustomTabsClient.getPackageName(this, null)
        if (browser != null && CustomTabsClient.isAuthTabSupported(this, browser)) {
            AuthTabIntent.Builder().setEphemeralBrowsingEnabled(true).build().launch(authTab, uri, RETURN_SCHEME)
        } else {
            CustomTabsIntent.Builder().setEphemeralBrowsingEnabled(true).build().launchUrl(this, uri)
        }
    }

    override fun onPause() {
        super.onPause()
        if (tabLaunched) tabCovered = true
    }

    override fun onResume() {
        super.onResume()
        if (tabLaunched && tabCovered) {
            // Back from the tab (returned, closed, or the custom-scheme redirect brought us back).
            tabLaunched = false
            tabCovered = false
            Handoff.returned()
        }
    }

    override fun onDestroy() {
        // The tab's owner is gone: no handoff can come back to it (review P78B-3).
        if (Handoff.opener === opener) {
            Handoff.opener = null
            Handoff.returned()
        }
        super.onDestroy()
    }

    companion object {
        const val RETURN_SCHEME = "pvault-auth"
    }
}

/**
 * `pvault-auth://ceremony-done?id=…` from a Custom Tab: back to the app, which then asks the server
 * about the ceremony itself (the URI carries nothing that is trusted).
 */
class CeremonyReturnActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Handoff.returned(intent?.dataString)
        startActivity(
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        )
        finish()
    }
}
