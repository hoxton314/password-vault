package org.example.pvault.ui

import android.text.InputType
import android.view.View
import android.view.Window
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.PlatformTextInputInterceptor
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.platform.PlatformTextInputSession
import androidx.compose.ui.window.DialogWindowProvider

/**
 * Window hardening for every window of the app (activities and Compose dialogs):
 * - `FLAG_SECURE` (D22: no screenshots, no recents thumbnail);
 * - `setHideOverlayWindows(true)` (needs `HIDE_OVERLAY_WINDOWS`): other apps' overlays are hidden
 *   while our window shows, so the app being filled can't relabel "Pin" / "Fill" (review P78B-6);
 * - `filterTouchesWhenObscured`: a touch that lands under another window is dropped (P78B-6);
 * - `ACCESSIBILITY_DATA_SENSITIVE_YES`: revealed values are hidden from accessibility services that
 *   aren't accessibility tools (TalkBack still works; P78B-8). Compose has no per-node switch, so the
 *   whole window is marked, which covers every revealed value;
 * - `IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`: another autofill service never sees (or offers
 *   to save) the master password or values typed here.
 */
object SecureWindow {
    fun harden(window: Window) {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        hardenView(window.decorView)
    }

    fun hardenView(root: View) {
        root.filterTouchesWhenObscured = true
        root.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        root.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    }
}

/** Applies [SecureWindow] to the dialog window this composable is shown in (Prompts, P78B-6). */
@Composable
fun HardenDialogWindow() {
    val view = LocalView.current
    DisposableEffect(view) {
        (view.parent as? DialogWindowProvider)?.window?.let(SecureWindow::harden)
        SecureWindow.hardenView(view.rootView)
        onDispose {}
    }
}

/**
 * Keyboard hardening (review P78B-8), pure so it is unit-tested: every field of the app asks the
 * keyboard not to learn what is typed (`IME_FLAG_NO_PERSONALIZED_LEARNING`: titles, usernames, notes
 * and URLs are vault content too); secret fields also ask for no suggestions and no autocorrect.
 */
object ImeHardening {
    fun imeOptions(options: Int): Int = options or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING

    fun inputType(type: Int, noSuggestions: Boolean): Int {
        if (!noSuggestions || type and InputType.TYPE_MASK_CLASS != InputType.TYPE_CLASS_TEXT) return type
        return (type and (InputType.TYPE_TEXT_FLAG_AUTO_CORRECT or InputType.TYPE_TEXT_FLAG_AUTO_COMPLETE).inv()) or
            InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
    }

    fun apply(info: EditorInfo, noSuggestions: Boolean) {
        info.imeOptions = imeOptions(info.imeOptions)
        info.inputType = inputType(info.inputType, noSuggestions)
    }
}

/**
 * Every text field in [content] gets [ImeHardening] on its `EditorInfo` (Compose's
 * `KeyboardOptions` can't set `imeOptions` flags; this is the `InterceptPlatformTextInput` pattern
 * from its documentation). Nested uses add up: the app's root uses `noSuggestions = false`, secret
 * fields wrap themselves again with `true`.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun HardenedTextInput(noSuggestions: Boolean = false, content: @Composable () -> Unit) {
    val interceptor = remember(noSuggestions) {
        object : PlatformTextInputInterceptor {
            override suspend fun interceptStartInputMethod(
                request: PlatformTextInputMethodRequest,
                nextHandler: PlatformTextInputSession,
            ): Nothing {
                val hardened = object : PlatformTextInputMethodRequest {
                    override fun createInputConnection(outAttributes: EditorInfo): InputConnection {
                        val ic = request.createInputConnection(outAttributes)
                        ImeHardening.apply(outAttributes, noSuggestions)
                        return ic
                    }
                }
                nextHandler.startInputMethod(hardened)
            }
        }
    }
    InterceptPlatformTextInput(interceptor, content)
}
