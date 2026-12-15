package org.example.pvault.platform

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

/** The platform `BiometricPrompt` as a suspend call (no androidx fragment dependency). */
object Biometrics {
    sealed interface Result {
        /** Authenticated; `crypto` is the authenticated object, if one was passed. */
        data class Ok(val crypto: BiometricPrompt.CryptoObject?) : Result
        data object Cancelled : Result

        /** The negative button, when it was given a [authenticate] `fallbackLabel`. */
        data object Fallback : Result
        data class Failed(val code: Int, val message: String) : Result
    }

    /** Strong biometrics are enrolled (the device key and quick unlock can be biometric-bound). */
    fun hasStrongBiometrics(context: Context): Boolean =
        context.getSystemService(BiometricManager::class.java)
            ?.canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    /** A secure lock screen exists (PIN, pattern, password). */
    fun hasDeviceCredential(context: Context): Boolean =
        context.getSystemService(BiometricManager::class.java)
            ?.canAuthenticate(DEVICE_CREDENTIAL) == BiometricManager.BIOMETRIC_SUCCESS

    fun authModeFor(context: Context): UserAuthMode? = when {
        hasStrongBiometrics(context) -> UserAuthMode.BIOMETRIC
        hasDeviceCredential(context) -> UserAuthMode.DEVICE_CREDENTIAL
        else -> null
    }

    /** The prompt's authenticators: never the screen lock unless the phone has nothing else. */
    fun authenticatorsFor(mode: UserAuthMode, allowCredential: Boolean): Int = when {
        mode == UserAuthMode.DEVICE_CREDENTIAL -> DEVICE_CREDENTIAL
        allowCredential -> BIOMETRIC_STRONG or DEVICE_CREDENTIAL
        else -> BIOMETRIC_STRONG
    }

    /**
     * Shows the prompt. `allowCredential`: also accept the screen-lock PIN/pattern (only with keys
     * that allow it). `confirmationRequired`: an explicit tap after a passive biometric (face).
     * `fallbackLabel`: the negative button's text, answered with [Result.Fallback] instead of
     * [Result.Cancelled]. The result is delivered on the main thread.
     */
    suspend fun authenticate(
        activity: Activity,
        title: String,
        subtitle: String? = null,
        crypto: BiometricPrompt.CryptoObject? = null,
        mode: UserAuthMode = UserAuthMode.BIOMETRIC,
        allowCredential: Boolean = false,
        confirmationRequired: Boolean = false,
        fallbackLabel: String? = null,
    ): Result = suspendCancellableCoroutine { cont ->
        val authenticators = authenticatorsFor(mode, allowCredential)
        val builder = BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setAllowedAuthenticators(authenticators)
            .setConfirmationRequired(confirmationRequired)
        subtitle?.let { builder.setSubtitle(it) }
        if (authenticators and DEVICE_CREDENTIAL == 0) {
            builder.setNegativeButton(fallbackLabel ?: "Cancel", activity.mainExecutor) { _, _ ->
                if (cont.isActive) cont.resume(if (fallbackLabel != null) Result.Fallback else Result.Cancelled)
            }
        }
        val signal = CancellationSignal()
        cont.invokeOnCancellation { signal.cancel() }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (cont.isActive) cont.resume(Result.Ok(result.cryptoObject))
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (!cont.isActive) return
                val cancelled = errorCode == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED ||
                    errorCode == BiometricPrompt.BIOMETRIC_ERROR_CANCELED
                cont.resume(if (cancelled) Result.Cancelled else Result.Failed(errorCode, errString.toString()))
            }
        }
        val prompt = builder.build()
        if (crypto != null) {
            prompt.authenticate(crypto, signal, activity.mainExecutor, callback)
        } else {
            prompt.authenticate(signal, activity.mainExecutor, callback)
        }
    }
}
