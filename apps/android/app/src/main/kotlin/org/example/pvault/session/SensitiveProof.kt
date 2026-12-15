package org.example.pvault.session

import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.SensitivePurpose

/**
 * D24 (crypto §10, TM-R37) as the library enforces it since review P78A-1: every call that returns
 * a secret of a `sensitive` item (reveal, OTP code, attachment, fill) or clears the flag fails with
 * `reauth_required` until the app has answered a fresh single-use challenge for that item and
 * purpose. This is the app's half: one proof for one call. Pure (the library and the platform come
 * in through [GateCalls] and [ProofUi]), so the flow is unit-tested.
 */
object SensitiveProof {
    /** The library's D24 calls (`VaultClient.sensitiveChallenge` …). */
    interface GateCalls {
        /**
         * A fresh challenge; [context] = the passkey ceremony's `clientDataHash` (`PASSKEY` only:
         * `passkeyChallenge`, so the proof counts only for that request).
         */
        suspend fun challenge(itemId: String, purpose: SensitivePurpose, context: ByteArray? = null): ByteArray
        suspend fun answer(itemId: String, purpose: SensitivePurpose, signature: ByteArray)
        suspend fun answerWithPassword(itemId: String, purpose: SensitivePurpose, masterPassword: String)
    }

    /** What one biometric prompt over the gate key gave. */
    sealed interface Signed {
        /** The gate key's DER signature over the challenge (the prompt authenticated it). */
        class Signature(val der: ByteArray) : Signed

        /** The user backed out: no proof, nothing happens. */
        data object Cancelled : Signed

        /** "Use master password", lockout, no usable key, or the Keystore failed: the master password. */
        data object UsePassword : Signed
    }

    /** The platform's half (BiometricPrompt + the master-password dialog). */
    interface ProofUi {
        /** One `BiometricPrompt` with the gate key's `CryptoObject(Signature)` over [challenge]. */
        suspend fun sign(challenge: ByteArray, purpose: SensitivePurpose): Signed

        /** The master-password dialog; null = cancelled. */
        suspend fun masterPassword(purpose: SensitivePurpose): String?

        /** A message (no secret in it). */
        suspend fun tell(title: String, text: String)
    }

    /**
     * One proof for one call of [purpose] on [itemId]: `sensitiveChallenge` → one biometric prompt
     * signs it → `answerSensitiveChallenge`; or, on the prompt's "Use master password" (or no
     * usable gate key, or a key the library refuses), a fresh challenge answered with
     * `answerSensitiveChallengeWithPassword`. True = the next such call (one, within 30 s) is
     * allowed. [biometricFirst] is false on DEVICE_CREDENTIAL phones (review P78B-5: never the PIN).
     * [context]: a passkey proof's `clientDataHash` (the proof counts only for that request).
     */
    suspend fun prove(
        calls: GateCalls,
        ui: ProofUi,
        itemId: String,
        purpose: SensitivePurpose,
        biometricFirst: Boolean,
        context: ByteArray? = null,
    ): Boolean {
        if (biometricFirst) {
            val challenge = calls.challenge(itemId, purpose, context)
            when (val s = ui.sign(challenge, purpose)) {
                is Signed.Signature -> try {
                    calls.answer(itemId, purpose, s.der)
                    return true
                } catch (e: PvaultException) {
                    when (outcome(e)) {
                        Outcome.UsePassword -> Unit
                        Outcome.TryAgain -> {
                            ui.tell("Took too long", "The confirmation expired. Try again.")
                            return false
                        }
                        Outcome.Fail -> throw e
                    }
                }
                Signed.Cancelled -> return false
                Signed.UsePassword -> Unit
            }
        }
        val mp = ui.masterPassword(purpose) ?: return false
        // A fresh challenge: the one above (if any) is used up whatever the answer was.
        calls.challenge(itemId, purpose, context)
        return try {
            calls.answerWithPassword(itemId, purpose, mp)
            true
        } catch (e: PvaultException.WrongCredentials) {
            ui.tell("Wrong master password", "Nothing was shown or changed.")
            false
        }
    }

    enum class Outcome { UsePassword, TryAgain, Fail }

    /**
     * What a failed `answerSensitiveChallenge` means for the user: the gate key is missing, not the
     * registered one, or its signature didn't verify → the master password this time (the next
     * unlock registers the current key on a new client); the challenge was gone or expired → ask
     * again; anything else (locked, network…) → the error.
     */
    fun outcome(e: PvaultException): Outcome = when {
        e is PvaultException.DeviceKey && e.code in GATE_KEY_CODES -> Outcome.UsePassword
        e is PvaultException.Locked && e.code in setOf("no_challenge", "challenge_expired") -> Outcome.TryAgain
        else -> Outcome.Fail
    }

    val GATE_KEY_CODES = setOf("gate_key_missing", "gate_key_mismatch", "bad_signature", "bad_public_key")

    /**
     * Runs one secret [call] on [itemId]: when the item is [sensitive], after a [prove] for
     * [purpose]; if the library still answers `reauth_required` (the flag was set elsewhere since
     * the screen loaded, or the grant expired), one more proof and one retry. Null = the user
     * backed out (nothing happened).
     */
    suspend fun <T> gated(
        sensitive: Boolean,
        prove: suspend () -> Boolean,
        call: suspend () -> T,
    ): T? {
        if (sensitive && !prove()) return null
        return try {
            call()
        } catch (e: PvaultException.Locked) {
            if (e.code != "reauth_required") throw e
            if (!prove()) return null
            call()
        }
    }
}
