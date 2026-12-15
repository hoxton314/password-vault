package org.example.pvault.platform

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * D24's **sensitive-gate key** (crypto §10, crates/pvault-ffi README "D24"): a Keystore EC P-256
 * signing key, separate from the device key and the quick-unlock key, that signs only after a
 * strong-biometric prompt **for each use** (`setUserAuthenticationParameters(0,
 * AUTH_BIOMETRIC_STRONG)`, so every signature needs its own `BiometricPrompt` with a
 * `CryptoObject(Signature)`), invalidated by a biometric enrolment change, StrongBox if present.
 *
 * The library holds its public key (`setSensitiveGateKey`) and refuses a sensitive item's secrets
 * until one of its signatures over a fresh single-use challenge (or the master password) answers
 * that challenge (review P78A-1). Honest scope as in crypto §10 (CR-26): the proof comes from the
 * platform, so this is a policy implemented once in the library, not a boundary against code
 * running in the app.
 */
object SensitiveGateKey {
    const val ALIAS = "pvault.sensitive-gate.ec"

    /**
     * The earlier HMAC gate keys (before the FFI proof flow): `pvault.sensitive-gate.bio` (review
     * P78B-5) and `pvault.sensitive-gate` (biometric or screen lock). Deleted on upgrade, never used.
     */
    val LEGACY_ALIASES = listOf("pvault.sensitive-gate.bio", "pvault.sensitive-gate")

    fun deleteLegacy() = LEGACY_ALIASES.forEach(::deleteKey)

    private fun create() {
        generateWithStrongBoxFallback { strongBox ->
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
                initialize(
                    KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec(SensitiveGatePolicy.CURVE))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setUserAuthenticationRequired(true)
                        .setUserAuthenticationParameters(
                            SensitiveGatePolicy.KEY_AUTH_TIMEOUT_S,
                            SensitiveGatePolicy.KEY_AUTH_TYPES,
                        )
                        .setInvalidatedByBiometricEnrollment(true)
                        .setIsStrongBoxBacked(strongBox)
                        .build(),
                )
                generateKeyPair()
            }
        }
    }

    /**
     * The public key (SPKI DER) to register with `setSensitiveGateKey`; creates the key if it is
     * missing or was invalidated (also deletes the legacy HMAC keys). `null` when the phone can't
     * make one (no strong biometrics enrolled): D24 then uses the master password only. Generation
     * can take a second (StrongBox): call it off the main thread.
     */
    fun publicKey(): ByteArray? = try {
        deleteLegacy()
        signature() // deletes the key if a biometric enrolment change invalidated it
        if (keyStore().getCertificate(ALIAS) == null) create()
        keyStore().getCertificate(ALIAS)?.publicKey?.encoded
    } catch (_: Exception) {
        null
    }

    /**
     * A `Signature` initialised for one signing, to authenticate through
     * `BiometricPrompt.CryptoObject`. `null` if there is no usable key: missing, or invalidated by
     * a biometric enrolment change (then deleted; the next unlock registers a new key on a new
     * client). The caller then uses the master password.
     */
    fun signature(): Signature? = try {
        val k = keyStore().getKey(ALIAS, null) as? PrivateKey
        k?.let { Signature.getInstance(SensitiveGatePolicy.SIGNATURE_ALGORITHM).apply { initSign(it) } }
    } catch (_: KeyPermanentlyInvalidatedException) {
        deleteKey(ALIAS)
        null
    } catch (_: Exception) {
        null
    }

    fun delete() {
        deleteKey(ALIAS)
        deleteLegacy()
    }
}

/**
 * How D24's key and prompt are set up (reviews P78B-5, P78A-1), pure so the rules are unit-tested:
 * a per-use (timeout 0) strong-biometric-only key, a prompt with strong biometrics only and an
 * explicit confirmation tap (no passive face pass), and the master password as the only other way
 * through, offered from the prompt's negative button. A phone without strong biometrics
 * (DEVICE_CREDENTIAL mode) uses the master password; the screen-lock PIN never passes D24.
 */
object SensitiveGatePolicy {
    const val CURVE = "secp256r1"
    const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
    const val KEY_AUTH_TYPES = KeyProperties.AUTH_BIOMETRIC_STRONG

    /** 0 = every signature needs its own authentication (one prompt = one use). */
    const val KEY_AUTH_TIMEOUT_S = 0
    const val PROMPT_AUTHENTICATORS = android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
    const val CONFIRMATION_REQUIRED = true
    const val FALLBACK_LABEL = "Use master password"

    /** Try the biometric prompt first? Otherwise straight to the master password. */
    fun biometricFirst(mode: UserAuthMode): Boolean = mode == UserAuthMode.BIOMETRIC
}
