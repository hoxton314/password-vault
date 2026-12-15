package org.example.pvault.platform

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import org.example.pvault.ffi.ApprovalKey
import org.example.pvault.ffi.AttestationSource
import org.example.pvault.ffi.KeyException
import org.example.pvault.ffi.androidKeyEvidenceJson
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * How the approval key (`ApprovalSignKP`, crypto §26.5 Android row) is made and used, pure so the
 * rules are unit-tested: Keystore P-256 `PURPOSE_SIGN`, StrongBox if present, per-use user
 * authentication (timeout 0) by strong biometrics **or** the screen-lock credential, one
 * `BiometricPrompt` with a `CryptoObject(Signature)` per signature. Unlike the device key's 900 s
 * window, nothing is reused. Not invalidated by a biometric enrolment change
 * ([INVALIDATED_BY_BIOMETRIC_ENROLMENT], IP-6 choice 1, D94): the credential stays a valid factor.
 * If the Keystore invalidates it anyway (for example when the screen lock is removed), the key reads
 * as unusable ([KeystoreApprovalKey.usable]) and the phone falls back to the master password until
 * the key is replaced (api row 66).
 */
object ApprovalKeyPolicy {
    const val CURVE = "secp256r1"
    const val SIGNATURE_ALGORITHM = "SHA256withECDSA"

    /** 0 = every signature needs its own authentication. */
    const val KEY_AUTH_TIMEOUT_S = 0
    const val KEY_AUTH_TYPES = KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
    const val PROMPT_AUTHENTICATORS =
        android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG or
            android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL

    /**
     * `setInvalidatedByBiometricEnrollment`: false, because the key allows the screen-lock credential
     * too (`KEY_AUTH_TYPES`), so a new fingerprint doesn't make it less the owner's (review M4).
     */
    const val INVALIDATED_BY_BIOMETRIC_ENROLMENT = false

    /** Explicit tap after a passive biometric: an approval is a decision, not a glance. */
    const val CONFIRMATION_REQUIRED = true

    /** Aliases: `pvault.approval.<n>`; a new key never overwrites the registered one before the server took it. */
    const val ALIAS_PREFIX = "pvault.approval."

    fun aliasFor(n: Long): String = "$ALIAS_PREFIX$n"
}

/**
 * The per-use prompt for one approval-key signature, implemented by the UI. Called by the library on
 * one of its background threads (never the main thread); blocks until the user answered. Returns the
 * authenticated [Signature] (from the prompt's `CryptoObject`), or null when the user backed out.
 */
fun interface ApprovalPrompt {
    fun authenticate(signature: Signature): Signature?
}

/**
 * The device's approval key in the Android Keystore, as the library's [ApprovalKey]: the public key
 * as SPKI DER, each [sign] behind its own prompt ([ApprovalPrompt]). Platform failures become
 * [KeyException]s; nothing secret is in a message.
 */
class KeystoreApprovalKey(val alias: String, private val prompt: ApprovalPrompt) : ApprovalKey {
    override fun publicKey(): ByteArray =
        keyStore().getCertificate(alias)?.publicKey?.encoded ?: throw KeyException.Invalidated()

    override fun sign(message: ByteArray): ByteArray = try {
        val key = keyStore().getKey(alias, null) as? PrivateKey ?: throw KeyException.Invalidated()
        val sig = Signature.getInstance(ApprovalKeyPolicy.SIGNATURE_ALGORITHM).apply { initSign(key) }
        val authed = prompt.authenticate(sig) ?: throw KeyException.Cancelled()
        authed.update(message)
        authed.sign()
    } catch (e: Exception) {
        throw SignatureDeviceKey.mapKeyFailure(e)
    }

    /** The key exists (it may still need its prompt). */
    fun exists(): Boolean = runCatching { keyStore().getCertificate(alias) != null }.getOrDefault(false)

    /**
     * The key exists and can still sign (it may still need its prompt): false when the Keystore
     * invalidated it for good (`KeyPermanentlyInvalidatedException`, a missing private key), so the
     * caller uses the master password instead (review M4). No prompt: a per-use key's `initSign`
     * succeeds, the authentication comes with the `CryptoObject`. Other failures count as usable,
     * so a passing glitch never silently swaps the factor; the signature itself reports them.
     */
    fun usable(): Boolean {
        if (!exists()) return false
        return try {
            val key = keyStore().getKey(alias, null) as? PrivateKey ?: return false
            Signature.getInstance(ApprovalKeyPolicy.SIGNATURE_ALGORITHM).initSign(key)
            true
        } catch (_: KeyPermanentlyInvalidatedException) {
            false
        } catch (_: java.security.UnrecoverableKeyException) {
            false
        } catch (_: Exception) {
            true
        }
    }

    companion object {
        /**
         * Makes a new approval key under [alias] whose Key Attestation carries [challenge] (crypto
         * §26.11 check 5: the request's own `op` challenge, which is why the library hands it over
         * before anything is signed). Returns its certificate chain (leaf first).
         */
        fun create(alias: String, challenge: ByteArray): List<ByteArray> {
            generateWithStrongBoxFallback { strongBox ->
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
                    initialize(
                        KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                            .setAlgorithmParameterSpec(ECGenParameterSpec(ApprovalKeyPolicy.CURVE))
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setUserAuthenticationRequired(true)
                            .setUserAuthenticationParameters(
                                ApprovalKeyPolicy.KEY_AUTH_TIMEOUT_S,
                                ApprovalKeyPolicy.KEY_AUTH_TYPES,
                            )
                            .setInvalidatedByBiometricEnrollment(ApprovalKeyPolicy.INVALIDATED_BY_BIOMETRIC_ENROLMENT)
                            .setAttestationChallenge(challenge)
                            .setIsStrongBoxBacked(strongBox)
                            .build(),
                    )
                    generateKeyPair()
                }
            }
            return chainOf(alias)
        }

        /** The Keystore certificate chain of [alias] (DER, leaf first); empty if there is none. */
        fun chainOf(alias: String): List<ByteArray> =
            keyStore().getCertificateChain(alias)?.map { it.encoded } ?: emptyList()
    }
}

/**
 * The library's [AttestationSource] for registering a new approval key (api row 66): called with
 * the request's `op` challenge, it makes the key under [newAlias] with that attestation challenge and
 * returns the `android-key` evidence of that key alone (D92 Q-A: the device key isn't registered
 * here, so an already attested phone sends no device chain; an unattested one attests first with
 * row 69, [NewDeviceKeySource]). With [attest] false (a keyed account, where evidence is optional)
 * it makes the key and returns none.
 */
class NewApprovalKeySource(
    private val newAlias: String,
    private val attest: Boolean,
) : AttestationSource {
    override fun evidence(challenge: ByteArray): String? = try {
        val approvalChain = KeystoreApprovalKey.create(newAlias, challenge)
        if (!attest) {
            null
        } else {
            if (approvalChain.isEmpty()) throw KeyException.Failed("no_attestation_chain")
            androidKeyEvidenceJson(emptyList(), approvalChain)
        }
    } catch (e: Exception) {
        throw SignatureDeviceKey.mapKeyFailure(e)
    }
}
