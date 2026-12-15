package org.example.pvault.platform

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import org.example.pvault.ffi.AttestationSource
import org.example.pvault.ffi.DeviceKey
import org.example.pvault.ffi.KeyException
import org.example.pvault.ffi.androidKeyEvidenceJson
import java.security.InvalidKeyException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** The Android Keystore provider name. */
internal const val ANDROID_KEYSTORE = "AndroidKeyStore"

/**
 * How the device's keys are bound to the user (crypto §8.1, D42): strong biometrics where the
 * phone has them, else the screen-lock credential (no biometric binding; no quick unlock then).
 */
enum class UserAuthMode { BIOMETRIC, DEVICE_CREDENTIAL }

/**
 * True when a library error means "show the biometric prompt again, then retry": the device key's
 * time-bound window closed (`KeyError.NotAuthenticated`, reaching the app again as
 * `PvaultException.DeviceKey("key_not_authenticated")`). Never a reason to delete anything.
 */
fun isDeviceAuthLapse(e: Throwable): Boolean = when (e) {
    is org.example.pvault.ffi.PvaultException.DeviceKey -> e.code == "key_not_authenticated"
    is KeyException.NotAuthenticated -> true
    else -> false
}

/**
 * A [DeviceKey] over any JCA P-256 key pair: the public key as SPKI DER (`getEncoded()`), signatures
 * as `SHA256withECDSA` DER (the library converts to P1363 low-S and verifies before sending). Platform
 * failures become [KeyException]s; nothing secret is ever in a message.
 */
open class SignatureDeviceKey(
    private val privateKey: () -> PrivateKey,
    private val publicKey: () -> PublicKey,
) : DeviceKey {
    override fun publicKey(): ByteArray = publicKey.invoke().encoded

    override fun sign(message: ByteArray): ByteArray = try {
        Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey())
            update(message)
            sign()
        }
    } catch (e: Exception) {
        throw mapKeyFailure(e)
    }

    companion object {
        /** Keystore exceptions → the FFI's key errors. */
        fun mapKeyFailure(e: Throwable): KeyException = when (e) {
            is KeyException -> e
            is UserNotAuthenticatedException -> KeyException.NotAuthenticated()
            is KeyPermanentlyInvalidatedException -> KeyException.Invalidated()
            is InvalidKeyException -> KeyException.Failed("invalid_key: ${e.javaClass.simpleName}")
            is java.security.UnrecoverableKeyException -> KeyException.Invalidated()
            else -> KeyException.Failed("key_failed: ${e.javaClass.simpleName}")
        }
    }
}

/**
 * The device's `DeviceSignKP` in the Android Keystore (crypto §8.1): EC P-256, `PURPOSE_SIGN`,
 * `DIGEST_SHA256`, StrongBox if present else TEE, non-exportable, user authentication required with a
 * **time-bound** window of [AUTH_WINDOW_S] seconds after a strong-biometric prompt (D42), invalidated
 * when the enrolled biometrics change. Without biometrics: the screen-lock credential instead.
 */
class KeystoreDeviceKey(val alias: String) : SignatureDeviceKey(
    privateKey = { keyStore().getKey(alias, null) as? PrivateKey ?: throw KeyException.Invalidated() },
    publicKey = { keyStore().getCertificate(alias)?.publicKey ?: throw KeyException.Invalidated() },
) {
    /** Whether a signature would go through now (the time-bound window is open). No prompt. */
    fun isAuthorized(): Boolean = try {
        Signature.getInstance("SHA256withECDSA").initSign(
            keyStore().getKey(alias, null) as? PrivateKey ?: return false,
        )
        true
    } catch (_: UserNotAuthenticatedException) {
        false
    } catch (_: Exception) {
        false
    }

    /** The key exists and has not been invalidated (biometric enrolment change). */
    fun isUsable(): Boolean = try {
        Signature.getInstance("SHA256withECDSA").initSign(
            keyStore().getKey(alias, null) as? PrivateKey ?: return false,
        )
        true
    } catch (_: UserNotAuthenticatedException) {
        true
    } catch (_: Exception) {
        false
    }

    companion object {
        /**
         * `T` of crypto §8.1 (OPEN for Phase 8, chosen here): 15 minutes. One prompt at unlock covers
         * the login and the 5-minute token refreshes (api.md §4.8) for a normal session; after that a
         * refresh in the foreground asks for the fingerprint again (VaultSession). The app locks after
         * 1 minute in the background (D22) anyway, which is the tighter bound in practice.
         */
        const val AUTH_WINDOW_S = 900

        /**
         * Makes a fresh key under a new alias. With [attestationChallenge] (D92 Q-A: the row-71
         * challenge of an enrolment, or a row-69 request's `op` challenge) its Key Attestation
         * carries that challenge ([chainOf]); the server accepts a chain only with the challenge of
         * the request that registers the key (crypto §26.11 check 5).
         */
        fun create(alias: String, mode: UserAuthMode, attestationChallenge: ByteArray? = null): KeystoreDeviceKey {
            fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(
                    AUTH_WINDOW_S,
                    if (mode == UserAuthMode.BIOMETRIC) KeyProperties.AUTH_BIOMETRIC_STRONG
                    else KeyProperties.AUTH_DEVICE_CREDENTIAL,
                )
                .setInvalidatedByBiometricEnrollment(mode == UserAuthMode.BIOMETRIC)
                .setIsStrongBoxBacked(strongBox)
                .apply { if (attestationChallenge != null) setAttestationChallenge(attestationChallenge) }
                .build()
            generateWithStrongBoxFallback { strongBox ->
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
                    initialize(spec(strongBox))
                    generateKeyPair()
                }
            }
            return KeystoreDeviceKey(alias)
        }

        /** The Keystore certificate chain of [alias] (DER, leaf first); empty if there is none. */
        fun chainOf(alias: String): List<ByteArray> =
            keyStore().getCertificateChain(alias)?.map { it.encoded } ?: emptyList()
    }
}

/**
 * The library's [AttestationSource] for attesting this phone by replacing its device key (api row
 * 69 with `device_key`, D92 Q-A): called with the request's `op` challenge, it makes the new key
 * under [newAlias] with that attestation challenge and returns its `android-key` evidence. The
 * library then reads the new key through a [KeystoreDeviceKey] of the same alias.
 */
class NewDeviceKeySource(private val newAlias: String, private val mode: UserAuthMode) : AttestationSource {
    override fun evidence(challenge: ByteArray): String? = try {
        KeystoreDeviceKey.create(newAlias, mode, challenge)
        val chain = KeystoreDeviceKey.chainOf(newAlias)
        if (chain.isEmpty()) throw KeyException.Failed("no_attestation_chain")
        androidKeyEvidenceJson(chain, null)
    } catch (e: Exception) {
        throw SignatureDeviceKey.mapKeyFailure(e)
    }
}

/** Runs [gen] with StrongBox first and falls back to the TEE when the phone has no StrongBox. */
internal fun <T> generateWithStrongBoxFallback(gen: (Boolean) -> T): T = try {
    gen(true)
} catch (_: StrongBoxUnavailableException) {
    gen(false)
} catch (e: java.security.ProviderException) {
    // Some devices report a missing StrongBox as a generic ProviderException.
    if (e is StrongBoxUnavailableException) throw e
    gen(false)
}

internal fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

/** Deletes a Keystore entry if it exists. */
fun deleteKey(alias: String) {
    runCatching { keyStore().deleteEntry(alias) }
}
