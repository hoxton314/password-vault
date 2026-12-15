package org.example.pvault.platform

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import org.example.pvault.ffi.KeyException
import org.example.pvault.ffi.LocalKeyWrapper
import java.security.Key
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The `platform_wrap` of crypto §8.3 on Android: `IV (12) ‖ AES-256-GCM(LocalWrapKey) ‖ tag (16)`,
 * with the library's AD as the GCM AAD. Pure helpers, so the format is unit-tested.
 */
object WrapFormat {
    const val IV_LEN = 12
    const val TAG_BITS = 128

    fun join(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size == IV_LEN) { "GCM IV is 12 bytes" }
        return iv + ciphertext
    }

    /** The IV at the front of a wrap (from `checkLocalUnlock(...).platformWrap`). */
    fun iv(wrapped: ByteArray): ByteArray {
        if (wrapped.size <= IV_LEN) throw KeyException.Failed("malformed_wrap")
        return wrapped.copyOfRange(0, IV_LEN)
    }

    fun ciphertext(wrapped: ByteArray): ByteArray {
        if (wrapped.size <= IV_LEN) throw KeyException.Failed("malformed_wrap")
        return wrapped.copyOfRange(IV_LEN, wrapped.size)
    }
}

/**
 * A [LocalKeyWrapper] over one already-initialised (and, on a device, already biometric-authenticated)
 * AES-GCM [Cipher]: encrypt mode for `sealLocalUnlock`, decrypt mode with the stored IV for
 * `quickUnlock`. Single use, like the Keystore operation behind it.
 */
class CipherKeyWrapper(private val cipher: Cipher) : LocalKeyWrapper {
    override fun wrap(key: ByteArray, aad: ByteArray): ByteArray = try {
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(key)
        WrapFormat.join(cipher.iv, ct)
    } catch (e: Exception) {
        throw SignatureDeviceKey.mapKeyFailure(e)
    } finally {
        key.fill(0)
    }

    override fun unwrap(wrapped: ByteArray, aad: ByteArray): ByteArray = try {
        if (!cipher.iv.contentEquals(WrapFormat.iv(wrapped))) throw KeyException.Failed("iv_mismatch")
        cipher.updateAAD(aad)
        cipher.doFinal(WrapFormat.ciphertext(wrapped))
    } catch (e: javax.crypto.AEADBadTagException) {
        throw KeyException.Failed("decrypt_failed")
    } catch (e: Exception) {
        throw SignatureDeviceKey.mapKeyFailure(e)
    }

    companion object {
        fun encryptCipher(key: Key): Cipher =
            Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }

        fun decryptCipher(key: Key, iv: ByteArray): Cipher =
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(WrapFormat.TAG_BITS, iv))
            }
    }
}

/**
 * `DeviceUnlockKey` of crypto §8.3: Keystore AES-256-GCM, per-use strong biometric
 * (`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`), invalidated by a biometric
 * enrolment change, usable only while the phone is unlocked, StrongBox if present. Each Cipher it
 * hands out must go through `BiometricPrompt.CryptoObject` before the library uses it.
 */
object LocalUnlockKey {
    const val ALIAS = "pvault.local-unlock"

    private fun create(): SecretKey = generateWithStrongBoxFallback { strongBox ->
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
            init(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setUserAuthenticationRequired(true)
                    .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    .setInvalidatedByBiometricEnrollment(true)
                    .setUnlockedDeviceRequired(true)
                    .setIsStrongBoxBacked(strongBox)
                    .build(),
            )
            generateKey()
        }
    }

    private fun key(): SecretKey? = keyStore().getKey(ALIAS, null) as? SecretKey

    /** An encrypt Cipher for a new record; a fresh key if the old one was invalidated or is missing. */
    fun encryptCipher(): Cipher {
        val existing = key()
        if (existing != null) {
            try {
                return CipherKeyWrapper.encryptCipher(existing)
            } catch (_: KeyPermanentlyInvalidatedException) {
                deleteKey(ALIAS)
            }
        }
        return CipherKeyWrapper.encryptCipher(create())
    }

    /**
     * A decrypt Cipher for the record whose IV is [iv]. Throws [KeyException.Invalidated] when the
     * key is gone or invalidated: delete the record and ask for the master password.
     */
    fun decryptCipher(iv: ByteArray): Cipher {
        val k = key() ?: throw KeyException.Invalidated()
        return try {
            CipherKeyWrapper.decryptCipher(k, iv)
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteKey(ALIAS)
            throw KeyException.Invalidated()
        }
    }

    fun delete() = deleteKey(ALIAS)
}
