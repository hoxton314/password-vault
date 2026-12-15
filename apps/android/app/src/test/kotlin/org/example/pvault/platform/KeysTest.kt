package org.example.pvault.platform

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import org.example.pvault.ffi.KeyException
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.androidBootId
import org.example.pvault.ffi.checkLocalUnlock
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** The platform key adapters with JDK keys standing in for the Keystore (same JCA code paths). */
class KeysTest {
    private val aes = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test
    fun localUnlockWrapRoundTripWithAad() {
        val key = ByteArray(32) { it.toByte() }
        val copy = key.copyOf()
        val aad = "pvault/v1/local-unlock".toByteArray()
        val wrapped = CipherKeyWrapper(CipherKeyWrapper.encryptCipher(aes)).wrap(key, aad)
        assertTrue("the caller's copy is overwritten", key.all { it == 0.toByte() })
        assertEquals(12 + 32 + 16, wrapped.size)
        val iv = WrapFormat.iv(wrapped)
        val back = CipherKeyWrapper(CipherKeyWrapper.decryptCipher(aes, iv)).unwrap(wrapped, aad)
        assertArrayEquals(copy, back)
        // Another AAD (another account/boot/expiry) does not open.
        try {
            CipherKeyWrapper(CipherKeyWrapper.decryptCipher(aes, iv)).unwrap(wrapped, "other".toByteArray())
            fail()
        } catch (e: KeyException.Failed) {
            assertEquals("decrypt_failed", e.detail)
        }
        // A cipher for another IV refuses before decrypting.
        try {
            CipherKeyWrapper(CipherKeyWrapper.decryptCipher(aes, ByteArray(12))).unwrap(wrapped, aad)
            fail()
        } catch (e: KeyException.Failed) {
            assertEquals("iv_mismatch", e.detail)
        }
    }

    @Test
    fun wrapFormatRejectsShortInput() {
        try {
            WrapFormat.iv(ByteArray(12))
            fail()
        } catch (_: KeyException.Failed) {
        }
    }

    @Test
    fun keystoreFailuresMapToKeyErrors() {
        // A closed time-bound window is KeyError.NotAuthenticated (no detail-string matching).
        val lapse = SignatureDeviceKey.mapKeyFailure(UserNotAuthenticatedException())
        assertTrue(lapse is KeyException.NotAuthenticated)
        assertTrue(isDeviceAuthLapse(lapse))
        assertTrue(SignatureDeviceKey.mapKeyFailure(KeyPermanentlyInvalidatedException()) is KeyException.Invalidated)
        assertTrue(isDeviceAuthLapse(PvaultException.DeviceKey("key_not_authenticated", "detail")))
        // The old detail text means nothing any more; only the code counts.
        assertFalse(isDeviceAuthLapse(PvaultException.DeviceKey("key_failed", "user_not_authenticated")))
        assertFalse(isDeviceAuthLapse(KeyException.Failed("user_not_authenticated")))
        assertFalse(isDeviceAuthLapse(PvaultException.DeviceKey("key_cancelled", "cancelled")))
    }

    @Test
    fun jdkKeyBehindTheDeviceKeyAdapterSigns() {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val k = SignatureDeviceKey({ pair.private }, { pair.public })
        val sig = k.sign("m".toByteArray())
        assertEquals(0x30, sig[0].toInt()) // DER, as the Keystore returns it
        assertArrayEquals(pair.public.encoded, k.publicKey())
    }

    @Test
    fun bootIdsAndLocalUnlockPolicyThroughTheFfi() {
        assertEquals(258u, BootId.bootCount(258))
        assertEquals(0u, BootId.bootCount(-1))
        val b = androidBootId(258u)
        assertEquals(16, b.size)
        assertTrue(b.copyOfRange(0, 12).all { it == 0.toByte() })
        assertEquals(1, b[14].toInt())
        assertEquals(2, b[15].toInt())
        val c = checkLocalUnlock(byteArrayOf(1, 2, 3), b, 0uL)
        assertFalse(c.usable)
        assertEquals("malformed", c.reason)
    }
}
