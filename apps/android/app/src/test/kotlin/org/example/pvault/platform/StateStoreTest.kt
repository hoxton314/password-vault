package org.example.pvault.platform

import java.nio.file.Files
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StateStoreTest {
    private fun store() = StateStore(Files.createTempDirectory("pvault-store").toFile())

    @Test
    fun roundTripsEveryRecordAndWipes() {
        val s = store()
        assertNull(s.deviceState)
        s.deviceState = byteArrayOf(1, 2, 3)
        s.quickUnlock = byteArrayOf(9)
        s.device = DeviceRecord("pvault.device.ab", "Pixel", UserAuthMode.BIOMETRIC, quickUnlock = true)
        val idx = listOf(
            IndexEntry("I1", "Title ż", "alice", true, "com.example", "android_app", listOf("aa".repeat(32), "bb".repeat(32))),
            IndexEntry("I2", "Web", "bob", false, "https://example.com/", "", emptyList()),
        )
        s.identities = idx
        assertArrayEquals(byteArrayOf(1, 2, 3), s.deviceState)
        s.deviceState = byteArrayOf(4) // atomic replace
        assertArrayEquals(byteArrayOf(4), s.deviceState)
        assertEquals(DeviceRecord("pvault.device.ab", "Pixel", UserAuthMode.BIOMETRIC, true), s.device)
        assertEquals(idx, s.identities)
        s.quickUnlock = null
        assertNull(s.quickUnlock)
        s.wipe()
        assertNull(s.deviceState)
        assertNull(s.device)
        assertTrue(s.identities.isEmpty())
    }

    @Test
    fun pendingDeviceKeyRoundTripsAndWipeForgetsIt() {
        val s = store()
        assertNull(s.pendingDeviceKey)
        s.pendingDeviceKey = PendingDeviceKey("pvault.device.0102", 1_000L)
        assertEquals(PendingDeviceKey("pvault.device.0102", 1_000L), s.pendingDeviceKey)
        s.pendingDeviceKey = null
        assertNull(s.pendingDeviceKey)
        assertNull(PendingDeviceKey.decode("pvault.device.0102"))
        assertNull(PendingDeviceKey.decode("pvault.device.0102 soon"))
        s.pendingDeviceKey = PendingDeviceKey("pvault.device.0304", 2_000L)
        s.wipe()
        assertNull(s.pendingDeviceKey)
    }

    @Test
    fun corruptFilesReadAsAbsent() {
        val dir = Files.createTempDirectory("pvault-store").toFile()
        java.io.File(dir, StateStore.IDENTITIES).writeBytes(byteArrayOf(0, 0, 0, 9))
        java.io.File(dir, StateStore.DEVICE).writeBytes(byteArrayOf(1))
        val s = StateStore(dir)
        assertTrue(s.identities.isEmpty())
        assertNull(s.device)
    }
}
