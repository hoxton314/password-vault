package org.example.pvault.platform

import org.example.pvault.ffi.AppPlatform
import org.example.pvault.ffi.ClientInfo
import org.example.pvault.ffi.Endpoint
import org.example.pvault.ffi.KeyException
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.TrustedSetStore
import org.example.pvault.ffi.VaultClient
import org.example.pvault.review.SyntheticState
import org.example.pvault.session.VaultSession
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.xml.parsers.DocumentBuilderFactory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.w3c.dom.Element

/**
 * D95: the app's [TrustedSetStore] ([TrustedSetFile]) over [StateStore]. The bytes are synthetic
 * and opaque to the app (the core tags and checks them), so any bytes do here.
 */
class TrustedSetFileTest {
    private fun dir(): File = Files.createTempDirectory("pvault-trust").toFile()

    private val blobA = "pvault-tag v1 synthetic-a\n{}".encodeToByteArray()
    private val blobB = "pvault-tag v1 synthetic-b\n{\"k\":[]}".encodeToByteArray()

    @Test
    fun aMissingFileLoadsAsNull() {
        val t = TrustedSetFile(StateStore(dir()))
        assertNull(t.load())
    }

    @Test
    fun roundTripsTheBytesUnchanged() {
        val d = dir()
        TrustedSetFile(StateStore(d)).save(blobA)
        // A new store over the same directory (a new process) reads the same bytes.
        assertArrayEquals(blobA, TrustedSetFile(StateStore(d)).load())
        assertArrayEquals(blobA, File(d, StateStore.TRUSTED_SET).readBytes())
    }

    @Test
    fun saveReplacesAtomicallyAndLeavesNoTempFile() {
        val d = dir()
        val t = TrustedSetFile(StateStore(d))
        t.save(blobA)
        t.save(blobB)
        assertArrayEquals(blobB, t.load())
        assertEquals(listOf(StateStore.TRUSTED_SET), d.list()!!.toList())
    }

    @Test
    fun aFailedWriteThrowsKeyFailedAndKeepsThePreviousSet() {
        val d = dir()
        val t = TrustedSetFile(StateStore(d))
        t.save(blobA)
        // The temp file can't be made (a directory is in its place; works as root too).
        File(d, "${StateStore.TRUSTED_SET}.tmp").mkdir()
        try {
            t.save(blobB)
            fail("save should fail")
        } catch (e: KeyException.Failed) {
            assertTrue(e.detail, e.detail.startsWith("trusted_set_write: "))
        }
        assertArrayEquals(blobA, t.load()) // never a torn or half-replaced set
    }

    @Test
    fun aFailedRenameThrowsKeyFailed() {
        val d = dir()
        // The target is a non-empty directory: the rename can't replace it.
        File(d, StateStore.TRUSTED_SET).mkdir()
        File(File(d, StateStore.TRUSTED_SET), "x").writeBytes(ByteArray(1))
        try {
            TrustedSetFile(StateStore(d)).save(blobA)
            fail("save should fail")
        } catch (e: KeyException.Failed) {
            assertTrue(e.detail, e.detail.startsWith("trusted_set_write: "))
        }
    }

    @Test
    fun anUnreadableSetThrowsKeyFailedNotNull() {
        val d = dir()
        File(d, StateStore.TRUSTED_SET).mkdir() // exists, can't be read as a file
        try {
            TrustedSetFile(StateStore(d)).load()
            fail("load should fail")
        } catch (e: KeyException.Failed) {
            assertTrue(e.detail, e.detail.startsWith("trusted_set_read: "))
        }
    }

    @Test
    fun signOutWipeDeletesTheSetAndAnyTempFile() {
        val d = dir()
        val s = StateStore(d)
        val t = TrustedSetFile(s)
        t.save(blobA)
        File(d, "${StateStore.TRUSTED_SET}.tmp").writeBytes(blobB) // left by an interrupted write
        s.deviceState = byteArrayOf(1)
        s.wipe() // VaultSession.forgetDevice (sign-out, revocation, invalidated key)
        assertNull(t.load())
        assertFalse(File(d, StateStore.TRUSTED_SET).exists())
        assertFalse(File(d, "${StateStore.TRUSTED_SET}.tmp").exists())
        assertTrue(d.list()!!.isEmpty())
    }

    /**
     * The FFI accepts the app's store on a real client (host `libpvault_ffi.so`) and clears it
     * again; a locked client never calls it (the core uses it only while unlocked, with the `KEK`).
     */
    @Test
    fun aRealClientTakesTheStoreAndLeavesItAloneWhileLocked() {
        val calls = mutableListOf<String>()
        val d = dir()
        val file = TrustedSetFile(StateStore(d))
        val spy = object : TrustedSetStore {
            override fun load(): ByteArray? = file.load().also { calls += "load" }
            override fun save(bytes: ByteArray) = file.save(bytes).also { calls += "save" }
        }
        val device = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val endpoint = Endpoint.production(VpnRouteCheck { null })
        val client = VaultClient(
            endpoint, ClientInfo(AppPlatform.ANDROID, VaultSession.APP_VERSION),
            SyntheticState.deviceState(device.public as ECPublicKey),
            SignatureDeviceKey({ device.private }, { device.public }),
        )
        try {
            client.setTrustedSetStore(spy)
            try {
                runBlocking { client.effectivePolicy() }
                fail("a locked client has no policy")
            } catch (_: PvaultException) {
            }
            assertTrue(calls.toString(), calls.isEmpty())
            assertTrue(d.list()!!.isEmpty())
            client.setTrustedSetStore(null)
        } finally {
            client.destroy()
            endpoint.destroy()
        }
    }

    /**
     * The set's file lives in `noBackupFilesDir`, and the backup rules exclude the whole app data
     * (domain `root`, which holds `no_backup/`) from cloud backup and device transfer; the
     * manifest turns backup off and points at those rules.
     */
    @Test
    fun backupRulesCoverTheTrustedSetFile() {
        val app = File("src/main/kotlin/org/example/pvault/PvaultApp.kt").readText()
        assertTrue(app.contains("StateStore(File(noBackupFilesDir, \"pvault\"))"))

        val manifest = File("src/main/AndroidManifest.xml").readText()
        assertTrue(manifest.contains("android:allowBackup=\"false\""))
        assertTrue(manifest.contains("android:fullBackupContent=\"false\""))
        assertTrue(manifest.contains("android:dataExtractionRules=\"@xml/data_extraction_rules\""))

        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(File("src/main/res/xml/data_extraction_rules.xml"))
        for (section in listOf("cloud-backup", "device-transfer")) {
            val el = doc.getElementsByTagName(section).item(0) as Element
            val excludes = el.getElementsByTagName("exclude")
            val pairs = (0 until excludes.length).map {
                val e = excludes.item(it) as Element
                e.getAttribute("domain") to e.getAttribute("path")
            }
            assertTrue("$section excludes root", ("root" to ".") in pairs)
            assertTrue("$section excludes file", ("file" to ".") in pairs)
            assertEquals("$section includes nothing", 0, el.getElementsByTagName("include").length)
        }
    }
}
