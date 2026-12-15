package org.example.pvault.session

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.example.pvault.ffi.itemTemplate
import org.example.pvault.platform.QrCamera
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The editor's one-time-code QR scanner: decoding, the accept/reject decision, permission states. */
class OtpQrTest {
    // Synthetic seed (RFC 6238 test key "12345678901234567890" in base32), never a real one.
    private val seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    private val totp = "otpauth://totp/Example:alice?secret=$seed&issuer=Example&period=30"

    /** A QR code drawn by ZXing's encoder into a camera-like frame decodes back to the same text. */
    @Test
    fun decodesASyntheticQrFrame() {
        val frame = frameWithQr(totp, width = 640, height = 480, size = 300, left = 170, top = 90)
        assertEquals(totp, OtpQr.decode(frame, 640, 480))
    }

    @Test
    fun decodesUnicodeAndLongUris() {
        val uri = "otpauth://totp/%C5%81%C3%B3d%C5%BA:a.kowalska?secret=$seed$seed&issuer=%C5%81%C3%B3d%C5%BA&algorithm=SHA256&digits=8"
        assertEquals(uri, OtpQr.decode(frameWithQr(uri, 800, 600, 400, 200, 100), 800, 600))
    }

    @Test
    fun noQrIsNull() {
        val blank = ByteArray(320 * 240) { 0xFF.toByte() }
        assertNull(OtpQr.decode(blank, 320, 240))
        val noise = java.util.Random(7).let { r -> ByteArray(320 * 240) { r.nextInt(256).toByte() } }
        assertNull(OtpQr.decode(noise, 320, 240))
    }

    /** A scanned TOTP or HOTP URI passes through the core's parser (the one the save uses). */
    @Test
    fun acceptsWhatTheSaveAccepts() {
        assertAccept(totp)
        assertAccept("  $totp\n") // trimmed
        assertAccept("OTPAUTH://TOTP/x?secret=$seed")
        // HOTP: the save stores it (coordinator 2026-11-18), the editor shows no code for it.
        assertAccept("otpauth://hotp/Example:alice?secret=$seed&counter=3")
    }

    @Test
    fun rejectsEverythingElseWithoutEchoingIt() {
        val cases = mapOf(
            "https://example.com/setup?secret=$seed" to OtpQr.NOT_OTP,
            "WIFI:T:WPA;S:home;P:$seed;;" to OtpQr.NOT_OTP,
            seed to OtpQr.NOT_OTP, // a bare setup key: typed, not parsed in the app
            "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SBWFsaWNlGgdFeGFtcGxl" to OtpQr.MIGRATION,
            "otpauth://totp/Steam:alice?secret=$seed&encoder=steam" to OtpQr.STEAM,
            "otpauth://hotp/x?secret=$seed" to OtpQr.unusable("missing_counter"),
            "otpauth://totp/x?issuer=Example" to OtpQr.unusable("missing_secret"),
            "otpauth://totp/x?secret=!!!!" to OtpQr.unusable("bad_base32"),
            "otpauth://totp/x?secret=$seed&algorithm=MD5" to OtpQr.unusable("bad_algorithm"),
            "otpauth://sotp/x?secret=$seed" to OtpQr.unusable("unknown_type"),
            "otpauth:totp" to OtpQr.unusable("malformed"),
        )
        for ((text, expected) in cases) {
            val o = OtpQr.classify(text)
            assertTrue("$expected for a case", o is OtpQr.Outcome.Reject)
            val msg = (o as OtpQr.Outcome.Reject).message
            assertEquals(expected, msg)
            assertFalse("no secret in the message", msg.contains(seed) || msg.contains("Steam:alice") || msg.contains("CjEK"))
        }
    }

    @Test
    fun unusableTextsNameNoContent() {
        for (code in listOf("unknown_type", "missing_secret", "bad_base32", "secret_length", "bad_algorithm", "bad_digits", "bad_period", "missing_counter", "bad_counter", "malformed", "zzz")) {
            assertTrue(OtpQr.unusable(code).startsWith("This one-time-code QR code can't be used: "))
        }
    }

    @Test
    fun acceptNeverPrintsTheUri() {
        val o = OtpQr.classify(totp)
        assertFalse(o.toString().contains(seed))
    }

    /** The validator seam: "unsupported" counts as usable only for an hotp URI. */
    @Test
    fun hotpExceptionIsNarrow() {
        assertTrue(OtpQr.classify("otpauth://totp/x?secret=a") { "unsupported" } is OtpQr.Outcome.Reject)
        assertTrue(OtpQr.classify("otpauth://hotp/x?secret=a") { null } is OtpQr.Outcome.Accept)
    }

    @Test
    fun cameraAccessStates() {
        assertEquals(CameraAccess.GRANTED, CameraAccess.of(granted = true, askedAndDenied = true, showRationale = false))
        // Before asking, Android's rationale flag is false too: that says nothing yet.
        assertEquals(CameraAccess.ASK, CameraAccess.of(granted = false, askedAndDenied = false, showRationale = false))
        assertEquals(CameraAccess.ASK, CameraAccess.of(granted = false, askedAndDenied = false, showRationale = true))
        // Denied once: Android will ask again.
        assertEquals(CameraAccess.ASK, CameraAccess.of(granted = false, askedAndDenied = true, showRationale = true))
        // Denied with "don't ask again" (or by policy): only Settings can allow it.
        assertEquals(CameraAccess.BLOCKED, CameraAccess.of(granted = false, askedAndDenied = true, showRationale = false))
    }

    @Test
    fun streamSizeChoice() {
        val sizes = listOf(4032 to 3024, 1920 to 1080, 1440 to 1080, 1280 to 960, 1280 to 720, 640 to 480, 320 to 240)
        assertEquals(1280 to 720, QrCamera.pickSize(sizes))
        assertEquals(1280 to 960, QrCamera.pickSize(listOf(4032 to 3024, 1280 to 960, 640 to 480)))
        // Never above the PREVIEW class (1920×1080).
        assertNull(QrCamera.pickSize(listOf(4032 to 3024, 2560 to 1440)))
        assertNull(QrCamera.pickSize(emptyList()))
        // Same area: the wider one.
        assertEquals(1200 to 768, QrCamera.pickSize(listOf(960 to 960, 1200 to 768)))
    }

    @Test
    fun previewAspect() {
        val c = QrCamera.Choice("0", 1280, 720, sensorOrientation = 90, afMode = null)
        assertTrue(QrCamera.swapped(0, 90)) // portrait phone, landscape sensor
        assertFalse(QrCamera.swapped(1, 90))
        assertFalse(QrCamera.swapped(0, 0)) // landscape-natural tablet
        assertTrue(QrCamera.swapped(1, 0))
        assertEquals(720f / 1280f, QrCamera.aspect(c, 0), 1e-6f)
        assertEquals(1280f / 720f, QrCamera.aspect(c, 1), 1e-6f)
        assertEquals(720f / 1280f, QrCamera.aspect(c, 2), 1e-6f)
    }

    // --- the editor's one-time-code row ----------------------------------------------------------

    @Test
    fun scannedUriFillsTheRow() {
        // A new login: the template's empty row gets the value.
        val fresh = Drafts.template("login").toMutableList()
        Drafts.fillOtp(fresh, totp)
        val row = fresh.single { it.kind == "otp" }
        assertEquals(totp, row.value)
        assertFalse(row.keep)
        assertTrue(row.concealed)

        // A stored code: replaced in the same field (same id), not added twice.
        val stored = mutableListOf(
            Drafts.Row("username", "Username", "username", false, keep = true),
            Drafts.Row("otp", "One-time code", "otp", true, keep = true),
        )
        Drafts.fillOtp(stored, totp)
        assertEquals(1, stored.count { it.kind == "otp" })
        assertEquals("otp", stored[1].fieldId)
        assertEquals(totp, stored[1].toDraft().value)
        assertFalse(stored[1].toDraft().keep)

        // A login without one: the template's row is added.
        val none = mutableListOf(Drafts.Row("username", "Username", "username", false, keep = true))
        Drafts.fillOtp(none, totp)
        val added = none.last()
        assertEquals(itemTemplate("login").first { it.kind == "otp" }.label, added.label)
        assertNull(added.fieldId)
        assertEquals(totp, added.value)
    }

    @Test
    fun typeInsteadFocusesTheEditableRowOnly() {
        val fresh = Drafts.template("login").toMutableList()
        val i = Drafts.otpRowForTyping(fresh)
        assertEquals(fresh.indexOfFirst { it.kind == "otp" }, i)
        assertEquals(itemTemplate("login").size, fresh.size)

        val none = mutableListOf(Drafts.Row("username", "Username", "username", false, keep = true))
        assertEquals(1, Drafts.otpRowForTyping(none))
        assertEquals("", none[1].value)
        assertNull(none[1].fieldId) // empty and new: not saved (Drafts.draft drops it)

        // A kept stored code is never turned into an empty field (that would delete it on Save).
        val kept = mutableListOf(Drafts.Row("otp", "One-time code", "otp", true, keep = true))
        assertNull(Drafts.otpRowForTyping(kept))
        assertTrue(kept.single().keep)
    }

    // --- placement ------------------------------------------------------------------------------

    @Test
    fun cameraOnlyInTheEditor() {
        val src = listOf("src/main/kotlin", "app/src/main/kotlin").map(::File).first { it.isDirectory }
        val users = src.walk().filter { it.isFile && it.extension == "kt" }
            .filter { f -> f.readText().let { it.contains("QrScanScreen(") || it.contains("QrCamera(") } }
            .map { it.name }.toSet()
        assertEquals(setOf("ItemScreens.kt", "QrScanScreen.kt", "QrCamera.kt"), users)
        for (dir in listOf("autofill", "passkey")) {
            src.resolve("org/example/pvault/$dir").walk().filter { it.isFile }.forEach {
                assertFalse("${it.name} uses the camera", it.readText().contains("CAMERA") || it.readText().contains("camera2"))
            }
        }
        // No log call anywhere near the decoded text.
        for (name in listOf("QrScanScreen.kt", "QrCamera.kt", "OtpQr.kt")) {
            val f = src.walk().first { it.name == name }
            assertFalse("$name logs", Regex("""\bLog\.|println\(|printStackTrace""").containsMatchIn(f.readText()))
        }
        val manifest = listOf("src/main/AndroidManifest.xml", "app/src/main/AndroidManifest.xml").map(::File).first { it.exists() }.readText()
        assertTrue(manifest.contains("""<uses-permission android:name="android.permission.CAMERA" />"""))
        assertTrue(manifest.contains("""<uses-feature android:name="android.hardware.camera" android:required="false" />"""))
    }

    private fun assertAccept(uri: String) {
        val o = OtpQr.classify(uri)
        assertTrue("accepted", o is OtpQr.Outcome.Accept)
        assertEquals(uri.trim(), (o as OtpQr.Outcome.Accept).uri)
    }

    /** A white frame with a black-on-white QR code of [text] at ([left], [top]), as a camera Y plane. */
    private fun frameWithQr(text: String, width: Int, height: Int, size: Int, left: Int, top: Int): ByteArray {
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
        val frame = ByteArray(width * height) { 0xF0.toByte() }
        for (y in 0 until m.height) for (x in 0 until m.width) {
            frame[(top + y) * width + left + x] = (if (m[x, y]) 0x10 else 0xF0).toByte()
        }
        return frame
    }
}
