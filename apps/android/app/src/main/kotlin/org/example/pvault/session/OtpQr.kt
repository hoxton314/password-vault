package org.example.pvault.session

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.totpFromUri

/**
 * The editor's "Scan one-time code QR" (PLAN §4 "QR scan on mobile"), the platform-free part: QR
 * decoding (ZXing core, Apache-2.0) of a camera frame's luminance, and the decision whether the
 * decoded text may fill the editor's one-time-code field. The decoded text is a **secret** (it holds
 * the OTP seed): nothing here logs it, keeps it or puts it into an error text.
 */
object OtpQr {
    /** What a decoded QR code means for the editor. */
    sealed interface Outcome {
        /** A URI the editor's save accepts (`otpauth://totp/…` or `otpauth://hotp/…`). */
        class Accept(val uri: String) : Outcome {
            override fun toString() = "Accept(<redacted>)" // never the secret, even in a debugger dump
        }

        /** Not usable: [message] says why without echoing the content. */
        data class Reject(val message: String) : Outcome
    }

    /**
     * Whether [uri] is a one-time-code URI the editor's save accepts, through the core's otpauth
     * parsing (`totpFromUri`, which runs `parse_otpauth_uri`, the parser `updateItem` / `createItem`
     * use). `null` = usable, else the core's stable error code. `totpFromUri` answers a parsed HOTP
     * URI with `unsupported` (it only computes TOTP codes); the save stores HOTP, so that counts as
     * usable when the URI's type is `hotp` (coordinator 2026-11-18: same as iOS). The computed code
     * is dropped at once.
     */
    val coreValidator: (String) -> String? = { uri ->
        try {
            totpFromUri(uri, (System.currentTimeMillis() / 1000).toULong())
            null
        } catch (e: PvaultException.InvalidInput) {
            if (e.code == "unsupported" && uri.regionMatches(0, HOTP_PREFIX, 0, HOTP_PREFIX.length, ignoreCase = true)) null
            else e.code
        } catch (_: Exception) {
            "invalid" // any other library error: not usable, and nothing of it is shown
        }
    }

    private const val HOTP_PREFIX = "otpauth://hotp/"

    /** The decision for a decoded text. [validate] is [coreValidator] in the app (a seam for tests). */
    fun classify(text: String, validate: (String) -> String? = coreValidator): Outcome {
        val t = text.trim()
        if (t.startsWith("otpauth-migration:", ignoreCase = true)) return Outcome.Reject(MIGRATION)
        if (!t.startsWith("otpauth:", ignoreCase = true)) return Outcome.Reject(NOT_OTP)
        return when (val code = validate(t)) {
            null -> Outcome.Accept(t)
            "unsupported_encoder" -> Outcome.Reject(STEAM)
            else -> Outcome.Reject(unusable(code))
        }
    }

    const val NOT_OTP = "This QR code isn't a one-time-code setup code (otpauth://). Nothing was filled."
    const val MIGRATION =
        "This is an authenticator export (otpauth-migration://), which isn't supported. " +
            "Show each account's own setup QR code instead."
    const val STEAM = "Steam Guard codes (encoder=steam) aren't supported."

    /** Text for a core error code of an `otpauth://` URI (crates/pvault-core `OtpUriError`/`OtpError`). */
    fun unusable(code: String): String = "This one-time-code QR code can't be used: " + when (code) {
        "unknown_type" -> "only TOTP and HOTP codes are supported."
        "missing_secret" -> "it has no secret."
        "bad_base32", "secret_length" -> "its secret isn't valid."
        "bad_algorithm" -> "its algorithm isn't SHA-1, SHA-256 or SHA-512."
        "bad_digits" -> "its number of digits isn't supported."
        "bad_period" -> "its period isn't supported."
        "missing_counter", "bad_counter" -> "its HOTP counter is missing or invalid."
        else -> "it isn't a well-formed otpauth:// link."
    }

    private val hints = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))

    /**
     * Decodes a QR code from an 8-bit luminance image (a camera frame's Y plane, row stride
     * [width]). `null` when no QR code is found. QR finder patterns work at any rotation, so the
     * frame needs no turning.
     */
    fun decode(luma: ByteArray, width: Int, height: Int): String? {
        val source = PlanarYUVLuminanceSource(luma, width, height, 0, 0, width, height, false)
        return try {
            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), hints).text
        } catch (_: NotFoundException) {
            null
        } catch (_: ReaderException) {
            null // checksum / format errors: a partly seen code, try the next frame
        }
    }
}

/** The camera permission as the scanner sees it (pure, so it is unit-tested). */
enum class CameraAccess {
    /** Granted: the camera runs. */
    GRANTED,

    /** Not granted, may ask: the rationale and "Allow camera". */
    ASK,

    /** Denied, and Android won't show its prompt again: how to allow it in Settings. */
    BLOCKED,
    ;

    companion object {
        /**
         * [granted] = `checkSelfPermission`; [askedAndDenied] = the last request in this screen
         * came back denied; [showRationale] = `shouldShowRequestPermissionRationale`. Android
         * answers "don't show the prompt" by denying at once with no rationale flag, so a denied
         * request without the flag means "blocked" (before any request the flag is false too, so
         * that alone says nothing).
         */
        fun of(granted: Boolean, askedAndDenied: Boolean, showRationale: Boolean): CameraAccess = when {
            granted -> GRANTED
            askedAndDenied && !showRationale -> BLOCKED
            else -> ASK
        }
    }
}
