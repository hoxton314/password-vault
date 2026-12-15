package org.example.pvault.platform

import android.content.pm.PackageManager
import java.security.MessageDigest

/** An app's signing identity for the matcher (url-matching §6 "Android apps", §7.2). */
data class AppIdentity(
    val packageName: String,
    /** SHA-256 of the current signing certificate(s). */
    val signers: List<ByteArray>,
    /** SHA-256 of past certificates in the APK v3 rotation lineage (single signer only). */
    val lineage: List<ByteArray>,
    /**
     * The installer the install session *claimed* (`installingPackageName`), for the pin prompt
     * (DC-33). `adb install -i com.android.vending` sets it to anything, so it is never proof.
     */
    val installer: String?,
    /** Who actually started the install (`initiatingPackageName`, set by the system). P78B-9. */
    val initiator: String? = null,
    /** Who asked the initiator to install it, when reported (`originatingPackageName`). */
    val originator: String? = null,
    /** The app's label as it reports it (attacker-chosen; shown next to the package only). */
    val label: String? = null,
)

object AppSigners {
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    /** Reads the package's signing info; `null` if the package can't be seen. */
    fun of(pm: PackageManager, packageName: String): AppIdentity? = try {
        val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val si = info.signingInfo ?: return null
        val current = si.apkContentsSigners.map { sha256(it.toByteArray()) }
        val lineage = if (si.hasMultipleSigners()) {
            emptyList()
        } else {
            si.signingCertificateHistory.map { sha256(it.toByteArray()) }
                .filter { h -> current.none { it.contentEquals(h) } }
        }
        val source = runCatching { pm.getInstallSourceInfo(packageName) }.getOrNull()
        val label = runCatching { pm.getApplicationLabel(info.applicationInfo!!).toString() }.getOrNull()
        AppIdentity(
            packageName, current, lineage,
            installer = source?.installingPackageName,
            initiator = source?.initiatingPackageName,
            originator = runCatching { source?.originatingPackageName }.getOrNull(),
            label = label,
        )
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }

    /** Installers the owner expects (DC-33: warn plainly for anything else). */
    val EXPECTED_INSTALLERS = setOf("com.android.vending")

    /**
     * The pin prompt's text (url-matching §5 rule 4, DC-33, review P78B-9). It warns when either the
     * claimed installer or the system-recorded initiator is unexpected or unknown, shows both, and
     * says plainly that neither proves the app is genuine: what gets pinned is the certificate.
     */
    fun pinPrompt(app: AppIdentity, digestsHex: List<String>): String {
        val installer = app.installer ?: "unknown"
        val initiator = app.initiator ?: "unknown"
        val name = app.label?.takeIf { it.isNotBlank() && it != app.packageName }?.let { "\"$it\" (${app.packageName})" }
            ?: app.packageName
        val sb = StringBuilder()
        sb.append("Remember $name by its signing certificate, so a different app with the same name gets nothing later.\n\n")
        sb.append("Certificate SHA-256:\n").append(digestsHex.joinToString("\n")).append("\n\n")
        sb.append("Install record (as Android reports it; this is not proof the app is genuine):\n")
        sb.append("Installer claimed: $installer\n")
        sb.append("Install started by: $initiator")
        app.originator?.let { sb.append("\nOn behalf of: $it") }
        if (installerWarning(app)) {
            sb.append("\n\n⚠ This doesn't look like a Google Play install. If you didn't install this app yourself on purpose, don't pin it.")
        }
        sb.append("\n\nPin only if this is the app you meant to sign in to.")
        return sb.toString()
    }

    /** Warn unless both the claimed installer and the actual initiator are expected. */
    fun installerWarning(app: AppIdentity): Boolean =
        app.installer !in EXPECTED_INSTALLERS || app.initiator !in EXPECTED_INSTALLERS
}
