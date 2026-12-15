package org.example.pvault.platform

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException

/**
 * What the app keeps on the phone (D3, brief "allowed on device"), all in app-private
 * `noBackupFilesDir/pvault/` (no backup, no device transfer, `allowBackup=false`):
 *
 * - `device-state.bin`: the library's opaque `DeviceState` (non-secret + a KEK-wrapped blob),
 * - `quick-unlock.bin`: the hardware-wrapped local unlock record (crypto §8.3),
 * - `device.bin`: this enrolment's [DeviceRecord] (key alias, name, auth mode; no secret),
 * - `identities.bin`: the D20 inline-suggestion index (site/app + username, no secret),
 * - `autofill-prompt.flag`: empty marker, "show the set-autofill-service screen once" (set at
 *   enrolment, removed when shown; M-Android "Set autofill service", orchestrator 2026-11-18),
 * - `trusted-keys.bin`: this account's trusted key set (D88, crypto §8.2; D95), opaque bytes that
 *   the core `KEK`-tags and checks; stored as handed over, never read or edited here
 *   ([TrustedSetFile]).
 *
 * Writes are atomic (temp file + rename). Plain `java.io`, so it is unit-tested on the JVM.
 */
class StateStore(private val dir: File) {
    init {
        dir.mkdirs()
    }

    private fun file(name: String) = File(dir, name)

    private fun write(name: String, bytes: ByteArray) {
        val tmp = File(dir, "$name.tmp")
        tmp.outputStream().use {
            it.write(bytes)
            it.fd.sync()
        }
        if (!tmp.renameTo(file(name))) throw IOException("could not replace $name")
    }

    private fun read(name: String): ByteArray? = file(name).takeIf { it.isFile }?.readBytes()

    private fun delete(name: String) {
        file(name).delete()
    }

    var deviceState: ByteArray?
        get() = read(DEVICE_STATE)
        set(v) = if (v == null) delete(DEVICE_STATE) else write(DEVICE_STATE, v)

    var quickUnlock: ByteArray?
        get() = read(QUICK_UNLOCK)
        set(v) = if (v == null) delete(QUICK_UNLOCK) else write(QUICK_UNLOCK, v)

    var device: DeviceRecord?
        get() = read(DEVICE)?.let { runCatching { DeviceRecord.decode(it) }.getOrNull() }
        set(v) = if (v == null) delete(DEVICE) else write(DEVICE, v.encode())

    var identities: List<IndexEntry>
        get() = read(IDENTITIES)?.let { runCatching { IndexEntry.decodeAll(it) }.getOrNull() } ?: emptyList()
        set(v) = if (v.isEmpty()) delete(IDENTITIES) else write(IDENTITIES, IndexEntry.encodeAll(v))

    /** The one-time "make Password Vault your autofill" screen is still to be shown. */
    var autofillPromptPending: Boolean
        get() = file(AUTOFILL_PROMPT).isFile
        set(v) = if (v) write(AUTOFILL_PROMPT, ByteArray(0)) else delete(AUTOFILL_PROMPT)

    /** The Keystore alias of this phone's registered approval key (crypto §26.5), if any. */
    var approvalKeyAlias: String?
        get() = read(APPROVAL_KEY)?.decodeToString()?.takeIf { it.isNotEmpty() }
        set(v) = if (v == null) delete(APPROVAL_KEY) else write(APPROVAL_KEY, v.encodeToByteArray())

    /**
     * A new approval key waiting for its delayed `approval_key` action (keyless accounts, crypto
     * §26.3): `<alias> <started_at_ms>`. Unused for approvals until the action is applied.
     */
    var pendingApprovalKey: PendingApprovalKey?
        get() = read(PENDING_APPROVAL_KEY)?.decodeToString()?.let(PendingApprovalKey::decode)
        set(v) = if (v == null) delete(PENDING_APPROVAL_KEY) else write(PENDING_APPROVAL_KEY, v.encode().encodeToByteArray())

    /**
     * A new device key whose replacement (api row 69 with `device_key`) the server may or may not
     * have applied (review M2): `<alias> <undecided_until_ms>`, set before the request, cleared
     * once the server's answer or device list decides (or the user drops it). While set, neither
     * key is deleted.
     */
    var pendingDeviceKey: PendingDeviceKey?
        get() = read(PENDING_DEVICE_KEY)?.decodeToString()?.let(PendingDeviceKey::decode)
        set(v) = if (v == null) delete(PENDING_DEVICE_KEY) else write(PENDING_DEVICE_KEY, v.encode().encodeToByteArray())

    /**
     * The core's trusted key set (D95), as opaque bytes. Written atomically like every file here;
     * a failed write or read throws [IOException] (the caller, [TrustedSetFile], maps it).
     */
    var trustedSet: ByteArray?
        get() = file(TRUSTED_SET).takeIf { it.exists() }?.readBytes()
        set(v) = if (v == null) delete(TRUSTED_SET) else write(TRUSTED_SET, v)

    /** Sign-out / device invalidated: everything goes, with any temp file a failed write left. */
    fun wipe() {
        listOf(DEVICE_STATE, QUICK_UNLOCK, DEVICE, IDENTITIES, AUTOFILL_PROMPT, APPROVAL_KEY, PENDING_APPROVAL_KEY, PENDING_DEVICE_KEY, TRUSTED_SET)
            .forEach {
                delete(it)
                delete("$it.tmp")
            }
    }

    companion object {
        const val DEVICE_STATE = "device-state.bin"
        const val QUICK_UNLOCK = "quick-unlock.bin"
        const val DEVICE = "device.bin"
        const val IDENTITIES = "identities.bin"
        const val AUTOFILL_PROMPT = "autofill-prompt.flag"
        const val APPROVAL_KEY = "approval-key.alias"
        const val PENDING_APPROVAL_KEY = "approval-key.pending"
        const val PENDING_DEVICE_KEY = "device-key.pending"
        const val TRUSTED_SET = "trusted-keys.bin"
    }
}

/** A new approval key whose delayed `approval_key` action (id [actionId], hex) is still running. */
data class PendingApprovalKey(val alias: String, val actionId: String) {
    fun encode(): String = "$alias $actionId"

    companion object {
        fun decode(s: String): PendingApprovalKey? =
            s.trim().split(' ').takeIf { it.size == 2 && it.all(String::isNotEmpty) }?.let { PendingApprovalKey(it[0], it[1]) }
    }
}

/**
 * A new device key whose replacement is undecided (review M2): [undecidedUntil] (wall clock, ms) is
 * the library's `keySwapUndecidedUntil`; before it the old key listed by the server still means
 * "may land" (round 4).
 */
data class PendingDeviceKey(val alias: String, val undecidedUntil: Long) {
    fun encode(): String = "$alias $undecidedUntil"

    companion object {
        fun decode(s: String): PendingDeviceKey? {
            val p = s.trim().split(' ')
            if (p.size != 2 || p[0].isEmpty()) return null
            return p[1].toLongOrNull()?.let { PendingDeviceKey(p[0], it) }
        }
    }
}

/** This phone's enrolment, as the app needs it (no secret). */
data class DeviceRecord(
    val keyAlias: String,
    val deviceName: String,
    val authMode: UserAuthMode,
    /** The user wants biometric quick unlock (only with [UserAuthMode.BIOMETRIC]). */
    val quickUnlock: Boolean,
) {
    fun encode(): ByteArray = ByteArrayOutputStream().also { b ->
        DataOutputStream(b).run {
            writeInt(1)
            writeUTF(keyAlias)
            writeUTF(deviceName)
            writeUTF(authMode.name)
            writeBoolean(quickUnlock)
        }
    }.toByteArray()

    companion object {
        fun decode(bytes: ByteArray): DeviceRecord = DataInputStream(ByteArrayInputStream(bytes)).run {
            require(readInt() == 1) { "unknown device record version" }
            DeviceRecord(readUTF(), readUTF(), UserAuthMode.valueOf(readUTF()), readBoolean())
        }
    }
}

/**
 * One D20 index entry: an item's title + username and one URL rule (`mode` + value + pinned
 * signers), plus its D24 flag so the autofill service keeps sensitive items out of inline chips in
 * browser contexts (url-matching §7.2). No secret.
 */
data class IndexEntry(
    val itemId: String,
    val title: String,
    val username: String,
    val sensitive: Boolean,
    val ruleValue: String,
    val ruleMode: String,
    val certSha256: List<String>,
) {
    companion object {
        private const val VERSION = 1

        fun encodeAll(entries: List<IndexEntry>): ByteArray = ByteArrayOutputStream().also { b ->
            DataOutputStream(b).run {
                writeInt(VERSION)
                writeInt(entries.size)
                for (e in entries) {
                    writeUTF(e.itemId)
                    writeUTF(e.title)
                    writeUTF(e.username)
                    writeBoolean(e.sensitive)
                    writeUTF(e.ruleValue)
                    writeUTF(e.ruleMode)
                    writeInt(e.certSha256.size)
                    e.certSha256.forEach(::writeUTF)
                }
            }
        }.toByteArray()

        fun decodeAll(bytes: ByteArray): List<IndexEntry> = DataInputStream(ByteArrayInputStream(bytes)).run {
            require(readInt() == VERSION) { "unknown index version" }
            val n = readInt()
            require(n in 0..100_000) { "bad index size" }
            List(n) {
                val id = readUTF()
                val title = readUTF()
                val user = readUTF()
                val sensitive = readBoolean()
                val value = readUTF()
                val mode = readUTF()
                val certs = readInt().also { require(it in 0..64) }
                IndexEntry(id, title, user, sensitive, value, mode, List(certs) { readUTF() })
            }
        }
    }
}
