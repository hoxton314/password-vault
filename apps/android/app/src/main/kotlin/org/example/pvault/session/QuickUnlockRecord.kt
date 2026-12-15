package org.example.pvault.session

import org.example.pvault.ffi.QuickUnlockSeal
import org.example.pvault.ffi.QuickUnlockSink

/**
 * Crypto §8.3: "a new LocalWrapKey and blob are made at every MP entry." The library seals the new
 * record inside every master-password entry (unlock, `enterMasterPassword`, MP change) and hands
 * a [QuickUnlockSeal] to the call's [QuickUnlockSink] as soon as the entry took effect, also when
 * the call then fails (a sync refused after the login, `rollback` while `restore_pending`; review
 * P78E-3). After an MP entry the old record never stays: it is replaced or deleted.
 */
object QuickUnlockRecord {
    /** The record to store after an MP entry that produced [seal] (null = delete it). */
    fun apply(seal: QuickUnlockSeal): ByteArray? = when (seal) {
        is QuickUnlockSeal.Replace -> seal.record
        is QuickUnlockSeal.Delete -> null
    }
}

/**
 * The [QuickUnlockSink] every MP entry passes to the library: writes the new record, or deletes the
 * old one, through [put] (the app's `StateStore.quickUnlock`). Runs on a library thread during the
 * call; the store writes a whole file and renames it, so a concurrent read sees old or new.
 */
class QuickUnlockStoreSink(private val put: (ByteArray?) -> Unit) : QuickUnlockSink {
    override fun applySeal(seal: QuickUnlockSeal) {
        val record = QuickUnlockRecord.apply(seal)
        try {
            put(record)
        } catch (_: Exception) {
            // A record that couldn't be stored must not leave the old one in place.
            runCatching { put(null) }
        }
    }
}
