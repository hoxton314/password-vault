package org.example.pvault.platform

import org.example.pvault.ffi.KeyException
import org.example.pvault.ffi.TrustedSetStore

/**
 * The library's [TrustedSetStore] (D95, internal development note "For the apps agent"): this
 * account's trusted key set (D88, crypto §8.2) kept as one opaque file, [StateStore.TRUSTED_SET],
 * in the app's `noBackupFilesDir/pvault/` (no backup, no device transfer). Set on every
 * `VaultClient` right after it is made; deleted with the rest of the state at sign-out
 * ([StateStore.wipe]).
 *
 * The bytes are `KEK`-tagged and checked by the core; this class only stores them: it never
 * parses, edits, merges or checks them (an edited or planted file is refused by the core, which
 * then seeds the set again). Writes are atomic (temp file + rename), so a torn write leaves the
 * previous file. A read or write that fails throws [KeyException.Failed] (the trait's "can't read
 * / write now"; the core then trusts nothing from storage in that call). The detail names only the
 * exception type, never file contents.
 *
 * Called synchronously from a library worker thread while the vault is unlocked.
 */
class TrustedSetFile(private val store: StateStore) : TrustedSetStore {
    private val lock = Any()

    override fun load(): ByteArray? = synchronized(lock) {
        try {
            store.trustedSet
        } catch (e: Exception) {
            throw KeyException.Failed("trusted_set_read: ${e.javaClass.simpleName}")
        }
    }

    override fun save(bytes: ByteArray) = synchronized(lock) {
        try {
            store.trustedSet = bytes
        } catch (e: Exception) {
            throw KeyException.Failed("trusted_set_write: ${e.javaClass.simpleName}")
        }
    }
}
