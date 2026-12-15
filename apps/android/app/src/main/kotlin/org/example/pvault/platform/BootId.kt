package org.example.pvault.platform

import android.content.Context
import android.provider.Settings
import org.example.pvault.ffi.androidBootId

/**
 * The boot id of crypto §8.3 on Android: `Settings.Global.BOOT_COUNT` through the FFI's
 * `androidBootId` (12 zero bytes + the count big-endian). A missing setting reads as 0, which still
 * changes on the next boot the setting exists.
 */
object BootId {
    fun current(context: Context): ByteArray =
        androidBootId(bootCount(Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)))

    /** A negative or absurd value can't come from the platform; clamp instead of failing. */
    fun bootCount(raw: Int): UInt = if (raw < 0) 0u else raw.toUInt()
}
