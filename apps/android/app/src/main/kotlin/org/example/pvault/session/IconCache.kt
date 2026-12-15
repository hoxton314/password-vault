package org.example.pvault.session

import org.example.pvault.ffi.IconImage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred

/**
 * Item icons (data-model §2.4 `icon`, §17): turning the core's pixels into what Android draws.
 * The core hands out square RGBA at the stored size: 64×64, or 32×32 for a legacy icon written
 * before 2026-11-19 (never assume 32). 8 bits per channel, **straight** (non-premultiplied) alpha,
 * rows top to bottom. `Bitmap.createBitmap(IntArray, w, h, ARGB_8888)` takes non-premultiplied sRGB
 * colour ints (`0xAARRGGBB`, like `android.graphics.Color`) and premultiplies them itself, so the
 * conversion only repacks the bytes: no premultiplying here (doing it twice darkens edges).
 * The tile scales the bitmap to its size in device pixels with bilinear + mipmap filtering
 * ([org.example.pvault.ui.ItemTile], `FilterQuality.High`), never nearest neighbour.
 */
object IconPixels {
    /** The stored icon size (core `ICON_SIZE`). */
    const val SIZE = 64

    /** A legacy icon's size (core `LEGACY_ICON_SIZE`), still shown, scaled smoothly. */
    const val LEGACY_SIZE = 32

    /** The only shapes the core hands out: square, 64 or 32. Anything else is malformed, never drawn. */
    fun validShape(width: Long, height: Long, length: Int): Boolean =
        width == height && (width == SIZE.toLong() || width == LEGACY_SIZE.toLong()) && length.toLong() == width * height * 4

    /** ARGB colour ints for `Bitmap.createBitmap(colors, width, height, ARGB_8888)`, or `null` when the shape isn't one the core hands out (then the letter tile shows). */
    fun argb(width: Int, height: Int, rgba: ByteArray): IntArray? {
        if (!validShape(width.toLong(), height.toLong(), rgba.size)) return null
        return IntArray(width * height) { i ->
            val o = i * 4
            val r = rgba[o].toInt() and 0xFF
            val g = rgba[o + 1].toInt() and 0xFF
            val b = rgba[o + 2].toInt() and 0xFF
            val a = rgba[o + 3].toInt() and 0xFF
            (a shl 24) or (r shl 16) or (g shl 8) or b
        }
    }

    fun argb(img: IconImage): IntArray? {
        val w = img.width.toLong()
        val h = img.height.toLong()
        if (!validShape(w, h, img.rgba.size)) return null
        return argb(w.toInt(), h.toInt(), img.rgba)
    }
}

/**
 * The item icons drawn in the vault list and the item view header, **in RAM only** (data-model §7,
 * §17: never on disk, never in the autofill index or a dataset). Keyed by the summary's
 * `icon_key` (hex SHA-256 of the stored icon), so a changed icon is a new key and two logins with
 * the same favicon share one bitmap. A key whose item turned out to have no drawable icon is
 * remembered as a miss, so the row keeps its letter tile without asking again. [clear] at lock and
 * at "Forget this device"; a fetch that was running across a lock is dropped, not stored.
 *
 * Plain Kotlin (no Android types) so the JVM unit tests run it; `T` is the platform image
 * (a `Bitmap` in the app).
 */
class IconCache<T : Any>(
    private val capacity: Int = DEFAULT_CAPACITY,
    private val convert: (IconImage) -> T?,
) {
    /** What a row draws for a key right now. */
    sealed interface Lookup<out T> {
        /** The stored favicon. */
        data class Icon<T>(val image: T) : Lookup<T>

        /** The letter tile: no icon key, or the icon couldn't be drawn. */
        data object Letter : Lookup<Nothing>

        /** Not fetched yet: the letter tile for now, then [load]. */
        data object Unknown : Lookup<Nothing>
    }

    private object Miss

    private val lock = Any()

    /** key → T or [Miss]; least recently used first. */
    private val entries = LinkedHashMap<String, Any>(64, 0.75f, true)
    private val inflight = HashMap<String, CompletableDeferred<T?>>()
    private var generation = 0L

    val size: Int get() = synchronized(lock) { entries.size }

    @Suppress("UNCHECKED_CAST")
    fun peek(key: String?): Lookup<T> {
        if (key == null) return Lookup.Letter
        return when (val e = synchronized(lock) { entries[key] }) {
            null -> Lookup.Unknown
            Miss -> Lookup.Letter
            else -> Lookup.Icon(e as T)
        }
    }

    /**
     * The image for [key], fetching it once with [fetch] (the core's `itemIcon(itemId)`) when
     * unknown. Concurrent calls for one key share one fetch. Any failure is a miss (letter tile).
     * Call off the main thread: [convert] builds the bitmap.
     */
    @Suppress("UNCHECKED_CAST")
    suspend fun load(itemId: String, key: String, fetch: suspend (String) -> IconImage?): T? {
        val gen: Long
        val mine: CompletableDeferred<T?>
        synchronized(lock) {
            when (val e = entries[key]) {
                null -> {}
                Miss -> return null
                else -> return e as T
            }
            val other = inflight[key]
            if (other != null) {
                mine = other
                gen = -1
            } else {
                mine = CompletableDeferred()
                inflight[key] = mine
                gen = generation
            }
        }
        if (gen < 0) return mine.await()
        var out: T? = null
        try {
            out = try {
                fetch(itemId)?.let(convert)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }
            synchronized(lock) {
                if (generation == gen) {
                    entries[key] = out ?: Miss
                    while (entries.size > capacity) entries.remove(entries.keys.first())
                } else {
                    out = null // locked meanwhile: nothing from the old unlock survives
                }
            }
        } finally {
            synchronized(lock) { if (inflight[key] === mine) inflight.remove(key) }
            mine.complete(out)
        }
        return out
    }

    /** Drops one key (its icon was removed): rows showing it fetch again and get the letter. */
    fun forget(key: String) = synchronized(lock) {
        entries.remove(key)
        Unit
    }

    /** Lock / forget: drops every image (and any fetch still running loses its result). */
    fun clear() = synchronized(lock) {
        generation++
        entries.clear()
        inflight.clear()
    }

    companion object {
        /** At most 1,000 entries; the 2,000-item list keeps only what was scrolled past. */
        const val DEFAULT_CAPACITY = 1000

        /** One 64×64 ARGB_8888 bitmap (the largest the core hands out). */
        const val MAX_IMAGE_BYTES = IconPixels.SIZE * IconPixels.SIZE * 4

        /** The cache's bound: [DEFAULT_CAPACITY] full-size bitmaps, 16,000 KiB, stays within 16 MiB. */
        const val MAX_TOTAL_BYTES = 16 * 1024 * 1024
    }
}
