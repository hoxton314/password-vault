package org.example.pvault.session

import org.example.pvault.ffi.IconImage
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.iconDecode
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.CRC32
import java.util.zip.Deflater
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Item icons (data-model §17): pixel conversion, the RAM cache's fallback rules, and where icons may show. */
class ItemIconTest {
    private fun img(w: Int = 64, h: Int = 64, rgba: ByteArray = ByteArray(w * h * 4) { 0x7F }) =
        IconImage(w.toUInt(), h.toUInt(), rgba)

    // --- RGBA → Bitmap colour ints ------------------------------------------------------------

    @Test
    fun argbKeepsStraightAlpha() {
        // Half-transparent pure red: Bitmap.createBitmap(int[]) wants non-premultiplied colour
        // ints (it premultiplies itself), so red stays 0xFF, not 0x80.
        val rgba = ByteArray(32 * 32 * 4)
        byteArrayOf(0xFF.toByte(), 0, 0, 0x80.toByte(), 0x12, 0x34, 0x56, 0xFF.toByte(), 0xAB.toByte(), 0xCD.toByte(), 0xEF.toByte(), 0)
            .copyInto(rgba)
        val px = IconPixels.argb(32, 32, rgba)!!
        assertEquals(0x80FF0000.toInt(), px[0])
        assertEquals(0xFF123456.toInt(), px[1])
        // Fully transparent keeps its colour channels too (no division, no loss).
        assertEquals(0x00ABCDEF, px[2])
    }

    /** Exactly the shapes the core hands out: square 64 (stored) or 32 (legacy), w·h·4 bytes. */
    @Test
    fun onlyCoreShapesAreDrawn() {
        assertEquals(64 * 64, IconPixels.argb(img(64, 64))!!.size)
        assertEquals(32 * 32, IconPixels.argb(img(32, 32))!!.size)
        for ((w, h) in listOf(48 to 48, 128 to 128, 16 to 16, 1 to 1, 64 to 32, 32 to 64, 0 to 0, 65 to 65)) {
            assertNull("$w×$h", IconPixels.argb(w, h, ByteArray(w * h * 4)))
            assertNull("$w×$h", IconPixels.argb(img(w, h)))
        }
        // Wrong length for a valid size.
        assertNull(IconPixels.argb(64, 64, ByteArray(64 * 64 * 4 - 1)))
        assertNull(IconPixels.argb(64, 64, ByteArray(64 * 64 * 4 + 4)))
        assertNull(IconPixels.argb(32, 32, ByteArray(64 * 64 * 4)))
        assertNull(IconPixels.argb(IconImage(64u, 64u, ByteArray(32 * 32 * 4))))
        // Sizes that overflow Int never reach the conversion.
        assertNull(IconPixels.argb(IconImage(UInt.MAX_VALUE, UInt.MAX_VALUE, ByteArray(4))))
        assertNull(IconPixels.argb(IconImage(UInt.MAX_VALUE, 1u, ByteArray(4))))
        // The cache turns a refused shape into a letter tile.
        runBlocking {
            val cache = IconCache<IntArray> { IconPixels.argb(it) }
            assertNull(cache.load("i", "k48") { img(48, 48) })
            assertSame(IconCache.Lookup.Letter, cache.peek("k48"))
        }
    }

    /** The core decodes, the app only repacks: a real stored 64×64 icon through `iconDecode`. */
    @Test
    fun coreDecodedIconConvertsPixelForPixel() {
        val rgba = ByteArray(64 * 64 * 4) { i -> if (i % 4 == 3) 0x80.toByte() else (i % 251).toByte() }
        val png = png(64, rgba)
        assertTrue("fixture fits the stored cap", png.size <= 12 * 1024)
        val decoded = iconDecode(png)
        assertEquals(64u, decoded.width)
        assertEquals(64u, decoded.height)
        assertArrayEquals(rgba, decoded.rgba) // straight alpha out of the core, unchanged
        val px = IconPixels.argb(decoded)!!
        assertEquals(64 * 64, px.size)
        for (i in listOf(0, 37, 64 * 33 + 17, 64 * 64 - 1)) {
            val o = 4 * i
            val want = (0x80 shl 24) or ((rgba[o].toInt() and 0xFF) shl 16) or ((rgba[o + 1].toInt() and 0xFF) shl 8) or (rgba[o + 2].toInt() and 0xFF)
            assertEquals("pixel $i", want, px[i])
        }
        // Not a stored icon: the core refuses, the row shows its letter.
        try {
            iconDecode(byteArrayOf(1, 2, 3))
            fail("decoded junk")
        } catch (e: PvaultException.InvalidInput) {
            assertEquals("icon_bad_stored", e.code)
        }
    }

    /** A legacy 32×32 icon (written before 2026-11-19) still decodes and is drawn (scaled smoothly). */
    @Test
    fun legacyIconStillDraws() {
        val rgba = ByteArray(32 * 32 * 4) { i -> if (i % 4 == 3) 0xFF.toByte() else (i % 199).toByte() }
        val decoded = iconDecode(png(32, rgba))
        assertEquals(32u, decoded.width)
        assertEquals(32u, decoded.height)
        assertArrayEquals(rgba, decoded.rgba)
        assertEquals(32 * 32, IconPixels.argb(decoded)!!.size)
    }

    // --- the RAM cache: what a row draws ------------------------------------------------------

    @Test
    fun noKeyIsTheLetterTileWithoutAFetch() {
        val cache = IconCache<IntArray> { IconPixels.argb(it) }
        assertSame(IconCache.Lookup.Letter, cache.peek(null))
        assertSame(IconCache.Lookup.Unknown, cache.peek("k1"))
    }

    @Test
    fun fetchedOnceThenCachedByKey() = runBlocking {
        val cache = IconCache<IntArray> { IconPixels.argb(it) }
        var fetches = 0
        val a = cache.load("item1", "k1") { fetches++; img() }
        assertTrue(a != null)
        assertTrue(cache.peek("k1") is IconCache.Lookup.Icon)
        // Same key (another login with the same favicon): no second fetch.
        assertSame(a, cache.load("item2", "k1") { fetches++; img() })
        assertEquals(1, fetches)
    }

    @Test
    fun missingOrBadIconsStayLetters() = runBlocking {
        val cache = IconCache<IntArray> { IconPixels.argb(it) }
        var fetches = 0
        assertNull(cache.load("i", "none") { fetches++; null }) // no icon (or locked)
        assertNull(cache.load("i", "bad") { fetches++; img(rgba = ByteArray(3)) }) // malformed
        assertNull(cache.load("i", "err") { fetches++; throw PvaultException.InvalidInput("not_found", "x") })
        for (k in listOf("none", "bad", "err")) assertSame(IconCache.Lookup.Letter, cache.peek(k))
        // A remembered miss isn't fetched again.
        assertNull(cache.load("i", "none") { fetches++; img() })
        assertEquals(3, fetches)
    }

    @Test
    fun concurrentLoadsShareOneFetch() = runBlocking {
        val cache = IconCache<IntArray> { IconPixels.argb(it) }
        val gate = CompletableDeferred<Unit>()
        var fetches = 0
        val one = async { cache.load("i", "k") { fetches++; gate.await(); img() } }
        yield()
        val two = async { cache.load("i", "k") { fetches++; img() } }
        yield()
        gate.complete(Unit)
        assertSame(one.await(), two.await())
        assertEquals(1, fetches)
    }

    @Test
    fun lockClearsAndDropsAFetchStillRunning() = runBlocking {
        val cache = IconCache<IntArray> { IconPixels.argb(it) }
        cache.load("i", "k") { img() }
        assertEquals(1, cache.size)
        cache.clear()
        assertEquals(0, cache.size)
        assertSame(IconCache.Lookup.Unknown, cache.peek("k"))
        // A fetch that started before the lock finishes after it: its result is not kept.
        val gate = CompletableDeferred<Unit>()
        val late = async { cache.load("i", "k2") { gate.await(); img() } }
        yield()
        cache.clear()
        gate.complete(Unit)
        assertNull(late.await())
        assertEquals(0, cache.size)
    }

    @Test
    fun removedIconIsForgotten() = runBlocking {
        val cache = IconCache<IntArray> { IconPixels.argb(it) }
        cache.load("i", "k") { img() }
        cache.load("j", "other") { img() }
        cache.forget("k")
        assertSame(IconCache.Lookup.Unknown, cache.peek("k"))
        assertTrue(cache.peek("other") is IconCache.Lookup.Icon)
    }

    @Test
    fun aSharedFetchAcrossALockIsDropped() = runBlocking {
        val cache = IconCache<IntArray> { IconPixels.argb(it) }
        val gate = CompletableDeferred<Unit>()
        val first = async { cache.load("i", "k") { gate.await(); img() } }
        yield()
        val second = async { cache.load("i", "k") { fail("second fetch"); img() } }
        yield()
        cache.clear()
        gate.complete(Unit)
        assertNull(first.await())
        assertNull(second.await())
        assertEquals(0, cache.size)
    }

    /** A lost session or a verification failure from an icon fetch locks; other errors don't. */
    @Test
    fun iconErrorsRouteThroughTheLockRules() {
        val src = File(main, "session/VaultSession.kt").readText()
        val fn = src.substringAfter("suspend fun itemIcon(").substringBefore("\n    }\n")
        assertTrue(fn.contains("catch (e: PvaultException.Locked)") && fn.contains("locksSession(e)) lock("))
        assertTrue(fn.contains("catch (e: PvaultException.Verification)") && fn.contains("lock(\"Locked: the server's data failed verification"))
        assertTrue(VaultSession.locksSession(PvaultException.Locked("locked", "")))
        assertFalse(VaultSession.locksSession(PvaultException.Locked("reauth_required", "")))
    }

    /** 64×64 bitmaps are 16 KiB each: the default cache stays within 16 MiB. */
    @Test
    fun cacheMemoryIsBounded() = runBlocking {
        assertEquals(64 * 64 * 4, IconCache.MAX_IMAGE_BYTES)
        assertTrue(IconCache.DEFAULT_CAPACITY.toLong() * IconCache.MAX_IMAGE_BYTES <= IconCache.MAX_TOTAL_BYTES)
        assertEquals(16L * 1024 * 1024, IconCache.MAX_TOTAL_BYTES.toLong())
        val cache = IconCache<IntArray> { IconPixels.argb(it) }
        for (i in 0 until IconCache.DEFAULT_CAPACITY + 50) cache.load("i$i", "k$i") { img() }
        assertEquals(IconCache.DEFAULT_CAPACITY, cache.size)
        assertSame(IconCache.Lookup.Unknown, cache.peek("k0")) // oldest evicted
    }

    @Test
    fun boundedLeastRecentlyUsed() = runBlocking {
        val cache = IconCache(capacity = 2) { IconPixels.argb(it) }
        cache.load("a", "a") { img() }
        cache.load("b", "b") { img() }
        cache.peek("a") // touch a
        cache.load("c", "c") { img() }
        assertEquals(2, cache.size)
        assertTrue(cache.peek("a") is IconCache.Lookup.Icon)
        assertSame(IconCache.Lookup.Unknown, cache.peek("b"))
    }

    // --- where icons may show (data-model §17: never on a security surface) -------------------

    private val main = File("src/main/kotlin/org/example/pvault")
    private val iconApi = Regex("""\bItemTile\(|\bitemIcon\b|\biconKey\b|\bIconCache\b|\bIconPixels\b|\bicons\.""")

    @Test
    fun securitySurfacesKeepTheLetterTile() {
        // Autofill (service, auth activity, inline suggestions, datasets) and passkeys: every file.
        val security = (File(main, "autofill").listFiles()!!.toList() + File(main, "passkey").listFiles()!!.toList()) +
            // Unlock, enrolment, restore; D24 re-auth; prompts and approvals; the request screens
            // the autofill / passkey activities share; account (devices, keys, pairing); QR scan.
            listOf("SetupScreens.kt", "Gates.kt", "Prompts.kt", "RequestScreens.kt", "AccountScreens.kt", "QrScanScreen.kt")
                .map { File(main, "ui/$it") }
        assertTrue(security.size > 10)
        for (f in security) {
            assertTrue(f.path, f.isFile)
            assertFalse("${f.path} may not show item icons", iconApi.containsMatchIn(f.readText()))
        }
        // The autofill sheet still draws the letter.
        assertTrue(File(main, "autofill/AutofillAuthActivity.kt").readText().contains("LetterTile(s.title)"))
    }

    @Test
    fun iconsShowOnlyInTheListAndItemHeader() {
        val uses = main.walkTopDown().filter { it.isFile && it.name.endsWith(".kt") }
            .filter { Regex("""\bItemTile\(""").containsMatchIn(it.readText()) }
            .map { it.name }.toSet()
        assertEquals(setOf("ItemIcon.kt", "ItemScreens.kt"), uses)
        val items = File(main, "ui/ItemScreens.kt").readText()
        // The list row and the detail header; the editor, history and generator don't draw one.
        assertEquals(2, Regex("""\bItemTile\(session, s""").findAll(items).count())
    }

    /** Icons are scaled smoothly to device pixels: no nearest-neighbour (or low-quality) path remains. */
    @Test
    fun iconsAreNeverScaledWithNearestNeighbour() {
        val tile = File(main, "ui/ItemIcon.kt").readText()
        assertTrue(tile.contains("filterQuality = FilterQuality.High"))
        assertTrue(File(main, "session/VaultSession.kt").readText().contains("setHasMipMap(true)"))
        val bad = Regex("""FilterQuality\.(None|Low|Medium)|isFilterBitmap\s*=\s*false|createScaledBitmap\([^)]*false\s*\)|filter\s*=\s*false""")
        for (f in listOf("ui/ItemIcon.kt", "session/IconCache.kt", "session/VaultSession.kt", "ui/ItemScreens.kt")) {
            assertFalse("$f has a nearest-neighbour icon path", bad.containsMatchIn(File(main, f).readText()))
        }
        // Every Image that draws an icon bitmap sets High (Compose's default is Low).
        assertEquals(Regex("""\bImage\(""").findAll(tile).count(), Regex("""filterQuality = FilterQuality\.High""").findAll(tile).count())
    }

    @Test
    fun iconsNeverReachDisk() {
        // The D20 index and the device state store carry no icon (not a D20 field, §7).
        for (f in listOf("platform/StateStore.kt", "session/ThemeCache.kt")) {
            assertFalse(f, Regex("(?i)icon").containsMatchIn(File(main, f).readText()))
        }
        val cache = File(main, "session/IconCache.kt").readText()
        for (io in listOf("java.io", "SharedPreferences", "openFileOutput", "File(")) assertFalse(io, cache.contains(io))
    }

    // --- a synthetic stored icon: side×side RGBA, 8 bit, one IDAT, no ancillary chunks -------

    private fun png(side: Int, rgba: ByteArray): ByteArray {
        val raw = ByteArrayOutputStream()
        for (y in 0 until side) {
            raw.write(0) // filter: none
            raw.write(rgba, y * side * 4, side * 4)
        }
        val z = Deflater(9).run {
            setInput(raw.toByteArray()); finish()
            val buf = ByteArray(65536)
            val n = deflate(buf)
            end()
            buf.copyOf(n)
        }
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 13, 10, 26, 10))
        fun int(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
        fun chunk(type: String, data: ByteArray) {
            out.write(int(data.size))
            val td = type.toByteArray() + data
            out.write(td)
            out.write(int(CRC32().apply { update(td) }.value.toInt()))
        }
        chunk("IHDR", int(side) + int(side) + byteArrayOf(8, 6, 0, 0, 0))
        chunk("IDAT", z)
        chunk("IEND", ByteArray(0))
        return out.toByteArray()
    }
}
