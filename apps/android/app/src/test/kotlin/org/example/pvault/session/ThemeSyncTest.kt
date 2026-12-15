package org.example.pvault.session

import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.ThemeId
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** [ThemeSync]: what reaches the screen and the cache, with the library faked. */
class ThemeSyncTest {
    private var shownTheme = ThemeId.GRAPHITE
    private var cached: String? = null
    private var current = true
    private val sync = ThemeSync(ThemeCache(read = { cached }, write = { cached = it }), show = { shownTheme = it }, shown = { shownTheme })

    @Test
    fun refreshShowsAndCaches() = runBlocking {
        sync.refresh(read = { ThemeId.SIGNAL }, current = { current })
        assertEquals(ThemeId.SIGNAL, shownTheme)
        assertEquals("signal", cached)
    }

    @Test
    fun aReadThatFinishesAfterForgetIsDropped() = runBlocking {
        val gate = CompletableDeferred<Unit>()
        val r = async(start = CoroutineStart.UNDISPATCHED) {
            sync.refresh(read = { gate.await(); ThemeId.SIGNAL }, current = { current })
        }
        // "Forget this device" while the read is in flight: the client is gone.
        current = false
        sync.forget()
        gate.complete(Unit)
        r.await()
        assertEquals(ThemeId.GRAPHITE, shownTheme)
        assertNull(cached)
    }

    @Test
    fun aReadThatFinishesDuringASaveDoesNotFlipTheScreen() = runBlocking {
        val readGate = CompletableDeferred<Unit>()
        val saveGate = CompletableDeferred<Unit>()
        // A sync's read of the old value is in flight…
        val r = async(start = CoroutineStart.UNDISPATCHED) {
            sync.refresh(read = { readGate.await(); ThemeId.GRAPHITE }, current = { current })
        }
        // …when the user picks Signal.
        val c = async(start = CoroutineStart.UNDISPATCHED) {
            sync.choose(ThemeId.SIGNAL, save = { saveGate.await() }, read = { ThemeId.SIGNAL }, current = { current })
        }
        assertTrue(sync.saving)
        assertEquals(ThemeId.SIGNAL, shownTheme)
        readGate.complete(Unit)
        r.await()
        assertEquals(ThemeId.SIGNAL, shownTheme) // the stale read was dropped
        // A refresh during the save does nothing.
        sync.refresh(read = { ThemeId.GRAPHITE }, current = { current })
        assertEquals(ThemeId.SIGNAL, shownTheme)
        saveGate.complete(Unit)
        c.await()
        assertFalse(sync.saving)
        assertEquals(ThemeId.SIGNAL, shownTheme)
        assertEquals("signal", cached)
    }

    @Test
    fun aFailedSaveRevertsAndRethrows() = runBlocking {
        cached = "graphite"
        try {
            sync.choose(
                ThemeId.SIGNAL,
                save = { yield(); throw PvaultException.Network("tailscale_not_connected", "off") },
                read = { error("not read after a failed save") },
                current = { current },
            )
            fail("no error")
        } catch (e: PvaultException.Network) {
            assertEquals("tailscale_not_connected", e.code)
        }
        assertEquals(ThemeId.GRAPHITE, shownTheme)
        assertEquals("graphite", cached)
        assertFalse(sync.saving)
    }

    /** data-model §2.9: first written wins; a device whose edit lost shows the account's theme. */
    @Test
    fun aSaveThatLostTheMergeShowsTheAccountsTheme() = runBlocking {
        shownTheme = ThemeId.SIGNAL
        sync.choose(ThemeId.GRAPHITE, save = {}, read = { ThemeId.SIGNAL }, current = { current })
        assertEquals(ThemeId.SIGNAL, shownTheme)
        assertEquals("signal", cached)
    }

    @Test
    fun choosingTheShownThemeDoesNothing() = runBlocking {
        sync.choose(ThemeId.GRAPHITE, save = { fail("saved") }, read = { fail("read"); ThemeId.GRAPHITE }, current = { current })
        assertNull(cached)
    }
}
