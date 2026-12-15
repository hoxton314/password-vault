package org.example.pvault.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.example.pvault.ffi.ItemSummary
import org.example.pvault.session.IconCache
import org.example.pvault.session.VaultSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** How much of the round tile the favicon fills: inside the circle's inscribed square (0.707). */
const val ICON_SCALE = 0.6f

/**
 * An item's tile in the **vault list and the item view header only** (data-model §17): the
 * stored website icon on a `raised` circle of the letter tile's size, else [LetterTile]. Security
 * surfaces (the autofill and passkey activities, unlock, D24 re-auth, enrolment, approvals) use
 * [LetterTile] directly and never this (`ItemIconTest` checks the sources). The title and the
 * host stay next to it in every row. The icon is fetched once per key, off the main thread, and
 * kept in [VaultSession.icons] (RAM, cleared at lock).
 */
@Composable
fun ItemTile(session: VaultSession, s: ItemSummary, size: Dp = 40.dp) {
    val key = s.iconKey
    val cache = session.icons
    var image by remember(key) { mutableStateOf(cached(cache, key)) }
    if (key != null && image == null) {
        LaunchedEffect(key) {
            if (cache.peek(key) is IconCache.Lookup.Unknown) {
                image = withContext(Dispatchers.Default) { cache.load(s.itemId, key) { session.itemIcon(it) } }
            }
        }
    }
    val bmp = image
    if (bmp == null) {
        LetterTile(s.title, size)
        return
    }
    val painted = remember(bmp) { bmp.asImageBitmap() }
    Box(Modifier.size(size).clip(CircleShape).background(Tokens.raised), contentAlignment = Alignment.Center) {
        // Decorative: the title next to it is what TalkBack reads. The 64 (or legacy 32) px bitmap
        // is drawn at the icon's size in device pixels (dp × density) with smooth filtering:
        // bilinear, plus the bitmap's mipmaps when it shrinks; never the nearest-neighbour filter.
        Image(
            painted,
            null,
            Modifier.size(size * ICON_SCALE),
            contentScale = ContentScale.Fit,
            filterQuality = FilterQuality.High,
        )
    }
}

/** The cached image for [key], if any (no fetch). */
fun <T : Any> cached(cache: IconCache<T>, key: String?): T? = when (val l = cache.peek(key)) {
    is IconCache.Lookup.Icon -> l.image
    else -> null
}
