package org.example.pvault.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.example.pvault.ffi.ItemDetail
import org.example.pvault.ffi.ItemFilter
import org.example.pvault.ffi.ItemSummary
import org.example.pvault.ffi.OtpCode
import org.example.pvault.ffi.PasskeyIdentity
import org.example.pvault.ffi.PassphraseSeparator
import org.example.pvault.ffi.PasswordHistoryEntry
import org.example.pvault.ffi.PasswordOptions
import org.example.pvault.ffi.SensitivePurpose
import org.example.pvault.ffi.UrlRule
import org.example.pvault.ffi.VaultInfo
import org.example.pvault.ffi.generatePassphrase
import org.example.pvault.ffi.generatePassword
import org.example.pvault.ffi.itemKinds
import org.example.pvault.session.Drafts
import org.example.pvault.session.VaultSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val KIND_LABELS = mapOf(
    "login" to "Login", "secure_note" to "Secure note", "card" to "Card", "identity" to "Identity",
    "ssh_key" to "SSH key", "keyring_secret" to "Keyring secret",
    "form_recipe" to "Form recipe",
)

fun kindLabel(k: String) = KIND_LABELS[k] ?: k

/** Match-mode labels for a URL rule (url-matching; "" = the D7 default, exact host). */
fun modeLabel(mode: String) = when (mode) {
    "", "host" -> "Exact host"
    "host+port" -> "Host and port"
    "domain" -> "Whole domain"
    "prefix" -> "URL prefix"
    "regex" -> "Pattern"
    "never" -> "Never"
    "android_app" -> "Android app"
    else -> mode
}

// --- list -----------------------------------------------------------------------------------------

/** The list's filter chips (M-Android: All, Logins, Cards, Rotate N); Trash is the app's own. */
enum class ListFilter(val label: String) { All("All"), Logins("Logins"), Cards("Cards"), Rotate("Rotate"), Trash("Trash") }

/** From this many rows on, the list shows letter headers and the fast-scroll rail ("2,000+ items"). */
const val SECTIONED_FROM = 100

fun applyFilter(items: List<ItemSummary>, f: ListFilter): List<ItemSummary> = when (f) {
    ListFilter.All -> items.filter { !it.trashed }
    ListFilter.Logins -> items.filter { !it.trashed && it.kind == "login" }
    ListFilter.Cards -> items.filter { !it.trashed && it.kind == "card" }
    ListFilter.Rotate -> items.filter { !it.trashed && it.needsRotation }
    ListFilter.Trash -> items.filter { it.trashed }
}

@Composable
fun ItemsScreen(session: VaultSession, runner: UiRunner, nav: Nav, state: VaultSession.State.Unlocked) {
    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(ListFilter.All) }
    var reload by remember { mutableIntStateOf(0) }
    var all by remember { mutableStateOf<List<ItemSummary>>(emptyList()) }
    var layout by remember { mutableStateOf<ListSections.Layout<ItemSummary>?>(null) }
    var newMenu by remember { mutableStateOf(false) }
    val listState = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val busy by runner.busy.collectAsState()

    // Search in the core (title, subtitle, URLs, tags), trash included so the chip can switch.
    LaunchedEffect(query, reload) {
        runCatching {
            session.call { it.items(ItemFilter(null, query.trim().ifEmpty { null }, true)) }
        }.onSuccess { all = it }
    }
    // Sorting and sections off the main thread (2,000+ rows, M-Android performance state).
    LaunchedEffect(all, filter) {
        val shown = applyFilter(all, filter)
        layout = withContext(Dispatchers.Default) { ListSections.build(shown, { it.title }, { it.itemId }) }
    }
    val live = all.count { !it.trashed }
    val rotate = all.count { !it.trashed && it.needsRotation }
    val l = layout
    val sectioned = l != null && l.itemCount >= SECTIONED_FROM

    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            BusyBar(busy)
            KeylessBanner(session, nav)
            SearchPill(
                query, { query = it }, placeholder = if (query.isEmpty() && filter == ListFilter.All) "Search ${grouped(live)} items" else "Search",
                onSync = {
                    runner.run("Syncing…") {
                        session.call { it.sync() }
                        session.refreshIndex()
                        session.refreshStatus()
                        reload++
                    }
                },
                onLock = { session.lock() },
            )
            Row(
                Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, bottom = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                for (f in ListFilter.entries) {
                    if (f == ListFilter.Rotate && rotate == 0 && filter != f) continue
                    ListChip(f, filter == f, if (f == ListFilter.Rotate) rotate else null) { filter = f }
                }
            }
            state.status.recovery?.let {
                Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp).clickable { nav.go(Dest.Account) }) {
                    Banner(Glyph.Attention, "A recovery of this account is pending (${it.state}). If you didn't start it, cancel it now: tap to review.")
                }
            }
            if (state.status.accountState == "needs_security_keys") {
                Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                    Banner(Glyph.Attention, "Add two security keys to finish the recovery.")
                }
            }
            if (l != null && l.itemCount == 0) {
                Box(Modifier.padding(24.dp)) {
                    Lead(
                        when {
                            query.isNotBlank() -> "Nothing matches \"${query.trim()}\"."
                            filter == ListFilter.Trash -> "Trash is empty."
                            else -> "No items."
                        },
                    )
                }
            }
            Box(Modifier.fillMaxSize()) {
                LazyColumn(Modifier.fillMaxSize(), state = listState) {
                    items(l?.rows.orEmpty(), key = { it.key }, contentType = { if (it is ListSections.Header) 0 else 1 }) { r ->
                        when (r) {
                            is ListSections.Header -> if (sectioned) {
                                Text(
                                    "${r.letter} · ${r.count}", fontSize = 13.sp, fontWeight = FontWeight.Bold, color = BoardTokens.link,
                                    modifier = Modifier.padding(start = 16.dp, top = 8.dp, bottom = 4.dp).semantics { heading() },
                                )
                            }
                            is ListSections.Entry<*> -> {
                                val s = r.item as ItemSummary
                                ItemRow(session, s, compact = sectioned, railSpace = sectioned) { nav.go(Dest.Detail(s.itemId)) }
                            }
                        }
                    }
                    item(key = "fab-space", contentType = 2) { Spacer(Modifier.height(88.dp)) }
                }
                if (sectioned && l != null) {
                    LetterRail(l.letters.keys.toList(), Modifier.align(Alignment.CenterEnd)) { letter ->
                        l.letters[letter]?.let { scope.launch { listState.scrollToItem(it) } }
                    }
                }
            }
        }
        Box(Modifier.align(Alignment.BottomEnd).padding(16.dp)) {
            FloatingActionButton(
                onClick = { newMenu = true }, containerColor = Tokens.accent, contentColor = Tokens.onAccent,
                shape = Look.cut(RoundedCornerShape(16.dp)),
            ) { Icon(PvIcon.Add.vector, "New item", Modifier.size(24.dp)) }
            DropdownMenu(newMenu, { newMenu = false }, containerColor = Tokens.raised) {
                itemKinds().forEach { k ->
                    DropdownMenuItem(text = { Text(kindLabel(k)) }, onClick = { newMenu = false; nav.go(Dest.Edit(null, k)) })
                }
            }
        }
    }
}

/** "2 418" (M-Android groups thousands with a thin space). */
fun grouped(n: Int): String = if (n < 1000) "$n" else "%d %03d".format(n / 1000, n % 1000)

@Composable
private fun SearchPill(query: String, onQuery: (String) -> Unit, placeholder: String, onSync: () -> Unit, onLock: () -> Unit) {
    Row(
        Modifier.padding(horizontal = 16.dp, vertical = 8.dp).fillMaxWidth().height(56.dp)
            .clip(RoundedCornerShape(28.dp)).background(Tokens.raised).padding(start = 16.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        PvIconView(PvIcon.Search, null, tint = Tokens.textMuted)
        Box(Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
            if (query.isEmpty()) Text(placeholder, color = Tokens.textMuted, fontSize = 16.sp, maxLines = 1)
            BasicTextField(
                query, onQuery, singleLine = true,
                textStyle = TextStyle(color = Tokens.text, fontSize = 16.sp, fontFamily = Sans),
                cursorBrush = SolidColor(Tokens.accent),
                modifier = Modifier.fillMaxWidth().semantics { contentDescription = "Search the vault" },
            )
        }
        IconAction(PvIcon.Sync, "Sync", onSync, tint = Tokens.textMuted)
        IconAction(PvIcon.Lock, "Lock", onLock, tint = Tokens.textMuted)
    }
}

@Composable
private fun ListChip(f: ListFilter, selected: Boolean, count: Int?, onClick: () -> Unit) {
    val warn = f == ListFilter.Rotate
    FilterChip(
        selected = selected, onClick = onClick,
        label = { Text(if (count != null) "${f.label} $count" else f.label, fontSize = 14.sp) },
        leadingIcon = if (warn) {
            {
                GlyphView(
                    Glyph.Attention, 12.dp, cutout = if (selected) Tokens.selection else Tokens.bg,
                    fill = if (selected) AppTheme.palette.onSelectionOr(Tokens.attention) else null,
                )
            }
        } else {
            null
        },
        shape = Look.rounded(8.dp),
        colors = FilterChipDefaults.filterChipColors(
            containerColor = Tokens.bg,
            labelColor = if (warn) Tokens.attention else Tokens.text,
            selectedContainerColor = Tokens.selection,
            selectedLabelColor = Tokens.onSelection,
        ),
        border = FilterChipDefaults.filterChipBorder(
            enabled = true, selected = selected,
            borderColor = if (warn) Tokens.attention else Tokens.borderStrong,
            selectedBorderColor = Tokens.selection,
        ),
    )
}

@Composable
private fun ItemRow(session: VaultSession, s: ItemSummary, compact: Boolean, railSpace: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = if (compact) 64.dp else 72.dp).clickable(onClick = onClick)
            .padding(start = 16.dp, end = if (railSpace) 40.dp else 16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        ItemTile(session, s)
        Column(Modifier.weight(1f)) {
            Text((if (s.favorite) "★ " else "") + s.title, fontSize = 16.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            val sub = s.subtitle ?: kindLabel(s.kind)
            Text(sub, fontFamily = Mono, fontSize = 12.sp, color = Tokens.textMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (s.needsRotation && !s.trashed) PvIconView(PvIcon.Sync, "Needs rotation", size = 18.dp, tint = Tokens.attention)
        if (s.sensitive) PvIconView(PvIcon.Lock, "Sensitive", size = 18.dp, tint = Tokens.textMuted)
    }
}

/** The fast-scroll letters (M-Android big list); hidden from TalkBack, which scrolls the list itself. */
@Composable
private fun LetterRail(letters: List<String>, modifier: Modifier, onLetter: (String) -> Unit) {
    var current by remember { mutableStateOf<String?>(null) }
    Column(
        modifier.width(32.dp).fillMaxHeight().padding(vertical = 8.dp).clearAndSetSemantics {},
        verticalArrangement = Arrangement.SpaceEvenly,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        for (letter in letters) {
            val on = letter == current
            Box(
                Modifier.size(24.dp).clip(RoundedCornerShape(12.dp)).background(if (on) Tokens.accent else androidx.compose.ui.graphics.Color.Transparent)
                    .clickable { current = letter; onLetter(letter) },
                contentAlignment = Alignment.Center,
            ) {
                Text(letter, fontFamily = Mono, fontSize = 11.sp, color = if (on) Tokens.onAccent else Tokens.textMuted, fontWeight = if (on) FontWeight.SemiBold else FontWeight.Normal)
            }
        }
    }
}

// --- detail ---------------------------------------------------------------------------------------

@Composable
fun ItemDetailScreen(session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts, nav: Nav, itemId: String) {
    var detail by remember { mutableStateOf<ItemDetail?>(null) }
    var reload by remember { mutableIntStateOf(0) }
    // Revealed values: only in this screen's state, gone when it leaves composition (lock, back).
    val revealed = remember { mutableStateMapOf<String, String>() }
    var otp by remember { mutableStateOf<OtpCode?>(null) }
    var otpLeft by remember { mutableIntStateOf(0) }
    // The login's passkeys: metadata only (D45), no key material.
    var passkeys by remember { mutableStateOf<List<PasskeyIdentity>>(emptyList()) }

    LaunchedEffect(itemId, reload) {
        runCatching { session.call { it.item(itemId) } }.onSuccess { detail = it }
        passkeys = runCatching { session.call { it.allPasskeyRefs() }.filter { it.itemId == itemId } }.getOrDefault(emptyList())
    }
    LaunchedEffect(otp) {
        val o = otp ?: return@LaunchedEffect
        // The ring counts down locally; the code itself only ever comes from the library.
        for (left in o.secondsRemaining.toInt() downTo 1) {
            otpLeft = left
            delay(1000)
        }
        // On a sensitive item each code is one D24 proof: it hides and "Show code" asks again.
        otp = if (detail?.summary?.sensitive != false) null
        else runCatching { session.call { it.otpCode(itemId) } }.getOrNull()
    }
    val d = detail
    Screen("", runner, onBack = nav::back, actions = {
        if (d != null && !d.summary.trashed) IconAction(PvIcon.Edit, "Edit", { nav.go(Dest.Edit(itemId, d.summary.kind)) })
    }) {
        if (d == null) return@Screen
        val s = d.summary
        // D24 (review P78A-1): one proof for one secret call; the library refuses it otherwise.
        suspend fun reveal(fieldId: String) =
            gates.gated(itemId, SensitivePurpose.REVEAL, s.sensitive) { session.call { it.revealField(itemId, fieldId) } }

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            ItemTile(session, s, 56.dp)
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(s.title, style = LocalTextStyle.current.merge(Look.titleStyle(26, 32.sp)), modifier = Modifier.semantics { heading() })
                val host = s.urlRules.firstOrNull()?.let { hostOf(it.value) }
                Text(host ?: kindLabel(s.kind), fontFamily = if (host != null) Mono else Sans, fontSize = 13.sp, color = Tokens.textMuted)
            }
        }
        if (s.sensitive) Banner(Glyph.Attention, "Sensitive: every show, copy or fill asks for your fingerprint again.")
        if (s.conflictOf != null) Banner(Glyph.Attention, "Conflict copy of another item: compare and delete one.")
        if (s.needsRotation && !s.trashed) Banner(Glyph.Attention, "In the rotation queue: change this password.")

        val fields = d.fields.filter { it.fieldId != "otp" }
        val rows = fields.size + (if (s.otpKind != null) 1 else 0) + passkeys.size
        if (rows > 0) {
            Group {
                var n = 0
                for (f in fields) {
                    n++
                    val last = n == rows
                    if (!f.concealed) {
                        val v = f.value.orEmpty()
                        GroupRow(last = last, minHeight = 64.dp, endPadding = 8.dp) {
                            FieldText(f.label, v, Modifier.weight(1f))
                            if (v.isNotEmpty()) IconAction(PvIcon.Copy, "Copy ${f.label.lowercase()}", { session.clipboard.copy(v, sensitive = false) }, tint = BoardTokens.link)
                        }
                    } else {
                        val v = revealed[f.fieldId]
                        GroupRow(last = last, minHeight = 64.dp, endPadding = 8.dp) {
                            Column(Modifier.weight(1f).padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(f.label, fontSize = 13.sp, color = Tokens.textMuted)
                                if (v != null) {
                                    SecretValue(v)
                                } else {
                                    Text("••••••••••••", fontFamily = Mono, fontSize = 16.sp, letterSpacing = 2.5.sp, color = Tokens.textMuted)
                                }
                            }
                            if (v == null) {
                                IconAction(PvIcon.Reveal, "Show ${f.label.lowercase()}", {
                                    runner.run("Revealing…") { reveal(f.fieldId)?.let { revealed[f.fieldId] = it } }
                                })
                            } else {
                                IconAction(PvIcon.Hide, "Hide ${f.label.lowercase()}", { revealed.remove(f.fieldId) })
                            }
                            IconAction(PvIcon.Copy, "Copy ${f.label.lowercase()}", {
                                runner.run("Copying…") {
                                    // A sensitive item's copy is its own use (one prompt = one use).
                                    val shown = if (s.sensitive) null else revealed[f.fieldId]
                                    (shown ?: reveal(f.fieldId))?.let { session.clipboard.copy(it) }
                                }
                            }, tint = BoardTokens.link)
                        }
                    }
                }
                if (s.otpKind != null) {
                    n++
                    val o = otp
                    GroupRow(last = n == rows, minHeight = 68.dp, endPadding = 8.dp) {
                        Column(Modifier.weight(1f).padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text("One-time code", fontSize = 13.sp, color = Tokens.textMuted)
                            if (o != null) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text(o.code.chunked(3).joinToString(" "), fontFamily = Mono, fontSize = 22.sp, fontWeight = FontWeight.Medium)
                                    OtpRing(otpLeft, o.period.toInt())
                                }
                            } else {
                                TextAction("Show code", {
                                    runner.run("…") {
                                        gates.gated(itemId, SensitivePurpose.REVEAL, s.sensitive) { session.call { it.otpCode(itemId) } }?.let { otp = it }
                                    }
                                })
                            }
                        }
                        if (o != null) IconAction(PvIcon.Copy, "Copy code", { session.clipboard.copy(o.code) }, tint = BoardTokens.link)
                    }
                }
                for (p in passkeys) {
                    n++
                    GroupRow(last = n == rows) {
                        GlyphView(Glyph.Safe, cutout = Tokens.surface)
                        Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("Passkey for ", fontSize = 15.sp)
                                Text(p.rpId, fontFamily = Mono, fontSize = 13.sp, color = Tokens.textMuted)
                            }
                            Text(
                                listOfNotNull(p.userName, p.displayName?.takeIf { it != p.userName }, "created ${formatTime(p.createdAtMs.toLong())}").joinToString(" · "),
                                fontSize = 13.sp, color = Tokens.textMuted,
                            )
                        }
                    }
                }
            }
        }
        for (u in s.urlRules) {
            Column(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Tokens.surface).padding(horizontal = 16.dp, vertical = 14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                val pinned = if (u.certSha256.isNotEmpty()) " · signer pinned" else ""
                Text((if (u.mode == "android_app") "App" else "Website") + " · " + modeLabel(u.mode).lowercase() + pinned, fontSize = 13.sp, color = Tokens.textMuted)
                Text(u.value, fontFamily = Mono, fontSize = 15.sp)
            }
        }
        if (d.attachments.isNotEmpty()) {
            SectionLabel("Attachments")
            Group {
                d.attachments.forEachIndexed { i, a ->
                    GroupRow(last = i == d.attachments.lastIndex) { Text("${a.name} · ${a.size} B", fontSize = 15.sp) }
                }
            }
            Muted("Attachments are managed on the desktop app for now.")
        }
        if (s.tags.isNotEmpty()) Muted("Tags: " + s.tags.joinToString(", "))
        Muted(listOf(kindLabel(s.kind), "updated ${formatTime(s.updatedMs)}").joinToString(" · "))
        Group {
            if (s.kind == "login") {
                GroupRow(Modifier.clickable { nav.go(Dest.History(itemId)) }) {
                    PvIconView(PvIcon.History, null, tint = Tokens.textMuted)
                    Text("Password history", fontSize = 16.sp, modifier = Modifier.weight(1f))
                }
            }
            if (!s.trashed) {
                GroupRow(Modifier.clickable {
                    runner.run("Moving to trash…") {
                        session.call { it.trashItem(itemId) }
                        session.refreshIndex()
                        nav.back()
                    }
                }, last = true) {
                    PvIconView(PvIcon.Delete, null, tint = Tokens.danger)
                    Text("Move to trash", fontSize = 16.sp, color = Tokens.danger)
                }
            } else {
                GroupRow(Modifier.clickable {
                    runner.run("Restoring…") {
                        session.call { it.restoreItem(itemId) }
                        session.refreshIndex()
                        reload++
                    }
                }) { Text("Restore", fontSize = 16.sp, color = BoardTokens.link) }
                GroupRow(Modifier.clickable {
                    runner.run("Deleting…") {
                        if (prompts.confirm("Delete for good?", "\"${s.title}\" is deleted permanently.", ok = "Delete")) {
                            session.call { it.deleteItem(itemId) }
                            nav.back()
                        }
                    }
                }, last = true) {
                    PvIconView(PvIcon.Delete, null, tint = Tokens.danger)
                    Text("Delete for good", fontSize = 16.sp, color = Tokens.danger)
                }
            }
        }
    }
}

/** The host of a URL rule's value, for the detail header; null for app rules or unparsable text. */
fun hostOf(value: String): String? {
    val v = value.trim()
    if (v.isEmpty()) return null
    return runCatching { java.net.URI(if ("://" in v) v else "https://$v").host }.getOrNull()
}

@Composable
private fun FieldText(label: String, value: String, modifier: Modifier) {
    Column(modifier.padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, fontSize = 13.sp, color = Tokens.textMuted)
        androidx.compose.foundation.text.selection.SelectionContainer { Text(value, fontFamily = Mono, fontSize = 16.sp) }
    }
}

/** The TOTP countdown ring (M-Android: 18 dp, border track, text arc). */
@Composable
private fun OtpRing(left: Int, period: Int) {
    val frac = if (period > 0) left.coerceIn(0, period).toFloat() / period else 0f
    Canvas(Modifier.size(18.dp).semantics { contentDescription = "$left seconds left" }) {
        val w = 2.5.dp.toPx()
        val inset = w / 2 + 1.dp.toPx()
        val sz = Size(size.width - inset * 2, size.height - inset * 2)
        drawArc(Tokens.border, 0f, 360f, false, Offset(inset, inset), sz, style = Stroke(w))
        drawArc(Tokens.text, -90f, 360f * frac, false, Offset(inset, inset), sz, style = Stroke(w))
    }
}

// --- edit -----------------------------------------------------------------------------------------

private val URL_MODES = listOf("host", "host+port", "domain", "prefix", "regex", "never", "android_app")

@Composable
fun ItemEditScreen(session: VaultSession, gate: SensitiveGate, runner: UiRunner, prompts: Prompts, nav: Nav, itemId: String?, kind: String) {
    var loaded by remember { mutableStateOf(itemId == null) }
    var detail by remember { mutableStateOf<ItemDetail?>(null) }
    // The revision this editor opened (`beginEdit`: the library keeps its merge base, P78A-8).
    var baseRevision by remember { mutableStateOf<ULong?>(null) }
    var title by remember { mutableStateOf("") }
    val rows = remember { mutableStateListOf<Drafts.Row>().apply { if (itemId == null) addAll(Drafts.template(kind)) } }
    val urls = remember { mutableStateListOf<UrlRule>().apply { if (itemId == null && kind == "login") add(UrlRule("", "", emptyList())) } }
    var notes by remember { mutableStateOf("") }
    var keepNotes by remember { mutableStateOf(itemId != null) }
    var favorite by remember { mutableStateOf(false) }
    var sensitive by remember { mutableStateOf(false) }
    var iconRemoved by remember { mutableStateOf(false) }
    var vaults by remember { mutableStateOf<List<VaultInfo>>(emptyList()) }
    var vaultId by remember { mutableStateOf<String?>(null) }
    var generatorFor by remember { mutableIntStateOf(-1) }
    // "Scan one-time code QR" (M-Android editor): the scanner over the editor, which keeps its state.
    var scanning by remember { mutableStateOf(false) }
    var scanNote by remember { mutableStateOf<String?>(null) }
    var focusOtp by remember { mutableStateOf(false) }
    val otpFocus = remember { FocusRequester() }

    LaunchedEffect(itemId) {
        vaults = runCatching { session.call { it.vaults() } }.getOrDefault(emptyList()).filter { it.role != "reader" }
        if (vaultId == null) vaultId = vaults.firstOrNull()?.vaultId
        if (itemId != null) {
            runCatching {
                val rev = session.call { it.beginEdit(itemId) }
                session.call { it.item(itemId) }.also { baseRevision = rev }
            }.onSuccess { d ->
                detail = d
                title = d.summary.title
                rows.clear(); rows.addAll(Drafts.rowsFor(d))
                urls.clear(); urls.addAll(d.summary.urlRules)
                favorite = d.summary.favorite
                sensitive = d.summary.sensitive
                loaded = true
            }
        }
    }

    // Leaving the editor without saving drops its base (saving drops it too; lock drops all).
    if (itemId != null) DisposableEffect(itemId) { onDispose { session.endEdit(itemId) } }

    if (generatorFor >= 0) {
        GeneratorScreen(session, runner, nav, onPick = { value ->
            val i = generatorFor
            if (value != null && i in rows.indices) rows[i] = rows[i].copy(value = value, keep = false)
            generatorFor = -1
        })
        return
    }

    if (scanning) {
        QrScanScreen(
            runner,
            onClose = { scanning = false },
            onTypeInstead = {
                // A kept stored code isn't turned into an empty field (saving that would delete it):
                // its own Replace button is the way to type a new one.
                focusOtp = Drafts.otpRowForTyping(rows) != null
                scanning = false
            },
            onScanned = { uri ->
                scanNote = if (rows.any { it.kind == "otp" && it.keep }) {
                    "The scanned one-time code replaces the stored one when you tap Save."
                } else {
                    "One-time code filled from the QR code. Tap Save to keep it."
                }
                Drafts.fillOtp(rows, uri)
                scanning = false
            },
        )
        return
    }
    LaunchedEffect(focusOtp) {
        if (focusOtp) {
            withFrameNanos {}
            runCatching { otpFocus.requestFocus() }
            focusOtp = false
        }
    }

    val heading = (if (itemId == null) "New " else "Edit ") + kindLabel(kind).lowercase()
    Screen(heading, runner, onBack = nav::back, backIcon = PvIcon.Close, backLabel = "Close", actions = {
        androidx.compose.material3.Button(
            enabled = loaded && title.isNotBlank(),
            onClick = {
                runner.run("Saving…") {
                    val draft = Drafts.draft(
                        kind, title, rows.toList(), urls.map { if (it.mode == "host") it.copy(mode = "") else it },
                        notes, keepNotes, favorite, null, sensitive,
                    )
                    if (itemId == null) {
                        val v = vaultId ?: error("no writable vault")
                        val saved = session.call { it.createItem(v, draft) }
                        session.refreshIndex()
                        nav.replace(Dest.Detail(saved.itemId))
                    } else {
                        val stored = detail!!.summary
                        val base = baseRevision ?: stored.revision
                        // D24 (reviews P78B-1, P78A-1): un-marking a sensitive item needs an Unprotect proof.
                        gate.gated(itemId, SensitivePurpose.UNPROTECT, Drafts.weakensSensitive(stored.sensitive, draft)) {
                            session.call { it.updateItem(itemId, base, draft) }
                        } ?: return@run
                        session.refreshIndex()
                        nav.back()
                    }
                }
            },
            shape = Look.cut(RoundedCornerShape(20.dp)),
            colors = androidx.compose.material3.ButtonDefaults.buttonColors(containerColor = Tokens.accent, contentColor = Tokens.onAccent),
            modifier = Modifier.padding(end = 8.dp).heightIn(min = 40.dp),
        ) { Text("Save", fontWeight = FontWeight.Bold, fontSize = 15.sp) }
    }) {
        if (!loaded) return@Screen
        if (itemId == null && vaults.size > 1) {
            var open by remember { mutableStateOf(false) }
            Box {
                SecondaryButton("Vault: " + (vaults.firstOrNull { it.vaultId == vaultId }?.name ?: "?"), { open = true })
                DropdownMenu(open, { open = false }, containerColor = Tokens.raised) {
                    vaults.forEach { v -> DropdownMenuItem(text = { Text(v.name) }, onClick = { vaultId = v.vaultId; open = false }) }
                }
            }
        }
        OutlinedTextField(
            title, { title = it }, label = { Text("Title") }, singleLine = true,
            colors = pvFieldColors(), modifier = Modifier.fillMaxWidth(),
        )
        rows.forEachIndexed { i, r ->
            val generatable = r.kind in setOf("password", "passphrase", "secret", "custom_hidden")
            if (r.keep) {
                Row(
                    Modifier.fillMaxWidth().border(1.dp, Tokens.borderStrong, Look.rounded(4.dp)).padding(start = 16.dp, end = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f).padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(r.label, fontSize = 12.sp, color = Tokens.textMuted)
                        if (r.concealed) {
                            Text("••••••••••••", fontFamily = Mono, fontSize = 16.sp, letterSpacing = 2.5.sp, color = Tokens.textMuted)
                        } else {
                            Text("Unchanged", fontSize = 15.sp, color = Tokens.textMuted)
                        }
                    }
                    if (generatable) IconAction(PvIcon.Generate, "Generate ${r.label.lowercase()}", { generatorFor = i }, tint = BoardTokens.link)
                    IconAction(PvIcon.Edit, "Replace ${r.label.lowercase()}", { rows[i] = r.copy(keep = false, value = "") })
                    IconAction(PvIcon.Close, "Remove ${r.label.lowercase()}", { rows.removeAt(i) }, tint = Tokens.textMuted)
                }
            } else {
                // Secret rows: no suggestions, no autocorrect, no learning (review P78B-8).
                HardenedTextInput(noSuggestions = r.concealed) {
                    OutlinedTextField(
                        r.value, { rows[i] = r.copy(value = it) }, label = { Text(r.label) },
                        singleLine = !r.multiline,
                        textStyle = TextStyle(fontFamily = Mono, fontSize = 16.sp),
                        visualTransformation = if (r.concealed) PasswordVisualTransformation() else VisualTransformation.None,
                        keyboardOptions = if (r.concealed) KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false) else KeyboardOptions.Default,
                        trailingIcon = {
                            Row {
                                if (generatable) IconAction(PvIcon.Generate, "Generate ${r.label.lowercase()}", { generatorFor = i }, tint = BoardTokens.link)
                                IconAction(PvIcon.Close, "Remove ${r.label.lowercase()}", { rows.removeAt(i) }, tint = Tokens.textMuted)
                            }
                        },
                        colors = pvFieldColors(),
                        modifier = Modifier.fillMaxWidth().then(if (r.kind == "otp") Modifier.focusRequester(otpFocus) else Modifier),
                    )
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextAction("+ Text field", {
                runner.run("") {
                    val label = prompts.input("New field", "", "Label") ?: return@run
                    if (label.isNotBlank()) rows.add(Drafts.custom(label.trim(), hidden = false))
                }
            })
            TextAction("+ Hidden field", {
                runner.run("") {
                    val label = prompts.input("New hidden field", "", "Label") ?: return@run
                    if (label.isNotBlank()) rows.add(Drafts.custom(label.trim(), hidden = true))
                }
            })
        }
        if (kind == "login") {
            Group {
                urls.forEachIndexed { i, u ->
                    Column {
                        Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                            BasicTextField(
                                u.value, { urls[i] = u.copy(value = it) }, singleLine = true,
                                textStyle = TextStyle(color = Tokens.text, fontFamily = Mono, fontSize = 14.sp),
                                cursorBrush = SolidColor(Tokens.accent),
                                decorationBox = { inner ->
                                    Box(Modifier.heightIn(min = 56.dp), contentAlignment = Alignment.CenterStart) {
                                        if (u.value.isEmpty()) Text("https://… or an app package", fontFamily = Mono, fontSize = 14.sp, color = Tokens.textSubtle)
                                        inner()
                                    }
                                },
                                modifier = Modifier.weight(1f).semantics { contentDescription = "Website or app" },
                            )
                            var open by remember { mutableStateOf(false) }
                            Box {
                                androidx.compose.material3.TextButton(onClick = { open = true }, modifier = Modifier.heightIn(min = 48.dp)) {
                                    Text(modeLabel(u.mode) + if (u.certSha256.isNotEmpty()) " · pinned" else "", fontSize = 13.sp, color = Tokens.textMuted)
                                }
                                DropdownMenu(open, { open = false }, containerColor = Tokens.raised) {
                                    URL_MODES.forEach { m -> DropdownMenuItem(text = { Text(modeLabel(m)) }, onClick = { urls[i] = u.copy(mode = m); open = false }) }
                                }
                            }
                            IconAction(PvIcon.Close, "Remove website", { urls.removeAt(i) }, tint = Tokens.textMuted)
                        }
                        androidx.compose.material3.HorizontalDivider(color = Tokens.border)
                    }
                }
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 52.dp).clickable { urls.add(UrlRule("", "", emptyList())) }.padding(horizontal = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) { Text("+ Add website", fontSize = 15.sp, color = BoardTokens.link) }
                androidx.compose.material3.HorizontalDivider(color = Tokens.border)
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 52.dp).clickable { scanNote = null; scanning = true }.padding(horizontal = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) { Text("Scan one-time code QR", fontSize = 15.sp, color = BoardTokens.link) }
            }
            Muted("Default: exact host (D7). \"Android app\" = a package name.")
            scanNote?.let { Banner(Glyph.Safe, it) }
            // data-model §17: the stored website icon can only be removed here (no upload). Its own
            // edit at once, not part of Save (as on the desktop).
            if (itemId != null && detail?.summary?.iconKey != null) {
                SwitchCard(
                    "Website icon",
                    if (iconRemoved) "Removed. Lists show the letter again until the browser saves a new one."
                    else "Saved from the site when you filled or saved this login in the browser.",
                    checked = null,
                ) {}
                if (!iconRemoved) {
                    TextAction("Remove icon", {
                        runner.run("Removing the icon…") {
                            session.call { it.removeItemIcon(itemId) }
                            detail?.summary?.iconKey?.let(session.icons::forget)
                            iconRemoved = true
                        }
                    })
                }
            }
        }
        if (keepNotes) {
            SwitchCard("Notes", "Stored notes kept", checked = null) {}
            TextAction("Replace notes", { keepNotes = false; notes = "" })
        } else {
            // Notes are a secret (D3): no suggestions, no autocorrect, no learning (review P78B-8).
            HardenedTextInput(noSuggestions = true) {
                OutlinedTextField(
                    notes, { notes = it }, label = { Text("Notes") },
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    colors = pvFieldColors(), modifier = Modifier.fillMaxWidth(),
                )
            }
        }
        SwitchCard("Sensitive", "Fingerprint again to show or fill", sensitive) { sensitive = it }
        SwitchCard("Favourite", null, favorite) { favorite = it }
    }
}

/** A surface card with a label, an optional sub-line and a switch (M-Android editor "Sensitive"). */
@Composable
fun SwitchCard(label: String, sub: String?, checked: Boolean?, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 64.dp).clip(RoundedCornerShape(16.dp)).background(Tokens.surface).padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(Modifier.weight(1f).padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(label, fontSize = 16.sp)
            if (sub != null) Text(sub, fontSize = 13.sp, color = Tokens.textMuted)
        }
        if (checked != null) Switch(checked, onChange, enabled = enabled, colors = pvSwitchColors(), modifier = Modifier.semantics { contentDescription = label })
    }
}

// --- history --------------------------------------------------------------------------------------

@Composable
fun HistoryScreen(session: VaultSession, gates: Gates, runner: UiRunner, nav: Nav, itemId: String) {
    var entries by remember { mutableStateOf<List<PasswordHistoryEntry>>(emptyList()) }
    var sensitive by remember { mutableStateOf(true) }
    val revealed = remember { mutableStateMapOf<UInt, String>() }
    LaunchedEffect(itemId) {
        runCatching {
            sensitive = session.call { it.item(itemId) }.summary.sensitive
            entries = session.call { it.passwordHistory(itemId) }
        }
    }
    suspend fun reveal(index: UInt) =
        gates.gated(itemId, SensitivePurpose.REVEAL, sensitive) { session.call { it.revealField(itemId, "history:$index") } }
    Screen("Password history", runner, onBack = nav::back) {
        if (entries.isEmpty()) Lead("No earlier passwords.")
        if (entries.isNotEmpty()) {
            Group {
                entries.forEachIndexed { i, e ->
                    val v = revealed[e.index]
                    GroupRow(last = i == entries.lastIndex, minHeight = 64.dp, endPadding = 8.dp) {
                        Column(Modifier.weight(1f).padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text("${formatTime(e.retiredMs)} · ${e.reason}" + (e.via?.let { " · $it" } ?: ""), fontSize = 13.sp, color = Tokens.textMuted)
                            if (v != null) SecretValue(v) else Text("••••••••••••", fontFamily = Mono, fontSize = 16.sp, letterSpacing = 2.5.sp, color = Tokens.textMuted)
                        }
                        IconAction(if (v == null) PvIcon.Reveal else PvIcon.Hide, if (v == null) "Show" else "Hide", {
                            if (v != null) revealed.remove(e.index)
                            else runner.run("Revealing…") { reveal(e.index)?.let { revealed[e.index] = it } }
                        })
                        IconAction(PvIcon.Copy, "Copy", {
                            runner.run("Copying…") {
                                ((if (sensitive) null else v) ?: reveal(e.index))?.let { session.clipboard.copy(it) }
                            }
                        }, tint = BoardTokens.link)
                    }
                }
            }
        }
    }
}

// --- generator ------------------------------------------------------------------------------------

/** The generator; with [onPick] it hands the value to the editor (null = cancelled). */
@Composable
fun GeneratorScreen(session: VaultSession, runner: UiRunner, nav: Nav, onPick: ((String?) -> Unit)?) {
    var passphrase by remember { mutableStateOf(false) }
    var length by remember { mutableFloatStateOf(24f) }
    var words by remember { mutableFloatStateOf(7f) }
    var digits by remember { mutableStateOf(true) }
    var symbols by remember { mutableStateOf(true) }
    var value by remember { mutableStateOf<String?>(null) }
    var bits by remember { mutableDoubleStateOf(0.0) }

    fun gen() = runCatching {
        if (passphrase) generatePassphrase(words.toUInt(), PassphraseSeparator.HYPHEN)
        else generatePassword(PasswordOptions(length.toUInt(), digits, symbols, null))
    }.onSuccess { value = it.value; bits = it.entropyBits }

    LaunchedEffect(passphrase, length, words, digits, symbols) { gen() }

    Screen(
        "Generator", runner,
        onBack = if (onPick != null) { { onPick(null) } } else null,
    ) {
        // M-Android segmented control; "PIN" isn't built (the core generator has no letters-off mode).
        Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).border(1.dp, Tokens.borderStrong, RoundedCornerShape(20.dp))) {
            Segment("Random", !passphrase, Modifier.weight(1f)) { passphrase = false }
            Box(Modifier.width(1.dp).height(40.dp).background(Tokens.borderStrong))
            Segment("Passphrase", passphrase, Modifier.weight(1f)) { passphrase = true }
        }
        value?.let { v ->
            Box(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Tokens.sunken)
                    .border(1.dp, Tokens.border, RoundedCornerShape(16.dp)).padding(horizontal = 16.dp, vertical = 20.dp),
            ) { SecretValue(v, size = 20) }
        }
        // The board colours the estimate "safe" with a check; the core gives no verdict for a
        // generated value, so the number stands alone (no invented threshold).
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("≈ ${bits.toInt()} bits", fontFamily = Mono, fontSize = 14.sp, color = Tokens.text)
            Text(if (passphrase) "· ${words.toInt()} words" else "· ${length.toInt()} characters", fontSize = 14.sp, color = Tokens.textMuted)
        }
        Column(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Tokens.surface).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(if (passphrase) "Words" else "Length", fontSize = 15.sp)
                Text(if (passphrase) "${words.toInt()}" else "${length.toInt()}", fontFamily = Mono, fontSize = 15.sp)
            }
            val sliderColors = SliderDefaults.colors(thumbColor = Tokens.accent, activeTrackColor = Tokens.accent, inactiveTrackColor = Tokens.border)
            if (passphrase) {
                Slider(words, { words = it }, valueRange = 4f..12f, steps = 7, colors = sliderColors, modifier = Modifier.semantics { contentDescription = "Words" })
            } else {
                Slider(length, { length = it }, valueRange = 8f..64f, steps = 55, colors = sliderColors, modifier = Modifier.semantics { contentDescription = "Length" })
            }
        }
        if (!passphrase) {
            Group {
                GroupRow {
                    Text("Digits", fontSize = 16.sp, modifier = Modifier.weight(1f))
                    Switch(digits, { digits = it }, colors = pvSwitchColors(), modifier = Modifier.semantics { contentDescription = "Digits" })
                }
                GroupRow(last = true) {
                    Text("Symbols", fontSize = 16.sp, modifier = Modifier.weight(1f))
                    Switch(symbols, { symbols = it }, colors = pvSwitchColors(), modifier = Modifier.semantics { contentDescription = "Symbols" })
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            SecondaryButton("Again", { gen() }, Modifier.weight(1f))
            if (onPick != null) {
                PrimaryButton("Use", { onPick(value) }, Modifier.weight(1f))
            } else {
                PrimaryButton("Copy", { value?.let { session.clipboard.copy(it) } }, Modifier.weight(1f))
            }
        }
    }
}

/** One segment of a segmented control (generator mode, Settings → Theme): selection fill when on. */
@Composable
internal fun Segment(label: String, on: Boolean, modifier: Modifier, onClick: () -> Unit) {
    Box(
        modifier.heightIn(min = 48.dp).background(if (on) Tokens.selection else androidx.compose.ui.graphics.Color.Transparent)
            .clickable(onClick = onClick).semantics { selected = on },
        contentAlignment = Alignment.Center,
    ) { Text(label, fontSize = 14.sp, fontWeight = FontWeight.Medium, color = if (on) Tokens.onSelection else Tokens.text) }
}
