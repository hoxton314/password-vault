package org.example.pvault.autofill

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.Presentations
import android.app.assist.AssistStructure
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.unit.sp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import org.example.pvault.PvaultApp
import org.example.pvault.ffi.ItemFilter
import org.example.pvault.ffi.ItemSummary
import org.example.pvault.ffi.MatchContext
import org.example.pvault.ffi.SensitivePurpose
import org.example.pvault.platform.AppIdentity
import org.example.pvault.platform.AppSigners
import org.example.pvault.session.Drafts
import org.example.pvault.session.VaultSession
import org.example.pvault.ui.*

/**
 * Started by the autofill framework when the user picks one of our datasets (its authentication
 * IntentSender). Unlocks with biometrics if needed (quick unlock; the master password only in the
 * app), runs the D24 proof for sensitive items (one prompt = one fill), then fetches the one credential with
 * `fillCredential` and returns a Dataset **with values**: the only place a secret leaves the app for
 * a fill. Mode "pick": the full picker (flagged matches, siblings, search, copy only for web content
 * in other apps, url-matching §7.2).
 *
 * The intent is not trusted (review P78B-2): the framework hands its IntentSender to the filled
 * app's process and it must be mutable. It carries only a one-time nonce; the request's package,
 * web domain, fields and offered item come from [FillTickets], redeemed once, for the same package
 * (the result's recipient and the assist structure's activity) and the same web domain. A dataset
 * offered directly is filled only if the matcher, re-run now, still offers it directly; otherwise
 * the picker opens.
 */
class AutofillAuthActivity : ComponentActivity() {
    private val session get() = (application as PvaultApp).session

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SecureWindow.harden(window) // FLAG_SECURE, overlays hidden, touches, a11y, autofill (P78B-6/8)
        themeWindow(window)
        setRecentsScreenshotEnabled(false)
        setResult(Activity.RESULT_CANCELED)
        val ticket = redeemTicket() ?: return finish()
        val target = ticket.payload
        val itemId = ticket.itemId
        val prompts = Prompts()
        val gates = Gates(this, session, prompts)
        val runner = UiRunner(lifecycleScope, prompts) { gates.deviceKey("Confirm it's you") }

        // The label is the app's own claim: always next to the package (as appName does).
        val caption = "Password Vault · filling " + appName(AppSigners.of(packageManager, target.packageName), target.packageName)

        setContent {
            PvaultTheme { HardenedTextInput {
                Box(Modifier.fillMaxSize().background(Tokens.bg).safeDrawingPadding()) {
                    val state by session.state.collectAsState()
                    var picker by remember { mutableStateOf(itemId == null) }
                    when (state) {
                        is VaultSession.State.Unlocked ->
                            if (!picker && itemId != null) FillOne(target, itemId, caption, gates, runner, prompts) { picker = true }
                            else Picker(target, gates, runner, prompts)
                        is VaultSession.State.Locked -> Locked(gates, runner, caption)
                        VaultSession.State.NoDevice -> NotEnrolledForRequest(runner, caption, ::openApp, ::finish)
                    }
                    TailscaleHost(runner, state)
                    PromptHost(prompts)
                }
            } }
        }
    }

    /**
     * The ticket this intent's nonce stands for, or null (unknown, used, expired, or another app /
     * page than the one it was issued for). Observed identities: the activity that receives our
     * result (system-recorded) and the assist structure the framework adds to the intent.
     */
    private fun redeemTicket(): FillTickets.Ticket<FillTarget>? {
        val nonce = intent.getStringExtra(EXTRA_NONCE)
        val structure = runCatching {
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        }.getOrNull()
        val parsed = structure?.let { runCatching { StructureParser.parse(it) }.getOrNull() }
        val observedDomain: FillTickets.Observed<String?> = when {
            structure == null -> FillTickets.Observed.Unknown
            // An unreadable structure: a domain no ticket has, so the nonce is spent and refused.
            parsed == null -> FillTickets.Observed.Seen("\u0000unreadable")
            else -> FillTickets.Observed.Seen(FieldClassifier.classify(parsed.nodes).webDomain)
        }
        val packages = listOf(
            callingActivity?.packageName,
            structure?.activityComponent?.packageName?.ifEmpty { null },
        )
        return tickets.redeem(nonce, packages, observedDomain, System.currentTimeMillis())
    }

    private fun openApp() {
        startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        finish()
    }

    @Composable
    private fun Locked(gates: Gates, runner: UiRunner, caption: String) {
        val quick = remember { session.quickUnlockCheck() != null }
        LaunchedEffect(Unit) { if (quick) runner.run("Unlocking…") { gates.quickUnlock() } }
        LockedForRequest(
            runner, caption, quick,
            onFingerprint = { runner.run("Unlocking…") { gates.quickUnlock() } },
            onOpenApp = ::openApp,
            onCancel = ::finish,
        )
    }

    private fun matchContext(target: FillTarget, app: AppIdentity?) = MatchContext.AndroidApp(
        target.packageName, app?.signers.orEmpty(), app?.lineage.orEmpty(),
        target.webDomain, target.webScheme, target.inWebview,
    )

    /**
     * A dataset the service offered directly: re-match for this target, gate, fetch, return. If the
     * item isn't (or is no longer) a direct offer for it, [toPicker] (review P78B-2).
     *
     * M-Android "Autofill · unlock to fill": the screen names the item and the target app behind the
     * D24 prompt, which still opens by itself. If that prompt is cancelled the screen stays, with
     * "Use fingerprint" (the same gated fill again) and Cancel (orchestrator 2026-11-18); the
     * master password stays the prompt's own negative button, as before.
     */
    @Composable
    private fun FillOne(target: FillTarget, itemId: String, caption: String, gates: Gates, runner: UiRunner, prompts: Prompts, toPicker: () -> Unit) {
        var item by remember { mutableStateOf<ItemSummary?>(null) }
        var appLabel by remember { mutableStateOf<String?>(null) }
        var ready by remember { mutableStateOf(false) }
        var stopped by remember { mutableStateOf(false) }
        // Every attempt re-runs the direct-fill check (review): the screen may stay open across a sync.
        val attempt = {
            runner.run("Filling…") {
                stopped = false
                try {
                    val app = AppSigners.of(packageManager, target.packageName)
                    appLabel = app?.label?.takeIf { it.isNotBlank() && it != target.packageName }
                    val c = candidatesFor(target, app)
                    val summary = c?.items?.firstOrNull { it.itemId == itemId }
                    val web = FillPolicy.webContent(target.webDomain, target.inWebview)
                    if (c == null || !FillPolicy.directFillAllowed(c.outcome, itemId, summary?.sensitive ?: true, web)) {
                        toPicker()
                        return@run
                    }
                    item = summary
                    ready = true
                    fill(target, itemId, gates, prompts, pinFor = null)
                } finally {
                    if (!isFinishing) stopped = true // cancelled or failed: stay, offer again
                }
            }
        }
        LaunchedEffect(itemId) { attempt() }
        val s = item
        StepScreen(runner) {
            RequestCaption(caption)
            if (s == null) {
                Headline("Filling…", 26)
                return@StepScreen
            }
            Headline((if (s.sensitive) "Unlock to fill" else "Filling") + " \u201c${s.title}\u201d", 26)
            if (s.sensitive) Lead("This item is marked sensitive, so it asks every time, even while the vault is unlocked.")
            // A direct offer is an unflagged app match (FillPolicy: never into web content), i.e. pinned.
            TargetCard("Will fill into", appLabel?.let { "\"$it\"" } ?: target.packageName, "${target.packageName} · signer pinned")
            if (ready && stopped) {
                BottomActions {
                    PrimaryButton(if (s.sensitive) "Use fingerprint" else "Fill", { attempt() }, Modifier.fillMaxWidth())
                    TextAction("Cancel", ::finish, Modifier.fillMaxWidth(), plain = true)
                }
            }
        }
    }

    @Composable
    private fun Picker(target: FillTarget, gates: Gates, runner: UiRunner, prompts: Prompts) {
        var candidates by remember { mutableStateOf<FillPolicy.Candidates>(FillPolicy.Candidates.Loading) }
        var query by remember { mutableStateOf("") }
        var results by remember { mutableStateOf<List<ItemSummary>>(emptyList()) }
        val app = remember { AppSigners.of(packageManager, target.packageName) }
        val name = remember { appName(app, target.packageName) }
        var full by remember { mutableStateOf<org.example.pvault.ffi.FillCandidates?>(null) }
        LaunchedEffect(Unit) {
            val r = candidatesFor(target, app)
            full = r
            candidates = if (r != null) FillPolicy.Candidates.Loaded(r.outcome) else FillPolicy.Candidates.Failed
        }
        LaunchedEffect(query) {
            results = if (query.isBlank()) emptyList() else runCatching {
                session.call { it.items(ItemFilter(null, query.trim(), false)) }.filter { it.kind == "login" }
            }.getOrDefault(emptyList())
        }
        val web = FillPolicy.webContent(target.webDomain, target.inWebview)
        // Fails closed: copy only while matches load, if they failed, or for web content.
        val copyOnly = FillPolicy.copyOnly(web, candidates)
        Screen("Fill $name", runner) {
            if (target.webDomain != null) Muted("The app reports the web page ${target.webDomain}.")
            if (web || (candidates as? FillPolicy.Candidates.Loaded)?.outcome?.warning == "web_content_in_app") {
                Banner(
                    Glyph.Attention,
                    "$name shows web content (${target.webDomain ?: "a WebView"}). Nothing is filled into it; you can copy a value instead.",
                )
            }
            when (val c = candidates) {
                FillPolicy.Candidates.Loading -> Muted("Looking for matches…")
                FillPolicy.Candidates.Failed -> Muted("Couldn't look up matches. You can search and copy a value.")
                is FillPolicy.Candidates.Loaded -> {
                    val byId = full?.items.orEmpty().associateBy { it.itemId }
                    if (c.outcome.matches.isNotEmpty()) SectionTitle("Matches")
                    for (m in c.outcome.matches) {
                        val s = byId[m.itemId] ?: continue
                        Row1(s, m.flags, canFill = !copyOnly && "copy_only" !in m.flags, runner, onFill = {
                            fill(target, s.itemId, gates, prompts, pinFor = if ("app_unpinned" in m.flags) app else null)
                        }, gates)
                    }
                    if (c.outcome.siblings.isNotEmpty()) SectionTitle("Other subdomains (never filled automatically)")
                    for (sib in c.outcome.siblings) {
                        val s = byId[sib.itemId] ?: continue
                        Muted("This login is for ${sib.storedHost}")
                        Row1(s, sib.flags, canFill = !copyOnly && "copy_only" !in sib.flags, runner, onFill = {
                            // url-matching §8: confirm with both full hosts named (review P78B-7).
                            val confirm = FillPolicy.siblingConfirmation(sib.storedHost, target.webDomain)
                            if (confirm != null && prompts.confirm(confirm.first, confirm.second, ok = "Fill")) {
                                fill(target, s.itemId, gates, prompts, pinFor = null)
                            }
                        }, gates)
                    }
                }
            }
            SectionTitle("Search")
            OutlinedTextField(query, { query = it }, label = { Text("Search logins") }, singleLine = true, colors = pvFieldColors(), modifier = Modifier.fillMaxWidth())
            for (s in results) {
                Row1(s, emptyList(), canFill = !copyOnly, runner, onFill = {
                    if (prompts.confirm("Fill into $name?", "\"${s.title}\" isn't saved for this app or site. Fill it anyway?", ok = "Fill")) {
                        fill(target, s.itemId, gates, prompts, pinFor = null)
                    }
                }, gates)
            }
            TextAction("Cancel", ::finish, Modifier.fillMaxWidth(), plain = true)
        }
    }

    /** `fillCandidates` for the target, or null if it failed (callers fail closed). */
    private suspend fun candidatesFor(target: FillTarget, app: AppIdentity?): org.example.pvault.ffi.FillCandidates? = try {
        session.call { it.fillCandidates(matchContext(target, app)) }
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (_: Exception) {
        null
    }

    @Composable
    private fun Row1(
        s: ItemSummary,
        flags: List<String>,
        canFill: Boolean,
        runner: UiRunner,
        onFill: suspend () -> Unit,
        gates: Gates,
    ) {
        Group {
            Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                LetterTile(s.title)
                Column(Modifier.weight(1f)) {
                    Text(s.title, fontSize = 16.sp)
                    s.subtitle?.let { Text(it, fontFamily = Mono, fontSize = 12.sp, color = Tokens.textMuted) }
                    if (flags.isNotEmpty()) Text(flags.joinToString(", "), fontSize = 12.sp, color = Tokens.attention)
                }
                if (s.sensitive) PvIconView(PvIcon.Lock, "Sensitive", size = 18.dp, tint = Tokens.textMuted)
            }
            Row(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (canFill) PrimaryButton("Fill", { runner.run("Filling…") { onFill() } })
                SecondaryButton("Copy user", { runner.run("Copying…") { copy(s, "username", gates) } }, compact = true)
                SecondaryButton("Copy password", { runner.run("Copying…") { copy(s, "password", gates) } }, compact = true)
            }
        }
    }

    /** Copies one value; the password of a sensitive item needs its own D24 proof (the user name never does). */
    private suspend fun copy(s: ItemSummary, field: String, gates: Gates) {
        val value = gates.gated(s.itemId, SensitivePurpose.REVEAL, s.sensitive && field != "username") {
            session.call { it.revealField(s.itemId, field) }
        } ?: return
        session.clipboard.copy(value, sensitive = field != "username")
    }

    /**
     * Gate, fetch, return the filled dataset. `pinFor`: an `app_unpinned` match (url-matching §6.3):
     * after the fill, offer to pin the app's signer, showing its digest and install record (DC-33).
     */
    private suspend fun fill(target: FillTarget, itemId: String, gates: Gates, prompts: Prompts, pinFor: AppIdentity?) {
        val detail = session.call { it.item(itemId) }
        // D24: a Fill proof for exactly this one fill (P78A-1); cancelled = nothing is filled.
        val cred = gates.gated(itemId, SensitivePurpose.FILL, detail.summary.sensitive) {
            session.call { it.fillCredential(itemId) }
        } ?: return
        val menu = RemoteViews(packageName, android.R.layout.simple_list_item_1)
        val b = Dataset.Builder(Presentations.Builder().setMenuPresentation(menu).build())
        fun put(ids: List<android.view.autofill.AutofillId>, v: String?) {
            if (v == null) return
            for (id in ids) b.setField(id, Field.Builder().setValue(AutofillValue.forText(v)).build())
        }
        put(target.usernameIds, cred.username)
        put(target.passwordIds, cred.password)
        put(target.otpIds, cred.otp?.code)
        val dataset = try {
            b.build()
        } catch (_: IllegalStateException) {
            null // nothing to fill (no value for any field)
        }
        if (dataset != null) setResult(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
        if (pinFor != null && pinFor.signers.isNotEmpty()) offerPin(itemId, pinFor, prompts)
        finish()
    }

    private suspend fun offerPin(itemId: String, app: AppIdentity, prompts: Prompts) {
        val digests = app.signers.map(AppSigners::hex)
        val title = runCatching { session.call { it.item(itemId) }.summary.title }.getOrNull()
        val what = if (title != null) "filled \"$title\" into" else "filled a login into"
        if (!prompts.pinSigner(app, digests, what)) return
        runCatching {
            val d = session.call { it.item(itemId) }
            val rules = Drafts.pinned(d.summary.urlRules, app.packageName, digests)
            session.call { it.updateItem(itemId, d.summary.revision, Drafts.withRules(d, rules)) }
            session.refreshIndex()
        }
    }

    /** "Label (package)" for the confirmations; the label is the app's own claim, the package isn't. */
    private fun appName(app: AppIdentity?, pkg: String): String =
        app?.label?.takeIf { it.isNotBlank() && it != pkg }?.let { "\"$it\" ($pkg)" } ?: pkg

    companion object {
        private const val EXTRA_NONCE = "pvault.nonce"

        /** The fill requests' tickets (this process only; process death = tap the field again). */
        val tickets = FillTickets<FillTarget>()

        fun fillIntent(ctx: Context, target: FillTarget, itemId: String) = pending(ctx, target, itemId)

        fun pickIntent(ctx: Context, target: FillTarget) = pending(ctx, target, null)

        /**
         * One PendingIntent per dataset, carrying only its nonce. Mutable because the framework
         * fills in the assist structure (Dataset.Builder.setAuthentication); one-shot so the filled
         * app can't send it a second time; explicit component, so no other app can redirect it; the
         * nonce as identifier, so no two datasets share (or cancel) a PendingIntent.
         */
        private fun pending(ctx: Context, target: FillTarget, itemId: String?): android.app.PendingIntent {
            val nonce = tickets.issue(target.packageName, target.webDomain, itemId, target, System.currentTimeMillis())
            val i = Intent(ctx, AutofillAuthActivity::class.java).setIdentifier(nonce).putExtra(EXTRA_NONCE, nonce)
            return android.app.PendingIntent.getActivity(
                ctx, 0, i,
                android.app.PendingIntent.FLAG_MUTABLE or android.app.PendingIntent.FLAG_ONE_SHOT,
            )
        }
    }
}
