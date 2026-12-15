package org.example.pvault.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import android.graphics.drawable.Icon
import org.example.pvault.R
import android.widget.inline.InlinePresentationSpec
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import org.example.pvault.PvaultApp
import org.example.pvault.ffi.MatchContext
import org.example.pvault.ffi.ThemeId
import org.example.pvault.platform.AppSigners
import org.example.pvault.ui.AppTheme
import org.example.pvault.ui.MainActivity
import org.example.pvault.ui.ThemePalette
import androidx.compose.ui.graphics.toArgb

/**
 * The AutofillService (PLAN §4 Android, url-matching §7.2). It never holds a secret: every dataset
 * it returns carries **no values**, only an authentication IntentSender, so a password reaches the
 * app being filled only after the user picked it and [AutofillAuthActivity] unlocked (biometric
 * quick unlock, the D24 prompt for sensitive items) and fetched it with `fillCredential`.
 *
 * Suggestions come from the D20 index (site + username) matched by the core matcher, so they work
 * while the vault is locked. Inline chips (keyboard) when the IME asks for them, a dropdown otherwise.
 * Saving new logins is not implemented in Phase 8 (onSaveRequest answers nothing; README).
 */
class PvaultAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
        val parsed = StructureParser.parse(structure)
        if (parsed.packageName == packageName) return callback.onSuccess(null) // never fill ourselves
        val cls = FieldClassifier.classify(parsed.nodes)
        if (cls.isEmpty) return callback.onSuccess(null)

        val app = AppSigners.of(packageManager, parsed.packageName)
        val target = FillTarget(
            packageName = parsed.packageName,
            webDomain = cls.webDomain,
            webScheme = cls.webScheme,
            inWebview = cls.inWebview,
            usernameIds = cls.usernames.mapNotNull(parsed.ids::get),
            passwordIds = cls.passwords.mapNotNull(parsed.ids::get),
            otpIds = cls.otps.mapNotNull(parsed.ids::get),
        )
        if (target.allIds.isEmpty()) return callback.onSuccess(null)

        // (package, signers, lineage, webDomain, webScheme, inWebview); `package` is a Kotlin keyword.
        val context = MatchContext.AndroidApp(
            parsed.packageName, app?.signers.orEmpty(), app?.lineage.orEmpty(),
            cls.webDomain, cls.webScheme, cls.inWebview,
        )
        val inlineReq = request.inlineSuggestionsRequest
        val specs = inlineReq?.inlinePresentationSpecs.orEmpty()
        val maxInline = inlineReq?.maxSuggestionCount ?: 0
        val index = (application as PvaultApp).session.store.identities
        val result = try {
            Suggestions.evaluate(index, context, max = if (maxInline > 0) maxInline - 1 else MAX_DROPDOWN)
        } catch (_: Exception) {
            Suggestions.Result(emptyList(), true, null)
        }

        val response = FillResponse.Builder()
        // A new request replaces the rows shown before: their tickets go (review P78B-2).
        AutofillAuthActivity.tickets.newRequest(parsed.packageName)
        var slot = 0
        for (offer in result.direct) {
            val row = Rows.offer(offer)
            response.addDataset(
                dataset(target, row, spec(specs, slot++), AutofillAuthActivity.fillIntent(this, target, offer.itemId)),
            )
        }
        // Always one way into the full picker (search, flagged matches, siblings, the DC-9 warning).
        response.addDataset(
            dataset(target, Rows.search(getString(org.example.pvault.R.string.autofill_search), result.warning != null),
                spec(specs, slot), AutofillAuthActivity.pickIntent(this, target)),
        )
        callback.onSuccess(response.build())
    }

    /** The IME's spec for suggestion [i]; the last spec applies to every further one (platform rule). */
    private fun spec(specs: List<InlinePresentationSpec>, i: Int) = specs.getOrNull(i) ?: specs.lastOrNull()

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // No save flow in Phase 8 (not declared in the response, so this isn't called).
        callback.onSuccess()
    }

    private fun dataset(target: FillTarget, row: Rows.Row, spec: InlinePresentationSpec?, auth: PendingIntent): Dataset {
        val menu = RemoteViews(packageName, DropdownColors.layout()).apply {
            val c = DropdownColors.current()
            setInt(R.id.autofill_row, "setBackgroundColor", c.row)
            setImageViewResource(R.id.autofill_icon, row.icon)
            setInt(R.id.autofill_icon, "setColorFilter", c.icon(row.icon))
            setTextViewText(R.id.autofill_title, row.title)
            setTextColor(R.id.autofill_title, if (row.accent) c.link else c.text)
            setTextColor(R.id.autofill_subtitle, c.muted)
            if (row.subtitle != null) {
                setTextViewText(R.id.autofill_subtitle, row.subtitle)
            } else {
                setViewVisibility(R.id.autofill_subtitle, android.view.View.GONE)
            }
            setContentDescription(R.id.autofill_title, row.description)
        }
        val p = Presentations.Builder().setMenuPresentation(menu)
        inline(spec, row)?.let(p::setInlinePresentation)
        val presentations = p.build()
        val b = Dataset.Builder(presentations)
        // No values (null): the dataset is authenticated, values come back from AutofillAuthActivity.
        for (id: AutofillId in target.allIds) b.setField(id, Field.Builder().build())
        b.setAuthentication(auth.intentSender)
        return b.build()
    }

    /**
     * The keyboard chip. Only its **content** is ours (start icon, title, sub-line, description):
     * the chip's shape, background, text colours and font come from the IME's own style in [spec]
     * (`InlineSuggestionUi.newStyleBuilder` is the IME's API), so the M-Android dark chip shows
     * only on keyboards whose style is dark.
     */
    // `Content.getSlice()` is how androidx.autofill's own docs and samples hand the UI to
    // InlinePresentation; lint flags it as library-restricted (RestrictedApi false positive).
    @android.annotation.SuppressLint("RestrictedApi")
    private fun inline(spec: InlinePresentationSpec?, row: Rows.Row): InlinePresentation? {
        if (spec == null) return null
        if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) return null
        val attribution = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val b = InlineSuggestionUi.newContentBuilder(attribution)
            .setTitle(row.chipTitle)
            .setContentDescription(row.description)
        if (row.chipIcon) b.setStartIcon(Icon.createWithResource(this, row.icon))
        row.chipSubtitle?.let(b::setSubtitle)
        return InlinePresentation(b.build().slice, spec, false)
    }

    companion object {
        const val MAX_DROPDOWN = 5
    }
}

/**
 * The dropdown rows' colours (M-Android "Autofill · dropdown": raised row, text / link title,
 * muted sub-line) in the cached account theme ([AppTheme], set from the cache at process start).
 * Icons keep their roles: the key mark in `text`, the lock (sensitive) muted, search in the link colour.
 */
data class DropdownColors(val row: Int, val text: Int, val link: Int, val muted: Int) {
    fun icon(res: Int): Int = when (res) {
        R.drawable.ic_search -> link
        R.drawable.ic_lock -> muted
        else -> text
    }

    companion object {
        fun of(p: ThemePalette) = DropdownColors(p.raised.toArgb(), p.text.toArgb(), p.accentHover.toArgb(), p.textMuted.toArgb())
        fun current() = of(AppTheme.palette)

        /** The row layout: its fonts are fixed in XML (RemoteViews can't set a typeface), so Kreatura has its own. */
        fun layout(t: ThemeId = AppTheme.id): Int =
            if (t == ThemeId.KREATURA) R.layout.autofill_dataset_kreatura else R.layout.autofill_dataset
    }
}
