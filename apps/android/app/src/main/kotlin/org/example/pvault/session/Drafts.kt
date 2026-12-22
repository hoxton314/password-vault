package org.example.pvault.session

import org.example.pvault.ffi.FieldDraft
import org.example.pvault.ffi.ItemDetail
import org.example.pvault.ffi.ItemDraft
import org.example.pvault.ffi.UrlRule
import org.example.pvault.ffi.itemTemplate

/**
 * Item drafts for the editor (the FFI's rules = the Linux desktop's: a draft lists the whole item, a
 * kept field carries `keep = true` and no value, so editing never needs a reveal). Pure.
 */
object Drafts {
    /** The multi-line field kinds (`itemTemplate`'s `multiline`), for rows of stored items. */
    val MULTILINE_KINDS = setOf("body", "private_key")

    /** One editable row: either kept (stored value, untouched) or a new value typed by the user. */
    data class Row(
        val fieldId: String?,
        val label: String,
        val kind: String,
        val concealed: Boolean,
        /** The new value; ignored while [keep]. */
        val value: String = "",
        val keep: Boolean = false,
        /** A multi-line value (note body, private key). */
        val multiline: Boolean = kind in MULTILINE_KINDS,
    ) {
        fun toDraft() = FieldDraft(fieldId, label, kind, if (keep) "" else value, keep)
    }

    /**
     * The fields a new item of [kind] starts with: the library's `itemTemplate` (the Linux
     * desktop's form, so every client offers the same fields).
     */
    fun template(kind: String): List<Row> = itemTemplate(kind).map {
        Row(null, it.label, it.kind, it.concealed, value = it.value, multiline = it.multiline)
    }

    /** Field ids that appear in a view but never in a draft (reveal-only or derived). */
    private fun draftable(id: String): Boolean =
        id != "notes" && !id.startsWith("history:") && !id.startsWith("attachment:") &&
            id !in setOf("public_key", "fingerprint", "key_type", "site")

    /** Rows for editing an existing item: every stored field kept. */
    fun rowsFor(detail: ItemDetail): List<Row> = detail.fields.filter { draftable(it.fieldId) }.map {
        Row(it.fieldId, it.label, it.kind, it.concealed, keep = true)
    }

    /** The login's one-time-code field kind (an `otpauth://` URI, concealed). */
    const val OTP_KIND = "otp"

    /** A new, empty one-time-code row as the login template has it. */
    private fun otpRow(): Row = template("login").first { it.kind == OTP_KIND }

    /**
     * A scanned `otpauth://` URI (already accepted by the core's parser, `OtpQr.classify`) into the
     * one-time-code row: a stored code becomes a replacement (same field id), an editable row gets
     * the value, and a login without one gets the template's row. Nothing is saved here.
     */
    fun fillOtp(rows: MutableList<Row>, uri: String) {
        val i = rows.indexOfFirst { it.kind == OTP_KIND }
        if (i >= 0) rows[i] = rows[i].copy(value = uri, keep = false) else rows.add(otpRow().copy(value = uri))
    }

    /**
     * "Type the otpauth:// link instead": the index of the editable one-time-code row to focus,
     * adding an empty one when the login has none. `null` while the stored code is kept: turning it
     * into an empty field would delete it on Save, so the row's own Replace button stays the way.
     */
    fun otpRowForTyping(rows: MutableList<Row>): Int? {
        val i = rows.indexOfFirst { it.kind == OTP_KIND }
        return when {
            i < 0 -> { rows.add(otpRow()); rows.lastIndex }
            rows[i].keep -> null
            else -> i
        }
    }

    /** A new custom field row (`custom_text` / `custom_hidden`). */
    fun custom(label: String, hidden: Boolean) =
        Row(null, label, if (hidden) "custom_hidden" else "custom_text", hidden)

    fun draft(
        kind: String,
        title: String,
        rows: List<Row>,
        urls: List<UrlRule>,
        notes: String?,
        keepNotes: Boolean,
        favorite: Boolean,
        tags: List<String>?,
        sensitive: Boolean?,
    ): ItemDraft = ItemDraft(
        kind = kind,
        title = title.trim(),
        // A new row left empty is not created (an empty built-in would just be stored empty).
        fields = rows.filter { it.keep || it.fieldId != null || it.value.isNotEmpty() }.map { it.toDraft() },
        urlRules = if (kind == "login") urls.filter { it.value.isNotBlank() } else emptyList(),
        notes = if (keepNotes) null else notes?.takeIf { it.isNotEmpty() },
        keepNotes = keepNotes,
        favorite = favorite,
        tags = tags,
        sensitive = sensitive,
    )

    /**
     * An update that weakens D24 for a stored sensitive item: it turns the flag off (crypto §10,
     * review P78B-1; the daemon's `gate_update`). Such a save needs the D24 gate first. `null`
     * keeps the stored flag, `true` keeps it on.
     */
    fun weakensSensitive(storedSensitive: Boolean, draft: ItemDraft): Boolean =
        storedSensitive && draft.sensitive == false

    /**
     * The whole stored item, unchanged except its URL rules: for pinning an app's signer after an
     * `app_unpinned` fill (url-matching §6.3) without revealing anything.
     */
    fun withRules(detail: ItemDetail, rules: List<UrlRule>): ItemDraft = ItemDraft(
        kind = detail.summary.kind,
        title = detail.summary.title,
        fields = rowsFor(detail).map { it.toDraft() },
        urlRules = rules,
        notes = null,
        keepNotes = true,
        favorite = detail.summary.favorite,
        tags = null,
        sensitive = null,
    )

    /** Pins [certHex] on the `android_app` rule for [pkg] (adds the rule if missing). */
    fun pinned(rules: List<UrlRule>, pkg: String, certHex: List<String>): List<UrlRule> {
        var found = false
        val out = rules.map {
            if (it.mode == "android_app" && it.value == pkg) {
                found = true
                UrlRule(it.value, it.mode, (it.certSha256 + certHex).distinct())
            } else {
                it
            }
        }
        return if (found) out else out + UrlRule(pkg, "android_app", certHex)
    }
}
