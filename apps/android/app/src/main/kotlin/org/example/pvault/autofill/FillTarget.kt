package org.example.pvault.autofill

import android.view.autofill.AutofillId

/**
 * What a fill is for: the requesting app's context + the fields to fill. No secret. It stays in
 * memory ([FillTickets]); the dataset's intent carries only a nonce, never this (review P78B-2).
 */
data class FillTarget(
    val packageName: String,
    val webDomain: String?,
    val webScheme: String?,
    val inWebview: Boolean,
    val usernameIds: List<AutofillId>,
    val passwordIds: List<AutofillId>,
    val otpIds: List<AutofillId>,
) {
    val allIds: List<AutofillId> get() = usernameIds + passwordIds + otpIds
}
