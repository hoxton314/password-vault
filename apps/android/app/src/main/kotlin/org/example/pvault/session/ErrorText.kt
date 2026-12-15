package org.example.pvault.session

import org.example.pvault.ffi.KeyException
import org.example.pvault.ffi.PvaultException
import org.example.pvault.platform.isDeviceAuthLapse

/**
 * Text shared by every "sign out" / "forget this phone" confirmation (api.md §4.10, data-model §7;
 * D105 (g)): the wipe resets the rollback memory, and the confirmation says so.
 */
object ForgetText {
    const val ROLLBACK_MEMORY =
        "This phone's rollback memory (what it has already seen of your account) is reset too: its next enrolment starts as a new device."
}

/**
 * User-facing text for library errors (crates/pvault-ffi README table). Built from stable codes
 * only; the library's messages never hold a secret, and these strings don't either.
 */
object ErrorText {
    fun of(e: Throwable): String = when {
        isDeviceAuthLapse(e) -> "Confirm with your fingerprint again, then retry."
        e is PvaultException.Network && e.code == "tailscale_not_connected" ->
            "${RouteText.vpnName()} isn't connected. Turn on ${RouteText.vpnName()} (and don't exclude this app from it), then try again."
                .replaceFirstChar { it.uppercase() }
        e is PvaultException.Network && e.code == "device_key_swap_unknown" ->
            "The phone couldn't tell whether its key was replaced. It keeps both keys and checks again when the vault is reachable."
        e is PvaultException.Network -> if (RouteText.check == "none") "Can't reach the vault." else "Can't reach the vault. Is ${RouteText.vpnName()} on?"
        e is PvaultException.WrongCredentials -> when (e.code) {
            "kit_self_test_failed" -> "The kit you typed doesn't match. Check it and type it again."
            else -> "Wrong username or master password."
        }
        e is PvaultException.Server -> server(e)
        e is PvaultException.Locked -> when (e.code) {
            "mp_entry_required" -> "This needs the master password. Try again and type it when asked."
            // D24 (crypto §10): the library wants a fresh single-use proof for this item.
            "reauth_required" -> "This item is sensitive: confirm with your fingerprint or the master password, then try again."
            "no_challenge", "challenge_expired" -> "The confirmation took too long or was already used. Try again."
            else -> "The vault is locked."
        }
        e is PvaultException.DeviceKey -> when (e.code) {
            "key_cancelled" -> "Cancelled."
            "key_invalidated" -> "This phone's key was invalidated (fingerprints changed). Enrol the phone again."
            "gate_key_missing", "gate_key_mismatch" ->
                "Fingerprint confirmation for sensitive items isn't set up in this session. Lock, unlock again, and retry (or use the master password)."
            else -> "The phone's key failed (${e.code})."
        }
        e is PvaultException.Ceremony -> when (e.code) {
            "registration_mismatch" -> "A different security key answered. Nothing was added."
            else -> "The security key step failed (${e.code})."
        }
        e is PvaultException.QuickUnlock -> "Biometric unlock isn't available now. Use the master password."
        e is PvaultException.Verification ->
            "The server's data failed verification (${e.code}). The vault stays locked; check the device list and head fingerprints on another device."
        e is PvaultException.Conflict -> "The item changed elsewhere. Reopen it and try again."
        e is PvaultException.InvalidInput -> when (e.code) {
            "weak_master_password" -> "That master password is too weak (7 random words, or 20+ random characters)."
            else -> "Not accepted (${e.code})."
        }
        e is PvaultException.Internal -> "Something went wrong inside the app (${e.code})."
        e is KeyException.Cancelled -> "Cancelled."
        e is KeyException.Invalidated -> "The key was invalidated. Enrol the phone again."
        else -> "Failed: ${e.javaClass.simpleName}"
    }

    private fun server(e: PvaultException.Server): String = when (e.code) {
        // Keyless mode (api.md §19).
        "approval_code_invalid" -> "That code doesn't match. Check the code on the new device and type it again (3 wrong codes deny it)."
        "approval_expired" -> "This request expired. Start again on the new device."
        "approval_denied" -> "This request was denied."
        "approval_key_required" -> "Set up approvals on this phone first (Settings → Approvals), then try again."
        "device_under_revocation" ->
            "An older device is removing this phone, so it can't approve, cancel, start or finish anything."
        "not_senior" -> "Only the device that started this, or a device enrolled before it, can cancel it."
        "attestation_required", "attestation_invalid" ->
            "The server didn't accept this phone's hardware attestation (${e.code}). This phone can't approve on this account."
        "hardware_key_required" -> "This needs a phone whose key is in secure hardware."
        "action_cancelled" -> "That change was cancelled."
        "action_not_ready" -> "That change isn't ready yet."
        "action_pending" -> "A change of this kind is already waiting."
        "mp_required" -> "Enter the master password (${reason(e.reason)})."
        "stepup_required" -> "This needs a security key confirmation first."
        "rate_limited" -> "Too many attempts. Wait ${e.retryAfterS ?: 60u} s."
        "device_revoked" -> "This phone was removed from the account."
        "signup_closed" -> "Sign-up is closed."
        "ceremony_expired" -> "The security key step expired. Start again."
        "session_node_mismatch" -> "The session belongs to another Tailscale node. Unlock again."
        else -> "The server refused: ${e.code}."
    }

    private fun reason(r: String?) = when (r) {
        "mp_age" -> "it's been too long"
        "restart" -> "the phone restarted"
        "mp_changed" -> "it was changed"
        null -> "required"
        else -> r
    }
}
