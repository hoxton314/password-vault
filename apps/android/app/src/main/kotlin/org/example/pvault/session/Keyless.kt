package org.example.pvault.session

import org.example.pvault.ffi.ActionBoard
import org.example.pvault.ffi.ActionInfo
import org.example.pvault.ffi.AppPlatform
import org.example.pvault.ffi.ApprovalInfo
import org.example.pvault.ffi.cleanDisplayText
import org.example.pvault.ffi.KeySwapOutcome
import org.example.pvault.ffi.compiledPolicy
import org.example.pvault.ffi.keySwapSettleMs
import org.example.pvault.passkey.Json
import org.example.pvault.platform.ApprovalKeyPolicy
import org.example.pvault.platform.ApprovalPrompt
import org.example.pvault.platform.KeystoreApprovalKey
import org.example.pvault.platform.KeystoreDeviceKey
import org.example.pvault.platform.NewApprovalKeySource
import org.example.pvault.platform.NewDeviceKeySource
import org.example.pvault.platform.PendingApprovalKey
import org.example.pvault.platform.PendingDeviceKey
import org.example.pvault.platform.deleteKey
import java.security.SecureRandom

/**
 * Keyless mode on Android (crypto §26, api.md §19, IP-6): the approval key, approvals, delayed
 * actions. The rules (seniority, freezing, which ended actions are notices, the code format) are the
 * library's (`pvault_core::client::{is_senior, frozen_here, may_cancel, ended_notices}` through
 * `actionBoard`); this only calls it and keeps the approval key's Keystore alias.
 */
class Keyless(private val session: VaultSession) {
    /** This build allows keyless mode (install-policy §1): a Strict build shows none of it. */
    val allowed: Boolean get() = compiledPolicy(AppPlatform.ANDROID).allowKeyless

    /**
     * The registered approval key, if this phone has a usable one; signatures go through [prompt].
     * A key the Keystore invalidated counts as none (review M4): the master password confirms then.
     */
    fun approvalKey(prompt: ApprovalPrompt): KeystoreApprovalKey? =
        session.store.approvalKeyAlias?.let { KeystoreApprovalKey(it, prompt) }?.takeIf { it.usable() }

    /** This phone has an approval key that can still sign (not invalidated, review M4). */
    val hasApprovalKey: Boolean get() = approvalKey(NO_PROMPT) != null

    /** A key is registered but the Keystore invalidated it: replace it (api row 66). */
    val approvalKeyInvalidated: Boolean get() = session.store.approvalKeyAlias != null && !hasApprovalKey
    val approvalKeyPending: Boolean get() = session.store.pendingApprovalKey != null

    /**
     * Registers a new approval key (api row 66) under a fresh alias, made inside the library's
     * callback with the request's `op` challenge as its attestation challenge
     * (`registerApprovalKeyBound`). Keyed account (after the `approval_key` step-up): applied at
     * once, the key replaces the old one. Keyless account: starts the delayed `approval_key` action
     * (returned); the key waits as pending until [settle] sees the action applied. On any failure the
     * new key is deleted and the registered one is kept.
     */
    suspend fun registerApprovalKey(prompt: ApprovalPrompt, keyless: Boolean): ActionInfo? {
        session.record ?: throw IllegalStateException("no device")
        val alias = ApprovalKeyPolicy.aliasFor(SecureRandom().nextLong() and Long.MAX_VALUE)
        val source = NewApprovalKeySource(alias, attest = keyless)
        val started = try {
            session.call { it.registerApprovalKeyBound(KeystoreApprovalKey(alias, prompt), source) }
        } catch (e: Exception) {
            deleteKey(alias)
            throw e
        }
        if (started == null) {
            promote(alias)
        } else {
            session.store.pendingApprovalKey?.alias?.let(::deleteKey)
            session.store.pendingApprovalKey = PendingApprovalKey(alias, hex(started.actionId))
        }
        return started
    }

    /** This phone's keys passed attestation (from the device list; false when it can't be read). */
    suspend fun attested(): Boolean =
        runCatching { session.call { it.devices() }.firstOrNull { it.current }?.attested }.getOrNull() == true

    /**
     * Attests this phone by replacing its device key (api row 69 with `device_key`, D92 Q-A): for a
     * phone whose key was made without a request's challenge (enrolled before IP-6). The library
     * fetches the `op` challenge, [NewDeviceKeySource] makes the new key with it, the old key signs
     * the handover. Afterwards the app signs with the new key (the record's alias moves, the old
     * key is deleted) and the approval key is gone (the server drops it): register a fresh one.
     *
     * A failure deletes no key blind (review M2): the new alias is recorded as pending before the
     * request, and the library decides from the server ([KeyReplacementFailure]). Only a refusal
     * the server answered (or one before anything was sent) deletes the new key; an undecided
     * one keeps both until [VaultSession.resolvePendingDeviceKey] or the next login decides. The
     * pending record carries the library's `keySwapUndecidedUntil` (round 4): until then the old
     * key on the server doesn't settle it, the request may still land. An earlier pending key must
     * be settled first ([checkEarlierReplacement]; [PendingKeyReplacement] otherwise).
     */
    suspend fun attestByNewKey() {
        val record = session.record ?: throw IllegalStateException("no device")
        if (session.store.pendingDeviceKey != null) {
            val check = session.resolvePendingDeviceKey()
            if (session.store.pendingDeviceKey != null) throw PendingKeyReplacement(check)
        }
        val alias = VaultSession.newDeviceKeyAlias()
        // Until the library's own time is known: the request's challenge comes after this moment,
        // so this is a little early; the window's margin covers it (only kept if the app dies).
        session.store.pendingDeviceKey = PendingDeviceKey(alias, System.currentTimeMillis() + keySwapSettleMs().toLong())
        try {
            session.call {
                it.attestDeviceRotating(KeystoreDeviceKey(alias), NewDeviceKeySource(alias, record.authMode))
            }
        } catch (e: Throwable) {
            if (KeyReplacementFailure.notApplied(e)) {
                session.settleKeyReplacement(alias, applied = false)
            } else {
                session.recordKeySwapWindow(alias)
            }
            throw e
        }
        session.settleKeyReplacement(alias, applied = true)
    }

    /** An earlier key replacement is waiting to be settled. */
    val deviceKeyPending: Boolean get() = session.deviceKeyPending

    /** Asks the server about the earlier key replacement ([VaultSession.resolvePendingDeviceKey]). */
    suspend fun checkEarlierReplacement(): PendingKeyCheck = session.resolvePendingDeviceKey()

    /** Drops the earlier replacement's new key if the server holds neither key ([VaultSession.dropUnconfirmedDeviceKey]). */
    suspend fun dropUnconfirmedKey(): PendingKeyCheck = session.dropUnconfirmedDeviceKey()

    /** Promotes or drops a pending approval key once its action ended ([ApprovalKeySettle]). */
    suspend fun settle() {
        val p = session.store.pendingApprovalKey ?: return
        val all = session.call { it.actions(false) }
        when (ApprovalKeySettle.of(p, all)) {
            ApprovalKeySettle.Outcome.PROMOTE -> {
                session.store.pendingApprovalKey = null
                promote(p.alias)
            }
            ApprovalKeySettle.Outcome.DROP -> {
                session.store.pendingApprovalKey = null
                deleteKey(p.alias)
            }
            ApprovalKeySettle.Outcome.WAIT -> Unit
        }
    }

    private fun promote(alias: String) {
        val old = session.store.approvalKeyAlias
        session.store.approvalKeyAlias = alias
        if (old != null && old != alias) deleteKey(old)
    }

    suspend fun board(): ActionBoard {
        runCatching { settle() }
        return session.call { it.actionBoard() }
    }

    suspend fun approvals(): List<ApprovalInfo> = session.call { it.approvals() }

    /**
     * Approves with the code typed from the new device's screen (crypto §26.4): the approval key's
     * per-use prompt, or, without a usable one, the master password typed again for this approval
     * ([freshMasterPassword], D94: never the one entered at unlock; the library then sends `auth_key`).
     * False when the user backed out of the master password.
     */
    suspend fun approve(
        approvalId: ByteArray,
        typedCode: String,
        prompt: ApprovalPrompt,
        freshMasterPassword: suspend () -> Boolean,
    ): Boolean {
        val key = approvalKey(prompt)
        if (key == null && !freshMasterPassword()) return false
        session.call { it.approve(approvalId, typedCode, key) }
        return true
    }

    /** A click may always deny (no factor). */
    suspend fun deny(approvalId: ByteArray) = session.call { it.deny(approvalId) }

    /** Cancels a delayed action, confirmed like [approve] (a fresh master password without a key). */
    suspend fun cancel(actionId: ByteArray, prompt: ApprovalPrompt, freshMasterPassword: suspend () -> Boolean): Boolean {
        val key = approvalKey(prompt)
        if (key == null && !freshMasterPassword()) return false
        session.call { it.cancelAction(actionId, key) }
        return true
    }

    companion object {
        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

        /** For [usable][KeystoreApprovalKey.usable] checks only: never asked to sign. */
        private val NO_PROMPT = ApprovalPrompt { null }
    }
}

/** What to do with a pending approval key once its `approval_key` action is known. */
object ApprovalKeySettle {
    enum class Outcome { PROMOTE, DROP, WAIT }

    fun of(p: PendingApprovalKey, actions: List<ActionInfo>): Outcome {
        val a = actions.firstOrNull { Keyless.hex(it.actionId) == p.actionId } ?: return Outcome.WAIT
        return when (a.state) {
            "applied", "finished" -> Outcome.PROMOTE
            "cancelled", "superseded", "expired" -> Outcome.DROP
            else -> Outcome.WAIT
        }
    }
}

/** The banners' sentences (D89), from the library's flags; no rule is decided here. */
object ActionText {
    /** "remove device Laptop", "add security key YubiKey 5 (1a2b …)", … */
    fun summary(a: ActionInfo): String {
        val s = runCatching { Json.obj(a.summaryJson) }.getOrNull() ?: emptyMap()
        fun str(k: String) = (s[k] as? String)?.let(::clean)
        fun hours(secs: Double): String =
            if (secs % 3600.0 == 0.0) "${(secs / 3600).toLong()} h" else "${(secs / 60).toLong()} min"
        return when (a.kind) {
            "revoke" -> "remove device ${str("device_name") ?: "?"}"
            "key_add" -> "add security key ${str("model") ?: "?"}" + (str("fingerprint")?.let { " ($it)" } ?: "")
            "device_key" -> "change the device key of ${str("device_name") ?: "?"}"
            "approval_key" -> "register an approval key for ${str("device_name") ?: "?"}"
            "delay_lower" -> "lower the delay to ${(s["action_delay_s"] as? Double)?.let(::hours) ?: "?"}"
            "policy" -> (s["mp_max_age_s"] as? Double)?.let { "master password every ${hours(it)}" } ?: "loosen the account policy"
            "mp_change" -> "change the master password"
            "kit_regen" -> "make a new recovery kit"
            "rotate_keys" -> "rotate the account keys"
            "restore" -> "restore the vault from a backup"
            "reanchor" -> "re-anchor a vault"
            else -> clean(a.kind)
        }
    }

    /** The sentence under an action when its state needs one (D89 items 2 and 3). */
    fun note(a: ActionInfo): String? {
        if (a.open) {
            return if (a.frozenClaim) {
                "An older device is removing this phone, so this phone can't finish this change; it expires unless the removal is cancelled first."
            } else {
                null
            }
        }
        return when (a.endReason) {
            "key_added" -> "Cancelled because a security key was added to the account. Start it again if you still want it (it now needs the key)."
            "frozen" -> if (a.startedHere) {
                "Expired: an older device was removing this phone, so it couldn't finish this change."
            } else {
                "Expired: an older device was removing the device that started it, so that device couldn't finish it."
            }
            else -> null
        }
    }

    /** The short state label: "Expired, frozen", "Cancelled, key added", or the state. */
    fun state(a: ActionInfo): String = when {
        !a.open && a.endReason == "frozen" -> "Expired, frozen"
        !a.open && a.endReason == "key_added" -> "Cancelled, key added"
        else -> a.state.replaceFirstChar { it.uppercase() }
    }

    /**
     * Server-supplied names for the screen (review L6, D95): the core's `clean_display_text` (FFI
     * [cleanDisplayText]: control, bidi and zero-width characters removed, a tab or line break turned
     * into a space), then capped at 200 characters. No list of its own here.
     */
    fun clean(s: String): String = cleanDisplayText(s).take(200)
}

/**
 * Whether a failed key replacement (row 69 with `device_key`) certainly left the server's key as it
 * was (review M2). The library checks the device list after a failure that followed the request,
 * so its own errors mean "not applied", except `device_key_swap_unknown` (it couldn't tell). A
 * lock or cancellation can cut the call mid-flight: undecided. A platform key error comes from
 * making or using the new key before the request: not applied.
 */
/**
 * What a check of a pending device key replacement found (review M2, round 4), from the library's
 * `KeySwapOutcome`; `null` (the check failed) is [UNREACHABLE]. Only [APPLIED] and [NOT_APPLIED]
 * settle it; the rest keep both keys.
 */
enum class PendingKeyCheck {
    NONE, APPLIED, NOT_APPLIED, UNDECIDED, NEITHER, UNREACHABLE;

    companion object {
        fun of(o: KeySwapOutcome?): PendingKeyCheck = when (o) {
            KeySwapOutcome.APPLIED -> APPLIED
            KeySwapOutcome.NOT_APPLIED -> NOT_APPLIED
            KeySwapOutcome.UNDECIDED -> UNDECIDED
            KeySwapOutcome.NEITHER -> NEITHER
            null -> UNREACHABLE
        }
    }
}

/** An earlier key replacement isn't settled yet ([check] says why); nothing new was started. */
class PendingKeyReplacement(val check: PendingKeyCheck) :
    IllegalStateException("an earlier device key replacement isn't settled yet")

object KeyReplacementFailure {
    fun notApplied(e: Throwable): Boolean = when (e) {
        is org.example.pvault.ffi.PvaultException.Locked -> false
        is org.example.pvault.ffi.PvaultException.Network -> e.code != "device_key_swap_unknown"
        is org.example.pvault.ffi.PvaultException -> true
        is org.example.pvault.ffi.KeyException -> true
        else -> false
    }
}
