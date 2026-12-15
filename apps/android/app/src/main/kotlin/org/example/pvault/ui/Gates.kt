package org.example.pvault.ui

import android.app.Activity
import android.hardware.biometrics.BiometricPrompt
import org.example.pvault.BuildConfig
import org.example.pvault.ffi.Ceremony
import org.example.pvault.ffi.CeremonyStatusInfo
import org.example.pvault.ffi.KeyException
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.SensitivePurpose
import org.example.pvault.ffi.StepUpPurpose
import org.example.pvault.platform.Biometrics
import org.example.pvault.platform.LocalUnlockKey
import org.example.pvault.platform.SensitiveGateKey
import org.example.pvault.platform.SensitiveGatePolicy
import org.example.pvault.platform.UserAuthMode
import org.example.pvault.platform.WrapFormat
import org.example.pvault.session.CeremonyChecks
import org.example.pvault.session.Handoff
import org.example.pvault.session.SensitiveProof
import org.example.pvault.session.VaultSession
import org.example.pvault.platform.ApprovalKeyPolicy
import org.example.pvault.platform.ApprovalPrompt
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

/**
 * The D24 gate (crypto §10) as one small interface, so the screens don't depend on how it's
 * implemented: [Gates] runs the FFI's single-use proof (review P78A-1, [SensitiveProof]).
 */
fun interface SensitiveGate {
    /**
     * One proof for one call of [purpose] on [itemId] (the library then allows exactly that call,
     * within 30 s). True when the user passed; false = do nothing.
     */
    suspend fun prove(itemId: String, purpose: SensitivePurpose): Boolean
}

/**
 * Runs one secret call on [itemId] behind D24 ([SensitiveProof.gated]): a proof first when
 * [sensitive], one more proof and a retry on `reauth_required`. Null = the user backed out.
 */
suspend fun <T> SensitiveGate.gated(itemId: String, purpose: SensitivePurpose, sensitive: Boolean, call: suspend () -> T): T? =
    SensitiveProof.gated(sensitive, { prove(itemId, purpose) }, call)

/**
 * The platform prompts the flows need (biometric / screen lock), the D24 proof, and the WebAuthn
 * handoff with its confirmations. Every function returns false / null when the user backs out.
 */
class Gates(private val activity: Activity, private val session: VaultSession, private val prompts: Prompts) : SensitiveGate {
    companion object {
        /** Wrong master passwords before an approve or cancel gives up (the desktop's 3). */
        const val MP_CONFIRM_TRIES = 3
    }

    private val mode: UserAuthMode get() = session.record?.authMode ?: UserAuthMode.BIOMETRIC

    /**
     * Opens the device key's time-bound window (crypto §8.1) if it's closed: the key signs logins,
     * refreshes and device operations.
     */
    suspend fun deviceKey(reason: String = "Confirm it's you"): Boolean {
        val key = session.deviceKey() ?: return false
        if (key.isAuthorized()) return true
        val r = Biometrics.authenticate(activity, reason, "Password Vault", mode = mode)
        return r is Biometrics.Result.Ok
    }

    /** Same for a key that isn't in the session yet (enrolment). */
    suspend fun deviceKeyFor(mode: UserAuthMode, isAuthorized: () -> Boolean): Boolean {
        if (isAuthorized()) return true
        return Biometrics.authenticate(activity, "Confirm it's you", "Enrolling this phone", mode = mode) is Biometrics.Result.Ok
    }

    /**
     * The prompt before every master-password entry (unlock, `enterMasterPassword`, MP change):
     * crypto §8.3 makes a new quick-unlock record at each one, so when quick unlock is on it
     * authenticates a fresh encrypt Cipher for that record (one prompt opens both that and the
     * device key's window), else just the device key. Returns (ok, cipher-or-null); the library
     * seals with the cipher inside the call.
     */
    suspend fun beforeMasterPasswordEntry(reason: String = "Unlock Password Vault"): Pair<Boolean, javax.crypto.Cipher?> {
        val r = session.record ?: return false to null
        if (r.authMode == UserAuthMode.BIOMETRIC && r.quickUnlock) {
            val cipher = runCatching { LocalUnlockKey.encryptCipher() }.getOrNull()
            if (cipher != null) {
                val res = Biometrics.authenticate(activity, reason, crypto = BiometricPrompt.CryptoObject(cipher))
                if (res !is Biometrics.Result.Ok) return false to null
                if (!deviceKey()) return false to null
                return true to res.crypto?.cipher
            }
        }
        return deviceKey(reason) to null
    }

    /** Biometric quick unlock (crypto §8.3): one prompt with the record's decrypt Cipher. */
    suspend fun quickUnlock(): Boolean {
        val check = session.quickUnlockCheck() ?: return false
        val wrap = check.platformWrap ?: return false
        val cipher = try {
            LocalUnlockKey.decryptCipher(WrapFormat.iv(wrap))
        } catch (_: KeyException) {
            session.store.quickUnlock = null
            return false
        }
        val res = Biometrics.authenticate(activity, "Unlock Password Vault", crypto = BiometricPrompt.CryptoObject(cipher))
        if (res !is Biometrics.Result.Ok) return false
        // The same biometric auth should open the device key's window; if this phone's Keystore
        // doesn't share it, ask once more (the Cipher stays authorised).
        if (!deviceKey()) return false
        session.quickUnlock(res.crypto?.cipher ?: cipher)
        return true
    }

    /**
     * D24 (crypto §10, review P78A-1): a single-use proof for one call. Strong biometrics with an
     * explicit confirmation tap, signing the library's challenge with the per-use gate key (one
     * prompt = one use); its negative button, lockout or a missing/invalidated key: the master
     * password. Never the screen-lock PIN (review P78B-5): DEVICE_CREDENTIAL phones go straight to
     * the master password.
     */
    override suspend fun prove(itemId: String, purpose: SensitivePurpose): Boolean =
        SensitiveProof.prove(session.gateCalls, proofUi, itemId, purpose, SensitiveGatePolicy.biometricFirst(mode))

    /**
     * The passkey proof (UV / D24) for one ceremony: as [prove] with `PASSKEY`, its challenge bound
     * to [clientDataHash] (`passkeyChallenge`), so it counts only for the call with that hash.
     */
    suspend fun provePasskey(itemId: String, clientDataHash: ByteArray): Boolean =
        SensitiveProof.prove(
            session.gateCalls, proofUi, itemId, SensitivePurpose.PASSKEY, SensitiveGatePolicy.biometricFirst(mode), clientDataHash,
        )

    private val proofUi = object : SensitiveProof.ProofUi {
        override suspend fun sign(challenge: ByteArray, purpose: SensitivePurpose): SensitiveProof.Signed {
            val sig = withContext(Dispatchers.Default) { SensitiveGateKey.signature() }
                ?: return SensitiveProof.Signed.UsePassword
            val res = Biometrics.authenticate(
                activity, "Sensitive item", what(purpose),
                crypto = BiometricPrompt.CryptoObject(sig),
                confirmationRequired = SensitiveGatePolicy.CONFIRMATION_REQUIRED,
                fallbackLabel = SensitiveGatePolicy.FALLBACK_LABEL,
            )
            return when (res) {
                is Biometrics.Result.Ok -> {
                    val s = res.crypto?.signature ?: return SensitiveProof.Signed.UsePassword
                    runCatching {
                        withContext(Dispatchers.Default) {
                            s.update(challenge)
                            s.sign()
                        }
                    }.fold({ SensitiveProof.Signed.Signature(it) }, { SensitiveProof.Signed.UsePassword })
                }
                Biometrics.Result.Cancelled -> SensitiveProof.Signed.Cancelled
                // The negative button, lockout, no biometrics: the master password.
                Biometrics.Result.Fallback, is Biometrics.Result.Failed -> SensitiveProof.Signed.UsePassword
            }
        }

        override suspend fun masterPassword(purpose: SensitivePurpose): String? =
            prompts.input("Sensitive item", what(purpose) + "\n\nType the master password to continue.", "Master password", secret = true)

        override suspend fun tell(title: String, text: String) = prompts.info(title, text)
    }

    private fun what(purpose: SensitivePurpose) = when (purpose) {
        SensitivePurpose.REVEAL -> "Confirm to show or copy one value."
        SensitivePurpose.FILL -> "Confirm to fill this login."
        SensitivePurpose.UNPROTECT -> "Confirm to stop protecting this item."
        SensitivePurpose.PASSKEY -> "Confirm to use a passkey (user verification)."
    }

    /**
     * The approval key's per-use prompt (crypto §26.5 Android row): one `BiometricPrompt` with the
     * key's `Signature` as its `CryptoObject`, strong biometrics or the screen lock, with an explicit
     * tap. The library calls it on its own thread while the coroutine that started the call is
     * suspended, so it waits here for the main-thread prompt.
     */
    fun approvalPrompt(title: String, subtitle: String): ApprovalPrompt = ApprovalPrompt { sig ->
        runBlocking {
            withContext(Dispatchers.Main) {
                val r = Biometrics.authenticate(
                    activity, title, subtitle,
                    crypto = BiometricPrompt.CryptoObject(sig),
                    mode = mode,
                    allowCredential = true,
                    confirmationRequired = ApprovalKeyPolicy.CONFIRMATION_REQUIRED,
                )
                (r as? Biometrics.Result.Ok)?.crypto?.signature
            }
        }
    }

    /**
     * Account operations need the master password of this unlock (`mp_entry_required` after a
     * fingerprint unlock). Asks for it and upgrades the session in place (`enterMasterPassword`,
     * no lock). True when it was already entered or now is.
     */
    suspend fun ensureMasterPassword(what: String): Boolean {
        if (session.call { it.status() }.mpEntered) return true
        val mp = prompts.input(
            "Master password",
            "$what needs the master password (a fingerprint unlock doesn't hold it).",
            "Master password", secret = true,
        ) ?: return false
        val (ok, cipher) = beforeMasterPasswordEntry("Confirm it's you")
        if (!ok) return false
        return try {
            session.enterMasterPassword(mp, cipher)
            true
        } catch (_: PvaultException.WrongCredentials) {
            prompts.info("Wrong master password", "Nothing changed.")
            false
        }
    }

    /**
     * The master password typed **now**, for one approve or cancel on a phone without a usable
     * approval key (crypto §26.4/§26.5, D94; as the desktop app): never the entry of this unlock.
     * When this unlock already holds the `AuthKey` the typed password is checked locally
     * (`verifyMasterPassword`) and the library then sends that `AuthKey`; after a fingerprint
     * unlock the typed password is entered (`enterMasterPassword`, a full login). Up to 3 tries.
     * True when it matched; false when the user backed out or it was wrong 3 times.
     */
    suspend fun freshMasterPassword(what: String): Boolean {
        var error: String? = null
        repeat(MP_CONFIRM_TRIES) {
            val mp = prompts.input(
                "Master password",
                (error?.let { "$it\n\n" } ?: "") + "$what: type your master password. This phone has no usable approval key, so the master password confirms it.",
                "Master password", secret = true,
            ) ?: return false
            if (session.call { it.status() }.mpEntered) {
                if (session.call { it.verifyMasterPassword(mp) }) return true
            } else {
                val (ok, cipher) = beforeMasterPasswordEntry("Confirm it's you")
                if (!ok) return false
                try {
                    session.enterMasterPassword(mp, cipher)
                    return true
                } catch (_: PvaultException.WrongCredentials) {
                    // asked again below
                }
            }
            error = "Wrong master password."
        }
        prompts.info("Wrong master password", "Nothing was sent.")
        return false
    }

    // --- WebAuthn handoff (api.md §4.5)------------------------------------------------------------

    /**
     * Runs one handoff: opens the ceremony page in an Auth Tab, waits for the return, checks the
     * ceremony with the server. Returns the verdict that ends the loop, or null if the user gave up.
     */
    suspend fun handoff(
        ceremony: Ceremony,
        status: suspend (Ceremony) -> CeremonyStatusInfo,
        deviceFingerprint: String? = null,
        registration: Boolean = false,
    ): CeremonyChecks.Verdict? {
        val url = ceremony.handoffUrl
        if (!CeremonyChecks.handoffUrlAllowed(url)) {
            prompts.info("Refused", "The server sent a security-key page outside ${BuildConfig.PVAULT_SERVER_HOST}. Nothing was opened.")
            return null
        }
        var open = true
        var viaCallback = false
        while (true) {
            // "Check again" keeps the last visit's return (no new callback can come without a visit).
            if (open) viaCallback = Handoff.openAndWait(url!!)
            val v = CeremonyChecks.verdict(status(ceremony), deviceFingerprint, registration, viaCallback)
            when (v) {
                CeremonyChecks.Verdict.Waiting -> {
                    when (prompts.choose(
                        "Not confirmed yet",
                        "The server hasn't seen the security key yet. Touch the key on the page, then come back.",
                        listOf("Open the page again", "Check again", "Cancel"),
                    )) {
                        0 -> open = true
                        1 -> open = false
                        else -> return null
                    }
                }
                is CeremonyChecks.Verdict.Stop -> {
                    prompts.info("Stopped", v.why)
                    return null
                }
                else -> return v
            }
        }
    }

    /** A step-up (api.md §4.9) for one operation; true when the server recorded it. */
    suspend fun stepUp(purpose: StepUpPurpose, target: ByteArray?, what: String): Boolean {
        if (!prompts.confirm("Security key needed", "$what needs a touch of one of your YubiKeys. The ceremony page opens in the browser; touch the key there, then come back.")) return false
        if (!deviceKey()) return false
        val c = session.call { it.beginStepup(purpose, target) }
        return handoff(c, { cer -> session.call { it.ceremonyStatus(cer) } }) == CeremonyChecks.Verdict.Ready
    }

    /**
     * A key registration's confirmation (api.md §4.5 "Who answered a registration"): shows the
     * fingerprint and model the server recorded; the user must say they match the page.
     */
    suspend fun confirmRegistered(v: CeremonyChecks.Verdict?): String? {
        if (v !is CeremonyChecks.Verdict.ConfirmKey) return null
        // Full screen (M-Android "back from browser" design); "It matches" is the only yes.
        return if (prompts.keyCheck(v.fingerprint, v.model)) v.fingerprint else null
    }
}
