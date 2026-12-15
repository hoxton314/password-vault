package org.example.pvault.session

import android.content.Context
import android.graphics.Bitmap
import android.os.SystemClock
import org.example.pvault.ffi.IconImage
import org.example.pvault.ffi.AppPlatform
import org.example.pvault.ffi.AttestChallengeInfo
import org.example.pvault.ffi.ClientInfo
import org.example.pvault.ffi.ClientStatus
import org.example.pvault.ffi.Endpoint
import org.example.pvault.ffi.KeyException
import org.example.pvault.ffi.LocalUnlockCheck
import org.example.pvault.ffi.MpChangeOutcome
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.SensitivePurpose
import org.example.pvault.ffi.SetupSession
import org.example.pvault.ffi.ThemeId
import org.example.pvault.ffi.VaultClient
import org.example.pvault.ffi.attestationChallenge
import org.example.pvault.ffi.checkLocalUnlock
import org.example.pvault.platform.BootId
import org.example.pvault.platform.CipherKeyWrapper
import org.example.pvault.platform.DeviceRecord
import org.example.pvault.platform.IndexEntry
import org.example.pvault.platform.KeystoreDeviceKey
import org.example.pvault.platform.LocalUnlockKey
import org.example.pvault.platform.SecureClipboard
import org.example.pvault.platform.SensitiveGateKey
import org.example.pvault.platform.SensitiveGatePolicy
import org.example.pvault.platform.StateStore
import org.example.pvault.platform.TrustedSetFile
import org.example.pvault.platform.UserAuthMode
import org.example.pvault.platform.VpnRouteCheck
import org.example.pvault.platform.deleteKey
import org.example.pvault.platform.isDeviceAuthLapse
import org.example.pvault.ui.AppTheme
import java.security.SecureRandom
import javax.crypto.Cipher
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The one vault session of the app process (main app, autofill service and its activity share it).
 * Owns the [VaultClient], persists what the library hands out (device state, quick-unlock record,
 * D20 index) through [StateStore], and applies D22 (lock after 1 minute in the background, token
 * keep-alive while in the foreground). Holds no secret itself: revealed values live only in the
 * screens that asked for them, and those leave composition when the state goes to [State.Locked].
 */
class VaultSession(private val context: Context, val store: StateStore) {
    sealed interface State {
        /** No enrolment on this phone: the setup screen. */
        data object NoDevice : State

        /** Enrolled, locked. `notice`: why (shown on the unlock screen). */
        data class Locked(val notice: String? = null) : State

        /** Unlocked. `restorePending`: the server was restored (api.md §5.2a); only that screen. */
        data class Unlocked(val status: ClientStatus, val restorePending: Boolean = false) : State
    }

    private val _state = MutableStateFlow<State>(
        if (store.device != null && store.deviceState != null) State.Locked() else State.NoDevice,
    )
    val state: StateFlow<State> = _state.asStateFlow()

    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    /** The account theme's non-secret cache; screens before an unlock draw in it (data-model §2.9). */
    private val themeCache = ThemeCache.of(context)

    init {
        AppTheme.apply(themeCache.startup())
    }
    val clipboard = SecureClipboard(context, scope)

    /**
     * Item icons for the vault list and the item view header (data-model §17), in RAM only; cleared
     * at lock and "Forget this device". Never used by the autofill service or the passkey activity.
     */
    val icons = IconCache { img: IconImage ->
        IconPixels.argb(img)?.let {
            // Mipmaps: a downscale to a small tile (24 dp at mdpi) is filtered, not sampled.
            Bitmap.createBitmap(it, img.width.toInt(), img.height.toInt(), Bitmap.Config.ARGB_8888).apply { setHasMipMap(true) }
        }
    }

    /** The keep-alive needs the fingerprint again (the device key's window closed): prompt, then [keepAliveNow]. */
    val deviceAuthNeeded = MutableSharedFlow<Unit>(extraBufferCapacity = 1)

    val info = ClientInfo(AppPlatform.ANDROID, APP_VERSION)

    /**
     * TM-R34: the only endpoint a release (and debug) app build has. Every request first asks
     * [VpnRouteCheck] (api.md §2 check (3)): no VPN → `tailscale_not_connected`, nothing sent.
     */
    val endpoint: Endpoint by lazy { Endpoint.production(VpnRouteCheck.of(context)) }

    private var client: VaultClient? = null
    private val lockPolicy = LockPolicy()
    private var backgroundLock: Job? = null
    private var keepAliveJob: Job? = null

    val record: DeviceRecord? get() = store.device
    fun deviceKey(): KeystoreDeviceKey? = record?.let { KeystoreDeviceKey(it.keyAlias) }

    private fun clientOrCreate(): VaultClient {
        client?.let { return it }
        val state = store.deviceState ?: throw PvaultException.Locked("not_signed_in", "no device state")
        val key = deviceKey() ?: throw PvaultException.Locked("not_signed_in", "no device key")
        return VaultClient(endpoint, info, state, key).also {
            it.setTrustedSetStore(trustedSet)
            client = it
        }
    }

    /** Where every client of this account keeps its trusted key set (D95), set once per client. */
    private val trustedSet = TrustedSetFile(store)

    /**
     * The client to unlock, with this phone's D24 sensitive-gate key registered (crates/pvault-ffi
     * README "D24": once per client; the same key again is a no-op). A gate key re-created since
     * (the old one was invalidated by a biometric enrolment change) doesn't fit a client that
     * registered the old one (`gate_key_mismatch`): that client is replaced, which is harmless
     * while locked. DEVICE_CREDENTIAL phones register nothing: D24 is the master password there.
     */
    private suspend fun clientForUnlock(): VaultClient {
        val c = clientOrCreate()
        val pk = gateKey() ?: return c
        return try {
            c.setSensitiveGateKey(pk)
            c
        } catch (e: PvaultException.DeviceKey) {
            if (e.code != "gate_key_mismatch") return c // bad_public_key: the master password only
            client = null
            scope.launch { withContext(NonCancellable) { runCatching { c.lock() }; c.destroy() } }
            clientOrCreate().also { fresh -> runCatching { fresh.setSensitiveGateKey(pk) } }
        }
    }

    /** The gate key's public key (made on first use), or null (no strong biometrics). */
    private suspend fun gateKey(): ByteArray? = withContext(Dispatchers.Default) {
        SensitiveGateKey.deleteLegacy() // the HMAC keys of earlier versions, never used again
        val mode = record?.authMode ?: return@withContext null
        if (!SensitiveGatePolicy.biometricFirst(mode)) null else SensitiveGateKey.publicKey()
    }

    // --- setup (enrolment, api.md §4.4; sign-up is not offered on Android, D41) ---------------------

    /**
     * The enrolment's attestation challenge (api row 71, D92 Q-A), fetched **before** the keys
     * exist: the device key (and the approval key) are made with it, so their Key Attestation
     * carries the challenge of the request that registers them (crypto §26.11 check 5).
     */
    suspend fun enrolChallenge(username: String): AttestChallengeInfo =
        attestationChallenge(endpoint, info, "enrol", username)

    /**
     * A new device key + setup session for enrolling this phone. With [attest] the key is made with
     * its challenge, the session uses its device id, and `enrol/begin` sends it.
     */
    suspend fun newSetup(
        deviceName: String,
        mode: UserAuthMode,
        attest: AttestChallengeInfo? = null,
    ): Pair<SetupSession, String> = withContext(Dispatchers.Default) {
        val alias = newDeviceKeyAlias()
        // Key generation (StrongBox) can take a second: off the main thread.
        val key = KeystoreDeviceKey.create(alias, mode, attest?.challenge)
        val setup = try {
            SetupSession(endpoint, info, deviceName, key, attest?.deviceId).also { s ->
                attest?.let { s.useAttestChallenge(it) }
            }
        } catch (e: Exception) {
            deleteKey(alias)
            throw e
        }
        setup to alias
    }

    fun abandonSetup(alias: String) = deleteKey(alias)

    /**
     * The device key was replaced (row 69 with `device_key`): the record names the new alias, the
     * old key is deleted. The client in memory already signs with the new key; its device state is
     * persisted by [call].
     */
    fun adoptRotatedKey(alias: String) {
        val r = record ?: return
        if (r.keyAlias == alias) return
        store.device = r.copy(keyAlias = alias)
        deleteKey(r.keyAlias)
    }

    /**
     * The server holds the pending new device key (review M2): sign with it from now on (the
     * client already does), the old key goes, and so does the approval key the replacement dropped
     * on the server (register a fresh one).
     */
    private fun commitPendingKey(alias: String) {
        adoptRotatedKey(alias)
        store.pendingDeviceKey = null
        store.pendingApprovalKey?.alias?.let(::deleteKey)
        store.pendingApprovalKey = null
        store.approvalKeyAlias?.let(::deleteKey)
        store.approvalKeyAlias = null
    }

    /** The server still holds the old device key: the pending new one goes. */
    private fun dropPendingKey(alias: String) {
        store.pendingDeviceKey = null
        if (alias != record?.keyAlias) deleteKey(alias)
    }

    /**
     * A device key replacement's outcome as the server decided it (review M2): `true` committed
     * ([commitPendingKey]), `false` not applied (the new key deleted). Only from the server's
     * answer, never blind.
     */
    fun settleKeyReplacement(alias: String, applied: Boolean) =
        if (applied) commitPendingKey(alias) else dropPendingKey(alias)

    /**
     * A key replacement left undecided (review M2): asks the library which key the server holds
     * (`deviceKeySwapCheck` with the recorded `undecidedUntil`) and acts on its answer
     * ([PendingKeyCheck.of]). Never through [call] and never throwing: settling a pending key must
     * not lock the vault (round 4). Undecided, unreadable or a server naming neither key keeps
     * both keys; the last is reported once (a non-secret notice) and the user may drop the new key
     * in Settings ([dropUnconfirmedDeviceKey]) or enrol the phone again.
     */
    suspend fun resolvePendingDeviceKey(): PendingKeyCheck {
        val p = store.pendingDeviceKey ?: return PendingKeyCheck.NONE
        val c = client ?: return PendingKeyCheck.UNREACHABLE
        val outcome = try {
            c.deviceKeySwapCheck(KeystoreDeviceKey(p.alias), p.undecidedUntil.coerceAtLeast(0).toULong())
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }
        val check = PendingKeyCheck.of(outcome)
        when (check) {
            PendingKeyCheck.APPLIED -> {
                persistQuietly(c)
                commitPendingKey(p.alias)
            }
            PendingKeyCheck.NOT_APPLIED -> dropPendingKey(p.alias)
            PendingKeyCheck.NEITHER -> if (!stuckNoticeShown) {
                stuckNoticeShown = true
                android.util.Log.i("pvault", "A device key replacement can't be settled: the server holds neither key.")
            }
            else -> Unit
        }
        return check
    }

    private var stuckNoticeShown = false

    /**
     * After an undecided replacement: the pending record takes the library's own
     * `keySwapUndecidedUntil` (counted from the challenge's arrival), never an earlier time.
     */
    suspend fun recordKeySwapWindow(alias: String) {
        val p = store.pendingDeviceKey?.takeIf { it.alias == alias } ?: return
        val until = runCatching { client?.keySwapUndecidedUntil() }.getOrNull()?.toLong() ?: return
        if (until > p.undecidedUntil) store.pendingDeviceKey = p.copy(undecidedUntil = until)
    }

    /** A device key replacement is waiting to be settled ([resolvePendingDeviceKey]). */
    val deviceKeyPending: Boolean get() = store.pendingDeviceKey != null

    /**
     * Settings: drops the pending new device key when the server holds neither key (round 4, the
     * user's way out) or no longer can take it. Checks first: a key the server holds is committed,
     * and while the request may still land nothing is dropped. Returns what the check found.
     */
    suspend fun dropUnconfirmedDeviceKey(): PendingKeyCheck {
        val p = store.pendingDeviceKey ?: return PendingKeyCheck.NONE
        val check = resolvePendingDeviceKey()
        if (check == PendingKeyCheck.NEITHER) dropPendingKey(p.alias)
        return check
    }

    /**
     * A login with a key replacement pending (review M2): if the server refuses the old key's
     * signature (`signature_invalid`), the replacement landed; the same login with the new key,
     * accepted by the server, proves it and commits the new key. Otherwise the old key signs again.
     */
    private suspend fun withPendingKeyFallback(c: VaultClient, login: suspend () -> Unit) {
        val pending = store.pendingDeviceKey?.alias ?: return login()
        try {
            return login()
        } catch (e: PvaultException.Server) {
            if (e.code != "signature_invalid") throw e
        }
        c.adoptDeviceKey(KeystoreDeviceKey(pending))
        try {
            login()
        } catch (e: Exception) {
            record?.keyAlias?.let { old -> withContext(NonCancellable) { runCatching { c.adoptDeviceKey(KeystoreDeviceKey(old)) } } }
            throw e
        }
        commitPendingKey(pending)
    }

    /** The enrolment finished: keep the record, the device state, and go unlocked. */
    suspend fun adoptEnrolled(vc: VaultClient, alias: String, deviceName: String, mode: UserAuthMode) {
        record?.keyAlias?.takeIf { it != alias }?.let(::deleteKey)
        store.quickUnlock = null
        store.device = DeviceRecord(alias, deviceName, mode, quickUnlock = mode == UserAuthMode.BIOMETRIC)
        store.autofillPromptPending = true
        store.deviceState = vc.deviceState()
        store.trustedSet = null // a new enrolment: no set of an earlier one is kept
        vc.setTrustedSetStore(trustedSet)
        client?.destroy()
        client = vc
        gateKey()?.let { pk -> runCatching { vc.setSensitiveGateKey(pk) } }
        afterUnlock(vc)
    }

    // --- unlock ---------------------------------------------------------------------------------

    /**
     * Where every master-password entry puts its quick-unlock record (crypto §8.3): the library
     * calls it once the entry took effect, whether the call then succeeds or fails (P78E-3).
     */
    private val sealSink = QuickUnlockStoreSink { store.quickUnlock = it }

    /** The stored quick-unlock record, if it can still be tried this boot (crypto §8.3). */
    fun quickUnlockCheck(): LocalUnlockCheck? {
        val r = record ?: return null
        if (r.authMode != UserAuthMode.BIOMETRIC || !r.quickUnlock) return null
        val stored = store.quickUnlock ?: return null
        val c = checkLocalUnlock(stored, BootId.current(context), System.currentTimeMillis().toULong())
        if (!c.usable) store.quickUnlock = null
        return c.takeIf { it.usable }
    }

    /**
     * Master-password unlock (api.md §4.3). The caller showed the biometric prompt first (the device
     * key signs the login); `sealCipher` is the encrypt Cipher authenticated by that same prompt, to
     * seal a new quick-unlock record right after (crypto §8.3), or null.
     */
    suspend fun unlockWithPassword(masterPassword: String, sealCipher: Cipher?) {
        val c = clientForUnlock()
        val boot = BootId.current(context)
        // The library hands the new record (or "delete the old one") to `sealSink` as soon as the
        // login was accepted, also when the sync then fails (rollback while restore_pending below).
        try {
            withPendingKeyFallback(c) { c.unlockWithPassword(masterPassword, boot, sealCipher?.let(::CipherKeyWrapper), sealSink) }
        } catch (e: Exception) {
            // P78F-1, `VaultClient.unlockWithPassword`'s contract: after a failure the client is
            // locked, except a `rollback` while a restore is pending (it stays signed in for the
            // restore). A login the server accepted before the sync failed (e.g. Tailscale dropped)
            // otherwise leaves KEK / AuthKey / the vault in the library while the UI shows locked.
            // Also on cancellation (the library locks then too); before a login, lock is a no-op.
            val restore = withContext(NonCancellable) {
                persistQuietly(c)
                val keep = e !is CancellationException &&
                    FailedUnlock.mayStaySignedIn(e) &&
                    runCatching { c.meta().restorePending }.getOrDefault(false)
                if (keep) _state.value = State.Unlocked(c.status(), restorePending = true) else c.lock()
                keep
            }
            if (restore) return
            throw e
        }
        persistQuietly(c)
        afterUnlock(c)
    }

    /** Biometric quick unlock with the decrypt Cipher the prompt authenticated (keeps the record). */
    suspend fun quickUnlock(cipher: Cipher) {
        val c = clientForUnlock()
        val stored = store.quickUnlock ?: throw PvaultException.QuickUnlock("malformed", "no record")
        try {
            withPendingKeyFallback(c) { c.quickUnlock(stored, BootId.current(context), CipherKeyWrapper(cipher)) }
        } catch (e: PvaultException) {
            val drop = e is PvaultException.QuickUnlock ||
                (e is PvaultException.Server && e.code == "mp_required") ||
                (e is PvaultException.DeviceKey && e.code in setOf("key_invalidated", "key_failed"))
            if (drop) store.quickUnlock = null
            persistQuietly(c)
            throw e
        } catch (e: KeyException) {
            // Only a permanent key loss deletes the record; an auth lapse just needs another prompt.
            if (e !is KeyException.NotAuthenticated) store.quickUnlock = null
            throw e
        }
        persistQuietly(c)
        afterUnlock(c)
    }

    /**
     * After a quick unlock, the master password for the operations that answer
     * `mp_entry_required` (MP change, kit regeneration, key add/remove, policy): a full MP login
     * **without locking first** (`enterMasterPassword`). A wrong one (`wrong_master_password`)
     * leaves the unlock as it was. The device key signs the login: the caller opened its window.
     * An MP entry (crypto §8.3): `sealCipher` (authenticated by that same prompt, null when quick
     * unlock is off) seals the new quick-unlock record, which replaces the old one.
     */
    suspend fun enterMasterPassword(masterPassword: String, sealCipher: Cipher?) {
        call { it.enterMasterPassword(masterPassword, BootId.current(context), sealCipher?.let(::CipherKeyWrapper), sealSink) }
        refreshStatus()
    }

    /**
     * Changes the master password (the step-up and the current MP are done). An MP entry (crypto
     * §8.3): `sealCipher` seals the new record under the new `KEK`; the old one is replaced or deleted.
     */
    suspend fun changeMasterPassword(newMasterPassword: String, sealCipher: Cipher?): MpChangeOutcome {
        return call { it.changeMasterPassword(newMasterPassword, BootId.current(context), sealCipher?.let(::CipherKeyWrapper), sealSink) }
    }

    private suspend fun afterUnlock(c: VaultClient) {
        icons.clear() // each unlock starts with no icons (rebuilt from this unlock's vault)
        _state.value = State.Unlocked(c.status())
        runCatching { refreshIndex() }
        refreshTheme()
        startKeepAlive()
        resolvePendingDeviceKey()
    }

    // --- theme (data-model §2.9) ----------------------------------------------------------------

    private val themeSync = ThemeSync(themeCache, show = AppTheme::apply, shown = { AppTheme.id })

    /** Whether `c` is still the unlocked client (a theme read from it may be applied). */
    private fun isCurrent(c: VaultClient) = client === c && _state.value is State.Unlocked

    /**
     * Reads the account theme from the synced vault, shows it and caches it ([ThemeSync.refresh]).
     * After an unlock and after every library call (any of them may have synced).
     */
    suspend fun refreshTheme() {
        val c = client ?: return
        themeSync.refresh(read = { c.theme() }, current = { isCurrent(c) })
    }

    /**
     * Settings → Theme ([ThemeSync.choose]): shows it at once, saves it on the account
     * (`setTheme`, an ordinary commit, online only; [call] persists the device state), then shows
     * what the vault says. On a failure the previous theme comes back and the error is rethrown
     * (the screen says "Couldn't save the theme").
     */
    suspend fun chooseTheme(t: ThemeId) {
        val c = client ?: throw PvaultException.Locked("locked", "the vault is locked")
        themeSync.choose(t, save = { call { it.setTheme(t) } }, read = { c.theme() }, current = { isCurrent(c) })
    }

    /** Re-reads the status (after account operations). */
    suspend fun refreshStatus() {
        val c = client ?: return
        val s = _state.value
        if (s is State.Unlocked) _state.value = s.copy(status = c.status())
    }

    // --- calls ----------------------------------------------------------------------------------

    /**
     * Runs one library call on the unlocked client: persists any device-state update afterwards, and
     * locks on a lost session or a verification failure (README: "lock and alert").
     */
    suspend fun <T> call(block: suspend (VaultClient) -> T): T {
        val c = client ?: throw PvaultException.Locked("locked", "the vault is locked")
        try {
            return block(c)
        } catch (e: PvaultException.Locked) {
            if (locksSession(e)) lock("Locked: the session ended.")
            throw e
        } catch (e: PvaultException.Verification) {
            lock("Locked: the server's data failed verification (${e.code}).")
            throw e
        } catch (e: PvaultException.Server) {
            if (e.code in setOf("session_ended", "session_expired", "mp_required")) lock("Locked: sign in again.")
            throw e
        } finally {
            withContext(NonCancellable) {
                persistQuietly(c)
                refreshTheme()
            }
        }
    }

    /** D24's library calls on the current client, through [call] (README "D24"). */
    val gateCalls = object : SensitiveProof.GateCalls {
        override suspend fun challenge(itemId: String, purpose: SensitivePurpose, context: ByteArray?) =
            if (context != null) call { it.passkeyChallenge(itemId, context) } else call { it.sensitiveChallenge(itemId, purpose) }

        override suspend fun answer(itemId: String, purpose: SensitivePurpose, signature: ByteArray) =
            call { it.answerSensitiveChallenge(itemId, purpose, signature) }

        override suspend fun answerWithPassword(itemId: String, purpose: SensitivePurpose, masterPassword: String) =
            call { it.answerSensitiveChallengeWithPassword(itemId, purpose, masterPassword) }
    }

    /** Closes an editor's merge base (`endEdit`); quiet, since lock drops the bases anyway. */
    fun endEdit(itemId: String) {
        val c = client ?: return
        if (_state.value !is State.Unlocked) return
        scope.launch { runCatching { c.endEdit(itemId) } }
    }

    private suspend fun persistQuietly(c: VaultClient) {
        runCatching { c.takeDeviceStateUpdate() }.getOrNull()?.let { store.deviceState = it }
    }

    /**
     * A login's icon pixels (decrypts its overview only), or `null`: locked, no icon, or anything
     * failing. Not through [call] (a list row's icon persists nothing), but a lost session or a
     * verification failure locks as there (README "lock and alert"); every other error is only
     * the letter tile.
     */
    suspend fun itemIcon(itemId: String): IconImage? {
        val c = client ?: return null
        if (_state.value !is State.Unlocked) return null
        return try {
            c.itemIcon(itemId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: PvaultException.Locked) {
            if (isCurrent(c) && locksSession(e)) lock("Locked: the session ended.")
            null
        } catch (e: PvaultException.Verification) {
            if (isCurrent(c)) lock("Locked: the server's data failed verification (${e.code}).")
            null
        } catch (_: Exception) {
            null
        }
    }

    /** Rebuilds the D20 inline-suggestion index (site/app + username, no secret). */
    suspend fun refreshIndex() {
        val c = client ?: return
        store.identities = c.credentialIdentities().map {
            IndexEntry(
                itemId = it.itemId,
                title = it.title,
                username = it.username,
                // D24 flag from the library's identity (kept out of browser inline chips).
                sensitive = it.sensitive,
                ruleValue = it.rule.value,
                ruleMode = it.rule.mode,
                certSha256 = it.rule.certSha256,
            )
        }
    }

    // --- lock / sign out -------------------------------------------------------------------------

    /** Locks (D22): the library drops every key and record; the UI drops every revealed value. */
    fun lock(notice: String? = null) {
        val c = client
        keepAliveJob?.cancel()
        icons.clear()
        if (_state.value is State.Unlocked) _state.value = State.Locked(notice)
        if (c != null) scope.launch { withContext(NonCancellable) { c.lock() } }
    }

    /** "Forget this device" after a sign-out, a revocation or an invalidated key. */
    fun forgetDevice() {
        keepAliveJob?.cancel()
        icons.clear()
        val c = client
        client = null
        if (c != null) scope.launch { withContext(NonCancellable) { runCatching { c.lock() }; c.destroy() } }
        record?.keyAlias?.let(::deleteKey)
        LocalUnlockKey.delete()
        SensitiveGateKey.delete()
        store.approvalKeyAlias?.let(::deleteKey)
        store.pendingApprovalKey?.alias?.let(::deleteKey)
        store.pendingDeviceKey?.alias?.let(::deleteKey)
        store.wipe()
        themeSync.forget()
        _state.value = State.NoDevice
    }

    suspend fun signOut() {
        call { it.signOut() }
        forgetDevice()
    }

    fun setQuickUnlock(enabled: Boolean) {
        val r = record ?: return
        store.device = r.copy(quickUnlock = enabled && r.authMode == UserAuthMode.BIOMETRIC)
        if (!enabled) store.quickUnlock = null
    }

    // --- lifecycle (D22) -------------------------------------------------------------------------

    // Background time is measured on elapsedRealtime (audit run 1, N5): monotonic, it counts deep
    // sleep, and the person holding the phone can't set it, unlike System.currentTimeMillis().

    fun onForeground() {
        backgroundLock?.cancel()
        if (lockPolicy.onForeground(SystemClock.elapsedRealtime())) lock("Locked after a minute in the background.")
        if (_state.value is State.Unlocked) startKeepAlive()
    }

    fun onBackground() {
        keepAliveJob?.cancel()
        val deadline = lockPolicy.onBackground(SystemClock.elapsedRealtime(), Handoff.waiting)
        backgroundLock?.cancel()
        backgroundLock = scope.launch {
            // delay() runs on Handler uptime, which pauses in deep sleep: check again until due.
            while (isActive && lockPolicy.inBackground) {
                delay((deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0))
                if (lockPolicy.dueInBackground(SystemClock.elapsedRealtime())) {
                    lock("Locked after a minute in the background.")
                    break
                }
            }
        }
    }

    private fun startKeepAlive() {
        keepAliveJob?.cancel()
        keepAliveJob = scope.launch {
            while (isActive) {
                delay(KEEP_ALIVE_EVERY_MS)
                if (_state.value !is State.Unlocked || lockPolicy.inBackground) continue
                keepAliveNow()
            }
        }
    }

    /** Refreshes the token if due (api.md §4.8). A lapsed device-key window asks the UI for a prompt. */
    suspend fun keepAliveNow() {
        val c = client ?: return
        try {
            c.keepAlive()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            when {
                isDeviceAuthLapse(e) -> deviceAuthNeeded.tryEmit(Unit)
                e is PvaultException.Locked -> lock("Locked: the session ended.")
                e is PvaultException.Server && (e.code.startsWith("session_") || e.code in setOf("mp_required", "device_revoked")) ->
                    lock("Locked: sign in again.")
                else -> Unit // offline, server hiccup: try again next tick

            }
        } finally {
            persistQuietly(c)
        }
    }

    companion object {
        /** ClientInfo version (semver; the server's `min_client` check). */
        const val APP_VERSION = "0.8.0"
        const val KEEP_ALIVE_EVERY_MS = 60_000L

        /**
         * `Locked` codes that leave the session as it is: the master password of this unlock is
         * needed (`mp_entry_required`), or a D24 proof is (`reauth_required`, `no_challenge`,
         * `challenge_expired`). Any other (`locked`, `not_signed_in`) means the session is gone.
         */
        val KEEPS_UNLOCKED = setOf("mp_entry_required", "reauth_required", "no_challenge", "challenge_expired")

        fun locksSession(e: PvaultException.Locked): Boolean = e.code !in KEEPS_UNLOCKED

        /** A fresh Keystore alias for a device key: `pvault.device.<16 hex>`. */
        fun newDeviceKeyAlias(): String = "pvault.device." + ByteArray(8).also { SecureRandom().nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
    }
}

/**
 * P78F-1: what a failed master-password unlock leaves signed in (`VaultClient.unlockWithPassword`:
 * "if the sync fails (`rollback` while `meta().restore_pending`), the client stays signed in so the
 * restore can be acknowledged; otherwise call `lock`"). Pure, so the JVM tests cover it.
 */
internal object FailedUnlock {
    /**
     * `true` only for a sync refused with `rollback`: then, and only if the server has a restore
     * pending, the client stays signed in. Any other failure (wrong master password, Tailscale
     * dropped after the accepted login, `fork`, a device-key error, …) locks the client.
     */
    fun mayStaySignedIn(e: Throwable): Boolean = e is PvaultException.Verification && e.code == "rollback"
}
