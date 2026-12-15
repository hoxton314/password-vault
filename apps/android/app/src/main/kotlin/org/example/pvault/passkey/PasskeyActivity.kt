package org.example.pvault.passkey

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.addCallback
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.domerrors.DataError
import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest
import androidx.lifecycle.lifecycleScope
import org.example.pvault.PvaultApp
import org.example.pvault.ffi.PasskeyAssertRequest
import org.example.pvault.ffi.PasskeyCreateRequest
import org.example.pvault.ffi.PasskeyTarget
import org.example.pvault.ffi.passkeyAssertionResponseJson
import org.example.pvault.ffi.passkeyRegistrationResponseJson
import org.example.pvault.platform.AppIdentity
import org.example.pvault.platform.AppSigners
import org.example.pvault.platform.Biometrics
import org.example.pvault.platform.SensitiveGatePolicy
import org.example.pvault.platform.UserAuthMode
import org.example.pvault.session.Drafts
import org.example.pvault.session.ErrorText
import org.example.pvault.session.SensitiveProof
import org.example.pvault.session.VaultSession
import org.example.pvault.ui.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * Started by Credential Manager when the user picks one of [PvaultCredentialProviderService]'s rows
 * (never by another app: not exported, explicit PendingIntents). Unlocks with biometrics if needed
 * (quick unlock; the master password only in the app), then:
 *
 * - **get**: re-reads the picked passkey (`passkeyRefs`), confirms an app that isn't pinned on that
 *   login (the stand-in for Digital Asset Links, [PasskeyPolicy.linked]), runs the D24 / UV proof
 *   when [PasskeyPolicy.needsProof] says so (one prompt = one call), calls `passkeyAssert` with the
 *   **picked** login, and returns `passkeyAssertionResponseJson`;
 * - **create**: asks where to save (the account's existing login from `passkeyAccount`, or a new
 *   login in a writable vault, proven through `passkeyNewLoginBinding`), proves when needed, calls
 *   `passkeyCreate` (committed before it returns; nothing stored if the activity goes away first,
 *   review P78D-3) and returns `passkeyRegistrationResponseJson`;
 * - **unlock** (the selector's constant "Password Vault" action, review P78D-1): unlocks if
 *   needed, then returns this RP's rows for the selector (the user tapped first).
 *
 * Passkey proofs are bound to the request's `clientDataHash` (`Gates.provePasskey`).
 *
 * The intent carries only a nonce; the request (package, RP ID) must match its ticket
 * ([PasskeyTickets], review P78B-2). `clientDataJSON` is built here for apps
 * ([PasskeyPolicy.clientData]). Window: `FLAG_SECURE`, other apps' overlays hidden.
 */
class PasskeyActivity : ComponentActivity() {
    /** What a row stands for (kept in [PasskeyTickets], never in the intent). */
    sealed interface Ticket {
        class Assert(val vaultId: String, val itemId: String, val credentialId: ByteArray) : Ticket
        data object Create : Ticket
        data object Unlock : Ticket
    }

    private val session get() = (application as PvaultApp).session
    private val tickets get() = PvaultCredentialProviderService.tickets
    private val nonce: String? get() = intent.getStringExtra(EXTRA_NONCE)
    private lateinit var prompts: Prompts
    private lateinit var gates: Gates
    private var started = false
    private var flowJob: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SecureWindow.harden(window) // FLAG_SECURE, overlays hidden, touches, a11y, autofill (P78B-6/8)
        themeWindow(window)
        setRecentsScreenshotEnabled(false)
        setResult(Activity.RESULT_CANCELED)
        val flow: (suspend () -> Unit) = when (intent.action) {
            ACTION_GET -> PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)?.let { r -> suspend { get(r) } }
            ACTION_CREATE -> PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)?.let { r -> suspend { create(r) } }
            ACTION_UNLOCK -> PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)?.let { r -> suspend { unlock(r) } }
            else -> null
        } ?: return finish()
        prompts = Prompts()
        gates = Gates(this, session, prompts)
        val runner = UiRunner(lifecycleScope, prompts) { gates.deviceKey("Confirm it's you") }
        // Back cancels the request at once (review P78D-3): a create not yet committing stores nothing.
        onBackPressedDispatcher.addCallback(this) {
            flowJob?.cancel()
            finish()
        }

        // The caption names the calling package (system-provided, CallingAppInfo), never its own label.
        val callerPackage = runCatching {
            when (intent.action) {
                ACTION_GET -> PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)?.callingAppInfo?.packageName
                ACTION_CREATE -> PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)?.callingAppInfo?.packageName
                else -> PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)?.callingAppInfo?.packageName
            }
        }.getOrNull()
        val caption = "Password Vault · passkey" + (callerPackage?.let { " for $it" } ?: "")

        setContent {
            PvaultTheme { HardenedTextInput {
                Box(Modifier.fillMaxSize().background(Tokens.bg).safeDrawingPadding()) {
                    val state by session.state.collectAsState()
                    when (state) {
                        is VaultSession.State.Unlocked -> {
                            LaunchedEffect(Unit) {
                                // Once, outside composition: a lock mid-way doesn't restart the flow.
                                if (!started) {
                                    started = true
                                    flowJob = lifecycleScope.launch { flow() }
                                }
                            }
                            WorkingForRequest(runner, caption, "Passkey", "Password Vault is handling the request. Confirm with your fingerprint when asked.")
                        }
                        is VaultSession.State.Locked -> Locked(runner, caption)
                        VaultSession.State.NoDevice -> NotEnrolledForRequest(runner, caption, ::openApp, ::finish)
                    }
                    TailscaleHost(runner, state)
                    PromptHost(prompts)
                }
            } }
        }
    }

    @Composable
    private fun Locked(runner: UiRunner, caption: String) {
        val quick = remember { session.quickUnlockCheck() != null }
        LaunchedEffect(Unit) { if (quick && !started) runner.run("Unlocking…") { gates.quickUnlock() } }
        LockedForRequest(
            runner, caption, quick,
            onFingerprint = { runner.run("Unlocking…") { gates.quickUnlock() } },
            onOpenApp = ::openApp,
            onCancel = ::finish,
        )
    }

    private fun openApp() {
        startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        finish()
    }

    // --- get ---------------------------------------------------------------------------------------

    private suspend fun get(r: ProviderGetCredentialRequest) {
        val options = r.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>()
            .mapNotNull { o -> WebAuthnOptions.getRpId(o.requestJson)?.let { it to o } }
        val ticket = tickets.redeem(nonce, r.callingAppInfo.packageName, options.map { it.first }, now())
        val pick = ticket?.payload as? Ticket.Assert
            ?: return failGet(PasskeyPolicy.Failure.UNKNOWN, "That choice expired. Try again.")
        val option = options.first { it.first == ticket.rpId }.second
        try {
            val caller = PvaultCredentialProviderService.callerOf(r.callingAppInfo)
            if (caller is PasskeyPolicy.Caller.Refused) return failGet(PasskeyPolicy.Failure.SECURITY, caller.why)
            val opts = WebAuthnOptions.get(option.requestJson)
            val id = session.call { it.passkeyRefs(opts.rpId, opts.allowCredentials) }.firstOrNull {
                it.vaultId == pick.vaultId && it.itemId == pick.itemId && it.credentialId.contentEquals(pick.credentialId)
            } ?: return failGet(PasskeyPolicy.Failure.NO_CREDENTIAL, "That passkey is no longer in the vault.")
            val app = appFor(caller, r.callingAppInfo)
            if (caller is PasskeyPolicy.Caller.App) {
                if (app == null) return failGet(PasskeyPolicy.Failure.SECURITY, "Can't read the calling app's signature.")
                val linked = isLinked(id.itemId, app)
                if (!linked && !prompts.confirm(
                        "Sign in to ${opts.rpId}?",
                        appWarning(app, opts.rpId) + "\n\nAccount: ${id.userName} (\"${id.title}\")",
                        ok = "Sign in",
                    )
                ) return cancelGet()
                if (linked) app.linked = true
            }
            // The hash first: a passkey proof is bound to it (`passkeyChallenge`).
            val (hash, clientDataJson) = PasskeyPolicy.clientData(PasskeyPolicy.Ceremony.GET, opts.challenge, caller, option.clientDataHash)
                ?: return failGet(PasskeyPolicy.Failure.SECURITY, "The caller gave no client data.")
            val proof = PasskeyPolicy.needsProof(opts.userVerification, id.sensitive, strongBiometrics())
            if (proof && !gates.provePasskey(id.itemId, hash)) return cancelGet()
            val req = PasskeyAssertRequest(
                vaultId = id.vaultId, itemId = id.itemId, rpId = opts.rpId, credentialId = id.credentialId,
                allowCredentials = opts.allowCredentials, clientDataHash = hash, userVerification = opts.userVerification,
            )
            // A `reauth_required` (flagged sensitive since the list loaded): one more proof, one retry.
            val assertion = SensitiveProof.gated(false, { gates.provePasskey(id.itemId, hash) }) {
                session.call { it.passkeyAssert(req) }
            } ?: return cancelGet()
            val json = passkeyAssertionResponseJson(clientDataJson, assertion)
            val out = Intent()
            PendingIntentHandler.setGetCredentialResponse(out, GetCredentialResponse(PublicKeyCredential(json)))
            tickets.complete(nonce)
            setResult(Activity.RESULT_OK, out)
            if (app != null && !app.linked) offerPin(id.itemId, app.identity)
            finish()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val (f, msg) = PasskeyPolicy.failureOf(e)
            if (f == PasskeyPolicy.Failure.UNKNOWN) prompts.info("Passkey not used", ErrorText.of(e))
            failGet(f, msg)
        }
    }

    private fun cancelGet() = failGet(PasskeyPolicy.Failure.CANCELLED, "Cancelled.")

    private fun failGet(f: PasskeyPolicy.Failure, msg: String) {
        val ex: GetCredentialException = when (f) {
            PasskeyPolicy.Failure.CANCELLED -> GetCredentialCancellationException(msg)
            PasskeyPolicy.Failure.NO_CREDENTIAL -> NoCredentialException(msg)
            PasskeyPolicy.Failure.UNKNOWN -> GetCredentialUnknownException(msg)
            else -> GetPublicKeyCredentialDomException(domError(f), msg)
        }
        val out = Intent()
        PendingIntentHandler.setGetCredentialException(out, ex)
        setResult(Activity.RESULT_OK, out)
        finish()
    }

    // --- create ------------------------------------------------------------------------------------

    private class Choice(val label: String, val target: PasskeyTarget, val sensitive: Boolean, val itemId: String?)

    private suspend fun create(r: ProviderCreateCredentialRequest) {
        val cr = r.callingRequest as? CreatePublicKeyCredentialRequest
            ?: return failCreate(PasskeyPolicy.Failure.DATA, "Not a passkey request.")
        try {
            val opts = WebAuthnOptions.create(cr.requestJson)
            val ticket = tickets.redeem(nonce, r.callingAppInfo.packageName, listOf(opts.rpId), now())
            if (ticket?.payload !is Ticket.Create) return failCreate(PasskeyPolicy.Failure.UNKNOWN, "That choice expired. Try again.")
            val caller = PvaultCredentialProviderService.callerOf(r.callingAppInfo)
            if (caller is PasskeyPolicy.Caller.Refused) return failCreate(PasskeyPolicy.Failure.SECURITY, caller.why)
            val app = appFor(caller, r.callingAppInfo)
            if (caller is PasskeyPolicy.Caller.App && app == null) {
                return failCreate(PasskeyPolicy.Failure.SECURITY, "Can't read the calling app's signature.")
            }
            val account = session.call { it.passkeyAccount(opts.rpId, opts.userHandle) }
            val writable = session.call { it.vaults() }.filter { it.role == "owner" || it.role == "write" }
            val choices = buildList {
                account?.let { add(Choice("Add to \"${it.title}\" (this account's login)", PasskeyTarget.Item(it.vaultId, it.itemId), it.sensitive, it.itemId)) }
                for (v in writable) {
                    val label = if (writable.size == 1) "Save as a new login" else "New login in \"${v.name}\""
                    add(Choice(label, PasskeyTarget.NewLogin(v.vaultId, null), false, null))
                }
            }
            if (choices.isEmpty()) return failCreate(PasskeyPolicy.Failure.NOT_ALLOWED, "No vault you can write to.")
            if (app != null && account != null && isLinked(account.itemId, app)) app.linked = true
            // The warning first, then the caller's own text (review P78D-2): the account line is the
            // library-cleaned `user.name` (one line, no bidi, at most 256 characters).
            val text = StringBuilder()
            if (app != null && !app.linked) text.append(appWarning(app, opts.rpId)).append("\n\n")
            text.append("${app?.name ?: r.callingAppInfo.packageName} asks to save a passkey for ${opts.rpId}.\n\nAccount: ${opts.userName}")
            opts.displayName?.takeIf { it != opts.userName }?.let { text.append(" (").append(it).append(")") }
            val picked = prompts.choose("Save passkey?", text.toString(), choices.map { it.label } + "Cancel")
            val choice = choices.getOrNull(picked) ?: return cancelCreate()
            val (hash, clientDataJson) = PasskeyPolicy.clientData(PasskeyPolicy.Ceremony.CREATE, opts.challenge, caller, cr.clientDataHash)
                ?: return failCreate(PasskeyPolicy.Failure.SECURITY, "The caller gave no client data.")

            // The device key signs the commit; open its window before a proof is spent.
            if (!gates.deviceKey("Confirm it's you")) return cancelCreate()
            val proof = PasskeyPolicy.needsProof(opts.userVerification, choice.sensitive, strongBiometrics())
            val target = when (val t = choice.target) {
                is PasskeyTarget.Item -> {
                    if (proof && !gates.provePasskey(t.itemId, hash)) return cancelCreate()
                    t
                }
                is PasskeyTarget.NewLogin -> {
                    val binding = if (proof) {
                        session.call { it.passkeyNewLoginBinding() }.also {
                            if (!gates.provePasskey(it, hash)) return cancelCreate()
                        }
                    } else {
                        null
                    }
                    PasskeyTarget.NewLogin(t.vaultId, binding)
                }
            }
            val req = PasskeyCreateRequest(
                rpId = opts.rpId, userHandle = opts.userHandle, userName = opts.userName, displayName = opts.displayName,
                clientDataHash = hash, algorithms = opts.algorithms, excludeCredentials = opts.excludeCredentials,
                userVerification = opts.userVerification, target = target, title = null,
            )
            // Review P78D-3: `passkeyCreate` stores nothing when this coroutine is cancelled (back,
            // the activity destroyed) before its commit starts; don't start one for a finishing
            // activity. Once the commit runs, its result is delivered.
            if (isFinishing) return cancelCreate()
            val created = SensitiveProof.gated(false, {
                choice.itemId != null && gates.provePasskey(choice.itemId, hash)
            }) {
                if (isFinishing) throw CancellationException("the activity is finishing")
                session.call { it.passkeyCreate(req) }
            } ?: return cancelCreate()
            val json = passkeyRegistrationResponseJson(clientDataJson, created, opts.credProps)
            val out = Intent()
            PendingIntentHandler.setCreateCredentialResponse(out, CreatePublicKeyCredentialResponse(json))
            tickets.complete(nonce)
            setResult(Activity.RESULT_OK, out)
            runCatching { session.refreshIndex() }
            if (app != null && !app.linked) offerPin(created.itemId, app.identity)
            finish()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val (f, msg) = PasskeyPolicy.failureOf(e)
            if (f == PasskeyPolicy.Failure.UNKNOWN) prompts.info("Passkey not saved", ErrorText.of(e))
            failCreate(f, msg)
        }
    }

    private fun cancelCreate() = failCreate(PasskeyPolicy.Failure.CANCELLED, "Cancelled.")

    private fun failCreate(f: PasskeyPolicy.Failure, msg: String) {
        val ex: CreateCredentialException = when (f) {
            PasskeyPolicy.Failure.CANCELLED -> CreateCredentialCancellationException(msg)
            PasskeyPolicy.Failure.UNKNOWN, PasskeyPolicy.Failure.NO_CREDENTIAL -> CreateCredentialUnknownException(msg)
            else -> CreatePublicKeyCredentialDomException(domError(f), msg)
        }
        val out = Intent()
        PendingIntentHandler.setCreateCredentialException(out, ex)
        setResult(Activity.RESULT_OK, out)
        finish()
    }

    // --- unlock (the locked selector's action) ---------------------------------------------------

    private suspend fun unlock(r: BeginGetCredentialRequest) {
        val rpIds = r.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()
            .mapNotNull { WebAuthnOptions.getRpId(it.requestJson) }
        val ticket = tickets.redeem(nonce, r.callingAppInfo?.packageName, rpIds, now())
        if (ticket?.payload !is Ticket.Unlock) return finish()
        val response = try {
            PvaultCredentialProviderService.listForUser(this, session, r)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            prompts.info("Couldn't list passkeys", ErrorText.of(e))
            return finish()
        }
        if (response.credentialEntries.isEmpty()) {
            prompts.info("No passkey", "Password Vault has no passkey for ${rpIds.distinct().joinToString(", ")}.")
        }
        val out = Intent()
        PendingIntentHandler.setBeginGetCredentialResponse(out, response)
        tickets.complete(nonce)
        setResult(Activity.RESULT_OK, out)
        finish()
    }

    // --- helpers -----------------------------------------------------------------------------------

    /** The calling app as the confirmations show it; `linked` = pinned on the login used. */
    private class CallerApp(val identity: AppIdentity, val name: String) {
        var linked = false
    }

    /**
     * The calling app's identity (label, install record, signer lineage) for an app caller, only if
     * the package manager reports the same current signers as the request's `CallingAppInfo`.
     */
    private fun appFor(caller: PasskeyPolicy.Caller, info: CallingAppInfo): CallerApp? {
        if (caller !is PasskeyPolicy.Caller.App) return null
        val id = PvaultCredentialProviderService.appIdentity(packageManager, info) ?: return null
        val name = id.label?.takeIf { it.isNotBlank() && it != id.packageName }?.let { "\"$it\" (${id.packageName})" } ?: id.packageName
        return CallerApp(id, name)
    }

    /** The login holds an `android_app` entry for the app pinned to its signer (the core matcher). */
    private suspend fun isLinked(itemId: String, app: CallerApp): Boolean =
        itemId in PvaultCredentialProviderService.linkedItems(session, app.identity)

    private fun appWarning(app: CallerApp, rpId: String) =
        "${app.name} isn't linked to this login. Android doesn't tell Password Vault whether this app " +
            "belongs to $rpId (that check needs the site's Digital Asset Links file, which this app doesn't fetch). " +
            "Continue only if it's $rpId's own app."

    private fun strongBiometrics(): Boolean =
        SensitiveGatePolicy.biometricFirst(session.record?.authMode ?: UserAuthMode.BIOMETRIC) &&
            Biometrics.hasStrongBiometrics(this)

    /** After using a login with an app that isn't pinned on it: offer to pin it (DC-33, as autofill does). */
    private suspend fun offerPin(itemId: String, app: AppIdentity) {
        if (app.signers.isEmpty()) return
        val digests = app.signers.map(AppSigners::hex)
        // Review P78D owner note: the pin is the same one the autofill uses, so say so.
        val note = "Pinning also lets Password Vault fill this login's password into this app, without asking again."
        if (!prompts.pinSigner(app, digests, "used a passkey in", note)) return
        runCatching {
            val d = session.call { it.item(itemId) }
            val rules = Drafts.pinned(d.summary.urlRules, app.packageName, digests)
            session.call { it.updateItem(itemId, d.summary.revision, Drafts.withRules(d, rules)) }
            session.refreshIndex()
        }
    }

    private fun domError(f: PasskeyPolicy.Failure): DomError = when (f) {
        PasskeyPolicy.Failure.INVALID_STATE -> InvalidStateError()
        PasskeyPolicy.Failure.NOT_SUPPORTED -> NotSupportedError()
        PasskeyPolicy.Failure.DATA -> DataError()
        PasskeyPolicy.Failure.SECURITY -> SecurityError()
        else -> NotAllowedError()
    }

    private fun now() = System.currentTimeMillis()

    companion object {
        const val ACTION_GET = "org.example.pvault.passkey.GET"
        const val ACTION_CREATE = "org.example.pvault.passkey.CREATE"
        const val ACTION_UNLOCK = "org.example.pvault.passkey.UNLOCK"
        const val EXTRA_NONCE = "pvault.passkey.nonce"
    }
}
