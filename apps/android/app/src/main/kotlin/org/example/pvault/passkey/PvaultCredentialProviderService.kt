package org.example.pvault.passkey

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import org.example.pvault.PvaultApp
import org.example.pvault.ffi.MatchContext
import org.example.pvault.platform.AppIdentity
import org.example.pvault.platform.AppSigners
import org.example.pvault.session.VaultSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * The Credential Manager provider for passkeys (Android 14+, PLAN §4 "Passkeys (D5b)",
 * androidx.credentials provider API). Begin phase only: it answers with selector rows that hold no
 * secret; the passkey is used or made in [PasskeyActivity] after the user picks a row.
 *
 * - **Get** (review P78D-1, [PasskeyPolicy.BeginAnswer]): one constant "Password Vault" action for
 *   every caller in every vault state (locked, unlocked, no passkeys, passkeys), so the answer tells
 *   an app nothing about the vault; the activity behind it unlocks if needed and lists the RP's
 *   passkeys only after the user's tap ([listForUser]). A caller **pinned** on a login holding a
 *   passkey of the RP (the core matcher, [PasskeyPolicy.linked]) also gets that login's rows
 *   (`passkeyRefs`, metadata only, D20/D45). No passkey index is kept on the phone.
 * - **Create**: one "Password Vault" row; the target (the account's existing login or a new one)
 *   is chosen in the activity after unlocking.
 * - **Callers** ([PasskeyPolicy.caller]): native apps by their signing certificate; browsers (an
 *   `origin` set on the request) get nothing while the trusted-browser list is empty (OPEN-12).
 *
 * Every row's PendingIntent carries only a nonce ([PasskeyTickets]).
 */
class PvaultCredentialProviderService : CredentialProviderService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val session: VaultSession get() = (application as PvaultApp).session

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val job = scope.launch {
            val response = try {
                beginGet(this@PvaultCredentialProviderService, session, request)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                BeginGetCredentialResponse.Builder().build() // fail closed: offer nothing
            }
            callback.onResult(response)
        }
        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val empty = BeginCreateCredentialResponse.Builder().build()
        val pk = request as? BeginCreatePublicKeyCredentialRequest ?: return callback.onResult(empty)
        val info = pk.callingAppInfo ?: return callback.onResult(empty)
        if (callerOf(info) is PasskeyPolicy.Caller.Refused) return callback.onResult(empty)
        if (session.state.value is VaultSession.State.NoDevice) return callback.onResult(empty)
        val rpId = WebAuthnOptions.createRpId(pk.requestJson) ?: return callback.onResult(empty)
        val nonce = tickets.issue(info.packageName, rpId, PasskeyActivity.Ticket.Create, System.currentTimeMillis())
        val entry = CreateEntry.Builder("Password Vault", pending(this, PasskeyActivity.ACTION_CREATE, nonce))
            .setDescription("Save the passkey for $rpId in your vault.")
            .setIcon(markIcon(this))
            .build()
        callback.onResult(BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // No sticky selection is kept, so there is nothing to clear.
        callback.onResult(null)
    }

    companion object {
        /** The rows' tickets (this process only). */
        val tickets = PasskeyTickets<PasskeyActivity.Ticket>()

        /** The caller as [PasskeyPolicy] sees it. */
        fun callerOf(info: CallingAppInfo): PasskeyPolicy.Caller =
            PasskeyPolicy.caller(
                info.packageName,
                runCatching { info.signingInfo.apkContentsSigners.map { PasskeyPolicy.certDigest(it.toByteArray()) } }
                    .getOrDefault(emptyList()),
                info.isOriginPopulated(),
            ) { PasskeyPolicy.PRIVILEGED_ALLOWLIST_JSON?.let(info::getOrigin) }

        /**
         * The calling app's identity (label, install record, signer lineage) for an app caller, only
         * if the package manager reports the same current signers as the request's `CallingAppInfo`.
         */
        fun appIdentity(pm: PackageManager, info: CallingAppInfo): AppIdentity? {
            val id = AppSigners.of(pm, info.packageName) ?: return null
            val fromRequest = runCatching { info.signingInfo.apkContentsSigners.map { PasskeyPolicy.certDigest(it.toByteArray()) } }
                .getOrDefault(emptyList())
            val same = fromRequest.size == id.signers.size && fromRequest.zip(id.signers).all { (a, b) -> a.contentEquals(b) }
            return id.takeIf { same }
        }

        /** The logins [app] is pinned on (an `android_app` entry pinned to its signer; the core matcher). */
        suspend fun linkedItems(session: VaultSession, app: AppIdentity): Set<String> {
            val c = runCatching {
                session.call { it.fillCandidates(MatchContext.AndroidApp(app.packageName, app.signers, app.lineage, null, null, false)) }
            }.getOrNull()
            return PasskeyPolicy.linkedItems(c?.outcome)
        }

        private fun publicKeyOptions(request: BeginGetCredentialRequest) =
            request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()
                .mapNotNull { o -> WebAuthnOptions.getRpId(o.requestJson)?.let { o to it } }

        /**
         * The begin-get answer (review P78D-1, [PasskeyPolicy.beginAnswer]): one constant
         * "Password Vault" action, the same whether the vault is locked or unlocked and whatever it
         * holds; plus, for an app pinned on logins holding passkeys of the RP, those rows. Nothing
         * for a refused caller or a phone that isn't enrolled.
         */
        suspend fun beginGet(ctx: Context, session: VaultSession, request: BeginGetCredentialRequest): BeginGetCredentialResponse {
            val b = BeginGetCredentialResponse.Builder()
            val info = request.callingAppInfo ?: return b.build()
            val caller = callerOf(info)
            val options = publicKeyOptions(request)
            val state = session.state.value
            val pinned = if (state is VaultSession.State.Unlocked && caller is PasskeyPolicy.Caller.App && options.isNotEmpty()) {
                pinnedRows(ctx, session, info, options)
            } else {
                null
            }
            val answer = PasskeyPolicy.beginAnswer(
                callerRefused = caller is PasskeyPolicy.Caller.Refused,
                hasOptions = options.isNotEmpty(),
                enrolled = state !is VaultSession.State.NoDevice,
                pinned = pinned?.map { it.third },
            )
            if (answer == PasskeyPolicy.BeginAnswer.Nothing) return b.build()
            if (answer is PasskeyPolicy.BeginAnswer.Pinned) {
                for ((option, rpId, e) in pinned.orEmpty()) b.addCredentialEntry(row(ctx, info, option, rpId, e))
            }
            val nonce = tickets.issue(info.packageName, options.first().second, PasskeyActivity.Ticket.Unlock, System.currentTimeMillis())
            b.addAuthenticationAction(AuthenticationAction(ACTION_TITLE, pending(ctx, PasskeyActivity.ACTION_UNLOCK, nonce)))
            return b.build()
        }

        /** The rows of the logins the calling app is pinned on, per option (empty on any failure). */
        private suspend fun pinnedRows(
            ctx: Context,
            session: VaultSession,
            info: CallingAppInfo,
            options: List<Pair<BeginGetPublicKeyCredentialOption, String>>,
        ): List<Triple<BeginGetPublicKeyCredentialOption, String, PasskeyPolicy.Entry>> = try {
            val app = appIdentity(ctx.packageManager, info)
            val linked = if (app == null) emptySet() else linkedItems(session, app)
            if (linked.isEmpty()) {
                emptyList()
            } else {
                options.flatMap { (option, rpId) ->
                    val allow = runCatching { WebAuthnOptions.get(option.requestJson).allowCredentials }.getOrNull()
                        ?: return@flatMap emptyList()
                    val refs = session.call { it.passkeyRefs(rpId, allow) }
                    PasskeyPolicy.pinnedEntries(refs, rpId, linked).map { Triple(option, rpId, it) }
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            emptyList()
        }

        /**
         * After the user tapped the constant action (and unlocked if needed, [PasskeyActivity]):
         * one row per stored passkey of each option's RP (filtered by its `allowCredentials`), for
         * the system selector. Only the user sees these; picking one still runs the "isn't linked"
         * confirmation.
         */
        suspend fun listForUser(ctx: Context, session: VaultSession, request: BeginGetCredentialRequest): BeginGetCredentialResponse {
            val b = BeginGetCredentialResponse.Builder()
            val info = request.callingAppInfo ?: return b.build()
            if (callerOf(info) is PasskeyPolicy.Caller.Refused) return b.build()
            if (session.state.value !is VaultSession.State.Unlocked) return b.build()
            for ((option, rpId) in publicKeyOptions(request)) {
                val allow = runCatching { WebAuthnOptions.get(option.requestJson).allowCredentials }.getOrNull() ?: continue
                val refs = session.call { it.passkeyRefs(rpId, allow) }
                for (e in PasskeyPolicy.entries(refs, rpId)) b.addCredentialEntry(row(ctx, info, option, rpId, e))
            }
            return b.build()
        }

        private fun row(
            ctx: Context,
            info: CallingAppInfo,
            option: BeginGetPublicKeyCredentialOption,
            rpId: String,
            e: PasskeyPolicy.Entry,
        ): PublicKeyCredentialEntry {
            val id = e.identity
            val ticket = PasskeyActivity.Ticket.Assert(id.vaultId, id.itemId, id.credentialId)
            val nonce = tickets.issue(info.packageName, rpId, ticket, System.currentTimeMillis())
            val row = PublicKeyCredentialEntry.Builder(ctx, e.title, pending(ctx, PasskeyActivity.ACTION_GET, nonce), option)
                .setAutoSelectAllowed(false)
                // M-Android "Passkey · Credential Manager": our mark on the row; the sheet itself is Android's.
                .setIcon(markIcon(ctx))
            e.subtitle?.let(row::setDisplayName)
            return row.build()
        }

        /** The key mark with the accent disc (L-Icons), for the rows Credential Manager draws. */
        fun markIcon(ctx: Context): android.graphics.drawable.Icon =
            android.graphics.drawable.Icon.createWithResource(ctx, org.example.pvault.R.drawable.ic_key_mark_disc)

        /** The constant action's title: the same in every state (review P78D-1). */
        const val ACTION_TITLE = "Password Vault"

        /**
         * One PendingIntent per row: explicit component, only the nonce, mutable because Credential
         * Manager adds the final request to it, not one-shot (the user may go back and pick again;
         * the ticket expires instead), the nonce as identifier so no two rows share one.
         */
        fun pending(ctx: Context, action: String, nonce: String): PendingIntent {
            val i = Intent(ctx, PasskeyActivity::class.java)
                .setAction(action)
                .setIdentifier(nonce)
                .putExtra(PasskeyActivity.EXTRA_NONCE, nonce)
            return PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }
    }
}
