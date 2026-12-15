package org.example.pvault.ui

import android.content.Intent
import androidx.core.net.toUri
import android.os.Build
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.example.pvault.BuildConfig
import org.example.pvault.ffi.AppPlatform
import org.example.pvault.ffi.PvaultException
import org.example.pvault.ffi.androidKeyEvidenceJson
import org.example.pvault.ffi.compiledPolicy
import org.example.pvault.platform.ApprovalKeyPolicy
import org.example.pvault.platform.Biometrics
import org.example.pvault.platform.KeystoreApprovalKey
import org.example.pvault.platform.KeystoreDeviceKey
import org.example.pvault.platform.deleteKey
import java.security.SecureRandom
import org.example.pvault.platform.UserAuthMode
import org.example.pvault.session.CeremonyChecks
import org.example.pvault.session.ForgetText
import org.example.pvault.session.RouteText
import org.example.pvault.session.VaultSession
import kotlinx.coroutines.CompletableDeferred

private val secretKeyboard = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false)

/**
 * Where the enrolment flow is (M-Android "Enrol · fingerprint" / "Enrol · back from browser"). The
 * suspend flow below drives it; [Key] waits for the user's "Continue in browser" (or back).
 */
sealed interface EnrolStep {
    data object Details : EnrolStep

    /** 2 / 3: this phone's fingerprint, before the security-key page opens. */
    class Key(val fingerprint: String, val deviceName: String, val answer: CompletableDeferred<Boolean>) : EnrolStep

    /** 3 / 3: back from the page; [checked] once the server's fingerprint matched ours (verdict Ready). */
    data class Finishing(val fingerprint: String, val checked: Boolean) : EnrolStep

    /**
     * 2 / 3 on a keyless account (crypto §26.4): the code to type on an enrolled device, shown on
     * this phone only; [cancel] completes on back.
     */
    class Approval(
        val code: String,
        val fingerprint: String,
        val deviceName: String,
        val expiresAtMs: Long?,
        val cancel: CompletableDeferred<Unit>,
    ) : EnrolStep
}

/**
 * D38 setup on Android = **enrol this phone** into the existing account (api.md §4.4): username +
 * master password + a YubiKey through the Auth Tab handoff. No sign-up here: sign-up is closed on
 * the server after the first account (D41) and the handoff has no sign-up path.
 */
@Composable
fun EnrolScreen(session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts) {
    val ctx = LocalContext.current
    var username by remember { mutableStateOf("") }
    var deviceName by remember { mutableStateOf(Build.MODEL.take(64)) }
    var mp by remember { mutableStateOf("") }
    val busy by runner.busy.collectAsState()
    val step = remember { mutableStateOf<EnrolStep>(EnrolStep.Details) }

    when (val s = step.value) {
        EnrolStep.Details -> StepScreen(runner, top = 8.dp) {
            Row(Modifier.heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("Enrol this phone", fontSize = 20.sp, fontWeight = FontWeight.Medium)
            }
            Stepper(1, 3, "your account")
            Lead(
                "Add this phone to your vault as a new device. You need your username, your master password and " +
                    "one of your YubiKeys (NFC or USB). The security-key step opens ${BuildConfig.PVAULT_SERVER_HOST} in the browser, " +
                    "so Tailscale must be on.",
                color = Tokens.text,
            )
            OutlinedTextField(username, { username = it }, label = { Text("Username") }, singleLine = true, colors = pvFieldColors(), modifier = Modifier.fillMaxWidth())
            OutlinedTextField(deviceName, { deviceName = it.take(64) }, label = { Text("Name of this phone") }, singleLine = true, colors = pvFieldColors(), modifier = Modifier.fillMaxWidth())
            HardenedTextInput(noSuggestions = true) {
                OutlinedTextField(
                    mp, { mp = it }, label = { Text("Master password") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = secretKeyboard,
                    colors = pvFieldColors(), modifier = Modifier.fillMaxWidth(),
                )
            }
            Muted("A new account can't be created on Android; sign up on the Linux desktop app.")
            BottomActions {
                PrimaryButton(
                    "Continue",
                    enabled = busy == null && username.isNotBlank() && mp.isNotEmpty() && deviceName.isNotBlank(),
                    onClick = {
                        val typed = mp
                        mp = ""
                        runner.run("Enrolling…", retryable = false) { enrol(session, gates, prompts, ctx, username.trim(), deviceName.trim(), typed, step) }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
        is EnrolStep.Key -> {
            BackHandler { s.answer.complete(false) }
            StepScreen(runner, top = 8.dp) {
                Row(Modifier.heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.padding(end = 12.dp)) { IconAction(PvIcon.Back, "Back", { s.answer.complete(false) }) }
                    Text("Enrol this phone", fontSize = 20.sp, fontWeight = FontWeight.Medium)
                }
                Stepper(2, 3, "security key")
                Lead(
                    "Android won't let apps talk to your key for this, so a page on your own server does it in the browser. It will show this code:",
                    color = Tokens.text,
                )
                SunkenBox {
                    Text("Device fingerprint", fontSize = 13.sp, color = Tokens.textMuted)
                    FingerprintText(s.fingerprint)
                    Text(s.deviceName, fontSize = 13.sp, color = Tokens.textMuted)
                }
                Lead("Only use your key if the page shows exactly this. Then come back here.", size = 15)
                BottomActions {
                    PrimaryButton("Continue in browser", { s.answer.complete(true) }, Modifier.fillMaxWidth(), trailing = PvIcon.Open)
                }
            }
        }
        is EnrolStep.Approval -> {
            BackHandler { s.cancel.complete(Unit) }
            StepScreen(runner, top = 8.dp) {
                Row(Modifier.heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.padding(end = 12.dp)) { IconAction(PvIcon.Back, "Back", { s.cancel.complete(Unit) }) }
                    Text("Enrol this phone", fontSize = 20.sp, fontWeight = FontWeight.Medium)
                }
                Stepper(2, 3, "approval")
                Lead(
                    "On a device already in your vault, open Approvals and type this code. Never type it anywhere else.",
                    color = Tokens.text,
                )
                SunkenBox {
                    Text("Approval code", fontSize = 13.sp, color = Tokens.textMuted)
                    FingerprintText(s.code)
                    Text("Device fingerprint", fontSize = 13.sp, color = Tokens.textMuted)
                    FingerprintText(s.fingerprint, size = 20)
                    Text(s.deviceName, fontSize = 13.sp, color = Tokens.textMuted)
                }
                s.expiresAtMs?.let { Muted("The code works until ${formatTime(it)}.") }
                Lead("Waiting for the approval…", size = 15)
            }
        }
        is EnrolStep.Finishing -> StepScreen(runner, top = 8.dp) {
            Row(Modifier.heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("Enrol this phone", fontSize = 20.sp, fontWeight = FontWeight.Medium)
            }
            Stepper(3, 3, "finishing")
            SunkenBox { FingerprintText(s.fingerprint) }
            if (s.checked) {
                Banner(Glyph.Safe, "Server: key check passed for this device")
                Lead("Confirm it's you to finish.")
            } else {
                Lead("Checking with the server…")
            }
        }
    }
}

private suspend fun enrol(
    session: VaultSession,
    gates: Gates,
    prompts: Prompts,
    ctx: android.content.Context,
    username: String,
    deviceName: String,
    masterPassword: String,
    step: androidx.compose.runtime.MutableState<EnrolStep>,
) {
    val mode = Biometrics.authModeFor(ctx) ?: run {
        prompts.info("Screen lock needed", "Set a screen lock (and ideally a fingerprint) first: the phone's vault key is bound to it.")
        return
    }
    // D92 Q-A: the challenge first (row 71), then the keys made with it.
    val attest = session.enrolChallenge(username)
    val (setup, alias) = session.newSetup(deviceName, mode, attest)
    var approvalAlias: String? = null
    var done = false
    try {
        val st = setup.enrolStart(username, masterPassword)
        val mine = setup.fingerprint()
        if (!CeremonyChecks.sameFingerprint(st.fingerprint, mine)) {
            prompts.info("Stopped", "The server bound the enrolment to another key. Nothing was finished.")
            return
        }
        val ceremony = st.ceremony
        val client = if (ceremony != null) {
            // 2 / 3: the phone's fingerprint, then the page (same check as before, as a screen).
            val go = CompletableDeferred<Boolean>()
            step.value = EnrolStep.Key(mine, deviceName, go)
            if (!go.await()) return
            step.value = EnrolStep.Finishing(mine, checked = false)
            val v = gates.handoff(ceremony, { setup.ceremonyStatus(it) }, deviceFingerprint = mine)
            if (v != CeremonyChecks.Verdict.Ready) return
            // Ready = the server recorded our fingerprint for the ceremony (CeremonyChecks.verdict).
            step.value = EnrolStep.Finishing(mine, checked = true)
            if (!gates.deviceKeyFor(mode) { KeystoreDeviceKey(alias).isAuthorized() }) return
            // A keyless-capable build also registers the approval key now (optional on a keyed
            // account, checked when sent); the evidence is optional there too, sent when the phone has it.
            val approval = if (compiledPolicy(AppPlatform.ANDROID).allowKeyless) {
                EnrolKeys.newApprovalKey(attest.challenge, gates).also { approvalAlias = it.alias }
            } else {
                null
            }
            setup.enrolFinishHandoffAttested(approval?.key, EnrolKeys.evidence(alias, approval?.chain))
        } else {
            // Keyless account (crypto §26.4): the code, typed on an enrolled device.
            val code = st.approvalCode ?: return
            val cancel = CompletableDeferred<Unit>()
            step.value = EnrolStep.Approval(code, mine, deviceName, st.approvalExpiresAtMs, cancel)
            if (!EnrolKeys.waitForApproval(cancel) { setup.enrolApprovalState() }.also { ok ->
                    if (!ok && !cancel.isCompleted) prompts.info("Stopped", "The approval was denied or expired. Nothing was finished.")
                }
            ) return
            step.value = EnrolStep.Finishing(mine, checked = true)
            if (!gates.deviceKeyFor(mode) { KeystoreDeviceKey(alias).isAuthorized() }) return
            val approval = EnrolKeys.newApprovalKey(attest.challenge, gates).also { approvalAlias = it.alias }
            setup.enrolFinishApproved(approval.key, EnrolKeys.evidence(alias, approval.chain))
        }
        session.adoptEnrolled(client, alias, deviceName, mode)
        approvalAlias?.let { session.store.approvalKeyAlias = it }
        done = true
        prompts.info(
            "Enrolled",
            "This phone is now a device of your vault." +
                if (mode == UserAuthMode.BIOMETRIC) {
                    " Fingerprint unlock starts after your next master-password unlock."
                } else {
                    " Without a fingerprint enrolled, unlocking always needs the master password."
                },
        )
    } finally {
        if (!done) {
            step.value = EnrolStep.Details
            runCatching { setup.cancel() }
            session.abandonSetup(alias)
            approvalAlias?.let(::deleteKey)
        }
        setup.destroy()
    }
}

/** The enrolment's keys and evidence (D92 Q-A): both made with the row-71 challenge. */
internal object EnrolKeys {
    class Approval(val alias: String, val key: KeystoreApprovalKey, val chain: List<ByteArray>)

    /** A new approval key made with [challenge]; its per-use prompt runs when the library signs. */
    fun newApprovalKey(challenge: ByteArray, gates: Gates): Approval {
        val alias = ApprovalKeyPolicy.aliasFor(SecureRandom().nextLong() and Long.MAX_VALUE)
        val chain = KeystoreApprovalKey.create(alias, challenge)
        return Approval(alias, KeystoreApprovalKey(alias, gates.approvalPrompt("Approval key", "Confirm to register this phone's approval key")), chain)
    }

    /**
     * The `android-key` evidence: the device key's chain and, when one is registered, the approval
     * key's. `null` when the phone gives no chain (then a keyless account refuses the enrolment).
     */
    fun evidence(deviceAlias: String, approvalChain: List<ByteArray>?): String? {
        val device = KeystoreDeviceKey.chainOf(deviceAlias)
        if (device.isEmpty()) return null
        return androidKeyEvidenceJson(device, approvalChain?.takeIf { it.isNotEmpty() })
    }

    /** Polls the approval every 2 s (api row 65): true once approved; false when it ended or [cancel]. */
    suspend fun waitForApproval(cancel: CompletableDeferred<Unit>, state: suspend () -> String): Boolean {
        while (!cancel.isCompleted) {
            when (ApprovalWait.of(state())) {
                ApprovalWait.Next.DONE -> return true
                ApprovalWait.Next.STOP -> return false
                ApprovalWait.Next.WAIT -> Unit
            }
            kotlinx.coroutines.withTimeoutOrNull(2_000) { cancel.await() }
        }
        return false
    }
}

/** What an enrolment approval's state means for the waiting phone (pure, unit-tested). */
object ApprovalWait {
    enum class Next { WAIT, DONE, STOP }

    fun of(state: String): Next = when (state) {
        "approved" -> Next.DONE
        "waiting" -> Next.WAIT
        else -> Next.STOP // denied, expired, used
    }
}

/** M-Android "Locked · fingerprint": the key mark, then the system's biometric sheet over it. */
@Composable
fun UnlockScreen(session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts, notice: String?) {
    var mp by remember { mutableStateOf("") }
    val busy by runner.busy.collectAsState()
    val quick = remember(notice) { session.quickUnlockCheck() != null }
    val name = session.record?.deviceName.orEmpty()

    LaunchedEffect(quick) {
        if (quick) runner.run("Unlocking…") { gates.quickUnlock() }
    }

    StepScreen(runner, top = 72.dp) {
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
            KeyMark(72.dp)
            Headline("Locked", 26)
            if (name.isNotEmpty()) Text(name, fontSize = 15.sp, color = Tokens.textMuted)
            if (notice != null) Text(notice, fontSize = 15.sp, color = Tokens.textMuted)
        }
        BottomActions {
            if (quick) PrimaryButton("Unlock with fingerprint", { runner.run("Unlocking…") { gates.quickUnlock() } }, Modifier.fillMaxWidth(), enabled = busy == null)
            HardenedTextInput(noSuggestions = true) {
                OutlinedTextField(
                    mp, { mp = it }, label = { Text("Master password") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = secretKeyboard,
                    colors = pvFieldColors(), modifier = Modifier.fillMaxWidth(),
                )
            }
            val unlockMp = {
                val typed = mp
                mp = ""
                runner.run("Unlocking (about a second)…", retryable = false) {
                    val (ok, cipher) = gates.beforeMasterPasswordEntry()
                    if (ok) session.unlockWithPassword(typed, cipher)
                }
            }
            if (quick) {
                SecondaryButton("Unlock with master password", unlockMp, Modifier.fillMaxWidth(), enabled = busy == null && mp.isNotEmpty())
            } else {
                PrimaryButton("Unlock with master password", unlockMp, Modifier.fillMaxWidth(), enabled = busy == null && mp.isNotEmpty())
            }
            TextAction(
                "Forget this phone…",
                {
                    runner.run("Forgetting…") {
                        if (prompts.confirm(
                                "Forget this phone?",
                                "Deletes this phone's vault key and local data. The device stays in your account's device list " +
                                    "until you remove it from another device. Use this after the key was invalidated. " +
                                    ForgetText.ROLLBACK_MEMORY,
                                ok = "Forget",
                            )
                        ) session.forgetDevice()
                    }
                },
                Modifier.fillMaxWidth(), danger = true,
            )
        }
    }
}

/** api.md §5.2a: the server was restored from a backup; the user acknowledges it with a step-up. */
@Composable
fun RestoreScreen(session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts) {
    StepScreen(runner, top = 48.dp) {
        GlyphView(Glyph.Attention, 28.dp)
        Headline("Server restored", 26)
        Lead(
            "The server's data is older than what this phone last verified: it was restored from a backup. " +
                "Changes made after that backup are lost from the server. Acknowledge it only if you (the owner) restored it.",
        )
        BottomActions {
            PrimaryButton("Review and acknowledge…", {
                runner.run("Checking…") {
                    val info = session.call { it.prepareRestore() }
                    val typed = prompts.input(
                        "Acknowledge the restore",
                        "The restore drops ${info.lostChanges} account changes and ${info.lostVaultChanges} vault changes " +
                            "this phone saw. Restored head: seq ${info.restoredSeq}, ${formatTime(info.restoredAtMs.toLong())}.\n\nType RESTORE to continue.",
                        "Confirmation",
                    ) ?: return@run
                    if (!gates.stepUp(org.example.pvault.ffi.StepUpPurpose.RESTORE, null, "Acknowledging the restore")) return@run
                    session.call { it.acknowledgeRestore(typed) }
                    try {
                        session.call { it.sync() }
                    } catch (e: PvaultException) {
                        prompts.info("Sync", org.example.pvault.session.ErrorText.of(e))
                    }
                    session.lock("Restore acknowledged. Unlock again.")
                }
            }, Modifier.fillMaxWidth())
            SecondaryButton("Lock", { session.lock() }, Modifier.fillMaxWidth())
        }
    }
}

// --- autofill service (M-Android "Set autofill service") ----------------------------------------------

/** True while Password Vault is the system's autofill service (the only thing Android tells an app). */
fun isOurAutofill(ctx: android.content.Context): Boolean =
    ctx.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true

/** Calls [onResume] whenever the screen's activity comes back (status lines that the system changes). */
@Composable
fun OnResume(onResume: () -> Unit) {
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val o = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_RESUME) onResume() }
        owner.lifecycle.addObserver(o)
        onDispose { owner.lifecycle.removeObserver(o) }
    }
}

/**
 * Shown once after enrolment when another service (or none) fills, and from Settings → Autofill
 * service. "Open settings" is the system's own picker (`ACTION_REQUEST_SET_AUTOFILL_SERVICE`).
 * Android reports only whether *we* are the service, so the status never names another one.
 */
@Composable
fun AutofillSetupScreen(onDone: () -> Unit) {
    val ctx = LocalContext.current
    var ours by remember { mutableStateOf(isOurAutofill(ctx)) }
    OnResume { ours = isOurAutofill(ctx) }
    BackHandler(onBack = onDone)
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(start = 24.dp, end = 24.dp, top = 24.dp, bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        KeyMark(56.dp)
        Headline("Make Password Vault your autofill")
        Lead("Android lets one service fill passwords and passkeys. Set it once in system settings.")
        NumberedSteps(
            listOf(
                "Settings › Passwords, passkeys & accounts",
                "Under Preferred service, tap Change",
                "Pick Password Vault, then Change to confirm",
            ),
        )
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            // Filled safe dot = ours; an outline = another service or none (M-Android status line).
            androidx.compose.foundation.Canvas(Modifier.size(10.dp)) {
                if (ours) drawCircle(Tokens.safe)
                else drawCircle(Tokens.textMuted, radius = size.minDimension / 2 - 1.dp.toPx(), style = androidx.compose.ui.graphics.drawscope.Stroke(2.dp.toPx()))
            }
            Text(
                if (ours) "Current: Password Vault" else "Current: another service or none · updates when you come back",
                fontSize = 14.sp, color = if (ours) Tokens.safe else Tokens.textMuted,
            )
        }
        Spacer(Modifier.weight(1f).height(16.dp))
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!ours) {
                PrimaryButton("Open settings", {
                    ctx.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, ("package:" + ctx.packageName).toUri()))
                }, Modifier.fillMaxWidth())
                TextAction("Later", onDone, Modifier.fillMaxWidth())
            } else {
                PrimaryButton("Done", onDone, Modifier.fillMaxWidth())
            }
        }
    }
}

// --- Tailscale not connected (api.md §2 check (3), M-Android "Tailscale not connected") ------------

const val TAILSCALE_PACKAGE = "com.tailscale.ipn"

/**
 * Over the current screen while [UiRunner.offline] holds a failed action. [sessionState]: when the
 * vault locks, unlocks or is forgotten, a kept action no longer belongs to that state and is dropped.
 */
@Composable
fun TailscaleHost(runner: UiRunner, sessionState: Any) {
    LaunchedEffect(sessionState::class) { runner.dismissOffline() }
    val failed by runner.offline.collectAsState()
    val f = failed ?: return
    TailscaleScreen(runner, f)
}

@Composable
fun TailscaleScreen(runner: UiRunner, failed: UiRunner.Retry?) {
    val ctx = LocalContext.current
    // api.md §21.3: `tailscale` names Tailscale; `vpn:<iface>` (e.g. WireGuard) says "the VPN".
    val tailscale = RouteText.check == "tailscale"
    val vpn = if (tailscale) "Tailscale" else "your VPN"
    val launch = remember { if (tailscale) ctx.packageManager.getLaunchIntentForPackage(TAILSCALE_PACKAGE) else null }
    val busy by runner.busy.collectAsState()
    BackHandler { runner.dismissOffline() }
    Box(Modifier.fillMaxSize().background(Tokens.bg)) {
        StepScreen(runner, top = 48.dp) {
            GlyphView(Glyph.Danger, 40.dp)
            Headline(if (tailscale) "Tailscale isn't connected" else "The VPN isn't connected")
            Lead(
                "Password Vault only talks to ${BuildConfig.PVAULT_SERVER_HOST} through $vpn, so it sent nothing. " +
                    "The vault opens and syncs again once $vpn is on." +
                    if (failed?.block == null) " Then do it again; what you typed wasn't kept." else "",
            )
            NumberedSteps(
                listOf(
                    "Open $vpn and connect",
                    "Check another VPN isn't active: Android runs one at a time",
                    "Check Password Vault isn't excluded from $vpn in its settings",
                    "Come back and tap Try again now",
                ),
            )
            BottomActions {
                // An action that held the master password isn't kept for a rerun (review): type it again.
                val canRetry = failed?.block != null
                if (launch != null) {
                    PrimaryButton("Open Tailscale", { ctx.startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }, Modifier.fillMaxWidth())
                    if (canRetry) SecondaryButton("Try again now", runner::retryOffline, Modifier.fillMaxWidth(), enabled = busy == null)
                } else if (canRetry) {
                    PrimaryButton("Try again now", runner::retryOffline, Modifier.fillMaxWidth(), enabled = busy == null)
                }
                TextAction(if (canRetry) "Cancel" else "OK", runner::dismissOffline, Modifier.fillMaxWidth(), plain = true)
            }
        }
    }
}
