package org.example.pvault.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.example.pvault.ffi.ActionBoard
import org.example.pvault.ffi.ActionInfo
import org.example.pvault.ffi.ApprovalInfo
import org.example.pvault.ffi.StepUpPurpose
import org.example.pvault.ffi.approvalCodeNormalise
import org.example.pvault.ffi.deviceIdBytes
import org.example.pvault.session.ActionText
import org.example.pvault.session.Keyless
import org.example.pvault.session.PendingKeyCheck
import org.example.pvault.session.VaultSession

// --- keyless mode: approvals, delayed actions, the approval key (crypto §26, api.md §19, IP-6) -------

/**
 * Approvals and changes (M-Android keyless): the waiting approvals (approve with the code typed from
 * the new device, or deny), the delayed actions with **Cancel** where the library says this phone
 * may (D89 item 1: also a senior target), the "frozen" banner (D89 item 2), the ended actions worth
 * a notice ("Expired, frozen", "Cancelled, key added"; D89 item 3), and this phone's approval key.
 * Only in builds that allow keyless mode.
 */
@Composable
fun ApprovalsScreen(session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts, nav: Nav) {
    val keyless = remember { Keyless(session) }
    var board by remember { mutableStateOf<ActionBoard?>(null) }
    var approvals by remember { mutableStateOf<List<ApprovalInfo>>(emptyList()) }
    var accountKeyless by remember { mutableStateOf<Boolean?>(null) }
    var reload by remember { mutableIntStateOf(0) }
    LaunchedEffect(reload) {
        runCatching { session.call { it.effectivePolicy() } }.onSuccess { accountKeyless = it.keyless }
        runCatching { keyless.board() }.onSuccess { board = it }
        runCatching { keyless.approvals() }.onSuccess { approvals = it }
    }
    val frozen = board?.frozen == true
    Screen("Approvals and changes", runner, onBack = nav::back) {
        if (frozen) {
            Banner(Glyph.Danger, KeylessBannerText.FROZEN_LONG)
        }
        SectionLabel("Waiting for approval")
        if (approvals.isEmpty()) {
            Muted("Nothing is waiting. When a new device signs in, its request shows here with a code to type.")
        }
        approvals.forEach { a -> ApprovalCard(a, frozen, keyless, gates, runner, prompts) { reload++ } }

        val open = board?.open.orEmpty()
        SectionLabel("Changes waiting")
        if (open.isEmpty()) Muted("No delayed change is running.")
        open.forEach { a -> ActionCard(a, keyless, gates, runner, prompts) { reload++ } }

        val notices = board?.notices.orEmpty()
        if (notices.isNotEmpty()) {
            SectionLabel("Ended")
            notices.forEach { a -> ActionCard(a, keyless, gates, runner, prompts) { reload++ } }
        }

        SectionLabel("This phone")
        ApprovalKeySection(session, keyless, accountKeyless, frozen, gates, runner, prompts) { reload++ }
    }
}

@Composable
private fun ApprovalCard(
    a: ApprovalInfo,
    frozen: Boolean,
    keyless: Keyless,
    gates: Gates,
    runner: UiRunner,
    prompts: Prompts,
    changed: () -> Unit,
) {
    val name = ActionText.clean(a.deviceName)
    SunkenBox(padding = 16.dp) {
        Text(ApprovalText.heading(a.kind), fontSize = 17.sp)
        Text(ApprovalText.requested(formatTime(a.createdAtMs), formatTime(a.expiresAtMs)), fontSize = 13.sp, color = Tokens.textMuted)
        // D94: where the request comes from is what the server itself saw, so it stands out.
        Text(ApprovalText.FROM_LABEL, fontSize = 13.sp, color = Tokens.textMuted, modifier = Modifier.padding(top = 8.dp))
        Text(ActionText.clean(a.peer), fontSize = 20.sp, fontWeight = FontWeight.Bold)
        // D94: the name and platform are whatever the new device says about itself.
        Text(ApprovalText.REPORTED_LABEL, fontSize = 13.sp, color = Tokens.textMuted, modifier = Modifier.padding(top = 8.dp))
        Text("$name · ${ActionText.clean(a.devicePlatform)}", fontSize = 15.sp)
        Text("Its key fingerprint", fontSize = 13.sp, color = Tokens.textMuted, modifier = Modifier.padding(top = 8.dp))
        FingerprintText(ActionText.clean(a.fingerprint), size = 18)
        Muted(a.warning)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 8.dp)) {
            PrimaryButton("Approve", {
                runner.run("Approving…") {
                    val typed = prompts.input(
                        "Approve this ${if (a.kind == "web_login") "web sign-in" else "device"}?",
                        ApprovalText.codePrompt(ActionText.clean(a.peer), name) + "\n\n${a.warning}",
                        "Code",
                    ) ?: return@run
                    val code = approvalCodeNormalise(typed) // malformed → its own message, nothing sent
                    val done = keyless.approve(a.approvalId, code, gates.approvalPrompt("Approve $name", "Confirm to approve")) {
                        gates.freshMasterPassword("Approving $name")
                    }
                    if (!done) return@run
                    prompts.info("Approved", "$name can finish signing in now.")
                    changed()
                }
            }, enabled = !frozen)
            // A frozen phone can't deny either (crypto §26.3.2, `device_under_revocation`).
            SecondaryButton("Deny", {
                runner.run("Denying…") {
                    keyless.deny(a.approvalId)
                    changed()
                }
            }, enabled = !frozen, danger = true)
        }
    }
}

@Composable
private fun ActionCard(a: ActionInfo, keyless: Keyless, gates: Gates, runner: UiRunner, prompts: Prompts, changed: () -> Unit) {
    SunkenBox(padding = 16.dp) {
        Text(ActionText.summary(a).replaceFirstChar { it.uppercase() }, fontSize = 16.sp)
        val by = if (a.startedHere) "this phone" else ActionText.clean(a.startedByName)
        Text(
            "${ActionText.state(a)} · started by $by · " +
                if (a.open) "takes effect ${formatTime(a.notBeforeMs)}" else "ended ${formatTime(a.endedAtMs)}",
            fontSize = 13.sp, color = Tokens.textMuted,
        )
        ActionText.note(a)?.let { Muted(it) }
        if (a.canCancel) {
            SecondaryButton("Cancel this change", {
                runner.run("Cancelling…") {
                    if (!prompts.confirm("Cancel this change?", ActionText.summary(a).replaceFirstChar { it.uppercase() } + ".", ok = "Cancel it", cancel = "Keep")) return@run
                    val prompt = gates.approvalPrompt("Cancel a change", "Confirm to cancel")
                    if (!keyless.cancel(a.actionId, prompt) { gates.freshMasterPassword("Cancelling this change") }) return@run
                    changed()
                }
            }, danger = true, compact = true, modifier = Modifier.padding(top = 8.dp))
        }
    }
}

@Composable
private fun ApprovalKeySection(
    session: VaultSession,
    keyless: Keyless,
    accountKeyless: Boolean?,
    frozen: Boolean,
    gates: Gates,
    runner: UiRunner,
    prompts: Prompts,
    changed: () -> Unit,
) {
    val status = when {
        keyless.approvalKeyPending -> "Approval key: waiting for its delayed change"
        keyless.hasApprovalKey -> "Approval key: set up (fingerprint or screen lock for each approval)"
        keyless.approvalKeyInvalidated -> ApprovalText.KEY_INVALIDATED
        else -> "No approval key: approving and cancelling need the master password, typed each time"
    }
    // D92 Q-A: a phone whose device key was made without a request's challenge (enrolled before)
    // is attested by replacing that key (row 69); until then it is sign-in only on a keyless account.
    var attested by remember { mutableStateOf<Boolean?>(null) }
    LaunchedEffect(Unit) { attested = keyless.attested() }
    if (keyless.deviceKeyPending) {
        Group {
            GroupRow(
                Modifier.clickable {
                    runner.run("Checking…") {
                        settleEarlierReplacement(keyless, prompts)
                        attested = keyless.attested()
                        changed()
                    }
                },
                last = true,
            ) {
                Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
                    Text(PendingKeyText.TITLE, fontSize = 16.sp, color = BoardTokens.link)
                    Text(PendingKeyText.ROW, fontSize = 13.sp, color = Tokens.textMuted)
                }
            }
        }
    }
    if (attested == false) {
        Group {
            GroupRow(
                Modifier.clickable(enabled = !frozen) {
                    runner.run("Attesting this phone…") {
                        if (attestPhone(keyless, gates, prompts)) {
                            attested = true
                            changed()
                        }
                    }
                },
                last = true,
            ) {
                Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
                    Text("Attest this phone", fontSize = 16.sp, color = BoardTokens.link)
                    Text(
                        "Not attested: on a keyless account this phone can sign in but not approve. Attesting replaces its vault key.",
                        fontSize = 13.sp, color = Tokens.textMuted,
                    )
                }
            }
        }
    }
    Group {
        GroupRow(
            Modifier.clickable(enabled = accountKeyless != null && !frozen) {
                runner.run("Setting up approvals…") {
                    if (setUpApprovalKey(session, keyless, accountKeyless == true, gates, prompts)) changed()
                }
            },
            last = true,
        ) {
            Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
                Text(
                    if (keyless.hasApprovalKey || keyless.approvalKeyInvalidated) "Replace the approval key" else "Set up approvals on this phone",
                    fontSize = 16.sp, color = BoardTokens.link,
                )
                Text(status, fontSize = 13.sp, color = Tokens.textMuted)
            }
        }
    }
}

/**
 * Attests this phone by replacing its device key (api row 69 with `device_key`, D92 Q-A). Needs the
 * master password of this unlock and the device key's window (the old key signs the handover, the
 * new one its key change). Other sessions of this phone end and its approval key is dropped.
 */
private suspend fun attestPhone(keyless: Keyless, gates: Gates, prompts: Prompts): Boolean {
    if (keyless.deviceKeyPending) {
        if (!settleEarlierReplacement(keyless, prompts)) return false
        // The earlier replacement may have landed after all: then the phone is attested.
        if (keyless.attested()) {
            prompts.info("Attested", PendingKeyText.LANDED)
            return true
        }
    }
    if (!prompts.confirm(
            "Attest this phone",
            "This phone gets a new vault key made with a challenge from your server, so the server can check it " +
                "is held by this phone's secure hardware. Its approval key is removed: set up approvals again afterwards.",
        )
    ) return false
    if (!gates.ensureMasterPassword("Attesting this phone")) return false
    if (!gates.deviceKey()) return false
    keyless.attestByNewKey()
    prompts.info("Attested", "This phone is attested now. Set up approvals on it again to approve and cancel.")
    return true
}

/**
 * An earlier device key replacement waiting to be settled (review M2, round 4): asks the server,
 * and offers to check again while the request may still land or the server can't be reached. When
 * the server holds neither key, the user may drop the new key (the library keeps signing with the
 * old one). `true` once nothing is pending.
 */
private suspend fun settleEarlierReplacement(keyless: Keyless, prompts: Prompts): Boolean {
    while (keyless.deviceKeyPending) {
        when (val check = keyless.checkEarlierReplacement()) {
            PendingKeyCheck.NONE, PendingKeyCheck.APPLIED, PendingKeyCheck.NOT_APPLIED -> Unit
            PendingKeyCheck.NEITHER -> when (
                prompts.choose(PendingKeyText.TITLE, PendingKeyText.text(check), listOf("Check again", "Drop the new key", "Cancel"))
            ) {
                0 -> Unit
                1 -> keyless.dropUnconfirmedKey()
                else -> return false
            }
            else -> if (!prompts.confirm(PendingKeyText.TITLE, PendingKeyText.text(check), ok = "Check again")) return false
        }
    }
    return true
}

/** The approval card's words (crypto §26.4, D94), pure so they are unit-tested. */
object ApprovalText {
    const val FROM_LABEL = "Asking from (network address seen by your server)"
    const val REPORTED_LABEL = "Name and platform, as reported by the new device"
    const val KEY_INVALIDATED = "Approval key no longer usable (the screen lock or fingerprints changed): approving and cancelling need the " +
        "master password, typed each time. Replace the key to use your fingerprint again."

    fun heading(kind: String): String = if (kind == "web_login") "Web sign-in waiting for approval" else "New device waiting for approval"

    fun requested(at: String, expires: String): String = "Requested $at · expires $expires"

    fun codePrompt(peer: String, reportedName: String): String =
        "Type the 8-character code shown on the new device. Compare the fingerprint above with the one it shows. " +
            "The request comes from $peer; the device calls itself \"$reportedName\"."
}

/** The sentences about an unsettled device key replacement. */
object PendingKeyText {
    const val TITLE = "Earlier key replacement"
    const val ROW = "An earlier replacement of this phone's vault key isn't settled yet. Tap to check it with your server."
    const val LANDED = "The earlier key replacement went through: this phone is attested. Set up approvals on it again to approve and cancel."

    fun text(c: PendingKeyCheck): String = when (c) {
        PendingKeyCheck.UNDECIDED ->
            "Your server still has this phone's old key, but the replacement may still go through for a few minutes. " +
                "Both keys are kept until then. Check again in a few minutes."
        PendingKeyCheck.NEITHER ->
            "Your server lists neither this phone's old key nor the new one. Both are kept. You may drop the new key, " +
                "or remove this phone and enrol it again."
        else -> "Your server couldn't be asked. Both keys are kept; check again when you're online."
    }
}

/**
 * Registers a new approval key (api row 66): keyed accounts after an `approval_key` step-up for this
 * phone (applied at once), keyless accounts as the delayed `approval_key` action. The key is made
 * inside the call with the request's challenge as its attestation challenge.
 */
private suspend fun setUpApprovalKey(session: VaultSession, keyless: Keyless, accountKeyless: Boolean, gates: Gates, prompts: Prompts): Boolean {
    if (!prompts.confirm(
            "Approvals on this phone",
            "This phone gets a key that signs each approval or cancel after your fingerprint or screen lock." +
                if (accountKeyless) " On this account the change is delayed: it takes effect when the waiting time is over, unless it is cancelled." else "",
        )
    ) return false
    if (!gates.ensureMasterPassword("Setting up approvals")) return false
    if (!accountKeyless) {
        val me = session.call { it.devices() }.firstOrNull { it.current } ?: return false
        if (!gates.stepUp(StepUpPurpose.APPROVAL_KEY, deviceIdBytes(me.deviceId), "Setting up approvals on this phone")) return false
    }
    if (!gates.deviceKey()) return false
    val started = keyless.registerApprovalKey(gates.approvalPrompt("Approval key", "Confirm to register this phone's approval key"), accountKeyless)
    prompts.info(
        if (started == null) "Approvals set up" else "Change started",
        if (started == null) "This phone can approve new devices and cancel changes now." else "The new approval key counts once the delayed change takes effect (${formatTime(started.notBeforeMs)}).",
    )
    return true
}

/**
 * A banner on the vault list when something needs this phone (D89): approvals waiting, a change
 * running, or this phone frozen. Taps go to [ApprovalsScreen]. Reads at most once per composition
 * of the list; nothing in a Strict build.
 */
@Composable
fun KeylessBanner(session: VaultSession, nav: Nav) {
    val keyless = remember { Keyless(session) }
    if (!keyless.allowed) return
    var line by remember { mutableStateOf<KeylessBannerText.Line?>(null) }
    LaunchedEffect(Unit) {
        val board = runCatching { keyless.board() }.getOrNull()
        val waiting = runCatching { keyless.approvals() }.getOrNull().orEmpty()
        line = KeylessBannerText.of(board, waiting.size)
    }
    line?.let { l ->
        Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp).clickable { nav.go(Dest.Approvals) }) {
            Banner(if (l.danger) Glyph.Danger else Glyph.Attention, l.text)
        }
    }
}

/** The banner's sentence, from the library's board (pure, unit-tested). */
object KeylessBannerText {
    data class Line(val text: String, val danger: Boolean)

    /** This phone is frozen: it can't cancel the removal itself (review L6), so the banner says where. */
    const val FROZEN_SHORT = "An older device is removing this phone. Tap to see what that means; only another device can cancel it."
    const val FROZEN_LONG = "An older device is removing this phone. Until that is cancelled, this phone can't approve, deny, cancel, " +
        "start or finish anything. If you didn't start the removal, cancel it on the device that started it or on a device enrolled before that one."

    fun of(board: ActionBoard?, waitingApprovals: Int): Line? = when {
        board?.frozen == true -> Line(FROZEN_SHORT, danger = true)
        waitingApprovals > 0 ->
            Line("$waitingApprovals device${if (waitingApprovals == 1) "" else "s"} waiting for approval. Tap to review.", danger = false)
        board != null && board.open.isNotEmpty() ->
            Line("${board.open.size} change${if (board.open.size == 1) "" else "s"} waiting to take effect. Tap to review or cancel.", danger = false)
        board != null && board.notices.isNotEmpty() -> Line("A change ended. Tap to see why.", danger = false)
        else -> null
    }
}
