package org.example.pvault.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.foundation.background
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.example.pvault.BuildConfig
import org.example.pvault.ffi.DeviceInfo
import org.example.pvault.ffi.HeadFingerprints
import org.example.pvault.ffi.SecurityKeyInfo
import org.example.pvault.ffi.StepUpPurpose
import org.example.pvault.ffi.ThemeId
import org.example.pvault.ffi.deviceIdBytes
import org.example.pvault.ffi.libraryVersion
import org.example.pvault.ffi.masterPasswordStrength
import org.example.pvault.platform.UserAuthMode
import org.example.pvault.session.ErrorText
import org.example.pvault.session.ForgetText
import org.example.pvault.session.Keyless
import org.example.pvault.session.LockPolicy
import org.example.pvault.session.RouteText
import org.example.pvault.session.VaultSession
import kotlinx.coroutines.CancellationException

// --- devices and keys (api.md §4.10, §4.11; M-Android "Settings · devices and keys") ---------------

/** Keep at least this many security keys (account rule: removing one needs another). */
private const val MIN_KEYS = 2

@Composable
fun DevicesAndKeysScreen(session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts, nav: Nav) {
    var devices by remember { mutableStateOf<List<DeviceInfo>>(emptyList()) }
    var keys by remember { mutableStateOf<List<SecurityKeyInfo>>(emptyList()) }
    var reload by remember { mutableIntStateOf(0) }
    LaunchedEffect(reload) {
        runCatching { session.call { it.devices() } }.onSuccess { devices = it }
        runCatching { session.call { it.securityKeys() } }.onSuccess { keys = it }
    }
    Screen("Devices and keys", runner, onBack = nav::back) {
        SectionLabel("Devices")
        if (devices.isNotEmpty()) {
            Group {
                devices.forEachIndexed { i, d ->
                    DeviceRow(d, last = i == devices.lastIndex, session, gates, runner, prompts) { reload++ }
                }
            }
        }
        SectionLabel("Security keys · ${keys.size} of $MIN_KEYS minimum")
        Group {
            keys.forEach { k -> KeyRow(k, session, gates, runner, prompts) { reload++ } }
            GroupRow(Modifier.clickable { runner.run("Adding a key…") { if (addKey(session, gates, prompts)) reload++ } }, last = true) {
                Text("+ Add a security key", fontSize = 15.sp, color = BoardTokens.link)
            }
        }
        Muted("Revoking devices, and adding or removing keys, open the server page in your browser, where your key is used.")
        Muted(KeyTrustText.NOTE)
    }
}

@Composable
private fun DeviceRow(d: DeviceInfo, last: Boolean, session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts, changed: () -> Unit) {
    var menu by remember { mutableStateOf(false) }
    GroupRow(last = last, minHeight = 64.dp, endPadding = 8.dp) {
        Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
            Text(d.name, fontSize = 16.sp)
            val removed = d.revokedAtMs?.let { "removed ${formatTime(it)}" + (d.revokeReason?.let { r -> " ($r)" } ?: "") }
            Text(
                removed ?: "${d.platform} · ${relativeTime(d.lastSeenAtMs)}",
                fontSize = 13.sp, color = if (removed != null) Tokens.danger else Tokens.textMuted,
            )
        }
        if (d.revokedAtMs == null) {
            if (d.current) {
                Text("This phone", fontSize = 13.sp, color = Tokens.textMuted)
            } else {
                SecondaryButton("Revoke", {
                    runner.run("Removing…") {
                        if (!prompts.confirm("Remove ${d.name}?", "The device can't open the vault any more. If it may be lost, also change the master password.", ok = "Remove")) return@run
                        if (!gates.stepUp(StepUpPurpose.REVOKE, deviceIdBytes(d.deviceId), "Removing a device")) return@run
                        session.call { it.revokeDevice(d.deviceId) }
                        changed()
                    }
                }, danger = true, compact = true)
            }
            Box {
                IconAction(PvIcon.More, "More for ${d.name}", { menu = true }, tint = Tokens.textMuted)
                DropdownMenu(menu, { menu = false }, containerColor = Tokens.raised) {
                    DropdownMenuItem(text = { Text("Rename") }, onClick = {
                        menu = false
                        runner.run("Renaming…") {
                            val name = prompts.input("Rename device", "", "Name", initial = d.name) ?: return@run
                            session.call { it.renameDevice(d.deviceId, name.trim()) }
                            changed()
                        }
                    })
                    if (d.current) {
                        DropdownMenuItem(text = { Text("Sign out this phone", color = Tokens.danger) }, onClick = {
                            menu = false
                            runner.run("Signing out…") {
                                if (!prompts.confirm(
                                        "Sign out this phone?",
                                        "Removes this phone from the account and deletes its key and local data. To use the vault here again, enrol it again (master password + YubiKey). " +
                                            ForgetText.ROLLBACK_MEMORY,
                                        ok = "Sign out",
                                    )
                                ) return@run
                                if (gates.deviceKey()) session.signOut()
                            }
                        })
                    }
                }
            }
        }
    }
}

@Composable
private fun KeyRow(k: SecurityKeyInfo, session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts, changed: () -> Unit) {
    var menu by remember { mutableStateOf(false) }
    GroupRow(endPadding = 8.dp, minHeight = 64.dp) {
        Column(Modifier.weight(1f).padding(vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(k.nickname.ifEmpty { k.model }, fontSize = 16.sp)
            Text(zeroMarked(k.credentialFingerprint.uppercase()), fontFamily = Mono, fontSize = 13.sp, color = Tokens.textMuted)
            Text("${k.model} · last used ${formatTime(k.lastUsedAtMs)}", fontSize = 12.sp, color = Tokens.textSubtle)
            Text(KeyTrustText.ROW, fontSize = 12.sp, color = Tokens.textSubtle)
        }
        Box {
            IconAction(PvIcon.More, "More for ${k.nickname.ifEmpty { k.model }}", { menu = true }, tint = Tokens.textMuted)
            DropdownMenu(menu, { menu = false }, containerColor = Tokens.raised) {
                DropdownMenuItem(text = { Text("Rename") }, onClick = {
                    menu = false
                    runner.run("Renaming…") {
                        val n = prompts.input("Rename key", "", "Nickname", initial = k.nickname) ?: return@run
                        session.call { it.renameSecurityKey(k.credentialId, n.trim()) }
                        changed()
                    }
                })
                DropdownMenuItem(text = { Text("Remove", color = Tokens.danger) }, onClick = {
                    menu = false
                    runner.run("Removing…") {
                        if (!prompts.confirm("Remove this key?", "${k.nickname} (${k.credentialFingerprint}). Another of your keys must confirm.", ok = "Remove")) return@run
                        if (!gates.ensureMasterPassword("Removing a security key")) return@run
                        if (!gates.stepUp(StepUpPurpose.KEY_REMOVE, k.credentialId, "Removing a security key (use a different key)")) return@run
                        session.call { it.removeSecurityKey(k.credentialId) }
                        changed()
                    }
                })
            }
        }
    }
}

/** Step-up, registration through the handoff, the "who answered" confirmation, then finish. */
private suspend fun addKey(session: VaultSession, gates: Gates, prompts: Prompts): Boolean {
    if (!gates.ensureMasterPassword("Adding a security key")) return false
    if (!gates.stepUp(StepUpPurpose.KEY_ADD, null, "Adding a security key")) return false
    val c = session.call { it.beginKeyAdd() }
    if (!prompts.confirm("Register the new key", "The page opens again: this time touch the NEW key. Then come back.", ok = "Open the page")) return false
    val v = gates.handoff(c, { cer -> session.call { it.ceremonyStatus(cer) } }, registration = true)
    val fp = gates.confirmRegistered(v) ?: run {
        if (v != null) prompts.info("Not added", "Nothing was added. If a key you don't know answered, check the key list on another device.")
        return false
    }
    val nickname = prompts.input("Name the key", "", "Nickname") ?: return false
    if (!gates.deviceKey()) return false
    session.call { it.finishKeyAddHandoff(c, fp, nickname.trim()) }
    prompts.info("Key added", KeyTrustText.ADDED)
    return true
}

/**
 * D93: this phone never sees a registration from the key itself (the browser page relays it through
 * the server), so it confirms no key's public key and writes no trusted-set or signed key-list
 * entry. Every key shows as not confirmed here; a device that talks to the key directly (the Linux
 * app) confirms it.
 */
object KeyTrustText {
    const val ROW = "Not confirmed on this phone"
    const val NOTE = "This phone doesn't confirm a key's public key itself: the browser page passes the key's answer through the server. " +
        "A computer with the Linux desktop app confirms a key with one touch."
    const val ADDED = "The key was added. It is not confirmed on this phone; touch it once on a computer with the Linux desktop app to confirm it there."
}

/**
 * Whether "Cancel recovery" is offered (crypto §26.3.2): only on an account known to be keyed. On a
 * keyless account a kit recovery can't be cancelled; while the mode is unknown (still loading, or
 * the lookup failed) the button stays hidden, and the server would refuse a keyless cancel anyway.
 */
object RecoveryCancel {
    fun offered(accountKeyless: Boolean?): Boolean = accountKeyless == false

    const val KEYLESS_NOTE = "On an account without security keys a recovery with the recovery kit can't be cancelled: " +
        "whoever holds the kit can take over the account once the waiting time is over."
}

// --- account --------------------------------------------------------------------------------------

@Composable
fun AccountScreen(session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts, nav: Nav, state: VaultSession.State.Unlocked) {
    val s = state.status
    // The account mode (review L6): only a keyless-allowing build asks; a Strict build's account is keyed.
    var accountKeyless by remember { mutableStateOf<Boolean?>(null) }
    LaunchedEffect(s.recovery != null) {
        accountKeyless = if (s.recovery == null) {
            null
        } else if (!Keyless(session).allowed) {
            false
        } else {
            runCatching { session.call { it.effectivePolicy() }.keyless }.getOrNull()
        }
    }
    Screen("Account", runner, onBack = nav::back) {
        SunkenBox(padding = 16.dp) {
            Text(s.username, fontSize = 20.sp)
            Text("This phone: ${s.deviceName}", fontSize = 13.sp, color = Tokens.textMuted)
            FingerprintText(s.keyFingerprint, 18)
            Text(
                "Session: ${s.sessionKind ?: "—"} · master password entered in this unlock: ${if (s.mpEntered) "yes" else "no"}" +
                    (s.mpMaxAgeS?.let { " · master password every ${it / 86400} days" } ?: ""),
                fontSize = 13.sp, color = Tokens.textMuted,
            )
        }
        if (!s.mpEntered) Muted("Account changes ask for the master password first (a fingerprint unlock doesn't hold it).")

        s.recovery?.let { r ->
            SectionLabel("Pending recovery")
            Banner(Glyph.Attention, "Started ${formatTime(r.startedAtMs)} from ${r.deviceName ?: r.nodeName ?: "an unknown device"} (${r.state}).")
            // crypto §26.3.2: a kit recovery on a keyless account has no Cancel ("the recovery kit wins").
            if (RecoveryCancel.offered(accountKeyless)) {
                SecondaryButton("Cancel recovery", {
                    runner.run("Cancelling the recovery…") {
                        if (!gates.stepUp(StepUpPurpose.RECOVER_CANCEL, r.recoveryId, "Cancelling the recovery")) return@run
                        session.call { it.cancelRecovery(r.recoveryId) }
                        session.refreshStatus()
                        prompts.info("Recovery cancelled", "Regenerate the recovery kit now: whoever started it has the old one.")
                    }
                }, danger = true)
            } else if (accountKeyless == true) {
                Muted(RecoveryCancel.KEYLESS_NOTE)
            }
        }

        SectionLabel("Master password")
        Group {
            LinkRow("Change master password") { runner.run("Changing the master password…") { changeMp(session, gates, prompts) } }
            LinkRow("Age limit…", last = true) {
                runner.run("Updating the limit…") {
                    val days = prompts.input("Master password age limit", "Days between master-password unlocks (D22; 1 hour to 30 days).", "Days", initial = "14")
                        ?.trim()?.toLongOrNull() ?: return@run
                    if (!gates.ensureMasterPassword("Changing the account policy")) return@run
                    if (!gates.stepUp(StepUpPurpose.POLICY, null, "Changing the account policy")) return@run
                    val stored = session.call { it.setMpMaxAge(days * 86400) }
                    session.refreshStatus()
                    prompts.info("Saved", "Limit: ${stored / 3600} hours.")
                }
            }
        }
        SectionLabel("Recovery kit")
        Group { LinkRow("Regenerate recovery kit", last = true) { runner.run("New recovery kit…") { regenKit(session, gates, prompts) } } }
        SectionLabel("Verification")
        Group { LinkRow("Head fingerprints", last = true) { nav.go(Dest.Fingerprints) } }
    }
}

/** A tappable group row with a chevron (and an optional value on the right). */
@Composable
fun LinkRow(label: String, value: String? = null, last: Boolean = false, onClick: () -> Unit) {
    GroupRow(Modifier.clickable(onClick = onClick), last = last) {
        Text(label, fontSize = 16.sp, modifier = Modifier.weight(1f))
        if (value != null) Text(value, fontSize = 15.sp, color = Tokens.textMuted)
        PvIconView(PvIcon.ChevronRight, null, size = 18.dp, tint = Tokens.textMuted)
    }
}

private suspend fun changeMp(session: VaultSession, gates: Gates, prompts: Prompts) {
    // The current master password first (`enterMasterPassword` after a fingerprint unlock).
    if (!gates.ensureMasterPassword("Changing the master password")) return
    val username = session.state.value.let { (it as? VaultSession.State.Unlocked)?.status?.username.orEmpty() }
    val new = prompts.input("New master password", "7 random words, or 20+ random characters (D56).", "New master password", secret = true) ?: return
    val report = masterPasswordStrength(new, listOf(username))
    if (!report.accepted) {
        prompts.info("Too weak", listOfNotNull(report.warning, report.suggestions.joinToString(" ").ifEmpty { null }).joinToString("\n").ifEmpty { "Not accepted." })
        return
    }
    val again = prompts.input("Type it again", "", "New master password", secret = true) ?: return
    if (again != new) {
        prompts.info("Not the same", "Nothing changed.")
        return
    }
    if (!gates.stepUp(StepUpPurpose.MP_CHANGE, null, "Changing the master password")) return
    // An MP entry (crypto §8.3): the new quick-unlock record is sealed in the change itself.
    val (ok, cipher) = gates.beforeMasterPasswordEntry("Keep fingerprint unlock")
    if (!ok) return
    val out = session.changeMasterPassword(new, cipher)
    prompts.info(
        "Master password changed",
        "Every other device must unlock with the new one." + if (out.syncPending) " The follow-up sync failed; it runs again later." else "",
    )
}

private suspend fun regenKit(session: VaultSession, gates: Gates, prompts: Prompts) {
    if (!prompts.confirm("New recovery kit", "A new kit replaces the old one (a pending recovery is superseded). Have paper ready: the kit is shown once, never copied.", ok = "Show the new kit")) return
    if (!gates.ensureMasterPassword("Regenerating the recovery kit")) return
    val kit = session.call { it.prepareKitRegen() }
    prompts.info("Write this down", kit)
    val typed = prompts.input("Type the kit back", "To check you wrote it correctly.", "Recovery kit") ?: return
    if (!gates.stepUp(StepUpPurpose.KIT_REGEN, null, "Regenerating the recovery kit")) return
    session.call { it.commitKitRegen(typed) }
    prompts.info("Saved", "The new recovery kit is active. Destroy the old one.")
}

@Composable
fun FingerprintsScreen(session: VaultSession, runner: UiRunner, nav: Nav) {
    var f by remember { mutableStateOf<HeadFingerprints?>(null) }
    LaunchedEffect(Unit) { f = runCatching { session.call { it.headFingerprints() } }.getOrNull() }
    Screen("Head fingerprints", runner, onBack = nav::back) {
        Lead("Compare these with another device after both synced. A difference at the same seq means the server showed the devices different histories (a fork).", size = 15)
        f?.let { h ->
            SectionLabel("Account · seq ${h.account.seq}")
            SunkenBox(padding = 16.dp) { FingerprintText(h.account.fingerprint, 18) }
            h.vaults.forEach { v ->
                SectionLabel("Vault ${v.vaultId.take(8)}… · seq ${v.head.seq}")
                SunkenBox(padding = 16.dp) { FingerprintText(v.head.fingerprint, 18) }
            }
        }
    }
}

// --- settings (M-Android "Settings") -------------------------------------------------------------

@Composable
fun SettingsScreen(session: VaultSession, runner: UiRunner, prompts: Prompts, nav: Nav) {
    val ctx = LocalContext.current
    var quick by remember { mutableStateOf(session.record?.quickUnlock == true) }
    val biometric = session.record?.authMode == UserAuthMode.BIOMETRIC
    var autofillOn by remember { mutableStateOf(isOurAutofill(ctx)) }
    val keylessAllowed = remember { Keyless(session).allowed }
    OnResume { autofillOn = isOurAutofill(ctx) }
    Screen("Settings", runner) {
        SectionLabel("This phone")
        Group {
            GroupRow {
                Text("Unlock with fingerprint", fontSize = 16.sp, modifier = Modifier.weight(1f))
                Switch(
                    quick, { quick = it; session.setQuickUnlock(it) }, enabled = biometric, colors = pvSwitchColors(),
                    modifier = Modifier.semantics { contentDescription = "Unlock with fingerprint" },
                )
            }
            GroupRow {
                Text("Lock in background", fontSize = 16.sp, modifier = Modifier.weight(1f))
                Text("after ${LockPolicy.DEFAULT_BACKGROUND_LIMIT_MS / 60_000} min", fontSize = 15.sp, color = Tokens.textMuted)
            }
            GroupRow(Modifier.clickable { nav.go(Dest.AutofillSetup) }, last = true) {
                Text("Autofill service", fontSize = 16.sp, modifier = Modifier.weight(1f))
                if (autofillOn) {
                    Box(Modifier.size(9.dp).clip(CircleShape).background(Tokens.safe))
                    Text("Password Vault", fontSize = 15.sp, color = Tokens.safe)
                } else {
                    Text("Not set", fontSize = 15.sp, color = Tokens.textMuted)
                }
                PvIconView(PvIcon.ChevronRight, null, size = 18.dp, tint = Tokens.textMuted)
            }
        }
        Muted(
            if (biometric) "Fingerprint unlock works after each master-password unlock, until the phone restarts or the age limit passes (D22)."
            else "No fingerprint was enrolled when this phone was enrolled; unlocking needs the master password.",
        )
        SectionLabel("Account")
        Group {
            LinkRow("Devices and keys") { nav.go(Dest.DevicesAndKeys) }
            // Keyless mode (IP-6): only in builds that allow it (install-policy §1).
            if (keylessAllowed) LinkRow("Approvals and changes") { nav.go(Dest.Approvals) }
            LinkRow("Master password, recovery kit", last = true) { nav.go(Dest.Account) }
        }
        SectionLabel("Passkeys")
        Muted("Settings › Passwords, passkeys & accounts: turn on Password Vault under the additional providers to save and use passkeys.")
        Muted("Browsers: filling into websites waits for the trusted-browser list in the core (url-matching OPEN-12); apps are filled now.")
        AppearanceSection(session, runner, prompts)
        SectionLabel("About")
        Muted("${libraryVersion()} · app ${VaultSession.APP_VERSION}")
        Muted(RouteText.about(BuildConfig.PVAULT_SERVER_HOST))
        Row(horizontalArrangement = Arrangement.Start, verticalAlignment = Alignment.CenterVertically) {
            TextAction(
                "Forget this phone…",
                {
                    runner.run("Forgetting…") {
                        if (prompts.confirm(
                                "Forget this phone?",
                                "Deletes this phone's key and local data without contacting the server. Prefer Devices and keys → Sign out this phone. " +
                                    ForgetText.ROLLBACK_MEMORY,
                                ok = "Forget",
                            )
                        ) {
                            session.forgetDevice()
                        }
                    }
                },
                danger = true,
            )
        }
    }
}

/** What Settings says when a theme wasn't saved (the previous one is back). */
const val THEME_NOT_SAVED = "Couldn't save the theme"

/**
 * Settings → Appearance → Theme (data-model §2.9): Graphite / Signal / Kreatura as a segmented control, in a
 * section of its own before About (M-Android Settings has no slot for it; the desktop does the
 * same). A choice re-themes the app at once and saves it on the account; if that fails the
 * previous theme comes back and a dialog says [THEME_NOT_SAVED].
 */
@Composable
private fun AppearanceSection(session: VaultSession, runner: UiRunner, prompts: Prompts) {
    SectionLabel("Appearance")
    Group {
        GroupRow(last = true, minHeight = 72.dp) {
            // Three choices since Kreatura (2026-11-25) don't fit next to the title on a phone: the
            // control sits under it, full width, each choice an equal share.
            Column(Modifier.weight(1f).padding(vertical = 12.dp)) {
                Text("Theme", fontSize = 16.sp)
                Text("Saved on your account: your other devices follow", fontSize = 13.sp, lineHeight = 19.sp, color = Tokens.textMuted)
                Row(
                    Modifier.padding(top = 12.dp).fillMaxWidth().clip(RoundedCornerShape(20.dp))
                        .border(1.dp, Tokens.borderStrong, RoundedCornerShape(20.dp)),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    ThemeChoices.forEachIndexed { i, (t, label) ->
                        if (i > 0) Box(Modifier.width(1.dp).height(48.dp).background(Tokens.borderStrong))
                        Segment(label, AppTheme.id == t, Modifier.weight(1f)) {
                            if (AppTheme.id != t) {
                                runner.run("Saving the theme…") {
                                    try {
                                        session.chooseTheme(t)
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        prompts.info(THEME_NOT_SAVED, ErrorText.of(e))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/** The themes Settings offers, in order, with their labels (`design/themes.json` "label"). */
val ThemeChoices: List<Pair<ThemeId, String>> = listOf(
    ThemeId.GRAPHITE to "Graphite",
    ThemeId.SIGNAL to "Signal",
    ThemeId.KREATURA to "Kreatura",
)
