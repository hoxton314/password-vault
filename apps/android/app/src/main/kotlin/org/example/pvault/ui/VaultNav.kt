package org.example.pvault.ui

import android.view.autofill.AutofillManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.example.pvault.session.VaultSession

/** The unlocked app's screens (plain Compose state, no navigation library). */
sealed interface Dest {
    data object Items : Dest
    data class Detail(val itemId: String) : Dest
    data class Edit(val itemId: String?, val kind: String) : Dest
    data class History(val itemId: String) : Dest
    data object Generator : Dest
    data object DevicesAndKeys : Dest
    data object Account : Dest
    data object Fingerprints : Dest
    data object Settings : Dest

    /** Keyless mode: approvals, delayed changes, this phone's approval key (IP-6). */
    data object Approvals : Dest

    /** M-Android "Set autofill service" (Settings → Autofill service, and once after enrolment). */
    data object AutofillSetup : Dest
}

/** The bottom bar's three sections (M-Android nav: Vault, Generator, Settings). */
enum class Tab(val label: String, val icon: PvIcon, val root: Dest) {
    Vault("Vault", PvIcon.Menu, Dest.Items),
    Generator("Generator", PvIcon.Generate, Dest.Generator),
    Settings("Settings", PvIcon.Settings, Dest.Settings),
    ;

    companion object {
        /** The section a screen belongs to; null = no bottom bar (editor, full-screen steps). */
        fun of(d: Dest): Tab? = when (d) {
            Dest.Items, is Dest.Detail, is Dest.History -> Vault
            Dest.Generator -> Generator
            Dest.Settings, Dest.DevicesAndKeys, Dest.Account, Dest.Fingerprints, Dest.Approvals -> Settings
            is Dest.Edit, Dest.AutofillSetup -> null
        }
    }
}

class Nav(private val stack: MutableList<Dest>) {
    val top: Dest get() = stack.last()
    fun go(d: Dest) { stack.add(d) }
    fun back() { if (stack.size > 1) stack.removeAt(stack.lastIndex) }
    fun replace(d: Dest) { stack[stack.lastIndex] = d }
    val canGoBack get() = stack.size > 1

    /** A bottom-bar tap: that section's root, from scratch (the other screens leave composition). */
    fun tab(t: Tab) {
        stack.clear()
        stack.add(Dest.Items)
        if (t.root != Dest.Items) stack.add(t.root)
    }
}

/**
 * Leaves composition on lock, so every revealed value held by a screen's state goes with it (D22,
 * README "On lock").
 */
@Composable
fun VaultNav(session: VaultSession, gates: Gates, runner: UiRunner, prompts: Prompts, state: VaultSession.State.Unlocked) {
    val ctx = LocalContext.current
    val stack = remember {
        mutableStateListOf<Dest>(Dest.Items).also { s ->
            // Once after enrolment, only if another service (or none) fills (orchestrator 2026-11-18).
            if (session.store.autofillPromptPending) {
                session.store.autofillPromptPending = false
                val ours = ctx.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true
                if (!ours) s.add(Dest.AutofillSetup)
            }
        }
    }
    val nav = remember(stack) { Nav(stack) }
    BackHandler(enabled = nav.canGoBack) { nav.back() }
    val top = nav.top
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.weight(1f)) {
            when (top) {
                Dest.Items -> ItemsScreen(session, runner, nav, state)
                is Dest.Detail -> ItemDetailScreen(session, gates, runner, prompts, nav, top.itemId)
                is Dest.Edit -> ItemEditScreen(session, gates, runner, prompts, nav, top.itemId, top.kind)
                is Dest.History -> HistoryScreen(session, gates, runner, nav, top.itemId)
                Dest.Generator -> GeneratorScreen(session, runner, nav, onPick = null)
                Dest.DevicesAndKeys -> DevicesAndKeysScreen(session, gates, runner, prompts, nav)
                Dest.Account -> AccountScreen(session, gates, runner, prompts, nav, state)
                Dest.Fingerprints -> FingerprintsScreen(session, runner, nav)
                Dest.Settings -> SettingsScreen(session, runner, prompts, nav)
                Dest.Approvals -> ApprovalsScreen(session, gates, runner, prompts, nav)
                Dest.AutofillSetup -> AutofillSetupScreen(onDone = nav::back)
            }
        }
        Tab.of(top)?.let { BottomBar(it, nav::tab) }
    }
}

@Composable
private fun BottomBar(current: Tab, onTab: (Tab) -> Unit) {
    NavigationBar(containerColor = Tokens.surface, tonalElevation = 0.dp) {
        for (t in Tab.entries) {
            NavigationBarItem(
                selected = t == current,
                onClick = { onTab(t) },
                icon = { Icon(t.icon.vector, null, Modifier.size(22.dp)) },
                label = { Text(t.label, fontSize = 12.sp, fontWeight = FontWeight.Medium) },
                colors = NavigationBarItemDefaults.colors(
                    selectedIconColor = AppTheme.palette.onSelectionOr(Tokens.text),
                    selectedTextColor = Tokens.text,
                    indicatorColor = Tokens.selection,
                    unselectedIconColor = Tokens.textMuted,
                    unselectedTextColor = Tokens.textMuted,
                ),
            )
        }
    }
}
