// DOM building without HTML strings: createElement + textContent only (crypto §11, TM-R27; the pages
// run under `require-trusted-types-for 'script'` with no policy, so innerHTML-style sinks throw).

type Child = Node | string | null | undefined | false;

export interface Props {
  readonly class?: string;
  readonly text?: string;
  readonly attrs?: Readonly<Record<string, string>>;
  readonly on?: Readonly<Partial<Record<keyof HTMLElementEventMap, (e: Event) => void>>>;
}

export function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Props = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (props.class) node.className = props.class;
  if (props.text !== undefined) node.textContent = props.text;
  for (const [k, v] of Object.entries(props.attrs ?? {})) node.setAttribute(k, v);
  for (const [k, fn] of Object.entries(props.on ?? {})) if (fn) node.addEventListener(k, fn);
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    node.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return node;
}

/** Replaces all children of `node`. */
export function replace(node: Element, ...children: Child[]): void {
  node.replaceChildren();
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    node.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
}

/**
 * The pairing cool-down's text, built when it is shown: whole minutes left, rounded up, at least 1;
 * without `retry_after_s` the plain `pair_refused_cooldown` text.
 */
export function pairCooldownText(retryAfterS: number | null | undefined): string {
  if (retryAfterS === null || retryAfterS === undefined) return errorText("pair_refused_cooldown");
  return `Too many pairing attempts; try again in ${Math.max(1, Math.ceil(retryAfterS / 60))} min`;
}

/** Human text for an error code (falls back to the code itself). */
/**
 * The setup tab's text when `navigator.credentials.get` fails. `SecurityError` means the browser refused
 * the extension's RP-ID claim for vault.example.com: there is no web fallback for an `extension`
 * device (api.md §4.5, §2/D38, §17), so the way on is the desktop app (set up there, or pair, D65).
 * Anything else (cancel, timeout, wrong key) can simply be tried again.
 */
export function securityKeyErrorText(errorName: string | undefined): string {
  if (errorName === "SecurityError") {
    return "This browser won't run the security key step for the extension. Set up from the desktop app, or pair with it.";
  }
  return "The security key step was cancelled or failed. Try again.";
}

export function errorText(code: string): string {
  const t: Record<string, string> = {
    invalid_credentials: "Wrong username or master password.",
    locked: "The vault is locked.",
    no_device: "This browser isn't set up yet.",
    transport: "Can't reach the server.",
    server_identity: "The server answered from an unexpected address. Locked for safety.",
    server_unverified: "Couldn't verify the server's address. Try again.",
    server_ip_mismatch: "The server answered from an unexpected address, so the vault was locked. Check your network before unlocking.",
    device_revoked: "This browser was removed from your devices. Set it up again.",
    native_app_required: "This needs the desktop app.",
    no_tab_url: "This page can't be read.",
    not_implemented: "Not available yet.",
    webauthn_failed: "The security key step failed.",
    offscreen_unavailable: "The extension couldn't start its vault process.",
    already_enrolled: "This browser is already set up.",
    not_allowed: "Not allowed.",
    // Fill feature
    frame_gone: "The page changed. Nothing was filled.",
    origin_changed: "The page changed. Nothing was filled.",
    fill_unconfirmed: "The page didn't confirm the fill.",
    field_hidden: "The login field isn't visible. Nothing was filled.",
    field_covered: "Something covers the login field. Nothing was filled.",
    field_transparent: "The login field is invisible. Nothing was filled.",
    field_offscreen: "The login field is off screen. Nothing was filled.",
    field_too_small: "The login field is too small to be real. Nothing was filled.",
    no_field: "No login form on this page.",
    no_match: "This login isn't for this page.",
    copy_only: "Copy only in this frame.",
    reauth_required: "Enter your master password first.",
    manual_fill_not_allowed: "Fill anyway works only on https pages, not in frames.",
    not_offered_inline: "Use the toolbar button for this one.",
    not_cross_origin: "This isn't a frame from another site.",
    no_top_url: "This frame's page can't be read.",
    // This browser's device key is from an older version or gone (crypto §8.1); after a KDF change (P4B-1)
    reenrol_required: "Set up this browser again. Its device key is from an older version or was removed.",
    // Keyless mode (crypto §26.4, IP-8): the approval at enrolment.
    approval_required: "This account has no security keys: another device must approve this browser. Start again.",
    approval_denied: "The sign-in was denied on another device. Start again if it was you.",
    approval_expired: "The code expired before it was approved. Start again for a new code.",
    no_approval: "No approval is waiting. Start again.",
    no_enrolment: "Setup was interrupted. Start again.",
    enrolment_used: "This setup was already finished. Start again.",
    source_not_allowed: "The server doesn't accept new devices from this network. Connect through your usual network, then try again.",
    keyless_not_allowed: "This installation doesn't allow accounts without security keys. Set up from the desktop app.",
    enrolment_replaced: "Setting up this browser was started again in another tab. Continue there, or start again here.",
    build_mismatch: "This extension build is inconsistent (its server settings differ). Reinstall it.",
    device_key_failed: "This browser couldn't create its device key. Nothing was set up.",
    kdf_changed_mp_refused: "Your master password was changed on another device. Type the new one.",
    account_id_changed: "The server answered for a different account. Nothing was unlocked; check the server.",
    kdf_downgraded: "The server offered weaker key settings than this browser knows. Nothing was unlocked.",
    kdf_mismatch: "The server's key settings don't match what this browser knows. Nothing was unlocked.",
    reauth_locked: "Three wrong master passwords: the vault was locked. Unlock it again.",
    vault_choice_required: "Choose the vault to save in from the toolbar button.",
    not_writable: "That vault can't be written to.",
    bad_vault_id: "That vault doesn't exist any more.",
    not_fill_eligible: "This login needs the desktop app to update first.",
    alert_unacknowledged: "Read and dismiss the warning above before unlocking.",
    not_offered: "Use the toolbar button for this one.",
    // D65 paired mode (desktop app)
    paired_mode: "This browser uses the desktop app. Unlock it there.",
    already_paired: "This browser is already paired with the desktop app.",
    not_paired: "This browser isn't paired with the desktop app.",
    pair_refused: "The desktop app refused the pairing.",
    pair_refused_denied: "Pairing was declined in the desktop app.",
    pair_refused_wrong_code: "The code was typed wrong too many times. Start again for a new code.",
    pair_refused_no_touch: "No security key touch arrived. Start again and touch your YubiKey when the desktop app asks.",
    pair_refused_timeout: "The desktop app didn't confirm in time. Start again.",
    pair_refused_locked: "The desktop app is locked. Unlock it, then start again.",
    pair_cancelled: "Pairing cancelled.",
    pair_mismatch: "The desktop app answered for another pairing. Start again.",
    pair_refused_bad_reveal: "The pairing check failed in the desktop app. Start again.",
    // The daemon's pairing cool-down without `retry_after_s`; with it, see pairCooldownText.
    pair_refused_cooldown: "Too many pairing attempts; try again later.",
    pair_code_mismatch: "That isn't the code the Password Vault window shows, so nothing was paired. If no window showed a code, something else may be answering for the desktop app: check this computer.",
    pair_unverified: "The answer didn't come from the desktop app it claimed to be, so nothing was paired. Something else may be answering for the desktop app: check this computer.",
    daemon_key_changed: "The desktop app answered with a different identity than the one this browser was paired with.",
    no_pairing: "No pairing is waiting. Start again.",
    desktop_outdated: "The desktop app is too old for this. Update the desktop app.",
    desktop_unavailable: "The desktop app isn't answering. Make sure it is running.",
    desktop_not_running: "The desktop app isn't running. Start the desktop app, then try again.",
    no_desktop_app: "The desktop app isn't installed on this computer.",
    not_authenticated: "Not connected to the desktop app yet. Try again in a moment.",
    origin_mismatch: "Not for this page. Open the desktop app to use this login.",
    not_available_paired: "Open the desktop app for this.",
    pairing_removed: "The desktop app removed this browser. Pair it again or set it up without the desktop app.",
    daemon_key_mismatch: "The desktop app's identity didn't match the paired one, so nothing was sent. Check this computer.",
    bad_daemon_output: "The desktop app sent an answer this browser can't read.",
    key_unavailable: "This browser couldn't create its pairing key.",
    timeout: "The desktop app didn't answer in time.",
    desktop_not_confirmed: "Not confirmed in the desktop app.",
    // F2 field corrections (form-fill.md §10.5)
    not_classified: "The page couldn't be read in time. Nothing was filled.",
    not_https: "Fields can only be fixed on https pages.",
    read_only_item: "This login can't be changed here.",
    bad_anchor: "This field can't be fixed.",
    too_many: "This login already has 32 fixed fields. Remove one first.",
    never_full: "The list of sites without save offers is full (500). Remove one first: open it and choose \"Offer again\".",
    rate_limited: "Too many changes in a minute. Try again shortly.",
    no_pick: "Choose \"Fix fields on this page\" in the toolbar button again.",
    // F5 custom form recipes (form-fill.md §14); the popup's own words for shared codes: popup/recipes.ts.
    no_preview: "The preview is gone. Look at it again, then fill.",
    page_changed: "The page changed. Nothing was filled.",
    nothing_to_fill: "Nothing here fits this page.",
    no_draft: "The form's values are gone. Start again.",
    nothing_to_save: "No field here can go into a recipe. Passwords, codes, cards and ID numbers never do.",
    no_fields: "Tick at least one field.",
    bad_field: "One of these fields can't be in a recipe.",
    bad_link: "A linked item changed or is gone. Untick \"From …\", or start again.",
    unknown_item: "That item is gone.",
    // An older desktop app, or Paste and rotation with the one on Windows (D103).
    unsupported: "The desktop app can't do this. It may need an update. Paste and rotation aren't available on Windows.",
    // D72 Paste (src/popup/paste.ts). No message ever carries content.
    paste_empty: "Type or paste something to send.",
    paste_too_long: "That text is too long to send.",
    paste_file_too_large: "That file is larger than the server allows.",
    paste_lifetime_cap: "This server limits how long a paste may live: choose a shorter lifetime.",
    paste_file_unreadable: "The file couldn't be read.",
    paste_root_rollback: "The server served older paste keys than this browser has seen. Pastes are off until that is fixed; the vault stays unlocked.",
    paste_needs_reset: "Pastes need a reset.",
    paste_rollback_detected: "Pastes are off: the server served older paste keys.",
    paste_unavailable: "Pastes aren't available right now. Trying again.",
    paste_off: "Pastes aren't on.",
    paste_one_time: "Take this one-time paste first.",
    paste_not_text: "Only text pastes can be copied here.",
    paste_not_file: "That paste isn't a file.",
    paste_unknown: "That paste is gone. The list was updated.",
    paste_gone: "That paste is gone.",
    paste_expired: "That paste has expired.",
    paste_root_epoch: "Another device reset the pastes. Send it again.",
    paste_no_reset_needed: "Pastes don't need a reset.",
    reveal_required: "Reveal it first.",
    clipboard_failed: "Couldn't write to the clipboard.",
    too_many_prepared: "Too many sends at once. Try again.",
  };
  return t[code] ?? `Error: ${code}`;
}
