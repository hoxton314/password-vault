// D65: the setup tab's "Use the desktop app on this computer" (pairing). The code is shown only here,
// in an extension page (never page-embedded UI): the owner types it into the desktop app's pairing
// prompt and touches a YubiKey there; this page waits for the decision. Then (v2.2, review D65C-3) the
// desktop app shows a second code and the owner types it here: only a match pairs, and one wrong code
// abandons the pairing. Screens follow design v3 board 14 E-Setup (docs/DESIGN-IMPLEMENTATION.md,
// "Extension (board 14) / Setup tab"). DOM via createElement only.

import { request } from "../shared/client.js";
import { el, errorText, pairCooldownText } from "../shared/dom.js";
import { PAIR_DECISION_MS, normaliseCode, pairingLabelFor } from "../shared/nm-protocol.js";
import { isObj, isStr } from "../shared/validate.js";
import { actions, banner, closeTabButton, mmss, nextSteps, primary, progress, show, tick, type Tone } from "./setup-ui.js";

/**
 * "Edge on Linux": what the desktop app's prompt and its Paired browsers list show. Only one of the
 * fixed `<browser> on <system>` labels (review D65D-1); the desktop app refuses any other.
 */
export function pairingLabel(): string {
  const nav = navigator as Navigator & { userAgentData?: { brands?: ReadonlyArray<{ brand?: unknown }> }; brave?: unknown };
  const brands = Array.isArray(nav.userAgentData?.brands) ? nav.userAgentData.brands.map((b) => (typeof b.brand === "string" ? b.brand : "")) : null;
  return pairingLabelFor(navigator.userAgent, brands, nav.brave !== undefined);
}

export interface PairingScreenOpts {
  readonly root: HTMLElement;
  /** The way back to the first-run choice ("Choose another way"), when there is one. */
  readonly back: (() => void) | null;
  /** This browser already has its own standalone device (switching modes). */
  readonly switching: boolean;
  /** Pairing again after "the desktop app doesn't know this browser any more" (D65B-2). */
  readonly again?: boolean;
}

/**
 * The error screens' lead. The board says "… on this browser or the server"; pairing never touches the
 * server, and after a sent `pair_confirm` the desktop app may have stored the pairing (D65D-2), so only
 * the browser side is claimed: nothing is pinned here unless a pairing finished.
 */
const STOPPED_LEAD = "Nothing was changed on this browser.";

/** Pairing v2.2 step 2 (crypto §8.5 step 5, TM-R42): the warning next to the code 2 field, word for word. */
const NO_WINDOW_WARNING = "Type the code shown in the Password Vault window. If no window appeared, stop: something else is answering.";

/**
 * The first-run choice. `recommended`: the desktop app answered protocol 2 (running); a v2 host
 * without the desktop app running still offers pairing, which then says "Start the desktop app".
 */
export function showChoice(root: HTMLElement, standalone: () => void, recommended: boolean): void {
  const card = (rec: boolean, kicker: string | null, title: string, text: string, testid: string): HTMLButtonElement =>
    el(
      "button",
      { class: `c-card${rec ? " rec" : ""}`, attrs: { type: "button", "data-testid": testid } },
      kicker ? el("span", { class: "su-card-k", text: kicker }) : null,
      el("span", { class: "su-card-t", text: title }),
      el("span", { class: "su-card-d", text }),
    );
  const pair = card(
    recommended,
    recommended ? "RECOMMENDED" : null,
    "Use the desktop app on this computer",
    "Two short codes, one touch of your key. Unlock, passkeys and approvals then happen in the app.",
    "pair-start",
  );
  const alone = card(false, "NO DESKTOP APP", "Set up on its own", "Username, master password and a security key, like enrolling a new device.", "standalone-setup");
  pair.addEventListener("click", () => startPairing({ root, back: () => showChoice(root, standalone, recommended), switching: false }));
  alone.addEventListener("click", standalone);
  show(
    root,
    { eyebrow: "set up", title: "How should this browser get your vault?", lead: `${pairingLabel()} · this computer`, testid: "setup-choice" },
    el("div", { class: "su-cards" }, pair, alone),
  );
  pair.focus();
}

/** Starts a pairing and walks through code → decision. */
export function startPairing(o: PairingScreenOpts): void {
  show(
    o.root,
    { eyebrow: "pair · 1 of 2", title: "Type this code in the Password Vault window", lead: "The desktop app opened a window asking for it. Your key will be asked there too." },
    progress("Asking the desktop app…"),
  );
  // The countdown shows the extension's own pairing timer (PAIR_DECISION_MS, native-session.ts
  // PairingAttempt), counted from here: the worker starts its timer after this request is sent, so the
  // page never shows more time than the worker gives.
  const deadline = Date.now() + PAIR_DECISION_MS;
  void request({ type: "pair.begin", label: pairingLabel() }).then((r) => {
    if (!r.ok) return failed(o, r.error, r.retry_after_s);
    if (!isObj(r.result) || !isStr(r.result["code"], 6, 6) || !/^[0-9A-Z]{6}$/.test(r.result["code"])) return failed(o, "bad_reply");
    showCode(o, r.result["code"], deadline);
  });
}

function showCode(o: PairingScreenOpts, code: string, deadline: number): void {
  const cancel = el("button", { class: "c-btn ghost lg", text: "Cancel", attrs: { type: "button", "data-testid": "pair-cancel" } });
  let cancelled = false;
  cancel.addEventListener("click", () => {
    cancelled = true;
    cancel.disabled = true;
    void request({ type: "pair.cancel" }).then(() => (o.back ? o.back() : failed(o, "pair_cancelled")));
  });
  const left = el("span", { attrs: { role: "timer", "data-testid": "pair-expires" } });
  // The code in two groups for reading (4 + 2, as the board draws it); textContent stays the 6 characters.
  const codeEl = el(
    "span",
    { class: "su-code", attrs: { "data-testid": "pair-code", "aria-label": `Pairing code ${code.split("").join(" ")}` } },
    el("span", { text: code.slice(0, 4) }),
    el("span", { text: code.slice(4) }),
  );
  show(
    o.root,
    {
      eyebrow: "pair · 1 of 2",
      title: "Type this code in the Password Vault window",
      lead: "The desktop app opened a window asking for it. Your key will be asked there too.",
      testid: "pair-waiting",
    },
    el(
      "div",
      { class: "su-codebox" },
      el("span", { class: "su-codebox-l", text: "Type this in the Password Vault window" }),
      codeEl,
      el("span", { class: "su-wait" }, el("span", { class: "c-shape", attrs: { "aria-hidden": "true" } }), "Waiting for the desktop app · ", left),
    ),
    // Pairing v2.1: a prompt that never appeared means something else answered for the desktop app.
    el("p", { class: "su-note", text: "Only continue if the Password Vault window asked you for this code.", attrs: { "data-testid": "pair-only-if-asked" } }),
    actions(cancel),
  );
  tick(() => {
    const s = (deadline - Date.now()) / 1000;
    left.textContent = s > 0 ? `expires in ${mmss(s)}` : "time is up";
    return s > 0;
  });
  void request({ type: "pair.wait" }).then((r) => {
    if (cancelled) return;
    if (!r.ok) return failed(o, r.error);
    showConfirm(o);
  });
}

/** Typed characters as the code check reads them (spaces/hyphens dropped), for the "N of 6" hint only. */
function typedLength(v: string): number {
  return normaliseCode(v)?.length ?? v.replace(/[\s-]/g, "").length;
}

/**
 * v2.2: the desktop app approved and now shows code 2; the owner types it here. One try: a wrong code
 * abandons the pairing (nothing pinned). The comparison happens in the worker (constant time, Crockford
 * look-alikes forgiven); this page only sends what was typed.
 */
function showConfirm(o: PairingScreenOpts): void {
  const input = el("input", {
    class: "c-input secret",
    attrs: {
      id: "pair-code2",
      type: "text",
      inputmode: "text",
      autocomplete: "off",
      autocapitalize: "characters",
      spellcheck: "false",
      maxlength: "16",
      "aria-describedby": "pair-code2-hint",
      "data-testid": "pair-code2",
    },
  });
  const hint = el("span", { class: "c-hint", text: "0 of 6 characters", attrs: { id: "pair-code2-hint", "data-testid": "pair-code2-hint" } });
  input.addEventListener("input", () => (hint.textContent = `${typedLength(input.value)} of 6 characters`));
  const pair = primary("Pair", "Enter", { type: "submit", "data-testid": "pair-confirm" });
  const cancel = el("button", { class: "c-btn ghost lg", text: "Cancel", attrs: { type: "button", "data-testid": "pair-cancel" } });
  let busy = false;
  cancel.addEventListener("click", () => {
    busy = true;
    cancel.disabled = true;
    pair.disabled = true;
    void request({ type: "pair.cancel" }).then(() => (o.back ? o.back() : failed(o, "pair_cancelled")));
  });
  const form = el(
    "form",
    { class: "su-screen", attrs: { "data-testid": "pair-confirm-form" } },
    el("div", { class: "su-code2" }, el("label", { class: "c-field-l", text: "Code from the Password Vault window", attrs: { for: "pair-code2" } }), input, hint),
    banner("att", NO_WINDOW_WARNING, { testid: "pair-code2-text", role: "note" }),
    actions(pair, cancel),
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (busy || input.value.trim() === "") return;
    busy = true;
    pair.disabled = true;
    cancel.disabled = true;
    input.readOnly = true;
    const typed = input.value;
    void request({ type: "pair.confirm", code: typed }).then((r) => {
      input.value = "";
      if (!r.ok && r.error === "daemon_key_changed") return keyChanged(o);
      if (!r.ok && r.error === "pair_code_mismatch") return wrongCode(o, typed);
      if (!r.ok) return failed(o, r.error);
      done(o);
    });
  });
  show(
    o.root,
    { eyebrow: "pair · 2 of 2", title: "Now type the code shown in the Password Vault window", lead: "Six characters. Letters I, L, O and U are never used." },
    form,
  );
  input.focus();
}

/**
 * Lead decision 1 (v2.2): one wrong code 2 abandoned the pairing on both sides. The field stays as
 * typed (read-only) so the owner can see the slip; the warning stays.
 */
function wrongCode(o: PairingScreenOpts, typed: string): void {
  const input = el("input", {
    class: "c-input secret err",
    attrs: { id: "pair-code2", type: "text", readonly: "", "aria-invalid": "true", "aria-describedby": "pair-code2-hint", "data-testid": "pair-code2" },
  });
  input.value = typed;
  show(
    o.root,
    { eyebrow: "stopped", title: "Pairing didn't finish", lead: STOPPED_LEAD, tone: "att", testid: "pair-failed", attrs: { "data-error": "pair_code_mismatch" } },
    el(
      "div",
      { class: "su-code2" },
      el("label", { class: "c-field-l", text: "Code from the Password Vault window", attrs: { for: "pair-code2" } }),
      input,
      el("span", { class: "c-hint dng", text: "Doesn't match. Pairing stopped; start again.", attrs: { id: "pair-code2-hint", role: "alert", "data-testid": "pair-code2-hint" } }),
    ),
    banner("att", NO_WINDOW_WARNING, { testid: "pair-code2-text", role: "note" }),
    retryButtons(o),
  );
}

/**
 * D65B-2: pairing again gave another desktop-app key than the pinned one. Plain warning; nothing is
 * pinned unless the owner accepts.
 */
function keyChanged(o: PairingScreenOpts): void {
  const cancel = primary("Cancel", null, { type: "button", "data-testid": "pair-key-cancel" });
  const accept = el("button", { class: "c-btn lg", text: "Use the new desktop app", attrs: { type: "button", "data-testid": "pair-key-accept" } });
  // One decision: either click disables both, so the screen can't end on the other answer.
  cancel.addEventListener("click", () => {
    cancel.disabled = true;
    accept.disabled = true;
    void request({ type: "pair.cancel" }).then(() => failed(o, "pair_cancelled"));
  });
  accept.addEventListener("click", () => {
    accept.disabled = true;
    cancel.disabled = true;
    void request({ type: "pair.accept" }).then((r) => (r.ok ? done(o) : failed(o, r.error)));
  });
  show(
    o.root,
    { eyebrow: "pair · check", title: "This isn't the desktop app this browser was paired with", tone: "dng", testid: "pair-key-changed" },
    banner("dng", "Warning: this is not the desktop app this browser was paired with. Its identity key is different."),
    el("p", {
      class: "su-lead",
      text: "That's expected only if you reinstalled Password Vault on this computer or reset its data. If you didn't, cancel: another program may be pretending to be the desktop app.",
    }),
    actions(cancel, accept),
  );
  cancel.focus();
}

/** The paired screen (after pairing, or when the setup tab opens on a paired browser). */
export function showPaired(root: HTMLElement, label: string, switching: boolean): void {
  show(
    root,
    { eyebrow: "paired", title: "This browser is paired", lead: "It follows the desktop app: unlocked when the app is, locked when it is.", testid: "pair-done" },
    // Not built: the desktop's host name ("on arch-desk"); the extension doesn't know it.
    banner("safe", `Paired with Password Vault on this computer · ${label}`),
    switching
      ? el("p", {
          class: "su-note",
          text: "This browser's own device stays set up, so you can switch back by unpairing. If you won't, remove it in the desktop app's device list.",
        })
      : null,
    nextSteps(),
    actions(closeTabButton()),
  );
}

function done(o: PairingScreenOpts): void {
  showPaired(o.root, pairingLabel(), o.switching);
}

/** Danger (red square) for a refusal or a failed check; attention (amber triangle) for the rest. */
const DANGER = new Set(["pair_refused", "pair_refused_denied", "pair_unverified", "pair_mismatch", "pair_refused_bad_reveal"]);

/** "Start pairing again" (+ "Choose another way" when there is a choice to go back to). */
function retryButtons(o: PairingScreenOpts, again = primary("Start pairing again", null, { type: "button", "data-testid": "pair-again" })): HTMLDivElement {
  again.addEventListener("click", () => startPairing(o));
  return actions(again, o.back ? el("button", { class: "c-btn ghost lg", text: "Choose another way", attrs: { type: "button", "data-testid": "pair-back" }, on: { click: () => o.back?.() } }) : null);
}

function failed(o: PairingScreenOpts, code: string, retryAfterS?: number): void {
  const tone: Tone = DANGER.has(code) ? "dng" : "att";
  const cooldown = code === "pair_refused_cooldown";
  const again = primary("Start pairing again", null, { type: "button", "data-testid": "pair-again" });
  show(
    o.root,
    { eyebrow: "stopped", title: "Pairing didn't finish", lead: STOPPED_LEAD, tone, testid: "pair-failed", attrs: { "data-error": code } },
    // Lead decision 3: "desktop app missing" is plain text (errorText), no install command or URL.
    banner(tone, cooldown ? pairCooldownText(retryAfterS) : errorText(code)),
    retryButtons(o, again),
  );
  if (cooldown && retryAfterS !== undefined) {
    // The daemon refuses every pair_begin until the cool-down ends: Start again is offered only then.
    // One second of margin over the daemon's figure, which may be rounded down.
    const until = Date.now() + (retryAfterS + 1) * 1000;
    again.disabled = true;
    tick(() => {
      const s = (until - Date.now()) / 1000;
      if (s > 0) {
        again.textContent = `Try again in ${mmss(s)}`;
        return true;
      }
      again.disabled = false;
      again.textContent = "Start pairing again";
      return false;
    });
  }
}
