// The passkey window (pages/passkey.html, opened by the service worker with `windows.create`; PLAN §4
// "Passkeys (D5b)", TM-R26, DC-7). Extension-origin UI, not page-embedded: the owner sees the RP ID and
// the site asking (browser-reported origins), picks the account, and confirms.
//
// - Opened by the in-page bubble's "Verify" (standalone), or as the fallback where no bubble can be
//   shown (background/passkey.ts); it then starts on the account picked in the bubble.
// - **User verification on every use (TM-R26, C2):** standalone, the master password is asked here for
//   every create and every sign-in (never in the page, DC-7); UV = 1 only after it, and the WASM makes
//   or signs nothing without it. Paired with the desktop app (D65): no MP here, the desktop app asks in
//   its own prompt; this window says "Confirm in the desktop app" and waits. An excluded create (the
//   vault already holds the credential) needs no MP: its OK only reports InvalidStateError.
// - "Use another device" hands the request back to the browser's own WebAuthn.
//
// Review P4C-1: the window opens for every request that passes the vault-independent checks, so it
// also says "the vault is locked" (and continues after an unlock) or "no passkey for this site".
// Board 14 (design v3): C v2 classes (c2/base.css via ui.css, pages/passkey.css); what each control does
// is unchanged.
// Review P4C-2: no button has focus at first and the action buttons are armed only after the window
// has been focused and visible for 600 ms (ui-guard.ts). Concern C2: page-controlled names are cleaned
// and shortened.

import * as platform from "../platform/index.js";
import { type PasskeyAnswer, type PromptView, parsePromptView } from "../passkey/protocol.js";
import { Arming, displayText } from "../passkey/ui-guard.js";
import { el, errorText, replace } from "../shared/dom.js";
import { MAX, type Reply, err, parseReply, parseStateView } from "../shared/messages.js";

const root = document.getElementById("root")!;
const token = new URLSearchParams(location.search).get("t") ?? "";

async function send(m: unknown): Promise<Reply> {
  try {
    return parseReply(await platform.sendMessage(m)) ?? err("no_reply");
  } catch {
    return err("no_reply");
  }
}

const TEXT: Record<string, string> = {
  uv_required: "Enter your master password to confirm.",
  reauth_required: "Not confirmed in the desktop app. Try again, or cancel.",
  desktop_not_confirmed: "Not confirmed in the desktop app. Try again, or cancel.",
  vault_choice_required: "Pick a vault.",
  reauth_locked: "Too many wrong master passwords. The vault is locked.",
  no_request: "This request is no longer open.",
  not_ready: "Wait a moment and try again.",
  no_passkey: "Your vault has no passkey for this site.",
  no_writable_vault: "You have no vault you can save to.",
};

function status(text: string, danger = false): HTMLParagraphElement {
  return el("p", { class: `status ${danger ? "danger" : "muted"}`, text, attrs: { role: danger ? "alert" : "status" } });
}

// Review P4C-2: the action buttons work only once the window has been focused and visible for a
// moment (ui-guard.ts); nothing has focus by default, so a stray Enter or Space does nothing.
const arming = new Arming();
let armed = false;
let busyNow = false;
let actions: HTMLButtonElement[] = [];
let others: HTMLButtonElement[] = [];

function refreshButtons(): void {
  for (const b of actions) b.disabled = busyNow || !armed;
  for (const b of others) b.disabled = busyNow;
}

setInterval(() => {
  const a = arming.update(performance.now(), document.hasFocus() && document.visibilityState === "visible");
  if (a !== armed) {
    armed = a;
    refreshButtons();
  }
}, 100);

let pollTimer: ReturnType<typeof setTimeout> | null = null;
/** D65: paired with the desktop app: no MP here, the desktop app asks in its own prompt. */
let pairedMode = false;

function show(v: PromptView): void {
  if (pollTimer !== null) clearTimeout(pollTimer);
  pollTimer = null;
  const msg = el("div");
  const site = v.topOrigin ? `${v.origin} (inside ${v.topOrigin})` : v.origin;
  const ready = !v.locked && v.problem === null;
  // C2: every create and sign-in is verified; an excluded create makes nothing and needs nothing.
  const verifies = ready && !(v.op === "create" && v.excluded);
  const needsMp = verifies && !pairedMode;
  const mp = el("input", { class: "c-input secret", attrs: { type: "password", autocomplete: "current-password", maxlength: String(MAX.mp), "data-testid": "pk-mp" } });
  let choice = v.op === "get" && v.choice < v.candidates.length ? v.choice : 0;
  const list =
    v.op === "get" && ready
      ? el(
          "div",
          { class: "pkw-list", attrs: { role: "radiogroup", "aria-label": "Account" } },
          ...v.candidates.map((c, i) => {
            const input = el("input", { attrs: { type: "radio", name: "account", value: String(i), "data-testid": `pk-account-${i}` } });
            input.checked = i === choice;
            input.addEventListener("change", () => (choice = i));
            const label = `${displayText(c.userName) || "(no name)"} · ${displayText(c.title)}${c.sensitive ? " · sensitive" : ""}`;
            return el("label", { class: "pkw-acct" }, input, el("span", { text: label }));
          }),
        )
      : null;
  let vaultSelect: HTMLSelectElement | null = null;
  if (ready && v.op === "create" && v.vaults) {
    vaultSelect = el("select", { class: "c-input", attrs: { "data-testid": "pk-vault" } }, ...v.vaults.map((x) => el("option", { text: displayText(x.name) || x.vaultId, attrs: { value: x.vaultId } })));
  }
  const answer = async (a: PasskeyAnswer, e: Event): Promise<void> => {
    // A synthetic event or an unarmed window can't answer (Cancel always can).
    if (!e.isTrusted || busyNow || (a !== "cancel" && !armed)) return;
    busyNow = true;
    refreshButtons();
    replace(
      msg,
      a !== "confirm"
        ? null
        : needsMp && mp.value !== ""
          ? status("Checking…")
          : verifies && pairedMode
            ? el("p", { class: "status muted", text: "Confirm in the desktop app (PIN or master password)…", attrs: { role: "status", "data-testid": "pk-desktop-wait" } })
            : null,
    );
    const r = await send({
      type: "passkey.answer",
      token,
      answer: a,
      choice: v.op === "get" ? choice : null,
      mp: mp.value === "" ? null : mp.value,
      vaultId: vaultSelect ? vaultSelect.value : null,
    });
    mp.value = "";
    if (r.ok) {
      window.close();
      return;
    }
    busyNow = false;
    refreshButtons();
    replace(msg, status(TEXT[r.error] ?? errorText(r.error), true));
    if (r.error === "no_request" || r.error === "reauth_locked") setTimeout(() => window.close(), 1_500);
  };
  const title = v.op === "create" ? "Save a passkey" : "Sign in with a passkey";
  const confirmText = v.op === "create" ? (v.excluded ? "OK" : "Save passkey") : "Sign in";
  const heading = el("h1", { class: "c-title pkw-title", attrs: { tabindex: "-1" } }, el("span", { class: "c-mark", attrs: { "aria-hidden": "true" } }), el("span", { text: title }));
  const confirm = ready
    ? el("button", { class: "c-btn pri lg pkw-confirm", text: confirmText, attrs: { type: "submit", "data-testid": "pk-confirm" } })
    : null;
  const native = el("button", { class: "c-btn", text: "Use another device", attrs: { type: "button", "data-testid": "pk-native" }, on: { click: (e) => void answer("native", e) } });
  const cancel = el("button", { class: "c-btn ghost", text: "Cancel", attrs: { type: "button", "data-testid": "pk-cancel" }, on: { click: (e) => void answer("cancel", e) } });
  actions = confirm ? [confirm, native] : [native];
  others = [cancel];
  let notice: HTMLElement | null = null;
  if (v.locked) notice = status("The vault is locked. Unlock it with the Password Vault toolbar button; this window then continues.");
  else if (v.problem !== null) notice = status(TEXT[v.problem] ?? "Your vault can't answer this request here.", true);
  replace(
    root,
    el(
      "form",
      { class: "stack pkw", attrs: { "data-testid": "pk-form", "data-op": v.op, "data-state": v.locked ? "locked" : v.problem !== null ? "problem" : "ready" } },
      heading,
      el("p", { class: "pkw-rp" }, "For ", el("span", { class: "c-mono", text: v.rpId, attrs: { "data-testid": "pk-rp" } })),
      el("p", { class: "c-cap c-muted", text: `Asked by ${site}` }),
      notice,
      ready && v.op === "create" ? el("p", { text: `Account: ${displayText(v.userName ?? "")}` }) : null,
      ready && v.op === "create" && v.excluded ? status("Your vault already has a passkey for this account on this site.", true) : null,
      ready && v.op === "create" && !v.excluded ? el("p", { class: "muted", text: v.addTo ? `Added to the login “${displayText(v.addTo)}”.` : "Saved as a new login." }) : null,
      vaultSelect ? el("label", { class: "c-field" }, el("span", { class: "c-field-l", text: "Vault" }), vaultSelect) : null,
      list,
      needsMp ? el("label", { class: "c-field" }, el("span", { class: "c-field-l", text: "Master password" }), mp) : null,
      verifies && pairedMode ? el("p", { class: "muted", text: "Confirm in the desktop app (PIN or master password).", attrs: { "data-testid": "pk-desktop" } }) : null,
      confirm,
      msg,
      el("div", { class: "pkw-actions" }, native, cancel),
    ),
  );
  root.querySelector("form")!.addEventListener("submit", (e) => {
    e.preventDefault();
    if (confirm) void answer("confirm", e);
  });
  refreshButtons();
  heading.focus();
  if (v.locked) pollTimer = setTimeout(() => void start(), 1_000);
}

async function start(): Promise<void> {
  const st = await send({ type: "state.get" });
  const sv = st.ok ? parseStateView(st.result) : null;
  pairedMode = sv?.mode === "paired";
  const r = await send({ type: "passkey.prompt", token });
  const v = r.ok ? parsePromptView(r.result) : null;
  if (!v) {
    replace(root, status(r.ok ? errorText("bad_reply") : (TEXT[r.error] ?? errorText(r.error)), true));
    return;
  }
  show(v);
}

void start();
