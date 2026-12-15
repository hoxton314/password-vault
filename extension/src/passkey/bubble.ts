// The in-page passkey bubble (passkey-bubble.html, web-accessible with use_dynamic_url; DC-7, TM-R26,
// TM-R27; internal development note "Other surfaces": "Use passkey?" / "Save passkey?"). Same rules as the save bar
// (notify/index.ts):
//
// - the only input from the page is the one-time token the content script posts in; what to show (RP
//   ID, browser-reported origins, accounts, locked, problems) comes from the service worker over the
//   `pvault-passkey-bubble` port, after it redeemed the token;
// - rendered with textContent only (Trusted Types 'none'); page-controlled names are cleaned and cut
//   (ui-guard.ts `displayText`, concern C2);
// - its action buttons work only after the bubble has been fully visible, in one place and size, for
//   600 ms (IntersectionObserver v2 `trackVisibility`, inline/visibility.ts; the content script reports
//   moves of our host, P4A-1), and only for trusted clicks; Cancel always works (trusted);
// - **the master password is never asked here** (DC-7: a page can draw a pixel-perfect fake).
//   Standalone, "Verify" opens the passkey window (an extension window, not page-embedded) where the
//   MP is typed; paired with the desktop app (D65), the desktop app asks in its own prompt and the
//   bubble says so (lead decision 13 for "Use passkey?").
// - board 14 E-InPage: raised bubble, the question as the title, the RP ID in mono; the action buttons and
//   what they do are unchanged (Cancel and "Use another device" stay, as quiet buttons).
//
// What the vault holds reaches only this extension-origin document, never the page (review P4C-1).

import * as platform from "../platform/index.js";
import { OBSERVER_DELAY_MS, VisibilityGate, geometryKey } from "../inline/visibility.js";
import { el, errorText, replace } from "../shared/dom.js";
import { markSvg } from "../shared/mark.js";
import { isObj, isStr } from "../shared/validate.js";
import { BUBBLE_MOVED_MESSAGE, BUBBLE_PORT, BUBBLE_TOKEN_MESSAGE, type BubbleAnswer, type BubbleMessage, type PromptView, parseBubbleUpdate } from "./protocol.js";
import { ARM_DELAY_MS, displayText } from "./ui-guard.js";

const root = document.getElementById("root")!;
const gate = new VisibilityGate(ARM_DELAY_MS);

if ("IntersectionObserver" in window) {
  const io = new IntersectionObserver(
    (entries) => {
      for (const e of entries) {
        gate.update((e as IntersectionObserverEntry & { isVisible?: boolean }).isVisible, e.intersectionRatio, Date.now(), geometryKey(e));
      }
    },
    { threshold: [0, 0.5, 0.99, 1], trackVisibility: true, delay: OBSERVER_DELAY_MS } as IntersectionObserverInit,
  );
  io.observe(document.documentElement);
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden) gate.reset();
});
window.addEventListener("resize", () => gate.moved(Date.now()));

const TEXT: Record<string, string> = {
  no_passkey: "Your vault has no passkey for this site.",
  no_writable_vault: "You have no vault you can save to.",
  reauth_required: "Not confirmed in the desktop app. Try again, or cancel.",
  desktop_not_confirmed: "Not confirmed in the desktop app. Try again, or cancel.",
  verify_required: "Use Verify to confirm with your master password.",
  reauth_locked: "Too many wrong master passwords. The vault is locked.",
  not_ready: "Wait a moment and try again.",
};

let port: platform.Port | null = null;
let busy = false;
/** The buttons that need the arming gate, and the rest (Cancel). */
let armedButtons: HTMLButtonElement[] = [];
let otherButtons: HTMLButtonElement[] = [];
let pollTimer: ReturnType<typeof setTimeout> | null = null;
let msg: HTMLElement = el("div", { class: "pkb-msg" });

function armed(): boolean {
  return gate.interactive(Date.now());
}

function refresh(): void {
  const a = armed();
  for (const b of armedButtons) b.disabled = busy || !a;
  for (const b of otherButtons) b.disabled = busy;
  root.firstElementChild?.setAttribute("data-armed", a ? "true" : "false");
}
setInterval(refresh, 100);

function post(m: BubbleMessage): void {
  port?.post(m);
}

function status(text: string, testid: string, danger = false): HTMLParagraphElement {
  return el("p", { class: `status pkb-status ${danger ? "danger" : "muted"}`, text, attrs: { role: danger ? "alert" : "status", "data-testid": testid } });
}

/** Lead decision 13 (paired "Use passkey?"), verbatim. */
export const PAIRED_GET_CAPTION = "Opens the Password Vault prompt for your PIN (or master password). A click here alone never signs you in.";
/** Board 14 E-InPage, standalone: the MP is asked only in the extension's own window (DC-7). */
export const STANDALONE_CAPTION = "This browser is set up on its own, so a Password Vault window opens for your master password. It's never asked inside this page.";

function frame(...children: Array<Node | null>): HTMLElement {
  return el("div", { class: "pkb", attrs: { "data-testid": "pkb" } }, ...children);
}

function show(v: PromptView, paired: boolean): void {
  if (pollTimer !== null) clearTimeout(pollTimer);
  pollTimer = null;
  busy = false;
  msg = el("div", { class: "pkb-msg" });
  const ready = !v.locked && v.problem === null;
  const site = v.topOrigin ? `${v.origin} (inside ${v.topOrigin})` : v.origin;
  let choice = v.op === "get" && v.choice < v.candidates.length ? v.choice : 0;
  const answer = (a: BubbleAnswer, e: Event): void => {
    // Synthetic events never count; the action buttons also need the arming gate (DC-7).
    if (!e.isTrusted || busy || (a !== "cancel" && !armed())) return;
    busy = true;
    refresh();
    replace(msg, null);
    post({ type: "pkb.answer", answer: a, choice: v.op === "get" ? choice : null, vaultId: vaultSelect ? vaultSelect.value : null });
  };
  const btn = (text: string, testid: string, a: BubbleAnswer, kind: "pri" | "quiet"): HTMLButtonElement =>
    el("button", { class: `c-btn ${kind === "pri" ? "pri pkb-primary" : "quiet sm"}`, text, attrs: { type: "button", "data-testid": testid }, on: { click: (e) => answer(a, e) } });

  // What the page asks for, from the worker's browser-derived data. Board 14 E-InPage: the question as
  // the title, the RP ID in mono on a line of its own under it (never clamped or cut, and always before
  // any page-chosen text: review DV3-1), then who asked.
  const title = v.op === "create" ? "Save a passkey?" : "Sign in with a passkey?";
  const head = el("p", { class: "pkb-title" }, markSvg({ size: 16 }), el("span", { text: title }));
  const rp = el("p", { class: "c-mono pkb-rp", text: v.rpId, attrs: { "data-testid": "pkb-rp" } });
  const asked = el("p", { class: "pkb-site", text: `Asked by ${site}` });

  let vaultSelect: HTMLSelectElement | null = null;
  let body: HTMLElement;
  // Page-chosen text (the user name) goes in `sub`, after the RP line, clamped to two lines.
  let sub: HTMLElement | null = null;
  let primary: HTMLButtonElement | null = null;
  if (v.locked) {
    body = status(paired ? "The desktop app is locked. Unlock it there; this then continues." : "The vault is locked. Unlock it with the Password Vault toolbar button; this then continues.", "pkb-locked");
  } else if (v.problem !== null) {
    body = status(TEXT[v.problem] ?? "Your vault can't answer this request here.", "pkb-problem", true);
  } else if (v.op === "get") {
    body = el(
      "div",
      { class: "pkb-list", attrs: { role: "radiogroup", "aria-label": "Account" } },
      ...v.candidates.map((c, i) => {
        const input = el("input", { attrs: { type: "radio", name: "account", value: String(i), "data-testid": `pkb-account-${i}` } });
        input.checked = i === choice;
        input.addEventListener("change", () => (choice = i));
        return el(
          "label",
          { class: "pkb-acct" },
          input,
          el("span", { class: "c-mono pkb-user", text: displayText(c.userName) || "(no name)" }),
          el("span", { class: "pkb-item", text: ` · ${displayText(c.title)}${c.sensitive ? " · sensitive" : ""}` }),
        );
      }),
    );
    primary = paired ? btn("Verify", "pkb-confirm", "confirm", "pri") : btn("Verify", "pkb-verify", "verify", "pri");
  } else if (v.excluded) {
    body = status("Your vault already has a passkey for this account on this site.", "pkb-excluded", true);
    primary = btn("OK", "pkb-confirm", "confirm", "pri");
  } else {
    const target = v.addTo ? `joins your “${displayText(v.addTo)}” login` : "saved as a new login";
    sub = el("p", { class: "pkb-sub", attrs: { "data-testid": "pkb-sub" } }, el("span", { class: "c-mono pkb-user", text: displayText(v.userName ?? "") || "(no name)" }), ` · ${target}`);
    // Standalone, a vault to pick is asked in the window (with the MP); paired, here.
    if (paired && v.vaults) {
      vaultSelect = el("select", { class: "pkb-vault", attrs: { "data-testid": "pkb-vault", "aria-label": "Vault" } }, ...v.vaults.map((x) => el("option", { text: displayText(x.name) || x.vaultId, attrs: { value: x.vaultId } })));
    }
    body = el("div", { class: "pkb-body-text" }, vaultSelect);
    primary = paired ? btn("Save passkey", "pkb-confirm", "confirm", "pri") : btn("Verify and save", "pkb-verify", "verify", "pri");
  }
  const native = btn("Use another device", "pkb-native", "native", "quiet");
  const cancel = btn("Cancel", "pkb-cancel", "cancel", "quiet");
  armedButtons = primary ? [primary, native] : [native];
  otherButtons = [cancel];
  const note =
    ready && !(v.op === "create" && v.excluded)
      ? el("p", {
          class: "pkb-cap",
          text: !paired ? STANDALONE_CAPTION : v.op === "get" ? PAIRED_GET_CAPTION : "Confirm in the desktop app (PIN or master password).",
          attrs: { "data-testid": "pkb-caption" },
        })
      : null;
  replace(root, frame(head, rp, sub, asked, body, primary, msg, note, el("div", { class: "pkb-actions" }, native, cancel)));
  root.firstElementChild?.setAttribute("data-op", v.op);
  root.firstElementChild?.setAttribute("data-state", v.locked ? "locked" : v.problem !== null ? "problem" : "ready");
  refresh();
  if (v.locked) pollTimer = setTimeout(() => post({ type: "pkb.refresh" }), 1_000);
}

function onUpdate(m: unknown): void {
  const u = parseBubbleUpdate(m);
  if (!u) return;
  if (u.type === "pkb.view") {
    show(u.view, u.paired);
    return;
  }
  if (u.type === "pkb.status") {
    // Waiting: the window (standalone) or the desktop app (paired) has the next step.
    replace(
      msg,
      u.status === "window"
        ? status("Enter your master password in the Password Vault window.", "pkb-window")
        : status("Confirm in the desktop app (PIN or master password).", "pkb-desktop"),
    );
    return;
  }
  busy = false;
  refresh();
  replace(msg, status(TEXT[u.error] ?? errorText(u.error), "pkb-error", true));
}

let started = false;
window.addEventListener("message", (e) => {
  // Only our embedder (the content script in the parent frame) talks to us (P4A-9).
  if (e.source !== window.parent || !isObj(e.data)) return;
  if (e.data["type"] === BUBBLE_MOVED_MESSAGE) {
    gate.moved(Date.now());
    return;
  }
  // Only the first token counts; the worker checks `e.origin` against the frame it issued it for.
  if (started || e.data["type"] !== BUBBLE_TOKEN_MESSAGE || !isStr(e.data["token"], 64, 32)) return;
  started = true;
  const p = platform.connect(BUBBLE_PORT);
  port = p;
  p.onMessage(onUpdate);
  p.onDisconnect(() => {
    port = null;
    armedButtons = [];
    otherButtons = [];
    replace(root, frame(el("p", { class: "pkb-status muted", text: "Closed." })));
  });
  p.post({ type: "pkb.hello", token: e.data["token"], origin: e.origin });
});
