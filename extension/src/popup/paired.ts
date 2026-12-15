// D65 paired mode in the toolbar popup (board E-Popup "Paired · locked", "Desktop app not reachable"):
// no master-password field. Locked → "Unlock in Password Vault" (asks the daemon for its floating
// unlock prompt, D61; the unlock arrives as an event and this popup follows). The desktop app's
// background service not running → "Desktop app isn't answering" naming `pvault-daemon.service` (lead
// decision 14; plain text, no install command or link, decision 3). Status "Paired with the desktop app
// (label)" and "Unpair this browser". A standalone browser gets "Switch to the desktop app" when the
// desktop app answers protocol 2 (pairing then runs in the setup tab).

import * as platform from "../platform/index.js";
import { request } from "../shared/client.js";
import { PATHS } from "../shared/constants.js";
import { el, errorText, replace } from "../shared/dom.js";
import { type StateView, parseStateView } from "../shared/messages.js";
import { isObj } from "../shared/validate.js";
import { btn, kbd, note, shape } from "./ui.js";

type Rerender = (v: StateView, note: string | null) => void;

/** The link part of the paired status line. Pure. */
export function linkText(link: StateView["desktopLink"]): string {
  return link === "authenticated"
    ? ""
    : link === "outdated"
      ? " · update the desktop app"
      : link === "refused"
        ? " · not trusted"
        : link === "not_running"
          ? " · start the desktop app"
          : link === "not_recognised"
            ? " · not recognised"
            : " · not connected";
}

export function pairedLine(view: StateView): HTMLElement {
  return el("p", { class: "c-hint p-meta-line", text: `Paired with the desktop app (${view.pairedLabel ?? ""})${linkText(view.desktopLink)}`, attrs: { "data-testid": "paired-status" } });
}

/** "Unpair this browser": forgets the pairing here; the desktop app's list must be cleaned by hand. */
export function unpairButton(rerender: Rerender): HTMLButtonElement {
  return btn("Unpair this browser", "unpair", () =>
    void request({ type: "unpair" }).then((r) => {
      const v = r.ok ? parseStateView(r.result) : null;
      if (v) rerender(v, "Unpaired. Also remove this browser in the desktop app: Settings → Paired browsers.");
    }),
    "quiet",
  );
}

/**
 * D65B-2: the desktop app answered `not_paired` before proving who it is. Nothing was deleted; the owner
 * chooses: pair again (the setup tab warns if the desktop app's key changed) or forget the pairing.
 */
export function notRecognised(view: StateView, rerender: Rerender): HTMLElement[] {
  const again = btn("Pair again", "pair-again-desktop", () => void platform.openExtensionTab(`${PATHS.setup}#pair`).then(() => window.close()), "pri", "");
  const forget = btn("Forget this pairing", "forget-pairing", () =>
    void request({ type: "unpair" }).then((r) => {
      const v = r.ok ? parseStateView(r.result) : null;
      if (v) rerender(v, "Forgotten. Also remove this browser in the desktop app if it still lists it.");
    }),
    "quiet",
  );
  return [
    el("h1", { class: "p-h p-h-att" }, shape("att"), el("span", { text: "Not recognised" })),
    el("p", { class: "p-text", text: "The desktop app doesn't know this browser any more. Pair again?", attrs: { "data-testid": "not-recognised" } }),
    el("div", { class: "c-hstack" }, again, forget),
    el("div", { class: "p-meta" }, pairedLine(view)),
  ];
}

/** The lock reason line (D65B-3 latch text kept word for word). */
function reasonText(view: StateView): string {
  return view.lockReason === "daemon_locked"
    ? "The desktop app is locked. Unlock there and this popup follows."
    : view.lockReason === "user_desktop_not_locked"
      ? "Locked here, but the desktop app couldn't be locked: it may still be unlocked. This browser stays locked until you unlock it in the desktop app."
      : "This browser uses the desktop app's session. Unlock there and this popup follows.";
}

/**
 * Locked, paired: unlock happens in the desktop app. `down` = its background service isn't running
 * (board "Desktop app not reachable"); the button then retries the connection before asking.
 */
export function pairedLocked(view: StateView, rerender: Rerender): { nodes: HTMLElement[]; focus: HTMLElement } {
  const down = view.desktopLink === "not_running";
  const msg = el("div", { class: "p-msg" });
  const unlock = el(
    "button",
    { class: down ? "c-btn" : "c-btn pri lg", attrs: { type: "button", "data-testid": "unlock-desktop", "aria-keyshortcuts": "Enter" } },
    el("span", { text: down ? "Try again" : "Unlock in Password Vault" }),
    down ? null : kbd("Enter"),
  );
  let poll: ReturnType<typeof setTimeout> | null = null;
  const watch = (until: number): void => {
    poll = setTimeout(() => {
      void request({ type: "state.get" }).then((r) => {
        const v = r.ok ? parseStateView(r.result) : null;
        if (v && v.state !== "locked") return rerender(v, null);
        if (Date.now() < until) watch(until);
        else {
          unlock.disabled = false;
          replace(msg);
        }
      });
    }, 700);
  };
  unlock.addEventListener("click", () => {
    unlock.disabled = true;
    replace(msg, note("Opening the desktop app's unlock window…"));
    void request({ type: "unlock.desktop" }).then((r) => {
      if (!r.ok) {
        unlock.disabled = false;
        replace(msg, note(errorText(r.error), "danger"));
        return;
      }
      replace(msg, note("Unlock in the Password Vault window. This popup follows."));
      if (poll !== null) clearTimeout(poll);
      watch(Date.now() + 180_000);
    });
  });
  const meta = el("div", { class: "p-meta" }, pairedLine(view), unpairButton(rerender));
  if (down) {
    return {
      focus: unlock,
      nodes: [
        el("h1", { class: "p-h p-h-att", attrs: { "data-testid": "problem", "data-problem": "desktop" } }, shape("att"), el("span", { text: "Desktop app isn't answering" })),
        el("p", { class: "p-text", text: "This browser is paired with Password Vault on this computer, but its background service isn't running." }),
        el("ul", { class: "p-list-help" }, el("li", {}, "Start Password Vault, or on Linux run: ", el("code", { class: "p-cmd", text: "systemctl --user start pvault-daemon.service" }))),
        el("div", {}, unlock),
        msg,
        meta,
      ],
    };
  }
  return {
    focus: unlock,
    nodes: [
      el("h1", { class: "p-h", text: "Locked" }),
      el("p", { class: "p-text", text: reasonText(view), attrs: { "data-testid": "paired-lock-reason" } }),
      el("div", {}, unlock),
      el("p", { class: "c-hint", text: "Opens the desktop prompt. Nothing is typed here." }),
      msg,
      meta,
    ],
  };
}

/** A standalone browser: "Switch to the desktop app", only when the desktop app answers protocol 2. */
export function switchOffer(): HTMLElement {
  const slot = el("div", { attrs: { "data-testid": "switch-slot" } });
  void request({ type: "native.probe" }).then((r) => {
    if (!r.ok || !isObj(r.result) || r.result["desktop"] !== "v2") return;
    replace(slot, btn("Switch to the desktop app", "switch-desktop", () => void platform.openExtensionTab(`${PATHS.setup}#pair`).then(() => window.close()), "quiet"));
  });
  return slot;
}
