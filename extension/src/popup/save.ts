// Popup: the pending save of the active tab, with the bar's buttons. The fallback when the bar can't
// show (a page that hides it, a frame we don't prompt in, another site than the capture's, P4A-3), the
// place a generated password can be saved from if the form's submit was never seen, and the only place
// an update of a sensitive (D24) item can be confirmed: with the master password (P4A-2).
// Design v3: a C v2 surface at the top of the home screen (board 14 has no popup save state; the
// in-page save bar's wording and buttons are kept).

import { parsePendingSave } from "../notify/protocol.js";
import { request } from "../shared/client.js";
import { el, errorText, replace } from "../shared/dom.js";
import { type PageRequest, secretBytes, wipeBytes } from "../shared/messages.js";
import { isB64Url, isObj, isStr } from "../shared/validate.js";
import { btn, note } from "./ui.js";

/**
 * Logins submitted while the vault was locked (form-fill.md §13.1): nothing of them was kept but the
 * site, so the owner knows to sign in again or add them by hand. Hosts are text, never links.
 */
export function missedPanel(): HTMLElement {
  const box = el("section", { class: "p-save", attrs: { "aria-label": "Logins not saved", "data-testid": "missed-logins" } });
  void request({ type: "save.missed" }).then((r) => {
    const hosts = r.ok && isObj(r.result) && Array.isArray(r.result["hosts"]) ? r.result["hosts"].filter((h): h is string => isStr(h, 300, 1)) : [];
    for (const host of hosts) {
      const row = el(
        "div",
        { class: "c-surf p-save-card", attrs: { "data-testid": "missed-login" } },
        el("strong", { class: "p-save-t", text: "Login not saved" }),
        el("p", { class: "c-hint" }, "The login for ", el("span", { class: "c-mono", text: host }), " wasn't saved: the vault was locked. Sign in again to save it, or add it by hand."),
        el("div", { class: "c-hstack p-sheet-actions" }, btn("Dismiss", "missed-dismiss", () => {
          row.remove();
          void request({ type: "save.missedDismiss", host });
        }, "quiet")),
      );
      box.append(row);
    }
  });
  return box;
}

/** "Never here" undone where it was done (form-fill.md §13.2): shown only on a listed host. */
export function neverPanel(): HTMLElement {
  const box = el("section", { class: "p-save", attrs: { "aria-label": "Save offers", "data-testid": "never-here" } });
  void request({ type: "never.get" }).then((r) => {
    if (!r.ok || !isObj(r.result) || r.result["never"] !== true || !isStr(r.result["host"], 300, 1)) return;
    const msg = el("p", { class: "c-hint", attrs: { role: "status" } }, "Logins aren't offered for saving on ", el("span", { class: "c-mono", text: r.result["host"] }), ".");
    const again = btn("Offer again", "never-undo", () => {
      again.disabled = true;
      void request({ type: "never.set", on: false }).then((res) => {
        if (res.ok) {
          replace(box, note("New logins are offered for saving here again.", "safe"));
          return;
        }
        again.disabled = false;
        msg.textContent = errorText(res.error);
        msg.classList.add("dng");
      });
    }, "quiet");
    replace(box, el("div", { class: "c-hstack p-never" }, msg, again));
  });
  return box;
}

/** A section that fills itself with the active tab's pending save, or stays empty. */
export function pendingSavePanel(): HTMLElement {
  const box = el("section", { class: "p-save", attrs: { "aria-label": "Save login", "data-testid": "pending-save" } });
  void refresh(box);
  return box;
}

async function refresh(box: HTMLElement): Promise<void> {
  const r = await request({ type: "save.pending" });
  const p = r.ok ? parsePendingSave(r.result) : null;
  if (!p) {
    replace(box);
    return;
  }
  const update = p.action === "update";
  const msg = el("p", { class: "c-hint", attrs: { role: "status" } });
  // P4B-5: with more than one writable vault the owner picks one (`vault_choice_required`).
  const picker = el("select", { class: "c-input p-select", attrs: { "aria-label": "Vault", "data-testid": "pending-save-vault" } });
  picker.hidden = true;
  const showPicker = (): void => {
    void request({ type: "save.vaults" }).then((res) => {
      const list = res.ok && Array.isArray(res.result) ? res.result : [];
      const opts: HTMLOptionElement[] = [];
      for (const v of list) {
        if (!isObj(v) || !isB64Url(v["vault_id"], 64) || !isStr(v["name"], 1024)) continue;
        opts.push(el("option", { text: v["name"] || v["vault_id"], attrs: { value: v["vault_id"] } }));
      }
      replace(picker, ...opts);
      picker.hidden = opts.length === 0;
      for (const b of Array.from(box.querySelectorAll("button"))) b.disabled = false;
      // Of an update only "Save as new" asks for a vault; "Update" stays what it says.
      msg.textContent = update ? "Choose the vault, then press Save as new." : "Choose the vault to save it in.";
    });
  };
  const act = (req: PageRequest, after: string): void => {
    for (const b of Array.from(box.querySelectorAll("button"))) b.disabled = true;
    const sent = request(req);
    if ("mp" in req) wipeBytes(req.mp);
    void sent.then((res) => {
      if (res.ok) {
        replace(box, note(after, "safe"));
      } else if (res.error === "save_changed") {
        void refresh(box);
      } else if (res.error === "vault_choice_required") {
        showPicker();
      } else {
        for (const b of Array.from(box.querySelectorAll("button"))) b.disabled = false;
        msg.textContent = errorText(res.error);
        msg.classList.add("dng");
      }
    });
  };
  const title = update ? "Update the saved password?" : p.generated ? "Save the generated password?" : "Save this login?";
  // D24: a sensitive item's password is replaced only after the MP (the in-page bar has no button).
  const mp = p.sensitive
    ? el("input", {
        class: "c-input secret",
        attrs: { type: "password", autocomplete: "current-password", "aria-label": "Master password", placeholder: "Master password", "data-testid": "pending-save-mp" },
      })
    : null;
  // D115: a second login next to the saved one, which stays as it is (so no MP for a sensitive one).
  const commitNew = (): void => {
    act({ type: "save.commit", action: "as_new", mp: null, vaultId: !picker.hidden && picker.value ? picker.value : null }, "Saved as a new login.");
  };
  const commit = (): void => {
    let bytes: number[] | null = null;
    if (mp) {
      const value = mp.value;
      mp.value = "";
      if (!value) {
        msg.textContent = errorText("reauth_required");
        return;
      }
      bytes = secretBytes(value);
    }
    const vaultId = !update && !picker.hidden && picker.value ? picker.value : null;
    act({ type: "save.commit", action: update ? "update" : "new", mp: bytes, vaultId }, update ? "Updated." : "Saved.");
  };
  replace(
    box,
    el(
      "div",
      { class: "c-surf p-save-card", attrs: { "data-action": p.action, "data-sensitive": String(p.sensitive) } },
      el("strong", { class: "p-save-t", text: title }),
      el("span", { class: "c-mono p-save-s", text: `${p.username || "(no username)"} on ${p.host}` }),
      p.sensitive ? el("p", { class: "c-hint", text: "This login is marked sensitive: enter your master password to update it." }) : null,
      mp,
      picker,
      el(
        "div",
        { class: "c-hstack p-sheet-actions" },
        btn("Not now", "pending-save-dismiss", () => act({ type: "save.dismiss" }, "Not saved."), "quiet"),
        !update && !p.generated ? btn("Never here", "pending-save-never", () => act({ type: "save.never" }, `Logins aren't offered for saving on ${p.host} any more.`), "quiet") : null,
        update ? btn("Save as new", "pending-save-new", commitNew, "quiet") : null,
        btn(update ? "Update" : "Save", "pending-save-commit", commit, "pri"),
      ),
      msg,
    ),
  );
}
