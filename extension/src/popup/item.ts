// Item quick view (board E-Popup "Item quick view · copied"; lead decision 4): back, the item, "Fill
// this page" (Enter), the copy rows Username / Password / One-time code with Alt+U / Alt+P / Alt+T, and
// the status bar "Password copied · clears in N s" + "Clear now". Nothing secret is shown: the password
// stays masked; the one-time code is shown (the popup's `vault.totp`) only for an item that isn't
// sensitive (D24), since a sensitive item's code needs the master password (or the desktop prompt)
// first. Copies go through the worker; the 30 s clear runs in the offscreen document (D22).

import { request } from "../shared/client.js";
import { el, replace } from "../shared/dom.js";
import type { CopyField } from "../shared/messages.js";
import { isInt, isObj, isStr } from "../shared/validate.js";
import { CodeRefresher } from "./code-refresh.js";
import { CopyStatus } from "./copy-status.js";
import { type CorrectionRow, FIELD_LABEL, type ItemRef, type Out, copyField } from "./matches.js";
import { errorText } from "../shared/dom.js";
import { WHICH_LABEL } from "../shared/rotation-autofill.js";
import { withIcon } from "./icons.js";
import { ICON, avatar, icon, kbd } from "./ui.js";

/** The "New (unconfirmed)" row's quick view (P6E-6, lead decision 4). */
export const CANDIDATE_FILL_ONLY = `The ${WHICH_LABEL.candidate.toLowerCase()} password is only filled, never copied.`;

/** The copy shortcuts (decision 4). Layout-independent (`KeyboardEvent.code`). Pure. */
export function copyShortcut(e: Pick<KeyboardEvent, "altKey" | "ctrlKey" | "metaKey" | "shiftKey" | "code">): CopyField | null {
  if (!e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return null;
  return e.code === "KeyU" ? "username" : e.code === "KeyP" ? "password" : e.code === "KeyT" ? "totp" : null;
}

/** Alt+G opens the generator (decision 4; layout-independent). Pure. */
export function isGenerateKey(e: Pick<KeyboardEvent, "altKey" | "ctrlKey" | "metaKey" | "shiftKey" | "code">): boolean {
  return e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.code === "KeyG";
}

/** "482913" → "482 913" (halves for an even length). Pure. */
export function groupCode(code: string): string {
  if (code.length >= 6 && code.length % 2 === 0) return `${code.slice(0, code.length / 2)} ${code.slice(code.length / 2)}`;
  return code;
}

/**
 * Whether the quick view's header may show the stored icon (data-model §17, ICONS brief): never for a
 * rotation fill ("New (unconfirmed)"), for an item that doesn't match the page in this fill context
 * (a sibling, a search result not saved for the tab's host), or while a confirmation sheet is open in
 * the view ("Fill once", the TM-R25 warning, the D24 master-password prompt): those are security
 * surfaces and keep the letter tile. Pure.
 */
export function headerShowsIcon(item: Pick<ItemRef, "candidate" | "nonMatching">, sheetOpen: boolean): boolean {
  return !item.candidate && !item.nonMatching && !sheetOpen;
}

/**
 * The header's tile: the item's icon when it has one and `headerShowsIcon` allows it, else the letter.
 * A search row's key says which (null = none, nothing asked); opened from a match row the key is
 * unknown and the icon is asked for by id. `sheet(open)` switches to the letter while a confirmation
 * sheet is open (the icon stays hidden, not drawn over it) and back when it closes.
 */
export function headerTile(item: ItemRef): { node: HTMLElement; sheet(open: boolean): void } {
  const e = item.entry;
  const letter = avatar(e.title, e.itemId);
  if (!headerShowsIcon(item, false)) return { node: letter, sheet: () => undefined };
  // Two tiles: the plain letter (shown while a sheet is open) and the one that may become the icon.
  const iconHolder = el("span", { class: "p-head-icon" }, withIcon(avatar(e.title, e.itemId), { vaultId: e.vaultId, itemId: e.itemId, key: e.iconKey }));
  letter.hidden = true;
  const node = el("span", { class: "p-head-av" }, letter, iconHolder);
  return {
    node,
    sheet(open) {
      const show = headerShowsIcon(item, open);
      letter.hidden = show;
      iconHolder.hidden = !show;
    },
  };
}

/** F2: what a correction says, as the item view lists it (form-fill.md §10.5). Pure. */
export const CORRECTION_LABEL: Readonly<Record<string, string>> = {
  username: "Username",
  current_password: "Password",
  new_password: "New password",
  otp: "One-time code",
  ignore: "Don't fill",
};

/** `"Login" field → Username`, or `field 2 → …` without a label. Pure. */
export function correctionText(c: Pick<CorrectionRow, "kind" | "label" | "ordinal">): string {
  const where = c.label !== "" ? `"${c.label}"` : `field ${c.ordinal + 1}`;
  return `${where} → ${CORRECTION_LABEL[c.kind] ?? "Unknown (newer app)"}`;
}

/**
 * F2 (form-fill.md §10.5): the item's fixed fields on this host, each with Remove, and "Fix fields on
 * this page" (pick mode in the tab; the popup closes so the owner can click the page).
 */
function correctionsSection(item: ItemRef, out: Out): HTMLElement | null {
  if (!item.teachable) return null;
  const e = item.entry;
  const list = el("ul", { class: "p-fixes", attrs: { "data-testid": "corrections" } });
  const rowFor = (c: CorrectionRow): HTMLElement => {
    const li = el(
      "li",
      { class: "c-row p-fix", attrs: { "data-testid": "correction", "data-kind": c.kind } },
      el("span", { class: "c-grow p-fix-t", text: correctionText(c) }),
    );
    const rm = el("button", {
      class: "c-btn ghost sm",
      text: "Remove",
      attrs: { type: "button", "data-testid": "correction-remove" },
      on: {
        click: () => {
          rm.disabled = true;
          void request({ type: "tab.removeCorrection", vaultId: e.vaultId, itemId: e.itemId, correctionId: c.id }).then((r) => {
            if (r.ok) {
              li.remove();
              out.say("Removed. The page decides that field again.");
            } else {
              rm.disabled = false;
              out.say(errorText(r.error), true);
            }
          });
        },
      },
    });
    li.append(rm);
    return li;
  };
  for (const c of e.corrections ?? []) list.append(rowFor(c));
  const pick = el("button", {
    class: "c-btn ghost p-fix-pick",
    text: "Fix fields on this page",
    attrs: { type: "button", "data-testid": "pick-field" },
    on: {
      click: () => {
        void request({ type: "tab.pickField", vaultId: e.vaultId, itemId: e.itemId }).then((r) => {
          if (r.ok) window.close();
          else out.say(errorText(r.error), true);
        });
      },
    },
  });
  return el(
    "div",
    { class: "p-fix-box" },
    (e.corrections ?? []).length > 0 ? el("p", { class: "c-cap c-muted", text: `Fixed fields on ${item.host}` }) : null,
    list,
    pick,
  );
}

export interface ItemView {
  readonly node: HTMLElement;
  /** Handles a key for the view (Alt+U/P/T); true if handled. */
  key(e: KeyboardEvent): boolean;
  focus(): void;
  dispose(): void;
}

export function itemView(item: ItemRef, back: () => void): ItemView {
  const e = item.entry;
  const status = new CopyStatus("Copies clear after 30 s.");
  const slot = el("div", { class: "p-slot" });
  // Every confirmation sheet and the D24 prompt of this view goes into `slot`: while it has content
  // the header shows the letter tile, not the stored icon (security surface).
  const head = headerTile(item);
  const sheetWatch = new MutationObserver(() => head.sheet(slot.childElementCount > 0));
  sheetWatch.observe(slot, { childList: true });
  const out: Out = { say: (t, err = false) => status.say(t, err), copied: (w, ms) => status.copied(w, ms) };
  const disposers: Array<() => void> = [];

  const copyRow = (field: CopyField, value: string, secret: boolean, key: string): { row: HTMLButtonElement; label: HTMLSpanElement; value: HTMLSpanElement } => {
    const text = FIELD_LABEL[field];
    const label = el("span", { class: "p-copy-l", text });
    const v = el("span", { class: `p-copy-v${secret ? " masked" : ""}`, text: value });
    const row = el(
      "button",
      { class: "p-copy", attrs: { type: "button", "data-testid": `copy-${field}`, "aria-keyshortcuts": key, "aria-label": `Copy ${text.toLowerCase()}` } },
      el("span", { class: "p-copy-text" }, label, v),
      kbd(key),
    );
    row.addEventListener("click", () => run(field));
    return { row, label, value: v };
  };

  const rowsByField: Partial<Record<CopyField, ReturnType<typeof copyRow>>> = {};
  const run = (field: CopyField): void => {
    if (!rowsByField[field]) return;
    for (const [f, r] of Object.entries(rowsByField)) r.row.classList.toggle("sel", f === field);
    copyField(e, field, slot, out);
  };

  rowsByField.username = copyRow("username", e.username || "(no username)", false, "Alt+U");
  // Phase 6: the "New (unconfirmed)" row's password is fill-only, never copied (P6E-6, lead decision 4).
  if (!item.candidate) rowsByField.password = copyRow("password", "••••••••••••••", true, "Alt+P");
  if (e.hasTotp) {
    const t = copyRow("totp", "••• •••", true, "Alt+T");
    rowsByField.totp = t;
    // A sensitive item's code isn't fetched for display (D24: it needs the master password first).
    if (!e.sensitive) {
      const show = (left: number): void => {
        t.label.textContent = left > 0 ? `${FIELD_LABEL.totp} · ${left} s` : FIELD_LABEL.totp;
      };
      // Review DV3-2: a failed refresh hides the code at once ("Code unavailable") and stops the loop.
      const codes = new CodeRefresher(
        () =>
          request({ type: "vault.totp", vaultId: e.vaultId, itemId: e.itemId }).then((r) =>
            r.ok && isObj(r.result) && isStr(r.result["code"], 16, 1) && isInt(r.result["remaining_s"], 0, 3600)
              ? { code: r.result["code"], remaining_s: r.result["remaining_s"] }
              : null,
          ),
        {
          shown(code, left) {
            t.value.textContent = groupCode(code);
            t.value.classList.remove("masked", "unavailable");
            t.row.setAttribute("data-code", "shown");
            show(left);
          },
          tick: show,
          unavailable() {
            t.label.textContent = FIELD_LABEL.totp;
            t.value.textContent = "Code unavailable";
            t.value.classList.remove("masked");
            t.value.classList.add("unavailable");
            t.row.setAttribute("data-code", "unavailable");
          },
        },
      );
      disposers.push(() => codes.dispose());
      codes.start();
    }
  }

  const fill = item.fill;
  const fillBtn = fill
    ? el(
        "button",
        { class: "p-fill", attrs: { type: "button", "data-testid": "fill" }, on: { click: () => fill(slot, out) } },
        icon(ICON.fill, 16, 1.8),
        el("span", { class: "c-grow", text: "Fill this page" }),
        kbd("Enter"),
      )
    : null;

  const backBtn = el("button", { class: "p-icon-btn", attrs: { type: "button", "aria-label": "Back", "data-testid": "item-back" }, on: { click: back } }, icon(ICON.back, 16));
  const node = el(
    "section",
    { class: "p-item-view", attrs: { "aria-label": e.title, "data-testid": "item-view", "data-item": e.itemId } },
    el(
      "div",
      { class: "p-item-head" },
      backBtn,
      head.node,
      el("span", { class: "c-row-text" }, el("span", { class: "p-item-t", text: e.title }), el("span", { class: "c-row-s", text: item.host })),
    ),
    el(
      "div",
      { class: "p-item-body" },
      item.reason ? el("p", { class: "c-hint p-reason", text: item.reason }) : null,
      fillBtn,
      item.candidate ? el("p", { class: "c-hint", text: CANDIDATE_FILL_ONLY, attrs: { "data-testid": "candidate-fill-only" } }) : null,
      ...Object.values(rowsByField).map((r) => r.row),
      correctionsSection(item, out),
      slot,
    ),
    status.el,
  );

  return {
    node,
    key(ev) {
      const f = copyShortcut(ev);
      if (!f || !rowsByField[f]) return false;
      run(f);
      return true;
    },
    focus() {
      (fillBtn ?? rowsByField.password!.row).focus();
    },
    dispose() {
      sheetWatch.disconnect();
      status.dispose();
      for (const d of disposers) d();
      replace(slot);
    },
  };
}
