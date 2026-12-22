// The popup's fill UI (url-matching §7.1, §8; TM-R25; DC-7; D24, D49), board 14 E-Popup:
//
// - "MATCHES · n" per frame of the active tab (`tab.frames`); the selected row carries the one action
//   (Fill, or "Copy password" for a copy-only match) with its Enter hint; ↑/↓ move the selection, Enter
//   on the selected row runs it; clicking a row opens the item quick view (item.ts) with the copies;
// - copy-only matches (cross-origin frames, D49) sit under a banner naming the frame's host, with
//   "Allow filling in <host>…" → a confirm sheet naming the frame origin and the top page
//   → `tab.allowFrame`;
// - flagged matches show the reason; siblings stay behind a dashed "1 login for <host> · Review" row,
//   with "Fill once…" behind a sheet naming both hosts (only here, never in the page);
// - sensitive (D24) items ask for the master password here before each fill/copy of a secret
//   (`vault.reauth`); paired, the desktop app asks (D65);
// - a search result that doesn't match the page can be filled only after a warning sheet (TM-R25), and
//   only into an https top frame, never paired;
// - Phase 6 (rotation-agent §2.6 step 8): an item whose password change is unconfirmed has two rows,
//   "Current" and "New (unconfirmed)"; the second fills the candidate (`which: "candidate"`), with the
//   same D24 re-prompt. Never shown and never copied (P6E-6, lead decision 4: fill only).
// DOM via createElement/textContent only.

import { request } from "../shared/client.js";
import { el, errorText, replace } from "../shared/dom.js";
import { type CopyField, type FillMode, secretBytes, wipeBytes } from "../shared/messages.js";
import { type FillWhich, NO_ROTATION, type RotationFlags, WHICH_LABEL, fillChoices, parseRotationFlags } from "../shared/rotation-autofill.js";
import { isB64Url, isBool, isObj, isStr } from "../shared/validate.js";
import { clearInMsOf } from "./copy-status.js";
import { iconKeyOf } from "../shared/item-icon.js";
import { withIcon } from "./icons.js";
import { ICON, avatar, btn, icon, kbd, note, setSheet, sheet } from "./ui.js";

export interface FrameView {
  readonly documentId: string | null;
  readonly top: boolean;
  readonly url: string;
  readonly host: string;
  readonly topHost: string;
  readonly login: boolean;
  readonly matches: readonly Entry[];
  readonly siblings: readonly Entry[];
}

export interface Entry {
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  readonly username: string;
  readonly flags: Readonly<Record<string, boolean>>;
  readonly hasTotp: boolean;
  readonly sensitive: boolean;
  readonly storedHost: string | null;
  /** Phase 6 (PHASE6-IPC §3): absent = not rotating. */
  readonly rotation?: RotationFlags;
  /**
   * Item icons (data-model §17): a search row's icon key, null = none; absent for match and sibling
   * rows (the match list carries no key: those rows keep the letter tile, the item header asks by id).
   */
  readonly iconKey?: string | null;
  /** F2 (form-fill.md §10.5): a match row's field corrections for the frame's host. */
  readonly corrections?: readonly CorrectionRow[];
}

/** A field correction as the item view lists it. */
export interface CorrectionRow {
  readonly id: string;
  readonly kind: string;
  readonly label: string;
  readonly ordinal: number;
}

function correctionsOf(v: unknown): CorrectionRow[] {
  if (!Array.isArray(v)) return [];
  const out: CorrectionRow[] = [];
  for (const c of v.slice(0, 32)) {
    if (!isObj(c) || !isB64Url(c["id"], 32) || !isStr(c["kind"], 32, 1) || !isObj(c["field"])) continue;
    const f = c["field"];
    out.push({ id: c["id"], kind: c["kind"], label: isStr(f["label"], 128) ? f["label"] : "", ordinal: typeof f["ordinal"] === "number" ? f["ordinal"] : 0 });
  }
  return out;
}

function entryOf(v: unknown): Entry | null {
  if (!isObj(v) || !isB64Url(v["vault_id"], 64) || !isB64Url(v["item_id"], 64) || !isStr(v["title"], 1024)) return null;
  const flags: Record<string, boolean> = {};
  if (isObj(v["flags"])) for (const [k, x] of Object.entries(v["flags"])) if (isBool(x)) flags[k] = x;
  return {
    vaultId: v["vault_id"],
    itemId: v["item_id"],
    title: v["title"],
    username: isStr(v["username"], 1024) ? v["username"] : "",
    flags,
    hasTotp: v["has_totp"] === true,
    sensitive: v["sensitive"] === true,
    storedHost: isStr(v["stored_host"], 1024) ? v["stored_host"] : null,
    rotation: parseRotationFlags(v["rotation"]) ?? NO_ROTATION,
    corrections: correctionsOf(v["field_corrections"]),
  };
}

function entries(v: unknown): Entry[] {
  return Array.isArray(v) ? v.map(entryOf).filter((x): x is Entry => x !== null) : [];
}

export function parseFrames(v: unknown): FrameView[] | null {
  if (!isObj(v) || !Array.isArray(v["frames"])) return null;
  const out: FrameView[] = [];
  for (const f of v["frames"]) {
    if (!isObj(f) || !isStr(f["url"], 8192) || !isStr(f["host"], 1024) || !isStr(f["topHost"], 1024)) return null;
    out.push({
      documentId: isStr(f["documentId"], 64, 1) ? f["documentId"] : null,
      top: f["top"] === true,
      url: f["url"],
      host: f["host"],
      topHost: f["topHost"],
      login: f["login"] === true,
      matches: entries(f["matches"]),
      siblings: entries(f["siblings"]),
    });
  }
  return out;
}

let paired = false;

/** D65: paired mode has no MP here; the desktop app asks for sensitive items itself. */
export function setPairedMode(v: boolean): void {
  paired = v;
}

/** The reason line for a flagged match (url-matching §8: "with the reason shown"). Pure. */
export function reasonFor(e: Entry, f: Pick<FrameView, "host" | "topHost">): string | null {
  const r: string[] = [];
  if (e.flags["copy_only"]) r.push(`${f.host}, inside ${f.topHost}. Copy only.`);
  else if (e.flags["cross_origin_frame"]) r.push(`Fills into a frame from ${f.host}, inside ${f.topHost}.`);
  if (e.flags["insecure_page"]) r.push("This page isn't encrypted (http).");
  if (e.flags["non_unique_host"]) r.push("This address isn't unique to one site.");
  if (e.flags["possibly_framed"]) r.push("This page may be inside another site.");
  if (e.flags["app_unpinned"]) r.push("App not verified.");
  if (e.sensitive) r.push(paired ? "Asks in the desktop app." : "Asks for your master password.");
  return r.length ? r.join(" ") : null;
}

// ---------------------------------------------------------------------------------------------------
// Actions shared by the rows and the item quick view

/** Where an action reports: a row's note, or the quick view's copy status bar. */
export interface Out {
  say(text: string, error?: boolean): void;
  copied(what: string, clearInMs: number): void;
}

/** A row's one-line note as an Out. */
function rowOut(): { node: HTMLElement; out: Out } {
  const node = el("p", { class: "c-hint p-row-note", attrs: { role: "status" } });
  return {
    node,
    out: {
      say: (t, error = false) => {
        node.textContent = t;
        node.classList.toggle("dng", error);
      },
      copied: (what, ms) => {
        node.textContent = `${what} copied · clears in ${Math.round(ms / 1000)} s`;
        node.classList.remove("dng");
      },
    },
  };
}

/** D24: ask for the MP in the popup (standalone), then run `then`. Paired: the desktop app asks. */
export function withReauth(e: Entry, slot: HTMLElement, out: Out, then: () => void): void {
  if (!e.sensitive) {
    then();
    return;
  }
  if (paired) {
    replace(slot);
    out.say("Confirm in the desktop app…");
    then();
    return;
  }
  const mp = el("input", {
    class: "c-input secret",
    attrs: { type: "password", autocomplete: "current-password", "aria-label": "Master password", placeholder: "Master password", "data-testid": "reauth-mp" },
  });
  const close = (): void => replace(slot);
  const go = btn("Continue", "reauth-yes", () => {
    const value = mp.value;
    mp.value = "";
    if (!value) return;
    go.disabled = true;
    out.say("Checking…");
    // The MP leaves as bytes that are zeroed once the message is serialised (P4A-6).
    const mpBytes = secretBytes(value);
    const sent = request({ type: "vault.reauth", vaultId: e.vaultId, itemId: e.itemId, mp: mpBytes });
    wipeBytes(mpBytes);
    void sent.then((r) => {
      setSheet(null);
      replace(slot);
      if (r.ok) {
        out.say("");
        then();
      } else out.say(errorText(r.error), true);
    });
  }, "pri");
  replace(
    slot,
    el(
      "form",
      { class: "c-surf p-sheet", attrs: { "data-testid": "reauth", "aria-label": "Master password" }, on: { submit: (ev) => (ev.preventDefault(), go.click()) } },
      el("p", { class: "p-sheet-p", text: `"${e.title}" is marked sensitive. Enter your master password to use it.` }),
      mp,
      el("div", { class: "c-hstack p-sheet-actions" }, btn("Cancel", "reauth-no", () => (setSheet(null), close()), "quiet"), go),
    ),
  );
  setSheet(close);
  mp.focus();
}

export const FIELD_LABEL: Readonly<Record<CopyField, string>> = { username: "Username", password: "Password", totp: "One-time code" };

/**
 * Copies one field (the offscreen document clears it after 30 s, D22); secrets after the D24 check.
 * Always the item's own fields: an unconfirmed rotation's new password is fill-only, never copied
 * (P6E-6, lead decision 4; rotation-agent M4).
 *
 * Paired, a login that doesn't match the page (D116, form-fill.md §13.5): the desktop app refuses it, so
 * the popup asks first, and the desktop app then asks for an approval of its own. The username needs
 * only this question.
 */
export function copyField(e: Entry, field: CopyField, slot: HTMLElement, out: Out): void {
  const run = (approve = false): void =>
    void request({ type: "vault.copy", vaultId: e.vaultId, itemId: e.itemId, field, ...(approve ? { approve: true as const } : {}) }).then((r) => {
      if (r.ok) out.copied(FIELD_LABEL[field], clearInMsOf(r.result));
      else if (paired && !approve && r.error === "origin_mismatch") askAnyway();
      else out.say(approve && r.error === "origin_mismatch" ? "Not copied: it wasn't approved in the desktop app." : errorText(r.error), true);
    });
  const askAnyway = (): void => {
    out.say("");
    const what = FIELD_LABEL[field].toLowerCase();
    sheet(
      slot,
      ["This login isn't for this page.", field === "username" ? `Copy its ${what} anyway?` : `Copy its ${what} anyway? You approve it in the desktop app. Paste it only where it belongs.`],
      "Copy anyway",
      () => {
        replace(slot);
        if (field !== "username") out.say("Approve it in the desktop app…");
        run(true);
      },
      "copy-anyway",
    );
  };
  if (field === "username") run();
  else withReauth(e, slot, out, () => run());
}

function doFill(e: Entry, documentId: string, mode: FillMode, slot: HTMLElement, out: Out, which: FillWhich = "current"): void {
  withReauth(e, slot, out, () => {
    out.say(paired && e.sensitive ? "Confirm in the desktop app…" : "Filling…");
    // `which` goes along only for the candidate (Phase 6), so an ordinary fill is unchanged.
    const req = { type: "tab.fillFrame", vaultId: e.vaultId, itemId: e.itemId, documentId, mode } as const;
    void request(which === "candidate" ? { ...req, which } : req).then((r) => {
      out.say(r.ok ? "Filled." : errorText(r.error), !r.ok);
      if (r.ok) setTimeout(() => window.close(), 400);
    });
  });
}

/** What the item quick view needs (item.ts). */
export interface ItemRef {
  readonly entry: Entry;
  /** Shown under the title, mono. */
  readonly host: string;
  readonly reason: string | null;
  /** "Fill this page", or null (copy-only, nothing to fill into). Sheets go into `slot`. */
  readonly fill: ((slot: HTMLElement, out: Out) => void) | null;
  /**
   * Phase 6: the "New (unconfirmed)" row's quick view. Its password is fill-only (P6E-6, lead decision
   * 4): the view offers no password copy.
   */
  readonly candidate?: true;
  /**
   * Item icons: the item doesn't match the page in this fill context (a sibling, a search result not
   * saved for the tab's host). Its quick view header keeps the letter tile (security surface).
   */
  readonly nonMatching?: true;
  /** F2: the item matches this frame: the view lists its fixed fields here and offers "Fix fields on this page". */
  readonly teachable?: true;
}

// ---------------------------------------------------------------------------------------------------
// Rows with one selection (board: the selected row carries the action and its Enter hint)

interface RowRec {
  readonly line: HTMLElement;
  readonly open: HTMLButtonElement;
  readonly act: HTMLElement | null;
  readonly primary: (() => void) | null;
  /** The action fills (not a copy, not a sheet): preferred for the first selection. */
  readonly fills: boolean;
}

let rows: RowRec[] = [];
let selected = -1;
/** How many of `rows` are match rows (search results come after them). */
let matchRowCount = 0;
let openItem: (item: ItemRef) => void = () => undefined;
let frames: FrameView[] = [];
let reload: () => void = () => undefined;

function select(i: number, focus = false): void {
  if (i < 0 || i >= rows.length) return;
  selected = i;
  rows.forEach((r, j) => {
    r.line.classList.toggle("sel", j === i);
    if (r.act) r.act.hidden = j !== i;
  });
  if (focus) rows[i]!.open.focus();
}

/** Enter outside a row (the popup body, the search field): runs the selected row's action. */
export function runSelected(): boolean {
  const r = rows[selected];
  if (!r?.primary) return false;
  r.primary();
  return true;
}

/** Focus for the home screen: the selected row, so Enter fills (board); false if there is none. */
export function focusSelected(): boolean {
  const r = rows[selected];
  if (!r) return false;
  r.open.focus();
  return true;
}

function addRow(li: HTMLElement, line: HTMLElement, open: HTMLButtonElement, act: HTMLElement | null, primary: (() => void) | null, item: ItemRef, fills = false): void {
  const i = rows.length;
  rows.push({ line, open, act, primary, fills });
  if (act) act.hidden = true;
  open.addEventListener("click", () => openItem(item));
  open.addEventListener("focus", () => select(i));
  li.addEventListener("mouseenter", () => select(i));
  open.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && ev.repeat) ev.preventDefault();
    else if (ev.key === "Enter" && !ev.altKey && !ev.ctrlKey && !ev.metaKey && !ev.shiftKey && primary) {
      ev.preventDefault();
      primary();
    } else if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      select(Math.min(rows.length - 1, Math.max(0, i + (ev.key === "ArrowDown" ? 1 : -1))), true);
    } else if (ev.key === "ArrowRight") {
      ev.preventDefault();
      openItem(item);
    }
  });
}

/**
 * The icon key a search result row draws with (data-model §17): none for a result not saved for the
 * tab's page in a fill context (its row offers "Fill…" → the TM-R25 warning, a security surface). Pure.
 */
export function searchRowIconKey(key: string | null, nonMatching: boolean): string | null {
  return nonMatching ? null : key;
}

/**
 * The icon key a match row draws with (data-model §17; owner 2026-11-19 rejected letter tiles for the
 * popup's match rows). The match list carries no icon key (it also feeds the in-page UI, which never
 * shows one), so the popup asks `vault.itemIcons` by item and caches the answer under this per-item
 * key for the popup's life (dropped on lock). Sibling rows (TM-R25) never call this. Pure.
 */
export function matchRowIconKey(vaultId: string, itemId: string): string {
  return `item:${vaultId}/${itemId}`;
}

/**
 * The row's open button: avatar, title, mono subtitle. The avatar is the item's icon for a match row
 * and for a search result row with an icon key (data-model §17); sibling rows and search results not
 * saved for the page keep the letter tile.
 */
function rowOpen(e: Entry, sub: string): HTMLButtonElement {
  const tile = avatar(e.title, e.itemId);
  return el(
    "button",
    { class: "p-row-open", attrs: { type: "button", "data-testid": "row-open", title: "Open (→)" } },
    typeof e.iconKey === "string" ? withIcon(tile, { vaultId: e.vaultId, itemId: e.itemId, key: e.iconKey }) : tile,
    el("span", { class: "c-row-text" }, el("span", { class: "c-row-t", text: e.title }), el("span", { class: "c-row-s", text: sub })),
  );
}

function actButton(text: string, testid: string, onClick: () => void, primary: boolean): HTMLButtonElement {
  return btn(text, testid, onClick, primary ? "pri" : "sec", "sm", "Enter");
}

/**
 * The rows of one match: one, or "Current" + "New (unconfirmed)" for an unconfirmed password change
 * (Phase 6). A copy-only match keeps one row: the candidate is fill-only (never copied), and its fill checks
 * refuse a copy-only frame (the UI doesn't route around that, M2).
 */
function matchRows(e: Entry, f: FrameView): HTMLElement[] {
  const choices = e.flags["copy_only"] ? (["current"] as const) : fillChoices(e);
  return choices.length > 1 ? choices.map((w) => matchRow(e, f, w)) : [matchRow(e, f)];
}

function matchRow(e: Entry, f: FrameView, which?: FillWhich): HTMLElement {
  const { node, out } = rowOut();
  const slot = el("div", { class: "p-slot" });
  const reason = reasonFor(e, f);
  let primary: (() => void) | null = null;
  let act: HTMLButtonElement | null = null;
  let fill: ItemRef["fill"] = null;
  const w = which ?? "current";
  if (!e.flags["copy_only"]) {
    if (f.documentId && f.login) {
      const docId = f.documentId;
      fill = (s, o) => doFill(e, docId, "match", s, o, w);
      primary = () => doFill(e, docId, "match", slot, out, w);
      act = actButton("Fill", "fill", primary, true);
    }
  } else {
    // Board: in a cross-origin frame the selected row copies the password instead (D49 copy only).
    primary = () => copyField(e, "password", slot, out);
    act = actButton("Copy password", "copy-password", primary, false);
  }
  const user = e.username || "(no username)";
  // The "New (unconfirmed)" row (Phase 6 rotation) keeps the letter, as its quick view does.
  const open = rowOpen({ ...e, iconKey: w === "candidate" ? null : matchRowIconKey(e.vaultId, e.itemId) }, which ? `${user} · ${WHICH_LABEL[which]}` : user);
  const line = el("div", { class: "c-row p-row" }, open, act);
  const li = el(
    "li",
    { class: "p-item", attrs: { "data-testid": "match", "data-item": e.itemId, ...(which ? { "data-which": which } : {}) } },
    line,
    reason ? el("p", { class: "c-hint p-reason", text: reason }) : null,
    slot,
    node,
  );
  addRow(li, line, open, act, primary, { entry: e, host: f.host, reason, fill, ...(w === "candidate" ? { candidate: true as const } : { teachable: true as const }) }, fill !== null);
  return li;
}

function siblingRow(e: Entry, f: FrameView): HTMLElement {
  const { node, out } = rowOut();
  const slot = el("div", { class: "p-slot" });
  const stored = e.storedHost ?? "another subdomain";
  const fillOnce = (s: HTMLElement, o: Out, docId: string): void =>
    sheet(s, [`This login is for ${stored}. You are on ${f.host}.`, "Fill it here once?"], "Fill once", () => doFill(e, docId, "sibling", s, o), "sibling-sheet");
  const docId = f.documentId && f.login ? f.documentId : null;
  const once = docId ? btn("Fill once…", "fill-once", () => fillOnce(slot, out, docId)) : null;
  const open = rowOpen(e, `${e.username} · ${stored}`);
  open.addEventListener("click", () =>
    openItem({ entry: e, host: stored, reason: `This login is for ${stored}, not ${f.host}.`, fill: docId ? (s, o) => fillOnce(s, o, docId) : null, nonMatching: true }),
  );
  // Not `match`: siblings aren't matches for this page (lists and tests count `match` rows).
  return el("li", { class: "p-item", attrs: { "data-testid": "sibling", "data-item": e.itemId } }, el("div", { class: "c-row p-row sm" }, open, once), slot, node);
}

function siblingsBox(f: FrameView): HTMLElement | null {
  if (!f.siblings.length) return null;
  // Board: "1 login for docs.example.com". One stored host for all → named; else "other subdomains".
  const hosts = new Set(f.siblings.map((e) => e.storedHost));
  const one = hosts.size === 1 ? f.siblings[0]!.storedHost : null;
  const n = f.siblings.length;
  const summary = el(
    "summary",
    { class: "c-dash p-dash" },
    el(
      "span",
      { class: "c-grow" },
      `${n} ${n === 1 ? "login" : "logins"} for `,
      one ? el("span", { class: "c-mono p-dash-host", text: one }) : n === 1 ? "another subdomain" : "other subdomains",
    ),
    el("span", { class: "p-link", text: "Review" }),
  );
  return el("details", { class: "p-siblings", attrs: { "data-testid": "siblings" } }, summary, el("ul", { class: "c-rows" }, ...f.siblings.map((e) => siblingRow(e, f))));
}

/** D49 banner for a cross-origin frame with copy-only matches; the button acts on the selected one. */
function frameBanner(f: FrameView, which: () => Entry | null): HTMLElement | null {
  if (f.top || !f.documentId || !f.matches.some((e) => e.flags["copy_only"])) return null;
  const docId = f.documentId;
  const slot = el("div", { class: "p-slot" });
  const { node, out } = rowOut();
  const allow = btn(`Allow filling in ${f.host}…`, "allow-frame", () => {
    const e = which();
    if (!e) return;
    sheet(
      slot,
      [`Allow filling ${f.host} when it is inside ${f.topHost}?`, `"${e.title}" will then fill in ${new URL(f.url).origin} on every page of ${f.topHost}'s site. Only allow this for a sign-in frame you trust.`],
      "Allow",
      // A sensitive (D24) item: the MP first, in both modes (lead decision 2026-11-17; paired, the
      // desktop app asks).
      () =>
        withReauth(e, slot, out, () => {
          out.say(paired && e.sensitive ? "Confirm in the desktop app…" : "Saving…");
          void request({ type: "tab.allowFrame", vaultId: e.vaultId, itemId: e.itemId, documentId: docId }).then((r) => {
            replace(slot);
            if (r.ok) reload();
            else out.say(errorText(r.error), true);
          });
        }),
      "allow-sheet",
    );
  });
  allow.classList.add("p-ban-btn");
  return el(
    "div",
    { class: "c-ban att p-ban", attrs: { "data-testid": "frame-banner" } },
    el(
      "div",
      { class: "c-ban-body" },
      el("span", { class: "c-ban-t" }, el("span", { class: "c-shape att", attrs: { "aria-hidden": "true" } }), el("span", {}, "Login form is in a frame from ", el("span", { class: "c-mono", text: f.host }))),
      el("span", { text: "Copy only: filling into another site's frame isn't allowed unless the item lists that origin." }),
      el("div", {}, allow),
      slot,
      node,
    ),
  );
}

function frameSection(f: FrameView, many: boolean): HTMLElement | null {
  if (!f.top && f.matches.length === 0 && f.siblings.length === 0) return null;
  const first = rows.length;
  const items = f.matches.flatMap((e) => matchRows(e, f));
  // The entry of each row (an unconfirmed item has two rows, Phase 6).
  const rowEntries = f.matches.flatMap((e) => (e.flags["copy_only"] ? [e] : fillChoices(e).map(() => e)));
  const which = (): Entry | null => {
    // The selected row if it is one of this frame's copy-only matches, else its first copy-only match.
    const i = selected - first;
    const sel = i >= 0 && i < rowEntries.length ? rowEntries[i]! : null;
    return sel?.flags["copy_only"] ? sel : (f.matches.find((e) => e.flags["copy_only"]) ?? null);
  };
  const label = f.top ? (many ? `Matches on ${f.host}` : "Matches") : `Matches in ${f.host}`;
  return el(
    "section",
    { class: "p-frame", attrs: { "data-testid": f.top ? "frame-top" : "frame-sub", "data-host": f.host } },
    frameBanner(f, which),
    el("h2", { class: "c-label p-sec", text: f.matches.length ? `${label} · ${f.matches.length}` : label }),
    items.length
      ? el("ul", { class: "c-rows p-list", attrs: { "aria-label": label } }, ...items)
      : f.top
        ? el("p", { class: "c-hint p-empty", text: "No logins for this page." })
        : null,
    siblingsBox(f),
  );
}

/** Loads and renders the matches for the active tab into `box`; `open` shows the item quick view. */
export function renderMatches(box: HTMLElement, open: (item: ItemRef) => void, then: () => void): void {
  openItem = open;
  reload = () => renderMatches(box, open, then);
  rows = [];
  selected = -1;
  matchRowCount = 0;
  void request({ type: "tab.frames" }).then((r) => {
    const fs = r.ok ? parseFrames(r.result) : null;
    rows = [];
    selected = -1;
    if (!fs) {
      frames = [];
      matchRowCount = 0;
      replace(box, note(errorText(r.ok ? "bad_reply" : r.error)));
      then();
      return;
    }
    frames = fs;
    const many = fs.filter((f) => f.matches.length || f.siblings.length).length > 1;
    replace(box, ...fs.map((f) => frameSection(f, many)));
    matchRowCount = rows.length;
    // The first row that fills where the login form is (a top page without one may still list
    // matches, e.g. above a sign-in frame); else the first row.
    select(Math.max(0, rows.findIndex((x) => x.fills)));
    then();
  });
}

/** Drops the search result rows from the selection list (they're about to be replaced). */
function dropResults(): void {
  rows = rows.slice(0, matchRowCount);
  if (selected >= rows.length) selected = rows.length - 1;
  if (selected >= 0) select(selected);
}

/** Search results; the first one is selected (Enter runs its action). */
function searchList(items: unknown[]): HTMLElement {
  dropResults();
  const first = rows.length;
  const top = frames.find((f) => f.top) ?? null;
  const lis: HTMLElement[] = [];
  for (const v of items) {
    const parsed = entryOf({ ...(isObj(v) ? v : {}), flags: {} });
    if (!parsed) continue;
    const e: Entry = { ...parsed, iconKey: iconKeyOf(isObj(v) ? v["icon"] : null) };
    const hosts = isObj(v) && Array.isArray(v["hosts"]) ? v["hosts"].filter((h): h is string => isStr(h, 1024)) : [];
    const { node, out } = rowOut();
    const slot = el("div", { class: "p-slot" });
    let primary: (() => void) | null = null;
    let act: HTMLButtonElement | null = null;
    let fill: ItemRef["fill"] = null;
    const matching = top?.matches.find((m) => m.itemId === e.itemId && m.vaultId === e.vaultId);
    if (top?.documentId && top.login) {
      const docId = top.documentId;
      if (matching && !matching.flags["copy_only"]) {
        fill = (s, o) => doFill(e, docId, "match", s, o);
        primary = () => doFill(e, docId, "match", slot, out);
        act = actButton("Fill", "fill", primary, true);
      } else if (top.url.startsWith("https:") && !paired) {
        // D65: no manual fill of a non-matching login in paired mode ("open the desktop app").
        const manual = (s: HTMLElement, o: Out): void =>
          sheet(
            s,
            [`This login is not for ${top.host}.`, `It is saved for ${hosts.join(", ") || "another site"}. Filling it here could hand it to the wrong site. Fill anyway?`],
            "Fill anyway",
            () => doFill(e, docId, "manual", s, o),
            "manual-sheet",
          );
        fill = manual;
        primary = () => manual(slot, out);
        act = actButton("Fill…", "fill-manual", primary, false);
      }
    }
    const user = e.username || "(no username)";
    const nonMatching = !matching && top !== null;
    // A result not saved for this page sits above "Fill anyway?": its row keeps the letter too.
    const open = rowOpen({ ...e, iconKey: searchRowIconKey(e.iconKey ?? null, nonMatching) }, hosts[0] ? `${user} · ${hosts[0]}` : user);
    const line = el("div", { class: "c-row p-row" }, open, act);
    const li = el("li", { class: "p-item", attrs: { "data-testid": "result", "data-item": e.itemId } }, line, slot, node);
    addRow(li, line, open, act, primary, { entry: e, host: hosts.join(", "), reason: nonMatching ? `Not saved for ${top!.host}.` : null, fill, ...(nonMatching ? { nonMatching: true as const } : {}) });
    lis.push(li);
  }
  if (rows.length > first) select(first);
  return lis.length
    ? el("div", {}, el("h2", { class: "c-label p-sec", text: `Results · ${lis.length}` }), el("ul", { class: "c-rows p-list", attrs: { "aria-label": "Results" } }, ...lis))
    : el("p", { class: "c-hint p-empty", text: "Nothing found." });
}

export interface Search {
  readonly field: HTMLElement;
  readonly input: HTMLInputElement;
  readonly results: HTMLElement;
  /** Runs the current query (after the matches loaded, so results come after the match rows). */
  run(): void;
}

/** The search field (board: icon, "Search all items", the "/" hint) and its results section. */
export function searchBox(initial: string, onQuery: (q: string) => void): Search {
  const input = el("input", {
    class: "p-search-input",
    attrs: { type: "search", placeholder: "Search all items", "aria-label": "Search all items", "aria-keyshortcuts": "/", "data-testid": "search", autocomplete: "off" },
  });
  input.value = initial;
  const results = el("section", { attrs: { "aria-label": "Search results" } });
  let seq = 0;
  /** The results shown are for the current query (Enter waits for them, else it would run a match). */
  let current = true;
  const run = (): void => {
    const q = input.value.trim();
    onQuery(input.value);
    const mine = ++seq;
    current = !q;
    if (!q) {
      dropResults();
      replace(results);
      return;
    }
    void request({ type: "vault.search", query: q }).then((r) => {
      if (mine !== seq) return;
      current = true;
      replace(results, r.ok && Array.isArray(r.result) ? searchList(r.result) : note(errorText(r.ok ? "bad_reply" : r.error), "danger"));
    });
  };
  input.addEventListener("input", run);
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.altKey && !ev.ctrlKey && !ev.metaKey) {
      ev.preventDefault();
      if (!ev.repeat && current) runSelected();
    } else if (ev.key === "ArrowDown" && rows.length) {
      ev.preventDefault();
      select(Math.max(0, selected), true);
    }
  });
  const field = el("label", { class: "p-search" }, icon(ICON.search, 15), input, kbd("/"));
  return { field, input, results, run };
}
