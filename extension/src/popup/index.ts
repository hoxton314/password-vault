// Toolbar popup, design v3 (board 14 E-Popup, 380 × 600): a header (key mark, "THIS TAB" + the tab's
// host, the status chip, Lock), one screen, and a footer ("Generate Alt+G", "Open desktop app" when
// paired; lead decisions 4 and 6). Screens: not set up · locked (standalone: the MP, BRIEF-P4 decision
// 1; paired: unlock in the desktop app, D65) · re-enrol / server / desktop-app problems · the unlocked
// home (matches, siblings, search; matches.ts) · item quick view (item.ts) · generator (generator.ts).
// Keys: Enter runs the selected row's action, "/" focuses search, Alt+G opens the generator, Alt+U/P/T
// copy in the quick view, Esc closes a sheet, then goes back. DOM via createElement/textContent only.

import * as platform from "../platform/index.js";
import { request } from "../shared/client.js";
import { BUILD } from "../shared/config.js";
import { PATHS } from "../shared/constants.js";
import { el, errorText, replace } from "../shared/dom.js";
import { markSvg } from "../shared/mark.js";
import { type StateView, parseStateView, secretBytes, wipeBytes } from "../shared/messages.js";
import { type ActionsBoard, ActionsCache, actionViews, bodyText, leadText, noticeBody, noticeLead, noticeViews } from "../shared/actions.js";
import { serverIdentityText } from "../shared/server-identity.js";
import { generatorView } from "./generator.js";
import { isGenerateKey, itemView } from "./item.js";
import { type ItemRef, focusSelected, renderMatches, runSelected, searchBox, setPairedMode } from "./matches.js";
import { dropIcons } from "./icons.js";
import { notRecognised, pairedLine, pairedLocked, switchOffer, unpairButton } from "./paired.js";
import { rotationEntry } from "./rotation.js";
import { missedPanel, neverPanel, pendingSavePanel } from "./save.js";
import { identityPanels } from "./identities.js";
import { cardPanels } from "./cards.js";
import { recipePanels } from "./recipes.js";
import { themeRow } from "./theme.js";
import { pasteView } from "./paste.js";
import { STORAGE } from "../shared/constants.js";
import { type Problem, chipFor, tabHostOf } from "./status.js";
import { ICON, btn, closeSheet, icon, kbd, note, popupErrorText, setSheet, shape } from "./ui.js";

const root = document.getElementById("root")!;

let view: StateView | null = null;
let tabHost: string | null = null;
let screen: "home" | "item" | "gen" | "paste" | "other" = "other";
/** D72: the unlocked popup's tab, "Logins" (home) or "Paste". */
let tab: "logins" | "paste" = "logins";
let current: { dispose(): void; key?(e: KeyboardEvent): boolean } | null = null;
let search: HTMLInputElement | null = null;
/** The home search query, kept while the quick view or generator is open. */
let query = "";

type Child = Node | null | false;

interface Frame {
  readonly state: string;
  readonly problem?: Problem;
  readonly body: Child[];
  readonly attrs?: Record<string, string>;
}

function setCurrent(c: typeof current): void {
  current?.dispose();
  current = c;
  setSheet(null);
}

function header(v: StateView | null, problem: Problem): HTMLElement {
  const unlocked = v?.state === "unlocked";
  const chip = chipFor(v, problem);
  const mark = markSvg({ size: 20, outline: !unlocked });
  mark.setAttribute("class", unlocked ? "p-mark" : "p-mark off");
  return el(
    "header",
    { class: "p-head" },
    mark,
    el(
      "span",
      { class: "p-tab" },
      el("span", { class: "p-tab-l", text: "THIS TAB" }),
      el("span", { class: "p-tab-h", text: tabHost ?? "No web page", attrs: { "data-testid": "tab-host" } }),
    ),
    el("span", { class: `c-chip ${chip.tone}`, attrs: { "data-testid": "status-chip" } }, shape(chip.tone), el("span", { text: chip.text })),
    unlocked
      ? el("button", { class: "p-icon-btn", attrs: { type: "button", "aria-label": "Lock", title: "Lock", "data-testid": "lock" }, on: { click: () => void doLock() } }, icon(ICON.lock, 16, 1.6))
      : null,
  );
}

function footer(v: StateView): HTMLElement {
  const msg = el("p", { class: "c-hint p-foot-note", attrs: { role: "status", "data-testid": "footer-note" } });
  msg.hidden = true;
  const say = (t: string, error = false): void => {
    msg.hidden = !t;
    msg.textContent = t;
    msg.classList.toggle("dng", error);
  };
  const gen = el(
    "button",
    { class: "p-foot-btn", attrs: { type: "button", "data-testid": "footer-generate", "aria-keyshortcuts": "Alt+G" }, on: { click: openGenerator } },
    el("span", { text: "Generate" }),
    el("span", { class: "p-foot-k", text: "Alt+G", attrs: { "aria-hidden": "true" } }),
  );
  // Decision 6: paired only. The daemon opens or focuses its vault window; nothing comes back.
  const open =
    v.mode === "paired"
      ? el("button", {
          class: "p-foot-btn",
          text: "Open desktop app",
          attrs: { type: "button", "data-testid": "open-app" },
          on: {
            click: () => {
              say("Opening Password Vault…");
              void request({ type: "desktop.open" }).then((r) => {
                if (r.ok) say("Password Vault is opening on this computer.");
                // `busy`: asked again within 2 s; the first request is already opening it.
                else if (r.error !== "busy") say(popupErrorText(r.error), true);
              });
            },
          },
        })
      : null;
  return el("footer", { class: `p-foot${open ? "" : " one"}` }, msg, gen, open);
}

function alertBanner(v: StateView): HTMLElement | null {
  if (!v.alert) return null;
  return el(
    "div",
    { class: "c-ban dng p-ban", attrs: { role: "alert" } },
    el(
      "div",
      { class: "c-ban-body" },
      el("span", { class: "c-ban-t" }, shape("dng"), el("span", { text: errorText(v.alert) })),
      el("div", {}, btn("Dismiss", "alert-dismiss", () => void dismissAlert())),
    ),
  );
}

/** One cache per popup open: re-renders reuse the last list (see {@link ActionsCache}). */
const actionsCache = new ActionsCache<ActionsBoard>(async () => {
  const r = await request({ type: "account.actions" });
  if (!r.ok || !isObjWith(r.result)) return null;
  // The offscreen document parsed them and cleaned their text with the core (WASM
  // `cleanDisplayText`); the popup has no WASM, so it only checks their shape.
  const actions = actionViews(r.result["actions"]);
  // Paired mode and Strict builds answer without notices: none to show.
  const notices = r.result["notices"] === undefined ? [] : noticeViews(r.result["notices"]);
  return actions && notices ? { actions, notices } : null;
});

/**
 * Keyless mode (api.md §19.2, IP-8): the account's open delayed actions as read-only banners. The
 * extension never cancels (crypto §26.2): each banner says where it can be stopped. Empty in a build
 * without keyless mode (no request is made) and in paired mode (the desktop app shows its own).
 * Asked once per popup open, again after a state change, and at most every 30 s otherwise.
 */
function actionBanners(): HTMLElement {
  const box = el("div", { class: "p-actions", attrs: { "data-testid": "action-banners" } });
  const v = view;
  const { list, fresh } = actionsCache.get(`${v?.state ?? ""}|${v?.mode ?? ""}|${v?.username ?? ""}`);
  const fill = (b: ActionsBoard): void => {
    const now = Date.now();
    box.replaceChildren(
      ...b.actions.map((a) =>
        el(
          "div",
          { class: "c-ban dng p-ban", attrs: { role: "status", "data-testid": "action-banner", "data-kind": a.kind } },
          el(
            "div",
            { class: "c-ban-body" },
            el("span", { class: "c-ban-t" }, shape("dng"), el("span", { text: leadText(a.kind) })),
            el("span", { text: bodyText(a, now) }),
          ),
        ),
      ),
      // D89 (IP-9 L7): ended actions worth a notice, as the desktop app shows them.
      ...b.notices.map((n) =>
        el(
          "div",
          { class: "c-ban att p-ban", attrs: { role: "status", "data-testid": "action-notice", "data-reason": n.endReason } },
          el(
            "div",
            { class: "c-ban-body" },
            el("span", { class: "c-ban-t" }, shape("att"), el("span", { text: noticeLead(n) })),
            el("span", { text: noticeBody(n) }),
          ),
        ),
      ),
    );
  };
  if (list) fill(list);
  if (fresh)
    void fresh.then((l) => {
      if (l && box.isConnected) fill(l);
    });
  return box;
}

function isObjWith(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Draws header + screen (+ footer when unlocked, as the board). */
function frame(f: Frame): HTMLElement {
  const v = view;
  const main = el("main", { class: "p-body", attrs: { "data-state": f.state, ...(f.attrs ?? {}) } }, v ? alertBanner(v) : null, ...f.body);
  replace(root, header(v, f.problem ?? null), main, v?.state === "unlocked" ? footer(v) : null);
  return main;
}

async function load(): Promise<void> {
  const [r, active, wanted] = await Promise.all([
    request({ type: "state.get" }),
    platform.activeTab().catch(() => undefined),
    platform.sessionStorage.get(STORAGE.popupTab).catch(() => undefined),
  ]);
  tabHost = tabHostOf(active?.url);
  // D72: a notification's Open (or popup.html#paste) opens on the Paste tab.
  if (wanted === "paste" || location.hash === "#paste") {
    tab = "paste";
    if (wanted !== undefined) void platform.sessionStorage.remove(STORAGE.popupTab).catch(() => undefined);
  }
  const v = r.ok ? parseStateView(r.result) : null;
  if (!v) {
    view = null;
    frame({ state: "error", body: [note(errorText(r.ok ? "bad_reply" : r.error), "danger")] });
    return;
  }
  render(v);
}

/** Renders a view, then an optional note under it (D65 unpair). */
function rerender(v: StateView, n: string | null): void {
  render(v);
  if (n) root.querySelector("main")?.append(note(n, "muted", "popup-note"));
}

function render(v: StateView): void {
  view = v;
  setPairedMode(v.mode === "paired");
  setCurrent(null);
  screen = "other";
  search = null;
  switch (v.state) {
    case "no_device":
      dropIcons();
      renderNotSetUp();
      return;
    case "locked":
    case "unlocking":
      // Item icons live only while unlocked (data-model §17: RAM, dropped on lock).
      dropIcons();
      if (v.mode === "paired") {
        if (v.desktopLink === "not_recognised") {
          frame({ state: "locked", attrs: { "data-mode": "paired" }, body: [el("div", { class: "p-pad p-stack" }, ...notRecognised(v, rerender))] });
          return;
        }
        // D65: no MP field when paired; unlock in the desktop app.
        const p = pairedLocked(v, rerender);
        frame({ state: "locked", attrs: { "data-mode": "paired" }, body: [el("div", { class: "p-pad p-stack" }, ...p.nodes)] });
        p.focus.focus();
      } else if (v.reenrol) renderProblem("reenrol");
      else renderLocked();
      return;
    case "unlocked":
      renderHome();
      return;
  }
}

// ---------------------------------------------------------------------------------------------------
// Not set up

function renderNotSetUp(): void {
  const open = (path: string): void => void platform.openExtensionTab(path).then(() => window.close());
  const card = (testid: string, title: string, text: string, rec: boolean, path: string): HTMLButtonElement =>
    el(
      "button",
      { class: `c-card${rec ? " rec" : ""} p-card`, attrs: { type: "button", "data-testid": testid }, on: { click: () => open(path) } },
      el("span", { class: "p-card-top" }, el("b", { class: rec ? "p-card-t rec" : "p-card-t", text: title }), rec ? el("span", { class: "p-rec", text: "RECOMMENDED" }) : null),
      el("span", { class: "p-card-s", text }),
    );
  const own = card("setup", "Set up on its own", "Username, master password and a security key. For a computer without the app.", false, PATHS.setup);
  const lead = el("p", { class: "p-text", text: "Setting up needs your username, master password and a security key." });
  const caption = el("p", { class: "c-hint p-bottom", text: "It opens a setup tab." });
  const cards = el("div", { class: "p-stack" }, own);
  frame({ state: "no_device", body: [el("div", { class: "p-pad p-stack p-expand" }, el("h1", { class: "p-h", text: "Set up this browser" }), lead, cards, caption)] });
  // The desktop app as the recommended way, only when one answers on native messaging (D65 first run;
  // the setup tab offers the same choice).
  void request({ type: "native.probe" }).then((r) => {
    const d = r.ok && typeof r.result === "object" && r.result !== null ? (r.result as Record<string, unknown>)["desktop"] : null;
    if (d !== "v2" && d !== "not_running") return;
    cards.prepend(card("setup-desktop", "Use the desktop app on this computer", "Pair once with two short codes. Unlocking, passkeys and approvals then happen in the desktop app.", true, `${PATHS.setup}#pair`));
    lead.textContent = "Pick one. You can switch later.";
    caption.textContent = "Both open a setup tab.";
  });
}

// ---------------------------------------------------------------------------------------------------
// Standalone locked, and the problem screens

function renderLocked(): void {
  const mp = el("input", {
    class: "c-input secret",
    attrs: { id: "mp", type: "password", autocomplete: "current-password", "data-testid": "mp" },
  });
  const msg = el("div", { class: "p-msg" });
  const button = el("button", { class: "c-btn pri p-end", attrs: { type: "submit", "data-testid": "unlock", "aria-keyshortcuts": "Enter" } }, el("span", { text: "Unlock" }), kbd("Enter"));
  const form = el(
    "form",
    { class: "p-pad p-stack", attrs: { "data-state": "locked", "aria-label": "Unlock" } },
    el("h1", { class: "p-h", text: "Locked" }),
    el("p", { class: "p-text c-muted", text: "This browser, set up on its own" }),
    el("label", { class: "c-field-l", text: "Master password", attrs: { for: "mp" } }),
    mp,
    button,
    msg,
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const value = mp.value;
    mp.value = "";
    if (!value) return;
    button.disabled = true;
    replace(msg, note("Unlocking… (this takes a few seconds)"));
    // The MP leaves as bytes that are zeroed once the message is serialised (P4A-6).
    const mpBytes = secretBytes(value);
    const sent = request({ type: "unlock", mp: mpBytes });
    wipeBytes(mpBytes);
    void sent.then((r) => {
      button.disabled = false;
      if (r.ok) {
        const v = parseStateView(r.result);
        if (v) render(v);
        else void load();
      } else if (r.error === "transport") {
        renderProblem("server");
      } else if (r.error === "reenrol_required") {
        renderProblem("reenrol");
      } else {
        replace(msg, note(errorText(r.error), "danger", "unlock-error"));
        mp.focus();
      }
    });
  });
  frame({ state: "locked", body: [form, el("div", { class: "p-pad p-meta" }, switchOffer())] });
  mp.focus();
}

function renderProblem(kind: "server" | "reenrol"): void {
  const server = kind === "server";
  const host = new URL(BUILD.apiBase).host;
  const action = server
    ? btn("Try again", "try-again", () => renderLocked(), "sec", "")
    : btn("Set up again", "reenrol", () => void platform.openExtensionTab(PATHS.setup).then(() => window.close()), "pri", "");
  frame({
    state: "locked",
    problem: kind,
    body: [
      el(
        "div",
        { class: "p-pad p-stack", attrs: { "data-testid": "problem", "data-problem": kind } },
        el("h1", { class: `p-h ${server ? "p-h-dng" : "p-h-att"}` }, shape(server ? "dng" : "att"), el("span", { text: server ? "Can't reach the server" : "Set up this browser again" })),
        el("p", {
          class: "p-text",
          text: server ? `${host} isn't answering, so the vault can't open.` : "Its device key is from an older version or was removed, so it can no longer open the vault.",
        }),
        el(
          "ul",
          { class: "p-list-help" },
          ...(server
            ? ["Is Tailscale up on this computer?", "Is the server running?"]
            : ["Your items are safe on the server.", "Set it up again, or pair it with the desktop app."]
          ).map((t) => el("li", { text: t })),
        ),
        el("div", {}, action),
      ),
      server ? null : el("div", { class: "p-pad p-meta" }, switchOffer()),
    ],
  });
  action.focus();
}

// ---------------------------------------------------------------------------------------------------
// Unlocked: home, item quick view, generator

/** P4B-9: TM-R47's screen-lock follow is an unauthenticated hint (TM-R42 pairing deferred): say whether it's on. */
function nativeText(v: StateView): string {
  return `Lock follows the Linux session: ${v.nativeLock === "connected" ? "connected" : "not connected"}`;
}

/** D72: the unlocked popup's two tabs, Logins (the home list) and Paste (paste.ts). */
function tabBar(active: "logins" | "paste"): HTMLElement {
  const b = (id: "logins" | "paste", label: string): HTMLButtonElement =>
    el("button", {
      class: "p-seg-btn",
      text: label,
      attrs: { type: "button", role: "tab", "aria-selected": String(active === id), "aria-pressed": String(active === id), "data-testid": `tab-${id}` },
      on: {
        click: () => {
          if (tab === id) return;
          tab = id;
          if (id === "paste") renderPaste();
          else renderHome();
        },
      },
    });
  return el("div", { class: "p-tabs", attrs: { role: "tablist" } }, el("div", { class: "p-seg" }, b("logins", "Logins"), b("paste", "Paste")));
}

function renderPaste(): void {
  const v = view!;
  screen = "paste";
  tab = "paste";
  const pv = pasteView(v.mode === "paired" ? "paired" : "standalone");
  setCurrent(pv);
  frame({ state: "unlocked", attrs: { "data-view": "paste" }, body: [tabBar("paste"), pv.node] });
  pv.focus();
}

function renderHome(): void {
  const v = view!;
  if (tab === "paste") {
    renderPaste();
    return;
  }
  setCurrent(null);
  screen = "home";
  const matchesBox = el("section", { class: "p-matches", attrs: { "aria-label": "Logins for this page" } }, note("Loading…"));
  const s = searchBox(query, (q) => (query = q));
  search = s.input;
  const nativeLine = v.mode === "paired" ? null : el("p", { class: "c-hint p-meta-line", text: nativeText(v), attrs: { "data-testid": "native-lock" } });
  const meta = el(
    "div",
    { class: "p-meta" },
    v.mode === "paired" ? pairedLine(v) : el("p", { class: "c-hint p-meta-line", text: `Signed in as ${v.username ?? ""}` }),
    nativeLine,
    // api.md §21.3: how this build checks the server (a pin, or DNS + Web PKI only). Standalone only:
    // paired, the desktop app talks to the server.
    v.mode === "paired" ? null : el("p", { class: "c-hint p-meta-line", text: serverIdentityText(BUILD), attrs: { "data-testid": "server-identity" } }),
    themeRow(),
    v.mode === "paired" ? unpairButton(rerender) : switchOffer(),
  );
  frame({ state: "unlocked", attrs: { "data-view": "home" }, body: [tabBar("logins"), actionBanners(), rotationEntry(), pendingSavePanel(), missedPanel(), neverPanel(), ...identityPanels(), ...cardPanels(), ...recipePanels(), matchesBox, el("div", { class: "p-search-wrap" }, s.field), s.results, meta] });
  if (nativeLine) {
    // The native host answers a moment after an unlock: look again once.
    setTimeout(() => {
      void request({ type: "state.get" }).then((r) => {
        const x = r.ok ? parseStateView(r.result) : null;
        if (x) nativeLine.textContent = nativeText(x);
      });
    }, 1_500);
  }
  // Per-frame matches with fill, copy-only/allow, siblings and D24 re-prompts (matches.ts).
  renderMatches(matchesBox, openItem, () => {
    if (screen !== "home" || search !== s.input) return;
    if (query.trim()) s.run();
    if (document.activeElement === document.body || document.activeElement === null) {
      if (!focusSelected()) s.input.focus();
    }
  });
}

function openItem(item: ItemRef): void {
  screen = "item";
  const iv = itemView(item, back);
  setCurrent(iv);
  frame({ state: "unlocked", attrs: { "data-view": "item" }, body: [iv.node] });
  iv.focus();
}

function openGenerator(): void {
  if (view?.state !== "unlocked" || screen === "gen") return;
  screen = "gen";
  const gv = generatorView(back);
  setCurrent(gv);
  frame({ state: "unlocked", attrs: { "data-view": "generator" }, body: [gv.node] });
  gv.focus();
}

function back(): void {
  if (view?.state === "unlocked") {
    tab = "logins";
    renderHome();
  }
}

async function doLock(): Promise<void> {
  const r = await request({ type: "lock" });
  const v = r.ok ? parseStateView(r.result) : null;
  if (v) render(v);
  else void load();
}

async function dismissAlert(): Promise<void> {
  const r = await request({ type: "alert.dismiss" });
  const v = r.ok ? parseStateView(r.result) : null;
  if (v) render(v);
}

// ---------------------------------------------------------------------------------------------------
// Keys (board: Enter fills the selected match, "/" search; decision 4: Alt+G, Alt+U/P/T)

function typing(t: EventTarget | null): boolean {
  return t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement || t instanceof HTMLSelectElement;
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (closeSheet() || (view?.state === "unlocked" && screen !== "home" && (back(), true))) e.preventDefault();
    return;
  }
  if (view?.state !== "unlocked") return;
  if (isGenerateKey(e)) {
    e.preventDefault();
    openGenerator();
    return;
  }
  if (current?.key?.(e)) {
    e.preventDefault();
    return;
  }
  if (screen !== "home") return;
  const plain = !e.altKey && !e.ctrlKey && !e.metaKey;
  // The home's keys never act from the Paste tab.
  if (e.key === "/" && plain && !typing(e.target) && search) {
    e.preventDefault();
    search.focus();
  } else if (e.key === "Enter" && plain && !e.repeat && (e.target === document.body || e.target === null)) {
    if (runSelected()) e.preventDefault();
  }
});

void load();
