// Submit capture for the save/update prompt, the save bar, and the generator's in-page fill
// (content script side; BRIEF-P4 save agent).
//
// Capture: a form `submit`, Enter in a field, a click on a submit-like control, or (fetch-driven
// logins) a password field that disappears after the page made a fetch/XHR. The fields are read in
// the frame they're in and sent as `content.saveCapture`; the service worker takes the frame URL from
// the browser (`sender.url`) and ignores cross-origin frames. Nothing is sent when the password is
// empty, when it is a vault fill left unchanged (`markFilled`), or when it repeats the last capture.
//
// Only user actions count (P4A-2): the triggering submit/click/Enter must be a trusted event (a submit
// also needs the page's transient user activation), and a password counts only if the user typed it
// or we filled it (provenance.ts): a value set by script reads as empty. Otherwise a page could submit
// its own guesses and learn from the bar whether one equals the stored password.
//
// The save bar is an extension-origin iframe (notify.html, web-accessible with use_dynamic_url) in a
// closed shadow root at the top of the top frame. The page only ever sees a boolean ("a save is
// pending"); the iframe gets its context from the service worker after redeeming a one-time token
// that we post into it (DC-7).

import * as platform from "../platform/index.js";
import {
  NOTIFY_H,
  NOTIFY_MOVED_MESSAGE,
  NOTIFY_W,
  NOTIFY_PATH,
  NOTIFY_TOKEN_MESSAGE,
  parseGeneratedApply,
  parseSaveBarClose,
  parseSavePing,
} from "../notify/protocol.js";
import { type ContentRequest, parseReply } from "../shared/messages.js";
import { parseTheme } from "../shared/theme.js";
import { isObj, isStr } from "../shared/validate.js";
import { classes } from "./classify.js";
import { detectFields, isShown } from "./detect.js";
import { guardHost, lockHost, pageStyleOk, registerOwnUi, showOnTop, watchTopLayer } from "./in-page-guard.js";
import { cornerBox, cornerCss, frameBoxCss, rootZoom, setInPageTheme, visibleView } from "./in-page-style.js";
import { isFilledUnchanged, isTrustedValue, markGenerated, trackProvenance } from "./provenance.js";
import { type Captured, type ClickInfo, type FieldInfo, isSubmitLike, pickCredentials } from "./save-heuristics.js";
import { captureIdentity } from "./identity.js";
import { captureCard } from "./card.js";

const isTop = window === window.top;

async function ask(req: ContentRequest): Promise<unknown> {
  try {
    const r = parseReply(await platform.sendMessage(req));
    return r?.ok ? r.result : null;
  } catch {
    return null;
  }
}

export { markFilled } from "./provenance.js";

// ---------------------------------------------------------------------------------------------------
// Reading fields

const TEXT_TYPES = new Set(["text", "email", "tel", ""]);

function describe(i: HTMLInputElement): FieldInfo | null {
  const t = i.type.toLowerCase();
  const autocomplete = (i.getAttribute("autocomplete") ?? "").toLowerCase();
  const shown = isShown(i);
  let kind: FieldInfo["kind"];
  if (t === "password") kind = "password";
  else if (TEXT_TYPES.has(t)) kind = !shown && /\busername\b/.test(autocomplete) ? "hidden-username" : "text";
  else if (t === "hidden" && /\busername\b/.test(autocomplete)) kind = "hidden-username";
  else return null;
  // P4A-2: a password the page set by script reads as empty.
  const value = kind === "password" && !isTrustedValue(i) ? "" : i.value;
  // The classifier's last answer (form-fill.md §7.3); null = not classified (autocomplete + structure).
  return { kind, autocomplete, role: classes.typeOf(i), value, shown, filledUnchanged: isFilledUnchanged(i) };
}

function fieldsIn(scope: ParentNode): { infos: FieldInfo[]; inputs: HTMLInputElement[] } {
  const infos: FieldInfo[] = [];
  const inputs: HTMLInputElement[] = [];
  for (const i of Array.from(scope.querySelectorAll("input"))) {
    const f = describe(i);
    if (f) {
      infos.push(f);
      inputs.push(i);
    }
  }
  return { infos, inputs };
}

function scopeOf(e: Element | null): ParentNode {
  return (e instanceof HTMLInputElement || e instanceof HTMLButtonElement ? e.form : null) ?? e?.closest("form") ?? document;
}

// ---------------------------------------------------------------------------------------------------
// Capture

let lastKey = "";
let lastAt = 0;

function send(c: Captured | null): void {
  if (!c) return;
  const key = `${c.username}\n${c.password}`;
  const now = Date.now();
  if (key === lastKey && now - lastAt < 10_000) return;
  lastKey = key;
  lastAt = now;
  void ask({ type: "content.saveCapture", username: c.username, password: c.password, ...(c.kind === "login" ? {} : { fresh: true as const }) }).then((r) => {
    const action = isObj(r) && isStr(r["action"], 16) ? r["action"] : null;
    // A full navigation usually follows a submit and the new page shows the bar; if this page is
    // still here shortly after (SPA login), show it here.
    if (isTop && (action === "new" || action === "update" || action === "locked")) {
      setTimeout(() => void checkPending(), 1_500);
    }
  });
}

function captureFrom(scope: ParentNode): void {
  send(pickCredentials(fieldsIn(scope).infos));
}

/** Last state of a typed-in password field, for fetch-driven logins where the field just goes away. */
let snapshot: { pw: HTMLInputElement; captured: Captured | null; at: number } | null = null;

function takeSnapshot(target: HTMLInputElement): void {
  const scope = scopeOf(target);
  const { infos, inputs } = fieldsIn(scope);
  const pw = inputs.find((i) => i.type === "password" && isTrustedValue(i));
  if (!pw) {
    snapshot = null;
    return;
  }
  snapshot = { pw, captured: pickCredentials(infos), at: performance.now() };
}

function fetchedSince(t: number): boolean {
  return performance
    .getEntriesByType("resource")
    .some((e) => (e as PerformanceResourceTiming).startTime >= t && ["fetch", "xmlhttprequest"].includes((e as PerformanceResourceTiming).initiatorType));
}

function checkDisappeared(): void {
  const s = snapshot;
  if (!s || performance.now() - s.at > 60_000) return;
  if (s.pw.isConnected && isShown(s.pw)) return;
  snapshot = null;
  if (fetchedSince(s.at)) send(s.captured);
}

function clickInfo(e: Element): ClickInfo {
  return {
    tag: e.tagName.toLowerCase(),
    type: (e.getAttribute("type") ?? "").toLowerCase(),
    role: (e.getAttribute("role") ?? "").toLowerCase(),
    inForm: e.closest("form") !== null,
    submitText: classes.submitOf(e),
  };
}

function hasTypedPassword(scope: ParentNode): boolean {
  return Array.from(scope.querySelectorAll<HTMLInputElement>('input[type="password"]')).some((i) => isTrustedValue(i));
}

// ---------------------------------------------------------------------------------------------------
// Save bar (top frame only)

let bar: { host: HTMLElement; unguard: () => void } | null = null;
let checking = false;

function removeBar(): void {
  bar?.unguard();
  bar?.host.remove();
  bar = null;
}

async function openBar(): Promise<void> {
  if (!isTop || bar) return;
  const r = await ask({ type: "content.saveBarOpen" });
  const token = isObj(r) && isStr(r["token"], 64, 32) ? r["token"] : null;
  if (!token || bar) return;
  // The account theme for the frame we draw (in-page-style.ts); the bar itself loads theme.js.
  setInPageTheme(parseTheme(isObj(r) ? r["theme"] : undefined));
  const host = document.createElement("div");
  if (__PVAULT_DEV__) host.setAttribute("data-pvault-save-bar", ""); // e2e marker (P4A-4)
  // Board 14 E-InPage: a raised bubble at the top right (fixed size, NOTIFY_W × NOTIFY_H). Review DV3-4:
  // never wider than the viewport less 12 px each side, measured without the scrollbar; where even the
  // minimum doesn't fit, the bubble isn't shown (fail closed; the popup keeps the pending save). Owner
  // 2026-12-11: placed in the part of the page that is on screen (pinch zoom) at its own size (a page's
  // `html { zoom }`), so it is never cut off by the window's edge (in-page-style.ts `visibleView`).
  const box = barBox();
  if (box === null) return;
  // Phase F0 (in-page-guard.ts): look locked with !important, in the top layer, watched.
  registerOwnUi(host);
  watchTopLayer();
  const placed = cornerCss(box, NOTIFY_H, rootZoom());
  lockHost(host, placed);
  const shadow = host.attachShadow({ mode: "closed" });
  const frame = document.createElement("iframe");
  const src = platform.extensionUrl(NOTIFY_PATH);
  frame.src = src;
  frame.title = "Password Vault";
  frame.style.cssText = `all:initial;display:block;width:100%;height:100%;${frameBoxCss()}color-scheme:normal;`;
  // The first `load` can be the initial about:blank; post on each load (at most a few). The target
  // origin is the extension's, so a document of any other origin never receives the token, and the
  // bar accepts only the first token it gets. Measured (Chromium, use_dynamic_url): `getURL` gives
  // chrome-extension://<dynamic uuid>/notify.html, but the loaded document's origin is
  // chrome-extension://<extension id>, so the token goes to that origin.
  const target = `chrome-extension://${platform.extensionId()}`;
  let posts = 0;
  frame.addEventListener("load", () => {
    if (posts++ < 3) frame.contentWindow?.postMessage({ type: NOTIFY_TOKEN_MESSAGE, token }, target);
  });
  shadow.append(frame);
  document.documentElement.append(host);
  const onTop = showOnTop(host);
  // The page interfering with the host, <html>/<body> or the top layer restarts the bar's visibility
  // clock (its own IntersectionObserver v2 gate refuses clicks while it isn't seen).
  const unguard = guardHost(host, () => frame.contentWindow?.postMessage({ type: NOTIFY_MOVED_MESSAGE }, target), { onTop });
  bar = { host, unguard };
  watchBar(host, frame, target, onTop, placed);
}

/** The save bubble's place and width in what is on screen now, or null when it doesn't fit (DV3-4). */
function barBox(): { left: number; top: number; width: number } | null {
  return cornerBox(NOTIFY_W, NOTIFY_H, visibleView());
}

/**
 * Moves the bar host to `css` (cornerCss: place, size, the root zoom undone) when that differs from what
 * was last written (`prev`); returns what is written now. Compared as written, never read back (the
 * style attribute serialises numbers its own way, and a write every frame would restart the clock).
 */
function followBox(host: HTMLElement, css: string, prev: string): string {
  if (css === prev) return prev;
  for (const d of css.split(";")) {
    const i = d.indexOf(":");
    if (i > 0) host.style.setProperty(d.slice(0, i), d.slice(i + 1), "important");
  }
  return css;
}

/**
 * P4A-1: whenever our bar's place, size or stacking changes (the page restyles our host, the window is
 * resized), the bar's 500 ms visibility clock starts again: checked every animation frame while the bar
 * exists, so a page can't move the bar under a click it expects.
 */
function watchBar(host: HTMLElement, frame: HTMLIFrameElement, target: string, onTop: boolean, initial: string): void {
  let last = "";
  let placed = initial;
  const tick = (): void => {
    if (!bar || bar.host !== host || !host.isConnected) return;
    // A resized window: follow the viewport (DV3-4), or hide the bubble while it can't fit. Either is a
    // change of place, so the visibility clock below starts again.
    // A pinch zoom or a page's root zoom moves it the same way.
    const box = barBox();
    const want = box === null ? "none" : "block";
    if (host.style.display !== want) host.style.setProperty("display", want, "important");
    if (box !== null) placed = followBox(host, cornerCss(box, NOTIFY_H, rootZoom()), placed);
    const r = host.getBoundingClientRect();
    const f = frame.getBoundingClientRect();
    const cs = getComputedStyle(host);
    const key = [r.x, r.y, r.width, r.height, f.x, f.y, f.width, f.height].map(Math.round).join(",") +
      `|${cs.opacity}|${cs.zIndex}|${cs.transform}|${cs.filter}|${cs.visibility}|${cs.clipPath}|${pageStyleOk(host, onTop)}`;
    if (last !== "" && key !== last) frame.contentWindow?.postMessage({ type: NOTIFY_MOVED_MESSAGE }, target);
    last = key;
    requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}

/** Asks whether this tab has a pending save and shows the bar if so. Also introduces the top frame. */
async function checkPending(): Promise<void> {
  if (!isTop || checking) return;
  checking = true;
  try {
    const r = await ask({ type: "content.savePending" });
    if (isObj(r) && r["show"] === true) await openBar();
  } finally {
    checking = false;
  }
}

// ---------------------------------------------------------------------------------------------------
// Generator fill

const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;

function setValue(i: HTMLInputElement, v: string): void {
  if (valueSetter) valueSetter.call(i, v);
  else i.value = v;
  i.dispatchEvent(new Event("input", { bubbles: true }));
  i.dispatchEvent(new Event("change", { bubbles: true }));
  markGenerated(i, v);
}

/**
 * Where a generated password goes (form-fill.md §7.2): the focused password field (+ its confirm),
 * else the new/confirm password fields of the first group that has them, else a lone password field.
 */
export function generatedTargets(doc: Document): HTMLInputElement[] {
  const usable = (i: HTMLInputElement): boolean => i.type === "password" && !i.disabled && !i.readOnly && isShown(i);
  const pws = Array.from(doc.querySelectorAll<HTMLInputElement>('input[type="password"]')).filter(usable);
  const { types } = detectFields(doc);
  const isNew = (i: HTMLInputElement): boolean => {
    const t = types.get(i);
    return t === "new_password" || t === "confirm_password";
  };
  const active = doc.activeElement instanceof HTMLInputElement && pws.includes(doc.activeElement) ? doc.activeElement : null;
  if (active) {
    if (!isNew(active)) return [active];
    return pws.filter((i) => i.form === active.form && isNew(i));
  }
  const news = pws.filter(isNew);
  if (news.length > 0) return news.filter((i) => i.form === news[0]!.form);
  return pws.length === 1 ? pws : [];
}

// ---------------------------------------------------------------------------------------------------
// Wiring

/** A submit the user caused: trusted, with transient user activation (a scripted click gives neither). */
function userSubmit(e: Event): boolean {
  if (!e.isTrusted) return false;
  const ua = (navigator as Navigator & { userActivation?: { isActive: boolean } }).userActivation;
  return ua === undefined || ua.isActive;
}

export function initSave(): void {
  trackProvenance();
  window.addEventListener(
    "submit",
    (e) => {
      if (userSubmit(e) && e.target instanceof HTMLFormElement) {
        captureFrom(e.target);
        // F3 (form-fill.md §11.7): an identity group's typed values, for "Save address".
        captureIdentity(e.target);
        // F4 (form-fill.md §12.7): a card group's typed values, for "Save card".
        captureCard(e.target as Element | null);
      }
    },
    true,
  );
  window.addEventListener(
    "keydown",
    (e) => {
      if (!e.isTrusted || e.key !== "Enter" || !(e.target instanceof HTMLInputElement)) return;
      const scope = scopeOf(e.target);
      if (hasTypedPassword(scope)) captureFrom(scope);
    },
    true,
  );
  window.addEventListener(
    "click",
    (e) => {
      if (!e.isTrusted) return;
      const t = e.target instanceof Element ? e.target.closest('button, input[type="submit"], input[type="button"], input[type="image"], [role="button"], a') : null;
      if (!t || !isSubmitLike(clickInfo(t))) return;
      const scope = scopeOf(t);
      if (hasTypedPassword(scope)) captureFrom(scope);
      else if (scope !== document && hasTypedPassword(document)) captureFrom(document);
      // F3: a submit-like click of an identity group (SPA checkouts submit without a form submit).
      captureIdentity(t);
      captureCard(t);
    },
    true,
  );
  window.addEventListener(
    "input",
    (e) => {
      // Only what the user typed (P4A-2).
      if (e.isTrusted && e.target instanceof HTMLInputElement) takeSnapshot(e.target);
    },
    true,
  );
  new MutationObserver(() => checkDisappeared()).observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["style", "class", "hidden"],
  });

  platform.onMessage((message, sender) => {
    // Only our own service worker (no tab, no frame) may address us.
    if (sender.id !== platform.extensionId() || sender.tabId !== undefined) return undefined;
    if (parseSaveBarClose(message)) {
      removeBar();
      return Promise.resolve({ ok: true });
    }
    if (parseSavePing(message)) {
      if (!isTop) return undefined;
      return checkPending().then(() => ({ ok: true }));
    }
    const g = parseGeneratedApply(message);
    if (g) {
      if (!isTop) return undefined;
      if (g.origin !== location.origin) return Promise.resolve({ ok: false, error: "origin_changed" });
      const targets = generatedTargets(document);
      if (targets.length === 0) return Promise.resolve({ ok: false, error: "no_password_field" });
      for (const t of targets) setValue(t, g.password);
      targets[0]!.focus();
      return Promise.resolve({ ok: true, filled: targets.length });
    }
    return undefined;
  });

  window.addEventListener("pagehide", () => {
    snapshot = null;
  });
  void checkPending();
}
