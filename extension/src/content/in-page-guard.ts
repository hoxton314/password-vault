// Phase F0 (TM-R25, DC-7; research form-fill.md §3.1, Marek Tóth "DOM-based extension clickjacking",
// DEF CON 33): what keeps our in-page UI (the field icon, the inline suggestions iframe, the save
// bubble, the passkey bubble) on top and seen, and what tells the fill check which elements are ours.
//
// - Every host of ours is registered here (`registerOwnUi`): the fill check never counts our own UI as
//   covering a field, and the top-layer watch never counts our own popovers.
// - `lockHost` writes the host's look as `!important` declarations in its own style attribute. Inline
//   `!important` wins over any page stylesheet rule in the same tree (element-attached styles come
//   before layers and specificity in the cascade), and over animations, so a page rule like
//   `pvault-inline { opacity: 0 !important }` changes nothing. A page that edits the attribute itself
//   is seen by the guard's MutationObserver.
// - `showOnTop` puts the host in the top layer (Popover API, `popover=manual`), above every page
//   element that isn't in the top layer itself. A page popover or modal dialog opened later would paint
//   above ours, so the guard closes our UI when one opens over it (`toggle`, dialog `open`), and the click
//   checks refuse while one is open that doesn't hold the field our UI is for.
// - `pageStyleOk` is the synchronous look check at click time and every animation frame while our UI is
//   open: our host still a child of <html>, still in the top layer, and the host, <html> and <body> not
//   faded, filtered, transformed, clipped, masked or blended (Tóth: `opacity:0` on the extension root,
//   or on <html>/<body> with a screenshot as the page's background).

import { parentOf } from "./flat-tree.js";

const own = new WeakSet<Element>();

/** Marks `host` as one of ours (the fill check and the top-layer watch skip it). */
export function registerOwnUi(host: Element): void {
  own.add(host);
}

/** `e` is one of our hosts itself. */
export function isOwnHost(e: Element): boolean {
  return own.has(e);
}

/** `e` is one of our hosts or inside one (flat tree). */
export function isOwnUi(e: Element): boolean {
  for (let x: Element | null = e; x; x = parentOf(x)) if (own.has(x)) return true;
  return false;
}

/** The declarations every host of ours gets (`extra` adds place and size). */
const LOCK =
  "all:initial;display:block;opacity:1;visibility:visible;filter:none;transform:none;clip-path:none;" +
  "mask:none;mix-blend-mode:normal;backdrop-filter:none;pointer-events:auto;overflow:visible;" +
  "margin:0;padding:0;border:0;background:transparent;z-index:2147483647;contain:none;";

/** `a:b;c:d` → `a:b !important;c:d !important` (pure; values must not contain `;`). */
export function importantCss(css: string): string {
  return css
    .split(";")
    .map((d) => d.trim())
    .filter((d) => d !== "")
    .map((d) => (d.endsWith("!important") ? d : `${d} !important`))
    .join(";");
}

/** Sets the host's look with `!important` inline declarations (see the header). */
export function lockHost(host: HTMLElement, extra: string): void {
  host.setAttribute("style", importantCss(LOCK + extra));
}

/** Puts the host in the top layer; false where the Popover API is missing or refuses. */
export function showOnTop(host: HTMLElement): boolean {
  try {
    if (!host.hasAttribute("popover")) host.setAttribute("popover", "manual");
    if (!host.matches(":popover-open")) host.showPopover();
    return host.matches(":popover-open");
  } catch {
    return false;
  }
}

const TOP_LAYER = [":popover-open", ":modal", ":fullscreen"];

/** `e` is in the top layer now (an open popover, a modal dialog, the fullscreen element). */
export function inTopLayer(e: Element): boolean {
  for (const s of TOP_LAYER) {
    try {
      if (e.matches(s)) return true;
    } catch {
      /* selector unsupported: not that kind */
    }
  }
  return false;
}

/** `a` is `b` or a flat-tree ancestor of `b`. */
export function holds(a: Element, b: Element): boolean {
  for (let x: Element | null = b; x; x = parentOf(x)) if (x === a) return true;
  return false;
}

function rectsOverlap(a: DOMRectReadOnly, b: DOMRectReadOnly): boolean {
  return a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
}

/**
 * Top-layer elements of this document's light tree that aren't ours, don't hold `anchor` (the field
 * our UI is for: a login form inside a modal dialog keeps working) and, when `over` is given, overlap
 * one of those boxes (our surfaces; a tooltip elsewhere doesn't matter). The fill check and the click
 * checks also scan shadow trees (fill-visibility.ts `scanRoots`).
 */
export function foreignTopLayer(anchor: Element | null, over?: readonly DOMRectReadOnly[]): Element[] {
  const out: Element[] = [];
  for (const s of TOP_LAYER) {
    let found: NodeListOf<Element>;
    try {
      found = document.querySelectorAll(s);
    } catch {
      continue;
    }
    for (const e of Array.from(found)) {
      if (isOwnUi(e) || (anchor && holds(e, anchor)) || out.includes(e)) continue;
      if (over && !over.some((r) => rectsOverlap(e.getBoundingClientRect(), r))) continue;
      out.push(e);
    }
  }
  return out;
}

// When page elements last entered the top layer (Bitwarden treats recently added top-layer elements as
// suspicious; research §3.3 "Timing"). The toggle events don't bubble, so the listener captures at the
// window; they aren't composed either, so popovers inside shadow trees are only seen by the scans.
const openedAt = new WeakMap<Element, number>();
const topLayerListeners = new Set<(e: Element) => void>();
let watching = false;

function noteOpened(e: Element): void {
  if (isOwnUi(e)) return;
  // Only what enters the top layer: popovers (beforetoggle fires before they open) and modal dialogs
  // (`dialog.show()` is not in the top layer).
  if (!e.hasAttribute("popover") && !inTopLayer(e)) return;
  openedAt.set(e, Date.now());
  for (const fn of topLayerListeners) fn(e);
}

/** Starts recording page top-layer openings (idempotent; called by every in-page surface). */
export function watchTopLayer(): void {
  if (watching) return;
  watching = true;
  // `beforetoggle` fires synchronously in showPopover(); `toggle` comes later and is coalesced (a
  // hide + show in one task may never fire it).
  const onToggle = (ev: Event): void => {
    const t = ev.target;
    if (t instanceof Element && (ev as Event & { newState?: string }).newState === "open") noteOpened(t);
  };
  window.addEventListener("beforetoggle", onToggle, true);
  window.addEventListener("toggle", onToggle, true);
  // showModal() sets `open` (and Chromium before dialog `toggle` events fires nothing else).
  new MutationObserver((recs) => {
    for (const r of recs) if (r.target instanceof HTMLDialogElement && r.target.open) noteOpened(r.target);
  }).observe(document, { subtree: true, attributes: true, attributeFilter: ["open"] });
}

/** When `e` last entered the top layer as far as the watch saw (ms since epoch), or null. */
export function topLayerOpenedAt(e: Element): number | null {
  return openedAt.get(e) ?? null;
}

/** Calls `fn` whenever a page element enters the top layer; returns the unsubscribe. */
export function onTopLayerOpen(fn: (e: Element) => void): () => void {
  watchTopLayer();
  topLayerListeners.add(fn);
  return () => topLayerListeners.delete(fn);
}

/** A computed style is the plain, unfaded, untransformed look (pure over the values). */
export function lookOk(s: { opacity: string; visibility: string; filter: string; transform: string; clipPath: string; mask?: string; mixBlendMode?: string; display: string }, strictTransform: boolean): boolean {
  if (Number(s.opacity) < 1 || s.visibility !== "visible" || s.display === "none") return false;
  if (s.filter !== "none" || s.clipPath !== "none") return false;
  if (s.mask !== undefined && s.mask !== "none" && s.mask !== "") return false;
  if (s.mixBlendMode !== undefined && s.mixBlendMode !== "normal" && s.mixBlendMode !== "") return false;
  if (strictTransform && s.transform !== "none") return false;
  return true;
}

function styleOf(e: Element): Parameters<typeof lookOk>[0] {
  const s = getComputedStyle(e);
  return {
    opacity: s.opacity,
    visibility: s.visibility,
    filter: s.filter,
    transform: s.transform,
    clipPath: s.clipPath,
    mask: s.getPropertyValue("mask") || s.getPropertyValue("-webkit-mask-image"),
    mixBlendMode: s.mixBlendMode,
    display: s.display,
  };
}

/**
 * Our host is still where we put it and seen as we drew it: a child of <html>, in the top layer when
 * `onTop`, and the host and <html> plain (opacity 1, no filter/transform/clip/mask/blend); <body> not
 * faded or filtered (its transform is common page styling, and our host isn't inside it).
 */
export function pageStyleOk(host: HTMLElement, onTop: boolean): boolean {
  const root = document.documentElement;
  if (!host.isConnected || host.parentNode !== root) return false;
  if (onTop && !host.matches(":popover-open")) return false;
  if (!lookOk(styleOf(host), true) || !lookOk(styleOf(root), true)) return false;
  const body = document.body;
  if (body) {
    const b = styleOf(body);
    if (Number(b.opacity) < 1 || b.filter !== "none" || b.visibility !== "visible" || (b.mask !== undefined && b.mask !== "none" && b.mask !== "")) return false;
  }
  return true;
}

/**
 * Watches one host of ours while it is shown: `onBad` runs when the page edits the host's attributes,
 * <html>'s or <body>'s style/class/hidden attributes so the look check fails, takes the host out of the
 * top layer, or opens a top-layer element of its own that doesn't hold `anchor`. `stop()` ends it.
 */
export function guardHost(host: HTMLElement, onBad: (why: string) => void, opts: { onTop: boolean; anchor?: () => Element | null; surfaces?: () => DOMRectReadOnly[] }): () => void {
  let stopped = false;
  const bad = (why: string): void => {
    if (!stopped) onBad(why);
  };
  const mo = new MutationObserver((recs) => {
    for (const r of recs) {
      if (r.target === host) return bad("host_attribute");
    }
    if (!pageStyleOk(host, opts.onTop)) bad("page_style");
  });
  mo.observe(host, { attributes: true });
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ["style", "class", "hidden", "inert"] });
  if (document.body) mo.observe(document.body, { attributes: true, attributeFilter: ["style", "class", "hidden", "inert"] });
  const onToggle = (ev: Event): void => {
    if (ev.target === host && (ev as Event & { newState?: string }).newState === "closed") bad("host_left_top_layer");
  };
  host.addEventListener("toggle", onToggle);
  // A page top-layer element that opens over one of our surfaces (or anywhere, for a surface that
  // didn't say where it is). Measured a frame later: a popover isn't laid out at `beforetoggle`.
  const off = onTopLayerOpen((e) => {
    requestAnimationFrame(() => {
      const a = opts.anchor?.() ?? null;
      if ((a && holds(e, a)) || !inTopLayer(e)) return;
      const over = opts.surfaces?.();
      if (over && !over.some((r) => rectsOverlap(e.getBoundingClientRect(), r))) return;
      bad("foreign_top_layer");
    });
  });
  return () => {
    stopped = true;
    mo.disconnect();
    host.removeEventListener("toggle", onToggle);
    off();
  };
}
