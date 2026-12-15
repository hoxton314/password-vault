// Item icons in the popup (data-model §17): the match rows, the search result rows and the item quick
// view's header only (sibling rows, sheets and everything in a page keep the letter). Stored icon → letter tile: the tile is drawn first and swapped for a <canvas> (ImageData, no
// blob:/data: URLs, no CSP change) once the row is visible and the core's RGBA arrived. The canvas
// keeps the tile's classes (its CSS size) and gets a backing store of that size × devicePixelRatio;
// the 64×64 (or legacy 32×32) pixels are drawn scaled with high-quality smoothing, and drawn again
// when devicePixelRatio changes (another screen, zoom). Pixels come from the worker's
// `vault.itemIcons` (standalone `VaultSession.itemIcon`, paired NM `item_icons`), at most 40 per
// request, and are kept in this page's memory by icon key (gone with the popup; dropped on
// lock). The title and the mono host text stay next to it. Never used for a fill
// decision, sheets, the save panel, re-auth or anything in a page.

import { request } from "../shared/client.js";
import { el } from "../shared/dom.js";
import { type IconWant, IconLoader, iconSide, onDprChange, parseItemIcons, paintIcon } from "../shared/item-icon.js";

const loader = new IconLoader(async (items) => {
  const r = await request({ type: "vault.itemIcons", items: items.map((i) => ({ vaultId: i.vaultId, itemId: i.itemId })) });
  return r.ok ? parseItemIcons(r.result) : null;
});

let observer: IntersectionObserver | null = null;
const onVisible = new WeakMap<Element, () => void>();

function whenVisible(node: Element, fn: () => void): void {
  if (typeof IntersectionObserver !== "function") {
    fn();
    return;
  }
  observer ??= new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      observer?.unobserve(e.target);
      const f = onVisible.get(e.target);
      onVisible.delete(e.target);
      f?.();
    }
  });
  onVisible.set(node, fn);
  observer.observe(node);
}

/** Drawn icons (for a redraw when devicePixelRatio changes); emptied on lock. */
const drawn = new Map<HTMLCanvasElement, { rgba: Uint8Array; cssPx: number }>();
let stopDpr: (() => void) | null = null;

function redrawAll(): void {
  for (const [c, d] of drawn) {
    if (!c.isConnected) drawn.delete(c);
    else paintIcon(c, d.rgba, d.cssPx, window.devicePixelRatio);
  }
}

/** Replaces the letter tile with the icon, keeping its classes (CSS size, shape). */
function swap(tile: HTMLElement, rgba: Uint8Array): void {
  if (!tile.isConnected) return;
  const side = iconSide(rgba);
  if (side === null) return;
  // The tile's CSS size (the canvas takes the same classes, so it keeps it).
  const cssPx = tile.offsetWidth > 0 ? tile.offsetWidth : side;
  const c = el("canvas", { class: `${tile.className} c-av-icon`, attrs: { "aria-hidden": "true", "data-testid": "item-icon", "data-icon-px": String(side) } });
  if (!paintIcon(c, rgba, cssPx, window.devicePixelRatio)) return;
  tile.replaceWith(c);
  for (const k of drawn.keys()) if (!k.isConnected) drawn.delete(k);
  drawn.set(c, { rgba, cssPx });
  stopDpr ??= onDprChange(window, redrawAll);
}

/**
 * The letter tile `tile`, which becomes the item's icon when it has one: `key` = the row's icon key
 * (null: none, nothing fetched), undefined = unknown (the item header opened from a match row).
 */
export function withIcon(tile: HTMLElement, want: IconWant): HTMLElement {
  if (want.key === null) return tile;
  whenVisible(tile, () => loader.want(want, (rgba) => swap(tile, rgba)));
  return tile;
}

/** Lock / sign-out: forget every icon of this page. */
export function dropIcons(): void {
  loader.reset();
  drawn.clear();
  stopDpr?.();
  stopDpr = null;
  observer?.disconnect();
  observer = null;
}
