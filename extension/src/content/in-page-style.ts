// Board 14 E-InPage, "always our surface": everything we draw in a page is raised dark with border_strong
// and the e1 shadow, the same on light and dark sites, and never in the site's fonts. The field icon and
// the iframes' frames are styled from the content script (our closed shadow roots and host elements),
// where the extension's stylesheets can't be loaded, so the few C v2 token values they need are repeated
// here, for every account theme (boards T-E-InPage / K-E-InPage: the Signal and Kreatura themes on the same
// light and dark sites);
// test/unit/inpage-style.test.ts checks them against design/themes.json, design/tokens.css and
// static/c2/base.css. Everything with text is inside an extension-origin iframe that loads c2/base.css
// (and theme.js) itself.
//
// Content scripts don't read storage: the worker sends the theme with its `content.fillState` answer
// (fill.ts), and `setInPageTheme` switches what is drawn from then on.

import { type ThemeId, DEFAULT_THEME } from "../shared/theme.js";

/** The theme tokens used in the page, per theme (values of design/themes.json). */
export const IN_PAGE_THEMES: Readonly<Record<ThemeId, { readonly raised: string; readonly "border-strong": string; readonly text: string; readonly accent: string }>> = {
  graphite: { raised: "#1C2029", "border-strong": "#434A57", text: "#ECEEF2", accent: "#9D8BFF" },
  signal: { raised: "#2833A3", "border-strong": "#7B88EC", text: "#F4F5FF", accent: "#FF6A00" },
  kreatura: { raised: "#332A3C", "border-strong": "#86788E", text: "#F4E6C2", accent: "#E2CFA0" },
};

/** Radii per theme: design/tokens.css in graphite and signal; square in Kreatura (every radius of 8 px or
 *  less is 0, docs/KREATURA-THEME-HANDOFF.md "The Kreatura look" rule 2). */
export const IN_PAGE_RADII: Readonly<Record<ThemeId, { readonly "r-sm": string; readonly "r-md": string }>> = {
  graphite: { "r-sm": "4px", "r-md": "6px" },
  signal: { "r-sm": "4px", "r-md": "6px" },
  kreatura: { "r-sm": "0px", "r-md": "0px" },
};

/** The field icon's own focus ring per theme: 2 px solid at 1 px, Kreatura 3 px dashed at 3 px (rule 3). */
export const IN_PAGE_FOCUS: Readonly<Record<ThemeId, { readonly "ring-w": string; readonly "ring-style": string; readonly "ring-off": string }>> = {
  graphite: { "ring-w": "2px", "ring-style": "solid", "ring-off": "1px" },
  signal: { "ring-w": "2px", "ring-style": "solid", "ring-off": "1px" },
  kreatura: { "ring-w": "3px", "ring-style": "dashed", "ring-off": "3px" },
};

let inPageTheme: ThemeId = DEFAULT_THEME;

/** The theme the worker last said (graphite until it has said one). */
const listeners: Array<() => void> = [];

export function setInPageTheme(t: ThemeId): void {
  if (t === inPageTheme) return;
  inPageTheme = t;
  for (const fn of listeners) fn();
}

/** Calls `fn` after every theme change (the field icon redraws itself; the save bar sets it too). */
export function onInPageThemeChange(fn: () => void): void {
  listeners.push(fn);
}

export function currentInPageTheme(): ThemeId {
  return inPageTheme;
}

/** C v2 tokens used in the page for the current theme (colours, radii, focus ring). */
export function inPageTokens(): (typeof IN_PAGE_THEMES)[ThemeId] & (typeof IN_PAGE_RADII)[ThemeId] & (typeof IN_PAGE_FOCUS)[ThemeId] {
  return { ...IN_PAGE_THEMES[inPageTheme], ...IN_PAGE_RADII[inPageTheme], ...IN_PAGE_FOCUS[inPageTheme] };
}

/** The e1 elevation (static/c2/base.css `--e1`). */
export const IN_PAGE_E1 = "0 4px 12px rgb(0 0 0 / 45%)";

/** CSS for an extension iframe's own box in the page (border, radius, shadow; size set by the caller). */
export function frameBoxCss(): string {
  const t = inPageTokens();
  return `box-sizing:border-box;border:1px solid ${t["border-strong"]};border-radius:${t["r-md"]};background:${t.raised};box-shadow:${IN_PAGE_E1};`;
}

/** Space kept free on each side of an in-page surface (px; review DV3-4). */
export const VIEWPORT_MARGIN = 12;
/** The narrowest an in-page surface may get before it isn't shown at all (px). */
export const MIN_SURFACE_W = 240;

/**
 * The width of an in-page surface for a viewport `viewportW` wide (review DV3-4): its design width,
 * capped at the viewport less 2 × 12 px, or null below `min` (then the surface isn't shown: fail closed,
 * the popup still offers the same action). Pure.
 */
export function fitWidth(designW: number, viewportW: number, min = MIN_SURFACE_W): number | null {
  const w = Math.min(designW, Math.floor(viewportW) - 2 * VIEWPORT_MARGIN);
  return w >= min ? w : null;
}

/**
 * The page's layout viewport width without a classic scrollbar (`100vw` includes it; a fixed box's
 * `right` is measured without it). `documentElement.clientWidth` is that in standards mode; capped by
 * `innerWidth` for quirks-mode pages, where it is the root element's own width.
 */
export function viewportWidth(): number {
  const c = document.documentElement.clientWidth;
  return c > 0 ? Math.min(c, window.innerWidth) : window.innerWidth;
}

/** A rectangle of the page in layout-viewport CSS px (what `position: fixed` offsets are measured in). */
export interface View {
  readonly left: number;
  readonly top: number;
  readonly width: number;
  readonly height: number;
}

/**
 * The part of the page the user sees now (owner 2026-12-11: the save card was cut off by the window's
 * right edge). Without pinch zoom that is the layout viewport without its scrollbars; pinch-zoomed in
 * (touchpad, touch screen) only the visual viewport is on screen, and a box fixed to the layout
 * viewport's top right corner can be partly or wholly outside it.
 */
export function visibleView(): View {
  const lw = viewportWidth();
  const ch = document.documentElement.clientHeight;
  const lh = ch > 0 ? Math.min(ch, window.innerHeight) : window.innerHeight;
  const vv = window.visualViewport;
  if (!vv || !(vv.width > 0) || !(vv.height > 0)) return { left: 0, top: 0, width: lw, height: lh };
  const left = Math.min(Math.max(0, vv.offsetLeft), lw);
  const top = Math.min(Math.max(0, vv.offsetTop), lh);
  return { left, top, width: Math.min(vv.width, lw - left), height: Math.min(vv.height, lh - top) };
}

/**
 * Where a top-right surface goes in `view` (save bubble, passkey bubble): 12 px in from the view's top
 * and right edges, its design width capped at the view less 12 px each side (DV3-4), its height fixed;
 * null when it doesn't fit (narrower than `min`, or the view shorter than the height plus margins).
 * Pure.
 */
export function cornerBox(designW: number, height: number, view: View, min = MIN_SURFACE_W): { left: number; top: number; width: number } | null {
  if (view.height < height + 2 * VIEWPORT_MARGIN) return null;
  const width = fitWidth(designW, view.width, min);
  if (width === null) return null;
  return { left: Math.floor(view.left + view.width) - VIEWPORT_MARGIN - width, top: Math.round(view.top) + VIEWPORT_MARGIN, width };
}

/**
 * The page's own CSS `zoom` on <html>, which our hosts (children of <html>) would inherit: a page with
 * `html { zoom: 1.5 }` drew the save card 1.5 × its size, past the viewport in narrow windows. The
 * host gets `zoom: 1 / rootZoom()` so it and its iframe are drawn at their own size.
 */
export function rootZoom(): number {
  const z = Number.parseFloat(getComputedStyle(document.documentElement).zoom);
  return Number.isFinite(z) && z > 0 ? z : 1;
}

/** The host's place and size for `box` (declarations for `lockHost`), undoing the root's zoom. */
export function cornerCss(box: { left: number; top: number; width: number }, height: number, zoom: number): string {
  return `position:fixed;top:${box.top}px;left:${box.left}px;right:auto;bottom:auto;width:${box.width}px;height:${height}px;zoom:${zoom === 1 ? 1 : 1 / zoom};`;
}
