// TM-R25 / DC-7, phase F0 (research form-fill.md §3): before a fill writes into a field, the field must
// be really there for the user. Measured at fill time, after scrolling the field into view:
//
// - rendered: no `display:none` / `hidden` / `inert` on the flat-tree chain (open and closed shadow
//   roots, same-origin parent frames), the field itself not `visibility:hidden|collapse` (inherited, so
//   the field's own value is the one that counts), `checkVisibility` (catches `content-visibility:hidden`
//   ancestors), text not shrunk to nothing (`font-size`) or painted transparent (`-webkit-text-fill-color`);
// - at least 10×10 px as laid out (so `transform: scale(…)` counts: getBoundingClientRect has it);
// - not transparent: the product of `opacity` and `filter: opacity(…)` over the chain, <html> and
//   <body> included, at least MIN_OPACITY and none of them 0; and no ancestor (or the field) painted
//   away otherwise: a `filter` with `url()`, near-zero `brightness`/`contrast` or a heavy `blur`, any
//   `mask`, any `mix-blend-mode` other than normal;
// - inside the viewport at every sample point, in its own frame and in every same-origin parent frame;
// - at every sample point (centre, four inset corners, four edge midpoints, and two random points in the
//   middle so a page can't leave pinholes at known places) the field is under the point (so `clip`,
//   `clip-path` and an ancestor's `overflow` clipping, which hit testing honours, show as "missed"), and
//   nothing that paints opaquely lies above it there except our own UI.
//   `elementsFromPoint` lists everything at the point, top first, but skips `pointer-events:none` and
//   inert boxes (the Tóth "full overlay" hole of `elementFromPoint`). For the measurement a constructed
//   sheet `*, *::before, *::after { pointer-events: auto !important; interactivity: auto !important }`
//   is adopted into the document and every shadow root, and plain (built-in, non-customized) elements
//   with an `inert` attribute over the field lose it; both are put back right after. Nothing else on a
//   page element is touched: adopting a sheet runs no page code, and removing `inert` from a built-in
//   element has no callbacks (a custom element's `attributeChangedCallback` would run page code in the
//   middle of the check, so those aren't touched). Boxes that still can't be hit-tested over the field
//   (an inline `pointer-events:none !important`, an inert custom element) and paint opaquely fail the
//   check: their place in the stacking order can't be known, so they count as covering.
//   A covering box is one whose background, border at that point, replaced content (img, video, canvas,
//   iframe, SVG shape), pseudo-element background, `backdrop-filter` or giant text paints at ≥ 50 %
//   effective alpha; text-only boxes (floating labels, transparent fieldset outlines, icon buttons
//   without a background) don't cover. A pseudo-element of the field's own `<label>` counts only at the
//   centre (Bootstrap's floating label masks the field's top border with a `::after` patch). Opaque
//   `box-shadow` spread and `outline` rings, which paint outside their box and aren't hit-tested, cover
//   the points they reach. Overlays inside the page's shadow trees, closed ones included, are looked
//   into. Same-origin parent frames are checked the same way, with the frame element as the target;
// - no page top-layer element (open popover, modal dialog, fullscreen element) that doesn't hold the
//   field overlaps it (the top layer paints above everything else), and none entered the top layer in
//   the last RECENT_TOP_LAYER_MS (Bitwarden's rule).
//
// `visibilityVerdict` and the paint rules are pure; `measureField` takes the measurements from the DOM.

import * as platform from "../platform/index.js";
import { parentOf } from "./flat-tree.js";
import { holds, inTopLayer, isOwnHost, isOwnUi, topLayerOpenedAt } from "./in-page-guard.js";

export interface Rect {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface Point {
  readonly x: number;
  readonly y: number;
}

/** One sample point: the field with nothing opaque above it, something covering it, or not the field at all (clipped). */
export type PointHit = "field" | "covered" | "missed";

export interface FieldMeasure {
  readonly rect: Rect;
  readonly viewport: { readonly width: number; readonly height: number };
  /** `display:none` / `hidden` / `inert` on the chain, `visibility` on the field, `checkVisibility` false, or invisible text. */
  readonly hidden: boolean;
  /** Product of the opacities (incl. `filter: opacity()`) on the chain. */
  readonly opacity: number;
  /** Smallest single opacity on the chain. */
  readonly minOpacity: number;
  /** A filter, mask or blend mode on the chain that can paint the field away. */
  readonly paintedAway: boolean;
  /** The field's computed font size (px). */
  readonly fontSize: number;
  /** One result per sample point, worst over the field's frame and its same-origin parent frames. */
  readonly hits: readonly PointHit[];
  /** A same-origin parent frame has the field outside its viewport. */
  readonly parentOffscreen: boolean;
  /** A page top-layer element overlaps the field, or one entered the top layer just now. */
  readonly topLayer: "none" | "overlaps" | "recent";
}

export type Visibility = "ok" | "field_hidden" | "field_transparent" | "field_offscreen" | "field_covered" | "field_too_small";

/** Below this the field counts as transparent (a page can't make it "a bit visible" to pass). */
export const MIN_OPACITY = 0.1;
/** Smallest field box (Chromium's and Bitwarden's limit). */
export const MIN_SIZE = 10;
/** Text smaller than this can't be read: the value would go in unseen. */
export const MIN_FONT_PX = 6;
/** A box above the field covers it from this effective alpha up. */
export const COVER_ALPHA = 0.5;
/** A page top-layer element that opened this recently blocks fills (ms). */
export const RECENT_TOP_LAYER_MS = 1000;
/** The fixed sample points sit this fraction of the width/height inside the field. */
const INSET = 0.25;

/** The fixed sample points: centre, four corners and four edge midpoints inset by 25 % (pure). */
export function samplePoints(r: Rect): Point[] {
  const x0 = r.x + r.width * INSET;
  const x1 = r.x + r.width / 2;
  const x2 = r.x + r.width * (1 - INSET);
  const y0 = r.y + r.height * INSET;
  const y1 = r.y + r.height / 2;
  const y2 = r.y + r.height * (1 - INSET);
  return [
    { x: x1, y: y1 },
    { x: x0, y: y0 },
    { x: x2, y: y0 },
    { x: x0, y: y2 },
    { x: x2, y: y2 },
    { x: x1, y: y0 },
    { x: x1, y: y2 },
    { x: x0, y: y1 },
    { x: x2, y: y1 },
  ];
}

/** Two extra points at random in the middle 40 % of the field (pure given `rnd`). */
export function randomPoints(r: Rect, rnd: () => number = Math.random): Point[] {
  const at = (): Point => ({ x: r.x + r.width * (0.3 + 0.4 * rnd()), y: r.y + r.height * (0.3 + 0.4 * rnd()) });
  return [at(), at()];
}

function inViewport(p: Point, v: { readonly width: number; readonly height: number }): boolean {
  return p.x >= 0 && p.y >= 0 && p.x < v.width && p.y < v.height;
}

export function visibilityVerdict(m: FieldMeasure): Visibility {
  if (m.hidden || m.fontSize < MIN_FONT_PX) return "field_hidden";
  if (m.rect.width < MIN_SIZE || m.rect.height < MIN_SIZE) return "field_too_small";
  if (m.minOpacity <= 0 || m.opacity < MIN_OPACITY || m.paintedAway) return "field_transparent";
  if (m.parentOffscreen || !samplePoints(m.rect).every((p) => inViewport(p, m.viewport))) return "field_offscreen";
  if (m.hits.length === 0 || m.hits.includes("missed")) return "field_hidden";
  if (m.hits.includes("covered") || m.topLayer !== "none") return "field_covered";
  return "ok";
}

// ---------------------------------------------------------------------------------------------------
// Paint rules (pure)

/** How a box above the field paints at one point. */
export interface Paint {
  /** Effective opacity of the box (chain product incl. `filter: opacity()`). */
  readonly opacity: number;
  /** Replaced or graphic content (img, video, canvas, iframe, SVG shape). */
  readonly graphic: boolean;
  readonly bgAlpha: number;
  readonly bgImage: boolean;
  /** Alpha of the border colour when the point is in the border, else 0. */
  readonly borderAlpha: number;
  /** Highest alpha a `::before`/`::after` with content paints (background, or 1 for an image). */
  readonly pseudoAlpha: number;
  /** `backdrop-filter` blurs whatever is under the box. */
  readonly backdrop: boolean;
  /** Opaque text at least about as tall as the field (a wall of glyphs). */
  readonly glyphs: boolean;
  /** The box is a `<label>` of the field: its pseudo-elements count only at the centre point. */
  readonly labelOfField: boolean;
}

export function paintCovers(p: Paint, centre = true): boolean {
  const pseudo = p.labelOfField && !centre ? 0 : p.pseudoAlpha;
  const a = Math.max(p.graphic || p.bgImage || p.backdrop || p.glyphs ? 1 : 0, p.bgAlpha, p.borderAlpha, pseudo);
  return a * p.opacity >= COVER_ALPHA;
}

export type Layer = { readonly kind: "target" } | { readonly kind: "own" } | { readonly kind: "page"; readonly paint: Paint };

/** Walks a point's stack, top first, down to the target (pure). `centre`: the field's centre point. */
export function stackVerdict(stack: readonly Layer[], centre = true): PointHit {
  for (const l of stack) {
    if (l.kind === "target") return "field";
    if (l.kind === "page" && paintCovers(l.paint, centre)) return "covered";
  }
  return "missed";
}

const RANK: Readonly<Record<PointHit, number>> = { field: 0, covered: 1, missed: 2 };

/** The worse of two results for one point (pure). */
export function worse(a: PointHit, b: PointHit): PointHit {
  return RANK[b] > RANK[a] ? b : a;
}

const NUM = "([\\d.]+(?:e[-+]?\\d+)?)";

/** The product of the `opacity(…)` functions of a computed `filter` (pure; 1 when there are none). */
export function filterOpacity(filter: string): number {
  let f = 1;
  for (const m of filter.matchAll(new RegExp(`opacity\\(\\s*${NUM}(%?)\\s*\\)`, "gi"))) {
    const v = Number(m[1]) / (m[2] === "%" ? 100 : 1);
    if (Number.isFinite(v)) f *= Math.min(1, Math.max(0, v));
  }
  return f;
}

/** A computed `filter` can make what it applies to unreadable (pure): `url()`, brightness/contrast ≤ 0.15, blur ≥ 4px. */
export function filterHides(filter: string): boolean {
  if (filter === "none" || filter === "") return false;
  if (/url\(/i.test(filter)) return true;
  for (const m of filter.matchAll(new RegExp(`(brightness|contrast)\\(\\s*${NUM}(%?)\\s*\\)`, "gi"))) {
    if (Number(m[2]) / (m[3] === "%" ? 100 : 1) <= 0.15) return true;
  }
  for (const m of filter.matchAll(new RegExp(`blur\\(\\s*${NUM}px\\s*\\)`, "gi"))) if (Number(m[1]) >= 4) return true;
  return false;
}

/** Alpha of a computed colour (`rgb(…)`, `rgba(…)`, `transparent`, `color(srgb … / a)`; pure). */
export function colorAlpha(c: string): number {
  const s = c.trim();
  if (s === "" || s === "transparent") return 0;
  const slash = new RegExp(`/\\s*${NUM}(%?)\\s*\\)$`, "i").exec(s);
  if (slash) return Number(slash[1]) / (slash[2] === "%" ? 100 : 1);
  const rgba = new RegExp(`^rgba\\(\\s*[^,]+,[^,]+,[^,]+,\\s*${NUM}\\s*\\)$`, "i").exec(s);
  if (rgba) return Number(rgba[1]);
  return 1;
}

/** One outer box-shadow of a computed `box-shadow` (Chromium: `color x y blur spread [inset]`). */
export interface Shadow {
  readonly alpha: number;
  readonly x: number;
  readonly y: number;
  readonly spread: number;
  readonly inset: boolean;
}

/** Parses a computed `box-shadow` (pure). */
export function parseShadows(v: string): Shadow[] {
  if (v === "none" || v === "") return [];
  const out: Shadow[] = [];
  // Split on commas outside parentheses.
  const parts: string[] = [];
  let depth = 0;
  let cur = "";
  for (const ch of v) {
    if (ch === "(") depth++;
    if (ch === ")") depth--;
    if (ch === "," && depth === 0) {
      parts.push(cur);
      cur = "";
    } else cur += ch;
  }
  parts.push(cur);
  for (const p of parts) {
    const color = /(rgba?\([^)]*\)|color\([^)]*\)|transparent)/i.exec(p)?.[0] ?? "rgb(0, 0, 0)";
    const lens = p.replace(color, "").match(/-?[\d.]+(?:e[-+]?\d+)?px/gi)?.map((x) => parseFloat(x)) ?? [];
    out.push({ alpha: colorAlpha(color), x: lens[0] ?? 0, y: lens[1] ?? 0, spread: lens[3] ?? 0, inset: /\binset\b/i.test(p) });
  }
  return out;
}

function inRect(p: Point, r: Rect): boolean {
  return p.x >= r.x && p.y >= r.y && p.x < r.x + r.width && p.y < r.y + r.height;
}

function inflate(r: Rect, by: number): Rect {
  return { x: r.x - by, y: r.y - by, width: r.width + 2 * by, height: r.height + 2 * by };
}

/** An opaque outer shadow's solid part (spread, no blur) covers `p` outside the box `box` (pure). */
export function shadowCovers(box: Rect, shadows: readonly Shadow[], p: Point): boolean {
  if (inRect(p, box)) return false; // outer shadows aren't painted under their own box
  return shadows.some((s) => !s.inset && s.alpha >= COVER_ALPHA && inRect(p, inflate({ x: box.x + s.x, y: box.y + s.y, width: box.width, height: box.height }, s.spread)));
}

/** An opaque outline ring (width `w` at offset `o` around `box`) covers `p` (pure). */
export function outlineCovers(box: Rect, w: number, o: number, alpha: number, p: Point): boolean {
  if (!(w > 0) || alpha < COVER_ALPHA) return false;
  return inRect(p, inflate(box, o + w)) && !inRect(p, inflate(box, o));
}

// ---------------------------------------------------------------------------------------------------
// DOM measurements

function frameElementOf(win: Window): Element | null {
  try {
    return win.frameElement;
  } catch {
    return null;
  }
}

function maskOf(s: CSSStyleDeclaration): string {
  return s.getPropertyValue("mask-image") || s.getPropertyValue("-webkit-mask-image") || "none";
}

interface Chain {
  hidden: boolean;
  opacity: number;
  minOpacity: number;
  paintedAway: boolean;
}

function chainStyle(start: Element, cache?: Map<Element, number>): Chain {
  const c: Chain = { hidden: false, opacity: 1, minOpacity: 1, paintedAway: false };
  const visit = (e: Element, win: Window): void => {
    const s = win.getComputedStyle(e);
    if (s.display === "none" || (e === start && (s.visibility === "hidden" || s.visibility === "collapse"))) c.hidden = true;
    if ((e as HTMLElement).hidden || e.hasAttribute("inert")) c.hidden = true;
    if (filterHides(s.filter) || maskOf(s) !== "none" || (s.mixBlendMode !== "" && s.mixBlendMode !== "normal")) c.paintedAway = true;
    const o = Number(s.opacity) * filterOpacity(s.filter);
    if (Number.isFinite(o)) {
      c.opacity *= o;
      c.minOpacity = Math.min(c.minOpacity, o);
    }
  };
  let win: Window | null = start.ownerDocument.defaultView;
  let e: Element | null = start;
  while (e && win) {
    const cached = cache?.get(e);
    if (cached !== undefined) {
      // Only opacity is cached (paint of covering boxes); the rest of the chain is already in it.
      c.opacity *= cached;
      break;
    }
    visit(e, win);
    const p = parentOf(e);
    if (p) {
      e = p;
      continue;
    }
    // Up into a same-origin parent frame; a cross-origin parent can't be read (and isn't needed:
    // fills into cross-origin frames are popup-only, D49/DC-7).
    const fe = frameElementOf(win);
    e = fe;
    win = fe ? fe.ownerDocument.defaultView : null;
  }
  return c;
}

function overlaps(a: Rect, b: Rect): boolean {
  return a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
}

// Form controls aren't listed: their UA background shows in `background-color` (and a transparent icon
// button over a password field, the usual "show password" eye, doesn't hide it).
const GRAPHIC = new Set(["IMG", "VIDEO", "CANVAS", "IFRAME", "EMBED", "OBJECT"]);

function pseudoAlpha(e: Element, win: Window): number {
  let a = 0;
  for (const which of ["::before", "::after"]) {
    const s = win.getComputedStyle(e, which);
    if (s.content === "none" || s.content === "normal" || s.display === "none" || s.visibility !== "visible") continue;
    const own = Number(s.opacity) * filterOpacity(s.filter);
    const paint = Math.max(colorAlpha(s.backgroundColor), s.backgroundImage !== "none" || s.content.includes("url(") ? 1 : 0, (s.backdropFilter ?? "none") !== "none" ? 1 : 0);
    a = Math.max(a, paint * (Number.isFinite(own) ? own : 1));
  }
  return a;
}

function borderAlphaAt(r: Rect, s: CSSStyleDeclaration, p: Point): number {
  const side = (w: string, st: string, c: string): number => (st === "none" || st === "hidden" || !(parseFloat(w) > 0) ? 0 : colorAlpha(c));
  let a = s.borderImageSource !== "none" && s.borderImageSource !== "" ? 1 : 0;
  if (p.x < r.x + parseFloat(s.borderLeftWidth)) a = Math.max(a, side(s.borderLeftWidth, s.borderLeftStyle, s.borderLeftColor));
  if (p.x >= r.x + r.width - parseFloat(s.borderRightWidth)) a = Math.max(a, side(s.borderRightWidth, s.borderRightStyle, s.borderRightColor));
  if (p.y < r.y + parseFloat(s.borderTopWidth)) a = Math.max(a, side(s.borderTopWidth, s.borderTopStyle, s.borderTopColor));
  if (p.y >= r.y + r.height - parseFloat(s.borderBottomWidth)) a = Math.max(a, side(s.borderBottomWidth, s.borderBottomStyle, s.borderBottomColor));
  return a;
}

function hasOwnText(e: Element): boolean {
  for (const n of Array.from(e.childNodes)) if (n.nodeType === Node.TEXT_NODE && (n.textContent ?? "").trim() !== "") return true;
  return false;
}

interface Ctx {
  readonly target: Element;
  readonly targetRect: Rect;
  readonly opacity: Map<Element, number>;
}

function paintOf(e: Element, p: Point, ctx: Ctx): Paint {
  const win = e.ownerDocument.defaultView ?? window;
  const s = win.getComputedStyle(e);
  const svgShape = e instanceof SVGElement && !(e instanceof SVGSVGElement) && !(e instanceof SVGGElement);
  let opacity = ctx.opacity.get(e);
  if (opacity === undefined) {
    opacity = chainStyle(e).opacity;
    ctx.opacity.set(e, opacity);
  }
  const textAlpha = Math.min(colorAlpha(s.color), colorAlpha(s.getPropertyValue("-webkit-text-fill-color") || s.color));
  const glyphs =
    hasOwnText(e) && ((textAlpha >= COVER_ALPHA && parseFloat(s.fontSize) >= 0.8 * ctx.targetRect.height) || parseFloat(s.getPropertyValue("-webkit-text-stroke-width") || "0") >= 4);
  const labelOfField = e instanceof HTMLLabelElement && e.control === ctx.target;
  return {
    opacity,
    graphic: GRAPHIC.has(e.tagName) || svgShape,
    bgAlpha: colorAlpha(s.backgroundColor),
    bgImage: s.backgroundImage !== "none" && s.backgroundImage !== "",
    borderAlpha: borderAlphaAt(e.getBoundingClientRect(), s, p),
    pseudoAlpha: pseudoAlpha(e, win),
    backdrop: (s.backdropFilter ?? "none") !== "none",
    glyphs,
    labelOfField,
  };
}

/** Plain built-in element (no autonomous or customized custom element: no callbacks on attribute changes). */
function builtIn(e: Element): boolean {
  return !e.localName.includes("-") && !e.hasAttribute("is");
}

/** One frame's DOM, walked once: roots (document + shadow roots, closed too, not ours), what can't be hit-tested, what paints outside its box, the top layer. */
interface Scan {
  readonly roots: Array<Document | ShadowRoot>;
  /** `inert` elements over the area. */
  readonly inert: Element[];
  /** Opaque outer shadows / outline rings that reach into the area (box, and how they paint). */
  readonly outside: Array<{ e: Element; box: Rect; shadows: Shadow[]; outline: { w: number; o: number; alpha: number } }>;
  readonly topLayer: Element[];
}

function scanRoots(doc: Document, area: Rect): Scan {
  const roots: Array<Document | ShadowRoot> = [];
  const inert: Element[] = [];
  const outside: Scan["outside"] = [];
  const topLayer: Element[] = [];
  const win = doc.defaultView ?? window;
  const walk = (r: Document | ShadowRoot, depth: number): void => {
    roots.push(r);
    // Our own hosts are skipped with their subtrees (never into our closed roots).
    const w = doc.createTreeWalker(r, NodeFilter.SHOW_ELEMENT, { acceptNode: (n) => (isOwnHost(n as Element) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT) });
    for (let n = w.nextNode(); n !== null; n = w.nextNode()) {
      const e = n as Element;
      const box = e.getBoundingClientRect();
      if (e.hasAttribute("inert") && overlaps(box, area)) inert.push(e);
      if (inTopLayer(e)) topLayer.push(e);
      const s = win.getComputedStyle(e);
      if (s.boxShadow !== "none" || (s.outlineStyle !== "none" && parseFloat(s.outlineWidth) > 0)) {
        const shadows = parseShadows(s.boxShadow).filter((x) => !x.inset && x.alpha >= COVER_ALPHA);
        const outline = { w: s.outlineStyle === "none" ? 0 : parseFloat(s.outlineWidth), o: parseFloat(s.outlineOffset) || 0, alpha: colorAlpha(s.outlineColor) };
        const reach = Math.max(0, ...shadows.map((x) => x.spread + Math.max(Math.abs(x.x), Math.abs(x.y))), outline.alpha >= COVER_ALPHA ? outline.w + Math.max(0, outline.o) : 0);
        if ((shadows.length > 0 || outline.w > 0) && reach > 0 && overlaps(inflate(box, reach), area)) {
          // A plain copy: DOMRect's fields are prototype getters, which `{ ...box }` would drop.
          outside.push({ e, box: { x: box.x, y: box.y, width: box.width, height: box.height }, shadows, outline });
        }
      }
      const sr = depth < 16 ? platform.shadowRootOf(e) : null;
      if (sr) walk(sr, depth + 1);
    }
  };
  walk(doc, 0);
  return { roots, inert, outside, topLayer };
}

const UNLOCK_CSS = "*, *::before, *::after { pointer-events: auto !important; interactivity: auto !important; }";

/** Makes the page's `pointer-events:none` and inert boxes hit-testable (see header); returns the undo. */
function unlock(scan: Scan): () => void {
  const undo: Array<() => void> = [];
  const run = (): void => {
    for (let i = undo.length - 1; i >= 0; i--) {
      try {
        undo[i]!();
      } catch {
        /* keep restoring the rest */
      }
    }
  };
  try {
    let sheet: CSSStyleSheet | null = null;
    try {
      sheet = new CSSStyleSheet();
      sheet.replaceSync(UNLOCK_CSS);
    } catch {
      sheet = null;
    }
    if (sheet) {
      const sh = sheet;
      for (const r of scan.roots) {
        try {
          r.adoptedStyleSheets = [...r.adoptedStyleSheets, sh];
          undo.push(() => {
            r.adoptedStyleSheets = r.adoptedStyleSheets.filter((x) => x !== sh);
          });
        } catch {
          /* a root that refuses the sheet: what it holds may stay unhittable (caught by the residual check) */
        }
      }
    }
    for (const e of scan.inert) {
      if (!builtIn(e)) continue;
      const saved = e.getAttribute("inert") ?? "";
      e.removeAttribute("inert");
      undo.push(() => e.setAttribute("inert", saved));
    }
  } catch {
    run();
    return () => undefined;
  }
  return run;
}

/** The layers at `p` down to `target`, top first, looking into the shadow trees of hosts above it. */
function layersAt(ctx: Ctx, p: Point): Layer[] {
  const out: Layer[] = [];
  const add = (els: readonly Element[], stopAt: Element | null, depth: number): boolean => {
    for (const e of els) {
      if (e === stopAt) return false;
      if (e === ctx.target) {
        out.push({ kind: "target" });
        return true;
      }
      if (isOwnUi(e)) {
        out.push({ kind: "own" });
        continue;
      }
      // A shadow host above the field: what its shadow tree paints there comes first. (An ancestor of
      // the field listed above it, e.g. over a negative z-index field, is judged like any box.)
      const sr = depth < 8 && !holds(e, ctx.target) ? platform.shadowRootOf(e) : null;
      if (sr && add(sr.elementsFromPoint(p.x, p.y), e, depth + 1)) return true;
      out.push({ kind: "page", paint: paintOf(e, p, ctx) });
    }
    return false;
  };
  // From the target's own root: its shadow tree's elements come back as themselves, the rest retargeted.
  const root = ctx.target.getRootNode() as Document | ShadowRoot;
  add(root.elementsFromPoint(p.x, p.y), null, 0);
  return out;
}

/** Boxes over the area that stayed un-hit-testable after the unlock and paint opaquely (fail closed). */
function residualCover(doc: Document, scan: Scan, ctx: Ctx): boolean {
  const win = doc.defaultView ?? window;
  const centre = { x: ctx.targetRect.x + ctx.targetRect.width / 2, y: ctx.targetRect.y + ctx.targetRect.height / 2 };
  const opaque = (e: Element): boolean => !holds(e, ctx.target) && !holds(ctx.target, e) && paintCovers(paintOf(e, centre, ctx));
  // Inert custom elements (not unlocked) and anything inside them.
  for (const e of scan.inert) {
    if (e.hasAttribute("inert") && !holds(e, ctx.target)) {
      if (opaque(e)) return true;
      for (const d of Array.from(e.querySelectorAll("*"))) if (overlaps(d.getBoundingClientRect(), ctx.targetRect) && opaque(d)) return true;
    }
  }
  // Boxes still `pointer-events:none` (an inline !important, a :host !important rule, an earlier layer).
  for (const r of scan.roots) {
    const w = doc.createTreeWalker(r, NodeFilter.SHOW_ELEMENT, { acceptNode: (n) => (isOwnHost(n as Element) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT) });
    for (let n = w.nextNode(); n !== null; n = w.nextNode()) {
      const e = n as Element;
      if (!overlaps(e.getBoundingClientRect(), ctx.targetRect)) continue;
      if (win.getComputedStyle(e).pointerEvents === "none" && opaque(e)) return true;
    }
  }
  return false;
}

/** One frame level: per-point results for `target` (the field, or the frame element holding it). */
function measureLevel(doc: Document, target: Element, rect: Rect, points: readonly Point[]): { hits: PointHit[]; topLayer: FieldMeasure["topLayer"] } {
  const scan = scanRoots(doc, rect);
  const ctx: Ctx = { target, targetRect: rect, opacity: new Map() };
  const restore = unlock(scan);
  let hits: PointHit[];
  try {
    hits = points.map((p, i) => stackVerdict(layersAt(ctx, p), i === 0));
    if (residualCover(doc, scan, ctx)) hits = hits.map((h) => worse(h, "covered"));
  } finally {
    restore();
  }
  // Paint outside boxes (shadow spread, outline rings): stacking unknown, so an opaque one over a point covers it.
  for (const o of scan.outside) {
    if (holds(o.e, target) || holds(target, o.e) || isOwnUi(o.e)) continue;
    hits = hits.map((h, i) => {
      const p = points[i]!;
      return shadowCovers(o.box, o.shadows, p) || outlineCovers(o.box, o.outline.w, o.outline.o, o.outline.alpha, p) ? worse(h, "covered") : h;
    });
  }
  let topLayer: FieldMeasure["topLayer"] = "none";
  const now = Date.now();
  for (const e of scan.topLayer) {
    if (holds(e, target)) continue;
    if (overlaps(e.getBoundingClientRect(), rect)) return { hits, topLayer: "overlaps" };
    const at = topLayerOpenedAt(e);
    if (at !== null && now - at < RECENT_TOP_LAYER_MS) topLayer = "recent";
  }
  return { hits, topLayer };
}

function viewportOf(win: Window): { width: number; height: number } {
  return { width: win.innerWidth, height: win.innerHeight };
}

/** Measures the field; scrolls it into view first if any sample point is outside it (unless `scroll` is false). */
export function measureField(field: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement, scroll = true): FieldMeasure {
  const view = field.ownerDocument.defaultView ?? window;
  if (scroll && !samplePoints(field.getBoundingClientRect()).every((p) => inViewport(p, viewportOf(view)))) {
    // "instant": a page's `scroll-behavior: smooth` would otherwise leave the field where it was.
    field.scrollIntoView({ block: "center", inline: "nearest", behavior: "instant" });
  }
  // Everything below is measured after the scroll (research §3.3: re-check after any scrollIntoView).
  const r = field.getBoundingClientRect();
  const rect: Rect = { x: r.x, y: r.y, width: r.width, height: r.height };
  const viewport = viewportOf(view);
  const style = chainStyle(field);
  const fs = view.getComputedStyle(field);
  const cv = (field as HTMLInputElement & { checkVisibility?: (o: object) => boolean }).checkVisibility;
  const textInvisible = colorAlpha(fs.getPropertyValue("-webkit-text-fill-color") || fs.color) < MIN_OPACITY;
  const hidden = style.hidden || textInvisible || (cv ? !cv.call(field, { visibilityProperty: true }) : false);
  const fontSize = parseFloat(fs.fontSize);
  const fixed = samplePoints(rect);
  const points = [...fixed, ...randomPoints(rect)];
  let hits: PointHit[] = [];
  let topLayer: FieldMeasure["topLayer"] = "none";
  let parentOffscreen = false;
  const measurable = !hidden && rect.width >= MIN_SIZE && rect.height >= MIN_SIZE && fixed.every((p) => inViewport(p, viewport));
  if (measurable) {
    hits = points.map(() => "field");
    // The field's own frame, then each same-origin parent frame with the frame element as the target.
    let doc: Document = field.ownerDocument;
    let target: Element = field;
    let lvlRect = rect;
    let lvlPoints: Point[] = points;
    for (let depth = 0; depth < 8; depth++) {
      const lvl = measureLevel(doc, target, lvlRect, lvlPoints);
      hits = hits.map((h, i) => worse(h, lvl.hits[i] ?? "missed"));
      if (lvl.topLayer === "overlaps" || (lvl.topLayer === "recent" && topLayer === "none")) topLayer = lvl.topLayer;
      const fe = frameElementOf(doc.defaultView ?? window);
      const pv = fe?.ownerDocument.defaultView;
      if (!fe || !pv) break;
      const fr = fe.getBoundingClientRect();
      const fst = pv.getComputedStyle(fe);
      const dx = fr.x + fe.clientLeft + parseFloat(fst.paddingLeft);
      const dy = fr.y + fe.clientTop + parseFloat(fst.paddingTop);
      lvlRect = { x: lvlRect.x + dx, y: lvlRect.y + dy, width: lvlRect.width, height: lvlRect.height };
      lvlPoints = lvlPoints.map((p) => ({ x: p.x + dx, y: p.y + dy }));
      if (!lvlPoints.every((p) => inViewport(p, viewportOf(pv)))) {
        parentOffscreen = true;
        break;
      }
      doc = fe.ownerDocument;
      target = fe;
    }
  }
  return {
    rect,
    viewport,
    hidden,
    opacity: style.opacity,
    minOpacity: style.minOpacity,
    paintedAway: style.paintedAway,
    fontSize: Number.isFinite(fontSize) ? fontSize : 16,
    hits,
    parentOffscreen,
    topLayer,
  };
}

export function checkField(field: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement, scroll = true): Visibility {
  if (!field.isConnected || field.disabled || (!(field instanceof HTMLSelectElement) && field.readOnly)) return "field_hidden";
  return visibilityVerdict(measureField(field, scroll));
}

/**
 * A click at `p` lands on our `host` with nothing of the page's above it (Tóth: hit-test before acting
 * on a click on our UI): the page's `pointer-events:none` and inert boxes are made hit-testable for the
 * test, as for a fill, and no page top-layer element that doesn't hold `anchor` overlaps `ownRect` (our
 * surface's box; shadow trees included).
 */
export function clickLandsOn(host: Element, p: Point, anchor: Element | null, ownRect: Rect): boolean {
  const doc = host.ownerDocument;
  const area = { x: p.x - 1, y: p.y - 1, width: 2, height: 2 };
  const scan = scanRoots(doc, area);
  if (scan.topLayer.some((e) => !(anchor && holds(e, anchor)) && overlaps(e.getBoundingClientRect(), ownRect))) return false;
  const restore = unlock(scan);
  try {
    return doc.elementsFromPoint(p.x, p.y)[0] === host;
  } finally {
    restore();
  }
}
