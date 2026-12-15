// The classifier's feature record (docs/spec/form-fill.md §3–4): what the user sees around each
// candidate input of this frame (visible label text found through <label>, aria-labelledby, a
// floating label or geometry; headings; button text; field order and boxes) plus the developer
// attributes as weak signals. No field values, no URL. DOM reads only, no writes, so all the layout
// reads of one scan happen in one pass (research §2.3). Scoring is the core's (pvault-core formfill).

import { type Control, deepControls, isUsable } from "./inputs.js";

export type { Control } from "./inputs.js";

export type LabelSource = "label_for" | "label_wrap" | "aria_labelledby" | "floating" | "left" | "above" | "table" | "none";

export interface RectRecord {
  readonly x: number;
  readonly y: number;
  readonly w: number;
  readonly h: number;
}

export interface FieldRecord {
  readonly input_type: string;
  readonly label: string;
  readonly label_source: LabelSource;
  readonly near: string;
  readonly placeholder: string;
  readonly aria: string;
  readonly attrs: string;
  readonly autocomplete: string;
  readonly max_length: number;
  readonly numeric: boolean;
  readonly rect: RectRecord;
  readonly visible: boolean;
  /** F2 (form-fill.md §10.1): the raw `name` / `id`, tie-breakers of a correction's anchor only. */
  readonly name: string;
  readonly id: string;
  /** F3 (form-fill.md §11.1): a select's options (text + value), never which one is selected. */
  readonly options?: OptionRecord[];
}

export interface OptionRecord {
  readonly text: string;
  readonly value: string;
}

export interface GroupRecord {
  readonly form: boolean;
  readonly headings: string[];
  readonly fields: FieldRecord[];
}

export type ButtonKind = "submit" | "button" | "link" | "other";

export interface ButtonRecord {
  readonly text: string;
  readonly aria: string;
  readonly kind: ButtonKind;
  readonly group: number | null;
}

export interface PageRecord {
  readonly groups: GroupRecord[];
  readonly buttons: ButtonRecord[];
}

/** A record and the elements its entries describe, in the same order. */
export interface Scan {
  readonly record: PageRecord;
  readonly inputs: Control[][];
  readonly buttons: Element[];
}

// Limits of form-fill.md §2 (the worker and the core check them again).
export const MAX_FIELDS = 200;
export const MAX_GROUPS = 50;
export const MAX_BUTTONS = 64;
export const MAX_HEADINGS = 8;
export const MAX_STR = 256;
export const MAX_OPTIONS = 300;
export const MAX_OPTIONS_TOTAL = 1000;
export const MAX_OPTION_STR = 64;

const NOT_CANDIDATE = new Set([
  "checkbox", "radio", "submit", "button", "hidden", "file", "image", "reset", "range", "color",
  "datetime-local", "month", "week", "time",
]);
const SKIP_TEXT = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "OPTION", "SELECT", "TEXTAREA", "TEMPLATE", "BUTTON"]);
const LEFT_REACH = 320;
const ABOVE_REACH = 64;

/** Whether a control is a classifier candidate (form-fill.md §3, §11.1: selects and textareas too). */
export function isCandidate(i: Control): boolean {
  if (i instanceof HTMLSelectElement) return !i.disabled && !i.multiple;
  if (i instanceof HTMLTextAreaElement) return !i.disabled && !i.readOnly;
  return !NOT_CANDIDATE.has(i.type.toLowerCase()) && !i.disabled && !i.readOnly;
}

/** Collapsed whitespace, at most MAX_STR code points (never half a surrogate pair: review F1-7). */
function clip(s: string): string {
  const t = s.replace(/\s+/g, " ").trim();
  if (t.length <= MAX_STR) return t;
  return Array.from(t).slice(0, MAX_STR).join("");
}

/** At most `n` code points. */
function clipTo(s: string, n: number): string {
  return s.length <= n ? s : Array.from(s).slice(0, n).join("");
}

/** Trims label decorations (`*`, `:`, brackets) the way the engines do. */
function tidy(s: string): string {
  return clip(s.replace(/[*:()]+/g, " "));
}

interface Box {
  readonly left: number;
  readonly top: number;
  readonly right: number;
  readonly bottom: number;
}

function boxOf(r: DOMRect): Box {
  return { left: r.left, top: r.top, right: r.right, bottom: r.bottom };
}

function intersect(a: Box, b: Box): Box | null {
  const left = Math.max(a.left, b.left);
  const top = Math.max(a.top, b.top);
  const right = Math.min(a.right, b.right);
  const bottom = Math.min(a.bottom, b.bottom);
  return right > left && bottom > top ? { left, top, right, bottom } : null;
}

/** The parent across shadow boundaries (an open shadow root's host). */
function parentAcross(n: Node): Element | null {
  if (n.parentElement) return n.parentElement;
  const r = n.parentNode;
  return r instanceof ShadowRoot ? r.host : null;
}

function closestAcross(e: Element, selector: string): Element | null {
  for (let c: Element | null = e; c; c = parentAcross(c)) if (c.matches(selector)) return c;
  return null;
}

/** One scan's cached style / clip / text reads. */
class Reader {
  private readonly styles = new Map<Element, CSSStyleDeclaration>();
  private readonly shown = new Map<Element, boolean>();
  private readonly clips = new Map<Element, Box | null>();
  private readonly range: Range;
  private readonly page: Box;

  constructor(doc: Document) {
    this.range = doc.createRange();
    const w = doc.defaultView;
    const sx = w?.scrollX ?? 0;
    const sy = w?.scrollY ?? 0;
    const de = doc.documentElement;
    // The scrollable page in viewport coordinates: text further left or above can't be scrolled to.
    this.page = { left: -sx, top: -sy, right: Math.max(de.scrollWidth, w?.innerWidth ?? 0) - sx, bottom: Math.max(de.scrollHeight, w?.innerHeight ?? 0) - sy };
  }

  /** Whether a box lies at least partly on the scrollable page (not parked at -9999px). */
  onPage(b: Box): boolean {
    return intersect(b, this.page) !== null;
  }

  style(e: Element): CSSStyleDeclaration {
    let s = this.styles.get(e);
    if (!s) {
      s = getComputedStyle(e);
      this.styles.set(e, s);
    }
    return s;
  }

  /** The element renders with visible, non-transparent text. */
  private elementShown(e: Element): boolean {
    let v = this.shown.get(e);
    if (v === undefined) {
      const cv = (e as Element & { checkVisibility?: (o: object) => boolean }).checkVisibility;
      if (cv) v = cv.call(e, { opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true });
      else {
        const s = this.style(e);
        v = s.display !== "none" && s.visibility !== "hidden" && Number(s.opacity) > 0;
      }
      if (v && parseFloat(this.style(e).fontSize) < 6) v = false;
      this.shown.set(e, v);
    }
    return v;
  }

  /** The box an element's content is clipped to (overflow, clip, clip-path), in viewport coordinates. */
  private clipBox(e: Element | null): Box | null {
    if (!e) return this.page;
    const hit = this.clips.get(e);
    if (hit !== undefined) return hit;
    let box = this.clipBox(parentAcross(e));
    if (box) {
      const s = this.style(e);
      const clips = s.overflowX !== "visible" || s.overflowY !== "visible";
      const zeroClip = /rect\(\s*0(px)?[\s,]+0(px)?[\s,]+0(px)?[\s,]+0(px)?\s*\)/.test(s.clip) && s.position === "absolute";
      const zeroPath = /inset\(\s*50%|circle\(\s*0|polygon\(\s*0(px)?\s+0(px)?\s*,\s*0(px)?\s+0(px)?\s*,\s*0(px)?\s+0(px)?\s*\)/.test(s.clipPath);
      if (zeroClip || zeroPath) box = null;
      else if (clips) box = intersect(box, boxOf(e.getBoundingClientRect()));
    }
    this.clips.set(e, box);
    return box;
  }

  private readonly boxes = new Map<Text, Box | null>();
  private readonly lists = new Map<Node, Array<{ node: Text; box: Box }>>();

  /** The visible box of a text node, or null when the user can't see it (form-fill.md §4.1). Cached. */
  textBox(t: Text): Box | null {
    const hit = this.boxes.get(t);
    if (hit !== undefined) return hit;
    const box = this.measure(t);
    this.boxes.set(t, box);
    return box;
  }

  private measure(t: Text): Box | null {
    const p = t.parentElement;
    if (!p || !this.elementShown(p)) return null;
    if (!/\S/.test(t.data)) return null;
    this.range.selectNodeContents(t);
    const clipBox = this.clipBox(p);
    if (!clipBox) return null;
    let out: Box | null = null;
    for (const r of Array.from(this.range.getClientRects())) {
      if (r.width < 2 || r.height < 2) continue;
      const v = intersect(boxOf(r), clipBox);
      if (!v || v.right - v.left < 2 || v.bottom - v.top < 2) continue;
      out = out ? { left: Math.min(out.left, v.left), top: Math.min(out.top, v.top), right: Math.max(out.right, v.right), bottom: Math.max(out.bottom, v.bottom) } : v;
    }
    return out;
  }

  /** Every visible text node under `root` (not entering shadow roots or form controls), tree order. Cached per root. */
  private all(root: Node): Array<{ node: Text; box: Box }> {
    const hit = this.lists.get(root);
    if (hit) return hit;
    const out: Array<{ node: Text; box: Box }> = [];
    const doc = root.ownerDocument ?? (root as Document);
    const w = doc.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode: (n) => {
        if (n instanceof Element) return SKIP_TEXT.has(n.tagName) || n instanceof HTMLInputElement ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_SKIP;
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    for (let n = w.nextNode(); n; n = w.nextNode()) {
      const box = this.textBox(n as Text);
      if (box) out.push({ node: n as Text, box });
    }
    this.lists.set(root, out);
    return out;
  }

  /** Visible text nodes under `root`, leaving out those inside an element `skip` accepts (up to `root`). */
  texts(root: Node, skip?: (e: Element) => boolean): Array<{ node: Text; box: Box }> {
    const items = this.all(root);
    if (!skip) return items;
    return items.filter((it) => {
      for (let e = it.node.parentElement; e && e !== root; e = e.parentElement) if (skip(e)) return false;
      return true;
    });
  }

  /** The visible text of an element. */
  visibleText(e: Element, skip?: (e: Element) => boolean): string {
    return clip(this.texts(e, skip).map((t) => t.node.data).join(" "));
  }
}

function fieldBox(i: Control): Box {
  return boxOf(i.getBoundingClientRect());
}

/** The nearest element of `e` that doesn't contain `input`, widened over inline wrappers. */
function textBlock(r: Reader, from: Element, input: Element): Element {
  let el = from;
  for (;;) {
    const p = parentAcross(el);
    if (!p || p.contains(input) || !r.style(el).display.startsWith("inline")) return el;
    el = p;
  }
}

/**
 * Whether a <label> sits where the user would read it as this field's label: around it, over it,
 * left of it on the same line or just above it. A `for` that points at another field than the one
 * it is drawn next to (an off-by-one id) doesn't make it this field's label (D68: the visible
 * label, not the code's).
 */
function besideField(lb: Box, fb: Box): boolean {
  if (intersect(lb, fb)) return true;
  const h = lb.bottom - lb.top;
  const vOverlap = Math.min(lb.bottom, fb.bottom) - Math.max(lb.top, fb.top);
  if (lb.right <= fb.left + 4 && vOverlap >= h * 0.5 && fb.left - lb.right <= LEFT_REACH) return true;
  const hOverlap = Math.min(lb.right, fb.right) - Math.max(lb.left, fb.left);
  return lb.bottom <= fb.top + 4 && hOverlap > 0 && fb.top - lb.bottom <= ABOVE_REACH;
}

/** The labels of `input` the user sees beside it (code labels plus Chromium's `for=<name>` fallback). */
function codeLabels(r: Reader, input: Control): HTMLLabelElement[] {
  const labels: HTMLLabelElement[] = Array.from(input.labels ?? []);
  if (labels.length === 0 && input.name) {
    const root = input.getRootNode() as Document | ShadowRoot;
    const byName = root.querySelector?.(`label[for="${CSS.escape(input.name)}"]`);
    if (byName instanceof HTMLLabelElement && !root.getElementById?.(input.name)) labels.push(byName);
  }
  const fb = fieldBox(input);
  return labels.filter((l) => {
    if (l.contains(input)) return true;
    const boxes = r.texts(l).map((t) => t.box);
    if (boxes.length === 0) return false;
    const lb = boxes.reduce((a, b) => ({ left: Math.min(a.left, b.left), top: Math.min(a.top, b.top), right: Math.max(a.right, b.right), bottom: Math.max(a.bottom, b.bottom) }));
    return besideField(lb, fb);
  });
}

interface LabelResult {
  readonly label: string;
  readonly source: LabelSource;
  readonly near: string;
}

/**
 * The visible label of `input` (form-fill.md §4.2). `owned` maps every candidate's own <label>
 * elements to it, so another field's label never becomes this one's.
 */
function labelOf(r: Reader, input: Control, owned: Map<Element, Control>, formOf: Element | null): LabelResult {
  const skipOthers = (e: Element): boolean => {
    const o = owned.get(e);
    return o !== undefined && o !== input;
  };
  let label = "";
  let source: LabelSource = "none";
  for (const l of codeLabels(r, input)) {
    const t = tidy(r.visibleText(l, (e) => e instanceof HTMLInputElement));
    if (t) {
      label = label ? `${label} ${t}` : t;
      source = l.contains(input) ? "label_wrap" : "label_for";
    }
  }
  if (!label) {
    const ids = (input.getAttribute("aria-labelledby") ?? "").split(/\s+/).filter(Boolean).slice(0, 8);
    const root = input.getRootNode() as Document | ShadowRoot;
    const t = tidy(ids.map((id) => root.getElementById?.(id)).filter((e): e is HTMLElement => e instanceof HTMLElement).map((e) => r.visibleText(e)).join(" "));
    if (t) {
      label = t;
      source = "aria_labelledby";
    }
  }
  const fb = fieldBox(input);
  if (!label) {
    // Floating label: an element after the input that sits over it (Chromium's overlaying rule).
    const after: Element[] = [];
    for (let s = input.nextElementSibling; s && after.length < 4; s = s.nextElementSibling) after.push(s);
    for (let s = input.parentElement?.nextElementSibling ?? null; s && after.length < 6; s = s.nextElementSibling) after.push(s);
    for (const s of after) {
      if (s.querySelector("input,select,textarea") || s instanceof HTMLInputElement) continue;
      const b = boxOf(s.getBoundingClientRect());
      const over = intersect(b, fb) !== null && b.left >= fb.left - 2 && b.right <= fb.right + 2 && b.bottom <= fb.bottom + 2;
      if (!over) continue;
      const t = tidy(r.visibleText(s, skipOthers));
      if (t) {
        label = t;
        source = "floating";
        break;
      }
    }
  }
  // Geometry: visible text left on the same line or directly above, within the field's container.
  let container: Element = input;
  for (let k = 0; k < 4; k++) {
    const p = parentAcross(container);
    if (!p || p === formOf?.parentElement) break;
    container = p;
    if (p === formOf) break;
  }
  // Another field's label and button text never label this field (checked after the cheap box test).
  const excluded = (it: { node: Text }): boolean => {
    for (let e = it.node.parentElement; e && e !== container; e = e.parentElement) {
      if (skipOthers(e) || e instanceof HTMLButtonElement || e.getAttribute("role") === "button") return true;
    }
    return false;
  };
  // Nearest first, per side; the label is the nearest text on the same line to the left, else the
  // nearest directly above (a row layout's "Label: [field]" beats the previous row's hint text).
  const lefts: Array<{ el: Element; gap: number }> = [];
  const aboves: Array<{ el: Element; gap: number }> = [];
  for (const it of r.texts(container)) {
    const b = it.box;
    const h = b.bottom - b.top;
    const el = it.node.parentElement;
    if (!el) continue;
    if (b.right > fb.left + 4 && b.bottom > fb.top + 4) continue; // neither left nor above
    if (excluded(it)) continue;
    const vOverlap = Math.min(b.bottom, fb.bottom) - Math.max(b.top, fb.top);
    if (b.right <= fb.left + 4 && vOverlap >= h * 0.5 && fb.left - b.right <= LEFT_REACH) lefts.push({ el, gap: fb.left - b.right });
    const hOverlap = Math.min(b.right, fb.right) - Math.max(b.left, fb.left);
    if (b.bottom <= fb.top + 4 && hOverlap > 0 && fb.top - b.bottom <= ABOVE_REACH) aboves.push({ el, gap: fb.top - b.bottom });
  }
  lefts.sort((a, b) => a.gap - b.gap);
  aboves.sort((a, b) => a.gap - b.gap);
  const textOf = (el: Element): string => tidy(r.visibleText(textBlock(r, el, input), skipOthers));
  const inCell = (el: Element): boolean => {
    const cell = closestAcross(el, "td,th,dt");
    return cell !== null && !cell.contains(input);
  };
  if (!label) {
    // A definition list: the <dt> before the field's <dd> (Chromium's InferLabelFromAncestors).
    const dd = closestAcross(input, "dd");
    let dt = dd?.previousElementSibling ?? null;
    while (dt && dt.tagName !== "DT" && dt.tagName !== "DD") dt = dt.previousElementSibling;
    if (dt?.tagName === "DT") {
      const t = tidy(r.visibleText(dt));
      if (t) {
        label = t;
        source = "table";
      }
    }
  }
  const candidates: Array<{ el: Element; side: "left" | "above" }> = [
    ...lefts.slice(0, 2).map((x) => ({ el: x.el, side: "left" as const })),
    ...aboves.slice(0, 2).map((x) => ({ el: x.el, side: "above" as const })),
  ];
  const texts: string[] = [];
  for (const c of candidates) {
    const t = textOf(c.el);
    if (!t) continue;
    if (!label) {
      label = t;
      source = inCell(c.el) ? "table" : c.side;
    } else if (t !== label && !texts.includes(t)) texts.push(t);
  }
  let near = texts.join(" ");
  if (near === label) near = "";
  return { label: clip(label), source: label ? source : "none", near: clip(near) };
}

function headingsFor(r: Reader, doc: Document, inputs: readonly Control[], form: HTMLFormElement | null, boxes: readonly Box[]): string[] {
  const out: string[] = [];
  const push = (e: Element): void => {
    if (out.length >= MAX_HEADINGS) return;
    const t = tidy(r.visibleText(e));
    if (t && !out.includes(t)) out.push(t);
  };
  const fs = inputs[0] ? closestAcross(inputs[0], "fieldset") : null;
  const legend = fs?.querySelector(":scope > legend");
  if (legend) push(legend);
  if (form) for (const h of Array.from(form.querySelectorAll("legend,h1,h2,h3,h4,h5,h6,[role=heading]"))) push(h);
  // The nearest visible heading above the group (geometry), in the field's tree and the document.
  const top = Math.min(...boxes.map((b) => b.top));
  const leftX = Math.min(...boxes.map((b) => b.left));
  const rightX = Math.max(...boxes.map((b) => b.right));
  const roots = new Set<Document | ShadowRoot>([doc]);
  for (const i of inputs) roots.add(i.getRootNode() as Document | ShadowRoot);
  let best: { e: Element; bottom: number } | null = null;
  for (const root of roots) {
    for (const h of Array.from(root.querySelectorAll("h1,h2,h3,h4,h5,h6,[role=heading]"))) {
      if (form?.contains(h)) continue;
      const b = boxOf(h.getBoundingClientRect());
      if (b.bottom > top + 4 || Math.min(b.right, rightX) - Math.max(b.left, leftX) <= 0) continue;
      if (!best || b.bottom > best.bottom) best = { e: h, bottom: b.bottom };
    }
  }
  if (best) push(best.e);
  return out;
}

function buttonKind(e: Element): ButtonKind {
  if (e instanceof HTMLInputElement) return e.type === "submit" || e.type === "image" ? "submit" : "button";
  if (e instanceof HTMLButtonElement) {
    const t = (e.getAttribute("type") ?? "").toLowerCase();
    return t === "submit" || (t === "" && e.form !== null) ? "submit" : "button";
  }
  return e instanceof HTMLAnchorElement ? "link" : "other";
}

/** The common container of formless fields: their nearest common ancestor, one level up. */
function commonContainer(inputs: readonly Control[]): Element | null {
  let c: Element | null = inputs[0] ? parentAcross(inputs[0]) : null;
  while (c && !inputs.every((i) => c!.contains(i) || (i.getRootNode() instanceof ShadowRoot && c!.contains((i.getRootNode() as ShadowRoot).host)))) c = parentAcross(c);
  return c ? (parentAcross(c) ?? c) : null;
}

// The same controls save-capture.ts listens to for clicks.
const BUTTON_SELECTOR = 'button,input[type="submit"],input[type="button"],input[type="image"],[role="button"],a';
const FRAME_BUTTON_SELECTOR = 'button,input[type="submit"],input[type="button"],input[type="image"],[role="button"]';

/**
 * Builds this frame's record (form-fill.md §3). `shadows` collects the open shadow roots met (for the
 * scan's mutation observers).
 */
export function buildScan(doc: Document, shadows?: ShadowRoot[]): Scan {
  const r = new Reader(doc);
  const all = deepControls(doc, shadows).filter(isCandidate);
  const shown = new Map<Control, boolean>();
  for (const i of all) shown.set(i, isUsable(i) && r.onPage(fieldBox(i)));
  // Groups in order of their first field; groups with no visible field are dropped before the caps
  // are applied, so hidden inputs and forms can't push the login form out (review F1-6).
  const byGroup = new Map<HTMLFormElement | null, Control[]>();
  for (const i of all) {
    const form = i.form ?? (closestAcross(i, "form") as HTMLFormElement | null);
    const g = byGroup.get(form);
    if (g) g.push(i);
    else byGroup.set(form, [i]);
  }
  for (const [form, members] of byGroup) if (!members.some((i) => shown.get(i))) byGroup.delete(form);
  let count = 0;
  let optionsLeft = MAX_OPTIONS_TOTAL;
  let groupsLeft = MAX_GROUPS;
  for (const [form, members] of byGroup) {
    if (groupsLeft <= 0 || count >= MAX_FIELDS) {
      byGroup.delete(form);
      continue;
    }
    groupsLeft--;
    const keep = members.slice(0, MAX_FIELDS - count);
    count += keep.length;
    byGroup.set(form, keep);
  }
  // Labels drawn beside the field their code points at; the others are free text for geometry.
  const owned = new Map<Element, Control>();
  for (const i of all) if (shown.get(i)) for (const l of codeLabels(r, i)) if (!owned.has(l)) owned.set(l, i);

  const groups: GroupRecord[] = [];
  const inputs: Control[][] = [];
  const buttons: ButtonRecord[] = [];
  const buttonEls: Element[] = [];
  const seen = new Set<Element>();
  for (const [form, members] of byGroup) {
    // Usable (detect.ts) and on the page: a field parked off-screen is a honeypot, not a field.
    const visible = members.map((i) => shown.get(i) === true);
    if (!visible.some(Boolean)) continue;
    const gi = groups.length;
    const boxes = members.filter((_, k) => visible[k]).map(fieldBox);
    const fields: FieldRecord[] = members.map((i, k) => {
      const v = visible[k]!;
      const l: LabelResult = v ? labelOf(r, i, owned, form) : { label: "", source: "none", near: "" };
      const rect = i.getBoundingClientRect();
      const pattern = i.getAttribute("pattern") ?? "";
      const select = i instanceof HTMLSelectElement;
      const inputType = select ? "select" : i instanceof HTMLTextAreaElement ? "textarea" : i.type.toLowerCase();
      const placeholder = select ? "" : i.value === "" ? clip(i.placeholder) : "";
      const field: FieldRecord = {
        input_type: inputType,
        label: l.label,
        label_source: l.source,
        near: l.near,
        placeholder,
        aria: clip(i.getAttribute("aria-label") ?? ""),
        attrs: clip(`${i.name} ${i.id} ${typeof i.className === "string" ? i.className : ""}`),
        autocomplete: clip((i.getAttribute("autocomplete") ?? "").toLowerCase()),
        max_length: select ? -1 : i.maxLength,
        numeric: !select && (i.inputMode === "numeric" || i.inputMode === "decimal" || i.type === "number" || /^(\^?\[0-9\]|\^?\\d)/.test(pattern)),
        rect: { x: Math.round(rect.x), y: Math.round(rect.y), w: Math.round(rect.width), h: Math.round(rect.height) },
        visible: v,
        name: clip(i.name),
        id: clip(i.id),
      };
      if (!select || optionsLeft <= 0) return field;
      const options: OptionRecord[] = [];
      for (const o of Array.from(i.options)) {
        if (options.length >= MAX_OPTIONS || optionsLeft <= 0) break;
        options.push({ text: clipTo(o.text.replace(/\s+/g, " ").trim(), MAX_OPTION_STR), value: clipTo(o.value, MAX_OPTION_STR) });
        optionsLeft--;
      }
      return options.length > 0 ? { ...field, options } : field;
    });
    groups.push({ form: form !== null, headings: headingsFor(r, doc, members, form, boxes), fields });
    inputs.push(members);
    const scope: Element | null = form ?? commonContainer(members.filter((_, k) => visible[k]));
    if (!scope) continue;
    for (const b of Array.from(scope.querySelectorAll(BUTTON_SELECTOR))) {
      if (!form && b.closest("form")) continue;
      addButton(b, gi);
    }
  }
  // The frame's other buttons (no group): their text still tells a click handler whether they read
  // like a submit (form-fill.md §7.5; SPA layouts put the button outside any form). Links outside
  // the groups aren't measured.
  if (groups.length > 0) for (const b of Array.from(doc.querySelectorAll(FRAME_BUTTON_SELECTOR))) addButton(b, null);
  return { record: { groups, buttons }, inputs, buttons: buttonEls };

  function addButton(b: Element, group: number | null): void {
    if (buttons.length >= MAX_BUTTONS || seen.has(b)) return;
    const text = b instanceof HTMLInputElement ? clip(b.value) : r.visibleText(b);
    const box = b.getBoundingClientRect();
    if (box.width < 2 || box.height < 2) return;
    if (!text && !(b.getAttribute("aria-label") ?? "")) return;
    seen.add(b);
    buttons.push({ text, aria: clip(b.getAttribute("aria-label") ?? ""), kind: buttonKind(b), group });
    buttonEls.push(b);
  }
}
