// F4 payment-card fill + save in the page (docs/spec/form-fill.md §12; D69, D70). Content script side:
//
// - which fields carry the card offer: the card-typed fields of a card group (§12.2), decided from the
//   classifier's answer alone, so the icon is the same locked or unlocked (P4A-3);
// - `card.where`: the record of this frame and where the field the inline iframe is open for sits in it
//   (for the core's preview, built in the offscreen document); the group's elements are kept so the fill
//   can require the very same elements;
// - `card.apply`: the previewed values into those elements of **this frame only** (D69): re-scan,
//   re-classify, origin re-check (DC-8), every field the same element, the same card type, visible and
//   uncovered (F0), else nothing; selects first, then tree order;
// - save capture: a trusted submit of a card group sends the fields the owner typed (§12.7); the worker
//   accepts it only from the top frame or a frame of the top page's origin.
//
// Values arrive only in the apply message from our worker and go straight into the fields.

import * as platform from "../platform/index.js";
import { type CardApply, type CardFillResult, type CcType } from "../shared/card.js";
import { parseReply } from "../shared/messages.js";
import { classes } from "./classify.js";
import { checkField } from "./fill-visibility.js";
import { type Control, type Scan, buildScan } from "./form-record.js";
import { isFilledUnchangedControl, isTrustedControl, markFilledControl } from "./provenance.js";

/** A card field of the current scan. */
export interface CardField {
  readonly group: number;
  readonly cc: CcType;
}

function isTopFrame(): boolean {
  try {
    return window.top === window;
  } catch {
    return false;
  }
}

/**
 * Whether group `gi` may carry the card offer here (orchestrator 2026-11-21): a group with no number
 * field (the core's processor-frame rule, §12.2 rule 2) counts only in a subframe, never in the top
 * frame (a CVC-only box on a merchant page gets no icon).
 */
export function cardGroupAllowed(scan: Scan, gi: number, top: boolean = isTopFrame()): boolean {
  const fields = scan.record.groups[gi]!.fields;
  const ccs = scan.inputs[gi]!.map((c, fi) => (fields[fi]!.visible ? classes.ccOf(c) : null));
  if (!ccs.some((c) => c !== null)) return false;
  return !top || ccs.some((c) => c === "cc_number" || c === "cc_number_part");
}

/** The card-typed fields of every card group of `scan` (classified answers only, visible fields). */
export function cardFields(scan: Scan): Map<Control, CardField> {
  const out = new Map<Control, CardField>();
  scan.inputs.forEach((controls, gi) => {
    if (!cardGroupAllowed(scan, gi)) return;
    const fields = scan.record.groups[gi]!.fields;
    controls.forEach((c, fi) => {
      if (!fields[fi]!.visible) return;
      const cc = classes.ccOf(c);
      if (cc !== null) out.set(c, { group: gi, cc });
    });
  });
  return out;
}

function locate(scan: Scan, c: Control): [number, number] | null {
  for (let gi = 0; gi < scan.inputs.length; gi++) {
    const fi = scan.inputs[gi]!.indexOf(c);
    if (fi >= 0) return [gi, fi];
  }
  return null;
}

/** The answer to `card.where`. */
export interface CardWhere {
  readonly record: Scan["record"];
  readonly group: number;
  readonly field: number;
  readonly cc: CcType;
}

const nativeInputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;

function write(c: Control, value: string, option: number | null): boolean {
  if (c instanceof HTMLSelectElement) {
    const o = option === null ? null : c.options[option];
    if (!o || o.text.replace(/\s+/g, " ").trim() !== value) return false;
    c.selectedIndex = option!;
    return true;
  }
  if (!(c instanceof HTMLInputElement)) return false;
  if (nativeInputSetter) nativeInputSetter.call(c, value);
  else c.value = value;
  return true;
}

function announce(c: Control, value: string): void {
  c.focus({ preventScroll: true });
  if (!(c instanceof HTMLSelectElement)) {
    c.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
  } else {
    c.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  }
  c.dispatchEvent(new Event("change", { bubbles: true }));
  markFilledControl(c);
}

export interface CardApplyOutcome {
  readonly result: CardFillResult;
  readonly skipped: number;
}

export class CardFeature {
  private preview: { readonly anchor: Control; readonly els: readonly Control[] } | null = null;

  constructor(private readonly refresh: (scan: Scan) => Promise<boolean> = (scan) => classes.refresh(scan, { force: true })) {}

  /** `card.where` for the field the inline iframe is open for; null when it isn't a card field. */
  where(anchor: Control | null): CardWhere | null {
    this.preview = null;
    if (!anchor) return null;
    const scan = buildScan(document);
    const at = locate(scan, anchor);
    if (!at) return null;
    const [gi, fi] = at;
    const cc = classes.ccOf(anchor);
    if (cc === null || !scan.record.groups[gi]!.fields[fi]!.visible || !cardGroupAllowed(scan, gi)) return null;
    this.preview = { anchor, els: [...scan.inputs[gi]!] };
    return { record: scan.record, group: gi, field: fi, cc };
  }

  reset(): void {
    this.preview = null;
  }

  /** `card.apply` (§12.5): all or nothing, this frame only. */
  async apply(m: CardApply): Promise<CardApplyOutcome> {
    const p = this.preview;
    if (m.origin !== location.origin) return { result: "origin_changed", skipped: 0 };
    if (!p || m.writes.length === 0) return { result: "no_field", skipped: 0 };
    const scan = buildScan(document);
    await this.refresh(scan);
    if (m.origin !== location.origin) return { result: "origin_changed", skipped: 0 };
    const at = locate(scan, p.anchor);
    if (!at) return { result: "page_changed", skipped: 0 };
    const [gi] = at;
    if (!cardGroupAllowed(scan, gi)) return { result: "page_changed", skipped: 0 };
    const now = scan.inputs[gi]!;
    const targets: Array<[Control, string, number | null, number]> = [];
    for (const w of m.writes) {
      const el = p.els[w.field];
      if (!el || now[w.field] !== el || classes.ccOf(el) !== w.cc || !scan.record.groups[gi]!.fields[w.field]!.visible) return { result: "page_changed", skipped: 0 };
      targets.push([el, w.value, w.option, w.field]);
    }
    for (const [el] of targets) {
      const v = checkField(el, false);
      if (v !== "ok" && v !== "field_offscreen") return { result: v, skipped: 0 };
    }
    // Selects first (a card-type change may re-render the rest), then tree order.
    targets.sort((a, b) => (a[0] instanceof HTMLSelectElement ? 0 : 1) - (b[0] instanceof HTMLSelectElement ? 0 : 1) || a[3] - b[3]);
    let skipped = 0;
    let first = true;
    for (const [el, value, option] of targets) {
      const v = el.isConnected ? checkField(el, true) : "field_hidden";
      if (v !== "ok") {
        if (first) return { result: v, skipped: 0 };
        skipped++;
        continue;
      }
      first = false;
      if (!write(el, value, option)) {
        skipped++;
        continue;
      }
      announce(el, value);
    }
    this.preview = null;
    return { result: "filled", skipped };
  }
}

// ---------------------------------------------------------------------------------------------------
// Save capture (§12.7)

export interface TypedCardField {
  field: number;
  value: string;
  option_text: string;
  filled: boolean;
}

/** The card fields of a card group the owner typed (values a script set count as empty, P4A-2). */
export function typedCardFields(scan: Scan, gi: number): TypedCardField[] {
  const out: TypedCardField[] = [];
  scan.inputs[gi]!.forEach((c, fi) => {
    if (!scan.record.groups[gi]!.fields[fi]!.visible) return;
    if (classes.ccOf(c) === null) return;
    if (!isTrustedControl(c)) return;
    const filled = isFilledUnchangedControl(c);
    const value = c.value.slice(0, 256);
    const option_text = c instanceof HTMLSelectElement ? (c.selectedOptions[0]?.text ?? "").replace(/\s+/g, " ").trim().slice(0, 256) : "";
    out.push({ field: fi, value, option_text, filled });
  });
  return out;
}

/** The last capture's dedup key: group, field count and a SHA-256 digest (never the values); cleared after 10 s. */
let lastCapture = "";
let lastCaptureTimer: ReturnType<typeof setTimeout> | null = null;
/** What the frame last heard from the worker: while locked nothing is captured (review L1). */
let lockedHere = false;

/** fill.ts tells us the worker's state after each `content.fillState` answer. */
export function setCardCaptureLocked(locked: boolean): void {
  lockedHere = locked;
}

/** The top frame or a frame of the top page's origin, on https (§12.7; the worker checks the same). */
function captureFrameOk(): boolean {
  if (location.protocol !== "https:") return false;
  let top = false;
  try {
    top = window.top === window;
  } catch {
    top = false;
  }
  if (top) return true;
  const a = location.ancestorOrigins;
  if (!a || a.length === 0) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== location.origin) return false;
  return true;
}

async function digest(typed: readonly TypedCardField[]): Promise<string> {
  const bytes = new TextEncoder().encode(JSON.stringify(typed));
  try {
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("");
  } finally {
    bytes.fill(0);
  }
}

/** A trusted submit of the group holding `from`: capture if it's a card group the owner typed into. */
export function captureCard(from: Element | null): void {
  // Nothing leaves this frame unless the worker could keep it (review L1).
  if (lockedHere || !captureFrameOk()) return;
  const scan = buildScan(document);
  let gi = -1;
  if (from) {
    const form = from instanceof HTMLFormElement ? from : (from.closest("form") as HTMLFormElement | null);
    for (let g = 0; g < scan.inputs.length && gi < 0; g++) {
      const els = scan.inputs[g]!;
      if (form ? els.some((e) => e.form === form) : els.some((e) => !e.form)) gi = g;
    }
  }
  if (gi < 0) return;
  if (!cardGroupAllowed(scan, gi)) return;
  const typed = typedCardFields(scan, gi);
  if (!typed.some((t) => !t.filled && t.value !== "")) return;
  // The same submit twice within 10 s isn't sent twice; the key holds no value (review M4).
  void (async () => {
    const key = `${gi}/${typed.length}/${await digest(typed)}`;
    if (key === lastCapture) return;
    lastCapture = key;
    if (lastCaptureTimer !== null) clearTimeout(lastCaptureTimer);
    lastCaptureTimer = setTimeout(() => {
      lastCapture = "";
      lastCaptureTimer = null;
    }, 10_000);
    try {
      parseReply(await platform.sendMessage({ type: "content.cardCapture", record: scan.record, group: gi, typed }));
    } catch {
      // A save offer is a convenience.
    }
  })();
}
