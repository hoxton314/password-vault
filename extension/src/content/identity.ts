// F3 identity and address fill + save in the page (docs/spec/form-fill.md §11). Content script side:
//
// - which fields carry the identity offer: the identity-typed fields of an identity group (§11.5),
//   decided from the classifier's answer alone, so the icon is the same locked or unlocked (P4A-3);
// - `identity.where`: the record of the frame and where the field the inline iframe is open for sits
//   in it (for the core's plan, built in the offscreen document); the group's elements are kept so the
//   fill can require the very same elements (§11.6);
// - `identity.apply`: the previewed values into those elements only: re-scan, re-classify, origin
//   re-check, every field the same element, the same identity type, visible and uncovered (F0), else
//   nothing; writes in tree order with the country first; a field hidden by an earlier write (a country
//   change re-rendering the form) is skipped and reported;
// - `identity.applyOne`: one ID number into the one field its own menu was opened on (§11.3);
// - save capture: a trusted submit of an identity group sends the fields the owner typed (§11.7).
//
// Values arrive only in the two apply messages from our worker and go straight into the fields.

import * as platform from "../platform/index.js";
import { type IdType, type IdentityApply, type IdentityApplyOne, type IdentityFillResult, isIdNumberType } from "../shared/identity.js";
import { parseReply } from "../shared/messages.js";
import { classes } from "./classify.js";
import { checkField } from "./fill-visibility.js";
import { type Control, type Scan, buildScan } from "./form-record.js";
import { markFilledControl, isTrustedControl, isFilledUnchangedControl } from "./provenance.js";

/** An identity field of the current scan. */
export interface IdentityField {
  readonly group: number;
  readonly id: IdType;
}

/** The identity-typed fields of every identity group of `scan` (classified answers only). */
export function identityFields(scan: Scan): Map<Control, IdentityField> {
  const out = new Map<Control, IdentityField>();
  scan.inputs.forEach((controls, gi) => {
    const fields = scan.record.groups[gi]!.fields;
    controls.forEach((c, fi) => {
      if (!fields[fi]!.visible) return;
      const id = classes.idOf(c);
      if (id !== null) out.set(c, { group: gi, id });
    });
  });
  return out;
}

/** Where a control sits in a scan: `[group, field]`, or null. */
export function locate(scan: Scan, c: Control): [number, number] | null {
  for (let gi = 0; gi < scan.inputs.length; gi++) {
    const fi = scan.inputs[gi]!.indexOf(c);
    if (fi >= 0) return [gi, fi];
  }
  return null;
}

/** The answer to `identity.where`. */
export interface Where {
  readonly record: Scan["record"];
  readonly group: number;
  readonly field: number;
  readonly id: IdType;
}

const nativeInputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
const nativeAreaSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")?.set;

function write(c: Control, value: string, option: number | null): boolean {
  if (c instanceof HTMLSelectElement) {
    // The option must still be there with the text the preview showed.
    const o = option === null ? null : c.options[option];
    if (!o || o.text.replace(/\s+/g, " ").trim() !== value) return false;
    c.selectedIndex = option!;
    return true;
  }
  if (c instanceof HTMLTextAreaElement) {
    if (nativeAreaSetter) nativeAreaSetter.call(c, value);
    else c.value = value;
    return true;
  }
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

/** F0 for any control (fill-visibility.ts measures inputs, selects and textareas alike). */
function visible(c: Control, scroll: boolean): ReturnType<typeof checkField> {
  return checkField(c, scroll);
}

/** The outcome of an identity fill, with the fields skipped mid-fill. */
export interface ApplyOutcome {
  readonly result: IdentityFillResult;
  readonly skipped: number;
}

export class IdentityFeature {
  /** The group the preview was built on: its elements at `where` time and the anchor field. */
  private preview: { readonly anchor: Control; readonly els: readonly Control[] } | null = null;

  constructor(private readonly refresh: (scan: Scan) => Promise<boolean> = (scan) => classes.refresh(scan, { force: true })) {}

  /** `identity.where` for the field the inline iframe is open for (`anchor`); null when it isn't one. */
  where(anchor: Control | null): Where | null {
    this.preview = null;
    if (!anchor) return null;
    const scan = buildScan(document);
    const at = locate(scan, anchor);
    if (!at) return null;
    const [gi, fi] = at;
    const id = classes.idOf(anchor);
    if (id === null || !scan.record.groups[gi]!.fields[fi]!.visible) return null;
    this.preview = { anchor, els: [...scan.inputs[gi]!] };
    return { record: scan.record, group: gi, field: fi, id };
  }

  /** Forgets the preview (the iframe closed). */
  reset(): void {
    this.preview = null;
  }

  /** `identity.apply` (§11.6). */
  async apply(m: IdentityApply): Promise<ApplyOutcome> {
    const p = this.preview;
    if (m.origin !== location.origin) return { result: "origin_changed", skipped: 0 };
    if (!p || m.writes.length === 0) return { result: "no_field", skipped: 0 };
    // The page may have changed since the preview: scan and classify again before anything is written.
    const scan = buildScan(document);
    await this.refresh(scan);
    if (m.origin !== location.origin) return { result: "origin_changed", skipped: 0 };
    const at = locate(scan, p.anchor);
    if (!at) return { result: "page_changed", skipped: 0 };
    const [gi] = at;
    const now = scan.inputs[gi]!;
    const targets: Array<[Control, string, number | null, IdType, number]> = [];
    for (const w of m.writes) {
      const el = p.els[w.field];
      // The very element the preview showed, still at that place in the same group, with the same
      // identity type and visible in the record.
      if (!el || now[w.field] !== el || classes.idOf(el) !== w.id || !scan.record.groups[gi]!.fields[w.field]!.visible) return { result: "page_changed", skipped: 0 };
      targets.push([el, w.value, w.option, w.id, w.field]);
    }
    // F0 before anything is written (all or nothing): every field visible and uncovered where it is.
    // A field merely outside the viewport passes here (a form can be taller than the window); each one
    // is scrolled into view and checked in full right before its own write, below.
    for (const [el] of targets) {
      const v = visible(el, false);
      if (v !== "ok" && v !== "field_offscreen") return { result: v, skipped: 0 };
    }
    // Write order: the country fields first (their change may re-render the rest), then tree order;
    // a stable sort on a rank key, so two country fields keep their own order.
    targets.sort((a, b) => (a[3] === "country" ? 0 : 1) - (b[3] === "country" ? 0 : 1) || a[4] - b[4]);
    let skipped = 0;
    let first = true;
    for (const [el, value, option] of targets) {
      // The full check (scrolled into view) right before each write. Before the first write nothing
      // has changed yet: a failure refuses the fill. After it, page code has run: a field it hid or
      // covered meanwhile is skipped and reported.
      const v = el.isConnected ? visible(el, true) : "field_hidden";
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

  /** `identity.applyOne` into `target` (the field the iframe was opened on). */
  applyOne(m: IdentityApplyOne, target: Control | null): IdentityFillResult {
    if (m.origin !== location.origin) return "origin_changed";
    if (!target || !target.isConnected || !(target instanceof HTMLInputElement)) return "no_field";
    if (classes.idOf(target) !== m.id || !isIdNumberType(m.id)) return "page_changed";
    const v = visible(target, true);
    if (v !== "ok") return v;
    write(target, m.value, null);
    announce(target, m.value);
    return "filled";
  }
}

// ---------------------------------------------------------------------------------------------------
// Save capture (§11.7)

async function askCapture(record: Scan["record"], group: number, typed: Array<{ field: number; value: string; option_text: string; filled: boolean }>): Promise<void> {
  try {
    parseReply(await platform.sendMessage({ type: "content.identityCapture", record, group, typed }));
  } catch {
    // Nothing to do: a save offer is a convenience.
  }
}

/**
 * The fields of an identity group the owner typed (or changed after a vault fill), for the core's
 * capture. Values a script set count as empty (P4A-2, provenance.ts); unchanged vault fills don't
 * count as new; ID numbers are never sent (§11.3).
 */
export function typedFields(scan: Scan, gi: number): Array<{ field: number; value: string; option_text: string; filled: boolean }> {
  const out: Array<{ field: number; value: string; option_text: string; filled: boolean }> = [];
  scan.inputs[gi]!.forEach((c, fi) => {
    if (!scan.record.groups[gi]!.fields[fi]!.visible) return;
    const id = classes.idOf(c);
    if (id === null || isIdNumberType(id)) return;
    if (!isTrustedControl(c)) return;
    // A vault fill left unchanged goes along marked `filled` (the core matches on it, never saves it).
    const filled = isFilledUnchangedControl(c);
    const value = c.value.slice(0, 1024);
    const option_text = c instanceof HTMLSelectElement ? (c.selectedOptions[0]?.text ?? "").replace(/\s+/g, " ").trim().slice(0, 256) : "";
    out.push({ field: fi, value, option_text, filled });
  });
  return out;
}

let lastCapture = "";
let lastCaptureAt = 0;

/** A trusted submit of the group holding `from` (a form or a submit control): capture if it's an identity group. */
export function captureIdentity(from: Element | null): void {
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
  // Only an identity group (the classifier's last answer for these fields).
  if (!scan.inputs[gi]!.some((c) => classes.idOf(c) !== null)) return;
  const typed = typedFields(scan, gi);
  // Nothing the owner typed: nothing to offer (vault fills alone are already saved).
  if (!typed.some((t) => !t.filled)) return;
  const key = JSON.stringify(typed);
  const now = Date.now();
  if (key === lastCapture && now - lastCaptureAt < 10_000) return;
  lastCapture = key;
  lastCaptureAt = now;
  void askCapture(scan.record, gi, typed);
}
