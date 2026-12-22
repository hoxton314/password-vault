// Writing previewed values into a frame's fields: the last step of an identity fill (form-fill.md §11.6)
// and of a recipe fill (§14.3). The caller has re-scanned the page and matched every value to the very
// element the preview showed; this checks what the user can see (F0) and writes.

import { checkField } from "./fill-visibility.js";
import type { Control } from "./inputs.js";
import { markFilledControl } from "./provenance.js";

export interface FieldWrite {
  readonly el: Control;
  readonly value: string;
  /** A select: the option index (its text must still equal `value`). */
  readonly option: number | null;
}

/** The outcome, with the fields skipped mid-fill. */
export interface WriteOutcome {
  readonly result: "filled" | Exclude<ReturnType<typeof checkField>, "ok">;
  readonly skipped: number;
}

const nativeInputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
const nativeAreaSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")?.set;

export function writeValue(c: Control, value: string, option: number | null): boolean {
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

export function announce(c: Control, value: string): void {
  c.focus({ preventScroll: true });
  if (!(c instanceof HTMLSelectElement)) {
    c.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
  } else {
    c.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  }
  c.dispatchEvent(new Event("change", { bubbles: true }));
  markFilledControl(c);
}

/** Writes in the given order; all or nothing up to the first write. */
export function writeFields(writes: readonly FieldWrite[]): WriteOutcome {
  // F0 before anything is written (all or nothing): every field visible and uncovered where it is.
  // A field merely outside the viewport passes here (a form can be taller than the window); each one
  // is scrolled into view and checked in full right before its own write, below.
  for (const w of writes) {
    const v = checkField(w.el, false);
    if (v !== "ok" && v !== "field_offscreen") return { result: v, skipped: 0 };
  }
  let skipped = 0;
  let first = true;
  for (const w of writes) {
    // The full check (scrolled into view) right before each write. Before the first write nothing
    // has changed yet: a failure refuses the fill. After it, page code has run: a field it hid or
    // covered meanwhile is skipped and reported.
    const v = w.el.isConnected ? checkField(w.el, true) : "field_hidden";
    if (v !== "ok") {
      if (first) return { result: v, skipped: 0 };
      skipped++;
      continue;
    }
    first = false;
    if (!writeValue(w.el, w.value, w.option)) {
      skipped++;
      continue;
    }
    announce(w.el, w.value);
  }
  return { result: "filled", skipped };
}
