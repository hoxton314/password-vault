// Writing values into a page's fields (DC-8, TM-R25). The caller has already checked that the message
// came from our service worker and that `location.origin` equals the origin the match was computed for.
// Here: every field that will be written must pass the visibility/overlay check first (all or
// nothing); values go in through the native value setter plus input/change events, so frameworks that
// track the value (React's value tracker, Vue's v-model) see the change.

import { checkField, type Visibility } from "./fill-visibility.js";
import type { LoginFields } from "./detect.js";
import { markFilled } from "./provenance.js";

export interface FillTarget {
  readonly login: LoginFields | null;
  readonly otp: HTMLInputElement | null;
  /** An identifier-only step of a multi-step login (form-fill.md §7.1): gets the username only. */
  readonly usernameOnly?: HTMLInputElement | null;
}

export interface FillValues {
  readonly username: string | null;
  readonly password: string | null;
  readonly totp: string | null;
}

/** Result codes acked to the worker: `filled` or why not. */
export type FillResult = "filled" | "no_field" | Exclude<Visibility, "ok">;

const nativeValueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;

/** Writes the value with the browser's own setter: no events yet, so no page code runs. */
function writeValue(input: HTMLInputElement, value: string): void {
  // Our isolated world's setter is the browser's own: a page can't hook it.
  if (nativeValueSetter) nativeValueSetter.call(input, value);
  else input.value = value;
}

/** Tells the page about a value already written, the way a user edit would look to it. */
function announce(input: HTMLInputElement, value: string): void {
  input.focus({ preventScroll: true });
  input.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

/** Sets an input's value the way a user edit would look to the page. */
export function setInputValue(input: HTMLInputElement, value: string): void {
  input.focus({ preventScroll: true });
  writeValue(input, value);
  input.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

/**
 * F0: every field visible at once. Each field may be scrolled into view by its own check, which can
 * scroll an earlier one away, so a second pass without scrolling needs all of them in view together.
 */
export function checkAll(fields: readonly HTMLInputElement[]): Visibility {
  for (const scroll of [true, false]) {
    for (const f of fields) {
      const v = checkField(f, scroll);
      if (v !== "ok") return v;
    }
  }
  return "ok";
}

/**
 * F0: writes every value before any event runs page code (a handler on the first field can't hide or
 * swap the next one between its check and its write), then tells the page field by field and marks
 * the values as filled (already in the vault: no save prompt for them, P4A-2 provenance).
 */
export function writeAll(writes: ReadonlyArray<readonly [HTMLInputElement, string]>): void {
  for (const [f, v] of writes) writeValue(f, v);
  for (const [f, v] of writes) {
    announce(f, v);
    markFilled(f, v);
  }
}

/** Plans which fields get which value; null fields are skipped. */
export function plan(target: FillTarget, v: FillValues): Array<[HTMLInputElement, string]> {
  const out: Array<[HTMLInputElement, string]> = [];
  if (v.password !== null && target.login) {
    if (v.username !== null && v.username !== "" && target.login.username) out.push([target.login.username, v.username]);
    out.push([target.login.password, v.password]);
  } else if (target.usernameOnly && v.username !== null && v.username !== "") {
    // Never the password: this step has no password field (it comes on the next page).
    out.push([target.usernameOnly, v.username]);
  }
  if (v.totp !== null && target.otp) out.push([target.otp, v.totp]);
  return out;
}

export function applyFill(target: FillTarget, v: FillValues): FillResult {
  const writes = plan(target, v);
  if (writes.length === 0) return "no_field";
  const verdict = checkAll(writes.map(([f]) => f));
  if (verdict !== "ok") return verdict;
  writeAll(writes);
  // Leave focus on the password (or code) field, like a user who just typed it.
  writes[writes.length - 1]![0].focus({ preventScroll: true });
  return "filled";
}
