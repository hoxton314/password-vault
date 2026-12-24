// Login-form detection for the content script (docs/spec/form-fill.md §7): password fields and the
// username field that belongs to each, one-time-code (OTP) fields, and new-password fields (sign-up /
// change forms). The field types come from the core's classifier (classify.ts, D68: what the user
// sees, labels by geometry, headings, buttons, order); until it has answered for a field, the input
// type and the standard autocomplete tokens decide (§7.4). Looks into open shadow roots. Only visible,
// enabled, editable inputs count. DOM only; no secrets, no fills here.

import { type FieldType, type FormIntent, classes } from "./classify.js";
import { type Scan, buildScan } from "./form-record.js";

export { deepInputs, isShown, isUsable } from "./inputs.js";

export type PasswordKind = "current" | "new";

export interface LoginFields {
  readonly password: HTMLInputElement;
  readonly username: HTMLInputElement | null;
  readonly form: HTMLFormElement | null;
  /** `new` for a new or confirm password (sign-up / change form). */
  readonly kind: PasswordKind;
}

export interface DetectedFields {
  /** Every visible password field of a login (`current`) or a sign-up/change form (`new`). */
  readonly logins: readonly LoginFields[];
  /** One-time-code (TOTP) fields. */
  readonly otp: readonly HTMLInputElement[];
  /**
   * Identifier-only steps of a multi-step login (form-fill.md §7.1): a username field in a sign-in
   * form with no password field. Offered like a login; only the username is filled.
   */
  readonly usernameSteps: readonly HTMLInputElement[];
  /** Every candidate's type (the classifier's or the fallback's). */
  readonly types: ReadonlyMap<HTMLInputElement, FieldType>;
  /** The scan the decision was made from. */
  readonly scan: Scan;
}

/** Nothing detected yet. */
export const NO_FIELDS: DetectedFields = { logins: [], otp: [], usernameSteps: [], types: new Map(), scan: { record: { groups: [], buttons: [] }, inputs: [], buttons: [] } };

/** One candidate field, as the pure decision sees it. */
export interface Slot {
  readonly inputType: string;
  readonly autocomplete: string;
  readonly visible: boolean;
  /** The classifier's answer, or null if it hasn't classified this field. */
  readonly cls: FieldType | null;
}

const TEXT_LIKE = new Set(["text", "email", "tel", ""]);

function tokens(autocomplete: string): string[] {
  return autocomplete.toLowerCase().split(/\s+/).filter(Boolean);
}

/**
 * The types of one group's fields (pure). The classifier's answers when it has answered for every
 * visible field; else the fallback of form-fill.md §7.4: the standard autocomplete tokens
 * (`one-time-code`, `current-password`, `new-password`, `username`/`email`), then the input type and
 * position (one password field = current; several: the first current, the others new; the nearest
 * text-like field before the first password field = username).
 */
export function resolveTypes(group: readonly Slot[]): FieldType[] {
  if (group.every((s) => !s.visible || s.cls !== null)) return group.map((s) => (s.visible ? s.cls! : "other"));
  const out: FieldType[] = group.map(() => "other");
  let sawNew = false;
  group.forEach((s, k) => {
    if (!s.visible) return;
    const t = tokens(s.autocomplete);
    const pw = s.inputType === "password";
    if (t.includes("one-time-code")) out[k] = "otp";
    else if (pw && t.includes("current-password")) out[k] = "current_password";
    else if (pw && t.includes("new-password")) {
      out[k] = sawNew ? "confirm_password" : "new_password";
      sawNew = true;
    } else if (!pw && TEXT_LIKE.has(s.inputType) && (t.includes("username") || t.includes("email"))) out[k] = "username";
  });
  const pws = group.map((s, k) => (s.visible && s.inputType === "password" && out[k] === "other" ? k : -1)).filter((k) => k >= 0);
  const anyCurrent = out.includes("current_password");
  pws.forEach((k, n) => {
    out[k] = n === 0 && !anyCurrent && !sawNew ? "current_password" : "new_password";
  });
  if (!out.includes("username")) {
    const firstPw = group.findIndex((s, k) => s.visible && s.inputType === "password" && out[k] !== "otp");
    for (let k = firstPw - 1; k >= 0; k--) {
      const s = group[k]!;
      if (s.visible && TEXT_LIKE.has(s.inputType) && out[k] === "other") {
        out[k] = "username";
        break;
      }
    }
  }
  return out;
}

/**
 * The identifier-only step of a group (pure; form-fill.md §7.1): the index of its username field when
 * the classifier answered for every visible field (never on the fallback), the group's intent is
 * `login`, and the group has no password field of any kind; else -1. Sign-up, newsletter, search and
 * other intents never qualify.
 */
export function usernameStep(types: readonly FieldType[], intent: FormIntent | null, classified: boolean): number {
  if (!classified || intent !== "login") return -1;
  if (types.some((t) => t === "current_password" || t === "new_password" || t === "confirm_password")) return -1;
  return types.indexOf("username");
}

/** The fields of a scan, typed by the cached classifier answers (or the fallback). */
export function detectFromScan(scan: Scan): DetectedFields {
  const logins: LoginFields[] = [];
  const otp: HTMLInputElement[] = [];
  const usernameSteps: HTMLInputElement[] = [];
  const types = new Map<HTMLInputElement, FieldType>();
  scan.inputs.forEach((controls, gi) => {
    // Logins, codes and the fallback read inputs only (selects, textareas and dates are F3's).
    const keep = controls.map((c, k) => (c instanceof HTMLInputElement && c.type !== "date" ? k : -1)).filter((k) => k >= 0);
    const inputs = keep.map((k) => controls[k] as HTMLInputElement);
    const fields = keep.map((k) => scan.record.groups[gi]!.fields[k]!);
    const slots = inputs.map((i, k) => ({ inputType: fields[k]!.input_type, autocomplete: fields[k]!.autocomplete, visible: fields[k]!.visible, cls: classes.typeOf(i) }));
    const t = resolveTypes(slots);
    const classified = slots.every((s) => !s.visible || s.cls !== null);
    const step = usernameStep(t, inputs[0] ? classes.intentOf(inputs[0]) : null, classified);
    if (step >= 0) usernameSteps.push(inputs[step]!);
    inputs.forEach((i, k) => types.set(i, t[k]!));
    // The classifier (and the fallback) give a group at most one username.
    const u = t.indexOf("username");
    const username = u >= 0 ? inputs[u]! : null;
    t.forEach((ty, k) => {
      const i = inputs[k]!;
      if (ty === "otp") otp.push(i);
      // Only a real password field ever gets a password (review F1-1: never into a field the page
      // switched to type=text after it was classified).
      else if (ty === "current_password" && i.type === "password") logins.push({ password: i, username, form: i.form, kind: "current" });
      else if ((ty === "new_password" || ty === "confirm_password") && i.type === "password") logins.push({ password: i, username, form: i.form, kind: "new" });
    });
  });
  return { logins, otp, usernameSteps, types, scan };
}

/** Fewest boxes that are a code typed one digit per box (the core's rule, form-fill.md §6.3). */
const MIN_BOXES = 4;

/**
 * The boxes of a code typed one digit per box, in order, `field` among them; else `field` alone. The
 * boxes are the visible one-character inputs of its group, or without `maxlength=1` its code fields.
 */
export function codeBoxes(field: HTMLInputElement, d: DetectedFields): readonly HTMLInputElement[] {
  const gi = d.scan.inputs.findIndex((g) => g.includes(field));
  const shown = (d.scan.inputs[gi] ?? []).filter((c, k): c is HTMLInputElement => c instanceof HTMLInputElement && d.scan.record.groups[gi]!.fields[k]!.visible);
  const boxes = shown.filter((i) => (field.maxLength === 1 ? i.maxLength === 1 : d.otp.includes(i)));
  return boxes.length >= MIN_BOXES ? boxes : [field];
}

/**
 * Which of a code's boxes get its digits: from the one the user is in, or from the first when the rest
 * after it is too short. One field takes the whole code. Empty: the code doesn't fit.
 */
export function codeRun<T>(fields: readonly T[], at: number, digits: number): readonly T[] {
  if (fields.length <= 1) return fields;
  const from = at >= 0 && at + digits <= fields.length ? at : 0;
  const run = fields.slice(from, from + digits);
  return run.length === digits ? run : [];
}

/** Scans the frame and types its fields with the classifier's last answers (synchronous). */
export function detectFields(root: Document, shadows?: ShadowRoot[]): DetectedFields {
  return detectFromScan(buildScan(root, shadows));
}
