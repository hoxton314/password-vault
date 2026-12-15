// Pure rules for submit capture (save/update prompt; docs/spec/form-fill.md §7.3): which fields of a
// submitted form are the username and the (new) password, and which clicked elements look like a
// submit. The field types and the "reads like a submit" flag come from the core's classifier (D68);
// without them, the standard autocomplete tokens and the value structure decide. No words here, and
// no DOM: the content script turns inputs into `FieldInfo`s (save-capture.ts), so the unit tests run
// in node.

import type { FieldType } from "./classify.js";

/** One input of the submitted scope, in document order. */
export interface FieldInfo {
  readonly kind: "password" | "text" | "hidden-username";
  /** The `autocomplete` attribute, lower-cased. */
  readonly autocomplete: string;
  /** The classifier's type for the field, or null when it hasn't classified it. */
  readonly role: FieldType | null;
  readonly value: string;
  readonly shown: boolean;
  /** The value is one we filled from the vault and it's unchanged (hook: markFilled). */
  readonly filledUnchanged: boolean;
}

export interface Captured {
  readonly username: string;
  /** The password to save: the new one on sign-up and change-password forms. */
  readonly password: string;
  readonly kind: "login" | "signup" | "change";
}

export function isNewPasswordField(f: FieldInfo): boolean {
  if (f.role !== null) return f.role === "new_password" || f.role === "confirm_password";
  return /\bnew-password\b/.test(f.autocomplete);
}

export function isCurrentPasswordField(f: FieldInfo): boolean {
  if (f.role !== null) return f.role === "current_password";
  return /\bcurrent-password\b/.test(f.autocomplete);
}

function pickUsername(fields: readonly FieldInfo[], firstPassword: number): string {
  const classified = fields.find((f) => f.kind === "text" && f.shown && f.role === "username" && f.value.trim() !== "");
  if (classified) return classified.value.trim();
  const tagged = fields.find(
    (f) => f.kind !== "password" && f.value.trim() !== "" && /\b(username|email)\b/.test(f.autocomplete) && (f.shown || f.kind === "hidden-username"),
  );
  if (tagged) return tagged.value.trim();
  for (let i = firstPassword - 1; i >= 0; i--) {
    const f = fields[i]!;
    if (f.kind === "text" && f.shown && f.value.trim() !== "") return f.value.trim();
  }
  return "";
}

/**
 * The login a submit carries, or null (no password typed, confirm mismatch, a vault fill left
 * unchanged). Rules:
 * - one password field: a login (or a sign-up if it is marked new);
 * - several: the new-password fields (classifier types, else autocomplete="new-password") must agree,
 *   and their value is saved; without marks, two equal values = sign-up + confirm, "a, b" = change
 *   (current, new), "a, b, b" = change (current, new, confirm).
 * The current password of a change form is not sent anywhere: the core finds the item by URL +
 * username (findForSave).
 */
export function pickCredentials(fields: readonly FieldInfo[]): Captured | null {
  const pws = fields.filter((f) => f.kind === "password" && f.value !== "" && f.shown);
  if (pws.length === 0 || pws.length > 4) return null;
  const firstPassword = fields.indexOf(pws[0]!);
  const username = pickUsername(fields, firstPassword);

  if (pws.length === 1) {
    const p = pws[0]!;
    if (p.filledUnchanged) return null;
    return { username, password: p.value, kind: isNewPasswordField(p) ? "signup" : "login" };
  }

  let news = pws.filter(isNewPasswordField);
  let current = pws.filter((f) => !news.includes(f) && isCurrentPasswordField(f));
  if (news.length === 0) {
    const rest = pws.filter((f) => !current.includes(f));
    if (current.length > 0 && rest.length > 0) {
      news = rest;
    } else if (pws.length === 2 && pws[0]!.value === pws[1]!.value) {
      news = pws;
    } else if (pws.length === 2) {
      current = [pws[0]!];
      news = [pws[1]!];
    } else if (pws.length === 3 && pws[1]!.value === pws[2]!.value) {
      current = [pws[0]!];
      news = [pws[1]!, pws[2]!];
    } else {
      return null;
    }
  }
  const value = news[0]!.value;
  if (news.some((f) => f.value !== value)) return null; // new and confirm disagree: the site will refuse it
  if (news.every((f) => f.filledUnchanged)) return null;
  if (current.length === 0) {
    const others = pws.filter((f) => !news.includes(f));
    current = others;
  }
  return { username, password: value, kind: current.length > 0 ? "change" : "signup" };
}

/** A clicked element, described. */
export interface ClickInfo {
  /** Lower-case tag name. */
  readonly tag: string;
  /** The `type` attribute, lower-cased ("" when absent). */
  readonly type: string;
  readonly role: string;
  readonly inForm: boolean;
  /** The core's "its text reads like a submit" for this element (form-fill.md §7.5), null if unknown. */
  readonly submitText: boolean | null;
}

/** Whether a click on this element is probably a login/sign-up/change submit. */
export function isSubmitLike(c: ClickInfo): boolean {
  const text = c.submitText === true;
  if (c.tag === "input") return c.type === "submit" || c.type === "image" || (c.type === "button" && text);
  if (c.tag === "button") {
    if (c.type === "submit" || (c.type === "" && c.inForm)) return true;
    return c.type !== "reset" && text;
  }
  return (c.role === "button" || c.tag === "a") && text;
}
