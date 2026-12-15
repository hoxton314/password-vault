// Frozen copy of src/content/detect.ts at master 2249ed6 (pre-F1 attribute detector), used only by
// scripts/formfill-corpus.mjs --baseline to report before/after accuracy. Not shipped.

// Login-form detection for the content script: password fields and the username field that belongs to
// each, one-time-code (OTP) fields, and new-password fields (sign-up / change forms; the save agent
// hooks in through `kind`). Looks into open shadow roots. Only visible, enabled, editable inputs count.
// DOM only; no secrets, no fills here. The decisions are pure helpers over plain attribute records so
// the unit tests can run them without a DOM.

export type PasswordKind = "current" | "new";

export interface LoginFields {
  readonly password: HTMLInputElement;
  readonly username: HTMLInputElement | null;
  readonly form: HTMLFormElement | null;
  /** `new` for autocomplete="new-password" (or a later password field of a sign-up form). */
  readonly kind: PasswordKind;
}

export interface DetectedFields {
  /** Every visible password field, `current` and `new`. */
  readonly logins: readonly LoginFields[];
  /** One-time-code (TOTP) fields. */
  readonly otp: readonly HTMLInputElement[];
}

/** The attributes the pure helpers look at. */
export interface InputAttrs {
  readonly type: string;
  readonly autocomplete: string;
  readonly name: string;
  readonly id: string;
  readonly placeholder: string;
  readonly ariaLabel: string;
  readonly inputMode: string;
  /** -1 when not set. */
  readonly maxLength: number;
  readonly pattern: string;
}

const USERNAME_TYPES = new Set(["text", "email", "tel", ""]);
const OTP_TYPES = new Set(["text", "tel", "number", ""]);
const OTP_WORDS =
  /(^|[^a-z])(otp|totp|one[-_ ]?time|2fa|two[-_ ]?factor|mfa|verification[-_ ]?code|verify[-_ ]?code|auth(entication)?[-_ ]?code|security[-_ ]?code|passcode|sms[-_ ]?code)([^a-z]|$)/i;
const NOT_OTP_WORDS = /(zip|postal|post[-_ ]?code|promo|coupon|voucher|discount|gift|captcha|phone|search|cvc|cvv|card)/i;

/** Lower-cased autocomplete tokens. */
function tokens(autocomplete: string): string[] {
  return autocomplete.toLowerCase().split(/\s+/).filter(Boolean);
}

export function isUsernameType(type: string): boolean {
  return USERNAME_TYPES.has(type.toLowerCase());
}

export function isNewPasswordAttrs(a: InputAttrs): boolean {
  return tokens(a.autocomplete).includes("new-password");
}

/**
 * Whether an input looks like a one-time-code field: `autocomplete="one-time-code"`; or name/id/
 * placeholder/aria-label words (otp, 2fa, verification code, …); or a numeric input limited to 6–8
 * characters. Inputs marked as username/email/password by autocomplete never count.
 */
export function isOtpAttrs(a: InputAttrs): boolean {
  const ac = tokens(a.autocomplete);
  if (ac.includes("one-time-code")) return true;
  if (ac.some((t) => t === "username" || t === "email" || t === "current-password" || t === "new-password")) return false;
  if (!OTP_TYPES.has(a.type.toLowerCase())) return false;
  // camelCase → separate words, so "mfaCode" reads as "mfa Code".
  const words = `${a.name} ${a.id} ${a.placeholder} ${a.ariaLabel}`.replace(/([a-z0-9])([A-Z])/g, "$1 $2");
  if (NOT_OTP_WORDS.test(words)) return false;
  if (OTP_WORDS.test(words)) return true;
  const numeric = a.inputMode === "numeric" || a.type === "number" || /^(\[0-9\]|\\d)/.test(a.pattern);
  return numeric && a.maxLength >= 6 && a.maxLength <= 8;
}

export function attrsOf(i: HTMLInputElement): InputAttrs {
  return {
    type: i.type,
    autocomplete: i.getAttribute("autocomplete") ?? "",
    name: i.name,
    id: i.id,
    placeholder: i.placeholder,
    ariaLabel: i.getAttribute("aria-label") ?? "",
    inputMode: i.inputMode,
    maxLength: i.maxLength,
    pattern: i.getAttribute("pattern") ?? "",
  };
}

/** Rendered, not hidden by the usual means, at least a few pixels big. The fill re-checks more (fill-visibility.ts). */
export function isShown(e: HTMLElement): boolean {
  if (e.hidden || e.getClientRects().length === 0) return false;
  const r = e.getBoundingClientRect();
  if (r.width < 4 || r.height < 4) return false;
  const s = getComputedStyle(e);
  return s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) > 0;
}

/** Visible, enabled and editable. */
export function isUsable(i: HTMLInputElement): boolean {
  return !i.disabled && !i.readOnly && isShown(i);
}

/** Every input under `root`, including inside open shadow roots, in tree order; open shadow roots go to `shadows`. */
export function deepInputs(root: Document | ShadowRoot, shadows?: ShadowRoot[]): HTMLInputElement[] {
  const out: HTMLInputElement[] = [];
  const walk = (r: Document | ShadowRoot): void => {
    const doc = r instanceof Document ? r : r.ownerDocument;
    const w = doc.createTreeWalker(r, NodeFilter.SHOW_ELEMENT);
    for (let n = w.nextNode(); n !== null; n = w.nextNode()) {
      const e = n as Element;
      if (e instanceof HTMLInputElement) out.push(e);
      const sr = e.shadowRoot; // null for closed roots, including our own UI
      if (sr) {
        shadows?.push(sr);
        walk(sr);
      }
    }
  };
  walk(root);
  return out;
}

function usernameFor(pw: HTMLInputElement, inputs: readonly HTMLInputElement[]): HTMLInputElement | null {
  // The same form if there is one; else everything before it in the document.
  const scope = pw.form ? inputs.filter((i) => i.form === pw.form) : inputs;
  const byAutocomplete = scope.find((i) => tokens(i.getAttribute("autocomplete") ?? "").includes("username") && isUsable(i));
  if (byAutocomplete) return byAutocomplete;
  const idx = scope.indexOf(pw);
  for (let i = idx - 1; i >= 0; i--) {
    const c = scope[i]!;
    if (c.type === "password") continue;
    if (isUsernameType(c.type) && isUsable(c) && !isOtpAttrs(attrsOf(c))) return c;
  }
  return null;
}

export function detectFields(root: Document, shadows?: ShadowRoot[]): DetectedFields {
  const inputs = deepInputs(root, shadows);
  const logins: LoginFields[] = [];
  const otp: HTMLInputElement[] = [];
  const passwords = inputs.filter((i) => i.type === "password" && isUsable(i));
  for (const pw of passwords) {
    if (tokens(pw.getAttribute("autocomplete") ?? "").includes("one-time-code")) {
      otp.push(pw);
      continue;
    }
    // A form with two or more password fields is a sign-up/change form: all but the first are "new".
    const sameForm = pw.form === null ? [] : passwords.filter((p) => p.form === pw.form);
    const later = sameForm.length >= 2 && sameForm.indexOf(pw) > 0;
    const kind: PasswordKind = isNewPasswordAttrs(attrsOf(pw)) || later ? "new" : "current";
    logins.push({ password: pw, username: usernameFor(pw, inputs), form: pw.form, kind });
  }
  for (const i of inputs) {
    if (i.type !== "password" && isUsable(i) && isOtpAttrs(attrsOf(i))) otp.push(i);
  }
  return { logins, otp };
}

/** Back-compatible: the password fields with their username fields (both kinds). */
export function findLoginFields(root: Document): LoginFields[] {
  return [...detectFields(root).logins];
}
