// The change-password form and the rotation task's field rules (Phase 6; rotation-agent §2.9 M1, M2,
// M5, M6; DC-8). Pure decisions over plain attribute records first (unit-tested without a DOM), then
// the DOM helpers the task in rotation.ts uses.
//
// Rules kept here:
// - secrets only into visible, enabled, editable `input[type=password]` that pass the TM-R25
//   visibility check; all or nothing (nothing is written unless every target qualifies);
// - current → the old field, candidate → the new field and its confirmation;
// - a field whose type changes after the fill is cleared (M5);
// - after the submit every filled field is cleared (M6).

export type Role = "current" | "new" | "unknown";

/** What the classification looks at (attributes only, never values). */
export interface PasswordFieldAttrs {
  readonly autocomplete: string;
  readonly name: string;
  readonly id: string;
  readonly placeholder: string;
  readonly ariaLabel: string;
  readonly label: string;
}

const OLD_WORDS = /(^|[^a-z])(old|current|existing|present|actual)([^a-z]|$)/i;
const NEW_WORDS = /(^|[^a-z])(new|confirm(ation)?|repeat|again|retype|re[-_ ]?enter|verify|verification)([^a-z]|$)/i;

function tokens(s: string): string[] {
  return s.toLowerCase().split(/\s+/).filter(Boolean);
}

function words(a: PasswordFieldAttrs): string {
  // camelCase → separate words ("newPassword" reads as "new Password").
  return `${a.name} ${a.id} ${a.placeholder} ${a.ariaLabel} ${a.label}`.replace(/([a-z0-9])([A-Z])/g, "$1 $2");
}

/** The role of one field by its own attributes: autocomplete first, then the words around it. */
export function roleOf(a: PasswordFieldAttrs): Role {
  const ac = tokens(a.autocomplete);
  if (ac.includes("current-password")) return "current";
  if (ac.includes("new-password")) return "new";
  const w = words(a);
  const old = OLD_WORDS.test(w);
  const neu = NEW_WORDS.test(w);
  if (old && !neu) return "current";
  if (neu && !old) return "new";
  return "unknown";
}

/**
 * Roles of a form's password fields in document order, or null when the form isn't a change form we
 * can fill without guessing: at least one `new` field is needed. Unlabelled fields: with three or more
 * fields and no `current` yet, the first unlabelled one is the old password and the rest are new
 * (old, new, confirm); two unlabelled fields are ambiguous (old + new, or new + confirm) and refused.
 */
export function classify(fields: readonly PasswordFieldAttrs[]): Role[] | null {
  const roles = fields.map(roleOf);
  const unknown = roles.filter((r) => r === "unknown").length;
  if (unknown > 0) {
    const known = roles.length - unknown;
    if (roles.length >= 3 || known > 0) {
      let needCurrent = !roles.includes("current") && roles.length >= 3;
      for (let i = 0; i < roles.length; i++) {
        if (roles[i] !== "unknown") continue;
        if (needCurrent) {
          roles[i] = "current";
          needCurrent = false;
        } else roles[i] = "new";
      }
    } else return null;
  }
  if (!roles.includes("new")) return null;
  // More than one old field or more than two new ones: not a form we understand.
  if (roles.filter((r) => r === "current").length > 1 || roles.filter((r) => r === "new").length > 2) return null;
  return roles;
}

/** Page hints from the new-password field (§2.5): `passwordrules`, `minlength`, `maxlength`; never `pattern`. */
export interface PageHints {
  readonly passwordrules: string | null;
  readonly minLength: number | null;
  readonly maxLength: number | null;
}

export function hintsOf(passwordrules: string | null, minLength: number, maxLength: number): PageHints {
  const len = (n: number): number | null => (Number.isInteger(n) && n >= 0 && n <= 10_000 ? n : null);
  return {
    passwordrules: passwordrules === null || passwordrules.length > 2048 ? null : passwordrules,
    minLength: len(minLength),
    maxLength: len(maxLength),
  };
}

/** M2/DC-8: the task runs only where the values were matched for. */
export function sameOrigin(expected: string, actual: string): boolean {
  return expected === actual;
}

// ---------------------------------------------------------------------------------------------------
// DOM

export interface ChangeForm {
  readonly form: HTMLFormElement | null;
  readonly fields: readonly HTMLInputElement[];
  readonly roles: readonly Role[];
}

function labelText(i: HTMLInputElement): string {
  const ls = i.labels ? Array.from(i.labels) : [];
  return ls
    .map((l) => l.textContent ?? "")
    .join(" ")
    .slice(0, 200);
}

export function attrsOfField(i: HTMLInputElement): PasswordFieldAttrs {
  return {
    autocomplete: i.getAttribute("autocomplete") ?? "",
    name: i.name,
    id: i.id,
    placeholder: i.placeholder,
    ariaLabel: i.getAttribute("aria-label") ?? "",
    label: labelText(i),
  };
}

/** A secret may go into this input (M5's first half; TM-R25's visibility is checked separately). */
export function isSecretTarget(i: HTMLInputElement): boolean {
  return i.type === "password" && (i.getAttribute("type") ?? "").toLowerCase() === "password" && !i.disabled && !i.readOnly && i.isConnected;
}

/** The first change form among the visible password fields (grouped by their form; no form = one group). */
export function findChangeForm(passwords: readonly HTMLInputElement[]): ChangeForm | null {
  const groups = new Map<HTMLFormElement | null, HTMLInputElement[]>();
  for (const p of passwords) {
    const g = groups.get(p.form) ?? [];
    g.push(p);
    groups.set(p.form, g);
  }
  for (const [form, fields] of groups) {
    const roles = classify(fields.map(attrsOfField));
    if (roles) return { form, fields, roles };
  }
  return null;
}

// A page can shadow a form's IDL members with a control of the same name (`<input name="action">`,
// `name="requestSubmit"`; forms override built-ins, and named controls show in the content script's
// world too), so the task reads and calls them through the prototypes.
const formGet = <K extends "action" | "elements" | "noValidate">(f: HTMLFormElement, k: K): HTMLFormElement[K] =>
  Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, k)!.get!.call(f) as HTMLFormElement[K];

/** The form's own submission URL (its `action`, resolved; the document URL when it has none). */
export function formAction(f: HTMLFormElement): string {
  return formGet(f, "action");
}

/** Submits `f` with `button` as the submitter (the form's own validation and submit event). */
export function requestSubmit(f: HTMLFormElement, button: HTMLButtonElement | HTMLInputElement): void {
  HTMLFormElement.prototype.requestSubmit.call(f, button);
}

/** Whether a submit of `f` by `button` runs the form's constraint validation. */
export function validates(f: HTMLFormElement, button: HTMLButtonElement | HTMLInputElement): boolean {
  return !formGet(f, "noValidate") && !button.formNoValidate;
}

/** A real submit control: `button[type=submit]`, a `button` with no (or an unknown) type, `input[type=submit]`. */
export function isSubmitControl(e: Element): e is HTMLButtonElement | HTMLInputElement {
  return (e instanceof HTMLButtonElement && e.type === "submit") || (e instanceof HTMLInputElement && e.type === "submit");
}

/**
 * The control that submits the change form (P6E-4, lead decision 2, 2026-11-18): a real submit
 * control of the fields' own form, visible and enabled. Null when the fields have no form or the form
 * has no such control: the task then fills nothing ("Submit button not found"), so the extension never
 * clicks a button whose job it can't know (a "Show" toggle, "Cancel", "Delete").
 */
export function submitterFor(cf: ChangeForm, shown: (e: HTMLElement) => boolean): { form: HTMLFormElement; button: HTMLButtonElement | HTMLInputElement } | null {
  if (!cf.form) return null;
  const btn = Array.from(formGet(cf.form, "elements")).find((e): e is HTMLButtonElement | HTMLInputElement => isSubmitControl(e) && !e.disabled && shown(e as HTMLElement));
  return btn ? { form: cf.form, button: btn } : null;
}

/**
 * Where the submit sends the form (P6E-2, lead decision 1): the button's `formaction` if it has one,
 * else the form's `action`; both resolved against the document.
 */
export function submitTarget(form: HTMLFormElement, button: HTMLButtonElement | HTMLInputElement): string {
  return button.hasAttribute("formaction") ? button.formAction : formAction(form);
}

/**
 * Whether the submit navigates this same browsing context (P6E-2, lead 2026-11-18): the button's
 * `formtarget` if it has one, else the form's `target`, else the first `<base target>`. An empty value
 * or `_self` stays here, and so do `_top` / `_parent` in a top-level document (`isTop`). A named
 * window, `_blank`, or `_top` / `_parent` in a frame sends the response (and a page could name a frame
 * of another origin) elsewhere, so the task refuses it like a foreign action.
 * Attributes are read through `Element.prototype`, so a control named `target` can't shadow them.
 */
export function submitsInPlace(doc: Document, isTop: boolean, form: HTMLFormElement, button: HTMLButtonElement | HTMLInputElement): boolean {
  const attr = (e: Element, n: string): string | null => Element.prototype.getAttribute.call(e, n);
  const base = Document.prototype.querySelector.call(doc, "base[target]");
  const t = attr(button, "formtarget") ?? attr(form, "target") ?? (base ? attr(base, "target") : null) ?? "";
  const v = t.trim().toLowerCase();
  return v === "" || v === "_self" || (isTop && (v === "_top" || v === "_parent"));
}

/** Whether `url` is on `origin` (an unparsable URL, `javascript:` or `data:` never is). */
export function urlOnOrigin(url: string, origin: string): boolean {
  try {
    const o = new URL(url).origin;
    return o !== "null" && o === origin;
  } catch {
    return false;
  }
}

const SUCCESS = /password (has been |was )?(successfully )?(changed|updated|reset)|(changed|updated) your password|successfully (changed|updated)/i;
const ERROR_CLASS = /(^|[-_ ])(error|errors|invalid|danger|alert)([-_ ]|$)/i;

/**
 * What the page shows after the submit, as a suggestion only (§2.6 step 4): an error near the change
 * form (inside `scope`, the form's surroundings) wins over success text anywhere on the page; else
 * unclear.
 */
export function observePage(doc: Document, scope: ParentNode, shown: (e: Element) => boolean): "success_text" | "error_near_field" | "unclear" {
  const errorEl = Array.from(scope.querySelectorAll('[role="alert"], [aria-live="assertive"], [aria-invalid="true"], [class], [id]')).find((e) => {
    const cls = e.getAttribute("class") ?? "";
    const marked = e.getAttribute("role") === "alert" || e.getAttribute("aria-live") === "assertive" || ERROR_CLASS.test(cls) || ERROR_CLASS.test(e.id);
    if (e instanceof HTMLInputElement) return e.type === "password" && e.getAttribute("aria-invalid") === "true";
    if (!marked) return false;
    const t = (e.textContent ?? "").trim();
    return t.length > 0 && !SUCCESS.test(t) && shown(e);
  });
  if (errorEl) return "error_near_field";
  const text = (doc.body?.innerText ?? "").slice(0, 100_000);
  return SUCCESS.test(text) ? "success_text" : "unclear";
}
