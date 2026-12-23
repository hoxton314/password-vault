// The sent login of a frame (docs/spec/form-fill.md §7.3): a form `submit`, Enter in a field, a click on
// a submit-like control, or (fetch-driven logins) a password field that disappears after the page made
// a fetch/XHR. Which fields are the username and the password: save-heuristics.ts. What happens with it is
// the caller's: the extension's save prompt (save-capture.ts), Goon's.
//
// Only user actions count (P4A-2): the triggering submit/click/Enter must be a trusted event (a submit
// also needs the page's transient user activation), and a password counts only if the user typed it
// or we filled it (provenance.ts): a value set by script reads as empty. Otherwise a page could submit
// its own guesses and learn from the prompt whether one equals the stored password.

import { classes } from "./classify.js";
import { deepInputs, isShown } from "./inputs.js";
import { isFilledUnchanged, isTrustedValue } from "./provenance.js";
import { type Captured, type ClickInfo, type FieldInfo, isSubmitLike, pickCredentials } from "./save-heuristics.js";

/** A sent login and the field its password was in. */
export interface Submitted extends Captured {
  readonly field: HTMLInputElement;
}

export interface CaptureHandlers {
  /** The form was sent with a password the user typed (never a vault fill left unchanged). */
  submitted(login: Submitted): void;
  /** Something was sent (a form, or the clicked control), password or not. */
  sent?(from: Element): void;
}

const TEXT_TYPES = new Set(["text", "email", "tel", ""]);

/** Fields that were `type=password` when last looked at: "show password" makes them text. */
const passwords = new WeakSet<HTMLInputElement>();

export function isPasswordField(i: HTMLInputElement): boolean {
  if (i.type === "password") passwords.add(i);
  return i.type === "password" || (TEXT_TYPES.has(i.type) && passwords.has(i));
}

function describe(i: HTMLInputElement): FieldInfo | null {
  const t = i.type.toLowerCase();
  const autocomplete = (i.getAttribute("autocomplete") ?? "").toLowerCase();
  const shown = isShown(i);
  let kind: FieldInfo["kind"];
  if (isPasswordField(i)) kind = "password";
  else if (TEXT_TYPES.has(t)) kind = !shown && /\busername\b/.test(autocomplete) ? "hidden-username" : "text";
  else if (t === "hidden" && /\busername\b/.test(autocomplete)) kind = "hidden-username";
  else return null;
  // P4A-2: a password the page set by script reads as empty.
  const value = kind === "password" && !isTrustedValue(i) ? "" : i.value;
  // The classifier's last answer (form-fill.md §7.3); null = not classified (autocomplete + structure).
  return { kind, autocomplete, role: classes.typeOf(i), value, shown, filledUnchanged: isFilledUnchanged(i) };
}

type Scope = Element | Document | ShadowRoot;

function inputsIn(scope: Scope): HTMLInputElement[] {
  return scope instanceof Element ? Array.from(scope.querySelectorAll("input")) : deepInputs(scope);
}

function read(scope: Scope): Submitted | null {
  const infos: FieldInfo[] = [];
  const inputs: HTMLInputElement[] = [];
  for (const i of inputsIn(scope)) {
    const f = describe(i);
    if (f) {
      infos.push(f);
      inputs.push(i);
    }
  }
  const c = pickCredentials(infos);
  const at = c ? infos.findIndex((f) => f.kind === "password" && f.shown && f.value === c.password) : -1;
  return c && at >= 0 ? { ...c, field: inputs[at]! } : null;
}

/** The form an element belongs to, else the document or shadow tree it is in. */
function scopeOf(e: Element | null): Scope {
  const form = (e instanceof HTMLInputElement || e instanceof HTMLButtonElement ? e.form : null) ?? e?.closest("form");
  if (form) return form;
  const root = e?.getRootNode();
  return root instanceof ShadowRoot ? root : document;
}

function hasTypedPassword(scope: Scope): boolean {
  return inputsIn(scope).some((i) => isPasswordField(i) && isTrustedValue(i));
}

function clickInfo(e: Element): ClickInfo {
  return {
    tag: e.tagName.toLowerCase(),
    type: (e.getAttribute("type") ?? "").toLowerCase(),
    role: (e.getAttribute("role") ?? "").toLowerCase(),
    inForm: e.closest("form") !== null,
    submitText: classes.submitOf(e),
  };
}

function fetchedSince(t: number): boolean {
  return performance
    .getEntriesByType("resource")
    .some((e) => (e as PerformanceResourceTiming).startTime >= t && ["fetch", "xmlhttprequest"].includes((e as PerformanceResourceTiming).initiatorType));
}

/** A submit the user caused: trusted, with transient user activation (a scripted click gives neither). */
function userSubmit(e: Event): boolean {
  if (!e.isTrusted) return false;
  const ua = (navigator as Navigator & { userActivation?: { isActive: boolean } }).userActivation;
  return ua === undefined || ua.isActive;
}

/** Where an event started, inside open shadow roots too. */
function origin(e: Event): Element | null {
  const t = e.composedPath()[0];
  return t instanceof Element ? t : null;
}

const CONTROLS = 'button, input[type="submit"], input[type="button"], input[type="image"], [role="button"], a';

/** Call once per frame, after trackProvenance (its `input` listener must run first). */
export function watchSubmits(on: CaptureHandlers): void {
  /** Last state of a typed-in password field, for logins where the field just goes away. */
  let snapshot: { pw: HTMLInputElement; login: Submitted | null; at: number } | null = null;

  const capture = (scope: Scope): void => {
    const c = read(scope);
    if (c) on.submitted(c);
  };

  window.addEventListener(
    "submit",
    (e) => {
      if (!userSubmit(e) || !(e.target instanceof HTMLFormElement)) return;
      capture(e.target);
      on.sent?.(e.target);
    },
    true,
  );
  window.addEventListener(
    "keydown",
    (e) => {
      const t = origin(e);
      if (!e.isTrusted || e.key !== "Enter" || !(t instanceof HTMLInputElement)) return;
      const scope = scopeOf(t);
      if (hasTypedPassword(scope)) capture(scope);
    },
    true,
  );
  window.addEventListener(
    "click",
    (e) => {
      if (!e.isTrusted) return;
      const t = origin(e)?.closest(CONTROLS) ?? null;
      if (!t || !isSubmitLike(clickInfo(t))) return;
      const scope = scopeOf(t);
      if (hasTypedPassword(scope)) capture(scope);
      else if (scope !== document && hasTypedPassword(document)) capture(document);
      on.sent?.(t);
    },
    true,
  );
  window.addEventListener(
    "focusin",
    (e) => {
      const t = origin(e);
      if (t instanceof HTMLInputElement) isPasswordField(t);
    },
    true,
  );
  window.addEventListener(
    "input",
    (e) => {
      // Only what the user typed (P4A-2).
      const t = origin(e);
      if (!e.isTrusted || !(t instanceof HTMLInputElement)) return;
      const scope = scopeOf(t);
      const pw = inputsIn(scope).find((i) => isPasswordField(i) && isTrustedValue(i));
      snapshot = pw ? { pw, login: read(scope), at: performance.now() } : null;
    },
    true,
  );
  new MutationObserver(() => {
    const s = snapshot;
    if (!s || performance.now() - s.at > 60_000) return;
    if (s.pw.isConnected && isShown(s.pw)) return;
    snapshot = null;
    if (s.login && fetchedSince(s.at)) on.submitted(s.login);
  }).observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["style", "class", "hidden"],
  });
  window.addEventListener("pagehide", () => {
    snapshot = null;
  });
}
