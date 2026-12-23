// The content script's rotation task (Phase 6; rotation-agent §2.9 M1, M2, M5, M6; DC-7, DC-8).
//
// Messages come only from our own service worker (index.ts checks the sender) and, for the secret
// ones, only to this one document (`tabs.sendMessage` with its `documentId`):
// - `rotation.probe`: if this frame has a change-password form, report it with the new-password
//   field's hints in a message of its own (`content.rotationForm`), so the worker learns this
//   document's id from the browser;
// - `rotation.fill` (**secret**): the "Fill and submit" click's task, all in one go (M1): origin
//   re-check (M2/DC-8), every target a visible, enabled `input[type=password]` (all or nothing),
//   current → old field, candidate → new + confirm, a type change clears the field (M5), submit,
//   clear every filled field (M6). Answers `submitted` or why nothing was sent;
// - `rotation.fillLogin` (**secret**): verify (§2.6 step 5): username + candidate into the login
//   form, no submit;
// - `rotation.observe`: what the page says after the submit (a suggestion; no values).
// Nothing here is triggered by the page or runs on its own: every task is the owner's panel click.

import * as platform from "../platform/index.js";
import { parseReply } from "../shared/messages.js";
import { type RotationFillResult, parseRotationContentMessage } from "../shared/rotation-types.js";
import { detectFields, isShown, isUsable } from "./detect.js";
import { checkAll, setInputValue, writeAll } from "./fill-apply.js";
import { type ChangeForm, type PageHints, findChangeForm, hintsOf, isSecretTarget, observePage, requestSubmit, sameOrigin, submitsInPlace, submitTarget, submitterFor, urlOnOrigin, validates } from "./rotation-form.js";

/** The surroundings of the last submitted change form, for `rotation.observe`. */
let lastScope: Element | null = null;

function visiblePasswords(): HTMLInputElement[] {
  return detectFields(document)
    .logins.map((l) => l.password)
    .filter((p) => isUsable(p));
}

function currentChangeForm(): ChangeForm | null {
  return findChangeForm(visiblePasswords());
}

/**
 * The first reason a field may not be written, as a result code, or null when all may: each `secret`
 * field must still be an enabled password field, and every field must pass the TM-R25 check with all
 * of them in view at once (fill-apply.ts `checkAll`).
 */
function refusal(secret: readonly HTMLInputElement[], all: readonly HTMLInputElement[] = secret): RotationFillResult | null {
  for (const f of secret) {
    if (!isSecretTarget(f)) return f.disabled || f.readOnly ? "field_disabled" : "type_changed";
  }
  const v = checkAll(all);
  return v === "ok" ? null : v;
}

/** Clears a field the way a user would (empty value, input + change events). */
function clear(f: HTMLInputElement): void {
  if (f.value !== "") setInputValue(f, "");
}

/** The field is still a password field by its `type` (whatever else changed about it). */
function stillPassword(f: HTMLInputElement): boolean {
  return f.type === "password" && (f.getAttribute("type") ?? "").toLowerCase() === "password";
}

/**
 * M5: a filled field whose `type` changes is cleared at once. Watches until `stop()` (the task clears
 * the fields itself after the submit; the watch stays a little longer for late scripts). `changed()`
 * also takes the records not delivered yet, so a change made during the submit is seen at once.
 */
function watchTypes(fields: readonly HTMLInputElement[], onChange: () => void): { stop: () => void; changed: () => boolean } {
  let seen = false;
  const handle = (records: MutationRecord[]): void => {
    for (const r of records) {
      const f = r.target as HTMLInputElement;
      if (f.type !== "password") {
        // Cleared through the native setter: whatever the type now is, the secret goes.
        f.value = "";
        seen = true;
        onChange();
      }
    }
  };
  const mo = new MutationObserver(handle);
  for (const f of fields) mo.observe(f, { attributes: true, attributeFilter: ["type"] });
  return {
    stop: () => mo.disconnect(),
    changed: () => {
      handle(mo.takeRecords());
      return seen || fields.some((f) => !stillPassword(f));
    },
  };
}

/**
 * `rotation.fill`: the atomic fill + submit (M1). Everything that can refuse without writing is
 * checked first (origin, the change form, a real submit control, where it submits to, every target
 * field), so a refusal there means nothing reached the page. After the writes, the results say what is
 * known (P6E-3): `form_invalid` (the form's own checks stopped it: not sent), `submit_unseen` (the page
 * took the submit event before us: maybe sent), `type_changed` / `type_changed_submit` (M5: the worker
 * sets the candidate aside).
 */
export function fillAndSubmit(origin: string, current: string | null, candidate: string): RotationFillResult {
  if (!sameOrigin(origin, location.origin)) return "origin_changed";
  const cf = currentChangeForm();
  if (!cf) return "no_change_form";
  const targets: Array<[HTMLInputElement, string]> = [];
  cf.fields.forEach((f, i) => {
    if (cf.roles[i] === "new") targets.push([f, candidate]);
    else if (cf.roles[i] === "current" && current !== null) targets.push([f, current]);
  });
  // P6E-4 (lead decision 2): only through the form's own submit control.
  const how = submitterFor(cf, (e) => e instanceof HTMLElement && isShown(e));
  if (!how) return "no_submit";
  // P6E-2 (lead decision 1): the form must send to this document's origin.
  if (!urlOnOrigin(submitTarget(how.form, how.button), location.origin)) return "submit_elsewhere";
  // ... and into this same browsing context (the button's `formtarget`, the form's `target`).
  if (!submitsInPlace(document, window.top === window, how.form, how.button)) return "submit_elsewhere";
  // All or nothing: every target qualifies before anything is written (TM-R25, M5).
  const bad = refusal(targets.map(([f]) => f));
  if (bad) return bad;
  const watch = watchTypes(
    targets.map(([f]) => f),
    () => undefined,
  );
  const filled = targets.map(([f]) => f);
  try {
    // F0: all values go in before any event runs page code; marked filled (the candidate is in the
    // vault as pending): no "Update password?" prompt for them.
    writeAll(targets);
    // A page script may have switched a type during the input/change events (they are synchronous).
    if (watch.changed() || filled.some((f) => !isSecretTarget(f))) {
      for (const f of filled) clear(f);
      return "type_changed";
    }
    lastScope = how.form.parentElement ?? document.body;
    // requestSubmit runs the form's own validation: a field the page rejects (e.g. its `pattern`,
    // which the generator ignores, §2.5) means no submit event and no submission.
    let fired = false;
    const seen = (): void => void (fired = true);
    EventTarget.prototype.addEventListener.call(how.form, "submit", seen, { capture: true, once: true });
    const invalidBefore = validates(how.form, how.button) && !Element.prototype.matches.call(how.form, ":valid");
    requestSubmit(how.form, how.button);
    EventTarget.prototype.removeEventListener.call(how.form, "submit", seen, { capture: true });
    // M5 during the submit itself (the page's submit handler switched a type).
    if (watch.changed()) return "type_changed_submit";
    if (!fired) return invalidBefore ? "form_invalid" : "submit_unseen";
    return "submitted";
  } finally {
    // M6: the form data was taken when the submit ran; the fields don't keep the secrets.
    for (const f of filled) if (f.isConnected) clear(f);
    setTimeout(watch.stop, 2_000);
  }
}

/** `rotation.fillLogin`: verify, the candidate into the page's login form (no submit). */
export function fillLogin(origin: string, username: string | null, password: string): RotationFillResult {
  if (!sameOrigin(origin, location.origin)) return "origin_changed";
  const login = detectFields(document).logins.find((l) => l.kind === "current");
  if (!login) return "no_login_form";
  const writes: Array<[HTMLInputElement, string]> = [];
  if (username !== null && username !== "" && login.username) writes.push([login.username, username]);
  writes.push([login.password, password]);
  const bad = refusal([login.password], writes.map(([f]) => f));
  if (bad) return bad;
  // Watches for the rest of the page's life (M5): the candidate stays in the field for the owner.
  watchTypes([login.password], () => undefined);
  writeAll(writes);
  if (!isSecretTarget(login.password)) {
    clear(login.password);
    return "type_changed";
  }
  login.password.focus({ preventScroll: true });
  return "filled";
}

/** What this frame has for a rotation: the change form's hints and field count, a login form; null for neither. */
export function rotationForms(): { hints: PageHints; fields: number; login: boolean } | null {
  const cf = currentChangeForm();
  const login = detectFields(document).logins.some((l) => l.kind === "current" && isUsable(l.password));
  if (!cf && !login) return null;
  const n = cf ? cf.fields[cf.roles.indexOf("new")]! : null;
  const hints = n ? hintsOf(n.getAttribute("passwordrules"), n.minLength, n.maxLength) : { passwordrules: null, minLength: null, maxLength: null };
  return { hints, fields: cf ? cf.fields.length : 0, login };
}

/** What the page says after the submit: a suggestion, never a decision. */
export function observeRotation(): ReturnType<typeof observePage> {
  return observePage(document, lastScope ?? document, (e) => !(e instanceof HTMLElement) || isShown(e));
}

async function report(): Promise<void> {
  const f = rotationForms();
  if (!f) return;
  const h = f.hints;
  try {
    parseReply(
      await platform.sendMessage({
        type: "content.rotationForm",
        passwordrules: h.passwordrules,
        minLength: h.minLength,
        maxLength: h.maxLength,
        fields: f.fields,
        login: f.login,
      }),
    );
  } catch {
    // The worker is restarting: the panel asks again.
  }
}

/** The content script's listener for rotation messages from the worker (undefined = not ours). */
export function onRotationMessage(message: unknown): Promise<unknown> | undefined {
  const m = parseRotationContentMessage(message);
  if (!m) return undefined;
  switch (m.type) {
    case "rotation.probe":
      void report();
      return Promise.resolve({ ok: true, result: null });
    case "rotation.fill": {
      const r = fillAndSubmit(m.origin, m.current, m.candidate);
      if (__PVAULT_DEV__) document.documentElement.dataset["pvaultRotation"] = r;
      return Promise.resolve({ ok: true, result: r });
    }
    case "rotation.fillLogin":
      return Promise.resolve({ ok: true, result: fillLogin(m.origin, m.username, m.password) });
    case "rotation.observe":
      return Promise.resolve({ ok: true, result: observeRotation() });
  }
}
