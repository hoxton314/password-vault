// The rotation side panel's texts (Phase 6). The ones the handoff or the brief give are verbatim and
// marked so; tests look for them. No text here ever includes a password.

import { errorText } from "../shared/dom.js";
import type { FoundBy, Suggestion } from "../shared/rotation-types.js";

/** Handoff rule 5, verbatim. */
export const OTHER_HOST_WARNING = "This page is on another site than the login. It's only used to open the page; it never fills there.";
/** Handoff "Typing a password by hand", verbatim. */
export const BREACHED_TEXT = "This password is in a breach list. Pick another.";
export const WEAK_TEXT = "Weak: under 60 bits. Use it only if the site allows nothing better.";
/** Handoff desktop step 2 (`Network`), verbatim. */
export const NETWORK_TEXT = "Couldn't check the new password against breach lists. Nothing was saved. Retry";
/** Rule 4, verbatim. */
export const NEVER_SUBMITTED = "The new password was never submitted";
/** Handoff step 4 caption, verbatim. */
export const BOTH_KEPT = "Until you pick, both passwords are kept: the new one as pending, the old one in history.";
/** Handoff "Unconfirmed banner", verbatim. */
export const UNCONFIRMED_BANNER = "Unconfirmed password change: try the new password on the site";
/** Rule 6 (paired D24), verbatim. */
export const CONFIRM_DESKTOP = "Confirm in the desktop app (PIN or master password)";
export const TYPE_INSTEAD = "Type a password instead";
export const VERIFY_HINT = "Sign out and back in to check";
export const FILL_NEW = "Fill the new password";
/** Lead decision 1 (P6E-2), verbatim. */
export const SUBMIT_ELSEWHERE = "This form sends your password to another site; change it by hand";
/** Lead decision 2 (P6E-4), verbatim. */
export const NO_SUBMIT = "Submit button not found: change it by hand";
/** P6E-1: after the master password, a typed password is asked for again (it is never kept for a retry). */
export const RETYPE = "Confirmed. Type the new password again.";

export function openHostText(host: string): string {
  return `Open ${host} in this tab to continue`;
}

/** core Category::label (crates/pvault-core/src/rotation/category.rs). */
export function categoryLabel(c: string): string {
  const t: Record<string, string> = {
    email: "email",
    identity: "identity provider",
    finance: "banking",
    carrier: "mobile carrier",
    government: "government",
    health: "health",
    developer: "developer",
    shopping: "shopping",
    social: "social",
    other: "other",
  };
  return t[c] ?? c;
}

export function stepKindLabel(k: FoundBy): string {
  switch (k) {
    case "learned":
      return "The page you saved before";
    case "quirks":
      return "Known change-password page";
    case "well_known":
      return "The site's standard change-password address";
    case "heuristics":
      return "Look around the site";
    case "by_hand":
      return "Find it by hand";
  }
}

export function suggestionText(s: Suggestion): string {
  switch (s) {
    case "success_text":
      return "Suggestion: the page says the password was changed. Check, then pick below.";
    case "error_near_field":
      return "Suggestion: the page shows an error near the form. The site may have refused the new password.";
    case "navigated":
      return "Suggestion: the page moved on after the submit. Check that the change went through.";
    case "unclear":
      return "Suggestion: the page doesn't say clearly whether it worked.";
  }
}

/** Policy refusals of the generator (rotation-agent §2.5): the presets and typing are offered. */
export function isPolicyError(code: string): boolean {
  return ["below_floor", "unsatisfiable", "bad_rules", "invalid_generator_policy"].includes(code);
}

export function isNetworkError(code: string): boolean {
  return code === "network" || code === "transport" || code.startsWith("hibp");
}

export function rotationErrorText(code: string, host: string | null): string {
  if (isNetworkError(code)) return NETWORK_TEXT;
  const t: Record<string, string> = {
    candidate_breached: BREACHED_TEXT,
    below_floor: "The generator can't meet this site's rules.",
    unsatisfiable: "The generator can't meet this site's rules.",
    bad_rules: "The generator can't meet this site's rules.",
    invalid_generator_policy: "The generator can't meet this site's rules.",
    candidate_not_saved: "The new password couldn't be saved. Nothing was filled. Retry",
    empty_password: "Type a password first.",
    no_candidate: "Generate the new password first.",
    no_change_form: "No change-password form found on this page.",
    change_form_unclear: "This form's password fields can't be told apart, so nothing was filled.",
    no_submit: NO_SUBMIT,
    submit_elsewhere: SUBMIT_ELSEWHERE,
    // P6E-3: after the writes, say what is known; the page had the values either way.
    form_invalid: "The new password was typed into the page, but the page's form refused it (its own checks), so the form wasn't sent. The fields were cleared.",
    submit_unseen: "The new password was typed into the page, but the page handled the submit itself, so the extension can't tell whether it was sent. The fields were cleared. Check on the site whether the password changed.",
    // P6E-5 (M5, lead decision 3): the candidate was set aside (abandon, kept in history).
    type_changed: "A password field changed type after the fill, so it was cleared. The page may have read the new password, so it was set aside (kept in this login's history). Generate a new one.",
    type_changed_submit: "A password field changed type while the form was being submitted, so the form may have sent the new password. It was set aside (kept in this login's history). Check on the site whether the password changed, then generate a new one.",
    page_changed: "The tab is on another page now. Check the page, then try again.",
    field_disabled: "A password field is disabled. Nothing was filled.",
    no_login_form: "No login form on this page.",
    wrong_rotation_state: "This login's rotation is in another step. Refresh the panel.",
    unresolved_candidate: "Pick what happened to the new password first.",
    not_in_queue: "This login is no longer in the rotation queue.",
    not_in_rotation: "This login is no longer being rotated here.",
    no_step_url: "This step has no page to open.",
    bad_change_url: "Only an https page can be remembered.",
    not_available: "This needs a newer version of the extension's vault module.",
    rotation_refused: "The vault refused this step.",
    not_started_here: "This attempt was started elsewhere. A preset can only be set for an attempt started here.",
    unknown: "The page didn't answer. It may have submitted: pick what happened below.",
    no_match: "This login isn't for this page.",
  };
  if (code === "not_on_page" && host) return openHostText(host);
  return t[code] ?? errorText(code);
}
