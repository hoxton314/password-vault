// Rotation (Phase 6): the JSON shapes of the `rotation_*` answers (docs/PHASE6-IPC.md §6; the daemon's
// native-messaging kinds and the WASM `VaultSession.rotation*` methods answer identically), the side
// panel's requests to the service worker, and the worker ↔ content-script rotation task messages.
//
// Nothing here carries the new password except `RotationFillValues` (the fill path, PHASE6-IPC §6.5)
// and the content task `rotation.fill` / `rotation.fillLogin`; every view is metadata only. Parsers keep
// only the fields they know (the core may add fields) and refuse anything malformed.

import { MAX, type SecretBytes, isErrorCode, isSecretBytes } from "./messages.js";
import { type PresetId, isPresetId } from "./rotation-presets.js";
import { type Obj, hasExactly, isB64Url, isBool, isHttpUrl, isInt, isObj, isStr } from "./validate.js";

const MAX_TEXT = 1024;
const MAX_LIST = 5000;

function strOrNull(v: unknown, max = MAX_TEXT): v is string | null {
  return v === null || isStr(v, max);
}

function num(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

/** Parses a JSON string (WASM) or an already parsed value (daemon) into `parse`'s result, or null. */
function fromJson<T>(s: unknown, parse: (v: unknown) => T | null): T | null {
  if (typeof s !== "string") return parse(s);
  try {
    return parse(JSON.parse(s) as unknown);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------------
// §6.2 Plan and current rotation

export type PlanStep =
  | { readonly kind: "learned"; readonly url: string }
  | { readonly kind: "quirks"; readonly host: string; readonly url: string }
  | { readonly kind: "well_known"; readonly host: string; readonly url: string; readonly probe_url: string }
  | { readonly kind: "heuristics"; readonly host: string; readonly root_url: string | null; readonly checklist: readonly string[] }
  | { readonly kind: "by_hand"; readonly site_url: string | null };

export type FoundBy = PlanStep["kind"];
export const FOUND_BY: readonly FoundBy[] = ["learned", "quirks", "well_known", "heuristics", "by_hand"];

/** Steps 3–5 of rotation-agent §2.4: the panel offers to remember the page found by one of these. */
export function offersLearnUrl(kind: FoundBy): boolean {
  return kind === "well_known" || kind === "heuristics" || kind === "by_hand";
}

/** The URL "Open" navigates to for a step (navigation only, never a fill permission: rule 2), or null. */
export function stepUrl(s: PlanStep): string | null {
  switch (s.kind) {
    case "learned":
    case "quirks":
    case "well_known":
      return s.url;
    case "heuristics":
      return s.root_url;
    case "by_hand":
      return s.site_url;
  }
}

function parseStep(v: unknown): PlanStep | null {
  if (!isObj(v)) return null;
  const url = (x: unknown): x is string => isHttpUrl(x);
  const urlOrNull = (x: unknown): x is string | null => x === null || isHttpUrl(x);
  switch (v["kind"]) {
    case "learned":
      return url(v["url"]) ? { kind: "learned", url: v["url"] } : null;
    case "quirks":
      return url(v["url"]) && isStr(v["host"], 255, 1) ? { kind: "quirks", host: v["host"], url: v["url"] } : null;
    case "well_known":
      return url(v["url"]) && url(v["probe_url"]) && isStr(v["host"], 255, 1)
        ? { kind: "well_known", host: v["host"], url: v["url"], probe_url: v["probe_url"] }
        : null;
    case "heuristics": {
      const c = v["checklist"];
      if (!isStr(v["host"], 255, 1) || !urlOrNull(v["root_url"]) || !Array.isArray(c) || c.length > 32 || !c.every((x) => isStr(x, 256))) return null;
      return { kind: "heuristics", host: v["host"], root_url: v["root_url"], checklist: [...(c as string[])] };
    }
    case "by_hand":
      return urlOrNull(v["site_url"]) ? { kind: "by_hand", site_url: v["site_url"] } : null;
    default:
      return null;
  }
}

export interface Subtasks {
  readonly totp_seed_exposed: boolean;
  readonly notes_review: boolean;
}

function parseSubtasks(v: unknown): Subtasks | null | undefined {
  if (v === null) return null;
  if (!isObj(v) || !isBool(v["totp_seed_exposed"]) || !isBool(v["notes_review"])) return undefined;
  return { totp_seed_exposed: v["totp_seed_exposed"], notes_review: v["notes_review"] };
}

export interface RotationCurrent {
  readonly vault_id: string;
  readonly item_id: string;
  readonly revision: number;
  readonly title: string;
  readonly host: string | null;
  readonly username: string | null;
  readonly state: string;
  readonly sub_step: string | null;
  readonly unconfirmed: boolean;
  readonly has_candidate: boolean;
  readonly plan: { readonly steps: readonly PlanStep[] };
  readonly subtasks: Subtasks | null;
  readonly category: string;
}

function parseCurrentValue(v: unknown): RotationCurrent | null {
  if (!isObj(v)) return null;
  const plan = v["plan"];
  if (!isObj(plan) || !Array.isArray(plan["steps"]) || plan["steps"].length > 16) return null;
  const steps: PlanStep[] = [];
  for (const s of plan["steps"] as unknown[]) {
    const p = parseStep(s);
    if (!p) return null;
    steps.push(p);
  }
  const subtasks = parseSubtasks(v["subtasks"]);
  if (
    subtasks === undefined ||
    !isB64Url(v["vault_id"], 64) ||
    !isB64Url(v["item_id"], 64) ||
    !isInt(v["revision"]) ||
    !isStr(v["title"], MAX_TEXT) ||
    !strOrNull(v["host"], 255) ||
    !strOrNull(v["username"], MAX.username) ||
    !isErrorCode(v["state"]) ||
    !(v["sub_step"] === null || isErrorCode(v["sub_step"])) ||
    !isBool(v["unconfirmed"]) ||
    !isBool(v["has_candidate"]) ||
    !isErrorCode(v["category"])
  ) {
    return null;
  }
  return {
    vault_id: v["vault_id"],
    item_id: v["item_id"],
    revision: v["revision"],
    title: v["title"],
    host: v["host"],
    username: v["username"],
    state: v["state"],
    sub_step: v["sub_step"],
    unconfirmed: v["unconfirmed"],
    has_candidate: v["has_candidate"],
    plan: { steps },
    subtasks,
    category: v["category"],
  };
}

/** `rotation_current` / `rotationCurrent`: the rotation for a tab, or null. `undefined` = malformed. */
export function parseRotationCurrent(s: unknown): RotationCurrent | null | undefined {
  const r = fromJson<{ v: RotationCurrent | null } | null>(s, (v) => {
    if (v === null) return { v: null };
    const c = parseCurrentValue(v);
    return c ? { v: c } : null;
  });
  return r === null ? undefined : r.v;
}

// ---------------------------------------------------------------------------------------------------
// §6.1 Queue (the panel's standalone "Up next" uses a few fields; the rest is kept for the view)

export interface QueueWhy {
  readonly code: string;
  readonly label: string;
}

export interface QueueEntry {
  readonly vault_id: string;
  readonly item_id: string;
  readonly title: string;
  readonly host: string | null;
  readonly username: string | null;
  readonly category: string;
  readonly why: readonly QueueWhy[];
  readonly state: string;
  readonly unconfirmed: boolean;
  readonly has_candidate: boolean;
}

export interface RotationQueue {
  readonly vault_id: string;
  readonly ready: readonly QueueEntry[];
  readonly unconfirmed: readonly string[];
  readonly progress: { readonly rotated: number; readonly total: number; readonly rotated_today: number; readonly daily_goal: number };
}

function parseEntry(v: unknown): QueueEntry | null {
  if (!isObj(v) || !Array.isArray(v["why"]) || v["why"].length > 16) return null;
  const why: QueueWhy[] = [];
  for (const w of v["why"] as unknown[]) {
    if (!isObj(w) || !isErrorCode(w["code"]) || !isStr(w["label"], 256)) return null;
    why.push({ code: w["code"], label: w["label"] });
  }
  if (
    !isB64Url(v["vault_id"], 64) ||
    !isB64Url(v["item_id"], 64) ||
    !isStr(v["title"], MAX_TEXT) ||
    !strOrNull(v["host"], 255) ||
    !strOrNull(v["username"], MAX.username) ||
    !isErrorCode(v["category"]) ||
    !isErrorCode(v["state"]) ||
    !isBool(v["unconfirmed"]) ||
    !isBool(v["has_candidate"])
  ) {
    return null;
  }
  return {
    vault_id: v["vault_id"],
    item_id: v["item_id"],
    title: v["title"],
    host: v["host"],
    username: v["username"],
    category: v["category"],
    why,
    state: v["state"],
    unconfirmed: v["unconfirmed"],
    has_candidate: v["has_candidate"],
  };
}

export function parseRotationQueue(s: unknown): RotationQueue | null {
  return fromJson(s, (v) => {
    if (!isObj(v) || !isB64Url(v["vault_id"], 64) || !Array.isArray(v["ready"]) || v["ready"].length > MAX_LIST) return null;
    const ready: QueueEntry[] = [];
    for (const e of v["ready"] as unknown[]) {
      const p = parseEntry(e);
      if (!p) return null;
      ready.push(p);
    }
    const u = v["unconfirmed"];
    if (!Array.isArray(u) || u.length > MAX_LIST || !u.every((x) => isB64Url(x, 64))) return null;
    const p = v["progress"];
    if (!isObj(p) || !isInt(p["rotated"]) || !isInt(p["total"]) || !isInt(p["rotated_today"]) || !isInt(p["daily_goal"])) return null;
    return {
      vault_id: v["vault_id"],
      ready,
      unconfirmed: [...(u as string[])],
      progress: { rotated: p["rotated"], total: p["total"], rotated_today: p["rotated_today"], daily_goal: p["daily_goal"] },
    };
  });
}

// ---------------------------------------------------------------------------------------------------
// §6.3 Generate / typed, §6.5 smaller results

export interface RotationCandidateView {
  readonly revision: number;
  readonly length: number;
  readonly entropy_bits: number;
  readonly policy_source: string;
  readonly page_rules_ignored: boolean;
  readonly quirks_host: string | null;
  readonly override_status: string;
  /** Typed candidates only (Q8); false for a generated one. */
  readonly weak: boolean;
}

export function parseCandidateView(s: unknown): RotationCandidateView | null {
  return fromJson(s, (v) => {
    if (
      !isObj(v) ||
      !isInt(v["revision"]) ||
      !isInt(v["length"], 0, 100_000) ||
      !num(v["entropy_bits"]) ||
      !isErrorCode(v["policy_source"]) ||
      !isBool(v["page_rules_ignored"]) ||
      !strOrNull(v["quirks_host"], 255) ||
      !isErrorCode(v["override_status"]) ||
      !(v["weak"] === undefined || isBool(v["weak"]))
    ) {
      return null;
    }
    return {
      revision: v["revision"],
      length: v["length"],
      entropy_bits: v["entropy_bits"],
      policy_source: v["policy_source"],
      page_rules_ignored: v["page_rules_ignored"],
      quirks_host: v["quirks_host"],
      override_status: v["override_status"],
      weak: v["weak"] === true,
    };
  });
}

export function parseStartResult(s: unknown): { attempt_id: string; revision: number } | null {
  return fromJson(s, (v) => (isObj(v) && isB64Url(v["attempt_id"], 64) && isInt(v["revision"]) ? { attempt_id: v["attempt_id"], revision: v["revision"] } : null));
}

export function parseLearnUrl(s: unknown): { other_host: boolean } | null {
  return fromJson(s, (v) => (isObj(v) && isBool(v["other_host"]) ? { other_host: v["other_host"] } : null));
}

/** **Secret.** `rotation_fill_values` / `rotationFillValues`: `{username|null, current|null, candidate}`. */
export interface RotationFillValues {
  readonly username: string | null;
  readonly current: string | null;
  readonly candidate: string;
}

export function parseRotationFillValues(s: unknown): RotationFillValues | null {
  return fromJson(s, (v) =>
    isObj(v) && strOrNull(v["username"], MAX.username) && strOrNull(v["current"], MAX.password) && isStr(v["candidate"], MAX.password, 1)
      ? { username: v["username"], current: v["current"], candidate: v["candidate"] }
      : null,
  );
}

/** Paired `rotation_pending_open` (lead decision): the desktop's open target, consumed; or null. */
export interface PendingOpen {
  readonly vault_id: string;
  readonly item_id: string;
  readonly url: string;
}

export function parsePendingOpen(s: unknown): PendingOpen | null | undefined {
  const r = fromJson<{ v: PendingOpen | null } | null>(s, (v) => {
    if (v === null) return { v: null };
    if (!isObj(v) || !isB64Url(v["vault_id"], 64) || !isB64Url(v["item_id"], 64) || !isHttpUrl(v["url"])) return null;
    // Navigation only (rule 2); still, only https is opened.
    if (new URL(v["url"]).protocol !== "https:") return null;
    return { v: { vault_id: v["vault_id"], item_id: v["item_id"], url: v["url"] } };
  });
  return r === null ? undefined : r.v;
}

// ---------------------------------------------------------------------------------------------------
// Side panel → service worker (`rotation.*` page requests; parsed in messages.ts parsePageRequest)

export type Outcome = "rotated" | "rejected" | "abandon" | "skip" | "site_broken" | "account_closed" | "resolve";
export const OUTCOMES: readonly Outcome[] = ["rotated", "rejected", "abandon", "skip", "site_broken", "account_closed", "resolve"];
export type Snooze = "day" | "week" | "month" | "never";
const SNOOZES: readonly Snooze[] = ["day", "week", "month", "never"];
export type ClosedReason = "closed" | "abandoned";
export type Works = "current" | "candidate";

export type RotationPageRequest =
  /** The panel's view for the active tab: state, mode, host and the current rotation (no secrets). */
  | { readonly type: "rotation.panel" }
  /** Standalone "Up next" (Q2 b): the top `ready` entries of the queue. */
  | { readonly type: "rotation.queue"; readonly dayStartMs: number }
  /** Up next "Start": `rotationStart`, then the active tab goes to `https://<entry host>/`. */
  | { readonly type: "rotation.startFromQueue"; readonly vaultId: string; readonly itemId: string }
  /** "Open" on plan step `step` of the tab's current rotation (navigation only, rule 2). */
  | { readonly type: "rotation.openStep"; readonly vaultId: string; readonly itemId: string; readonly step: number }
  /**
   * "This is the page": `rotation_record_discovery {found_by: step.kind, locating_ms}`. `url` = the
   * tab URL the panel showed the button for (`PanelView.pageUrl`): refused when the tab is elsewhere now.
   */
  | { readonly type: "rotation.found"; readonly vaultId: string; readonly itemId: string; readonly step: number; readonly url: string }
  /** "Remember this page": `rotation_learn_url` with the tab's URL (browser-set). */
  | { readonly type: "rotation.learnUrl"; readonly vaultId: string; readonly itemId: string }
  | { readonly type: "rotation.generate"; readonly vaultId: string; readonly itemId: string }
  /** After a policy refusal: store a preset as the item's generator override, then generate again. */
  | { readonly type: "rotation.preset"; readonly vaultId: string; readonly itemId: string; readonly preset: PresetId }
  /** Q8: a password typed in the panel (never in the page), as UTF-8 bytes, zeroed after use. */
  | { readonly type: "rotation.saveTyped"; readonly vaultId: string; readonly itemId: string; readonly password: SecretBytes }
  /** "Fill and submit": the one atomic click (M1, DC-7). */
  | { readonly type: "rotation.fillSubmit"; readonly vaultId: string; readonly itemId: string }
  | {
      readonly type: "rotation.outcome";
      readonly vaultId: string;
      readonly itemId: string;
      readonly outcome: Outcome;
      readonly snooze: Snooze | null;
      readonly reason: ClosedReason | null;
      readonly works: Works | null;
    }
  /** Verify (§2.6 step 5): fill the login form with the candidate (`fill_values … which: "candidate"`). */
  | { readonly type: "rotation.verifyFill"; readonly vaultId: string; readonly itemId: string };

export type RotationPageRequestType = RotationPageRequest["type"];

export const ROTATION_PAGE_TYPES: readonly RotationPageRequestType[] = [
  "rotation.panel",
  "rotation.queue",
  "rotation.startFromQueue",
  "rotation.openStep",
  "rotation.found",
  "rotation.learnUrl",
  "rotation.generate",
  "rotation.preset",
  "rotation.saveTyped",
  "rotation.fillSubmit",
  "rotation.outcome",
  "rotation.verifyFill",
];

function ids(m: Obj): boolean {
  return isB64Url(m["vaultId"], 64) && isB64Url(m["itemId"], 64);
}

export function parseRotationPageRequest(m: Obj): RotationPageRequest | null {
  switch (m["type"]) {
    case "rotation.panel":
      return hasExactly(m, ["type"]) ? (m as unknown as RotationPageRequest) : null;
    case "rotation.queue":
      return hasExactly(m, ["type", "dayStartMs"]) && isInt(m["dayStartMs"]) ? (m as unknown as RotationPageRequest) : null;
    case "rotation.startFromQueue":
    case "rotation.learnUrl":
    case "rotation.generate":
    case "rotation.fillSubmit":
    case "rotation.verifyFill":
      return hasExactly(m, ["type", "vaultId", "itemId"]) && ids(m) ? (m as unknown as RotationPageRequest) : null;
    case "rotation.openStep":
      return hasExactly(m, ["type", "vaultId", "itemId", "step"]) && ids(m) && isInt(m["step"], 0, 15) ? (m as unknown as RotationPageRequest) : null;
    case "rotation.found":
      return hasExactly(m, ["type", "vaultId", "itemId", "step", "url"]) && ids(m) && isInt(m["step"], 0, 15) && isStr(m["url"], 8192, 1) ? (m as unknown as RotationPageRequest) : null;
    case "rotation.preset":
      return hasExactly(m, ["type", "vaultId", "itemId", "preset"]) && ids(m) && isPresetId(m["preset"]) ? (m as unknown as RotationPageRequest) : null;
    case "rotation.saveTyped":
      return hasExactly(m, ["type", "vaultId", "itemId", "password"]) && ids(m) && isSecretBytes(m["password"], MAX.password * 4)
        ? (m as unknown as RotationPageRequest)
        : null;
    case "rotation.outcome": {
      if (!hasExactly(m, ["type", "vaultId", "itemId", "outcome", "snooze", "reason", "works"]) || !ids(m)) return null;
      const o = m["outcome"] as Outcome;
      if (!OUTCOMES.includes(o)) return null;
      const snooze = m["snooze"];
      const reason = m["reason"];
      const works = m["works"];
      if (!(snooze === null || SNOOZES.includes(snooze as Snooze))) return null;
      if (!(reason === null || reason === "closed" || reason === "abandoned")) return null;
      if (!(works === null || works === "current" || works === "candidate")) return null;
      // Each outcome carries exactly the argument it needs (rotation_outcome).
      if ((o === "skip") !== (snooze !== null)) return null;
      if ((o === "account_closed") !== (reason !== null)) return null;
      if ((o === "resolve") !== (works !== null)) return null;
      return m as unknown as RotationPageRequest;
    }
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------------------------------
// The panel's view (worker → panel)

export interface PanelView {
  readonly state: string;
  readonly mode: "standalone" | "paired";
  /** The active tab's host (display), or null when it isn't a web page. */
  readonly tabHost: string | null;
  /** The active tab's URL as the browser reports it (what "This is the page" is offered for), or null. */
  readonly pageUrl: string | null;
  readonly current: RotationCurrent | null;
  /** The tab's page itself has this rotation (Generate / Fill need it); false = shown from before a navigation. */
  readonly onPage: boolean;
  /** Steps the owner opened / confirmed here (per item, this worker's memory). */
  readonly foundStep: number | null;
  /** The last generate / typed result for this item in this worker (length + bits only). */
  readonly candidate: RotationCandidateView | null;
  /** The last Fill and submit's result-page suggestion (never a decision). */
  readonly suggestion: Suggestion | null;
  /** `rotation_submitted` is still being retried. */
  readonly submitPending: boolean;
  /** Up next "Start" (standalone): the entry's host while the tab isn't on it yet. */
  readonly waitingHost: string | null;
}

/** What the result page suggests after Fill and submit (rotation-agent §2.6 step 4). */
export type Suggestion = "success_text" | "error_near_field" | "navigated" | "unclear";

// ---------------------------------------------------------------------------------------------------
// Worker ↔ content script: the rotation task (M1, M2/DC-8, M5, M6)

/** Worker → every frame of a tab: report a change form (`content.rotationForm`) if you have one. */
export interface RotationProbe {
  readonly type: "rotation.probe";
}

/** Content → worker: this frame has a change-password form; the new-password field's hints. */
export interface RotationFormReport {
  readonly type: "content.rotationForm";
  readonly passwordrules: string | null;
  readonly minLength: number | null;
  readonly maxLength: number | null;
  /** How many password fields the change form has (old + new + confirm); 0 = no change form. */
  readonly fields: number;
  /** The frame also has a login form (verify, §2.6 step 5). */
  readonly login: boolean;
}

/** **Secret.** Worker → one document (DC-8): fill current → old, candidate → new + confirm, submit, clear. */
export interface RotationFill {
  readonly type: "rotation.fill";
  /** The origin the values were matched for; the content script re-checks `location.origin`. */
  readonly origin: string;
  readonly current: string | null;
  readonly candidate: string;
}

/** **Secret.** Verify: fill username + candidate into the page's login form (no submit). */
export interface RotationFillLogin {
  readonly type: "rotation.fillLogin";
  readonly origin: string;
  readonly username: string | null;
  readonly password: string;
}

/** Worker → the document after a submit: what does the page say? (read-only; no values). */
export interface RotationObserve {
  readonly type: "rotation.observe";
}

export type RotationContentMessage = RotationProbe | RotationFill | RotationFillLogin | RotationObserve;

export function parseRotationContentMessage(m: unknown): RotationContentMessage | null {
  if (!isObj(m)) return null;
  switch (m["type"]) {
    case "rotation.probe":
    case "rotation.observe":
      return hasExactly(m, ["type"]) ? (m as unknown as RotationContentMessage) : null;
    case "rotation.fill":
      return hasExactly(m, ["type", "origin", "current", "candidate"]) &&
        isStr(m["origin"], 2048, 1) &&
        (m["current"] === null || isStr(m["current"], MAX.password, 1)) &&
        isStr(m["candidate"], MAX.password, 1)
        ? (m as unknown as RotationContentMessage)
        : null;
    case "rotation.fillLogin":
      return hasExactly(m, ["type", "origin", "username", "password"]) &&
        isStr(m["origin"], 2048, 1) &&
        (m["username"] === null || isStr(m["username"], MAX.username)) &&
        isStr(m["password"], MAX.password, 1)
        ? (m as unknown as RotationContentMessage)
        : null;
    default:
      return null;
  }
}

export function parseRotationFormReport(m: unknown): RotationFormReport | null {
  if (!isObj(m) || m["type"] !== "content.rotationForm" || !hasExactly(m, ["type", "passwordrules", "minLength", "maxLength", "fields", "login"])) return null;
  const len = (x: unknown): boolean => x === null || isInt(x, 0, 10_000);
  return (m["passwordrules"] === null || isStr(m["passwordrules"], 2048)) && len(m["minLength"]) && len(m["maxLength"]) && isInt(m["fields"], 0, 16) && isBool(m["login"])
    ? (m as unknown as RotationFormReport)
    : null;
}

/** Results of the content task, as error-code-shaped strings. */
export type RotationFillResult =
  | "submitted"
  | "filled"
  | "origin_changed"
  | "no_change_form"
  | "no_login_form"
  | "no_submit"
  /** P6E-2: the form sends to another origin (nothing written). */
  | "submit_elsewhere"
  | "form_invalid"
  /** P6E-3: the values were written, but the page took the submit event first (maybe sent). */
  | "submit_unseen"
  | "type_changed"
  /** M5 during the submit itself (the form may have been sent). */
  | "type_changed_submit"
  | "field_hidden"
  | "field_transparent"
  | "field_offscreen"
  | "field_covered"
  | "field_too_small"
  | "field_disabled";

export function isRotationFillResult(v: unknown): v is RotationFillResult {
  return isErrorCode(v);
}

export function isSuggestion(v: unknown): v is Suggestion {
  return v === "success_text" || v === "error_near_field" || v === "navigated" || v === "unclear";
}

