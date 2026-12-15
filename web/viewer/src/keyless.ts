// Keyless mode in the web viewer (IP-8): the approval at every sign-in and at enrolment (crypto §26.4,
// D43), and the account's open delayed actions as read-only banners (api.md §19.2). The viewer never
// approves, denies or cancels (crypto §26.2): only native hardware devices do. Pure: the unit tests run
// it without a browser. The texts follow the desktop app's (crates/pvault-desktop screens/keyless.rs,
// enrol.rs); the extension has the same module (extension/src/shared/actions.ts, pages/approval.ts).

/** The desktop app's line above the code (word for word). */
export const TYPE_CODE_HERE = "Type this code on a device that is already signed in";

/** The new side polls `GET /v1/approvals/{id}/state` every 2 s (api.md §19.1). */
export const APPROVAL_POLL_MS = 2_000;

/** Whether this build allows keyless accounts (install-policy §1: `compiledPolicyJson().allow_keyless`). */
export function allowsKeyless(compiledPolicyJson: string): boolean {
  try {
    const p = JSON.parse(compiledPolicyJson) as unknown;
    return typeof p === "object" && p !== null && (p as Record<string, unknown>)["allow_keyless"] === true;
  } catch {
    return false;
  }
}

// ---- the approval --------------------------------------------------------------------------------

export interface Approval {
  /** Display form `ABCD-EFGH` (8 Crockford base32 characters). */
  readonly code: string;
  /** ms */
  readonly expiresAt: number;
  readonly fingerprint: string;
}

/** Parses the binding's `approvalJson()`: `{code, expires_at, fingerprint}`, or null. */
export function parseApproval(json: string): Approval | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const code = o["code"];
  const exp = o["expires_at"];
  const fp = o["fingerprint"];
  if (typeof code !== "string" || !/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/.test(code)) return null;
  if (typeof exp !== "number" || !Number.isSafeInteger(exp) || exp <= 0) return null;
  if (typeof fp !== "string" || fp.length < 1 || fp.length > 128) return null;
  return { code, expiresAt: exp, fingerprint: fp };
}

/** What a polled state means: keep waiting, finish, or end with an error code (errorText). */
export function approvalStep(state: string, nowMs: number, expiresAt: number): { readonly next: "wait" | "finish" } | { readonly next: "end"; readonly code: string } {
  switch (state) {
    case "approved":
      return { next: "finish" };
    case "waiting":
      return nowMs >= expiresAt ? { next: "end", code: "approval_expired" } : { next: "wait" };
    case "denied":
      return { next: "end", code: "approval_denied" };
    case "expired":
      return { next: "end", code: "approval_expired" };
    case "used":
      return { next: "end", code: "approval_used" };
    default:
      return { next: "end", code: "approval_ended" };
  }
}

/** "M:SS" for a number of seconds (never negative). */
export function mmss(seconds: number): string {
  const s = Math.max(0, Math.ceil(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

// ---- delayed actions (read-only banners) ---------------------------------------------------------

/** One open action, the fields a banner needs. */
export interface ActionView {
  readonly actionId: string;
  readonly kind: string;
  readonly state: "pending" | "ready";
  readonly notBefore: number;
  readonly claimUntil: number | null;
  readonly startedByName: string;
  readonly startedByPlatform: string;
  readonly summary: Readonly<Record<string, string | number>>;
}

const MAX_ACTIONS = 50;
const MAX_TEXT = 128;

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * The core's display-text cleaner: the WASM's `cleanDisplayText` (`pvault_core::text::clean_display_text`,
 * review L6, D95): control, bidi and zero-width characters removed, a tab or line break turned into a
 * space. main.ts passes it in, so this module stays free of the WASM (the unit tests run without it).
 */
export type CleanText = (s: string) => string;

/** Server text for a banner: the core's cleaning, then the length cap. */
function display(clean: CleanText, s: string): string {
  return clean(s).slice(0, MAX_TEXT);
}

function cleanSummary(v: unknown, clean: CleanText): Record<string, string | number> {
  const summary: Record<string, string | number> = {};
  if (isObj(v)) {
    for (const [k, x] of Object.entries(v)) {
      if (typeof x === "string") summary[k] = display(clean, x);
      else if (typeof x === "number" && Number.isFinite(x)) summary[k] = x;
    }
  }
  return summary;
}

/** Parses `WebSession.actions()` (the `GET /v1/actions?open=1` array); open ones only; null if
 *  malformed. Every string goes through `clean` (the WASM's `cleanDisplayText`). */
export function parseActions(json: string, clean: CleanText): ActionView[] | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!Array.isArray(v)) return null;
  const out: ActionView[] = [];
  for (const a of v.slice(0, MAX_ACTIONS)) {
    if (!isObj(a)) return null;
    const by = a["started_by"];
    if (
      typeof a["action_id"] !== "string" ||
      typeof a["kind"] !== "string" ||
      typeof a["state"] !== "string" ||
      !Number.isSafeInteger(a["not_before"]) ||
      !isObj(by) ||
      typeof by["name"] !== "string" ||
      typeof by["platform"] !== "string"
    ) {
      return null;
    }
    const state = a["state"];
    if (state !== "pending" && state !== "ready") continue;
    const claim = a["claim_until"];
    out.push({
      actionId: display(clean, a["action_id"]),
      kind: display(clean, a["kind"]),
      state,
      notBefore: a["not_before"] as number,
      claimUntil: Number.isSafeInteger(claim) ? (claim as number) : null,
      startedByName: display(clean, by["name"]),
      startedByPlatform: display(clean, by["platform"]),
      summary: cleanSummary(a["summary"], clean),
    });
  }
  return out;
}

/** "2026-11-26 14:00 UTC" (the desktop app's form). */
export function fmtTime(ms: number): string {
  return `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** "1 d 2 h", "3 h 5 min", "4 min 07 s", "9 s" (the desktop app's form). */
export function fmtDuration(secs: number): string {
  const d = Math.floor(secs / 86_400);
  const h = Math.floor((secs % 86_400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  if (d > 0) return `${d} d ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  if (m > 0) return `${m} min ${String(s).padStart(2, "0")} s`;
  return `${s} s`;
}

function platformLabel(p: string): string {
  const labels: Record<string, string> = {
    linux: "Linux",
    windows: "Windows",
    macos: "macOS",
    ios: "iOS",
    ipados: "iPadOS",
    android: "Android",
    extension: "Browser extension",
    browser: "Browser extension",
  };
  return labels[p.toLowerCase()] ?? p;
}

function hours(secs: number): string {
  return secs % 3600 === 0 ? `${secs / 3600} h` : `${Math.floor(secs / 60)} min`;
}

/** What the action changes, in the desktop app's words. */
export function summaryText(a: Pick<ActionView, "kind" | "summary">): string {
  const s = (k: string): string | null => (typeof a.summary[k] === "string" ? (a.summary[k] as string) : null);
  const n = (k: string): number | null => (typeof a.summary[k] === "number" && (a.summary[k] as number) >= 0 ? Math.floor(a.summary[k] as number) : null);
  switch (a.kind) {
    case "revoke":
      return `remove device ${s("device_name") ?? "?"}`;
    case "key_add": {
      const fp = s("fingerprint");
      return `add security key ${s("model") ?? "?"}${fp ? ` (${fp})` : ""}`;
    }
    case "device_key":
      return `change the device key of ${s("device_name") ?? "?"}`;
    case "approval_key":
      return `register an approval key for ${s("device_name") ?? "?"}`;
    case "delay_lower": {
      const d = n("action_delay_s");
      return `lower the delay to ${d === null ? "?" : hours(d)}`;
    }
    case "policy": {
      const v = n("mp_max_age_s");
      return v === null ? "loosen the account policy" : `master password every ${hours(v)}`;
    }
    case "mp_change":
      return "change the master password";
    case "kit_regen":
      return "make a new recovery kit";
    case "rotate_keys":
      return "rotate the account keys";
    case "restore":
      return "restore the vault from a backup";
    case "reanchor":
      return "re-anchor a vault";
    default:
      return a.kind;
  }
}

/** The banner's bold first words (the desktop app's leads). */
export function leadText(kind: string): string {
  const leads: Record<string, string> = {
    revoke: "Account change: device removal.",
    mp_change: "Account change: master password.",
    kit_regen: "Account change: new recovery kit.",
    rotate_keys: "Account change: key rotation.",
    key_add: "Account change: security key.",
    device_key: "Account change: device key.",
    approval_key: "Account change: approval key.",
    delay_lower: "Account change: shorter delay.",
    policy: "Account change: account policy.",
  };
  return leads[kind] ?? "Account change.";
}

/** Where an action can be stopped: never here (crypto §26.2). */
export const CANCEL_ELSEWHERE = "If you didn't start it, cancel it in Password Vault on one of your computers or phones.";

/**
 * The banner body: what, who, when; then where to cancel it. Both `pending` and `ready` actions can
 * still be cancelled (api.md §19.2; IP-9 review L1).
 */
export function bodyText(a: ActionView, nowMs: number): string {
  const who = `${a.startedByName} (${platformLabel(a.startedByPlatform)})`;
  let when: string;
  if (a.state === "ready") {
    when = a.claimUntil !== null ? `The device that started it can finish it until ${fmtTime(a.claimUntil)}.` : "Ready.";
  } else if (a.notBefore > nowMs) {
    when = `Takes effect in ${fmtDuration(Math.ceil((a.notBefore - nowMs) / 1000))} (at ${fmtTime(a.notBefore)}) unless cancelled.`;
  } else {
    when = "Takes effect any moment now.";
  }
  const text = `${summaryText(a)}. Started by ${who}. ${when}`;
  const sentence = text.charAt(0).toUpperCase() + text.slice(1);
  return `${sentence} ${CANCEL_ELSEWHERE}`;
}

// ---- ended actions worth a notice (D89, IP-9 L7) -------------------------------------------------

/**
 * An ended action still worth a notice. Which ones qualify is the core's rule
 * (`pvault_core::client::ended_notices`, through `WebSession.actionNotices()`): cancelled because a
 * security key was added, or this device's own claim that expired while it was frozen.
 */
export interface NoticeView {
  readonly actionId: string;
  readonly kind: string;
  readonly endReason: "key_added" | "frozen";
  readonly summary: Readonly<Record<string, string | number>>;
}

/** Parses `WebSession.actionNotices()`; other end reasons are dropped; null if malformed. Every
 *  string goes through `clean` (the WASM's `cleanDisplayText`). */
export function parseNotices(json: string, clean: CleanText): NoticeView[] | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!Array.isArray(v)) return null;
  const out: NoticeView[] = [];
  for (const a of v.slice(0, MAX_ACTIONS)) {
    if (!isObj(a) || typeof a["action_id"] !== "string" || typeof a["kind"] !== "string") return null;
    const reason = a["end_reason"];
    if (reason !== "key_added" && reason !== "frozen") continue;
    out.push({
      actionId: display(clean, a["action_id"]),
      kind: display(clean, a["kind"]),
      endReason: reason,
      summary: cleanSummary(a["summary"], clean),
    });
  }
  return out;
}

/** The notice's bold first words (the desktop app's). */
export function noticeLead(n: NoticeView): string {
  return n.endReason === "key_added" ? `Account change cancelled: ${summaryText(n)}.` : `Account change expired: ${summaryText(n)}.`;
}

/** The notice's sentence (the desktop app's; frozen notices are only this device's own). */
export function noticeBody(n: NoticeView): string {
  return n.endReason === "key_added"
    ? "Cancelled because a security key was added to the account. Start it again if you still want it (it now needs the key)."
    : "Expired: an older device was removing this device, so it couldn't finish this change.";
}

/**
 * D94: the approving device labels this side's name and platform as reported by it, and shows the
 * network address the server saw prominently; the new side says what to check there.
 */
export const CHECK_ADDRESS_THERE =
  "The other device shows this browser's name as this browser reported it, and the network address your server sees: check that the address is this computer's.";
