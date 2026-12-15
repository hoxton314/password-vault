// Delayed actions of a keyless account (api.md §19.2, crypto §26.3) as the popup shows them: read-only
// banners. The extension never approves or cancels (crypto §26.2, §26.4: only native hardware devices
// do), so a banner has no button; it says where the change can be stopped. The texts follow the
// desktop app's banners (lead per kind, summary, who started it, when it takes effect).
// Pure: the unit tests run it without a browser.

/** One open action, the fields a banner needs (anything else from the server is dropped). */
export interface ActionView {
  readonly actionId: string;
  readonly kind: string;
  readonly state: "pending" | "ready";
  readonly notBefore: number;
  readonly claimUntil: number | null;
  readonly startedByName: string;
  readonly startedByPlatform: string;
  /** Per-kind display fields (device name, key model, new delay…), strings and numbers only. */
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
 * space. Only the offscreen document loads the WASM, so the server's text is cleaned there
 * (`parseActions`, `parseNotices`); the popup checks the cleaned views it gets back (`actionViews`,
 * `noticeViews`) and never cleans on its own.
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

/** Parses the `GET /v1/actions?open=1` array (the WASM's `actions()` JSON); open ones only. Every
 *  string goes through `clean` (the WASM's `cleanDisplayText`). */
export function parseActions(v: unknown, clean: CleanText): ActionView[] | null {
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

function isSummary(v: unknown): v is Record<string, string | number> {
  return isObj(v) && Object.values(v).every((x) => typeof x === "string" || (typeof x === "number" && Number.isFinite(x)));
}

/**
 * The popup's check of the offscreen document's `actions` answer: `parseActions` output, already
 * cleaned by the core there. Shape only (no cleaning: the popup has no WASM); null if anything is off.
 */
export function actionViews(v: unknown): ActionView[] | null {
  if (!Array.isArray(v) || v.length > MAX_ACTIONS) return null;
  for (const a of v) {
    if (
      !isObj(a) ||
      typeof a["actionId"] !== "string" ||
      typeof a["kind"] !== "string" ||
      (a["state"] !== "pending" && a["state"] !== "ready") ||
      !Number.isSafeInteger(a["notBefore"]) ||
      (a["claimUntil"] !== null && !Number.isSafeInteger(a["claimUntil"])) ||
      typeof a["startedByName"] !== "string" ||
      typeof a["startedByPlatform"] !== "string" ||
      !isSummary(a["summary"])
    ) {
      return null;
    }
  }
  return v as ActionView[];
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

/** What the action changes, in the desktop app's words ("remove device X", …). */
export function summaryText(a: Pick<ActionView, "kind" | "summary">): string {
  const s = (k: string): string | null => (typeof a.summary[k] === "string" ? (a.summary[k] as string) : null);
  const n = (k: string): number | null => (typeof a.summary[k] === "number" && (a.summary[k] as number) >= 0 ? Math.floor(a.summary[k] as number) : null);
  switch (a.kind) {
    case "revoke":
      return `remove device ${s("target_name") ?? "?"}`;
    case "key_add": {
      const fp = s("credential_fingerprint");
      return `add security key ${s("model") ?? "?"}${fp ? ` (${fp})` : ""}`;
    }
    case "device_key":
      return `change the device key of ${s("target_name") ?? "?"}`;
    case "approval_key":
      return `register an approval key for ${s("target_name") ?? "?"}`;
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
  switch (kind) {
    case "revoke":
      return "Account change: device removal.";
    case "mp_change":
      return "Account change: master password.";
    case "kit_regen":
      return "Account change: new recovery kit.";
    case "rotate_keys":
      return "Account change: key rotation.";
    case "key_add":
      return "Account change: security key.";
    case "device_key":
      return "Account change: device key.";
    case "approval_key":
      return "Account change: approval key.";
    case "delay_lower":
      return "Account change: shorter delay.";
    case "policy":
      return "Account change: account policy.";
    default:
      return "Account change.";
  }
}

/** Where an action can be stopped: never here (crypto §26.2). */
export const CANCEL_ELSEWHERE = "If you didn't start it, cancel it in Password Vault on one of your computers or phones.";

/**
 * The banner body: what, who, when; then where to cancel it. Both `pending` and `ready` actions can
 * still be cancelled (api.md §19.2, the cancel route takes `pending`/`ready`; IP-9 review L1).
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

/**
 * An ended action still worth a notice (D89; api.md §19.2 `end_reason`). Which ended actions qualify
 * is the core's rule (`pvault_core::client::ended_notices`, through the WASM's `actionNotices()`):
 * cancelled because a security key was added, or this device's own claim that expired while it was
 * frozen. Read-only, like the banners.
 */
export interface NoticeView {
  readonly actionId: string;
  readonly kind: string;
  readonly endReason: "key_added" | "frozen";
  readonly endedAt: number | null;
  readonly summary: Readonly<Record<string, string | number>>;
}

/** Parses the WASM's `actionNotices()` array; entries with another `end_reason` are dropped. Every
 *  string goes through `clean` (the WASM's `cleanDisplayText`). */
export function parseNotices(v: unknown, clean: CleanText): NoticeView[] | null {
  if (!Array.isArray(v)) return null;
  const out: NoticeView[] = [];
  for (const a of v.slice(0, MAX_ACTIONS)) {
    if (!isObj(a) || typeof a["action_id"] !== "string" || typeof a["kind"] !== "string") return null;
    const reason = a["end_reason"];
    if (reason !== "key_added" && reason !== "frozen") continue;
    const ended = a["ended_at"];
    out.push({
      actionId: display(clean, a["action_id"]),
      kind: display(clean, a["kind"]),
      endReason: reason,
      endedAt: Number.isSafeInteger(ended) ? (ended as number) : null,
      summary: cleanSummary(a["summary"], clean),
    });
  }
  return out;
}

/** The popup's check of the offscreen document's `notices` answer (`parseNotices` output, already
 *  cleaned there); shape only, null if anything is off. */
export function noticeViews(v: unknown): NoticeView[] | null {
  if (!Array.isArray(v) || v.length > MAX_ACTIONS) return null;
  for (const a of v) {
    if (
      !isObj(a) ||
      typeof a["actionId"] !== "string" ||
      typeof a["kind"] !== "string" ||
      (a["endReason"] !== "key_added" && a["endReason"] !== "frozen") ||
      (a["endedAt"] !== null && !Number.isSafeInteger(a["endedAt"])) ||
      !isSummary(a["summary"])
    ) {
      return null;
    }
  }
  return v as NoticeView[];
}

/** The notice's bold first words (the desktop app's). */
export function noticeLead(n: NoticeView): string {
  return n.endReason === "key_added" ? `Account change cancelled: ${summaryText(n)}.` : `Account change expired: ${summaryText(n)}.`;
}

/** The notice's sentence (the desktop app's `state_note`; frozen notices are only this device's own). */
export function noticeBody(n: NoticeView): string {
  return n.endReason === "key_added"
    ? "Cancelled because a security key was added to the account. Start it again if you still want it (it now needs the key)."
    : "Expired: an older device was removing this device, so it couldn't finish this change.";
}

/** What the popup draws: the open actions and the ended ones worth a notice. */
export interface ActionsBoard {
  readonly actions: ActionView[];
  readonly notices: NoticeView[];
}

/** At most one `account.actions` request per this many ms for the same state (IP-8 round 2). */
export const ACTIONS_REFRESH_MS = 30_000;

/**
 * The popup's open-actions list across re-renders: the home screen is drawn again on every keystroke
 * and state push, so a fresh request goes out only on the first draw, after a state change (`key`),
 * or once the last one is older than {@link ACTIONS_REFRESH_MS}; other draws reuse the last list.
 */
export class ActionsCache<T = ActionView[]> {
  private key: string | null = null;
  private at = Number.NEGATIVE_INFINITY;
  private list: T | null = null;
  private inflight: Promise<T | null> | null = null;

  constructor(
    private readonly fetch: () => Promise<T | null>,
    private readonly clock: () => number = Date.now,
  ) {}

  /** The last list for `key` (null before the first answer), and the request in flight, if one is due or running. */
  get(key: string): { list: T | null; fresh: Promise<T | null> | null } {
    if (key !== this.key) {
      this.key = key;
      this.list = null;
      this.at = Number.NEGATIVE_INFINITY;
      this.inflight = null;
    }
    if (this.inflight) return { list: this.list, fresh: this.inflight };
    if (this.clock() - this.at < ACTIONS_REFRESH_MS) return { list: this.list, fresh: null };
    this.at = this.clock();
    const p: Promise<T | null> = this.fetch()
      .catch(() => null)
      .then((l) => {
        if (this.inflight !== p) return null; // the state changed meanwhile: a stale answer
        this.inflight = null;
        if (l) this.list = l;
        return l;
      });
    this.inflight = p;
    return { list: this.list, fresh: p };
  }
}
