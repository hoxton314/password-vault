// The fake desktop daemon's rotation kinds (Phase 6, docs/PHASE6-IPC.md §3 and the lead's two additive
// kinds `rotation_pending_open` / `rotation_set_generator_policy`), installed as answers on a FakeDaemon
// (fake-daemon.ts). One login in rotation, on login.example.test, with a scriptable state; it answers
// like crates/pvault-daemon nm/rotation.rs: `rotation_current` only for a page the item fills (here:
// its host), values only from `rotation_fill_values` for that page, never a sibling, results without
// the password. Synthetic values only.

import type { Answer, FakeDaemon } from "./fake-daemon.js";

export const ROT_VID = "dmF1bHQtcm90";
export const ROT_IID = "aXRlbS1yb3Q";
export const ROT_CURRENT_PW = "synthetic-Old-pass-41";
/** The fake's "generated" candidate: only `rotation_fill_values` / `fill_values which:candidate` carry it. */
export const ROT_CANDIDATE = "synthetic-New-Rotated-9xQ!vT2m";

type Msg = Record<string, unknown>;

export interface FakeRotationState {
  host: string;
  base: string;
  state: string;
  sub_step: string | null;
  has_candidate: boolean;
  unconfirmed: boolean;
  steps: Msg[];
  /** Every rotation request the extension sent, in order (kind + fields). */
  log: Array<{ kind: string; fields: Msg }>;
  /** The next `rotation_generate` answers this error (once). */
  generateError: string | null;
  /** `rotation_submitted` fails this many times first (the extension retries until ok). */
  submittedFailures: number;
  /** D24: `rotation_outcome` rotated / resolve candidate waits for the "desktop prompt"; `refuse` = refused. */
  prompt: "none" | "accept" | "refuse";
  promptMs: number;
  pendingOpen: Msg | null;
  learnOtherHost: boolean;
}

export function installRotation(d: FakeDaemon, host: string, base: string): FakeRotationState {
  const s: FakeRotationState = {
    host,
    base,
    state: "in_progress",
    sub_step: "locating",
    has_candidate: false,
    unconfirmed: false,
    steps: [
      { kind: "learned", url: `${base}/change` },
      { kind: "well_known", host, url: `${base}/.well-known/change-password`, probe_url: `${base}/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200` },
      { kind: "by_hand", site_url: `${base}/` },
    ],
    log: [],
    generateError: null,
    submittedFailures: 0,
    prompt: "none",
    promptMs: 0,
    pendingOpen: null,
    learnOtherHost: false,
  };
  const onPage = (f: Msg): boolean => {
    try {
      return new URL(String(f["url"])).hostname === host;
    } catch {
      return false;
    }
  };
  const ours = (f: Msg): boolean => f["vault_id"] === ROT_VID && f["item_id"] === ROT_IID;
  const logged =
    (kind: string, a: Answer): Answer =>
    (f) => {
      s.log.push({ kind, fields: { ...f } });
      return a(f);
    };
  const current = (): Msg => ({
    vault_id: ROT_VID,
    item_id: ROT_IID,
    revision: 5,
    title: "Rotating Mail",
    host,
    username: "rot@example.test",
    state: s.state,
    sub_step: s.sub_step,
    unconfirmed: s.unconfirmed,
    has_candidate: s.has_candidate,
    plan: { steps: s.steps },
    subtasks: null,
    category: "email",
  });
  const view = (extra: Msg = {}): Msg => ({ revision: 6, length: 24, entropy_bits: 150.4, policy_source: "page", page_rules_ignored: false, quirks_host: null, override_status: "absent", ...extra });
  const prompt = async (): Promise<{ error: string } | null> => {
    if (s.prompt === "none") return null;
    await new Promise((r) => setTimeout(r, s.promptMs));
    // The extension renames a refused prompt's `reauth_required` to "Not confirmed in the desktop app".
    return s.prompt === "refuse" ? { error: "reauth_required" } : null;
  };

  d.answers["rotation_queue"] = logged("rotation_queue", () => ({
    result: {
      vault_id: ROT_VID,
      ready: [],
      waiting: [],
      needs_you: [],
      unconfirmed: [],
      progress: { rotated: 0, remaining: 1, snoozed: 0, broken: 0, closed: 0, total: 1, rotated_today: 0, daily_goal: 20, median_attempt_ms: null, estimated_days_left: null },
      discovery: { learned: 0, quirks: 0, well_known: 0, heuristics: 0, by_hand: 0, other: 0, not_recorded: 0, median_locating_ms: null },
      health_checked_at: null,
    },
  }));
  d.answers["rotation_current"] = logged("rotation_current", (f) => ({ result: onPage(f) && s.state !== "rotated" && s.state !== "skipped" ? current() : null }));
  d.answers["rotation_pending_open"] = logged("rotation_pending_open", () => {
    const p = s.pendingOpen;
    s.pendingOpen = null;
    return { result: p };
  });
  d.answers["rotation_start"] = logged("rotation_start", (f) => {
    if (!ours(f)) return { error: "unknown_item" };
    s.state = "in_progress";
    s.sub_step = "locating";
    return { result: { attempt_id: "YXR0LTE", revision: 6 } };
  });
  d.answers["rotation_record_discovery"] = logged("rotation_record_discovery", () => ({ result: null }));
  d.answers["rotation_set_sub_step"] = logged("rotation_set_sub_step", (f) => {
    s.sub_step = String(f["sub_step"]);
    return { result: null };
  });
  d.answers["rotation_set_generator_policy"] = logged("rotation_set_generator_policy", () => ({ result: null }));
  d.answers["rotation_generate"] = logged("rotation_generate", (f) => {
    if (!onPage(f)) return { error: "no_match" };
    if (s.generateError) {
      const e = s.generateError;
      s.generateError = null;
      return { error: e };
    }
    s.has_candidate = true;
    s.sub_step = "candidate_saved";
    return { result: view() };
  });
  d.answers["rotation_save_typed"] = logged("rotation_save_typed", (f) => {
    if (!onPage(f)) return { error: "no_match" };
    const pw = String(f["password"] ?? "");
    if (pw === "") return { error: "empty_password" };
    // A "breach list" hit: refused, no override.
    if (pw.startsWith("breached-")) return { error: "candidate_breached" };
    s.has_candidate = true;
    s.sub_step = "candidate_saved";
    const weak = pw.length < 12;
    return { result: view({ length: pw.length, entropy_bits: weak ? 33.1 : 70.2, policy_source: "typed", weak }) };
  });
  d.answers["rotation_fill_values"] = logged("rotation_fill_values", (f) => {
    if (!onPage(f)) return { error: "no_match" };
    if (!s.has_candidate) return { error: "no_candidate" };
    return { result: { username: "rot@example.test", current: ROT_CURRENT_PW, candidate: ROT_CANDIDATE } };
  });
  d.answers["rotation_submitted"] = logged("rotation_submitted", () => {
    if (s.submittedFailures > 0) {
      s.submittedFailures--;
      return { error: "internal" };
    }
    s.sub_step = "submitted";
    return { result: null };
  });
  d.answers["rotation_outcome"] = logged("rotation_outcome", async (f) => {
    const o = String(f["outcome"]);
    if (o === "rotated" || (o === "resolve" && f["works"] === "candidate")) {
      const refused = await prompt();
      if (refused) return refused;
    }
    if (o === "rotated" || o === "resolve") {
      s.state = "rotated";
      s.has_candidate = false;
      s.sub_step = null;
      s.unconfirmed = false;
    } else if (o === "rejected") {
      s.has_candidate = false;
      s.sub_step = "signing_in";
    } else if (o === "abandon") {
      // §2.3: back to pending; a saved candidate goes to history as unused.
      s.state = "pending";
      s.has_candidate = false;
      s.sub_step = null;
      s.unconfirmed = false;
    } else if (o === "skip") {
      s.state = "skipped";
      s.has_candidate = false;
      s.unconfirmed = false;
    }
    return { result: null };
  });
  d.answers["rotation_learn_url"] = logged("rotation_learn_url", () => ({ result: { other_host: s.learnOtherHost } }));
  // Ordinary autofill with `which: "candidate"` (verify, §2.6 step 5).
  d.answers["fill_values"] = logged("fill_values", (f) => {
    if (!onPage(f)) return { error: "no_match" };
    return { result: { username: "rot@example.test", password: f["which"] === "candidate" ? ROT_CANDIDATE : ROT_CURRENT_PW } };
  });
  d.answers["match"] = () => ({ result: { matches: [], siblings: [], context_warning: null } });
  return s;
}
