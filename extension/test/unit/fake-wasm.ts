// A fake of the WASM binding (src/offscreen/wasm-api.ts) for unit tests. Synthetic data only.
import { fakePasteSession } from "./paste-fakes.js";
import type { DeviceKey, Enrolment, GeneratedSecret, Send, VaultSession, WasmApi } from "../../src/offscreen/wasm-api.js";

export const VID = "dmF1bHQtMDAwMDAwMDAwMQ";
export const IID = "aXRlbS0wMDAwMDAwMDAwMQ";

export const FAKE_CURRENT = {
  vault_id: VID,
  item_id: IID,
  revision: 1,
  title: "Example",
  host: "login.example",
  username: "alice",
  state: "pending",
  sub_step: null,
  unconfirmed: false,
  has_candidate: false,
  plan: { steps: [{ kind: "well_known", host: "login.example", url: "https://login.example/.well-known/change-password", probe_url: "https://login.example/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200" }] },
  subtasks: null,
  category: "email",
};

export const FAKE_QUEUE = {
  vault_id: VID,
  ready: [
    {
      vault_id: VID, item_id: IID, revision: 1, title: "Example", host: "login.example", username: "alice", tier: 1, category: "email", category_source: "table",
      category_override_invalid: false, pinned: false, recovery_address: false, breached: false, reuse_group_size: 0, has_totp: true,
      why: [{ code: "imported", label: "imported from a plain file" }], state: "pending", sub_step: null, unconfirmed: false, has_candidate: false,
      attempt_count: 0, availability: { kind: "ready" }, subtasks: null,
    },
  ],
  waiting: [],
  needs_you: [],
  unconfirmed: [],
  progress: { rotated: 0, remaining: 1, snoozed: 0, broken: 0, closed: 0, total: 1, rotated_today: 0, daily_goal: 20, median_attempt_ms: null, estimated_days_left: null },
  discovery: { learned: 0, quirks: 0, well_known: 0, heuristics: 0, by_hand: 0, other: 0, not_recorded: 0, median_locating_ms: null },
  health_checked_at: null,
};

export interface FakeLog {
  calls: string[];
  /** The MP buffers the fake received, to check the caller handed them over as bytes. */
  mps: Uint8Array[];
  locked: number;
  freed: number;
  /** The device keys handed to begin/unlock. */
  keys: DeviceKey[];
  /** The texts handed to `cleanDisplayText` (the core's display-text cleaner), in order. */
  cleaned: string[];
}

/** A synthetic open delayed action (api.md §19.2), started on another device. */
export const FAKE_ACTION = {
  action_id: "YWN0aW9u",
  kind: "revoke",
  target: "ZGV2aWNl",
  state: "pending",
  started_at: 1_000,
  not_before: 86_401_000,
  claim_until: null,
  started_by: { device_id: "ZGV2MQ", name: "Laptop", platform: "linux" },
  summary: { target_name: "Old phone" },
  ended_at: null,
  ended_by_device: null,
  end_reason: null,
};

/** A fresh enrolment's first verified head; its writer is paste-fakes' other device ("Laptop"). */
export const FAKE_HEAD = { seq: 12345, created_at_ms: 1_795_000_000_000, writer_device_id: "b3RoZXJvdGhlcm90aGVyMQ", user_key_epoch: 3 };

export function fakeWasm(
  opts: {
    wrongMp?: string;
    theme?: string | null;
    themeOffline?: boolean;
    icon?: boolean | Uint8Array;
    iconGate?: Promise<void>;
    /** Keyless account: enrol/begin answers with an approval; its states in order (then the last). */
    approvalStates?: readonly string[];
    /** The build's `allow_keyless` (install-policy §1). */
    allowKeyless?: boolean;
    /** What `firstVerifiedHead()` answers after a fresh enrolment (default: `FAKE_HEAD`). */
    head?: string;
    /** `firstVerifiedHead()` throws `busy`. */
    headBusy?: boolean;
  } = {},
): { api: WasmApi; log: FakeLog } {
  const log: FakeLog = { calls: [], mps: [], locked: 0, freed: 0, keys: [], cleaned: [] };
  // `null`: the vault doesn't know its theme yet (before the first sync), so `theme()` is undefined.
  const never = new Set<string>();
    let theme: string | undefined = opts.theme === null ? undefined : (opts.theme ?? "graphite");
  /** The one item's decoded icon (data-model §17), or null. */
  let icon: Uint8Array | null = opts.icon instanceof Uint8Array ? opts.icon : opts.icon ? new Uint8Array(16384).fill(9) : null;
  const dec = new TextDecoder();

  function session(username: string, fresh = false): VaultSession {
    return {
      // Crypto §5.3: only a fresh enrolment's session has a first verified head.
      firstVerifiedHead: () => {
        if (opts.headBusy) throw new Error("busy");
        return fresh ? (opts.head ?? JSON.stringify(FAKE_HEAD)) : undefined;
      },
      // D72: the paste methods over an empty list (paste-host tests use paste-fakes.ts directly).
      ...fakePasteSession([]).session,
      openPaste: async () => {
        throw new Error("paste_unknown");
      },
      lastSyncFailure: () => undefined,
      matchesVaultSecret: (t: Uint8Array) => {
        t.fill(0);
        return false;
      },
      deviceState: () => new Uint8Array([1, 2, 3]),
      username: () => username,
      sync: async () => JSON.stringify({ items: 1 }),
      actions: async () => {
        log.calls.push("actions");
        if (!opts.allowKeyless) throw new Error("keyless_not_allowed");
        return JSON.stringify([FAKE_ACTION, { ...FAKE_ACTION, action_id: "ZG9uZQ", state: "cancelled" }]);
      },
      actionNotices: async () => {
        log.calls.push("actionNotices");
        if (!opts.allowKeyless) throw new Error("keyless_not_allowed");
        return JSON.stringify([
          { ...FAKE_ACTION, action_id: "a2V5", kind: "mp_change", state: "cancelled", end_reason: "key_added", ended_at: 5, summary: {} },
          { ...FAKE_ACTION, action_id: "b3RoZXI", state: "cancelled", end_reason: "cancelled", ended_at: 6 },
        ]);
      },
      ensureFresh: async () => undefined,
      matchWeb: (url) =>
        JSON.stringify({
          matches: url.startsWith("https://login.example")
            ? [{ vault_id: VID, item_id: IID, title: "Example", username: "alice", tier: "exact", flags: { copy_only: false }, has_totp: true }]
            : [],
          siblings: [],
          context_warning: null,
        }),
      theme: () => theme,
      setTheme: async (t) => {
        log.calls.push(`setTheme:${t}`);
        if (opts.themeOffline) throw new Error("transport");
        if (t !== "graphite" && t !== "signal" && t !== "kreatura") throw new Error("unknown_value");
        const changed = t !== theme;
        theme = t;
        return changed;
      },
      isNeverSave: (u) => never.has(new URL(u).hostname),
      setNeverSave: async (u, on) => {
        const h = new URL(u).hostname;
        const changed = never.has(h) !== on;
        if (on) never.add(h);
        else never.delete(h);
        return changed;
      },
      search: () => JSON.stringify([{ vault_id: VID, item_id: IID, title: "Example", username: "alice", hosts: ["login.example"], has_totp: false, icon: icon ? "ab".repeat(32) : null }]),
      iconWanted: (_v, _i, pageUrl) => {
        log.calls.push("iconWanted");
        return pageUrl.startsWith("https://login.example/") && icon === null;
      },
      setItemIcon: async (_v, i, _u, png) => {
        log.calls.push(`setItemIcon:${png.length}`);
        await opts.iconGate;
        if (i !== IID) throw new Error("unknown_item");
        icon = new Uint8Array(16384).fill(7);
        return true;
      },
      addFieldCorrection: async (_v, i) => {
        log.calls.push("addFieldCorrection");
        if (i !== IID) throw new Error("unknown_item");
      },
      removeFieldCorrection: async () => {
        log.calls.push("removeFieldCorrection");
        return true;
      },
      removeItemIcon: async () => {
        const had = icon !== null;
        icon = null;
        return had;
      },
      itemIcon: (_v, i) => {
        if (i !== IID) throw new Error("unknown_item");
        return icon ?? undefined;
      },
      fillValues: (_v, _i, _u, _t, _s, which) => {
        if (which !== undefined) log.calls.push(`fillValues:${which}`);
        return JSON.stringify({ username: "alice", password: which === "candidate" ? "synthetic-candidate" : "synthetic-pw" });
      },
      manualFillValues: () => JSON.stringify({ username: "alice", password: "synthetic-pw" }),
      writableVaults: () => JSON.stringify([{ vault_id: VID, name: "Personal" }]),
      reauthenticate: () => undefined,
      copyValue: (_v, _i, field) => (field === "password" ? "synthetic-pw" : field === "totp" ? "123456" : "alice"),
      totp: () => JSON.stringify({ code: "123456", period: 30, remaining_s: 12 }),
      findForSave: () => JSON.stringify({ action: "new" }),
      saveLogin: async () => JSON.stringify({ item_id: IID }),
      updatePassword: async () => undefined,
      allowFrameOrigin: async () => undefined,
      hibpCheckStep: async () => {
        log.calls.push("hibpCheckStep");
        return JSON.stringify({ done: 0, total: 0, next_after_ms: 86_400_000 });
      },
      lock: async () => {
        log.locked++;
      },
      signOut: async () => undefined,
      free: () => {
        log.freed++;
      },
      // Phase 6 rotation (a tiny fake: one item at login.example, synthetic values).
      rotationQueue: () => JSON.stringify(FAKE_QUEUE),
      rotationCurrent: (url) => (url.startsWith("https://login.example") ? JSON.stringify(FAKE_CURRENT) : "null"),
      rotationStart: async () => {
        log.calls.push("rotationStart");
        return JSON.stringify({ attempt_id: "YXR0ZW1wdA", revision: 2 });
      },
      rotationRecordDiscovery: async (_v, _i, foundBy, ms) => {
        log.calls.push(`rotationRecordDiscovery:${foundBy}:${ms ?? "null"}`);
      },
      rotationSetSubStep: async (_v, _i, sub) => {
        log.calls.push(`rotationSetSubStep:${sub}`);
      },
      rotationGenerate: async (_v, _i, _u, _t, hints) => {
        log.calls.push(`rotationGenerate:${JSON.stringify(hints)}`);
        return JSON.stringify({ revision: 3, length: 24, entropy_bits: 150.2, policy_source: "default", page_rules_ignored: false, quirks_host: null, override_status: "absent" });
      },
      rotationFillValues: () => JSON.stringify({ username: "alice", current: "synthetic-pw", candidate: "synthetic-candidate" }),
      rotationSubmitted: async () => {
        log.calls.push("rotationSubmitted");
      },
      rotationOutcome: async (_v, _i, outcome, snooze, reason, works) => {
        log.calls.push(`rotationOutcome:${outcome}:${snooze ?? ""}:${reason ?? ""}:${works ?? ""}`);
      },
      rotationLearnUrl: async (_v, _i, url) => JSON.stringify({ other_host: !url.startsWith("https://login.example") }),
      // F3 identities: one synthetic identity; the ID number needs nothing here (the core gates it).
      identities: () => JSON.stringify([{ vault_id: VID, item_id: IID, title: "Home", email: "jan@example.test", city: "Warszawa", sensitive: false, kinds: ["name", "street"] }]),
      identityValues: () => JSON.stringify({ given_name: "Jan", family_name: "Kowalski", emails: ["jan@example.test"], phones: [], line1: "Długa 3", city: "Warszawa", postal_code: "00-950", country: "PL" }),
      identityIdValue: () => "90010112345",
      identitySaveOffer: () => JSON.stringify({ kind: "new", new_title: "Jan Kowalski", needs_country: false }),
      saveIdentity: async () => JSON.stringify({ vault_id: VID, item_id: IID }),
      updateIdentity: async () => undefined,
      recipes: () => "[]",
      recipeValues: () => "[]",
      recipeLinks: () => "[]",
      saveRecipe: async () => JSON.stringify({ vault_id: VID, item_id: IID }),
      cards: () => "[]",
      cardValues: () => JSON.stringify({ number: "", exp_month: null, exp_year: null, cardholder: "", brand: "", cvv: "" }),
      cardSaveOffer: () => JSON.stringify({ kind: "new", new_title: "Visa •••• 4242", has_cvv: false, sensitive: false, changes: [] }),
      saveCard: async () => JSON.stringify({ vault_id: "dmF1bHQ", item_id: "aXRlbQ" }),
      updateCard: async () => undefined,
      rotationSaveTyped: async (_v, _i, _u, _t, pw) => {
        log.mps.push(pw);
        const weak = pw.length < 12;
        const out = JSON.stringify({ revision: 3, length: pw.length, entropy_bits: weak ? 30 : 80, policy_source: "typed", page_rules_ignored: false, quirks_host: null, override_status: "absent", weak });
        pw.fill(0);
        return out;
      },
    };
  }

  const api: WasmApi = {
    // F2: the anchor is the core's (tested there); the fake names the field by its indices.
    fieldAnchor: (_json: string, group: number, field: number) => JSON.stringify({ label: `g${group}f${field}`, ordinal: field, count: field + 1, input_type: "text", intent: "login" }),
    // The classifier's real logic is pvault-core's (tested there and in e2e); the fake answers "other".
    classifyForm: (json: string) => {
      const r = JSON.parse(json) as { groups: Array<{ fields: unknown[] }>; buttons?: unknown[] };
      return JSON.stringify({
        groups: r.groups.map((g) => ({ intent: "other", intent_score: 0, fields: g.fields.map(() => ({ type: "other", score: 1 })) })),
        submit: (r.buttons ?? []).map(() => false),
      });
    },
    identityPlan: () => "[]",
    identityCapture: () => "null",
    identityCoverage: () => 0,
    recipeDraft: () => "[]",
    recipePlan: () => "[]",
    cardPreview: () => JSON.stringify({ rows: [], expired: false, fillable: false }),
    cardFill: () => JSON.stringify({ error: "page_changed" }),
    cardCapture: () => "null",
    // The rule is the core's; no unit test reaches it through this module (paste-fakes.ts, fakeIsLive).
    pasteIsLive: () => false,
    parseWsMessage: (frame: string) => {
      try {
        const v = JSON.parse(frame) as { t?: unknown };
        return JSON.stringify(v.t === "ready" || v.t === "paste" || v.t === "vault" ? v : { t: "ignored" });
      } catch {
        return JSON.stringify({ t: "ignored" });
      }
    },
    Enrolment: {
      async begin(_send: Send, _h: string, username: string, mp: Uint8Array, _name: string, previous: Uint8Array | null, key: DeviceKey): Promise<Enrolment> {
        log.calls.push(previous === null ? "enrol.begin" : "enrol.begin+previous");
        log.mps.push(mp);
        log.keys.push(key);
        const states = opts.approvalStates;
        const fresh = previous === null;
        let polled = 0;
        // One approval per enrol/begin (synthetic ids: `AAAA…A1`, `AAAA…A2`, …).
        const approvalId = `${"A".repeat(21)}${log.calls.filter((c) => c.startsWith("enrol.begin")).length}`;
        return {
          fingerprint: () => "1a2b 3c4d 5e6f 7a8b",
          ceremonyJson: () => (states ? "" : JSON.stringify({ ceremony_id: "c1", kind: "enrol_device", options: { challenge: "AAEC" } })),
          finish: async () => {
            if (states) throw new Error("approval_required");
            return session(username, fresh);
          },
          approvalJson: () => (states ? JSON.stringify({ approval_id: approvalId, code: "ABCD-EFGH", expires_at: 4_000_000_000_000, fingerprint: "1a2b 3c4d 5e6f 7a8b" }) : undefined),
          approvalState: async () => {
            if (!states) throw new Error("no_approval");
            log.calls.push("approvalState");
            return states[Math.min(polled++, states.length - 1)]!;
          },
          finishApproved: async () => {
            if (!states) throw new Error("no_approval");
            log.calls.push("finishApproved");
            if (states[Math.min(polled - 1, states.length - 1)] !== "approved") throw new Error("approval_pending");
            return session(username, fresh);
          },
          free: () => {
            log.freed++;
          },
        };
      },
    },
    VaultSession: {
      async unlock(_send: Send, _h: string, _state: Uint8Array, mp: Uint8Array, key: DeviceKey): Promise<VaultSession> {
        log.calls.push("unlock");
        log.mps.push(mp);
        log.keys.push(key);
        if (opts.wrongMp !== undefined && dec.decode(mp) === opts.wrongMp) throw new Error("invalid_credentials");
        return session("owner");
      },
      // Old kind = a state whose first byte is 0xEE here; stripping drops its last byte (the "seed").
      stripLegacyDeviceKey(state: Uint8Array): Uint8Array | undefined {
        log.calls.push("stripLegacyDeviceKey");
        if (state[0] === 0xff) throw new Error("bad_device_state");
        return state[0] === 0xee ? state.slice(0, -1) : undefined;
      },
    },
    generate_password: (): GeneratedSecret => ({ value: () => "generated", entropyBits: 100, free: () => undefined }),
    generate_passphrase: (): GeneratedSecret => ({ value: () => "a b c", entropyBits: 77, free: () => undefined }),
    compiledPolicyJson: () => JSON.stringify({ allow_keyless: opts.allowKeyless === true, mp_min_bits: 60 }),
    // Records what it was asked to clean and marks the result, so a test sees the text went through
    // the core's cleaner (the real cleaning is tested in pvault-core and pvault-wasm).
    cleanDisplayText: (text: string) => {
      log.cleaned.push(text);
      return `${text}~`;
    },
    serverPinned: () => true,
    serverAddresses: () => ["100.64.0.10", "fd7a:115c:a1e0::a"],
    version: () => "0.0.0",
  };
  return { api, log };
}

/** A device key store with one fixed key (for tests that don't look at keys). */
export function fakeDeviceKeys() {
  const key: DeviceKey = { alg: 1, publicKey: new Uint8Array(32), sign: async () => new Uint8Array(64) };
  return {
    fresh: async () => key,
    commit: async () => undefined,
    discard: async () => undefined,
    active: async () => key,
  };
}
