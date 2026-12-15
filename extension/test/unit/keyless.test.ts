// IP-8: keyless mode in the extension. The approval at enrolment (crypto §26.4) and the read-only
// delayed-action banners (api.md §19.2): parsing and texts. Synthetic data only.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ACTIONS_REFRESH_MS,
  ActionsCache,
  actionViews,
  CANCEL_ELSEWHERE,
  bodyText,
  fmtDuration,
  fmtTime,
  leadText,
  noticeBody,
  noticeLead,
  noticeViews,
  parseActions,
  parseNotices,
  summaryText,
  type ActionView,
} from "../../src/shared/actions.js";
import { pinMatches, serverIdentityText } from "../../src/shared/server-identity.js";
import { CHECK_ADDRESS_THERE, approvalEndedText, parseApproval, reenrolLead } from "../../src/pages/approval.js";
import { FAKE_ACTION, fakeWasm } from "./fake-wasm.js";

/** Stands in for the WASM's `cleanDisplayText` where a test isn't about cleaning. */
const keep = (s: string): string => s;

const AID = "AAECAwQFBgcICQoLDA0ODw";

describe("approval (crypto §26.4)", () => {
  it("parses the binding's approval JSON", () => {
    assert.deepEqual(parseApproval(JSON.stringify({ approval_id: AID, code: "ABCD-EFGH", expires_at: 1_700_000_000_000, fingerprint: "1a2b 3c4d" })), {
      approvalId: AID,
      code: "ABCD-EFGH",
      expiresAt: 1_700_000_000_000,
      fingerprint: "1a2b 3c4d",
    });
  });

  it("refuses anything else (no or bad approval id, code outside Crockford, no hyphen, bad expiry, no fingerprint)", () => {
    for (const bad of [
      "",
      "null",
      "[]",
      JSON.stringify({ code: "ABCD-EFGH", expires_at: 1, fingerprint: "f" }),
      JSON.stringify({ approval_id: "A".repeat(21), code: "ABCD-EFGH", expires_at: 1, fingerprint: "f" }),
      JSON.stringify({ approval_id: `${"A".repeat(21)}=`, code: "ABCD-EFGH", expires_at: 1, fingerprint: "f" }),
      JSON.stringify({ approval_id: AID, code: "ABCDEFGH", expires_at: 1, fingerprint: "f" }),
      JSON.stringify({ approval_id: AID, code: "ABCD-EFGU", expires_at: 1, fingerprint: "f" }),
      JSON.stringify({ approval_id: AID, code: "abcd-efgh", expires_at: 1, fingerprint: "f" }),
      JSON.stringify({ approval_id: AID, code: "ABCD-EFGH", expires_at: "1", fingerprint: "f" }),
      JSON.stringify({ approval_id: AID, code: "ABCD-EFGH", expires_at: 1, fingerprint: "" }),
    ]) {
      assert.equal(parseApproval(bad), null, bad);
    }
  });

  it("says why an approval ended; waiting and approved go on", () => {
    assert.equal(approvalEndedText("waiting"), null);
    assert.equal(approvalEndedText("approved"), null);
    assert.match(approvalEndedText("denied")!, /denied on another device/);
    assert.match(approvalEndedText("expired")!, /expired/);
    assert.match(approvalEndedText("used")!, /already used/);
    assert.match(approvalEndedText("unknown")!, /Start again/);
  });
});

describe("delayed-action banners (api.md §19.2, read-only)", () => {
  const view = (o: Record<string, unknown> = {}): ActionView => parseActions([{ ...FAKE_ACTION, ...o }], keep)![0]!;

  it("keeps the open actions only and the fields a banner needs", () => {
    const list = parseActions([FAKE_ACTION, { ...FAKE_ACTION, state: "ready", claim_until: 99 }, { ...FAKE_ACTION, state: "applied" }], keep)!;
    assert.equal(list.length, 2);
    assert.deepEqual(list[0], {
      actionId: "YWN0aW9u",
      kind: "revoke",
      state: "pending",
      notBefore: 86_401_000,
      claimUntil: null,
      startedByName: "Laptop",
      startedByPlatform: "linux",
      summary: { target_name: "Old phone" },
    });
    assert.equal(list[1]!.claimUntil, 99);
  });

  it("refuses a malformed list", () => {
    assert.equal(parseActions({}, keep), null);
    assert.equal(parseActions([{ ...FAKE_ACTION, started_by: null }], keep), null);
    assert.equal(parseActions([{ ...FAKE_ACTION, not_before: "soon" }], keep), null);
  });

  it("every server string goes through the core's cleaner (WASM cleanDisplayText, D95), then the cap", () => {
    // No cleaning list of its own: the WASM's function decides (its cases are in pvault-core,
    // pvault-wasm, and e2e/display-text.test.ts with the real module).
    const { api, log } = fakeWasm();
    const clean = (t: string): string => api.cleanDisplayText(t);
    const a = { ...FAKE_ACTION, summary: { target_name: "Old phone", action_delay_s: 60 } };
    const [v] = parseActions([a], clean)!;
    assert.deepEqual(new Set(log.cleaned), new Set(["YWN0aW9u", "revoke", "Laptop", "linux", "Old phone"]));
    assert.equal(v!.startedByName, "Laptop~");
    assert.equal(v!.startedByPlatform, "linux~");
    assert.equal(v!.actionId, "YWN0aW9u~");
    assert.deepEqual(v!.summary, { target_name: "Old phone~", action_delay_s: 60 });
    // The length cap applies to the cleaned text.
    const long = parseActions([{ ...FAKE_ACTION, started_by: { device_id: "x", name: "n".repeat(300), platform: "linux" } }], clean)!;
    assert.equal(long[0]!.startedByName, "n".repeat(128));
    const [n] = parseNotices([{ ...FAKE_ACTION, state: "cancelled", end_reason: "key_added" }], clean)!;
    assert.equal(n!.kind, "revoke~");
    assert.equal(n!.summary["target_name"], "Old phone~");
  });

  it("the popup only checks the shape of the views the offscreen document cleaned", () => {
    const list = parseActions([FAKE_ACTION, { ...FAKE_ACTION, state: "ready", claim_until: 99 }], keep)!;
    const sent = JSON.parse(JSON.stringify(list)) as unknown;
    assert.deepEqual(actionViews(sent), list);
    assert.deepEqual(actionViews([]), []);
    // The server's own shape (never cleaned) is not a view.
    assert.equal(actionViews([FAKE_ACTION]), null);
    assert.equal(actionViews([{ ...list[0]!, state: "applied" }]), null);
    assert.equal(actionViews([{ ...list[0]!, summary: { x: {} } }]), null);
    assert.equal(actionViews([{ ...list[0]!, claimUntil: "soon" }]), null);
    assert.equal(actionViews({}), null);
    const notices = parseNotices([{ ...FAKE_ACTION, state: "cancelled", end_reason: "key_added", ended_at: 5 }], keep)!;
    assert.deepEqual(noticeViews(JSON.parse(JSON.stringify(notices)) as unknown), notices);
    assert.equal(noticeViews([{ ...FAKE_ACTION, end_reason: "key_added" }]), null);
    assert.equal(noticeViews([{ ...notices[0]!, endReason: "cancelled" }]), null);
    assert.equal(noticeViews(null), null);
  });

  it("summaries follow the desktop app's words", () => {
    assert.equal(summaryText(view()), "remove device Old phone");
    assert.equal(summaryText(view({ kind: "key_add", summary: { model: "YubiKey 5 NFC", credential_fingerprint: "ab12" } })), "add security key YubiKey 5 NFC (ab12)");
    assert.equal(summaryText(view({ kind: "delay_lower", summary: { action_delay_s: 7200 } })), "lower the delay to 2 h");
    assert.equal(summaryText(view({ kind: "policy", summary: { mp_max_age_s: 5400 } })), "master password every 90 min");
    assert.equal(summaryText(view({ kind: "policy", summary: {} })), "loosen the account policy");
    assert.equal(summaryText(view({ kind: "mp_change", summary: {} })), "change the master password");
    assert.equal(summaryText(view({ kind: "something_new", summary: {} })), "something_new");
    assert.equal(leadText("revoke"), "Account change: device removal.");
    assert.equal(leadText("something_new"), "Account change.");
  });

  it("body: who, when, and where to cancel (never here)", () => {
    const b = bodyText(view(), 1_000);
    assert.equal(b, `Remove device Old phone. Started by Laptop (Linux). Takes effect in 1 d 0 h (at ${fmtTime(86_401_000)}) unless cancelled. ${CANCEL_ELSEWHERE}`);
    assert.match(bodyText(view(), 90_000_000), /Takes effect any moment now\./);
    const ready = bodyText(view({ kind: "mp_change", state: "ready", claim_until: 172_800_000, summary: {} }), 100_000_000);
    // IP-9 L1: a ready action can still be cancelled (api.md §19.2), so it says where too.
    assert.equal(ready, `Change the master password. Started by Laptop (Linux). The device that started it can finish it until 1970-01-03 00:00 UTC. ${CANCEL_ELSEWHERE}`);
  });

  it("time formats", () => {
    assert.equal(fmtTime(0), "1970-01-01 00:00 UTC");
    assert.equal(fmtDuration(9), "9 s");
    assert.equal(fmtDuration(247), "4 min 07 s");
    assert.equal(fmtDuration(3 * 3600 + 300), "3 h 5 min");
    assert.equal(fmtDuration(86_400 + 7200), "1 d 2 h");
  });
});

describe("server identity line (api.md §21.3)", () => {
  const base = { name: "prod" as const, apiBase: "https://vault.example.com", version: "0", extensionId: "x" };
  it("pinned vs DNS + Web PKI only", () => {
    assert.match(serverIdentityText({ ...base, pinned: true }), /vault\.example\.com, checked against its pinned address/);
    assert.match(serverIdentityText({ ...base, pinned: false }), /HTTPS certificate only \(DNS \+ Web PKI\)/);
  });

  it("the bundle's pin must be the core's (same profile)", () => {
    const core = (pinned: boolean, ips: string[]) => ({ serverPinned: () => pinned, serverAddresses: () => ips });
    assert.ok(pinMatches({ pinned: true, expectedIps: ["100.64.0.10", "fd7a:115c:a1e0::a"] }, core(true, ["100.64.0.10", "fd7a:115c:a1e0:0:0:0:0:a"])));
    assert.ok(pinMatches({ pinned: false, expectedIps: [] }, core(false, [])));
    assert.ok(!pinMatches({ pinned: false, expectedIps: [] }, core(true, ["100.64.0.10"])));
    assert.ok(!pinMatches({ pinned: true, expectedIps: ["100.64.0.10"] }, core(true, ["100.64.0.11"])));
    assert.ok(!pinMatches({ pinned: true, expectedIps: ["100.64.0.10"] }, core(true, ["100.64.0.10", "fd7a:115c:a1e0::a"])));
  });
});

describe("ended-action notices (D89, IP-9 L7)", () => {
  const ended = (o: Record<string, unknown>): Record<string, unknown> => ({ ...FAKE_ACTION, state: "cancelled", ended_at: 5, ...o });

  it("keeps key_added and frozen, drops other reasons, refuses a malformed list", () => {
    const n = parseNotices([ended({ end_reason: "key_added" }), ended({ kind: "mp_change", state: "expired", end_reason: "frozen", summary: {} }), ended({ end_reason: "cancelled" })], keep)!;
    assert.equal(n.length, 2);
    assert.deepEqual(n[0], { actionId: "YWN0aW9u", kind: "revoke", endReason: "key_added", endedAt: 5, summary: { target_name: "Old phone" } });
    assert.equal(parseNotices({}, keep), null);
    assert.equal(parseNotices([{ kind: "revoke" }], keep), null);
  });

  it("the desktop app's texts", () => {
    const [k, f] = parseNotices([ended({ end_reason: "key_added" }), ended({ kind: "mp_change", state: "expired", end_reason: "frozen", summary: {} })], keep)!;
    assert.equal(noticeLead(k!), "Account change cancelled: remove device Old phone.");
    assert.match(noticeBody(k!), /^Cancelled because a security key was added to the account\./);
    assert.equal(noticeLead(f!), "Account change expired: change the master password.");
    assert.match(noticeBody(f!), /^Expired: an older device was removing this device/);
  });
});

describe("setup texts (IP-9 L7, D94)", () => {
  it("the re-enrol lead names YubiKeys only in a build without keyless mode", () => {
    assert.match(reenrolLead(false), /YubiKeys/);
    assert.doesNotMatch(reenrolLead(true), /YubiKey/);
    assert.doesNotMatch(reenrolLead(null), /YubiKey/);
  });

  it("the new side says to check the network address on the other device", () => {
    assert.match(CHECK_ADDRESS_THERE, /network address/);
    assert.match(CHECK_ADDRESS_THERE, /as this browser reported it/);
  });
});

describe("ActionsCache (popup: one request per open, per state change, or per 30 s)", () => {
  function setup() {
    let now = 1_000_000;
    let calls = 0;
    const one = [{ actionId: "a" } as ActionView];
    const pending: ((l: ActionView[] | null) => void)[] = [];
    const cache = new ActionsCache<ActionView[]>(
      () =>
        new Promise((res) => {
          calls += 1;
          pending.push(res);
        }),
      () => now,
    );
    return { cache, one, pending, calls: () => calls, tick: (ms: number) => (now += ms) };
  }

  it("re-renders reuse the answer; a request in flight is shared", async () => {
    const t = setup();
    const a = t.cache.get("unlocked|standalone|alice");
    assert.equal(a.list, null);
    const b = t.cache.get("unlocked|standalone|alice");
    assert.equal(b.fresh, a.fresh);
    assert.equal(t.calls(), 1);
    t.pending[0]!(t.one);
    assert.deepEqual(await a.fresh, t.one);
    t.tick(ACTIONS_REFRESH_MS - 1);
    const c = t.cache.get("unlocked|standalone|alice");
    assert.deepEqual(c.list, t.one);
    assert.equal(c.fresh, null);
    assert.equal(t.calls(), 1);
    t.tick(1);
    assert.notEqual(t.cache.get("unlocked|standalone|alice").fresh, null);
    assert.equal(t.calls(), 2);
  });

  it("a state change asks again at once and drops the old list and a stale answer", async () => {
    const t = setup();
    const a = t.cache.get("unlocked|standalone|alice");
    const b = t.cache.get("locked|standalone|alice");
    assert.equal(t.calls(), 2);
    t.pending[0]!(t.one);
    assert.equal(await a.fresh, null);
    assert.equal(t.cache.get("locked|standalone|alice").list, null);
    t.pending[1]!([]);
    assert.deepEqual(await b.fresh, []);
    assert.deepEqual(t.cache.get("locked|standalone|alice").list, []);
    assert.equal(t.calls(), 2);
  });

  it("a failed request keeps the last list", async () => {
    const t = setup();
    const first = t.cache.get("k");
    t.pending[0]!(t.one);
    await first.fresh;
    t.tick(ACTIONS_REFRESH_MS);
    const r = t.cache.get("k");
    t.pending[1]!(null);
    assert.equal(await r.fresh, null);
    assert.deepEqual(t.cache.get("k").list, t.one);
  });
});
