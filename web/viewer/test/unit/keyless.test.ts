// IP-8: keyless mode in the web viewer. The approval at every sign-in (crypto §26.4) and the
// read-only delayed-action banners (api.md §19.2). Synthetic data only.
import assert from "node:assert/strict";
import { test } from "node:test";
import { errorText } from "../../src/logic.js";
import {
  allowsKeyless,
  approvalStep,
  bodyText,
  CANCEL_ELSEWHERE,
  CHECK_ADDRESS_THERE,
  fmtDuration,
  fmtTime,
  leadText,
  mmss,
  noticeBody,
  noticeLead,
  parseActions,
  parseApproval,
  parseNotices,
  summaryText,
  TYPE_CODE_HERE,
} from "../../src/keyless.js";

/** Stands in for the WASM's `cleanDisplayText` where a test isn't about cleaning. */
const keep = (s: string): string => s;

const ACTION = {
  action_id: "YWN0aW9u",
  kind: "revoke",
  target: "ZGV2aWNl",
  state: "pending",
  started_at: 1_000,
  not_before: 86_401_000,
  claim_until: null,
  started_by: { device_id: "ZGV2MQ", name: "Laptop", platform: "linux" },
  summary: { device_name: "Old phone" },
  ended_at: null,
  ended_by_device: null,
  end_reason: null,
};

test("the build's keyless switch (install-policy §1)", () => {
  assert.equal(allowsKeyless(JSON.stringify({ allow_keyless: true })), true);
  assert.equal(allowsKeyless(JSON.stringify({ allow_keyless: false })), false);
  assert.equal(allowsKeyless(JSON.stringify({ allow_keyless: "true" })), false);
  assert.equal(allowsKeyless("not json"), false);
});

test("approval JSON: the display code, expiry and fingerprint; anything else refused", () => {
  assert.deepEqual(parseApproval(JSON.stringify({ code: "7K3M-QX9P", expires_at: 1_700_000_000_000, fingerprint: "1a2b 3c4d" })), {
    code: "7K3M-QX9P",
    expiresAt: 1_700_000_000_000,
    fingerprint: "1a2b 3c4d",
  });
  for (const bad of [
    "",
    "[]",
    JSON.stringify({ code: "7K3MQX9P", expires_at: 1, fingerprint: "f" }),
    JSON.stringify({ code: "7K3M-QX9U", expires_at: 1, fingerprint: "f" }),
    JSON.stringify({ code: "7K3M-QX9P", expires_at: -1, fingerprint: "f" }),
    JSON.stringify({ code: "7K3M-QX9P", expires_at: 1, fingerprint: 7 }),
  ]) {
    assert.equal(parseApproval(bad), null, bad);
  }
  assert.equal(TYPE_CODE_HERE, "Type this code on a device that is already signed in");
});

test("polled states: wait, finish, or end with a reason the page can say", () => {
  assert.deepEqual(approvalStep("waiting", 1, 10), { next: "wait" });
  assert.deepEqual(approvalStep("waiting", 10, 10), { next: "end", code: "approval_expired" });
  assert.deepEqual(approvalStep("approved", 1, 10), { next: "finish" });
  for (const [st, code] of [
    ["denied", "approval_denied"],
    ["expired", "approval_expired"],
    ["used", "approval_used"],
    ["unknown", "approval_ended"],
  ] as const) {
    const s = approvalStep(st, 1, 10);
    assert.deepEqual(s, { next: "end", code });
    assert.equal(errorText(code).action, "mp", code);
  }
  assert.match(errorText("approval_denied").text, /denied on another device/);
  assert.match(errorText("source_not_allowed").text, /network/);
  assert.equal(mmss(61), "1:01");
  assert.equal(mmss(-3), "0:00");
});

test("banners: open actions only, in the desktop app's words, never a Cancel here", () => {
  const list = parseActions(JSON.stringify([ACTION, { ...ACTION, action_id: "ZG9uZQ", state: "applied" }]), keep)!;
  assert.equal(list.length, 1);
  const a = list[0]!;
  assert.equal(leadText(a.kind), "Account change: device removal.");
  assert.equal(summaryText(a), "remove device Old phone");
  assert.equal(bodyText(a, 1_000), `Remove device Old phone. Started by Laptop (Linux). Takes effect in 1 d 0 h (at ${fmtTime(86_401_000)}) unless cancelled. ${CANCEL_ELSEWHERE}`);
  const ready = parseActions(JSON.stringify([{ ...ACTION, kind: "kit_regen", state: "ready", claim_until: 172_800_000, summary: {} }]), keep)![0]!;
  // IP-9 L1: a ready action can still be cancelled (api.md §19.2), so it says where too.
  assert.equal(
    bodyText(ready, 100_000_000),
    `Make a new recovery kit. Started by Laptop (Linux). The device that started it can finish it until 1970-01-03 00:00 UTC. ${CANCEL_ELSEWHERE}`,
  );
  assert.equal(parseActions("{}", keep), null);
  assert.equal(parseActions(JSON.stringify([{ ...ACTION, started_by: "x" }]), keep), null);
  assert.equal(fmtDuration(3 * 3600 + 300), "3 h 5 min");
});

test("D95: every server string goes through the core's cleaner (WASM cleanDisplayText), then the cap", () => {
  // No cleaning list of its own: the WASM's function decides (its cases are in pvault-core,
  // pvault-wasm, and e2e/display-text.test.ts with the real module). This one records and marks.
  const seen: string[] = [];
  const clean = (t: string): string => {
    seen.push(t);
    return `${t}~`;
  };
  const [a] = parseActions(JSON.stringify([{ ...ACTION, summary: { device_name: "Old phone", action_delay_s: 60 } }]), clean)!;
  assert.deepEqual(new Set(seen), new Set(["YWN0aW9u", "revoke", "Laptop", "linux", "Old phone"]));
  assert.equal(a!.startedByName, "Laptop~");
  assert.equal(a!.startedByPlatform, "linux~");
  assert.equal(a!.kind, "revoke~");
  assert.deepEqual(a!.summary, { device_name: "Old phone~", action_delay_s: 60 });
  const long = parseActions(JSON.stringify([{ ...ACTION, started_by: { device_id: "x", name: "n".repeat(300), platform: "linux" } }]), clean)!;
  assert.equal(long[0]!.startedByName, "n".repeat(128));
  const [n] = parseNotices(JSON.stringify([{ ...ACTION, state: "cancelled", end_reason: "key_added" }]), clean)!;
  assert.equal(n!.actionId, "YWN0aW9u~");
  assert.equal(n!.summary["device_name"], "Old phone~");
});

test("ended-action notices (D89, IP-9 L7): key_added and frozen only, the desktop app's texts", () => {
  const ended = (o: Record<string, unknown>): Record<string, unknown> => ({ ...ACTION, state: "cancelled", ended_at: 5, ...o });
  const n = parseNotices(
    JSON.stringify([ended({ end_reason: "key_added" }), ended({ kind: "mp_change", state: "expired", end_reason: "frozen", summary: {} }), ended({ end_reason: "cancelled" })]),
    keep,
  )!;
  assert.equal(n.length, 2);
  assert.equal(noticeLead(n[0]!), "Account change cancelled: remove device Old phone.");
  assert.match(noticeBody(n[0]!), /^Cancelled because a security key was added/);
  assert.equal(noticeLead(n[1]!), "Account change expired: change the master password.");
  assert.match(noticeBody(n[1]!), /^Expired: an older device was removing this device/);
  assert.equal(parseNotices("{}", keep), null);
  assert.equal(parseNotices("not json", keep), null);
  assert.equal(parseNotices(JSON.stringify([{ kind: "revoke" }]), keep), null);
});

test("D94: the new side says to check the network address on the other device", () => {
  assert.match(CHECK_ADDRESS_THERE, /network address/);
  assert.match(CHECK_ADDRESS_THERE, /as this browser reported it/);
});
