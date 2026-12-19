// The codes list and the passkey list (D111, AP-D4; TM-R61, TM-R62): src/codes.ts.

import assert from "node:assert/strict";
import { test } from "node:test";
import { codeClearMs, codesHead, copiedNote, filterOtp, listStale, otpSubline, parseOtpList, parsePasskeys, passkeyDates, passkeyName, passkeySubline, secondsLeft, utcDay } from "../../src/codes.js";
import { CLIPBOARD_CLEAR_MS, clipboardStep } from "../../src/logic.js";

const LIST = JSON.stringify([
  { vault_id: "V", item_id: "a", title: "Example", issuer: "Example Inc", label: "alice@example.com", digits: 6, period: 30, sensitive: false, code: "123456", remaining_s: 12 },
  { vault_id: "V", item_id: "b", title: "Bank", issuer: null, label: null, digits: null, period: null, sensitive: true, code: "999999", remaining_s: 5 },
  { vault_id: "V", item_id: "c", title: "Newer", issuer: "N", label: null, digits: 6, period: 30, sensitive: false, code: null, remaining_s: null },
  { vault_id: "V", title: "broken" },
  "junk",
]);

test("otpList: rows parsed; a sensitive row never carries a code", () => {
  const rows = parseOtpList(LIST);
  assert.ok(rows);
  assert.deepEqual(
    rows.map((r) => [r.itemId, r.code, r.remainingS, r.sensitive]),
    [
      ["a", "123456", 12, false],
      ["b", null, null, true],
      ["c", null, null, false],
    ],
  );
  assert.equal(parseOtpList("{}"), null);
  assert.equal(parseOtpList("not json"), null);
  assert.deepEqual(parseOtpList("[]"), []);
  // A code without its countdown isn't shown.
  assert.equal(parseOtpList('[{"vault_id":"V","item_id":"x","title":"t","code":"1"}]')?.[0]?.code, null);
});

test("otpList: subline, search, head", () => {
  const rows = parseOtpList(LIST) ?? [];
  assert.equal(otpSubline(rows[0]!), "Example Inc · alice@example.com");
  assert.equal(otpSubline(rows[1]!), "");
  assert.deepEqual(filterOtp(rows, "").map((r) => r.itemId), ["a", "b", "c"]);
  assert.deepEqual(filterOtp(rows, "BANK").map((r) => r.itemId), ["b"]);
  assert.deepEqual(filterOtp(rows, "alice").map((r) => r.itemId), ["a"], "the label");
  assert.deepEqual(filterOtp(rows, " inc ").map((r) => r.itemId), ["a"], "the issuer");
  assert.deepEqual(filterOtp(rows, "zzz"), []);
  assert.equal(codesHead("", 3), "3 codes");
  assert.equal(codesHead("", 1), "1 code");
  assert.equal(codesHead("ba", 1), "1 result for “ba”");
  assert.equal(codesHead("z", 0), "0 results for “z”");
});

test("countdown and when the list is read again", () => {
  const rows = parseOtpList(LIST) ?? [];
  const t0 = 1_000_000;
  assert.equal(secondsLeft(rows[0]!, t0, t0), 12);
  assert.equal(secondsLeft(rows[0]!, t0, t0 + 3_400), 9);
  assert.equal(secondsLeft(rows[1]!, t0, t0 + 3_400), null);
  assert.equal(listStale(rows, t0, t0 + 11_999), false);
  assert.equal(listStale(rows, t0, t0 + 12_000), true);
  assert.equal(listStale([rows[1]!, rows[2]!], t0, t0 + 999_000), false, "rows without a code never go stale");
});

test("TM-R62: a copied code is cleared at its period end when sooner than 30 s", () => {
  assert.equal(codeClearMs(7), 7_000);
  assert.equal(codeClearMs(30), CLIPBOARD_CLEAR_MS);
  assert.equal(codeClearMs(60), CLIPBOARD_CLEAR_MS);
  assert.equal(codeClearMs(0), 1_000);
  const record = { digest: "d", at: 0, ttl: 7_000 };
  assert.equal(clipboardStep({ record, now: 6_999, ending: false, hasFocus: true, current: undefined }), "wait");
  assert.equal(clipboardStep({ record, now: 7_000, ending: false, hasFocus: true, current: undefined }), "clear");
  assert.equal(clipboardStep({ record: { digest: "d", at: 0 }, now: 7_000, ending: false, hasFocus: true, current: undefined }), "wait", "no ttl: 30 s");
  assert.equal(copiedNote(), "Copied. The clipboard is cleared after 30 seconds, when this page has focus.");
  assert.equal(copiedNote(7_000), "Copied. The clipboard is cleared after 7 seconds, when this page has focus.");
  assert.equal(copiedNote(1_000), "Copied. The clipboard is cleared after 1 second, when this page has focus.");
});

test("passkeys: metadata only, names and dates", () => {
  const day = Date.UTC(2026, 11, 18);
  const list = parsePasskeys(
    JSON.stringify([
      { credential_id_b64: "AQ", rp_id: "example.com", user_name: "alice@example.com", user_display_name: "Alice", label: null, created_at: Date.UTC(2026, 11, 1, 23, 30), last_used_at: day },
      { credential_id_b64: "Ag", rp_id: "example.org", user_name: "alice", user_display_name: null, label: "Work key", created_at: day, last_used_at: null },
      { credential_id_b64: "Aw", rp_id: "example.net", user_name: "bob", user_display_name: " ", label: "", created_at: day, last_used_at: null },
      { rp_id: "missing.example" },
    ]),
  );
  assert.ok(list);
  assert.equal(list.length, 3);
  const [a, b, c] = list as [NonNullable<typeof list>[0], NonNullable<typeof list>[0], NonNullable<typeof list>[0]];
  assert.equal(passkeyName(a), "Alice");
  assert.equal(passkeySubline(a), "example.com · alice@example.com");
  assert.equal(passkeyDates(a), "Created 2026-12-01 · Last used 2026-12-18");
  assert.equal(passkeyName(b), "Work key");
  assert.equal(passkeyDates(b), "Created 2026-12-18 · No sign-in recorded");
  assert.equal(passkeyName(c), "bob");
  assert.equal(passkeySubline(c), "example.net");
  assert.equal(parsePasskeys("{}"), null);
  assert.deepEqual(parsePasskeys("[]"), []);
  assert.equal(utcDay(Number.MAX_VALUE), "");
});
