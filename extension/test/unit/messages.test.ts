import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  err,
  parseContentRequest,
  parseFillApply,
  parseInlineMessage,
  parsePageRequest,
  parseReply,
  parseStateView,
} from "../../src/shared/messages.js";

const ID = "AAECAwQFBgcICQoLDA0ODw";

describe("parsePageRequest", () => {
  it("accepts every well-formed request", () => {
    const good: unknown[] = [
      { type: "state.get" },
      { type: "unlock", mp: [99, 111, 114, 114, 101, 99, 116] },
      { type: "lock" },
      { type: "enrol.begin", username: "owner", deviceName: "Edge on Linux", mp: [120] },
      { type: "enrol.finish", credentialJson: "{}" },
      { type: "enrol.cancel" },
      { type: "enrol.cancel", approvalId: "AAECAwQFBgcICQoLDA0ODw" },
      { type: "enrol.approvalState", approvalId: "AAECAwQFBgcICQoLDA0ODw" },
      { type: "enrol.finishApproved", approvalId: "AAECAwQFBgcICQoLDA0ODw" },
      { type: "account.actions" },
      { type: "build.keyless" },
      { type: "tab.matches" },
      { type: "tab.fill", vaultId: ID, itemId: ID },
      { type: "vault.search", query: "" },
      { type: "vault.copy", vaultId: ID, itemId: ID, field: "password" },
      { type: "vault.totp", vaultId: ID, itemId: ID },
      { type: "generate.password", minLength: null, maxLength: 32 },
      { type: "generate.passphrase", words: 7 },
      { type: "clipboard.clear" },
      { type: "desktop.open" },
      { type: "alert.dismiss" },
    ];
    for (const m of good) assert.deepEqual(parsePageRequest(m), m, JSON.stringify(m));
  });

  it("refuses extra keys, wrong types, unknown types and oversize strings", () => {
    const bad: unknown[] = [
      null,
      "state.get",
      [],
      { type: "state.get", extra: 1 },
      { type: "desktop.open", id: 1 },
      { type: "enrol.approvalState" },
      { type: "enrol.finishApproved" },
      { type: "enrol.finishApproved", approvalId: "AAECAwQFBgcICQoLDA0OD" },
      { type: "enrol.approvalState", approvalId: "AAECAwQFBgcICQoLDA0OD=" },
      { type: "enrol.cancel", approvalId: null },
      { type: "clipboard.clear", value: "x" },
      { type: "nope" },
      { type: "unlock" },
      { type: "unlock", mp: "" },
      { type: "unlock", mp: [] },
      { type: "unlock", mp: 5 },
      // P4A-6: the MP travels as bytes, never as a string.
      { type: "unlock", mp: "correct horse" },
      { type: "unlock", mp: [256] },
      { type: "unlock", mp: [1.5] },
      { type: "unlock", mp: { 0: 1 } },
      { type: "unlock", mp: new Array(4097).fill(120) },
      { type: "vault.copy", vaultId: ID, itemId: ID, field: "notes" },
      { type: "vault.copy", vaultId: "not base64url!", itemId: ID, field: "password" },
      { type: "tab.fill", vaultId: ID },
      { type: "generate.password", minLength: 0, maxLength: null },
      { type: "generate.password", minLength: 1.5, maxLength: null },
      { type: "generate.passphrase", words: 65 },
      { type: "enrol.begin", username: "", deviceName: "d", mp: [120] },
      { type: "enrol.begin", username: "u", deviceName: "d".repeat(65), mp: [120] },
      { type: "enrol.begin", username: "u", deviceName: "d", mp: "x" },
      { type: "__proto__" },
    ];
    for (const m of bad) assert.equal(parsePageRequest(m), null, JSON.stringify(m));
  });
});

describe("parseContentRequest", () => {
  it("accepts only frame-scoped requests, with no URL or tab in the payload", () => {
    // P4A-9: the unused `content.suggest` is gone.
    assert.equal(parseContentRequest({ type: "content.suggest" }), null);
    assert.deepEqual(parseContentRequest({ type: "content.inlineOpen" }), { type: "content.inlineOpen" });
    assert.ok(parseContentRequest({ type: "content.saveCapture", username: "u", password: "p" }));
    // A content script can't name another frame, tab or URL.
    assert.equal(parseContentRequest({ type: "content.fillState", login: true, otp: false, url: "https://bank.example/" }), null);
    assert.equal(parseContentRequest({ type: "content.inlineOpen", tabId: 3 }), null);
    // F1: the classifier's record: an object, at most 256 KiB as JSON, nothing else in the message.
    assert.ok(parseContentRequest({ type: "content.classify", record: { groups: [], buttons: [] } }));
    assert.equal(parseContentRequest({ type: "content.classify", record: "x" }), null);
    assert.equal(parseContentRequest({ type: "content.classify", record: {}, url: "https://x.test/" }), null);
    assert.equal(parseContentRequest({ type: "content.classify", record: { big: "a".repeat(300 * 1024) } }), null);
    assert.equal(parseContentRequest({ type: "content.saveCapture", username: "u", password: "" }), null);
    // Page requests aren't content requests.
    assert.equal(parseContentRequest({ type: "unlock", mp: [120] }), null);
    assert.equal(parseContentRequest({ type: "vault.copy", vaultId: ID, itemId: ID, field: "password" }), null);
  });
});

describe("parseInlineMessage", () => {
  it("checks the token shape", () => {
    const token = "0123456789abcdef0123456789abcdef";
    const origin = "https://a.example";
    assert.ok(parseInlineMessage({ type: "inline.hello", token, origin }));
    assert.equal(parseInlineMessage({ type: "inline.hello", token }), null, "P4A-9: the poster's origin is required");
    assert.equal(parseInlineMessage({ type: "inline.hello", token: "short", origin }), null);
    assert.equal(parseInlineMessage({ type: "inline.hello", token: token.toUpperCase(), origin }), null);
    assert.ok(parseInlineMessage({ type: "inline.fill", vaultId: ID, itemId: ID }));
    assert.equal(parseInlineMessage({ type: "inline.fill", vaultId: ID, itemId: ID, url: "x" }), null);
  });
});

describe("parseFillApply", () => {
  it("requires the origin and nullable values", () => {
    const F = "0123456789abcdef0123456789abcdef";
    assert.ok(parseFillApply({ type: "fill.apply", fillId: F, origin: "https://a.example", username: "u", password: null, totp: null }));
    assert.equal(parseFillApply({ type: "fill.apply", fillId: F, username: "u", password: "p", totp: null }), null);
    assert.equal(parseFillApply({ type: "fill.apply", fillId: F, origin: "", username: "u", password: "p", totp: null }), null);
  });
});

describe("parseReply / parseStateView", () => {
  it("parses replies", () => {
    assert.deepEqual(parseReply({ ok: true, result: 1 }), { ok: true, result: 1 });
    assert.deepEqual(parseReply({ ok: false, error: "locked" }), { ok: false, error: "locked" });
    assert.equal(parseReply({ ok: false, error: "Not A Code" }), null);
    // The pairing cool-down's seconds left travel next to the code.
    assert.deepEqual(parseReply({ ok: false, error: "pair_refused_cooldown", retry_after_s: 300 }), { ok: false, error: "pair_refused_cooldown", retry_after_s: 300 });
    assert.equal(parseReply({ ok: false, error: "pair_refused_cooldown", retry_after_s: "300" }), null);
    assert.equal(parseReply({ ok: false, error: "pair_refused_cooldown", retry_after_s: -1 }), null);
    assert.deepEqual(err("pair_refused_cooldown", 42), { ok: false, error: "pair_refused_cooldown", retry_after_s: 42 });
    assert.deepEqual(err("pair_refused_cooldown", null), { ok: false, error: "pair_refused_cooldown" });
    assert.equal(parseReply({ ok: true }), null);
    assert.equal(parseReply(undefined), null);
  });

  it("parses state views", () => {
    const v = { state: "locked", username: null, lockReason: "idle", alert: null, enrolling: false, nativeLock: "not_connected", reenrol: false, mode: "standalone", pairedLabel: null, desktopLink: null };
    assert.deepEqual(parseStateView(v), v);
    assert.equal(parseStateView({ ...v, state: "open" }), null);
    assert.equal(parseStateView({ ...v, extra: 1 }), null);
    assert.equal(parseStateView({ ...v, nativeLock: "yes" }), null);
    assert.equal(parseStateView({ ...v, reenrol: 1 }), null);
  });
});
