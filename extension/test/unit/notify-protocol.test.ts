import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseGeneratedApply, parseNotifyMessage, parsePendingSave, parseSaveBarClose } from "../../src/notify/protocol.js";
import { parseContentRequest, parsePageRequest } from "../../src/shared/messages.js";

const TOKEN = "0123456789abcdef0123456789abcdef";

describe("save/notify messages", () => {
  it("notify port messages", () => {
    const origin = "https://a.test";
    assert.deepEqual(parseNotifyMessage({ type: "notify.hello", token: TOKEN, origin }), { type: "notify.hello", token: TOKEN, origin });
    assert.equal(parseNotifyMessage({ type: "notify.hello", token: TOKEN }), null);
    assert.equal(parseNotifyMessage({ type: "notify.hello", token: "short", origin }), null);
    assert.equal(parseNotifyMessage({ type: "notify.hello", token: TOKEN.toUpperCase(), origin }), null);
    assert.deepEqual(parseNotifyMessage({ type: "notify.save" }), { type: "notify.save" });
    assert.equal(parseNotifyMessage({ type: "notify.save", vaultId: "x" }), null);
    assert.equal(parseNotifyMessage({ type: "notify.delete" }), null);
  });

  it("pending save view", () => {
    const v = { host: "a.test", username: "", action: "update", generated: false, sensitive: true };
    assert.deepEqual(parsePendingSave(v), v);
    assert.equal(parsePendingSave({ ...v, action: "locked" }), null, "C3: no locked pending saves");
    assert.equal(parsePendingSave({ ...v, sensitive: undefined }), null);
    assert.equal(parsePendingSave({ ...v, password: "x" }), null);
    assert.equal(parsePendingSave({ ...v, action: "same" }), null);
  });

  it("service worker → content messages", () => {
    assert.ok(parseSaveBarClose({ type: "save.barClose" }));
    assert.equal(parseSaveBarClose({ type: "save.barClose", x: 1 }), null);
    assert.ok(parseGeneratedApply({ type: "generated.apply", origin: "https://a.test", password: "p" }));
    assert.equal(parseGeneratedApply({ type: "generated.apply", origin: "https://a.test", password: "" }), null);
  });

  it("page and content requests", () => {
    assert.ok(parsePageRequest({ type: "save.commit", action: "update", mp: null, vaultId: null }));
    assert.ok(parsePageRequest({ type: "save.commit", action: "update", mp: [1, 2], vaultId: null }));
    assert.ok(parsePageRequest({ type: "save.commit", action: "new", mp: null, vaultId: "AAECAwQFBgcICQoLDA0ODw" }));
    assert.equal(parsePageRequest({ type: "save.commit", action: "update" }), null);
    assert.equal(parsePageRequest({ type: "save.commit", action: "update", mp: "pw", vaultId: null }), null);
    assert.equal(parsePageRequest({ type: "save.commit", action: "same", mp: null, vaultId: null }), null);
    assert.ok(parsePageRequest({ type: "save.vaults" }));
    assert.ok(parsePageRequest({ type: "generated.fill", value: "x" }));
    assert.equal(parsePageRequest({ type: "generated.fill", value: "" }), null);
    assert.equal(parsePageRequest({ type: "generated.copy", value: "x".repeat(5000) }), null);
    assert.ok(parsePageRequest({ type: "save.pending" }));
    assert.ok(parseContentRequest({ type: "content.savePending" }));
    assert.ok(parseContentRequest({ type: "content.saveBarOpen" }));
    assert.equal(parseContentRequest({ type: "content.saveBarOpen", url: "https://x/" }), null);
    assert.equal(parseContentRequest({ type: "content.saveCapture", username: "a", password: "" }), null);
  });
});
