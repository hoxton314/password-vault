// F4 cards (docs/spec/form-fill.md §12): the shared parsers, the worker's card service (preview from the
// overview, the PIN / MP every fill, only the previewed kinds, lock), the offscreen card stash (save /
// update offers, the CVC only when ticked, never silent) and the paired mapping. Synthetic data only.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { CardService } from "../../src/background/card.js";
import { pairedVault } from "../../src/background/paired-vault.js";
import { CardStash } from "../../src/offscreen/card-stash.js";
import type { Port } from "../../src/platform/index.js";
import {
  CVC_TICKED_DEFAULT,
  cardExpired,
  fillFields,
  kindsFor,
  maskedCard,
  parseCardAccepted,
  parseCardApply,
  parseCardCaptured,
  parseCardFill,
  parseCardPendingView,
  parseCardPreview,
  parseCardRows,
  parseCardSaveOffer,
  parseCardValues,
} from "../../src/shared/card.js";
import { parseContentRequest, parseInlineMessage, parsePageRequest } from "../../src/shared/messages.js";
import { parseNotifyMessage } from "../../src/notify/protocol.js";
import { CodeError } from "../../src/shared/port-rpc.js";

const V = "dmF1bHQtMDAwMDAwMDAwMQ";
const I = "aXRlbS0wMDAwMDAwMDAwMQ";
const DOC = "0123456789ABCDEF0123456789ABCDEF";
const DOC2 = "FEDCBA9876543210FEDCBA9876543210";

const row = (item = I, title = "Visa") => ({ vault_id: V, item_id: item, title, sensitive: false, brand: "visa", last4: "4242", exp_month: 8, exp_year: 2028, cardholder: "Jan Kowalski", has_cvv: true, number_len: 16, number_ok: true });

const PREVIEW = {
  rows: [
    { field: 0, cc: "cc_number", label: "Numer karty", kind: "number", display: "Visa •••• 4242", skip: null },
    { field: 1, cc: "cc_exp", label: "Data ważności", kind: "expiry", display: "08/28", skip: null },
    { field: 2, cc: "cc_cvc", label: "CVC", kind: "cvv", display: "•••", skip: null },
  ],
  expired: false,
  fillable: true,
};

describe("card: shared parsers", () => {
  it("rows never carry the number; preview, values, fill, capture, offer", () => {
    const rows = parseCardRows([row()])!;
    assert.equal(rows[0]!.last4, "4242");
    assert.equal(parseCardRows([{ ...row(), last4: "42a2" }]), null);
    assert.equal(parseCardRows([{ ...row(), exp_month: 13 }]), null);
    assert.equal(parseCardRows([{ ...row(), cvv_len: 3 }])![0]!.cvvLen, 3);
    assert.equal(parseCardRows([row()])![0]!.cvvLen, 0, "an older core without cvv_len");
    assert.equal(parseCardRows([{ ...row(), cvv_len: 99 }]), null);
    assert.equal(maskedCard("visa", "4242"), "Visa •••• 4242");
    const p = parseCardPreview(PREVIEW)!;
    assert.equal(p.rows.length, 3);
    assert.equal(parseCardPreview({ ...PREVIEW, rows: [{ ...PREVIEW.rows[0], cc: "cc_pin" }] }), null);
    assert.equal(parseCardPreview({ ...PREVIEW, rows: [{ ...PREVIEW.rows[0], skip: "nope" }] }), null);
    assert.equal(parseCardValues({ number: "4242424242424242", exp_month: 8, exp_year: 2028 })!.cvv, "");
    assert.equal(parseCardValues({ number: 4242 }), null);
    assert.deepEqual(parseCardFill({ error: "bad_number" }), { error: "bad_number" });
    assert.equal(parseCardFill({ rows: [{ field: 0, cc: "cc_number", value: "4242" }] })!.hasOwnProperty("rows"), true);
    assert.ok(parseCardCaptured({ number: "4242424242424242", exp_month: 8, exp_year: 2028, cardholder: "", cvv: "", brand: "visa" }));
    assert.equal(parseCardCaptured({ number: "4242", exp_month: 8, exp_year: 2028, cardholder: "", cvv: "", brand: "visa" }), null);
    assert.equal(parseCardCaptured({ number: "4242424242424242", exp_month: 8, exp_year: 2028, cardholder: "", cvv: "", brand: "visa", pin: "1" }), null);
    const o = parseCardSaveOffer({ kind: "update", new_title: "Visa •••• 4242", has_cvv: true, vault_id: V, item_id: I, title: "Visa", sensitive: false, changes: [{ key: "cvv", mode: "fill", old: null, new: "•••", ticked: false }] })!;
    assert.equal(o.update!.changes[0]!.ticked, false);
    assert.equal(parseCardSaveOffer({ kind: "update", new_title: "", has_cvv: false, changes: [] }), null);
    assert.equal(parseCardSaveOffer({ kind: "new", new_title: "", has_cvv: false, changes: [{ key: "pin", mode: "fill", old: null, new: "1", ticked: true }] }), null);
    assert.deepEqual(parseCardAccepted(["expiry", "cvv", "cvv"]), ["expiry", "cvv"]);
    assert.equal(parseCardAccepted(["pin"]), null);
    assert.equal(cardExpired(8, 2024, Date.UTC(2026, 10, 21)), true);
    assert.equal(cardExpired(11, 2026, Date.UTC(2026, 10, 21)), false);
  });

  it("only the previewed, ticked kinds are asked; the CVC row is ticked by default", () => {
    const p = parseCardPreview(PREVIEW)!;
    assert.equal(CVC_TICKED_DEFAULT, true);
    assert.deepEqual(fillFields(p.rows, true), [0, 1, 2]);
    assert.deepEqual(fillFields(p.rows, false), [0, 1]);
    assert.deepEqual(kindsFor(p.rows, [0, 1]), ["number", "expiry"]);
    assert.deepEqual(kindsFor(p.rows, [2]), ["cvv"]);
    const skipped = parseCardPreview({ ...PREVIEW, rows: [{ ...PREVIEW.rows[0], skip: "bad_number" }] })!;
    assert.deepEqual(fillFields(skipped.rows, true), []);
    assert.deepEqual(kindsFor(skipped.rows, [0]), []);
  });

  it("message shapes", () => {
    const w = { field: 0, cc: "cc_number", value: "4242424242424242", option: null };
    assert.ok(parseCardApply({ type: "card.apply", fillId: "0123456789abcdef", origin: "https://pay.test", writes: [w] }));
    assert.equal(parseCardApply({ type: "card.apply", fillId: "0123456789abcdef", origin: "https://pay.test", writes: [] }), null);
    // A long cardholder name or option text still fits (review L5).
    assert.ok(parseCardApply({ type: "card.apply", fillId: "0123456789abcdef", origin: "https://pay.test", writes: [{ ...w, cc: "cc_name", value: "x".repeat(200) }] }));
    assert.equal(parseCardApply({ type: "card.apply", fillId: "0123456789abcdef", origin: "https://pay.test", writes: [{ ...w, cc: "cc_pin" }] }), null);
    assert.ok(parseInlineMessage({ type: "inline.cardPreview", vaultId: V, itemId: I }));
    assert.ok(parseInlineMessage({ type: "inline.cardFill", vaultId: V, itemId: I, fields: [0, 2] }));
    assert.equal(parseInlineMessage({ type: "inline.cardFill", vaultId: V, itemId: I, fields: [] }), null);
    assert.equal(parseInlineMessage({ type: "inline.cardFill", vaultId: V, itemId: I, fields: [0, 0] }), null);
    assert.ok(parseContentRequest({ type: "content.fillState", login: false, otp: false, card: ["cc_cvc"] }));
    assert.ok(parseContentRequest({ type: "content.fillState", login: true, otp: false, usernameOnly: true, identity: true, card: ["cc_number", "cc_exp"] }));
    assert.equal(parseContentRequest({ type: "content.fillState", login: false, otp: false, card: ["nope"] }), null);
    assert.equal(parseContentRequest({ type: "content.fillState", login: false, otp: false, extra: 1 }), null);
    assert.ok(parseContentRequest({ type: "content.inlineOpen", card: true }));
    assert.ok(parseContentRequest({ type: "content.cardCapture", record: { groups: [] }, group: 0, typed: [{ field: 0, value: "4242", option_text: "", filled: false }] }));
    assert.ok(parsePageRequest({ type: "card.reauth", mp: [1, 2, 3] }));
    assert.ok(parsePageRequest({ type: "cardsave.commit", action: "new", accepted: [], saveCvv: false, mp: null, vaultId: null }));
    assert.equal(parsePageRequest({ type: "cardsave.commit", action: "new", accepted: ["pin"], saveCvv: false, mp: null, vaultId: null }), null);
    assert.ok(parseNotifyMessage({ type: "notify.cardSave", accepted: [], saveCvv: true }));
    assert.equal(parseNotifyMessage({ type: "notify.cardUpdate", accepted: ["number"], saveCvv: false }), null);
    assert.ok(parseCardPendingView({ host: "shop.test", kind: "new", new_title: "Visa •••• 4242", has_cvv: true, summary: { card: "Visa •••• 4242", expiry: "08/28", holder: "" }, update: null }));
  });
});

function fakePort(): Port & { posts: unknown[]; close(): void } {
  const posts: unknown[] = [];
  const closers: Array<() => void> = [];
  return {
    posts,
    post: (m: unknown) => posts.push(m),
    onMessage: () => undefined,
    onDisconnect: (fn: (e: string | undefined) => void) => closers.push(() => fn(undefined)),
    disconnect: () => undefined,
    close: () => closers.forEach((f) => f()),
  } as unknown as Port & { posts: unknown[]; close(): void };
}

function service(o: { paired?: boolean; wrongPin?: boolean; frameUrl?: string; topUrl?: string; actionPopup?: boolean } = {}) {
  const windows: string[] = [];
  const closed: number[] = [];
  const calls: Array<[string, Record<string, unknown>]> = [];
  const sent: Array<Record<string, unknown>> = [];
  let state = "unlocked";
  const acks: Array<(r: string) => void> = [];
  const svc = new CardService({
    vault: async (method, params) => {
      calls.push([method, params as Record<string, unknown>]);
      if (method === "cards") return [row()];
      if (method === "cardValues") {
        if (o.wrongPin) throw new CodeError("reauth_required");
        return { number: "4242424242424242", exp_month: 8, exp_year: 2028, cardholder: "", brand: "visa", cvv: "123" };
      }
      if (method === "reauthenticate") return null;
      throw new CodeError("bad_request");
    },
    pure: async (method, params) => {
      calls.push([method, params as Record<string, unknown>]);
      if (method === "cardPreview") return PREVIEW;
      if (method === "cardFill") {
        const f = (params as { fields: number[] }).fields;
        return { rows: f.map((x) => ({ field: x, cc: PREVIEW.rows[x]!.cc, value: x === 0 ? "4242424242424242" : x === 1 ? "08/28" : "123", option: null })) };
      }
      return null;
    },
    sessionState: () => state,
    paired: () => o.paired === true,
    lockNow: async () => undefined,
    sendToDocument: async (_t, _d, m) => {
      sent.push(m as Record<string, unknown>);
      const t = (m as { type: string }).type;
      if (t === "card.where") return { ok: true, result: { record: { groups: [] }, group: 0, field: 0, cc: "cc_number" } };
      if (t === "card.open") return { ok: true, result: { opened: true } };
      setTimeout(() => acks.shift()?.("filled"), 0);
      return { ok: true, result: { skipped: 0 } };
    },
    activeTab: async () => ({ tabId: 7, url: "https://shop.test/pay" }),
    expectAck: () => new Promise((r) => acks.push(r)),
    cancelAck: () => undefined,
    cardFrames: () => [
      { frameId: 0, documentId: DOC, url: "https://shop.test/pay", topUrl: undefined, card: ["cc_number"] },
      { frameId: 3, documentId: DOC2, url: "https://js.pay.test/cvc", topUrl: "https://shop.test/pay", card: ["cc_cvc"] },
    ],
    randomId: () => "0123456789abcdef",
    now: () => 1_000,
    openActionPopup: async () => o.actionPopup === true,
    openWindow: async (path) => (windows.push(path), 42),
    closeWindow: async (id) => void closed.push(id),
  });
  const ctx = { tabId: 7, frameId: o.frameUrl ? 3 : 0, documentId: DOC, url: o.frameUrl ?? "https://shop.test/pay", topUrl: o.topUrl };
  return {
    svc,
    calls,
    sent,
    ctx,
    windows,
    closed,
    lock: () => {
      state = "locked";
      svc.onLock();
    },
  };
}

describe("card: worker service", () => {
  it("context: cards (no number), other frames' card fields; preview needs no PIN; Fill sends only the previewed fields", async () => {
    const s = service({ paired: true });
    const port = fakePort();
    const c = (await s.svc.context(port, s.ctx))!;
    assert.equal(c["field_cc"], "cc_number");
    assert.equal((c["cards"] as unknown[]).length, 1);
    assert.ok(!JSON.stringify(c).includes("4242424242"));
    assert.deepEqual(c["elsewhere"], [{ origin: "https://js.pay.test", cc: ["cc_cvc"] }]);
    await assert.rejects(s.svc.fill(port, V, I, [0]), /no_preview/);
    await s.svc.preview(port, V, I);
    assert.equal(s.calls.some(([m]) => m === "cardValues"), false, "the preview releases nothing");
    // The owner unticked the CVC: only number + expiry are asked and filled.
    await s.svc.fill(port, V, I, [0, 1]);
    const cv = s.calls.find(([m]) => m === "cardValues")![1];
    assert.deepEqual(cv["kinds"], ["number", "expiry"]);
    const apply = s.sent.find((m) => m["type"] === "card.apply")!;
    assert.deepEqual((apply["writes"] as Array<{ field: number }>).map((w) => w.field), [0, 1]);
    assert.equal(apply["origin"], "https://shop.test");
    // A field the preview didn't list as fillable is refused; the preview is used up.
    await assert.rejects(s.svc.fill(port, V, I, [0]), /no_preview/);
  });

  it("paired: every fill asks the daemon again (two fills → two card_values); a wrong PIN fills nothing", async () => {
    const s = service({ paired: true });
    const port = fakePort();
    await s.svc.context(port, s.ctx);
    for (let n = 0; n < 2; n++) {
      await s.svc.preview(port, V, I);
      await s.svc.fill(port, V, I, [0, 1, 2]);
    }
    assert.equal(s.calls.filter(([m]) => m === "cardValues").length, 2);
    const w = service({ paired: true, wrongPin: true });
    await w.svc.context(port, w.ctx);
    await w.svc.preview(port, V, I);
    await assert.rejects(w.svc.fill(port, V, I, [0]), /reauth_required/);
    assert.equal(w.sent.some((m) => m["type"] === "card.apply"), false);
  });

  it("standalone: the MP in the popup for every fill; each fill uses its own re-auth", async () => {
    const s = service();
    const port = fakePort();
    await s.svc.context(port, s.ctx);
    for (let n = 0; n < 2; n++) {
      await s.svc.preview(port, V, I);
      await assert.rejects(s.svc.fill(port, V, I, [0, 1]), /reauth_in_popup/);
      assert.equal(s.calls.filter(([m]) => m === "cardValues").length, n, "no value before this fill's MP");
      const view = (await s.svc.pendingView()) as { title: string };
      assert.equal(view.title, "Visa");
      await s.svc.reauth([1, 2, 3]);
    }
    assert.equal(s.calls.filter(([m]) => m === "reauthenticate").length, 2);
    assert.equal(s.calls.filter(([m]) => m === "cardValues").length, 2);
    assert.equal(s.sent.filter((m) => m["type"] === "card.apply").length, 2);
    // Nothing pending once used.
    assert.equal(await s.svc.pendingView(), null);
    await assert.rejects(s.svc.reauth([1]), /no_pending/);
  });

  it("standalone: a re-auth grant never stays unused (frame gone, changed preview)", async () => {
    const s = service();
    const port = fakePort();
    await s.svc.context(port, s.ctx);
    await s.svc.preview(port, V, I);
    await assert.rejects(s.svc.fill(port, V, I, [0]), /reauth_in_popup/);
    port.close();
    await assert.rejects(s.svc.reauth([1, 2, 3]), /frame_gone/);
    const drop = s.calls.filter(([m]) => m === "cardValues");
    assert.equal(drop.length, 1, "the grant is used up");
    assert.deepEqual(drop[0]![1]["kinds"], ["brand"]);
    assert.equal(s.sent.some((m) => m["type"] === "card.apply"), false);
    // The preview changed to another card after the MP was asked for: nothing is released.
    const t = service();
    const q = fakePort();
    await t.svc.context(q, t.ctx);
    await t.svc.preview(q, V, I);
    await assert.rejects(t.svc.fill(q, V, I, [0]), /reauth_in_popup/);
    await t.svc.preview(q, V, I);
    (t.svc as unknown as { ports: Map<Port, { last: { vaultId: string } | null }> }).ports.get(q)!.last!.vaultId = "b3RoZXItdmF1bHQ";
    await assert.rejects(t.svc.reauth([1]), /no_preview/);
    assert.deepEqual(t.calls.filter(([m]) => m === "cardValues").map(([, p]) => p["kinds"]), [["brand"]]);
    assert.equal(t.sent.some((m) => m["type"] === "card.apply"), false);
  });

  it("'Fills into <origin>' for a cross-origin frame; http frames get no cards; lock drops everything", async () => {
    const x = service({ paired: true, frameUrl: "https://js.pay.test/cvc", topUrl: "https://shop.test/pay" });
    const c = (await x.svc.context(fakePort(), x.ctx))!;
    assert.equal(c["frame_origin"], "https://js.pay.test");
    const h = service({ paired: true, frameUrl: "http://pay.test/cvc", topUrl: "https://shop.test/pay" });
    const hc = (await h.svc.context(fakePort(), h.ctx))!;
    assert.equal(hc["https"], false);
    assert.deepEqual(hc["cards"], []);
    const s = service({ paired: true });
    const port = fakePort();
    await s.svc.context(port, s.ctx);
    await s.svc.preview(port, V, I);
    s.lock();
    await assert.rejects(s.svc.fill(port, V, I, [0]), /locked|no_card/);
  });

  it("popout (frame too small): window preview names both origins; PIN every fill; values only to that frame; closes after", async () => {
    const s = service({ paired: true, frameUrl: "https://js.pay.test/cvc", topUrl: "https://shop.test/pay" });
    const r = await s.svc.popout(s.ctx);
    assert.deepEqual(r, { opened: "window" });
    const token = "0123456789abcdef";
    assert.deepEqual(s.windows, [`popup.html?card=${token}`]);
    const view = (await s.svc.popoutView(token)) as Record<string, unknown>;
    assert.equal(view["frame_origin"], "https://js.pay.test");
    assert.equal(view["top_origin"], "https://shop.test");
    assert.ok(!JSON.stringify(view).includes("4242424242"));
    // No fill without a preview; the preview is masked and asks nothing.
    await assert.rejects(s.svc.popoutFill(token, V, I, [0], null), /no_preview/);
    const pv = await s.svc.popoutPreview(token, V, I);
    assert.ok(!JSON.stringify(pv).includes("4242424242"));
    assert.equal(s.calls.some(([m]) => m === "cardValues"), false);
    await s.svc.popoutFill(token, V, I, [0], null);
    assert.equal(s.calls.filter(([m]) => m === "cardValues").length, 1);
    const apply = s.sent.filter((m) => m["type"] === "card.apply");
    assert.equal(apply.length, 1);
    assert.equal(apply[0]!["origin"], "https://js.pay.test");
    assert.deepEqual(s.closed, [42], "the window closes after the fill");
    assert.equal(await s.svc.popoutView(token), null, "nothing kept");
    // The toolbar popup when the browser opens it; the active tab's popout is found without a token.
    const a = service({ paired: true, actionPopup: true });
    assert.deepEqual(await a.svc.popout(a.ctx), { opened: "popup" });
    assert.equal(a.windows.length, 0);
    assert.equal(((await a.svc.popoutView(null)) as Record<string, unknown>)["token"], token);
  });

  it("popout: standalone needs the MP each fill; a wrong PIN fills nothing; cancel closes", async () => {
    const token = "0123456789abcdef";
    const s = service();
    await s.svc.popout(s.ctx);
    await s.svc.popoutPreview(token, V, I);
    await assert.rejects(s.svc.popoutFill(token, V, I, [0], null), /reauth_required/);
    await s.svc.popoutFill(token, V, I, [0], [1, 2, 3]);
    assert.equal(s.calls.filter(([m]) => m === "reauthenticate").length, 1);
    const w = service({ paired: true, wrongPin: true });
    await w.svc.popout(w.ctx);
    await w.svc.popoutPreview(token, V, I);
    await assert.rejects(w.svc.popoutFill(token, V, I, [0], null), /reauth_required/);
    assert.equal(w.sent.some((m) => m["type"] === "card.apply"), false);
    assert.ok((await w.svc.popoutView(token)) !== null, "a wrong PIN keeps the preview");
    await w.svc.popoutCancel(token);
    assert.deepEqual(w.closed, [42]);
    assert.equal(await w.svc.popoutView(token), null);
  });

  it("popup: Fill only for a top-frame card group", async () => {
    const s = service({ paired: true });
    const t = (await s.svc.tabCards()) as Record<string, unknown>;
    assert.equal(t["form"], true);
    await s.svc.open(V, I);
    assert.ok(s.sent.some((m) => m["type"] === "card.open"));
    assert.throws(() => s.svc.openToken({ tabId: 7, frameId: 3, documentId: DOC, url: "https://shop.test/pay", topUrl: undefined }, () => "t"), /no_open/);
  });
});

function stash(o: { offer?: Record<string, unknown>; paired?: boolean } = {}) {
  const calls: Array<[string, Record<string, unknown>]> = [];
  let offer: Record<string, unknown> = o.offer ?? { kind: "new", new_title: "Visa •••• 4242", has_cvv: true, sensitive: false, changes: [] };
  const st = new CardStash({
    vault: {
      unlocked: () => true,
      paired: () => o.paired === true,
      cardCapture: async () => ({ number: "4242424242424242", exp_month: 8, exp_year: 2028, cardholder: "Jan", cvv: "123", brand: "visa" }),
      cardSaveOffer: async (p) => (calls.push(["cardSaveOffer", p as Record<string, unknown>]), offer),
      saveCard: async (p) => (calls.push(["saveCard", p as Record<string, unknown>]), { deviceState: null }),
      updateCard: async (p) => (calls.push(["updateCard", p as Record<string, unknown>]), { deviceState: null }),
      reauthenticate: async (p) => (calls.push(["reauthenticate", p as Record<string, unknown>]), null),
    },
    now: () => 1_000,
    setTimer: () => 0,
    clearTimer: () => undefined,
  });
  return { st, calls, setOffer: (x: Record<string, unknown>) => (offer = x) };
}

describe("card: save stash", () => {
  it("the bar sees no number or CVC; Save writes the CVC only when ticked", async () => {
    const a = stash();
    await a.st.capture(1, "https://shop.test/pay", null, { groups: [] }, 0, [{ field: 0, value: "4242424242424242", option_text: "", filled: false }]);
    const v = a.st.peek(1)!;
    assert.equal(v.summary.card, "Visa •••• 4242");
    assert.ok(!JSON.stringify(v).includes("4242424242") && !JSON.stringify(v).includes("123"));
    assert.equal(v.has_cvv, true);
    await a.st.commit(1, "new", [], false, null, null);
    assert.equal(a.calls.find(([m]) => m === "saveCard")![1]["saveCvv"], false);
    assert.equal(a.st.peek(1), null, "answered: gone");
    const b = stash({ offer: { kind: "none", new_title: "", has_cvv: false, changes: [] } });
    assert.deepEqual(await b.st.capture(1, "https://shop.test/pay", null, { groups: [] }, 0, []), { kind: "none" });
    assert.equal(b.st.peek(1), null);
  });

  it("update: only ticked changes; a changed offer writes nothing; sensitive needs the MP (standalone)", async () => {
    const up = { kind: "update", new_title: "Visa •••• 4242", has_cvv: false, vault_id: V, item_id: I, title: "Visa", sensitive: false, changes: [{ key: "expiry", mode: "replace", old: "08/25", new: "08/28", ticked: true }] };
    const a = stash({ offer: up });
    await a.st.capture(1, "https://shop.test/pay", null, { groups: [] }, 0, []);
    await a.st.commit(1, "update", ["expiry"], false, null, null);
    assert.deepEqual(a.calls.find(([m]) => m === "updateCard")![1]["accepted"], ["expiry"]);
    const b = stash({ offer: up });
    await b.st.capture(1, "https://shop.test/pay", null, { groups: [] }, 0, []);
    b.setOffer({ kind: "new", new_title: "x", has_cvv: false, changes: [] });
    await assert.rejects(b.st.commit(1, "update", ["expiry"], false, null, null), /save_changed/);
    const c = stash({ offer: { ...up, sensitive: true } });
    await c.st.capture(1, "https://shop.test/pay", null, { groups: [] }, 0, []);
    await assert.rejects(c.st.commit(1, "update", ["expiry"], false, null, null), /reauth_required/);
    await c.st.commit(1, "update", ["expiry"], false, [1, 2], null);
    assert.ok(c.calls.some(([m]) => m === "reauthenticate"));
  });
});

describe("card: paired mapping (form-fill.md §12.8)", () => {
  it("maps the kinds and validates the answers", async () => {
    const sent: Array<[string, Record<string, unknown>]> = [];
    const deps = {
      request: async (t: string, f: Record<string, unknown>) => {
        sent.push([t, f]);
        if (t === "cards") return [row()];
        if (t === "card_values") return { number: "4242424242424242", exp_month: 8, exp_year: 2028, cardholder: "", brand: "visa", cvv: "" };
        if (t === "card_save_offer") return { kind: "new", new_title: "x", has_cvv: false, changes: [] };
        return null;
      },
      activeTabUrl: async () => null,
      copyToClipboard: async () => null,
    };
    const u = { url: "https://shop.test/", topUrl: null };
    const cap = { number: "4242424242424242", exp_month: 8, exp_year: 2028, cardholder: "", cvv: "", brand: "visa" };
    assert.equal(((await pairedVault(deps, "cards", u)) as unknown[]).length, 1);
    await pairedVault(deps, "cardValues", { vaultId: V, itemId: I, kinds: ["number", "expiry"], ...u });
    await assert.rejects(pairedVault(deps, "cardValues", { vaultId: V, itemId: I, kinds: ["pin"], ...u }), /bad_request/);
    await pairedVault(deps, "cardSaveOffer", { captured: cap, ...u });
    await pairedVault(deps, "saveCard", { captured: cap, ...u, saveCvv: false, vaultId: null });
    await pairedVault(deps, "updateCard", { vaultId: V, itemId: I, captured: cap, ...u, accepted: ["expiry"] });
    assert.deepEqual(
      sent.map(([t]) => t),
      ["cards", "card_values", "card_save_offer", "save_card", "update_card"],
    );
    assert.deepEqual(sent[1]![1]["fields"], ["number", "expiry"]);
    assert.equal(sent[3]![1]["save_cvv"], false);
  });
});
