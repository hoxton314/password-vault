// F3 identities (docs/spec/form-fill.md §11): the shared parsers, the worker's identity service (preview
// before fill, ID numbers behind the MP every time, lock), the offscreen identity stash (save / update
// offers, never silent) and the paired mapping. Synthetic data only.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { IdentityService } from "../../src/background/identity.js";
import { pairedVault } from "../../src/background/paired-vault.js";
import { IdentityStash } from "../../src/offscreen/identity-stash.js";
import type { Port } from "../../src/platform/index.js";
import {
  defaultIdentity,
  parseAccepted,
  parseCaptured,
  parseIdentityApply,
  parseIdentityApplyOne,
  parseIdentityRows,
  parseIdentityValues,
  parsePlan,
  parseSaveOffer,
} from "../../src/shared/identity.js";
import { parseContentRequest, parseInlineMessage, parsePageRequest } from "../../src/shared/messages.js";
import { parseNotifyMessage } from "../../src/notify/protocol.js";
import { CodeError } from "../../src/shared/port-rpc.js";

const V = "dmF1bHQtMDAwMDAwMDAwMQ";
const I = "aXRlbS0wMDAwMDAwMDAwMQ";
const I2 = "aXRlbS0wMDAwMDAwMDAwMg";
const DOC = "0123456789ABCDEF0123456789ABCDEF";

const row = (item: string, title: string, sensitive = false) => ({ vault_id: V, item_id: item, title, email: "jan@example.test", city: null, sensitive, kinds: sensitive ? [] : ["name", "street"] });

describe("identity: shared parsers", () => {
  it("rows, values, plan, offer", () => {
    assert.equal(parseIdentityRows([row(I, "Home")])!.length, 1);
    assert.equal(parseIdentityRows([{ ...row(I, "Home"), kinds: ["nope"] }]), null);
    assert.equal(parseIdentityRows(JSON.stringify([row(I, "Home")]))![0]!.title, "Home");
    const v = parseIdentityValues({ given_name: "Jan", emails: ["a@x.test"] })!;
    assert.equal(v.family_name, "");
    assert.deepEqual(v.phones, []);
    assert.equal(parseIdentityValues({ given_name: 3 }), null);
    const p = parsePlan([{ field: 0, id: "city", label: "Miasto", value: "Kraków" }, { field: 1, id: "national_id", label: "PESEL", skip: "pin_field" }])!;
    assert.equal(p[0]!.option, null);
    assert.equal(p[1]!.skip, "pin_field");
    assert.equal(parsePlan([{ field: 0, id: "nope", label: "" }]), null);
    assert.equal(parsePlan([{ field: 0, id: "city", label: "", skip: "nope" }]), null);
    const o = parseSaveOffer({ kind: "update", new_title: "Jan", needs_country: false, update: { vault_id: V, item_id: I, title: "Home", sensitive: false, changes: [{ key: "phone", mode: "add", new: "+48 1" }] } })!;
    assert.equal(o.update!.changes[0]!.old, null);
    assert.equal(parseSaveOffer({ kind: "update", new_title: "", needs_country: false }), null);
    assert.equal(parseSaveOffer({ kind: "update", new_title: "", needs_country: false, update: { vault_id: V, item_id: I, title: "", sensitive: false, changes: [{ key: "pesel", mode: "add", new: "1" }] } }), null);
    assert.deepEqual(parseAccepted(["phone", "phone", "address"]), ["phone", "address"]);
    assert.equal(parseAccepted(["national_id"]), null);
    assert.equal(parseCaptured({ city: "X", national_id: "1" }), null);
    // Review M5: the core's `filled` keys pass through; anything else in it is refused.
    assert.deepEqual(parseCaptured({ city: "X", filled: ["address"] })!.filled, ["address"]);
    assert.equal(parseCaptured({ city: "X", filled: ["pesel"] }), null);
  });

  it("the default identity: most fields, then title", () => {
    const rows = parseIdentityRows([row(I, "B"), row(I2, "A")])!;
    assert.equal(defaultIdentity(rows, [3, 3]), 1);
    assert.equal(defaultIdentity(rows, [4, 3]), 0);
    assert.equal(defaultIdentity([], []), -1);
  });

  it("fill messages: never an ID number in the group fill; one only by itself", () => {
    const ok = { type: "identity.apply", fillId: "0123456789abcdef", origin: "https://a.test", writes: [{ field: 0, id: "city", value: "X", option: null }] };
    assert.ok(parseIdentityApply(ok));
    assert.equal(parseIdentityApply({ ...ok, writes: [{ field: 0, id: "national_id", value: "1", option: null }] }), null);
    assert.equal(parseIdentityApply({ ...ok, extra: 1 }), null);
    assert.ok(parseIdentityApplyOne({ type: "identity.applyOne", fillId: "0123456789abcdef", origin: "https://a.test", id: "passport_no", value: "AB123" }));
    assert.equal(parseIdentityApplyOne({ type: "identity.applyOne", fillId: "0123456789abcdef", origin: "https://a.test", id: "city", value: "X" }), null);
  });

  it("message shapes", () => {
    assert.ok(parseContentRequest({ type: "content.identityCapture", record: { groups: [] }, group: 0, typed: [{ field: 1, value: "x", option_text: "", filled: false }] }));
    assert.equal(parseContentRequest({ type: "content.identityCapture", record: { groups: [] }, group: 0, typed: [{ field: 1, value: "x" }] }), null);
    assert.ok(parseContentRequest({ type: "content.fillState", login: false, otp: false, identity: true }));
    assert.ok(parseContentRequest({ type: "content.inlineOpen", identity: true }));
    assert.equal(parseContentRequest({ type: "content.inlineOpen", identity: true, pick: true }), null);
    assert.ok(parseInlineMessage({ type: "inline.identityPlan", vaultId: V, itemId: I, choice: { email: 0, phone: 1 } }));
    assert.equal(parseInlineMessage({ type: "inline.identityFill", vaultId: V, itemId: I }), null);
    assert.ok(parseInlineMessage({ type: "inline.identityIdFill", vaultId: V, itemId: I }));
    assert.ok(parsePageRequest({ type: "idsave.commit", action: "update", accepted: ["address"], country: null, mp: null, vaultId: null }));
    assert.equal(parsePageRequest({ type: "idsave.commit", action: "update", accepted: ["address"], country: "pl", mp: null, vaultId: null }), null);
    assert.ok(parsePageRequest({ type: "identity.reauth", mp: [1, 2] }));
    assert.ok(parseNotifyMessage({ type: "notify.idUpdate", accepted: ["phone"], country: null }));
    assert.equal(parseNotifyMessage({ type: "notify.idSave", accepted: [], country: "Poland" }), null);
  });
});

// ---------------------------------------------------------------------------------------------------

function fakePort(): Port & { posts: unknown[]; close(): void } {
  const closers: Array<() => void> = [];
  const posts: unknown[] = [];
  return {
    name: "pvault-inline",
    sender: { tabId: 7, frameId: 0, documentId: DOC },
    posts,
    post: (m: unknown) => posts.push(m),
    onMessage: () => undefined,
    onDisconnect: (fn: (e: string | undefined) => void) => closers.push(() => fn(undefined)),
    disconnect: () => undefined,
    close: () => closers.forEach((f) => f()),
  } as unknown as Port & { posts: unknown[]; close(): void };
}

function service(o: { paired?: boolean; sensitive?: boolean; idField?: string } = {}) {
  const calls: Array<[string, unknown]> = [];
  const sent: Array<Record<string, unknown>> = [];
  let state = "unlocked";
  let acks: Array<(r: string) => void> = [];
  const svc = new IdentityService({
    vault: async (method, params) => {
      calls.push([method, params]);
      if (method === "identities") return [row(I, "Home", o.sensitive === true), row(I2, "Work")];
      if (method === "identityValues") return { given_name: "Jan", emails: ["a@x.test", "b@x.test"], phones: [] };
      if (method === "identityIdValue") return { value: "90010112345" };
      if (method === "reauthenticate") return null;
      throw new CodeError("bad_request");
    },
    pure: async (method) => {
      calls.push([method, null]);
      if (method === "identityCoverage") return 2;
      if (method === "identityPlan") return [{ field: 0, id: "name_given", label: "Imię", value: "Jan" }, { field: 1, id: "national_id", label: "PESEL", skip: "pin_field" }];
      return null;
    },
    sessionState: () => state,
    paired: () => o.paired === true,
    lockNow: async () => undefined,
    sendToDocument: async (_t, _d, m) => {
      sent.push(m as Record<string, unknown>);
      const t = (m as { type: string }).type;
      if (t === "identity.where") return { ok: true, result: { record: { groups: [] }, group: 0, field: 0, id: o.idField ?? "name_given" } };
      // The frame acks the fill (DC-8) and answers.
      setTimeout(() => acks.shift()?.("filled"), 0);
      return { ok: true, result: { skipped: 0 } };
    },
    activeTab: async () => ({ tabId: 7, url: "https://shop.test/checkout" }),
    expectAck: () => new Promise((r) => acks.push(r)),
    cancelAck: () => undefined,
    identityFrames: () => [{ frameId: 0, documentId: DOC, url: "https://shop.test/checkout", topUrl: undefined }],
    randomId: () => "0123456789abcdef",
    now: () => 1_000,
  });
  const ctx = { tabId: 7, frameId: 0, documentId: DOC, url: "https://shop.test/checkout", topUrl: undefined };
  return {
    svc,
    calls,
    sent,
    ctx,
    lock: () => {
      state = "locked";
      svc.onLock();
    },
    reset: () => {
      acks = [];
    },
  };
}

describe("identity: worker service", () => {
  it("the context lists identities with a default; Fill sends only the last preview's rows with a value", async () => {
    const s = service();
    const port = fakePort();
    const c = (await s.svc.context(port, s.ctx))!;
    assert.equal(c["field_id"], "name_given");
    assert.equal((c["identities"] as unknown[]).length, 2);
    assert.equal(c["default"], 0);
    // No preview yet: nothing to fill.
    await assert.rejects(s.svc.fill(port, V, I, { email: 0, phone: 0 }), /no_preview/);
    const plan = (await s.svc.plan(port, V, I, { email: 0, phone: 0 })) as { rows: unknown[]; emails: string[] };
    assert.equal(plan.rows.length, 2);
    assert.deepEqual(plan.emails, ["a@x.test", "b@x.test"]);
    // Another pick than the preview: refused.
    await assert.rejects(s.svc.fill(port, V, I, { email: 1, phone: 0 }), /no_preview/);
    await s.svc.fill(port, V, I, { email: 0, phone: 0 });
    const apply = s.sent.find((m) => m["type"] === "identity.apply")!;
    assert.deepEqual(apply["writes"], [{ field: 0, id: "name_given", value: "Jan", option: null }]);
    assert.equal(apply["origin"], "https://shop.test");
    // The preview is used up.
    await assert.rejects(s.svc.fill(port, V, I, { email: 0, phone: 0 }), /no_preview/);
  });

  it("standalone: a sensitive identity's preview and every ID number wait for the popup's MP", async () => {
    const s = service({ sensitive: true, idField: "national_id" });
    const port = fakePort();
    await s.svc.context(port, s.ctx);
    await assert.rejects(s.svc.plan(port, V, I, { email: 0, phone: 0 }), /reauth_in_popup/);
    assert.deepEqual(await s.svc.pendingView(), { kind: "plan", title: "Home", host: "shop.test", field: null });
    await s.svc.reauth([1, 2, 3]);
    assert.ok(s.calls.some(([m]) => m === "reauthenticate"));
    assert.equal((port.posts.at(-1) as Record<string, unknown>)["type"], "inline.identityPlan");
    // ID number: every time.
    await assert.rejects(s.svc.idFill(port, V, I2), /reauth_in_popup/);
    await s.svc.reauth([1]);
    const one = s.sent.find((m) => m["type"] === "identity.applyOne")!;
    assert.equal(one["id"], "national_id");
    await assert.rejects(s.svc.idFill(port, V, I2), /reauth_in_popup/);
    assert.equal(s.calls.filter(([m]) => m === "reauthenticate").length, 2);
  });

  it("paired: the daemon prompts; no popup step", async () => {
    const s = service({ paired: true, sensitive: true, idField: "passport_no" });
    const port = fakePort();
    await s.svc.context(port, s.ctx);
    await s.svc.plan(port, V, I, { email: 0, phone: 0 });
    await s.svc.idFill(port, V, I);
    assert.equal(s.calls.some(([m]) => m === "reauthenticate"), false);
    assert.equal(await s.svc.pendingView(), null);
  });

  it("an ID-number fill only on an ID-number field; lock drops previews and pending steps", async () => {
    const s = service();
    const port = fakePort();
    await s.svc.context(port, s.ctx);
    await assert.rejects(s.svc.idFill(port, V, I), /not_id_field/);
    await s.svc.plan(port, V, I, { email: 0, phone: 0 });
    s.lock();
    await assert.rejects(s.svc.fill(port, V, I, { email: 0, phone: 0 }), /no_identity|locked/);
  });

  it("'Fills into <origin>' comes from the browser-set URLs: a cross-origin frame only", async () => {
    const s = service();
    const same = (await s.svc.context(fakePort(), { ...s.ctx, frameId: 3, url: "https://shop.test/frame", topUrl: "https://shop.test/checkout" }))!;
    assert.equal(same["frame_origin"], null);
    const other = (await s.svc.context(fakePort(), { ...s.ctx, frameId: 3, url: "https://pay.example/frame", topUrl: "https://shop.test/checkout" }))!;
    assert.equal(other["frame_origin"], "https://pay.example");
  });

  it("http pages get no identity list", async () => {
    const s = service();
    const c = (await s.svc.context(fakePort(), { ...s.ctx, url: "http://shop.test/" }))!;
    assert.equal(c["https"], false);
    assert.deepEqual(c["identities"], []);
    assert.equal(s.calls.some(([m]) => m === "identities"), false);
  });
});

// ---------------------------------------------------------------------------------------------------

function stash(o: { offer?: unknown; paired?: boolean; captured?: unknown } = {}) {
  const calls: Array<[string, unknown]> = [];
  let offer: unknown = o.offer ?? { kind: "new", new_title: "Jan Kowalski", needs_country: false };
  const st = new IdentityStash({
    vault: {
      unlocked: () => true,
      paired: () => o.paired === true,
      identityCapture: async () => o.captured ?? { given_name: "Jan", family_name: "Kowalski", line1: "Długa 3", city: "Kraków", postal_code: "31-042", country: "" },
      identitySaveOffer: async (p) => {
        calls.push(["offer", p]);
        return offer;
      },
      saveIdentity: async (p) => {
        calls.push(["save", p]);
        return { item: { vault_id: V, item_id: I }, deviceState: "AQID" };
      },
      updateIdentity: async (p) => {
        calls.push(["update", p]);
        return { deviceState: "AQID" };
      },
      reauthenticate: async (p) => {
        calls.push(["reauth", p]);
        return null;
      },
    },
    now: () => 1_000,
    setTimer: () => 0,
    clearTimer: () => undefined,
  });
  return { st, calls, setOffer: (x: unknown) => (offer = x) };
}

const UPDATE = { kind: "update", new_title: "Jan", needs_country: false, update: { vault_id: V, item_id: I, title: "Home", sensitive: false, changes: [{ key: "address", mode: "replace", old: "a", new: "b" }, { key: "phone", mode: "add", new: "+48 1" }] } };

describe("identity: save stash", () => {
  it("nothing new → nothing kept; a new address waits for the owner; the country is asked", async () => {
    const a = stash({ offer: { kind: "none", new_title: "", needs_country: false } });
    assert.deepEqual(await a.st.capture(1, "https://shop.test/", null, { groups: [] }, 0, []), { kind: "none" });
    assert.equal(a.st.peek(1), null);
    const b = stash({ offer: { kind: "new", new_title: "Jan Kowalski", needs_country: true } });
    await b.st.capture(1, "https://shop.test/", null, { groups: [] }, 0, []);
    const v = b.st.peek(1)!;
    assert.equal(v.kind, "new");
    assert.equal(v.summary.address, "Długa 3, 31-042 Kraków");
    assert.equal(b.calls.some(([m]) => m === "save"), false, "never silent");
    await assert.rejects(b.st.commit(1, "new", [], null, null, null), /country_required/);
    await b.st.commit(1, "new", [], "PL", null, null);
    const save = b.calls.find(([m]) => m === "save")![1] as { captured: Record<string, string> };
    assert.equal(save.captured["country"], "PL");
    assert.equal(b.st.peek(1), null);
  });

  it("update: only the ticked changes; a changed offer writes nothing; sensitive needs the MP (standalone)", async () => {
    const a = stash({ offer: UPDATE, captured: { line1: "x", city: "y", postal_code: "00-001", country: "PL" } });
    await a.st.capture(1, "https://shop.test/", null, { groups: [] }, 0, []);
    await a.st.commit(1, "update", ["phone"], null, null, null);
    assert.deepEqual((a.calls.find(([m]) => m === "update")![1] as { accepted: string[] }).accepted, ["phone"]);
    const b = stash({ offer: UPDATE, captured: { line1: "x", city: "y", postal_code: "00-001", country: "PL" } });
    await b.st.capture(1, "https://shop.test/", null, { groups: [] }, 0, []);
    b.setOffer({ ...UPDATE, update: { ...UPDATE.update, item_id: I2 } });
    await assert.rejects(b.st.commit(1, "update", ["phone"], null, null, null), /save_changed/);
    assert.equal(b.calls.some(([m]) => m === "update"), false);
    const sens = { ...UPDATE, update: { ...UPDATE.update, sensitive: true } };
    const c = stash({ offer: sens, captured: { line1: "x", city: "y", postal_code: "00-001", country: "PL" } });
    await c.st.capture(1, "https://shop.test/", null, { groups: [] }, 0, []);
    assert.equal(c.st.peek(1)!.update!.sensitive, true);
    await assert.rejects(c.st.commit(1, "update", ["phone"], null, null, null), /reauth_required/);
    await c.st.commit(1, "update", ["phone"], null, [1, 2], null);
    assert.ok(c.calls.some(([m]) => m === "reauth"));
    // Paired: the daemon prompts; no MP here.
    const d = stash({ offer: sens, paired: true, captured: { line1: "x", city: "y", postal_code: "00-001", country: "PL" } });
    await d.st.capture(1, "https://shop.test/", null, { groups: [] }, 0, []);
    assert.equal(d.st.peek(1)!.update!.sensitive, false);
    await d.st.commit(1, "update", ["phone"], null, null, null);
    assert.equal(d.calls.some(([m]) => m === "reauth"), false);
  });

  it("a subframe capture's bar host is the top page's", async () => {
    const a = stash();
    await a.st.capture(1, "https://pay.example/frame", "https://shop.test/checkout", { groups: [] }, 0, []);
    assert.equal(a.st.peek(1)!.host, "shop.test");
  });
});

describe("identity: paired mapping (form-fill.md §11.8)", () => {
  it("maps the kinds and validates the answers", async () => {
    const sent: Array<[string, Record<string, unknown>]> = [];
    const deps = {
      request: async (t: string, f: Record<string, unknown>) => {
        sent.push([t, f]);
        if (t === "identities") return [row(I, "Home")];
        if (t === "identity_values") return { given_name: "Jan" };
        if (t === "identity_id_value") return { value: "AB123" };
        if (t === "identity_save_offer") return { kind: "new", new_title: "x", needs_country: false };
        return null;
      },
      activeTabUrl: async () => null,
      copyToClipboard: async () => null,
    };
    const u = { url: "https://shop.test/", topUrl: null };
    assert.equal(((await pairedVault(deps, "identities", u)) as unknown[]).length, 1);
    await pairedVault(deps, "identityValues", { vaultId: V, itemId: I, ...u });
    assert.deepEqual(await pairedVault(deps, "identityIdValue", { vaultId: V, itemId: I, field: "passport_no", ...u }), { value: "AB123" });
    await assert.rejects(pairedVault(deps, "identityIdValue", { vaultId: V, itemId: I, field: "city", ...u }), /bad_request/);
    await pairedVault(deps, "identitySaveOffer", { captured: { city: "X" }, ...u });
    await pairedVault(deps, "updateIdentity", { vaultId: V, itemId: I, captured: { city: "X" }, ...u, accepted: ["address"] });
    assert.deepEqual(
      sent.map(([t]) => t),
      ["identities", "identity_values", "identity_id_value", "identity_save_offer", "update_identity"],
    );
    assert.equal(sent[2]![1]["field"], "passport_no");
  });
});
