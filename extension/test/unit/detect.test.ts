import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { FieldType } from "../../src/content/classify.js";
import { BUDGET, ClassifyLimiter, WINDOW_MS } from "../../src/background/classify-limit.js";
import { FieldClasses, MAX_RECORD_JSON, parseClassification, signature } from "../../src/content/classify.js";
import { type Slot, codeRun, resolveTypes, usernameStep } from "../../src/content/detect.js";
import type { FieldRecord, PageRecord } from "../../src/content/form-record.js";

function s(inputType: string, o: Partial<Slot> = {}): Slot {
  return { inputType, autocomplete: "", visible: true, cls: null, ...o };
}

describe("detect: the classifier decides (form-fill.md §7.1)", () => {
  it("uses the classifier's types when every visible field has one", () => {
    const cls: FieldType[] = ["other", "username", "current_password"];
    assert.deepEqual(resolveTypes(cls.map((c, k) => s(k === 2 ? "password" : "text", { cls: c }))), cls);
  });

  it("attributes don't override the classifier", () => {
    const t = resolveTypes([s("text", { autocomplete: "username", cls: "other" }), s("password", { autocomplete: "one-time-code", cls: "current_password" })]);
    assert.deepEqual(t, ["other", "current_password"]);
  });

  it("invisible fields are other", () => {
    assert.deepEqual(resolveTypes([s("password", { visible: false }), s("password", { cls: "current_password" })]), ["other", "current_password"]);
  });
});

describe("detect: fallback before the classifier answers (form-fill.md §7.4)", () => {
  it("a lone password field and the nearest text field before it", () => {
    assert.deepEqual(resolveTypes([s("search"), s("email"), s("text"), s("password")]), ["other", "other", "username", "current_password"]);
  });

  it("several password fields: current, then new", () => {
    assert.deepEqual(resolveTypes([s("password"), s("password"), s("password")]), ["current_password", "new_password", "new_password"]);
  });

  it("standard autocomplete tokens", () => {
    assert.deepEqual(
      resolveTypes([s("text", { autocomplete: "email" }), s("password", { autocomplete: "new-password" }), s("password", { autocomplete: "new-password" })]),
      ["username", "new_password", "confirm_password"],
    );
    assert.deepEqual(resolveTypes([s("text", { autocomplete: "one-time-code" })]), ["otp"]);
    assert.deepEqual(resolveTypes([s("password", { autocomplete: "current-password" }), s("password")]), ["current_password", "new_password"]);
  });

  it("no words: a text field named otp is not a code without the classifier", () => {
    assert.deepEqual(resolveTypes([s("text", { autocomplete: "off" })]), ["other"]);
  });
});

function field(o: Partial<FieldRecord> = {}): FieldRecord {
  return { input_type: "text", label: "", label_source: "none", near: "", placeholder: "", aria: "", attrs: "", autocomplete: "", max_length: -1, numeric: false, rect: { x: 0, y: 0, w: 100, h: 30 }, visible: true, name: "", id: "", ...o };
}

describe("classify: answers", () => {
  const record: PageRecord = { groups: [{ form: true, headings: [], fields: [field(), field({ input_type: "password" })] }], buttons: [{ text: "Zaloguj", aria: "", kind: "submit", group: 0 }] };

  it("parses an answer that matches the record", () => {
    const c = parseClassification({ groups: [{ intent: "login", intent_score: 0.9, fields: [{ type: "username", score: 0.9 }, { type: "current_password", score: 0.9 }] }], submit: [true] }, record);
    assert.deepEqual(c, { groups: [{ intent: "login", fields: ["username", "current_password"], corrected: [false, false], ids: [null, null], identity: false, ccs: [null, null], card: false }], submit: [true] });
  });

  it("F2: carries the corrected flag (form-fill.md §10.3)", () => {
    const c = parseClassification({ groups: [{ intent: "login", fields: [{ type: "other", score: 1, corrected: true }, { type: "current_password", score: 0.9 }] }], submit: [true] }, record);
    assert.deepEqual(c?.groups[0]?.corrected, [true, false]);
  });

  it("refuses answers of another shape or size", () => {
    assert.equal(parseClassification({ groups: [], submit: [true] }, record), null);
    assert.equal(parseClassification({ groups: [{ intent: "login", fields: [{ type: "username" }] }], submit: [true] }, record), null);
    assert.equal(parseClassification({ groups: [{ intent: "nope", fields: [{ type: "username" }, { type: "otp" }] }], submit: [true] }, record), null);
    assert.equal(parseClassification({ groups: [{ intent: "login", fields: [{ type: "x" }, { type: "otp" }] }], submit: [true] }, record), null);
    assert.equal(parseClassification(null, record), null);
  });

  it("the signature ignores boxes (the core reads none)", () => {
    const moved: PageRecord = { ...record, groups: [{ ...record.groups[0]!, fields: record.groups[0]!.fields.map((f) => ({ ...f, rect: { x: 5, y: 500, w: 100, h: 30 } })) }] };
    assert.equal(signature(moved), signature(record));
    const relabelled: PageRecord = { ...record, groups: [{ ...record.groups[0]!, fields: [field({ label: "Login" }), field({ input_type: "password" })] }] };
    assert.notEqual(signature(relabelled), signature(record));
  });
});

describe("classify: the cache (review F1-1, F1-2)", () => {
  // A minimal stand-in for an input: the cache only keys on the object and reads `type`.
  const input = (type: string): HTMLInputElement => ({ type }) as unknown as HTMLInputElement;
  const scanOf = (inputs: HTMLInputElement[], labels: string[]) => ({
    record: { groups: [{ form: true, headings: [], fields: inputs.map((i, k) => field({ input_type: i.type, label: labels[k] ?? "" })) }], buttons: [] },
    inputs: [inputs],
    buttons: [],
  });
  const answer = (types: string[]) => ({ groups: [{ intent: "login", fields: types.map((type) => ({ type })) }], submit: [] });

  it("drops an answer older than the newest one applied", async () => {
    const resolvers: Array<(v: unknown) => void> = [];
    const c = new FieldClasses(() => new Promise((r) => resolvers.push(r)));
    const pw = input("password");
    const a = c.refresh(scanOf([pw], ["Hasło"]));
    const b = c.refresh(scanOf([pw], ["Kod SMS"]));
    resolvers[1]!(answer(["otp"]));
    assert.equal(await b, true);
    resolvers[0]!(answer(["current_password"]));
    assert.equal(await a, false, "the older answer is dropped");
    assert.equal(c.typeOf(pw), "otp");
  });

  it("F2: a fill's answer can't be replaced by an ordinary one that lands first, and isn't cached", async () => {
    const pending: Array<(v: unknown) => void> = [];
    const c = new FieldClasses(() => new Promise((r) => pending.push(r)));
    const u = input("text");
    const scan = scanOf([u], ["Login"]);
    const forFill = c.refresh(scan, { fillId: "00112233445566778899aabbccddeeff" });
    const ordinary = c.refresh(scan, { force: true });
    pending[1]!(answer(["username"]));
    assert.equal(await ordinary, false, "dropped while the fill's is pending");
    pending[0]!(answer(["other"]));
    assert.equal(await forFill, true);
    assert.equal(c.typeOf(u), "other", "the fill's item's answer");
    const again = c.refresh(scan);
    assert.equal(pending.length, 3, "not cached as the record's answer");
    pending[2]!(answer(["username"]));
    assert.equal(await again, true);
    const failed = c.refresh(scan, { fillId: "00112233445566778899aabbccddeeff" });
    pending[3]!(null);
    assert.equal(await failed, false, "no answer: the fill refuses");
  });

  it("forgets a field's answer when the page changes its type", async () => {
    const c = new FieldClasses(async () => answer(["current_password"]));
    const pw = input("password");
    await c.refresh(scanOf([pw], ["Hasło"]));
    assert.equal(c.typeOf(pw), "current_password");
    (pw as { type: string }).type = "text";
    assert.equal(c.typeOf(pw), null);
  });

  it("doesn't send a record that is too large, or an unchanged one", async () => {
    let asked = 0;
    const c = new FieldClasses(async () => {
      asked++;
      return answer(["other"]);
    });
    const i = input("text");
    assert.equal(await c.refresh(scanOf([i], ["x".repeat(MAX_RECORD_JSON)])), false);
    assert.equal(asked, 0);
    assert.equal(await c.refresh(scanOf([i], ["Login"])), true);
    assert.equal(await c.refresh(scanOf([i], ["Login"])), false);
    assert.equal(asked, 1);
  });
});

describe("worker: classify limits (review F1-4)", () => {
  it("one request in flight per document, a budget per tab", async () => {
    let now = 0;
    const l = new ClassifyLimiter(() => now);
    let release!: () => void;
    const first = l.run("doc1", 1, () => new Promise<void>((r) => (release = r)));
    await assert.rejects(l.run("doc1", 1, async () => undefined), /busy/);
    release();
    await first;
    for (let k = 1; k < BUDGET; k++) await l.run(`d${k}`, 1, async () => undefined);
    await assert.rejects(l.run("other", 1, async () => undefined), /busy/);
    await l.run("other", 2, async () => undefined);
    now += WINDOW_MS;
    await l.run("later", 1, async () => undefined);
  });
});

describe("identifier-only step of a multi-step login (form-fill.md §7.1)", () => {
  it("only a classified sign-in group with a username and no password field", () => {
    assert.equal(usernameStep(["other", "username"], "login", true), 1);
    assert.equal(usernameStep(["username"], "login", false), -1, "never on the fallback");
    for (const intent of ["signup", "other", "otp_step", "change_password", null] as const) {
      assert.equal(usernameStep(["username"], intent, true), -1, String(intent));
    }
    assert.equal(usernameStep(["username", "current_password"], "login", true), -1, "a full login is a login");
    assert.equal(usernameStep(["username", "new_password"], "login", true), -1);
    assert.equal(usernameStep(["other"], "login", true), -1);
  });

});

describe("a code typed one digit per box (form-fill.md §7.1)", () => {
  const boxes = ["a", "b", "c", "d", "e", "f"];
  it("starts at the user's box when the code fits after it, else at the first", () => {
    assert.deepEqual(codeRun(boxes, 0, 6), boxes);
    assert.deepEqual(codeRun(boxes, 2, 6), boxes);
    assert.deepEqual(codeRun(boxes, -1, 6), boxes);
    assert.deepEqual(codeRun([...boxes, "g", "h"], 2, 6), ["c", "d", "e", "f", "g", "h"]);
  });
  it("one field takes the whole code; too few boxes take nothing", () => {
    assert.deepEqual(codeRun(["a"], 0, 6), ["a"]);
    assert.deepEqual(codeRun([], -1, 6), []);
    assert.deepEqual(codeRun(boxes, 0, 8), []);
  });
});
