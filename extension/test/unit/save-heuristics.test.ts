import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { type FieldInfo, isSubmitLike, pickCredentials } from "../../src/content/save-heuristics.js";

function f(kind: FieldInfo["kind"], value: string, o: Partial<FieldInfo> = {}): FieldInfo {
  return { kind, value, autocomplete: "", role: null, shown: true, filledUnchanged: false, ...o };
}

describe("save capture heuristics", () => {
  it("a plain login: nearest text field before the password", () => {
    const r = pickCredentials([f("text", "search me", { shown: false }), f("text", "alice@example.test"), f("password", "pw-1")]);
    assert.deepEqual(r, { username: "alice@example.test", password: "pw-1", kind: "login" });
  });

  it("prefers autocomplete=username, also a hidden one", () => {
    const r = pickCredentials([
      f("text", "other"),
      f("hidden-username", "bob", { autocomplete: "username", shown: false }),
      f("text", "remember"),
      f("password", "pw"),
    ]);
    assert.equal(r?.username, "bob");
  });

  it("no password typed: nothing", () => {
    assert.equal(pickCredentials([f("text", "alice"), f("password", "")]), null);
    assert.equal(pickCredentials([f("text", "alice")]), null);
  });

  it("hidden password fields don't count", () => {
    assert.equal(pickCredentials([f("text", "alice"), f("password", "x", { shown: false })]), null);
  });

  it("an unchanged vault fill: nothing", () => {
    assert.equal(pickCredentials([f("text", "alice"), f("password", "pw", { filledUnchanged: true })]), null);
  });

  it("sign-up with confirm", () => {
    const r = pickCredentials([f("text", "carol"), f("password", "n1"), f("password", "n1")]);
    assert.deepEqual(r, { username: "carol", password: "n1", kind: "signup" });
  });

  it("change: current, new, confirm by position", () => {
    const r = pickCredentials([f("password", "old"), f("password", "new"), f("password", "new")]);
    assert.deepEqual(r, { username: "", password: "new", kind: "change" });
  });

  it("change: marked by autocomplete, in any order", () => {
    const r = pickCredentials([
      f("password", "new", { autocomplete: "new-password" }),
      f("password", "old", { autocomplete: "current-password" }),
      f("password", "new", { autocomplete: "new-password" }),
    ]);
    assert.deepEqual(r, { username: "", password: "new", kind: "change" });
  });

  it("change: typed by the classifier (labels, not attributes), in any order", () => {
    const r = pickCredentials([
      f("text", "dave", { role: "username" }),
      f("password", "new", { role: "new_password", autocomplete: "current-password" }),
      f("password", "old", { role: "current_password", autocomplete: "new-password" }),
      f("password", "new", { role: "confirm_password" }),
    ]);
    assert.deepEqual(r, { username: "dave", password: "new", kind: "change" });
  });

  it("the classifier's username beats the nearest text field and autocomplete", () => {
    const r = pickCredentials([
      f("text", "client-42", { role: "username" }),
      f("text", "nick", { autocomplete: "username", role: "other" }),
      f("text", "promo", { role: "other" }),
      f("password", "pw", { role: "current_password" }),
    ]);
    assert.deepEqual(r, { username: "client-42", password: "pw", kind: "login" });
  });

  it("sign-up typed by the classifier: new + confirm", () => {
    const r = pickCredentials([f("text", "e@x.test", { role: "username" }), f("password", "s", { role: "new_password" }), f("password", "s", { role: "confirm_password" })]);
    assert.deepEqual(r, { username: "e@x.test", password: "s", kind: "signup" });
  });

  it("new and confirm disagree: nothing", () => {
    assert.equal(pickCredentials([f("password", "old"), f("password", "a", { autocomplete: "new-password" }), f("password", "b", { autocomplete: "new-password" })]), null);
    assert.equal(pickCredentials([f("password", "a"), f("password", "b"), f("password", "c")]), null);
  });

  it("current + new without confirm, unmarked", () => {
    assert.deepEqual(pickCredentials([f("password", "a"), f("password", "b")]), { username: "", password: "b", kind: "change" });
  });

  it("single new-password field = sign-up", () => {
    assert.equal(pickCredentials([f("text", "e"), f("password", "p", { autocomplete: "new-password" })])?.kind, "signup");
  });

  it("submit-like controls", () => {
    // `submitText`: the core's verdict on the element's text (form-fill.md §7.5); null = unknown.
    const c = (o: Partial<Parameters<typeof isSubmitLike>[0]>) => isSubmitLike({ tag: "button", type: "", role: "", inForm: false, submitText: null, ...o });
    assert.ok(c({ type: "submit" }));
    assert.ok(c({ inForm: true }));
    assert.ok(!c({ type: "reset", inForm: true }));
    assert.ok(c({ type: "button", submitText: true }));
    assert.ok(!c({ type: "button", submitText: false }));
    assert.ok(!c({ type: "button" }), "unknown text: structure only");
    assert.ok(c({ tag: "input", type: "submit" }));
    assert.ok(!c({ tag: "input", type: "button", submitText: false }));
    assert.ok(c({ tag: "div", role: "button", submitText: true }));
    assert.ok(!c({ tag: "div", role: "", submitText: true }));
    assert.ok(c({ tag: "a", submitText: true }));
  });
});
