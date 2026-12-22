import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { describe, it } from "node:test";
import type { Sender } from "../../src/platform/index.js";
import { CONTENT_ALLOWED, PAGE_ALLOWED, classifyPort, classifySender } from "../../src/background/senders.js";

const ID = "abcdefghijklmnopabcdefghijklmnop";
const ORIGIN = `chrome-extension://${ID}`;
const own = { id: ID, origin: ORIGIN };
const PORTS = { offscreen: "pvault-offscreen", inline: "pvault-inline" };

function sender(p: Partial<Sender>): Sender {
  return {
    id: undefined,
    origin: undefined,
    url: undefined,
    tabId: undefined,
    tabUrl: undefined,
    frameId: undefined,
    documentId: undefined,
    documentLifecycle: undefined,
    ...p,
  };
}

describe("classifySender: extension pages", () => {
  it("recognises the popup and the setup tab by origin, id and path", () => {
    assert.deepEqual(classifySender(sender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/popup.html` }), own), {
      kind: "page",
      page: "popup",
      tabId: undefined,
    });
    assert.deepEqual(classifySender(sender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/pages/setup.html?x`, tabId: 4, frameId: 0 }), own), {
      kind: "page",
      page: "setup",
      tabId: 4,
    });
  });

  it("refuses another extension, a wrong origin, unknown pages and pages in the wrong place", () => {
    const other = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert.equal(classifySender(sender({ id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", origin: other, url: `${other}/popup.html` }), own), null);
    // Our id but someone else's origin claiming to be a page: treated as a content script, which needs a tab.
    assert.equal(classifySender(sender({ id: ID, origin: other, url: `${other}/popup.html` }), own), null);
    assert.equal(classifySender(sender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/offscreen.html` }), own), null);
    assert.equal(classifySender(sender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/inline.html`, tabId: 1, frameId: 3, documentId: "D" }), own), null);
    assert.deepEqual(classifySender(sender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/popup.html`, tabId: 2 }), own), { kind: "page", page: "popup", tabId: 2 });
    assert.equal(classifySender(sender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/pages/setup.html` }), own), null);
    assert.equal(classifySender(sender({ id: ID, origin: ORIGIN }), own), null);
    assert.equal(classifySender(sender({ id: ID, origin: ORIGIN, url: `${other}/popup.html` }), own), null);
  });
});

describe("classifySender: content scripts", () => {
  const base = { id: ID, origin: "https://login.example", url: "https://login.example/signin", tabId: 7, frameId: 0, documentId: "DOC1", tabUrl: "https://login.example/signin" };

  it("takes the frame URL and top URL from the browser's sender", () => {
    assert.deepEqual(classifySender(sender(base), own), {
      kind: "content",
      tabId: 7,
      frameId: 0,
      documentId: "DOC1",
      url: "https://login.example/signin",
      topUrl: "https://login.example/signin",
    });
  });

  it("needs tab, frame, document and an http(s) URL", () => {
    assert.equal(classifySender(sender({ ...base, tabId: undefined }), own), null);
    assert.equal(classifySender(sender({ ...base, frameId: undefined }), own), null);
    assert.equal(classifySender(sender({ ...base, documentId: undefined }), own), null);
    assert.equal(classifySender(sender({ ...base, url: undefined }), own), null);
    assert.equal(classifySender(sender({ ...base, url: "file:///etc/passwd", origin: undefined }), own), null);
    assert.equal(classifySender(sender({ ...base, id: "x" }), own), null);
  });

  it("refuses an origin that disagrees with the URL, and inactive documents", () => {
    assert.equal(classifySender(sender({ ...base, origin: "https://evil.example" }), own), null);
    assert.equal(classifySender(sender({ ...base, documentLifecycle: "prerender" }), own), null);
    assert.ok(classifySender(sender({ ...base, documentLifecycle: "active" }), own));
  });
});

describe("allow lists", () => {
  it("content scripts can only ask about their own frame", () => {
    assert.deepEqual([...CONTENT_ALLOWED].sort(), ["content.cardCapture", "content.cardPopout", "content.classify", "content.fillAck", "content.fillState", "content.identityCapture", "content.inlineOpen", "content.recipeForm", "content.rotationForm", "content.saveBarOpen", "content.saveCapture", "content.savePending"]);
  });
  // A request missing from the list fails as `not_allowed`, which several panels show as nothing at all.
  it("every request the popup's code sends is allowed for the popup", () => {
    const sent = new Set<string>();
    for (const f of readdirSync("src/popup").filter((n) => n.endsWith(".ts"))) {
      for (const m of readFileSync(`src/popup/${f}`, "utf8").matchAll(/(?:request|act)\(\{ type: "([a-zA-Z.]+)"/g)) sent.add(m[1] ?? "");
    }
    assert.ok(sent.size > 30, String(sent.size));
    const allowed = PAGE_ALLOWED.popup as readonly string[];
    assert.deepEqual([...sent].filter((t) => !allowed.includes(t)), []);
  });
  it("only the setup tab enrols; only the popup reads the vault", () => {
    assert.ok(PAGE_ALLOWED.setup.includes("enrol.begin"));
    assert.ok(!PAGE_ALLOWED.popup.includes("enrol.begin"));
    assert.ok(!PAGE_ALLOWED.setup.includes("vault.copy"));
    assert.ok(!PAGE_ALLOWED.setup.includes("tab.matches"));
    // D65: the pairing code is shown only in the setup tab; the popup can't start a pairing.
    for (const t of ["pair.begin", "pair.wait", "pair.cancel"] as const) {
      assert.ok(PAGE_ALLOWED.setup.includes(t));
      assert.ok(!PAGE_ALLOWED.popup.includes(t));
      assert.ok(!PAGE_ALLOWED.passkey.includes(t));
    }
    assert.ok(PAGE_ALLOWED.popup.includes("unlock.desktop") && PAGE_ALLOWED.popup.includes("unpair"));
    // Design v3 popup: "Clear now" and "Open desktop app" are popup-only.
    for (const t of ["clipboard.clear", "desktop.open"] as const) {
      assert.ok(PAGE_ALLOWED.popup.includes(t), t);
      assert.ok(!PAGE_ALLOWED.setup.includes(t), t);
    }
    assert.deepEqual(PAGE_ALLOWED.passkey, ["state.get"]);
    // Keyless mode: the approval code lives in the setup tab only; the action banners in the popup.
    for (const t of ["enrol.approvalState", "enrol.finishApproved"] as const) {
      assert.ok(PAGE_ALLOWED.setup.includes(t), t);
      assert.ok(!PAGE_ALLOWED.popup.includes(t), t);
    }
    assert.ok(PAGE_ALLOWED.popup.includes("account.actions"));
    assert.ok(!PAGE_ALLOWED.setup.includes("account.actions"));
    // IP-9 L7: the setup page asks whether the build allows keyless mode (wording only).
    assert.ok(PAGE_ALLOWED.setup.includes("build.keyless"));
  });
});

describe("classifyPort", () => {
  it("accepts the offscreen document only from offscreen.html without a tab", () => {
    assert.equal(classifyPort("pvault-offscreen", sender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/offscreen.html` }), own, PORTS), "offscreen");
    assert.equal(classifyPort("pvault-offscreen", sender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/popup.html` }), own, PORTS), null);
    assert.equal(classifyPort("pvault-offscreen", sender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/offscreen.html`, tabId: 1 }), own, PORTS), null);
    assert.equal(classifyPort("pvault-offscreen", sender({ id: ID, origin: "https://x.example", url: "https://x.example/offscreen.html", tabId: 1, frameId: 0, documentId: "D" }), own, PORTS), null);
  });

  it("accepts the inline iframe (dynamic URL) only inside a tab", () => {
    const dyn = "chrome-extension://0f1e2d3c-aaaa-bbbb-cccc-000000000000";
    const s = sender({ id: ID, origin: dyn, url: `${dyn}/inline.html`, tabId: 3, frameId: 9, documentId: "D9" });
    assert.equal(classifyPort("pvault-inline", s, own, PORTS), "inline");
    assert.equal(classifyPort("pvault-inline", { ...s, tabId: undefined }, own, PORTS), null);
    assert.equal(classifyPort("pvault-inline", { ...s, url: "https://evil.example/inline.html", origin: "https://evil.example" }, own, PORTS), null);
    assert.equal(classifyPort("pvault-inline", { ...s, id: "other" }, own, PORTS), null);
    assert.equal(classifyPort("whatever", s, own, PORTS), null);
  });
});
