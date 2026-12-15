// Review "Phase 4 passkey review C" (docs/spec/review/phase4-passkeys-c.md): regression tests over the
// service worker's PasskeyFlow with fake deps, and the pure helpers of the fixes. Each started as the
// reviewer's proof of a weakness (or covers the part the browser test can't reach) and now asserts
// the fixed behaviour.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { CANCEL_LIMIT, CANCEL_WINDOW_MS, PasskeyFlow, type PasskeyDeps, frameChain, inForeground, precheck } from "../../src/background/passkey.js";
import type { Caller } from "../../src/background/senders.js";
import { isFencedFrame, readAncestorOrigins } from "../../src/passkey/protocol.js";
import { creationOptionsToJSON, requestOptionsToJSON, snapshotCreation, snapshotRequest } from "../../src/passkey/serialize.js";
import { ARM_DELAY_MS, Arming, displayText } from "../../src/passkey/ui-guard.js";

const TOKEN = "0123456789abcdef0123456789abcdef";
const PRE = {
  rp_id: "example.com",
  rp_name: "Example",
  user_name: "alex",
  user_display_name: "Alex",
  uv_required: false,
  excluded: false,
  target: { action: "new", vaults: null },
};
const CREATE_OPTS = '{"rp":{"id":"example.com"},"user":{"id":"AQ","name":"alex"},"challenge":"AQ","pubKeyCredParams":[{"type":"public-key","alg":-7}]}';

function setup() {
  const prepares: Array<() => void> = [];
  const commits: string[] = [];
  const discards: string[] = [];
  const s = { foreground: true, now: 0, locks: 0, failPrepare: null as string | null };
  let n = 0;
  const deps: PasskeyDeps = {
    vault: async (method, params) => {
      const p = params as Record<string, unknown>;
      if (method === "passkeyCreatePreflight") return PRE;
      if (method === "passkeyCreatePrepare") {
        if (s.failPrepare !== null) throw new Error(s.failPrepare);
        await new Promise<void>((r) => prepares.push(r));
        return null;
      }
      if (method === "passkeyCreateCommit") {
        commits.push(String(p["requestId"]));
        return { result: { credential: { id: "AQ" }, vault_id: "dmF1bHQ", item_id: "aXRlbQ" }, deviceState: "ZGV2" };
      }
      if (method === "passkeyCreateDiscard") {
        discards.push(String(p["requestId"]));
        return null;
      }
      throw new Error("unexpected");
    },
    sessionState: () => "unlocked",
    openWindow: async () => ({ windowId: 101, tabId: 201 }),
    closeWindow: async () => undefined,
    persistDeviceState: async () => undefined,
    randomToken: () => TOKEN.slice(0, 31) + String(n++ % 10),
    setTimer: () => 1,
    clearTimer: () => undefined,
    lockNow: async () => {
      s.locks++;
    },
    tabState: async () => ({ active: s.foreground, windowFocused: s.foreground, windowState: "normal" }),
    now: () => s.now,
  };
  return { flow: new PasskeyFlow(deps), prepares, commits, discards, s };
}

const content = (tabId = 7): Caller => ({
  kind: "content",
  tabId,
  frameId: 0,
  documentId: "AABBCCDDEEFF00112233445566778899",
  url: "https://login.example.com/x",
  topUrl: "https://login.example.com/x",
});
const win: Caller = { kind: "page", page: "passkey", tabId: 201 };
const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 0));
const create = { type: "passkey.request", op: "create", optionsJson: CREATE_OPTS, delegated: false, ancestors: [] };
const answer = (token: string, a = "confirm", mp: string | null = null) => ({ type: "passkey.answer", token, answer: a, choice: null, mp, vaultId: null });
const result = async (p: Promise<unknown> | null): Promise<unknown> => ((await p) as { result: unknown }).result;

async function opened(f: ReturnType<typeof setup>) {
  const pageSide = f.flow.route(create, content())!;
  await tick();
  await tick();
  const token = `${TOKEN.slice(0, 31)}0`;
  await f.flow.route({ type: "passkey.prompt", token }, win);
  return { pageSide, token };
}

describe("review P4C-4 (PasskeyFlow)", () => {
  it("the page's abort during the confirmed create: AbortError for the page, a credential in the vault", async () => {
    // Fixed: the abort ends the request before the commit; the prepared passkey is discarded and
    // never committed.
    const f = setup();
    const { pageSide, token } = await opened(f);
    const confirm = f.flow.route(answer(token), win)!;
    await tick();
    assert.equal(f.prepares.length, 1, "the WASM prepare is running");
    await f.flow.route({ type: "passkey.abort" }, content());
    assert.deepEqual(await result(pageSide), { action: "error", name: "AbortError" });
    f.prepares[0]!();
    assert.deepEqual(await confirm, { ok: false, error: "no_request" });
    assert.deepEqual(f.commits, [], "never committed");
    assert.ok(f.discards.includes(token), "the prepared passkey is discarded");
  });

  it("two confirms for one token while the first runs: two credentials made", async () => {
    // Fixed: the second confirm joins the first; one prepare, one commit, the same answer.
    const f = setup();
    const { pageSide, token } = await opened(f);
    const c1 = f.flow.route(answer(token), win)!;
    const c2 = f.flow.route(answer(token), win)!;
    await tick();
    assert.equal(f.prepares.length, 1, "one prepare reached the vault");
    f.prepares.forEach((g) => g());
    const [a, b] = await Promise.all([c1, c2]);
    assert.deepEqual(a, { ok: true, result: { done: true } });
    assert.deepEqual(b, a);
    assert.deepEqual(await result(pageSide), { action: "credential", credentialJson: '{"id":"AQ"}' });
    assert.deepEqual(f.commits, [token], "one credential");
  });
});

describe("review P4C-3 (PasskeyFlow)", () => {
  it("the third wrong MP in the confirm window locks the vault", async () => {
    const f = setup();
    const { pageSide, token } = await opened(f);
    f.s.failPrepare = "invalid_credentials";
    assert.deepEqual(await f.flow.route(answer(token, "confirm", "x"), win), { ok: false, error: "invalid_credentials" });
    assert.equal(f.s.locks, 0);
    f.s.failPrepare = "reauth_locked";
    assert.deepEqual(await f.flow.route(answer(token, "confirm", "y"), win), { ok: false, error: "reauth_locked" });
    assert.equal(f.s.locks, 1, "locked");
    assert.deepEqual(await result(pageSide), { action: "error", name: "NotAllowedError" });
  });
});

describe("review P4C-2 (request gating)", () => {
  it("refuses a tab that isn't the active tab of a focused, not minimised window", async () => {
    assert.equal(inForeground({ active: true, windowFocused: true, windowState: "normal" }), true);
    assert.equal(inForeground({ active: false, windowFocused: true, windowState: "normal" }), false, "background tab");
    assert.equal(inForeground({ active: true, windowFocused: false, windowState: "normal" }), false, "unfocused window");
    assert.equal(inForeground({ active: true, windowFocused: true, windowState: "minimized" }), false);
    assert.equal(inForeground(null), false, "gone");
    const f = setup();
    f.s.foreground = false;
    assert.deepEqual(await result(f.flow.route(create, content())), { action: "error", name: "NotAllowedError" });
  });

  it("a third cancelled request within 60 s refuses the tab for 60 s", async () => {
    const f = setup();
    for (let i = 0; i < CANCEL_LIMIT; i++) {
      const p = f.flow.route(create, content());
      await tick();
      await tick();
      f.flow.onWindowRemoved(101);
      assert.deepEqual(await result(p), { action: "error", name: "NotAllowedError" });
      f.s.now += 1_000;
    }
    assert.deepEqual(await result(f.flow.route(create, content())), { action: "error", name: "NotAllowedError" }, "blocked at once");
    // Other tabs aren't affected.
    const other = f.flow.route(create, content(8));
    await tick();
    await tick();
    f.flow.onLock();
    assert.deepEqual(await result(other), { action: "error", name: "NotAllowedError" });
    f.s.now += CANCEL_WINDOW_MS;
    // After the cooldown the tab gets a window again (a lock ends it).
    const again = f.flow.route(create, content());
    await tick();
    await tick();
    const prompt = await f.flow.route({ type: "passkey.prompt", token: `${TOKEN.slice(0, 31)}${3 + 1}` }, win);
    assert.equal((prompt as { ok: boolean }).ok, true, "a window is open for the tab again");
    f.flow.onLock();
    assert.deepEqual(await result(again), { action: "error", name: "NotAllowedError" });
  });

  it("the window's buttons arm only after 600 ms focused and visible, and disarm on blur", () => {
    const a = new Arming();
    assert.equal(a.update(0, true), false);
    assert.equal(a.update(ARM_DELAY_MS - 1, true), false);
    assert.equal(a.update(ARM_DELAY_MS, true), true);
    assert.equal(a.update(ARM_DELAY_MS + 10, false), false, "blur");
    assert.equal(a.update(ARM_DELAY_MS + 20, true), false, "re-armed from the refocus");
    assert.equal(a.update(2 * ARM_DELAY_MS + 20, true), true);
  });
});

describe("review P4C-1 (no oracle)", () => {
  it("the options are read once into a plain snapshot that both paths use", () => {
    let reads = 0;
    const pk = {
      rpId: "example.com",
      allowCredentials: [{ type: "public-key", id: new Uint8Array([1, 2]) }],
      get challenge() {
        reads++;
        return new Uint8Array([9]);
      },
      extensions: { credProps: true, prf: { eval: { first: new Uint8Array([3]) } } },
    };
    const snap = snapshotRequest(pk);
    assert.equal(reads, 1);
    // The JSON and a later native call read only the snapshot.
    JSON.parse(requestOptionsToJSON(snap));
    JSON.parse(requestOptionsToJSON(snap));
    assert.equal(reads, 1);
    assert.ok(snap["challenge"] instanceof ArrayBuffer);
    assert.deepEqual(snap["extensions"], { credProps: true, prf: { eval: { first: new Uint8Array([3]).buffer } } }, "extensions kept for the browser");
    const c = snapshotCreation({
      rp: { id: "example.com", name: { toString: () => "Example" } },
      user: { id: new Uint8Array([1]), name: "alex" },
      challenge: new Uint8Array([1]),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { requireResidentKey: 1 },
    });
    assert.deepEqual(c["rp"], { id: "example.com", name: "Example" }, "strings converted once");
    assert.deepEqual(c["authenticatorSelection"], { requireResidentKey: true });
    JSON.parse(creationOptionsToJSON(c));
  });

  it("native vs window is decided from vault-independent facts only", () => {
    assert.deepEqual(precheck("get", '{"challenge":"AQ"}', "login.example.com"), { rpId: "login.example.com" });
    assert.deepEqual(precheck("get", '{"challenge":"AQ","rpId":"Example.COM"}', "login.example.com"), { rpId: "example.com" });
    assert.deepEqual(precheck("get", '{"challenge":"AQ","rpId":"bücher.example"}', "shop.xn--bcher-kva.example"), { rpId: "xn--bcher-kva.example" });
    for (const rp of ["other.test", "evil-example.com", "example.com:443", "example.com.", "127.0.0.1", "com", "a/b"]) {
      assert.equal(precheck("get", JSON.stringify({ challenge: "AQ", rpId: rp }), "login.example.com"), null, rp);
    }
    assert.equal(precheck("create", CREATE_OPTS, "login.example.com")?.rpId, "example.com");
    const c = JSON.parse(CREATE_OPTS) as Record<string, unknown>;
    assert.equal(precheck("create", JSON.stringify({ ...c, pubKeyCredParams: [{ type: "public-key", alg: -257 }] }), "login.example.com"), null, "no ES256");
    assert.equal(precheck("create", JSON.stringify({ ...c, authenticatorSelection: { authenticatorAttachment: "cross-platform" } }), "login.example.com"), null, "security key");
    assert.equal(precheck("get", "not json", "login.example.com"), null);
  });
});

describe("review P4C-6 (the frame chain)", () => {
  it("cross-origin over every ancestor; the chain must end at the browser's top origin", () => {
    assert.deepEqual(frameChain("https://a.example/f", null, []), { origin: "https://a.example", topOrigin: null, crossOrigin: false });
    assert.equal(frameChain("https://a.example/f", null, ["https://a.example"]), null, "the top page has no ancestors");
    assert.deepEqual(frameChain("https://a.example/f", "https://a.example/", ["https://a.example"]), { origin: "https://a.example", topOrigin: "https://a.example", crossOrigin: false });
    // A → B → A
    assert.deepEqual(frameChain("https://a.example/f", "https://a.example/", ["https://b.example", "https://a.example"]), {
      origin: "https://a.example",
      topOrigin: "https://a.example",
      crossOrigin: true,
    });
    assert.equal(frameChain("https://a.example/f", "https://a.example/", ["null", "https://a.example"])!.crossOrigin, true, "masked ancestor");
    assert.equal(frameChain("https://a.example/f", "https://a.example/", ["https://a.example", "null"])!.crossOrigin, true, "masked top");
    assert.equal(frameChain("https://a.example/f", "https://a.example/", ["https://evil.example"]), null, "the chain doesn't end at the browser's top");
    assert.equal(frameChain("https://a.example/f", "https://a.example/", []), null, "a subframe without its chain");
  });

  it("reads ancestorOrigins in the isolated world and detects fenced frames", () => {
    const list = (xs: string[]) => ({ ancestorOrigins: { length: xs.length, item: (i: number) => xs[i] ?? null } });
    assert.deepEqual(readAncestorOrigins(list(["https://b.example", "https://a.example"])), ["https://b.example", "https://a.example"]);
    assert.deepEqual(readAncestorOrigins(list([])), []);
    assert.equal(readAncestorOrigins({}), null, "no API: the browser answers");
    assert.equal(readAncestorOrigins(list(Array<string>(40).fill("https://a.example"))), null, "too deep");
    assert.equal(isFencedFrame({ fence: {} }), true);
    assert.equal(isFencedFrame({ fence: null }), false);
    assert.equal(isFencedFrame({}), false);
  });
});

describe("review P4C concern C2 (page-controlled text)", () => {
  it("strips controls, bidi and zero-width characters and caps the length", () => {
    assert.equal(displayText("alex‮gnp.exe"), "alexgnp.exe");
    assert.equal(displayText("a​b\u0000c\nd"), "abc d");
    assert.equal(displayText("x".repeat(100), 10), `${"x".repeat(9)}…`);
    assert.equal(displayText("  PayPal  "), "PayPal");
  });
});
