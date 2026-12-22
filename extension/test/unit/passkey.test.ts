import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { PASSKEY_TIMEOUT_MS, PasskeyFlow, type PasskeyDeps, parseCreatePreflight, parseGetCandidates } from "../../src/background/passkey.js";
import { type Caller, classifySender } from "../../src/background/senders.js";
import {
  type Outcome,
  parseOutcome,
  parsePasskeyContentRequest,
  parsePasskeyPageRequest,
  parsePromptView,
  parseShimAbort,
  parseShimReply,
  parseShimRequest,
  policyAllows,
} from "../../src/passkey/protocol.js";
import { bufferToB64Url, creationOptionsToJSON, credentialFromJSON, requestOptionsToJSON } from "../../src/passkey/serialize.js";
import type { Sender } from "../../src/platform/index.js";
import type { SessionStateName } from "../../src/shared/messages.js";
import { isServerOrigin, serverOrigin } from "../../src/shared/server-origin.js";

const TOKEN = "0123456789abcdef0123456789abcdef";

describe("passkey protocol: shim ↔ isolated content script", () => {
  it("accepts well-formed requests only", () => {
    assert.deepEqual(parseShimRequest({ id: 1, op: "create", options: "{}" }), { id: 1, op: "create", options: "{}" });
    for (const bad of [
      null,
      "x",
      { id: 0, op: "get", options: "{}" },
      { id: 1.5, op: "get", options: "{}" },
      { id: 1, op: "delete", options: "{}" },
      { id: 1, op: "get", options: "" },
      { id: 1, op: "get", options: "x".repeat(64 * 1024 + 1) },
      { id: 1, op: "get", options: "{}", origin: "https://evil.example" },
    ]) {
      assert.equal(parseShimRequest(bad), null, JSON.stringify(bad)?.slice(0, 80));
    }
    assert.deepEqual(parseShimAbort({ id: 3, abort: true }), { id: 3, abort: true });
    assert.equal(parseShimAbort({ id: 3, abort: 1 }), null);
  });

  it("parses outcomes and replies", () => {
    assert.deepEqual(parseOutcome({ action: "native" }), { action: "native" });
    assert.deepEqual(parseOutcome({ action: "error", name: "InvalidStateError" }), { action: "error", name: "InvalidStateError" });
    assert.equal(parseOutcome({ action: "error", name: "SecurityError" }), null);
    assert.equal(parseOutcome({ action: "native", extra: 1 }), null);
    assert.equal(parseOutcome({ action: "credential", credentialJson: "" }), null);
    assert.deepEqual(parseShimReply({ id: 2, action: "credential", credentialJson: "{}" }), { id: 2, action: "credential", credentialJson: "{}" });
    assert.equal(parseShimReply({ action: "native" }), null);
  });

  it("content → worker: the options and the delegation flag, nothing about the page", () => {
    const r = { type: "passkey.request", op: "get", optionsJson: "{}", delegated: false, ancestors: ["https://a.example"] };
    assert.deepEqual(parsePasskeyContentRequest(r), r);
    assert.equal(parsePasskeyContentRequest({ ...r, url: "https://x" }), null);
    assert.equal(parsePasskeyContentRequest({ ...r, delegated: "yes" }), null);
    assert.equal(parsePasskeyContentRequest({ ...r, ancestors: "https://a.example" }), null);
    assert.equal(parsePasskeyContentRequest({ ...r, ancestors: Array(33).fill("https://a.example") }), null);
    assert.equal(parsePasskeyContentRequest({ type: "passkey.request", op: "get", optionsJson: "{}", delegated: false }), null, "ancestors required");
    assert.deepEqual(parsePasskeyContentRequest({ type: "passkey.abort" }), { type: "passkey.abort" });
  });

  it("confirm window → worker", () => {
    const ok = { type: "passkey.answer", token: TOKEN, answer: "confirm", choice: 0, mp: null, vaultId: null };
    assert.deepEqual(parsePasskeyPageRequest(ok), ok);
    assert.deepEqual(parsePasskeyPageRequest({ type: "passkey.prompt", token: TOKEN }), { type: "passkey.prompt", token: TOKEN });
    for (const bad of [
      { ...ok, token: "short" },
      { ...ok, answer: "yes" },
      { ...ok, choice: -1 },
      { ...ok, mp: "" },
      { ...ok, vaultId: "not b64url!" },
      { type: "passkey.prompt", token: TOKEN.toUpperCase() },
    ]) {
      assert.equal(parsePasskeyPageRequest(bad), null, JSON.stringify(bad));
    }
  });

  it("reads the permissions policy, failing closed", () => {
    const doc = (allowed: string[]) => ({ permissionsPolicy: { allowsFeature: (f: string) => allowed.includes(f) } });
    assert.equal(policyAllows(doc(["publickey-credentials-get"]), "get"), true);
    assert.equal(policyAllows(doc(["publickey-credentials-get"]), "create"), false);
    assert.equal(policyAllows({ featurePolicy: { allowsFeature: () => true } }, "create"), true, "older name");
    assert.equal(policyAllows({}, "get"), false);
    assert.equal(policyAllows({ permissionsPolicy: { allowsFeature: () => { throw new Error("x"); } } }, "get"), false);
  });
});

describe("passkey options serialisation (MAIN world)", () => {
  it("reads every member once and copies the buffers", () => {
    const reads: Record<string, number> = {};
    const counted = <T extends object>(name: string, o: T): T =>
      new Proxy(o, {
        get(t, k, r) {
          const key = `${name}.${String(k)}`;
          reads[key] = (reads[key] ?? 0) + 1;
          return Reflect.get(t, k, r);
        },
      });
    const challenge = new Uint8Array([1, 2, 3, 4]);
    const opts = counted("pk", {
      rp: counted("rp", { id: "example.com", name: "Example" }),
      user: counted("user", { id: new Uint8Array([9, 9]).buffer, name: "alex", displayName: "Alex" }),
      challenge,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [{ type: "public-key", id: new DataView(new Uint8Array([7]).buffer), transports: ["usb"] }],
      authenticatorSelection: { userVerification: "required", residentKey: "required", requireResidentKey: true },
      attestation: "none",
      extensions: { credProps: true, prf: { eval: { first: new Uint8Array(32) } } },
    });
    const json = JSON.parse(creationOptionsToJSON(opts)) as Record<string, unknown>;
    challenge[0] = 99; // a later change doesn't matter: the bytes were copied
    assert.deepEqual(json, {
      rp: { id: "example.com", name: "Example" },
      user: { id: "CQk", name: "alex", displayName: "Alex" },
      challenge: "AQIDBA",
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [{ type: "public-key", id: "Bw", transports: ["usb"] }],
      authenticatorSelection: { userVerification: "required", residentKey: "required", requireResidentKey: true },
      attestation: "none",
      extensions: { credProps: true },
    });
    for (const [k, n] of Object.entries(reads)) assert.equal(n, 1, `${k} read ${n} times`);
  });

  it("request options and type errors", () => {
    const j = JSON.parse(
      requestOptionsToJSON({ challenge: new Uint8Array([255, 255]), rpId: "example.com", userVerification: "preferred", allowCredentials: [{ type: "public-key", id: new Uint8Array([1]) }] }),
    ) as Record<string, unknown>;
    assert.deepEqual(j, { challenge: "__8", rpId: "example.com", allowCredentials: [{ type: "public-key", id: "AQ" }], userVerification: "preferred" });
    assert.throws(() => requestOptionsToJSON({ challenge: "AQID" }), TypeError);
    assert.throws(() => requestOptionsToJSON({ challenge: new Uint8Array(1), rpId: 5 }), TypeError);
    assert.throws(() => creationOptionsToJSON({ rp: {}, user: { id: new Uint8Array(1) }, challenge: new Uint8Array(1) }), TypeError);
    assert.throws(() => bufferToB64Url([1, 2]), TypeError);
  });

  it("builds credential objects on the given prototypes", () => {
    class Cred {}
    class Att {}
    class Ass {}
    const protos = { credential: Cred.prototype, attestation: Att.prototype, assertion: Ass.prototype };
    const reg = JSON.stringify({
      id: "AQID",
      rawId: "AQID",
      type: "public-key",
      authenticatorAttachment: "platform",
      response: { clientDataJSON: "e30", attestationObject: "oA", authenticatorData: "AA", publicKey: "MA", publicKeyAlgorithm: -7, transports: ["internal"] },
      clientExtensionResults: { credProps: { rk: true } },
    });
    const c = credentialFromJSON(reg, "create", protos) as Record<string, unknown> & { response: Record<string, unknown> };
    assert.ok(c instanceof Cred && c.response instanceof Att);
    assert.equal(c["id"], "AQID");
    assert.deepEqual(new Uint8Array(c["rawId"] as ArrayBuffer), new Uint8Array([1, 2, 3]));
    assert.equal((c.response["getPublicKeyAlgorithm"] as () => number)(), -7);
    assert.deepEqual((c.response["getTransports"] as () => string[])(), ["internal"]);
    assert.deepEqual((c["getClientExtensionResults"] as () => unknown)(), { credProps: { rk: true } });
    assert.deepEqual((c["toJSON"] as () => unknown)(), JSON.parse(reg));
    assert.throws(() => {
      (c as Record<string, unknown>)["id"] = "x";
    }, TypeError);
    const a = credentialFromJSON(
      JSON.stringify({ id: "AQ", rawId: "AQ", type: "public-key", response: { clientDataJSON: "e30", authenticatorData: "AA", signature: "MEQ", userHandle: "dQ" }, clientExtensionResults: {} }),
      "get",
      protos,
    ) as Record<string, unknown> & { response: Record<string, unknown> };
    assert.ok(a.response instanceof Ass);
    assert.deepEqual(new Uint8Array(a.response["userHandle"] as ArrayBuffer), new Uint8Array([0x75]));
  });
});

// ---------------------------------------------------------------------------------------------------

const CREATE_PRE = {
  rp_id: "example.com",
  rp_name: "Example",
  user_name: "alex",
  user_display_name: "Alex",
  uv_required: true,
  excluded: false,
  target: { action: "new", vaults: null },
};
const GET_CANDS = {
  rp_id: "example.com",
  uv_required: false,
  candidates: [{ vault_id: "dmF1bHQ", item_id: "aXRlbQ", credential_id: "Y3JlZA", user_name: "alex", user_display_name: null, title: "Example", sensitive: false }],
};

describe("passkey WASM output parsers", () => {
  it("create preflight", () => {
    const p = parseCreatePreflight(CREATE_PRE)!;
    assert.equal(p.rpId, "example.com");
    assert.equal(p.addTo, null);
    assert.equal(p.vaults, null);
    const add = parseCreatePreflight({ ...CREATE_PRE, target: { action: "add", vault_id: "dmF1bHQ", item_id: "aXRlbQ", title: "Ex", sensitive: true } })!;
    assert.equal(add.addTo, "Ex");
    assert.equal(add.sensitive, true);
    const pick = parseCreatePreflight({ ...CREATE_PRE, target: { action: "new", vaults: [{ vault_id: "dmF1bHQ", name: "Personal" }] } })!;
    assert.deepEqual(pick.vaults, [{ vaultId: "dmF1bHQ", name: "Personal" }]);
    assert.equal(parseCreatePreflight({ ...CREATE_PRE, target: { action: "x" } }), null);
    assert.equal(parseCreatePreflight({ ...CREATE_PRE, uv_required: "yes" }), null);
  });

  it("get candidates", () => {
    const g = parseGetCandidates(GET_CANDS)!;
    assert.deepEqual(g.ids, [{ vaultId: "dmF1bHQ", itemId: "aXRlbQ", credentialId: "Y3JlZA" }]);
    assert.deepEqual(g.views, [{ userName: "alex", title: "Example", sensitive: false }]);
    assert.equal(parseGetCandidates({ ...GET_CANDS, candidates: [{ ...GET_CANDS.candidates[0], vault_id: "!" }] }), null);
  });
});

function content(p: Partial<Extract<Caller, { kind: "content" }>> = {}): Caller {
  return { kind: "content", tabId: 7, frameId: 0, documentId: "AABBCCDDEEFF00112233445566778899", url: "https://login.example.com/x", topUrl: "https://login.example.com/x", ...p };
}

interface Harness {
  readonly flow: PasskeyFlow;
  readonly calls: Array<{ method: string; params: Record<string, unknown> }>;
  readonly opened: string[];
  readonly closed: number[];
  state: SessionStateName;
  answers: Record<string, unknown>;
  failNext: string | null;
  foreground: boolean;
  now: number;
  locks: number;
  noPasskeys: boolean;
  fire(): void;
}

function harness(serverOrigin: string | null = null): Harness {
  const timers: Array<() => void> = [];
  const h = {
    calls: [],
    opened: [],
    closed: [],
    state: "unlocked",
    answers: {
      passkeyCreatePreflight: CREATE_PRE,
      passkeyGetCandidates: GET_CANDS,
      passkeyCreatePrepare: null,
      passkeyCreateCommit: { result: { credential: { id: "AQ" }, vault_id: "dmF1bHQ", item_id: "aXRlbQ" }, deviceState: "ZGV2" },
      passkeyCreateDiscard: null,
      passkeyGet: { credentialJson: '{"id":"AQ"}' },
    },
    failNext: null,
    foreground: true,
    now: 1_000_000,
    locks: 0,
    noPasskeys: false,
    fire: () => timers.splice(0).forEach((f) => f()),
    flow: null as unknown as PasskeyFlow,
  } as Harness;
  const deps: PasskeyDeps = {
    vault: async (method, params) => {
      h.calls.push({ method, params: params as Record<string, unknown> });
      if (h.failNext !== null && method !== "passkeyCreateDiscard") {
        const c = h.failNext;
        h.failNext = null;
        throw new Error(c);
      }
      return h.answers[method];
    },
    sessionState: () => h.state,
    openWindow: async (path) => {
      h.opened.push(path);
      return { windowId: 100 + h.opened.length, tabId: 200 + h.opened.length };
    },
    closeWindow: async (id) => {
      h.closed.push(id);
    },
    persistDeviceState: async () => undefined,
    randomToken: () => TOKEN.slice(0, 31) + String(h.opened.length),
    setTimer: (fn, ms) => {
      assert.equal(ms, PASSKEY_TIMEOUT_MS);
      timers.push(fn);
      return timers.length;
    },
    clearTimer: () => undefined,
    lockNow: async () => {
      h.locks++;
      h.flow.onLock();
    },
    tabState: async () => ({ active: h.foreground, windowFocused: h.foreground, windowState: "normal" }),
    now: () => h.now,
    serverOrigin,
    noPasskeys: () => h.noPasskeys,
  };
  (h as { flow: PasskeyFlow }).flow = new PasskeyFlow(deps);
  return h;
}

const page = (tabId: number): Caller => ({ kind: "page", page: "passkey", tabId });
const CREATE_OPTS = '{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQ","name":"alex"},"challenge":"AQ","pubKeyCredParams":[{"type":"public-key","alg":-7}]}';
const GET_OPTS = '{"challenge":"AQ"}';
const req = (op: "create" | "get", delegated = false, ancestors: string[] = [], optionsJson = op === "create" ? CREATE_OPTS : GET_OPTS) => ({
  type: "passkey.request",
  op,
  optionsJson,
  delegated,
  ancestors,
});
const FRAMED = { frameId: 3, url: "https://idp.example.org/f", topUrl: "https://shop.example.com/" };
const SHOP = ["https://shop.example.com"];

async function outcome(p: Promise<unknown> | null): Promise<Outcome> {
  const r = (await p) as { ok: boolean; result: Outcome };
  assert.equal(r.ok, true);
  return r.result;
}

const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 0));
const tokenOf = (h: Harness): string => h.opened.at(-1)!.split("?t=")[1]!;
async function prompt(h: Harness): Promise<ReturnType<typeof parsePromptView>> {
  const r = (await h.flow.route({ type: "passkey.prompt", token: tokenOf(h) }, page(200 + h.opened.length))) as { ok: boolean; result: unknown };
  assert.equal(r.ok, true, JSON.stringify(r));
  return parsePromptView(r.result);
}

describe("PasskeyFlow (service worker)", () => {
  it("paired with a desktop app without passkeys (Windows, D103): always the browser's own, in every state", async () => {
    const h = harness();
    h.noPasskeys = true;
    for (const state of ["unlocked", "locked"] as const) {
      h.state = state;
      assert.deepEqual(await outcome(h.flow.route(req("get"), content())), { action: "native" }, state);
      assert.deepEqual(await outcome(h.flow.route(req("create"), content())), { action: "native" }, state);
    }
    assert.deepEqual(h.calls, []);
    assert.deepEqual(h.opened, []);
  });

  it("native only from vault-independent facts: no device, framed without delegation, no top URL, RP ID of another site", async () => {
    const h = harness();
    h.state = "no_device";
    assert.deepEqual(await outcome(h.flow.route(req("get"), content())), { action: "native" });
    h.state = "unlocked";
    const framed = content(FRAMED);
    assert.deepEqual(await outcome(h.flow.route(req("get", false, SHOP), framed)), { action: "native" });
    assert.deepEqual(await outcome(h.flow.route(req("create", false, SHOP), framed)), { action: "native" });
    assert.deepEqual(await outcome(h.flow.route(req("get", true, []), framed)), { action: "native" }, "a subframe without its chain");
    assert.deepEqual(await outcome(h.flow.route(req("get"), content({ frameId: 3, topUrl: undefined }))), { action: "native" }, "no top URL");
    assert.deepEqual(await outcome(h.flow.route(req("get", false, [], '{"challenge":"AQ","rpId":"other.test"}'), content())), { action: "native" });
    assert.deepEqual(h.calls, [], "the vault is never asked before the window is open");
    assert.deepEqual(h.opened, []);
  });

  it("serverOrigin / isServerOrigin: the API base's origin, exact match only", () => {
    const c = { name: "prod" as const, apiBase: "https://vault.example.com", expectedIps: [], pinned: false, version: "0", extensionId: "x" };
    assert.equal(serverOrigin(c), "https://vault.example.com");
    assert.equal(serverOrigin({ ...c, apiBase: "https://vault.example.com:443/" }), "https://vault.example.com");
    assert.equal(serverOrigin({ ...c, apiBase: "not a url" }), null);
    assert.equal(isServerOrigin(c, "https://vault.example.com"), true);
    for (const o of ["https://vault.example.com:8443", "http://vault.example.com", "https://a.vault.example.com", "https://example.com", "null"]) {
      assert.equal(isServerOrigin(c, o), false, o);
    }
    assert.equal(isServerOrigin({ ...c, apiBase: "not a url" }, "null"), false);
  });

  it("the vault server's own origin, or its host as the RP ID, always goes to the browser (lead, 2026-11-18)", async () => {
    const h = harness("https://vault.example.com");
    const server = content({ url: "https://vault.example.com/", topUrl: "https://vault.example.com/" });
    for (const state of ["unlocked", "locked"] as const) {
      h.state = state;
      for (const op of ["get", "create"] as const) {
        const opts = op === "get" ? '{"challenge":"AQ","rpId":"vault.example.com"}' : CREATE_OPTS.replace('"example.com"', '"vault.example.com"');
        assert.deepEqual(await outcome(h.flow.route(req(op, false, [], opts), server)), { action: "native" }, `${state} ${op}`);
      }
    }
    // Another port of the same host, and a subdomain asking for the server's host as its RP ID.
    h.state = "unlocked";
    const sub = content({ url: "https://a.vault.example.com/", topUrl: "https://a.vault.example.com/" });
    assert.deepEqual(await outcome(h.flow.route(req("get", false, [], '{"challenge":"AQ","rpId":"vault.example.com"}'), sub)), { action: "native" });
    const port = content({ url: "https://vault.example.com:8443/", topUrl: "https://vault.example.com:8443/" });
    assert.deepEqual(await outcome(h.flow.route(req("get"), port)), { action: "native" });
    assert.deepEqual(h.calls, [], "the vault is never asked");
    assert.deepEqual(h.opened, [], "no window");
    // Only the origin check can catch these (review PKS-1): the server origin asking for its parent
    // domain as the RP ID, top-level and as a delegated subframe under a foreign top.
    assert.deepEqual(await outcome(h.flow.route(req("get", false, [], '{"challenge":"AQ","rpId":"example.com"}'), server)), { action: "native" }, "server origin, parent RP ID");
    const framedServer = content({ frameId: 4, url: "https://vault.example.com/f", topUrl: "https://evil.example/" });
    assert.deepEqual(
      await outcome(h.flow.route(req("get", true, ["https://evil.example"], '{"challenge":"AQ","rpId":"example.com"}'), framedServer)),
      { action: "native" },
      "server-origin subframe, delegated, parent RP ID",
    );
    assert.deepEqual(h.calls, [], "still never asked");
    assert.deepEqual(h.opened, []);
    // A parent domain's own RP ID from a sibling is unaffected (not the server's host).
    const sibling = content({ url: "https://jellyfin.example.com/", topUrl: "https://jellyfin.example.com/" });
    void h.flow.route(req("get", false, [], '{"challenge":"AQ","rpId":"example.com"}'), sibling);
    await tick();
    await tick();
    assert.equal(h.opened.length, 1, "the window opens for a sibling");
  });

  it("locked, no candidates, a core refusal: the window opens all the same and says so (review P4C-1)", async () => {
    const h = harness();
    h.state = "locked";
    const locked = h.flow.route(req("get"), content({ tabId: 1 }));
    await tick();
    await tick();
    assert.equal(h.opened.length, 1);
    assert.equal((await prompt(h))!.locked, true);
    assert.deepEqual(h.calls, []);
    // Unlocked meanwhile: the window asks again and gets the accounts.
    h.state = "unlocked";
    const v = (await prompt(h))!;
    assert.equal(v.locked, false);
    assert.equal(v.candidates.length, 1);
    h.flow.onWindowRemoved(101);
    assert.deepEqual(await outcome(locked), { action: "error", name: "NotAllowedError" });

    h.answers["passkeyGetCandidates"] = { ...GET_CANDS, candidates: [] };
    const none = h.flow.route(req("get"), content({ tabId: 2 }));
    await tick();
    await tick();
    assert.equal((await prompt(h))!.problem, "no_passkey");
    assert.deepEqual(await h.flow.route({ type: "passkey.answer", token: tokenOf(h), answer: "confirm", choice: 0, mp: null, vaultId: null }, page(202)), { ok: false, error: "not_ready" });
    await h.flow.route({ type: "passkey.answer", token: tokenOf(h), answer: "native", choice: null, mp: null, vaultId: null }, page(202));
    assert.deepEqual(await outcome(none), { action: "native" }, "native only on the owner's choice");

    h.failNext = "passkey_rp_id_invalid";
    const refused = h.flow.route(req("create"), content({ tabId: 3 }));
    await tick();
    await tick();
    assert.equal((await prompt(h))!.problem, "passkey_rp_id_invalid");
    await h.flow.route({ type: "passkey.answer", token: tokenOf(h), answer: "cancel", choice: null, mp: null, vaultId: null }, page(203));
    assert.deepEqual(await outcome(refused), { action: "error", name: "NotAllowedError" });
  });

  it("a delegated cross-origin frame gets the window, with the browser's URLs, the chain and both origins", async () => {
    const h = harness();
    const p = h.flow.route(req("get", true, ["https://shop.example.com"]), content(FRAMED));
    await tick();
    await tick();
    const view = (await prompt(h))!;
    assert.deepEqual(h.calls[0], {
      method: "passkeyGetCandidates",
      params: { optionsJson: GET_OPTS, frameUrl: "https://idp.example.org/f", topUrl: "https://shop.example.com/", ancestors: ["https://shop.example.com"] },
    });
    assert.equal(view.origin, "https://idp.example.org");
    assert.equal(view.topOrigin, "https://shop.example.com");
    assert.equal(view.candidates.length, 1);
    await h.flow.route({ type: "passkey.answer", token: tokenOf(h), answer: "confirm", choice: 0, mp: null, vaultId: null }, page(201));
    assert.deepEqual(await outcome(p), { action: "credential", credentialJson: '{"id":"AQ"}' });
    assert.equal(h.calls[1]!.params["credentialId"], "Y3JlZA");
    assert.equal(h.calls[1]!.params["topUrl"], "https://shop.example.com/");
    assert.deepEqual(h.closed, [101], "the window is closed");
  });

  it("create: only the window's own tab may answer; retryable errors keep the request open", async () => {
    const h = harness();
    const p = h.flow.route(req("create"), content());
    await tick();
    await tick();
    const token = tokenOf(h);
    assert.deepEqual(await h.flow.route({ type: "passkey.prompt", token }, page(999)), { ok: false, error: "no_request" });
    assert.deepEqual(await h.flow.route({ type: "passkey.prompt", token: TOKEN.replace("0", "f") }, page(201)), { ok: false, error: "no_request" });
    await prompt(h);
    const answer = { type: "passkey.answer", token, answer: "confirm", choice: null, mp: "wrong", vaultId: null };
    h.failNext = "invalid_credentials";
    assert.deepEqual(await h.flow.route(answer, page(201)), { ok: false, error: "invalid_credentials" });
    assert.deepEqual(await h.flow.route({ ...answer, mp: "right" }, page(201)), { ok: true, result: { done: true } });
    assert.deepEqual(await outcome(p), { action: "credential", credentialJson: '{"id":"AQ"}' });
    const prep = h.calls.filter((c) => c.method === "passkeyCreatePrepare").at(-1)!;
    assert.equal(prep.params["mp"], "right");
    assert.equal(prep.params["topUrl"], null, "top frame");
    assert.equal(prep.params["requestId"], token);
    assert.deepEqual(h.calls.at(-1), { method: "passkeyCreateCommit", params: { requestId: token } });
  });

  it("excluded → InvalidStateError; cancel, native, window closed, lock, abort, timeout", async () => {
    const h = harness();
    let tab = 10;
    const run = async (after: (token: string) => Promise<void> | void): Promise<Outcome> => {
      const c = content({ tabId: ++tab });
      const p = h.flow.route(req("create"), c);
      await tick();
      await tick();
      await prompt(h);
      await after(tokenOf(h));
      return outcome(p);
    };
    const answer = (token: string, a: string) => h.flow.route({ type: "passkey.answer", token, answer: a, choice: null, mp: null, vaultId: null }, page(200 + h.opened.length));
    assert.deepEqual(
      await run(async (t) => {
        h.failNext = "passkey_excluded";
        await answer(t, "confirm");
      }),
      { action: "error", name: "InvalidStateError" },
    );
    assert.deepEqual(await run(async (t) => void (await answer(t, "cancel"))), { action: "error", name: "NotAllowedError" });
    assert.deepEqual(await run(async (t) => void (await answer(t, "native"))), { action: "native" });
    assert.deepEqual(await run(() => h.flow.onWindowRemoved(100 + h.opened.length)), { action: "error", name: "NotAllowedError" });
    assert.deepEqual(await run(() => h.flow.onLock()), { action: "error", name: "NotAllowedError" });
    assert.deepEqual(await run(async () => void (await h.flow.route({ type: "passkey.abort" }, content({ tabId: tab })))), { action: "error", name: "AbortError" });
    assert.deepEqual(await run(() => h.fire()), { action: "error", name: "NotAllowedError" }, "timeout");
  });

  it("one open request per tab: the same document is refused, a new document replaces it", async () => {
    const h = harness();
    const first = h.flow.route(req("get"), content());
    await tick();
    await tick();
    assert.deepEqual(await outcome(h.flow.route(req("get"), content())), { action: "error", name: "NotAllowedError" });
    assert.equal(h.opened.length, 1, "no second window");
    const second = h.flow.route(req("get"), content({ documentId: "00112233445566778899AABBCCDDEEFF" }));
    assert.deepEqual(await outcome(first), { action: "error", name: "NotAllowedError" });
    await tick();
    await tick();
    h.flow.onLock();
    assert.deepEqual(await outcome(second), { action: "error", name: "NotAllowedError" });
  });

  it("other messages are not routed here", () => {
    const h = harness();
    assert.equal(h.flow.route({ type: "content.suggest" }, content()), null);
    assert.equal(h.flow.route({ type: "state.get" }, { kind: "page", page: "popup", tabId: 1 }), null);
  });
});

describe("senders: the passkey window", () => {
  const ID = "abcdefghijklmnopabcdefghijklmnop";
  const ORIGIN = `chrome-extension://${ID}`;
  const s = (p: Partial<Sender>): Sender => ({
    id: ID,
    origin: ORIGIN,
    url: undefined,
    tabId: undefined,
    tabUrl: undefined,
    frameId: undefined,
    documentId: undefined,
    documentLifecycle: undefined,
    ...p,
  });
  it("is a page in its own tab", () => {
    assert.deepEqual(classifySender(s({ url: `${ORIGIN}/pages/passkey.html?t=${TOKEN}`, tabId: 5 }), { id: ID, origin: ORIGIN }), { kind: "page", page: "passkey", tabId: 5 });
    assert.equal(classifySender(s({ url: `${ORIGIN}/pages/passkey.html` }), { id: ID, origin: ORIGIN }), null, "no tab");
  });
});
