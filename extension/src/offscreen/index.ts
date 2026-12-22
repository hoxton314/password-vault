// Offscreen document entry (offscreen.html). Loads the WASM lazily, holds the VaultHost, and serves the
// service worker over the `pvault-offscreen` port. It never listens for one-off messages: only the
// service worker (which checks every sender) can reach it.
//
// If the service worker restarts, the port drops; we reconnect, which also wakes the worker. The keys
// stay here across worker restarts; the worker learns we are alive from `runtime.getContexts` and the
// new port.

import type { Verdict } from "../background/ip-check.js";
import * as platform from "../platform/index.js";
import { randomHex } from "../shared/b64.js";
import { BUILD, clientHeader } from "../shared/config.js";
import { pinMatches } from "../shared/server-identity.js";
import { CLIPBOARD_CLEAR_MS, PORTS, REQUEST_NONCE_HEADER } from "../shared/constants.js";
import { CodeError, PortRpc, errorCode } from "../shared/port-rpc.js";
import { hasExactly, isObj } from "../shared/validate.js";
import { DeviceKeys, idbStore } from "./device-key.js";
import { HIBP_WAIT_MS, HibpPacer, withHibpWait } from "./hibp-pacer.js";
import { loadWasm } from "./loader.js";
import { UseRecorder, passkeyHandlers, withRecordWait } from "./passkey-host.js";
import { makeTransport } from "./transport.js";
import { rotationHandlers } from "./rotation-host.js";
import { stashForHost } from "./save-stash.js";
import { idStashForHost } from "./identity-stash.js";
import { cardStashForHost } from "./card-stash.js";
import { VaultHost } from "./vault-host.js";
import type { WasmApi } from "./wasm-api.js";
import { PasteHost } from "./paste-host.js";
import { browserSocket, parseWsEvent } from "./paste-socket.js";
import { DEFAULT_SETTINGS, type PasteSettings, parseSettings } from "../shared/paste.js";

let rpc: PortRpc | null = null;
let wasm: Promise<WasmApi> | null = null;
/** The WASM module once loaded (the paste socket parses its frames with it). */
let loaded: WasmApi | null = null;
/** D72 paste settings (§9), pushed by the worker (`paste.config`). */
let pasteSettings: PasteSettings = DEFAULT_SETTINGS;

const VERDICTS: readonly Verdict[] = ["ok", "mismatch", "no_ip", "failed", "unseen"];

const transport = makeTransport({
  apiBase: BUILD.apiBase,
  nonceHeader: REQUEST_NONCE_HEADER,
  fetch: (input, init) => fetch(input, init),
  pinned: BUILD.pinned,
  async verdict(nonce) {
    if (!rpc) return "unseen";
    try {
      const v = await rpc.call("ip.verdict", { nonce }, 10_000);
      return VERDICTS.includes(v as Verdict) ? (v as Verdict) : "unseen";
    } catch {
      return "unseen";
    }
  },
  nonce: () => randomHex(16),
  now: () => Date.now(),
});

// Phase 6 standalone HIBP pacing: an offscreen timer, one step at a time (hibp-pacer.ts).
const hibp = new HibpPacer({
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
});
// AP-D3: a passkey sign-in's `last_used_at` write, tracked so other calls wait for it (passkey-host.ts).
const recorder = new UseRecorder();

const host: VaultHost = new VaultHost({
  wasm: () =>
    (wasm ??= loadWasm().then((m) => {
      // api.md §21.3: the bundle's `ip` check and the core must come from the same profile (prod;
      // a dev bundle expects the loopback harness whatever the core was built with).
      if (BUILD.name === "prod" && !pinMatches(BUILD, m)) throw new CodeError("build_mismatch");
      loaded = m;
      return m;
    })),
  send: transport.send,
  clientHeader: clientHeader(BUILD),
  deviceKeys: new DeviceKeys(idbStore()),
  writeClipboard: platform.writeClipboardFromOffscreen,
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
  clipboardClearMs: CLIPBOARD_CLEAR_MS,
  hibp,
  // P6E-7: a lock aborts the requests in flight (an HIBP step), so the WASM drops the keys at once.
  abortRequests: () => transport.abortAll(),
  // D72: the paste service follows the session (started after unlock, dropped on lock).
  onSession: (s) => (s ? pastes.start(s) : pastes.stop()),
});

/** Tells the worker something about pastes; nothing waits on it. */
function tell(method: string, params: unknown): void {
  void rpc?.call(method, params, 10_000).catch(() => undefined);
}

// D72 pastes (paste-host.ts): root, socket or polling, list, notifications, auto-copy.
const pastes: PasteHost = new PasteHost({
  worker: {
    async verdict(nonce) {
      if (!rpc) return "unseen";
      try {
        const v = await rpc.call("ip.verdict", { nonce }, 10_000);
        return VERDICTS.includes(v as Verdict) ? (v as Verdict) : "unseen";
      } catch {
        return "unseen";
      }
    },
    changed: () => tell("paste.changed", {}),
    notify: (n) => tell("paste.notify", { pasteId: n.pasteId, message: n.message, canCopy: n.canCopy }),
    persist: (deviceState) => tell("paste.persist", { deviceState }),
    alert: (code) => tell("paste.alert", { code }),
    sessionGone: () => tell("paste.sessionGone", {}),
    vaultNudge: () => tell("paste.vaultNudge", {}),
  },
  copy: (text, secret) => host.copyPaste(text, secret),
  openSocket: (url) => browserSocket(new WebSocket(url)),
  wsUrl: (nonce) => `${BUILD.apiBase.replace(/^http/, "ws")}/v1/ws?n=${nonce}`,
  parseWs: (frame) => (loaded ? parseWsEvent(loaded.parseWsMessage(frame)) : { t: "ignored" }),
  // D105 (b): the core decides what is live; nothing is without the module.
  isLive: (viaNudge, seenBefore, clientCreatedAt, unlockStartedAt, now) =>
    loaded ? loaded.pasteIsLive(viaNudge, seenBefore, clientCreatedAt, unlockStartedAt, now) : false,
  settled: async (maxMs?: number) =>
    (await hibp.settled(maxMs)) && (await host.iconWriteSettled(maxMs ?? HIBP_WAIT_MS)) && (await recorder.settled(maxMs ?? HIBP_WAIT_MS)),
  settings: () => pasteSettings,
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
  now: () => Date.now(),
  random: () => Math.random(),
  nonce: () => randomHex(16),
  blob: {
    create: (bytes, type) => URL.createObjectURL(new Blob([bytes as Uint8Array<ArrayBuffer>], { type })),
    revoke: (url) => URL.revokeObjectURL(url),
    read: async (url) => new Uint8Array(await (await fetch(url, { credentials: "omit", cache: "no-store" })).arrayBuffer()),
  },
  ownBlobPrefix: `blob:${location.origin}/`,
  // §10: the browser's decoder (first frame), scaled into a still PNG thumbnail; nothing kept here.
  thumb: async (bytes, type, max) => {
    let bmp: ImageBitmap | null = null;
    try {
      const blob = new Blob([bytes as Uint8Array<ArrayBuffer>], { type });
      const probe = await createImageBitmap(blob);
      const scale = Math.min(1, max / Math.max(probe.width, probe.height));
      const w = Math.max(1, Math.round(probe.width * scale));
      const h = Math.max(1, Math.round(probe.height * scale));
      probe.close();
      bmp = await createImageBitmap(blob, { resizeWidth: w, resizeHeight: h, resizeQuality: "high" });
      const c = new OffscreenCanvas(w, h);
      const g = c.getContext("2d");
      if (!g) return null;
      g.drawImage(bmp, 0, 0);
      const png = new Uint8Array(await (await c.convertToBlob({ type: "image/png" })).arrayBuffer());
      let bin = "";
      for (let i = 0; i < png.length; i += 0x8000) bin += String.fromCharCode(...png.subarray(i, i + 0x8000));
      return `data:image/png;base64,${btoa(bin)}`;
    } catch {
      return null;
    } finally {
      bmp?.close();
    }
  },
});

// D65 paired mode: set by the worker (`paired.state`); the stash then asks the worker for decisions.
let pairedUnlocked = false;
const stash = stashForHost(host, {
  unlocked: () => pairedUnlocked,
  call: async (method, params) => {
    if (!rpc) throw new CodeError("locked");
    return rpc.call("paired.vault", { method, params }, 160_000);
  },
});
// F3: pending identity saves (identity-stash.ts), the same rules as the login stash.
const idStash = idStashForHost(host, {
  unlocked: () => pairedUnlocked,
  call: async (method, params) => {
    if (!rpc) throw new CodeError("locked");
    return rpc.call("paired.vault", { method, params }, 160_000);
  },
});
// F4: pending card saves (card-stash.ts), the same rules (the entry holds the number until answered).
const cardStash = cardStashForHost(host, {
  unlocked: () => pairedUnlocked,
  call: async (method, params) => {
    if (!rpc) throw new CodeError("locked");
    return rpc.call("paired.vault", { method, params }, 160_000);
  },
});
const handlers = {
  ...host.handlers,
  ...stash.handlers,
  ...idStash.handlers,
  ...cardStash.handlers,
  ...passkeyHandlers(() => host.currentSession, recorder),
  ...rotationHandlers(() => host.currentSession),
  ...pastes.handlers,
};
// D72 paste settings (§9): the worker pushes them after each connect and change.
handlers["paste.config"] = async (p) => {
  if (!isObj(p) || !hasExactly(p, ["settings"])) throw new CodeError("bad_request");
  pasteSettings = parseSettings(p["settings"]);
  return null;
};
// A lock drops the pending saves too (review A C3), before the keys and the server call.
const hostLock = handlers["lock"]!;
handlers["lock"] = async (p) => {
  pairedUnlocked = false;
  stash.wipe();
  idStash.wipe();
  cardStash.wipe();
  return hostLock(p);
};
handlers["paired.state"] = async (p) => {
  if (!isObj(p) || !hasExactly(p, ["unlocked"]) || typeof p["unlocked"] !== "boolean") throw new CodeError("bad_request");
  pairedUnlocked = p["unlocked"];
  if (!pairedUnlocked) {
    stash.wipe();
    idStash.wipe();
    cardStash.wipe();
  }
  return null;
};
if (__PVAULT_DEV__) {
  // e2e only (stripped from prod by the define): one verified GET /v1/meta through the real transport,
  // to measure that webRequest sees the offscreen document's fetches.
  handlers["debug.probeMeta"] = async () => {
    transport.reset();
    const r = await transport.send({ method: "GET", path: "/v1/meta", headers: [], body: null });
    return { status: r.status };
  };
}

// A `transport` error from the core that came from the server-IP check is reported as that check's
// code (server_identity / server_unverified), so the UI says why.
//
// Phase 6: while an HIBP step is in flight the WASM session answers synchronous calls with `busy`, so
// every handler but the lock path waits for the step first, at most HIBP_WAIT_MS, then answers `busy`
// (P6E-7: never hangs on a stuck request). The lock path never waits (keys dropped at once).
// Item icons (data-model §17): a background icon write is an async WASM call too, so the same wait
// covers it (vault-host.ts `iconWriteSettled`).
// The classifier (form-fill.md §2) is a free function, not the session: it never waits on HIBP.
// Paste requests run their own (queued) WASM calls; the copy of a paired paste touches no session.
const EXEMPT: readonly string[] = [
  "lock",
  "clipboardClear",
  "paired.state",
  "classify",
  "fieldAnchor",
  "identityPlan",
  "identityCapture",
  "identityCoverage",
  "recipeDraft",
  "recipePlan",
  "cardPreview",
  "cardFill",
  "cardCapture",
  "copyPaste",
  "paste.config",
  "paste.revoke",
];
withHibpWait(
  handlers,
  {
    settled: async (maxMs?: number) =>
      (await hibp.settled(maxMs)) && (await host.iconWriteSettled(maxMs ?? HIBP_WAIT_MS)) && (await pastes.settledFor(maxMs ?? HIBP_WAIT_MS)),
  },
  EXEMPT,
);
// AP-D3 (final review L1): a passkey sign-in's `last_used_at` write holds the WASM session too; sign-in
// and fill calls wait for it longer instead of failing `busy`, the others as for an HIBP step.
withRecordWait(handlers, recorder, EXEMPT);
for (const [name, h] of Object.entries(handlers)) {
  handlers[name] = async (p) => {
    transport.takeIdentityFailure();
    try {
      return await h(p);
    } catch (e) {
      const f = transport.takeIdentityFailure();
      if (f !== null && errorCode(e) === "transport") throw new CodeError(f);
      throw e;
    }
  };
}

function connect(): void {
  const port = platform.connect(PORTS.offscreen);
  const r = new PortRpc(port, handlers);
  rpc = r;
  port.onDisconnect(() => {
    if (rpc === r) rpc = null;
    // The worker went away (restart) or closed us; reconnecting wakes it. If it is closing this
    // document, the reconnect is harmless: the document is gone a moment later.
    setTimeout(connect, 200);
  });
}

connect();
