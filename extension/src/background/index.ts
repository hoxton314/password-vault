// Service worker (ES module). Routes messages with sender checks (senders.ts), owns the session state
// machine (session.ts) and its mirror in storage.session, the offscreen document's lifecycle, the lock
// policy (D22: 15 min idle, at once on screen lock; TM-R19: lock = storage.session.clear() + close the
// offscreen document), the server-IP check (ip-check.ts), the native-messaging lock follow
// (native-lock.ts) and the badge.
//
// Every listener is registered synchronously at the top level (MV3: a restarted worker only gets the
// events it registered on its first turn); each one awaits `ready` before touching state.

import { ClassifyLimiter } from "./classify-limit.js";
import { OffscreenDoc, lockIfOffscreenGone } from "./offscreen-doc.js";
import * as platform from "../platform/index.js";
import * as rotationPlatform from "../platform/rotation.js";
import * as windows from "../platform/windows.js";
import { randomHex } from "../shared/b64.js";
import { BUILD } from "../shared/config.js";
import { serverOrigin } from "../shared/server-origin.js";
import {
  ALARMS,
  IDLE_LOCK_SECONDS,
  NATIVE_HOST,
  OFFSCREEN_JUSTIFICATION,
  PATHS,
  PORTS,
  REQUEST_NONCE_HEADER,
  STORAGE,
} from "../shared/constants.js";
import {
  type ContentRequest,
  type PageRequest,
  type Reply,
  type StateView,
  err,
  ok,
  parseContentRequest,
  parseInlineMessage,
  parsePageRequest,
  wipeBytes,
} from "../shared/messages.js";
import { desktopServesPasskeys } from "../shared/nm-protocol.js";
import { CodeError, PortRpc, errorCode } from "../shared/port-rpc.js";
import { hasExactly, isObj, isStr } from "../shared/validate.js";
import { parseFirstHead } from "../shared/first-head.js";
import { type ThemeId, DEFAULT_THEME, followTheme, parseTheme } from "../shared/theme.js";
import type { MatchResult } from "../shared/vault-types.js";
import { FillService } from "./fill.js";
import { IdentityService } from "./identity.js";
import { RecipeService } from "./recipes.js";
import { CardService } from "./card.js";
import { IconCapture, readFavicon } from "./icon-capture.js";
import { InlineTokens } from "./inline-tokens.js";
import { IpGate } from "./ip-check.js";
import * as extKey from "./ext-key.js";
import { NativeLockFollower } from "./native-lock.js";
import { PairedMode } from "./paired-mode.js";
import { PairCooldownError } from "./native-session.js";
import { STASH_METHODS } from "./paired-vault.js";
import { PasskeyFlow, isBubblePort } from "./passkey.js";
import { RotationService } from "./rotation.js";
import { MENU, MENU_TITLES, PasteService } from "./paste.js";
import { type NudgeResult, VaultNudge, lockIfCurrent } from "./vault-nudge.js";
import * as pastePlatform from "../platform/paste.js";
import { MARK_SMALL_D } from "../shared/mark.js";
import { SAVE_EXPIRY_ALARM, SaveFlow, isNotifyPort } from "./save.js";
import {
  CONTENT_ALLOWED,
  type Caller,
  PAGE_ALLOWED,
  classifyPort,
  classifySender,
  type Own,
} from "./senders.js";
import {
  type LockReason,
  type SessionEvent,
  type SessionState,
  badgeFor,
  initialState,
  isWipe,
  mirrorOf,
  parseMirror,
  transition,
} from "./session.js";

const own: Own = { id: platform.extensionId(), origin: platform.extensionOrigin() };
const apiOrigin = new URL(BUILD.apiBase).origin;
// Match patterns ignore the port; IpGate compares the exact origin. D72: the paste socket's handshake
// (`wss://…/v1/ws`, api.md §18.6) is watched too.
const apiPatterns = [
  `${new URL(BUILD.apiBase).protocol}//${new URL(BUILD.apiBase).hostname}/*`,
  `${new URL(BUILD.apiBase).protocol.replace(/^http/, "ws")}//${new URL(BUILD.apiBase).hostname}/*`,
];

// ---------------------------------------------------------------------------------------------------
// State

let state: SessionState = { name: "no_device" };
let alert: string | null = null;
let enrolling = false;
let hasDevice = false;
/** The last unlock said `reenrol_required` (P4B-1): the setup tab may enrol again, keeping the old state. */
let reenrol = false;
/** The account's UI theme as last read from the vault (data-model §2.9); cached in storage.local. */
let theme: ThemeId = DEFAULT_THEME;

interface StoredDevice {
  readonly deviceState: string;
  readonly username: string;
}

function parseDevice(v: unknown): StoredDevice | null {
  if (!isObj(v) || !hasExactly(v, ["deviceState", "username"])) return null;
  if (!isStr(v["deviceState"], 1 << 20, 1) || !isStr(v["username"], 256, 1)) return null;
  return v as unknown as StoredDevice;
}

async function loadDevice(): Promise<StoredDevice | null> {
  return parseDevice(await platform.localStorage.get(STORAGE.device));
}

async function saveDevice(d: StoredDevice): Promise<void> {
  await platform.localStorage.set(STORAGE.device, d);
  hasDevice = true;
}

/** Device-state writes, one at a time in call order (a paste root HWM, a sync, a save: review fix). */
let persistChain: Promise<unknown> = Promise.resolve();

async function persistDeviceState(username: string, deviceState: unknown): Promise<void> {
  if (!isStr(deviceState, 1 << 20, 1)) return;
  const p = persistChain.then(() => saveDevice({ deviceState, username }));
  persistChain = p.catch(() => undefined);
  await p;
}

/** Keeps the account theme the vault reported; pages follow the cache (src/theme/page.ts). */
async function noteTheme(t: ThemeId): Promise<void> {
  theme = t;
  // Compared with what is stored, not with `theme`: the cache may hold anything (it is untrusted).
  if ((await platform.localStorage.get(STORAGE.theme)) !== t) await platform.localStorage.set(STORAGE.theme, t);
}

/**
 * Reads the account theme from the vault and caches it (after an unlock, a desktop state change, and
 * whenever the popup opens). Standalone: the unlocked session's `theme()` (no network). Paired: the
 * daemon's `status`, which carries it locked or not. A reply without one keeps the cached theme
 * (the vault before its first sync, an older desktop app). Best effort.
 */
async function refreshTheme(): Promise<void> {
  try {
    let r: unknown;
    if (paired.paired) {
      if (paired.link !== "authenticated") return;
      r = await paired.vault("theme", {}, 5_000);
    } else {
      if (state.name !== "unlocked") return;
      r = await (await ensureOffscreen()).call("theme", {}, 5_000);
    }
    await noteTheme(followTheme(theme, isObj(r) ? r["theme"] : undefined));
  } catch {
    // Offline, locked meanwhile, an older desktop app: keep the cached theme.
  }
}

function view(): StateView {
  return {
    state: state.name,
    username: state.name === "unlocked" ? state.username : null,
    lockReason: state.name === "locked" ? state.reason : null,
    alert,
    enrolling,
    // P4B-9: whether the lock follows the Linux session (TM-R47). Unauthenticated hint (TM-R42 pairing
    // is deferred), shown in the popup so a silent or missing host is at least visible.
    nativeLock: paired.paired ? (paired.link === "authenticated" ? "connected" : "not_connected") : native.following ? "connected" : "not_connected",
    reenrol: state.name === "locked" && reenrol,
    mode: paired.paired ? "paired" : "standalone",
    pairedLabel: paired.label,
    desktopLink: paired.link,
  };
}

async function refreshBadge(): Promise<void> {
  const b = badgeFor(state, alert, save.missedCount > 0);
  await platform.setBadge(b.text, b.color);
}

/** Applies an event; on a lock, wipes (TM-R19). Returns false if the event wasn't valid now. */
async function dispatch(e: SessionEvent): Promise<boolean> {
  const next = transition(state, e, hasDevice);
  if (next === null) return false;
  const prev = state;
  state = next;
  if (isWipe(prev, next)) await wipe();
  const m = mirrorOf(next);
  if (m === null) {
    await platform.sessionStorage.clear();
    // Form-fill.md §13.1: hosts of logins missed while locked outlive a refused unlock (no secret).
    await save.keepMissed(next.name === "no_device");
  }
  else await platform.sessionStorage.set(STORAGE.session, m);
  if (next.name === "unlocked" && prev.name !== "unlocked") {
    // A new unlock: events of the previous one (a socket close, a nudge sync) no longer apply.
    unlockGeneration++;
    // D65: paired mode follows the daemon over its own session; v1 lock follow is standalone only.
    if (paired.paired) void tellOffscreenPaired();
    else native.start();
    // F2: field corrections apply while unlocked (form-fill.md §10.4).
    void fill.reclassifyAll();
    // Form-fill.md §13.1: say which logins weren't saved while locked.
    void save.resolveMissed();
  }
  await refreshBadge();
  return true;
}

/** Bumped by every lock: work started for an older unlock (a nudge sync) never writes after it. */
let unlockGeneration = 0;

async function wipe(): Promise<void> {
  unlockGeneration++;
  native.stop();
  passkey.onLock();
  void pastes.onLock();
  enrolling = false;
  // P4A-7: in-flight fills are dropped (lock epoch) and every inline picker / save bar goes away, in the
  // ports we know and, for documents a restarted worker doesn't know, by a message to every tab.
  fill.onLock();
  identity.onLock();
  recipes.onLock();
  card.onLock();
  save.onLock();
  rotation.onLock();
  void platform
    .allTabIds()
    .then((ids) => {
      for (const id of ids) {
        void platform.sendToTab(id, { type: "fill.closeInline" }).catch(() => undefined);
        void platform.sendToTab(id, { type: "save.barClose" }).catch(() => undefined);
        // F2: pick mode ends, and corrections no longer apply (form-fill.md §10.4, §10.5).
        void platform.sendToTab(id, { type: "fill.pickEnd" }).catch(() => undefined);
        void platform.sendToTab(id, { type: "fill.reclassify" }).catch(() => undefined);
      }
    })
    .catch(() => undefined);
  const r = offscreenRpc;
  if (r) {
    // P4A-5: the clipboard first, in a call of its own that touches no network, so a lock whose server
    // call hangs can't leave a copied password behind when the document is closed below.
    try {
      await r.call("clipboardClear", {}, 1_000);
    } catch {
      // Gone: its clipboard timer went with it; nothing else can clear it.
    }
    try {
      await r.call("lock", {}, 3_000);
    } catch {
      // Gone or stuck: closing the document drops the WASM instance anyway.
    }
  }
  await offscreenDoc.close();
  // Review F1-5: a classify (page-driven) may have opened a new, keyless document meanwhile; keep its port.
  if (offscreenRpc === r) offscreenRpc = null;
  await platform.sessionStorage.clear();
}

async function setReenrol(v: boolean): Promise<void> {
  reenrol = v;
  if (v) await platform.localStorage.set(STORAGE.reenrol, true);
  else await platform.localStorage.remove(STORAGE.reenrol);
}

async function lock(reason: LockReason): Promise<void> {
  await dispatch({ type: "lock", reason });
}

async function raiseAlert(code: string): Promise<void> {
  alert = code;
  await platform.localStorage.set(STORAGE.alert, code);
  await refreshBadge();
}

// One operation at a time (unlock, lock, enrol, …): the state machine has no concurrent transitions.
let chain: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const p = chain.then(fn, fn);
  chain = p.catch(() => undefined);
  return p;
}

// ---------------------------------------------------------------------------------------------------
// Offscreen document

let offscreenRpc: PortRpc | null = null;
// Every create, close and existence check of the document, in order (offscreen-doc.ts).
const offscreenDoc = new OffscreenDoc({
  has: platform.hasOffscreenDocument,
  create: () => platform.createOffscreenDocument(PATHS.offscreen, OFFSCREEN_JUSTIFICATION),
  close: platform.closeOffscreenDocument,
});
let offscreenWaiters: Array<(r: PortRpc) => void> = [];

function onOffscreenPort(port: platform.Port): void {
  // D72: what the paste service of this document asks applies only while it is the current one (a
  // closed document's messages may still be queued) and only to the unlock it came under.
  const portGen = (): number => unlockGeneration;
  const current = (): boolean => offscreenRpc === r;
  const r: PortRpc = new PortRpc(port, {
    "ip.verdict": async (p) => {
      if (!isObj(p) || !hasExactly(p, ["nonce"]) || !isStr(p["nonce"], 64, 16)) throw new CodeError("bad_request");
      return ipGate.verdict(p["nonce"], 5_000);
    },
    // D72 pastes (offscreen/paste-host.ts): what the standalone paste service asks of the worker.
    "paste.changed": async () => {
      await ready;
      if (!current()) return null;
      await bumpPasteSeq();
      return null;
    },
    "paste.notify": async (p) => {
      if (!isObj(p) || !hasExactly(p, ["pasteId", "message", "canCopy"]) || !isStr(p["pasteId"], 64, 1) || !isStr(p["message"], 200, 1) || typeof p["canCopy"] !== "boolean") {
        throw new CodeError("bad_request");
      }
      await ready;
      if (!current()) return null;
      await pastes.notify({ pasteId: p["pasteId"], message: p["message"], canCopy: p["canCopy"] });
      return null;
    },
    "paste.persist": async (p) => {
      if (!isObj(p) || !hasExactly(p, ["deviceState"])) throw new CodeError("bad_request");
      await ready;
      // The paste-root HWM (crypto §23.5 check 6) lives in the device state.
      if (current() && state.name === "unlocked" && !paired.paired) await persistDeviceState(state.username, p["deviceState"]);
      return null;
    },
    "paste.alert": async (p) => {
      if (!isObj(p) || !hasExactly(p, ["code"]) || p["code"] !== "paste_root_rollback") throw new CodeError("bad_request");
      await ready;
      // The rollback alert class, but no lock (crypto §23.5 check 6): pastes stay off.
      if (current()) await raiseAlert("paste_root_rollback");
      return null;
    },
    "paste.sessionGone": async () => {
      // The generation when the close arrived, before anything awaits (vault-nudge.ts `lockIfCurrent`).
      const gen = portGen();
      await ready;
      // Socket close 4403 (api.md §18.5): the session ended or the device was revoked. Only for the
      // unlock this document's socket belonged to: an older session's close never locks a newer one.
      if (current()) await sessionGoneLock(gen);
      return null;
    },
    "paste.vaultNudge": async () => {
      await ready;
      // Review fix H2: not in `serial`, so a lock never waits for it.
      void nudges.nudge();
      return null;
    },
    // D65: the save stash's decisions in paired mode (only these methods, only while unlocked).
    "paired.vault": async (p) => {
      if (!isObj(p) || !hasExactly(p, ["method", "params"]) || !isStr(p["method"], 32) || !STASH_METHODS.includes(p["method"])) {
        throw new CodeError("bad_request");
      }
      await ready;
      if (!paired.paired) throw new CodeError("not_paired");
      return vault(p["method"], p["params"], 150_000);
    },
  });
  offscreenRpc?.close();
  offscreenRpc = r;
  // Before any waiter's call on this port, so the stash knows its mode first (D65).
  if (paired.paired && state.name === "unlocked") void r.call("paired.state", { unlocked: true }, 5_000).catch(() => undefined);
  // D72: the paste settings (§9) the offscreen paste service follows.
  void pastes.settings().then((st) => r.call("paste.config", { settings: st }, 5_000)).catch(() => undefined);
  for (const w of offscreenWaiters) w(r);
  offscreenWaiters = [];
  port.onDisconnect(() => {
    if (offscreenRpc === r) offscreenRpc = null;
    // The document may just be reconnecting (worker restart). If it's gone, the keys are gone (crypto
    // §11). Looked at after the operation in progress and the document create/close in flight: this
    // may be the port of a document a lock closed, while the next unlock is still creating its own.
    setTimeout(() => {
      void (async () => {
        await ready;
        await lockIfOffscreenGone({
          sessionLive: () => state.name === "unlocked" || state.name === "unlocking",
          doc: offscreenDoc,
          serial,
          lock: () => lock("offscreen_gone"),
        });
      })().catch(() => undefined);
    }, 1_000);
  });
}

async function ensureOffscreen(): Promise<PortRpc> {
  if (offscreenRpc && !offscreenRpc.isClosed) return offscreenRpc;
  const waiting = new Promise<PortRpc>((resolve, reject) => {
    const t = setTimeout(() => reject(new CodeError("offscreen_unavailable")), 10_000);
    offscreenWaiters.push((r) => {
      clearTimeout(t);
      resolve(r);
    });
  });
  await offscreenDoc.ensure();
  return waiting;
}

/** Vault methods the offscreen document serves in either mode (no keys involved). */
const LOCAL_METHODS: readonly string[] = ["generatePassword", "generatePassphrase", "copyText"];

async function vault(method: string, params: unknown, timeoutMs?: number): Promise<unknown> {
  if (state.name !== "unlocked") throw new CodeError("locked");
  // D65: paired = a thin client; the desktop app answers with the same result shapes.
  if (paired.paired && !LOCAL_METHODS.includes(method)) return paired.vault(method, params, timeoutMs);
  const r = await ensureOffscreen();
  const call = (): Promise<unknown> => {
    if (method === "totpFor") {
      // Standalone: the WASM's TOTP has no context check (the fill path already matched the frame).
      const o = isObj(params) ? params : {};
      return r.call("totp", { vaultId: o["vaultId"], itemId: o["itemId"] }, timeoutMs);
    }
    return r.call(method, params, timeoutMs);
  };
  try {
    return await call();
  } catch (e) {
    // Review fix H1: a background call (a nudge sync, a paste step) may have held the one-call
    // session past the offscreen wait; one more try once it is through.
    if (errorCode(e) !== "busy") throw e;
    await new Promise((res) => setTimeout(res, 300));
    return call();
  }
}

/** D65: tells the offscreen document the paired vault is unlocked (its save stash asks us). */
async function tellOffscreenPaired(): Promise<void> {
  if (!paired.paired || state.name !== "unlocked") return;
  try {
    const r = await ensureOffscreen();
    await r.call("paired.state", { unlocked: true }, 5_000);
  } catch {
    // No document: the next save capture creates one and onOffscreenPort says it again.
  }
}

// ---------------------------------------------------------------------------------------------------
// Item icons (icon-capture.ts, data-model §17): after a fill or save in a top https frame, the page's
// favicon from the browser's own cache goes to the core (standalone) or the desktop app (paired).

const icons = new IconCapture({
  vault,
  paired: () => paired.paired,
  favicon: (pageUrl, size, note) => readFavicon(() => platform.fetchFavicon(pageUrl, size), note),
  persistDeviceState: async (ds) => {
    if (state.name === "unlocked" && !paired.paired) await persistDeviceState(state.username, ds);
  },
  // The worker console (owner diagnosis): outcome code, host and reason only.
  log: (line) => console.info(line),
});

// ---------------------------------------------------------------------------------------------------
// Save/update prompt and generator fill (save.ts)

const save = new SaveFlow({
  ready: () => ready,
  state: () => state.name,
  offscreen: ensureOffscreen,
  offscreenIfAlive: async () => {
    if (offscreenRpc && !offscreenRpc.isClosed) return offscreenRpc;
    if (!(await offscreenDoc.exists())) return null;
    const t = new Promise<null>((r) => setTimeout(() => r(null), 2_000));
    return Promise.race([ensureOffscreen().catch(() => null), t]);
  },
  persistDeviceState: (ds) => (state.name === "unlocked" ? persistDeviceState(state.username, ds) : Promise.resolve()),
  activeTab: () => platform.activeTab(),
  sendToDocument: platform.sendToDocument,
  sendToFrame: platform.sendToFrame,
  scheduleExpiryCheck: (ms) => void platform.createAlarm(SAVE_EXPIRY_ALARM, ms),
  setTabBadge: platform.setTabBadge,
  lockNow: () => serial(() => lock("reauth_locked")),
  vault,
  storeMissed: (list) => (list === null ? platform.sessionStorage.remove(STORAGE.missed) : platform.sessionStorage.set(STORAGE.missed, list)),
  missedChanged: () => void refreshBadge(),
  afterSave: (vaultId, itemId, pageUrl) => icons.afterUse(vaultId, itemId, pageUrl, true, "save"),
  random: () => randomHex(16),
  now: () => Date.now(),
});

platform.onAlarm((name) => {
  if (name === SAVE_EXPIRY_ALARM) void ready.then(() => serial(() => save.onExpiryAlarm()));
});

// ---------------------------------------------------------------------------------------------------
// Server identity (api.md §2)

const ipGate = new IpGate({
  expectedIps: BUILD.expectedIps,
  pinned: BUILD.pinned,
  ownOrigin: own.origin,
  apiOrigin,
  nonceHeader: REQUEST_NONCE_HEADER,
  onMismatch: () => {
    void serial(async () => {
      await raiseAlert("server_ip_mismatch");
      await lock("server_ip_mismatch");
    });
  },
});

const debugEvents: Array<{ kind: string; initiator: string | undefined; ip?: string | undefined; ws?: boolean }> = [];
platform.onRequestSendHeaders(apiPatterns, (d) => {
  if (__PVAULT_DEV__) debugEvents.push({ kind: "send", initiator: d.initiator, ws: d.url.startsWith("ws") });
  ipGate.onSendHeaders(d);
});
platform.onResponseStarted(apiPatterns, (d) => {
  if (__PVAULT_DEV__) debugEvents.push({ kind: "response", initiator: d.initiator, ip: d.ip, ws: d.url.startsWith("ws") });
  ipGate.onResponseStarted(d);
});
platform.onRequestError(apiPatterns, (id) => ipGate.onError(id));
// D72, api.md §18.6: a WebSocket handshake may report its `ip` only here.
pastePlatform.onRequestCompleted(apiPatterns, (d) => {
  if (__PVAULT_DEV__ && d.url.startsWith("ws")) debugEvents.push({ kind: "completed", initiator: d.initiator, ip: d.ip, ws: true });
  ipGate.onCompleted(d);
});

// ---------------------------------------------------------------------------------------------------
// Native messaging lock follow (TM-R47)

const native = new NativeLockFollower({
  connect: () => platform.connectNative(NATIVE_HOST),
  onLock: (reason) => void serial(() => lock(reason)),
  scheduleRetry: (ms) => void platform.createAlarm(ALARMS.nativeReconnect, ms),
  cancelRetry: () => void platform.clearAlarm(ALARMS.nativeReconnect),
});

platform.onAlarm((name) => {
  if (name === ALARMS.nativeReconnect) void ready.then(() => native.retry());
  if (name === ALARMS.nativeSession) void ready.then(() => paired.session.retry());
});

// ---------------------------------------------------------------------------------------------------
// D65 paired mode (paired-mode.ts, native-session.ts): the desktop app is the vault

const paired = new PairedMode({
  connect: () => platform.connectNative(NATIVE_HOST),
  keys: extKey,
  local: platform.localStorage,
  storageKey: STORAGE.pairing,
  latchKey: STORAGE.pairedLockLatch,
  onDaemonState: (unlocked) => {
    void ready.then(() =>
      serial(async () => {
        if (!paired.paired) return;
        // D65B-3: the owner's lock that the desktop app didn't confirm sticks.
        if (unlocked && state.name === "locked" && !paired.lockLatched) await dispatch({ type: "paired_unlocked", label: paired.label ?? "", now: Date.now() });
        else if (!unlocked && (state.name === "unlocked" || state.name === "unlocking")) await lock("daemon_locked");
      }),
    );
    // The desktop app's state changed (authenticated, unlocked, locked): its `status` has the theme.
    void ready.then(() => refreshTheme());
  },
  // D65B-2 / D65C-2: `not_paired` before authentication, or a `pairing_removed` event (neither proven
  // by the daemon). Nothing is forgotten; the popup asks the owner.
  onNotRecognised: () => void ready.then(() => refreshBadge()),
  onAlert: (code) => void raiseAlert(code),
  // Phase 6: the desktop's "Open" (rotation.ts asks `rotation_pending_open`).
  onRotationOpen: () => void ready.then(() => rotation.onRotationOpen()).catch(() => undefined),
  // D72: the desktop app's paste list changed; an open popup lists again.
  onPastesChanged: () => void ready.then(() => bumpPasteSeq()).catch(() => undefined),
  scheduleRetry: (ms) => void platform.createAlarm(ALARMS.nativeSession, ms),
  cancelRetry: () => void platform.clearAlarm(ALARMS.nativeSession),
  activeTabUrl: async () => (await platform.activeTab())?.url ?? null,
  copyToClipboard: async (value) => (await ensureOffscreen()).call("copyText", { text: value }),
});

/** Pins and starts the pairing `pair.wait` holds (after `paired`, or the owner's `pair.accept`). */
function adoptPairing(): Promise<StateView> {
  return serial(async () => {
    const p = await paired.accept();
    // Switching from standalone: wipe that session first (its device state stays in storage, so
    // "Unpair" goes back to it; the device can be revoked from the desktop app's device list).
    if (state.name === "unlocked" || state.name === "unlocking") await lock("mode_switch");
    native.stop();
    paired.adopt(p);
    hasDevice = true;
    await setReenrol(false);
    // D65B-4: an old-kind standalone state kept for "Unpair" keeps no KEK-wrapped seed.
    await stripLegacyDeviceKey();
    if (state.name === "no_device") await dispatch({ type: "lock", reason: "mode_switch" });
    await refreshBadge();
    return view();
  });
}

/**
 * D65B-4: drops the KEK-wrapped seed of an old-kind stored device state (an offline MP oracle in a
 * copied profile); what a re-enrolment carries over stays. No-op for any other state.
 */
async function stripLegacyDeviceKey(): Promise<void> {
  const dev = await loadDevice();
  if (!dev) return;
  try {
    const r = await ensureOffscreen();
    const res = await r.call("stripLegacyDeviceKey", { deviceState: dev.deviceState }, 15_000);
    if (isObj(res) && isStr(res["deviceState"], 1 << 20, 1)) await saveDevice({ deviceState: res["deviceState"], username: dev.username });
  } catch {
    // Tried again at the next unlock attempt or pairing.
  } finally {
    await closeOffscreenIfIdle();
  }
}

/** Leaves paired mode: forget the pairing, lock (wipe), back to standalone (or first run). */
async function forgetPairing(reason: LockReason): Promise<void> {
  await paired.forget();
  hasDevice = (await loadDevice()) !== null;
  // No account left on this browser: the setup tab starts in the default theme again.
  if (!hasDevice) {
    theme = DEFAULT_THEME;
    await platform.localStorage.remove(STORAGE.theme);
  }
  await lock(reason);
}

// ---------------------------------------------------------------------------------------------------
// Lock timers (D22)

platform.setIdleDetectionInterval(IDLE_LOCK_SECONDS);
platform.onIdleStateChanged((s) => {
  if (s === "active") return;
  void ready.then(() =>
    serial(async () => {
      // D65: paired mode follows the daemon's own D22 timers; this isn't our session to lock.
      if (paired.paired) return;
      if (state.name === "unlocked" || state.name === "unlocking") await lock(s === "locked" ? "screen_locked" : "idle");
    }),
  );
});

// ---------------------------------------------------------------------------------------------------
// Pages (popup, setup tab)

async function deviceOrThrow(): Promise<StoredDevice> {
  const d = await loadDevice();
  if (!d) throw new CodeError("no_device");
  return d;
}

async function closeOffscreenIfIdle(): Promise<void> {
  if (state.name !== "unlocked" && !enrolling) {
    offscreenRpc = null;
    await offscreenDoc.close();
  }
}

async function handlePage(req: PageRequest): Promise<unknown> {
  try {
    return await handlePageInner(req);
  } finally {
    // Whatever path a request took, its MP bytes don't outlive it in this realm (P4A-6).
    if ("mp" in req) wipeBytes(req.mp);
  }
}

async function handlePageInner(req: PageRequest): Promise<unknown> {
  switch (req.type) {
    case "state.get":
      // The popup opened: look at the account theme again (paired: a desktop `status`).
      void refreshTheme();
      return view();
    case "lock":
      return serial(async () => {
        // D65: locking paired locks the desktop app (its `locked` event would follow anyway). D65B-3: if
        // the desktop app didn't confirm, this browser locks anyway and stays locked (latched) until the
        // owner unlocks in the desktop app; the popup says so.
        const confirmed = paired.paired ? await paired.ownerLock() : true;
        if (state.name === "unlocked" || state.name === "unlocking" || (!confirmed && state.name === "locked")) {
          await lock(confirmed ? "user" : "user_desktop_not_locked");
        }
        return view();
      });
    case "unlock":
      return serial(async () => {
        // D65: no MP in the extension when paired; the popup offers "Unlock in the desktop app".
        if (paired.paired) throw new CodeError("paired_mode");
        if (state.name !== "locked") throw new CodeError(state.name === "unlocked" ? "already_unlocked" : "no_device");
        // Review A C1: after a server-IP mismatch the owner must acknowledge the alert first, rather than
        // unlock straight back into the same network.
        if (alert === "server_ip_mismatch") throw new CodeError("alert_unacknowledged");
        const dev = await deviceOrThrow();
        await dispatch({ type: "unlock_start" });
        try {
          const r = await ensureOffscreen();
          const sent = r.call("unlock", { mp: req.mp, deviceState: dev.deviceState }, 120_000);
          wipeBytes(req.mp); // posted (serialised) synchronously by call(); P4A-6
          const res = await sent;
          if (!isObj(res) || !isStr(res["username"], 256, 1)) throw new CodeError("bad_wasm_output");
          await persistDeviceState(res["username"], res["deviceState"]);
          await dispatch({ type: "unlock_ok", username: res["username"], now: Date.now() });
          await refreshTheme();
          return view();
        } catch (e) {
          await dispatch({ type: "unlock_failed" });
          await closeOffscreenIfIdle();
          // The stored state is from before the WebCrypto device key, or the key is gone: offer "set up
          // this browser again" through the setup tab, which passes the stored state to the enrolment
          // (P4B-1: the remembered KDF record and high-water marks carry over).
          if (errorCode(e) === "reenrol_required") {
            await setReenrol(true);
            // D65B-4: an old-kind state loses its KEK-wrapped seed now (kept for carry-over only).
            await stripLegacyDeviceKey();
          }
          throw e;
        }
      });
    case "enrol.begin":
      return serial(async () => {
        if (paired.paired) throw new CodeError("paired_mode");
        const again = state.name === "locked" && reenrol;
        if (state.name !== "no_device" && !again) throw new CodeError("already_enrolled");
        // A re-enrolment keeps what the old state remembered (KDF floor, account id, high-water marks):
        // only an explicit "forget this server" starts from nothing (P4B-1, crypto §2.3).
        const previousDeviceState = again ? (await deviceOrThrow()).deviceState : null;
        const r = await ensureOffscreen();
        enrolling = true;
        try {
          const sent = r.call("enrolBegin", { username: req.username, deviceName: req.deviceName, mp: req.mp, previousDeviceState }, 120_000);
          wipeBytes(req.mp);
          return await sent;
        } catch (e) {
          enrolling = false;
          await closeOffscreenIfIdle();
          throw e;
        }
      });
    case "enrol.approvalState":
      return serial(async () => {
        const again = state.name === "locked" && reenrol;
        if ((state.name !== "no_device" && !again) || !enrolling || !offscreenRpc) throw new CodeError("no_enrolment");
        // Bound to the tab's own approval: a second setup tab may have replaced the enrolment since.
        const st = await offscreenRpc.call("enrolApprovalState", { approvalId: req.approvalId }, 30_000);
        if (!isStr(st, 16, 1)) throw new CodeError("bad_wasm_output");
        return { state: st };
      });
    case "enrol.finish":
    case "enrol.finishApproved":
      return serial(async () => {
        const again = state.name === "locked" && reenrol;
        if ((state.name !== "no_device" && !again) || !enrolling) throw new CodeError("no_enrolment");
        const r = await ensureOffscreen();
        const res =
          req.type === "enrol.finish"
            ? await r.call("enrolFinish", { credentialJson: req.credentialJson }, 120_000)
            : await r.call("enrolFinishApproved", { approvalId: req.approvalId }, 120_000);
        if (!isObj(res) || !isStr(res["username"], 256, 1) || !isStr(res["deviceState"], 1 << 20, 1)) {
          throw new CodeError("bad_wasm_output");
        }
        enrolling = false;
        await saveDevice({ deviceState: res["deviceState"], username: res["username"] });
        await setReenrol(false);
        await dispatch(again ? { type: "reenrolled", username: res["username"], now: Date.now() } : { type: "enrolled", username: res["username"], now: Date.now() });
        await refreshTheme();
        // Crypto §5.3 (D105 (h)): the head a fresh device verified first, for the done screen; null
        // when the session has none (a re-enrolment that carried its state over).
        return { view: view(), firstHead: parseFirstHead(res["firstHead"]) };
      });
    case "enrol.cancel":
      return serial(async () => {
        // A keyless tab names its approval: when another tab has replaced that enrolment, the
        // offscreen keeps the newer one (`{kept: true}`) and the enrolment stays open.
        const res = offscreenRpc
          ? await offscreenRpc.call("enrolCancel", req.approvalId === undefined ? {} : { approvalId: req.approvalId }, 5_000).catch(() => undefined)
          : undefined;
        if (isObj(res) && res["kept"] === true) return view();
        enrolling = false;
        await closeOffscreenIfIdle();
        return view();
      });
    case "build.keyless":
      // The compiled policy lives in the WASM (offscreen); no session, no request. The offscreen
      // document is closed again if nothing else needs it.
      return serial(async () => {
        const r = await ensureOffscreen();
        try {
          return await r.call("keylessBuild", {}, 10_000);
        } finally {
          await closeOffscreenIfIdle();
        }
      });
    case "account.actions": {
      // Keyless mode's open delayed actions (api.md §19.2), read-only. Paired: the desktop app shows
      // its own banners (with Cancel), so the popup shows none.
      if (state.name !== "unlocked" || paired.paired) return { actions: [] };
      return vault("actions", {}, 30_000);
    }
    case "tab.matches": {
      const tab = await platform.activeTab();
      if (!tab?.url) throw new CodeError("no_tab_url");
      const result = (await vault("match", { url: tab.url, topUrl: null })) as MatchResult;
      return { url: tab.url, ...result };
    }
    case "tab.fill":
      return fill.fillTop(req.vaultId, req.itemId);
    case "tab.frames":
      return fill.tabFrames();
    case "tab.fillFrame":
      return fill.fillFrame(req.vaultId, req.itemId, req.documentId, req.mode, req.which);
    case "tab.allowFrame":
      return serial(() => fill.allowFrame(req.vaultId, req.itemId, req.documentId));
    case "tab.pickField":
      return fill.pickField(req.vaultId, req.itemId);
    case "tab.removeCorrection":
      return serial(() => fill.removeCorrection(req.vaultId, req.itemId, req.correctionId));
    case "vault.reauth":
      return fill.reauth(req.vaultId, req.itemId, req.mp);
    // F5 custom form recipes (recipes.ts; form-fill.md §14).
    case "tab.recipes":
    case "recipe.preview":
    case "recipe.fill":
    case "recipe.draft":
    case "recipe.save":
      return recipes.handlePage(req);
    // F3 identities (identity.ts; form-fill.md §11).
    case "tab.identities":
      return identity.tabIdentities();
    case "tab.identityFill":
      return identity.open(req.vaultId, req.itemId);
    case "identity.pending":
      return identity.pendingView();
    case "identity.reauth":
      return identity.reauth(req.mp);
    case "identity.cancel":
      return identity.cancel();
    case "idsave.pending":
    case "idsave.commit":
    case "idsave.dismiss":
      return save.handleIdentityPage(req);
    // F4 cards (card.ts; form-fill.md §12).
    case "tab.cards":
      return card.tabCards();
    case "tab.cardFill":
      return card.open(req.vaultId, req.itemId);
    case "card.pending":
      return card.pendingView();
    case "card.reauth":
      return card.reauth(req.mp);
    case "card.cancel":
      return card.cancel();
    case "cardsave.pending":
    case "cardsave.commit":
    case "cardsave.dismiss":
      return save.handleCardPage(req);
    case "card.popout":
      return card.popoutView(req.token);
    case "card.popoutPreview":
      return card.popoutPreview(req.token, req.vaultId, req.itemId);
    case "card.popoutFill":
      try {
        return await card.popoutFill(req.token, req.vaultId, req.itemId, req.fields, req.mp === null ? null : [...req.mp]);
      } finally {
        req.mp?.fill(0);
      }
    case "card.popoutCancel":
      return card.popoutCancel(req.token);
    case "vault.search":
      return vault("search", { query: req.query });
    case "vault.itemIcons":
      // Item icons for the popup's visible list rows and item header (≤ 40, RGBA, RAM only).
      return vault("itemIcons", { items: req.items });
    case "vault.copy":
      // `approve` (D116) is the desktop app's prompt; standalone has no such check and no such key.
      return vault("copy", { vaultId: req.vaultId, itemId: req.itemId, field: req.field, ...(req.approve === true && paired.paired ? { approve: true } : {}) });
    case "vault.totp": {
      const t = await vault("totp", { vaultId: req.vaultId, itemId: req.itemId });
      // Only the period and seconds left are kept, for the in-page code row's ring (fill.ts).
      fill.noteTotp(req.vaultId, req.itemId, t);
      return t;
    }
    case "generate.password":
      return vault("generatePassword", { minLength: req.minLength, maxLength: req.maxLength });
    case "generate.passphrase":
      return vault("generatePassphrase", { words: req.words });
    case "alert.dismiss":
      alert = null;
      await platform.localStorage.remove(STORAGE.alert);
      await refreshBadge();
      return view();
    case "native.probe":
      return { desktop: await paired.probe() };
    case "pair.begin":
      // D65B-2: pairing again is allowed when the desktop app said it doesn't know this browser.
      if (paired.paired && paired.link !== "not_recognised") throw new CodeError("already_paired");
      return paired.begin(req.label);
    case "pair.wait":
      // v2.2: the desktop app approved; the owner now types the code 2 it shows (`pair.confirm`).
      await paired.wait();
      return { confirm: true };
    case "pair.confirm": {
      const r = await paired.confirm(req.code);
      // D65B-2: the desktop app now answers with another key than the pinned one: the owner confirms
      // on the setup page (`pair.accept`) or cancels; nothing is pinned until then.
      if (r.keyChanged) throw new CodeError("daemon_key_changed");
      return adoptPairing();
    }
    case "pair.accept":
      if (!paired.holding) throw new CodeError("no_pairing");
      return adoptPairing();
    case "pair.cancel":
      paired.cancel();
      return view();
    case "unpair":
      return serial(async () => {
        if (!paired.paired) throw new CodeError("not_paired");
        await forgetPairing("unpaired");
        return view();
      });
    case "unlock.desktop":
      await paired.unlockRequest();
      // D65B-3: the latch is released; if the daemon is unlocked already (its lock never went
      // through), follow it now: the owner asked.
      if (paired.session.daemonUnlocked) {
        await serial(async () => {
          if (state.name === "locked") await dispatch({ type: "paired_unlocked", label: paired.label ?? "", now: Date.now() });
        });
      }
      return view();
    case "save.pending":
    case "save.commit":
    case "save.dismiss":
    case "save.vaults":
    case "save.never":
    case "save.missed":
    case "save.missedDismiss":
    case "never.get":
    case "never.set":
    case "generated.copy":
    case "generated.fill":
      return save.handlePage(req);
    case "clipboard.clear":
      // Decision 4 "Clear now": the same no-network clear a lock does first (P4A-5). No offscreen
      // document = no copy of ours is waiting (its timer went with it).
      if (offscreenRpc) await offscreenRpc.call("clipboardClear", {}, 1_000);
      return null;
    case "theme.set": {
      // Settings → Theme: an ordinary commit (standalone) or the daemon's `set_theme` (paired); both
      // need the vault unlocked and the server/desktop reachable. The cache changes only once it
      // was written, so on an error the popup goes back to what it showed.
      const r = await vault("setTheme", { theme: req.theme }, 30_000);
      if (!isObj(r) || typeof r["changed"] !== "boolean") throw new CodeError("bad_wasm_output");
      // Standalone: the commit moved the device state on (paired: the desktop app keeps its own).
      if (state.name === "unlocked" && !paired.paired) await persistDeviceState(state.username, r["deviceState"]);
      await noteTheme(req.theme);
      return { theme: req.theme, changed: r["changed"] };
    }
    case "desktop.open":
      // Decision 6: paired only; the daemon side rate-limits it (`busy`).
      if (!paired.paired) throw new CodeError("not_paired");
      await paired.openApp();
      return null;
    case "paste.list":
    case "paste.send":
    case "paste.copy":
    case "paste.text":
    case "paste.take":
    case "paste.pin":
    case "paste.expiry":
    case "paste.delete":
    case "paste.preview":
    case "paste.save":
    case "paste.revoke":
    case "paste.reset":
    case "paste.settings":
    case "paste.setSettings":
    case "paste.devices":
      return pastes.handlePage(req);
    default:
      // Phase 6 rotation side panel (rotation.ts); `rotation.*` only (messages.ts).
      return rotation.handlePage(req);
  }
}

// ---------------------------------------------------------------------------------------------------
// Content scripts: only about their own frame (URL etc. from the browser, senders.ts)

const inlineTokens = new InlineTokens(
  () => randomHex(16),
  () => Date.now(),
);

type ContentCaller = Extract<Caller, { kind: "content" }>;

// F1 classifier requests come from pages (review F1-4): at most one in flight per document, and a
// budget per tab, so a page of busy frames can't keep the offscreen document from fills and unlock.
const classifyLimiter = new ClassifyLimiter(() => Date.now());

async function handleContent(req: ContentRequest, c: ContentCaller): Promise<unknown> {
  switch (req.type) {
    case "content.inlineOpen":
      // Locked too: the iframe then says "Unlock from the toolbar button" (DC-7: never an MP field there).
      if (state.name === "no_device") throw new CodeError("no_device");
      // F2 pick mode: only for the popup's pending "Fix fields on this page" (fill.ts `pickToken`).
      if (req.pick === true) return fill.pickToken(c, (ctx) => inlineTokens.issue(ctx));
      // F3: the popup's identity "Fill" (identity.ts `open`): honoured once, for that document.
      if (req.identity === true) return identity.openToken(c, (ctx) => inlineTokens.issue(ctx));
      // F4: the popup's card "Fill" (card.ts `open`): honoured once, for the top frame's document.
      if (req.card === true) return card.openToken(c, (ctx) => inlineTokens.issue(ctx));
      return {
        token: inlineTokens.issue({ tabId: c.tabId, frameId: c.frameId, documentId: c.documentId, url: c.url, topUrl: c.topUrl }),
      };
    case "content.saveCapture":
    case "content.savePending":
      return save.handleContent(req, c);
    case "content.saveBarOpen": {
      // The save bar's frame is drawn by the content script: it gets the account theme here
      // (content scripts don't read storage; in-page-style.ts).
      const r = await save.handleContent(req, c);
      return isObj(r) ? { ...r, theme } : r;
    }
    case "content.fillState":
      // The theme goes with it: the content script draws the field icon and the iframe's frame.
      return { ...(await fill.frameState(c, req.login, req.otp, req.usernameOnly === true, req.identity === true, req.card ?? [])), theme };
    case "content.identityCapture":
      // F3 (form-fill.md §11.7): the save offer for a submitted identity group (save.ts).
      return save.identityCapture(req, c);
    case "content.cardCapture":
      // F4 (form-fill.md §12.7): the save offer for a submitted card group (save.ts).
      return save.cardCapture(req, c);
    case "content.cardPopout":
      // F4 (D69, 2026-11-22): a card field's icon in a frame too small for the inline iframe.
      return card.popout(c);
    case "content.fillAck":
      return { accepted: fill.onAck(c, req.fillId, req.result) };
    case "content.recipeForm":
      return recipes.onReport(c, req);
    case "content.rotationForm":
      return rotation.onFormReport(c, req);
    case "content.classify":
      // F1 classifier (form-fill.md §2): pure, in either mode and any lock state; the offscreen
      // document may be created for it while locked (it holds no keys then). Nothing before setup.
      if (state.name === "no_device") return null;
      // F2: with the frame's corrections while unlocked (fill.ts `classify`). A fill's own re-scan
      // (its `fillId`, from the document it went to) isn't page-driven: it skips the limiter.
      if (req.fillId !== undefined && fill.isFill(c.documentId, req.fillId)) return fill.classify(c, req.record, req.fillId);
      // Any other `fillId` (not in flight to this document) is page-driven: limited, plain classifier.
      return classifyLimiter.run(c.documentId, c.tabId, () => fill.classify(c, req.record, req.fillId));
  }
}

// ---------------------------------------------------------------------------------------------------
// Router

async function route(message: unknown, sender: platform.Sender): Promise<Reply> {
  const caller = classifySender(sender, own);
  if (!caller) return err("not_allowed");
  await ready;
  const pk = passkey.route(message, caller);
  if (pk) return pk;
  try {
    if (caller.kind === "page") {
      const req = parsePageRequest(message);
      if (!req) return err("bad_request");
      if (!PAGE_ALLOWED[caller.page].includes(req.type)) return err("not_allowed");
      return ok(await handlePage(req));
    }
    const req = parseContentRequest(message);
    if (!req) return err("bad_request");
    if (!CONTENT_ALLOWED.includes(req.type)) return err("not_allowed");
    return ok(await handleContent(req, caller));
  } catch (e) {
    return err(errorCode(e), e instanceof PairCooldownError ? e.retryAfterS : null);
  }
}

platform.onMessage((message, sender) => route(message, sender));

platform.onConnect((port) => {
  const kind = classifyPort(port.name, port.sender, own, PORTS);
  if (kind === "offscreen") {
    onOffscreenPort(port);
    return;
  }
  if (kind === "inline") {
    onInlinePort(port);
    return;
  }
  if (isNotifyPort(port.name, port.sender, own)) {
    save.onNotifyPort(port);
    return;
  }
  // The in-page passkey bubble (DC-7): context via its one-time token, passkey.ts.
  if (isBubblePort(port.name, port.sender, own)) {
    passkey.onBubblePort(port);
    return;
  }
  port.disconnect();
});

function onInlinePort(port: platform.Port): void {
  // The inline iframe (DC-7): context via the one-time token, fills via fill.ts.
  fill.onInlinePort(port, ready, parseInlineMessage);
}

// Fill feature (fill.ts): registry of fill targets, inline port, popup fills, DC-8 acks.
const fill: FillService = new FillService({
  vault,
  sessionState: () => state.name,
  lockNow: () => serial(() => lock("reauth_locked")),
  sendToDocument: platform.sendToDocument,
  sendToTab: platform.sendToTab,
  requestUnlock: async () => {
    if (paired.paired) {
      try {
        await paired.unlockRequest();
        return "desktop";
      } catch {
        // The desktop app isn't answering: the popup says so and offers what to do.
      }
    }
    return (await platform.openActionPopup()) ? "popup" : "none";
  },
  activeTab: platform.activeTab,
  redeem: (token, tabId) => inlineTokens.redeem(token, tabId),
  persistDeviceState: async (ds) => {
    if (state.name === "unlocked") await persistDeviceState(state.username, ds);
  },
  randomId: () => randomHex(16),
  now: () => Date.now(),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
  afterFill: (vaultId, itemId, pageUrl, top) => icons.afterUse(vaultId, itemId, pageUrl, top, "fill"),
  pure: async (method, params, timeoutMs) => (await ensureOffscreen()).call(method, params, timeoutMs),
  allTabIds: () => platform.allTabIds(),
  identity: {
    context: (port, ctx) => identity.context(port, ctx),
    plan: (port, v, i, choice) => identity.plan(port, v, i, choice),
    fill: (port, v, i, choice) => identity.fill(port, v, i, choice),
    idFill: (port, v, i) => identity.idFill(port, v, i),
  },
  card: {
    context: (port, ctx) => card.context(port, ctx),
    preview: (port, v, i) => card.preview(port, v, i),
    fill: (port, v, i, fields) => card.fill(port, v, i, fields),
  },
});

// F4 card fill (card.ts): the inline card preview, the PIN / MP step of every fill, the popup's section.
const card: CardService = new CardService({
  vault,
  pure: async (method, params, timeoutMs) => (await ensureOffscreen()).call(method, params, timeoutMs),
  sessionState: () => state.name,
  paired: () => paired.paired,
  lockNow: () => serial(() => lock("reauth_locked")),
  sendToDocument: platform.sendToDocument,
  activeTab: platform.activeTab,
  expectAck: (fillId, documentId, ms) => fill.expectAck(fillId, documentId, ms),
  cancelAck: (fillId, result) => fill.cancelAck(fillId, result),
  cardFrames: (tabId) => fill.cardFrames(tabId),
  randomId: () => randomHex(16),
  now: () => Date.now(),
  openActionPopup: platform.openActionPopup,
  openWindow: async (path) => (await windows.openPopupWindow(path, 400, 600)).windowId,
  closeWindow: windows.closeWindow,
  forceWindow: () => __PVAULT_DEV__ && cardPopoutUi === "window",
});

/** e2e only (dev builds): "window" skips the toolbar popup for the card popout (D69 2026-11-22). */
let cardPopoutUi: "auto" | "window" = "auto";

// F3 identity fill (identity.ts): the inline identity preview, ID-number fills, the popup's section.
const identity: IdentityService = new IdentityService({
  vault,
  pure: async (method, params, timeoutMs) => (await ensureOffscreen()).call(method, params, timeoutMs),
  sessionState: () => state.name,
  paired: () => paired.paired,
  lockNow: () => serial(() => lock("reauth_locked")),
  sendToDocument: platform.sendToDocument,
  activeTab: platform.activeTab,
  expectAck: (fillId, documentId, ms) => fill.expectAck(fillId, documentId, ms),
  cancelAck: (fillId, result) => fill.cancelAck(fillId, result),
  identityFrames: (tabId) => fill.identityFrames(tabId),
  randomId: () => randomHex(16),
  now: () => Date.now(),
});

// F5 custom form recipes (recipes.ts): the popup's list, preview, fill and "Save this form as a recipe".
const recipes: RecipeService = new RecipeService({
  vault,
  pure: async (method, params, timeoutMs) => (await ensureOffscreen()).call(method, params, timeoutMs),
  sessionState: () => state.name,
  sendToTab: platform.sendToTab,
  sendToDocument: platform.sendToDocument,
  activeTab: platform.activeTab,
  expectAck: (fillId, documentId, ms) => fill.expectAck(fillId, documentId, ms),
  cancelAck: (fillId, result) => fill.cancelAck(fillId, result),
  persistDeviceState: async (ds) => {
    if (state.name === "unlocked") await persistDeviceState(state.username, ds);
  },
  randomId: () => randomHex(16),
  now: () => Date.now(),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
});

/** e2e only (dev builds): "window" makes every passkey request use the window, as where no bubble fits. */
let passkeyUi: "auto" | "window" = "auto";

// Passkeys (passkey.ts): content `passkey.*` requests, the in-page bubble, the passkey window.
const passkey = new PasskeyFlow({
  vault,
  sessionState: () => state.name,
  openWindow: (path) => windows.openPopupWindow(path, 420, 560),
  closeWindow: windows.closeWindow,
  persistDeviceState: async (ds) => {
    if (state.name === "unlocked") await persistDeviceState(state.username, ds);
  },
  randomToken: () => randomHex(16),
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
  lockNow: () => serial(() => lock("reauth_locked")),
  tabState: windows.tabState,
  now: () => Date.now(),
  serverOrigin: serverOrigin(BUILD),
  showBubble: async (tabId, documentId, token) => {
    if (__PVAULT_DEV__ && passkeyUi === "window") return false;
    const r = await platform.sendToDocument(tabId, documentId, { type: "passkey.bubbleShow", token });
    return isObj(r) && r["shown"] === true;
  },
  closeBubble: async (tabId, documentId) => {
    await platform.sendToDocument(tabId, documentId, { type: "passkey.bubbleClose" });
  },
  paired: () => paired.paired,
  noPasskeys: () => paired.paired && !desktopServesPasskeys(navigator.userAgent),
});
windows.onWindowRemoved((id) => passkey.onWindowRemoved(id));

// Phase 6 rotation (rotation.ts): the tab's rotation, the side panel's requests, the content task.
const rotation = new RotationService({
  vault,
  sessionState: () => state.name,
  paired: () => paired.paired,
  activeTab: platform.activeTab,
  tabUrl: rotationPlatform.tabUrl,
  navigate: rotationPlatform.navigateTab,
  createTab: rotationPlatform.createTab,
  sendToTab: platform.sendToTab,
  sendToDocument: platform.sendToDocument,
  setTabPanel: rotationPlatform.setTabPanel,
  setTabBadge: platform.setTabBadge,
  persistDeviceState: async (ds) => {
    if (state.name === "unlocked") await persistDeviceState(state.username, ds);
  },
  now: () => Date.now(),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
});
rotationPlatform.onTabActivated((tabId) => void ready.then(() => rotation.onTabActivated(tabId)));
rotationPlatform.onTabUpdated((tabId, url, complete) => void ready.then(() => rotation.onTabUpdated(tabId, url, complete)));
rotationPlatform.onTabRemoved((tabId) => rotation.onTabRemoved(tabId));
// Lead decision Q1: the toolbar action's context menu opens the panel for the tab (a user gesture, so
// `sidePanel.open` runs in the click's own task, before any await).
const ROTATION_MENU_ID = "pvault-rotation-panel";
rotationPlatform.onInstalled(() => rotationPlatform.createActionMenuItem(ROTATION_MENU_ID, "Open rotation panel"));
rotationPlatform.onMenuClicked((id, tabId) => {
  if (id === ROTATION_MENU_ID && tabId !== undefined) void rotationPlatform.openTabPanel(tabId).catch(() => undefined);
});

// ---------------------------------------------------------------------------------------------------
// D72 Paste (paste.ts): the popup's Paste tab, the context menus, notifications, the socket's needs

let pasteSeq = 0;

/** Tells an open popup the paste list changed (a counter in storage.session: UI state, no content). */
async function bumpPasteSeq(): Promise<void> {
  if (state.name !== "unlocked") return;
  pasteSeq++;
  await platform.sessionStorage.set(STORAGE.pasteSeq, pasteSeq);
}

/** Opens the popup on its Paste tab (a notification's Open; a context menu while locked). */
async function openPastePopup(): Promise<void> {
  if (state.name === "unlocked") await platform.sessionStorage.set(STORAGE.popupTab, "paste");
  if (!(await platform.openActionPopup())) await platform.openExtensionTab(`${PATHS.popup}#paste`);
}

/** `{"t":"vault"}` (paste.md §3): the standalone vault's normal sync (vault-nudge.ts). */
const nudges = new VaultNudge({
  active: () => !paired.paired && state.name === "unlocked",
  generation: () => unlockGeneration,
  sync: async () => {
    const r = offscreenRpc;
    if (!r || r.isClosed) throw new CodeError("offscreen_unavailable");
    const res = await r.call("nudgeSync", {}, 120_000);
    if (!isObj(res)) throw new CodeError("bad_wasm_output");
    return res as unknown as NudgeResult;
  },
  persist: async (ds, gen) => {
    if (gen === unlockGeneration && state.name === "unlocked") await persistDeviceState(state.username, ds);
  },
  alert: async (code, gen) => {
    if (gen === unlockGeneration) await raiseAlert(code);
  },
  lock: (gen) => sessionGoneLock(gen),
});

/** A lock for an event of one unlock (vault-nudge.ts `lockIfCurrent`). */
const sessionGoneLock = lockIfCurrent({
  generation: () => unlockGeneration,
  serial,
  active: () => !paired.paired && state.name === "unlocked",
  lock: () => lock("session_ended"),
});

/** A PNG of the small key mark for notifications (they need a raster icon), made once. */
let noticeIcon: Promise<string> | null = null;
function markIcon(): Promise<string> {
  noticeIcon ??= (async () => {
    const c = new OffscreenCanvas(64, 64);
    const g = c.getContext("2d");
    if (!g) return "";
    g.fillStyle = "#16181b";
    g.fillRect(0, 0, 64, 64);
    g.translate(8, 8);
    g.scale(0.75, 0.75);
    g.fillStyle = "#e8e6e1";
    g.fill(new Path2D(MARK_SMALL_D), "evenodd");
    const bytes = new Uint8Array(await (await c.convertToBlob({ type: "image/png" })).arrayBuffer());
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return `data:image/png;base64,${btoa(bin)}`;
  })();
  return noticeIcon;
}

const pastes = new PasteService({
  mode: () => (paired.paired ? "paired" : "standalone"),
  unlocked: () => state.name === "unlocked",
  offscreen: async (method, params, timeoutMs) => (await ensureOffscreen()).call(method, params, timeoutMs),
  pushSettings: async (st) => {
    const r = offscreenRpc;
    if (r && !r.isClosed) await r.call("paste.config", { settings: st }, 5_000);
  },
  paired: (type, fields, timeoutMs) => paired.session.request(type, fields, timeoutMs),
  settingsStore: {
    get: () => platform.localStorage.get(STORAGE.pasteSettings),
    set: (v) => platform.localStorage.set(STORAGE.pasteSettings, v),
  },
  notifications: {
    show: async (id, title, message, buttons) => pastePlatform.showNotification(id, await markIcon(), title, message, buttons),
    clear: pastePlatform.clearNotification,
    ids: pastePlatform.notificationIds,
  },
  openPopup: openPastePopup,
  setTabBadge: platform.setTabBadge,
  tabBadge: pastePlatform.tabOwnBadge,
  setTimer: (fn, ms) => setTimeout(fn, ms),
});

rotationPlatform.onInstalled(() => {
  pastePlatform.createPageMenuItem(MENU.selection, MENU_TITLES.selection, "selection");
  pastePlatform.createPageMenuItem(MENU.link, MENU_TITLES.link, "link");
  pastePlatform.createPageMenuItem(MENU.page, MENU_TITLES.page, "page");
});
pastePlatform.onPageMenuClicked((c) => void ready.then(() => pastes.onMenu(c)).catch(() => undefined));
pastePlatform.onNotificationButton((id, index) => void ready.then(() => pastes.onNotificationButton(id, index)).catch(() => undefined));
pastePlatform.onNotificationClicked((id) => void ready.then(() => pastes.onNotificationClicked(id)).catch(() => undefined));

// ---------------------------------------------------------------------------------------------------
// Start

async function init(): Promise<void> {
  // Audit run 1, N1: before anything is read or written there.
  await platform.restrictLocalStorage();
  const [device, mirrorRaw, alertRaw, offscreenAlive, reenrolRaw, isPaired, themeRaw] = await Promise.all([
    loadDevice(),
    platform.sessionStorage.get(STORAGE.session),
    platform.localStorage.get(STORAGE.alert),
    platform.hasOffscreenDocument(),
    platform.localStorage.get(STORAGE.reenrol),
    paired.load(),
    platform.localStorage.get(STORAGE.theme),
  ]);
  // A cached value is untrusted: parsed like themeFromCache (src/shared/theme.ts).
  theme = parseTheme(themeRaw);
  hasDevice = device !== null || isPaired;
  reenrol = reenrolRaw === true;
  alert = isStr(alertRaw, 64, 1) ? alertRaw : null;
  // D65: a paired worker starts locked; the authenticated session unlocks it if the daemon is.
  const mirror = isPaired ? null : parseMirror(mirrorRaw);
  state = initialState(hasDevice, mirror, offscreenAlive);
  // D65B-3: a latched lock survives a worker restart, and the popup keeps saying why.
  if (isPaired && paired.lockLatched && state.name === "locked") state = { name: "locked", reason: "user_desktop_not_locked" };
  if (isPaired) paired.start();
  if (state.name === "unlocked") {
    native.start();
    await save.restoreMissed(await platform.sessionStorage.get(STORAGE.missed));
  } else {
    // Whatever a dead session left behind goes (TM-R19); a locked extension keeps no offscreen
    // document, not even for a pending save (review A C3).
    // Only the hosts of logins missed while locked stay (form-fill.md §13.1): no secret.
    const missed = await platform.sessionStorage.get(STORAGE.missed);
    await platform.sessionStorage.clear();
    if (hasDevice) await save.restoreMissed(missed);
    if (offscreenAlive) await offscreenDoc.close();
  }
  await refreshBadge();
}

const ready: Promise<void> = init();

if (__PVAULT_DEV__) {
  // e2e hooks (dev build only; the define removes this block from prod).
  (globalThis as Record<string, unknown>)["__pvaultDebug"] = {
    ready: () => ready,
    view: () => view(),
    debugEvents: () => debugEvents.slice(),
    probeMeta: async () => {
      const r = await ensureOffscreen();
      return r.call("debug.probeMeta", {}, 15_000);
    },
    closeOffscreen: () => offscreenDoc.close(),
    // F1 / C3 as amended (form-fill.md §2): what a live offscreen document holds. `pending` = saves
    // stashed, `vault` = how it answers a session method ("locked" for a keyless, classify-only one).
    // Null while no document is connected; never creates one.
    offscreenProbe: async () => {
      const r = offscreenRpc;
      if (!r || r.isClosed) return null;
      const pending = await r.call("save.count", {}, 5_000);
      let vault = "answered";
      try {
        await r.call("theme", {}, 5_000);
      } catch (e) {
        vault = errorCode(e);
      }
      return { pending, vault };
    },
    passkeyUi: (ui: "auto" | "window") => {
      passkeyUi = ui;
    },
    cardPopoutUi: (ui: "auto" | "window") => {
      cardPopoutUi = ui;
    },
  };
}
