// The standalone extension's paste service (D72, paste.md §3, §5, §8.6), in the offscreen document next
// to the one `VaultSession`: the paste root, the socket (paste-socket.ts) or the 15 s polling fallback,
// the decrypted list (in the WASM instance; this module keeps only the summaries a list shows), the
// opt-in notifications and auto-copy, and the worker's `paste.*` requests. Everything is dropped on
// lock (`stop`), with the session. Pure apart from the injected session, worker calls, socket, timers
// and blob functions, so the unit tests run it against fakes.

import { bytesToB64 } from "../shared/b64.js";
import { CodeError, errorCode } from "../shared/port-rpc.js";
import {
  type DeviceNames,
  type IsLive,
  type ListCause,
  type PasteSettings,
  type PasteSummary,
  IMAGE_MIME,
  autoCopyPick,
  clampLifetime,
  deviceNames,
  isLifetime,
  LIFETIME_MS,
  lifetimesFor,
  liveArrivals,
  noticeCanCopy,
  noticeText,
  parseDevices,
  parseSummary,
  previewSize,
  safeFileName,
  sniffImage,
  toNotify,
  withinCap,
} from "../shared/paste.js";
import type { RpcHandler } from "../shared/port-rpc.js";
import { hasExactly, isB64Url, isBool, isObj, isStr, type Obj } from "../shared/validate.js";
import type { Verdict } from "../background/ip-check.js";
import { PasteSocket, type SocketLike, type WsEvent } from "./paste-socket.js";
import type { VaultSession } from "./wasm-api.js";

/** The session methods this service uses. */
export type PasteSession = Pick<
  VaultSession,
  | "ensureFresh"
  | "deviceState"
  | "pasteRootStatus"
  | "ensurePasteRoot"
  | "resetPasteRoot"
  | "pasteMaxFileBytes"
  | "pasteMaxLifetimeS"
  | "pasteDevices"
  | "preparePaste"
  | "uploadPaste"
  | "uploadPasteStep"
  | "pasteFileStep"
  | "pasteFileTake"
  | "dropPasteFile"
  | "dropPreparedPaste"
  | "listPastes"
  | "pasteSeq"
  | "pasteText"
  | "takePaste"
  | "pasteFile"
  | "setPastePinned"
  | "setPasteExpiry"
  | "deletePaste"
  | "pasteWsAuthMessage"
>;

/** A notification to raise (§5.2): sender and kind only. */
export interface Notice {
  readonly pasteId: string;
  readonly message: string;
  readonly canCopy: boolean;
}

/** What the service asks of the service worker. */
export interface PasteWorker {
  verdict(nonce: string): Promise<Verdict>;
  /** The list changed: open popups read it again. */
  changed(): void;
  notify(n: Notice): void;
  /** The device state moved on (the paste-root HWM): persist it. */
  persist(deviceStateB64: string): void;
  /** `paste_root_rollback`: the alert, no lock (crypto §23.5 check 6). */
  alert(code: string): void;
  /** Socket close `4403`: the session is gone. */
  sessionGone(): void;
  /** `{"t":"vault"}`: run the normal sync. */
  vaultNudge(): void;
}

export interface PasteHostDeps {
  readonly worker: PasteWorker;
  /** The copy path (vault-host.ts): `secret` copies get the 30 s clear. */
  readonly copy: (text: string, secret: boolean) => { clearInMs: number | null };
  readonly openSocket: (url: string) => SocketLike;
  readonly wsUrl: (nonce: string) => string;
  readonly parseWs: (frame: string) => WsEvent;
  /**
   * The core's liveness rule (WASM `pasteIsLive`; paste.md §5.3 "Live", TM-R55, D105 (b)): whether a
   * paste may be notified or auto-copied. False while the module isn't loaded.
   */
  readonly isLive: IsLive;
  /** Resolves once no other WASM call (HIBP step, icon write) holds the session, or false after maxMs. */
  readonly settled: (maxMs?: number) => Promise<boolean>;
  readonly settings: () => PasteSettings;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
  readonly now: () => number;
  readonly random: () => number;
  readonly nonce: () => string;
  /** `blob:` URLs: made from bytes (the Blob copies them), revoked, and read (the popup's files). */
  readonly blob: {
    create(bytes: Uint8Array, type: string): string;
    revoke(url: string): void;
    read(url: string): Promise<Uint8Array>;
  };
  /** `blob:chrome-extension://<own id>/`: the only blob URLs read for a send. */
  readonly ownBlobPrefix: string;
  /**
   * The browser's image decoder (§10): the first frame of `bytes` (of the sniffed `type`), scaled to
   * fit `max` px, as a PNG data URL (a still). Null when it doesn't decode.
   */
  readonly thumb: (bytes: Uint8Array, type: string, max: number) => Promise<string | null>;
}

export type HostState = "off" | "starting" | "ready" | "needs_reset" | "rollback_detected" | "unavailable";

/** Polling interval when the socket can't be used (§3). */
export const POLL_MS = 15_000;
/** `{"t":"vault"}` nudges are debounced (§3). */
export const VAULT_DEBOUNCE_MS = 2_000;
/** `blob:` URLs handed out (preview, save) are revoked after this at the latest. */
export const BLOB_TTL_MS = 30_000;
/** Thumbnails: at most this many per unlock, this many px a side. */
const MAX_THUMBS = 64;
const THUMB_PX = 256;
/** Retry of a root/list failure: 1 s → 30 s (§14). */
const RETRY_MAX_MS = 30_000;

function params(v: unknown, keys: readonly string[]): Obj {
  if (!isObj(v) || !hasExactly(v, keys)) throw new CodeError("bad_request");
  return v;
}

function pasteId(v: unknown): string {
  if (!isB64Url(v, 64)) throw new CodeError("bad_request");
  return v;
}

function parsed(json: string): unknown {
  try {
    return JSON.parse(json) as unknown;
  } catch {
    throw new CodeError("bad_wasm_output");
  }
}

function summaryOf(json: string): unknown {
  const v = parsed(json);
  if (parseSummary(v) === null) throw new CodeError("bad_wasm_output");
  return v;
}

export class PasteHost {
  private s: PasteSession | null = null;
  private stateName: HostState = "off";
  private socket: PasteSocket | null = null;
  private polling = false;
  private pollTimer: unknown = null;
  private retryTimer: unknown = null;
  private retries = 0;
  private vaultTimer: unknown = null;
  private maxFileBytes: number | null = null;
  /** The server's paste lifetime cap in seconds (D90, `GET /v1/meta`); `null` = none or unknown. */
  private maxLifetimeS: number | null = null;
  /** The error code of the last failed start (shown as "unavailable"; a code, never content). */
  private reason: string | null = null;
  /** Device names for notifications (api §18.5a), and when they were read. */
  private names: DeviceNames = new Map();
  private namesAt = -Infinity;
  /** The last list's raw summaries (what the worker hands to the popup). */
  private entries: unknown[] = [];
  /**
   * Every paste a list of this unlock held, and every paste sent from here (§5.3 "Live", rule 2). It
   * only grows until the lock: a paste the server stops listing and serves again later was seen.
   */
  private known = new Set<string>();
  /** When the paste service started for this unlock (device clock, ms): the liveness rule's unlock start. */
  private unlockStartedAt = 0;
  private listedOnce = false;
  /** The account's paste `seq` at the last **completed** list. */
  private seq: number | null = null;
  private listing: Promise<void> | null = null;
  /** Lists asked for while one ran (review fix M3): catch-up runs first, then live, never merged. */
  private pendingCatchUp = false;
  private pendingLiveSeq: number | null = null;
  /** Decoded thumbnails for this unlock (non-Secret only; §10: RAM, dropped on lock). */
  private readonly thumbs = new Map<string, { thumb: string; width: number; height: number }>();
  private inflight = 0;
  private idle: Array<() => void> = [];
  private readonly blobs = new Map<string, unknown>();
  /** Bumped on every start/stop: work of an older session is dropped. */
  private gen = 0;

  constructor(private readonly d: PasteHostDeps) {}

  get state(): HostState {
    return this.stateName;
  }

  /** Socket up and authenticated. */
  get live(): boolean {
    return this.socket?.live === true;
  }

  /** Resolves true once no paste call holds the WASM session, or false after `maxMs`. */
  async settledFor(maxMs: number): Promise<boolean> {
    if (this.inflight === 0) return true;
    let timer: unknown = null;
    const late = new Promise<false>((r) => {
      timer = this.d.setTimer(() => r(false), maxMs);
    });
    const done = new Promise<true>((r) => this.idle.push(() => r(true)));
    try {
      return await Promise.race([done, late]);
    } finally {
      this.d.clearTimer(timer);
    }
  }

  /** Runs one async WASM call, counted for `settledFor`. */
  private async track<T>(fn: () => Promise<T>): Promise<T> {
    this.inflight++;
    try {
      return await fn();
    } finally {
      this.inflight--;
      if (this.inflight === 0) for (const w of this.idle.splice(0)) w();
    }
  }

  /**
   * A synchronous WASM read now, and on `busy` (another call holds the session) once more after the
   * other calls are through, waiting at most `maxWaitMs` in all.
   */
  private async readNow<T>(fn: (s: PasteSession) => T, maxWaitMs = 5_000): Promise<T> {
    try {
      return fn(this.need());
    } catch (e) {
      if (errorCode(e) !== "busy") throw e;
    }
    const start = this.d.now();
    await this.d.settled(maxWaitMs);
    await this.settledFor(Math.max(0, maxWaitMs - (this.d.now() - start)));
    return fn(this.need());
  }

  /** Forgets a sealed paste; on `busy`, again once the session is free (it never outlives the lock). */
  private async dropPrepared(s: PasteSession, id: string): Promise<void> {
    for (let i = 0; i < 3 && this.s === s; i++) {
      try {
        s.dropPreparedPaste(id);
        return;
      } catch (e) {
        if (errorCode(e) !== "busy") return;
        await this.d.settled();
        await this.settledFor(5_000);
      }
    }
  }

  /** Downloads a file paste step by step (8 MiB per call, the session free between them). */
  private async download(s: PasteSession, id: string, reveal: boolean): Promise<Uint8Array> {
    try {
      for (;;) {
        const st = parsed(await this.track(() => s.pasteFileStep(id, reveal)));
        if (this.s !== s) throw new CodeError("locked");
        if (!isObj(st)) throw new CodeError("bad_wasm_output");
        if (st["done"] === true) break;
      }
      return await this.readNow((x) => x.pasteFileTake(id));
    } catch (e) {
      try {
        if (this.s === s) s.dropPasteFile(id);
      } catch {
        // Busy or locked: the buffer goes with the session at the latest.
      }
      throw e;
    }
  }

  private need(): PasteSession {
    if (!this.s) throw new CodeError("locked");
    return this.s;
  }

  /**
   * Hands the device state (the paste-root HWM) to the worker. A synchronous WASM read: it waits for
   * other calls first; a session still busy is left for the next persist (every later save carries the
   * same state, HWM included).
   */
  private async persist(): Promise<void> {
    const s = this.s;
    if (!s || !(await this.d.settled())) return;
    if (this.s !== s) return;
    try {
      this.d.worker.persist(bytesToB64(s.deviceState()));
    } catch {
      // `busy`: see above.
    }
  }

  // -------------------------------------------------------------------------------------------------
  // Lifecycle

  /** After an unlock: root, first list (no notifications, no auto-copy), then the socket. */
  start(s: PasteSession): void {
    this.stop();
    this.s = s;
    this.unlockStartedAt = this.d.now();
    const gen = ++this.gen;
    this.stateName = "starting";
    void this.boot(gen);
  }

  /** Lock: socket closed, timers cleared, every summary and `blob:` URL dropped. */
  stop(): void {
    this.gen++;
    this.s = null;
    this.stateName = "off";
    this.socket?.stop();
    this.socket = null;
    this.polling = false;
    for (const t of [this.pollTimer, this.retryTimer, this.vaultTimer]) if (t !== null) this.d.clearTimer(t);
    this.pollTimer = this.retryTimer = this.vaultTimer = null;
    this.entries = [];
    this.known = new Set();
    this.unlockStartedAt = 0;
    this.listedOnce = false;
    this.seq = null;
    this.listing = null;
    this.pendingCatchUp = false;
    this.pendingLiveSeq = null;
    this.thumbs.clear();
    this.maxFileBytes = null;
    this.maxLifetimeS = null;
    this.retries = 0;
    this.names = new Map();
    this.namesAt = -Infinity;
    for (const [url, t] of this.blobs) {
      this.d.clearTimer(t);
      this.d.blob.revoke(url);
    }
    this.blobs.clear();
  }

  private async boot(gen: number): Promise<void> {
    const s = this.s;
    if (!s) return;
    try {
      const status = parsed(await this.track(() => s.pasteRootStatus()));
      if (gen !== this.gen) return;
      await this.persist();
      const st = isObj(status) ? status["state"] : null;
      if (st === "needs_reset") {
        this.stateName = "needs_reset";
        this.d.worker.changed();
        return;
      }
      if (st !== "missing" && st !== "ready") throw new CodeError("bad_wasm_output");
      await this.track(() => s.ensurePasteRoot());
      if (gen !== this.gen) return;
      await this.persist();
      this.maxFileBytes = await this.track(() => s.pasteMaxFileBytes()).catch(() => null);
      if (gen !== this.gen) return;
      this.maxLifetimeS = await this.track(() => s.pasteMaxLifetimeS()).catch(() => null);
      if (gen !== this.gen) return;
      this.stateName = "ready";
      this.retries = 0;
      await this.list("unlock");
      if (gen !== this.gen) return;
      this.startSocket(gen);
    } catch (e) {
      if (gen !== this.gen) return;
      const code = errorCode(e);
      if (code === "paste_root_rollback") {
        // Alert, don't lock; pastes stay off until a grant at or above the HWM verifies (§23.5).
        this.stateName = "rollback_detected";
        this.d.worker.alert(code);
        this.d.worker.changed();
        return;
      }
      if (code === "paste_root_stale_epoch") {
        this.stateName = "needs_reset";
        this.d.worker.changed();
        return;
      }
      this.stateName = "unavailable";
      this.reason = code;
      this.d.worker.changed();
      this.scheduleBoot(gen);
    }
  }

  private scheduleBoot(gen: number): void {
    const wait = Math.min(RETRY_MAX_MS, 1_000 * 2 ** Math.min(this.retries++, 5));
    this.retryTimer = this.d.setTimer(() => {
      this.retryTimer = null;
      if (gen === this.gen) void this.boot(gen);
    }, wait);
  }

  private startSocket(gen: number): void {
    const sock = new PasteSocket({
      url: this.d.wsUrl,
      open: this.d.openSocket,
      nonce: this.d.nonce,
      verdict: (n) => this.d.worker.verdict(n),
      authMessage: (maxWaitMs: number) => this.readNow((s) => s.pasteWsAuthMessage(), maxWaitMs),
      refresh: async () => {
        const s = this.need();
        await this.track(() => s.ensureFresh());
      },
      parse: this.d.parseWs,
      onEvent: (e) => {
        if (gen === this.gen) this.onEvent(e);
      },
      onFallback: () => {
        if (gen === this.gen) this.startPolling(gen);
      },
      onSessionGone: () => {
        if (gen === this.gen) this.d.worker.sessionGone();
      },
      setTimer: this.d.setTimer,
      clearTimer: this.d.clearTimer,
      now: this.d.now,
      random: this.d.random,
    });
    this.socket = sock;
    sock.start();
  }

  /** §3: no socket verdict for this browser: `GET /v1/pastes` every 15 s while unlocked. */
  private startPolling(gen: number): void {
    this.socket = null;
    if (this.polling) return;
    this.polling = true;
    this.d.worker.changed();
    const tick = (): void => {
      this.pollTimer = this.d.setTimer(() => {
        this.pollTimer = null;
        if (gen !== this.gen) return;
        void this.list("catch_up")
          .catch(() => undefined)
          .finally(() => {
            if (gen === this.gen) tick();
          });
      }, POLL_MS);
    };
    tick();
  }

  private onEvent(e: WsEvent): void {
    switch (e.t) {
      case "ready":
        // A (re)connect: catch up. Nothing that came meanwhile notifies as live (§5.3).
        if (this.listedOnce) void this.list("catch_up").catch(() => undefined);
        this.d.worker.changed();
        return;
      case "paste":
        if (this.seq === null || e.seq > this.seq) void this.list("live", e.seq).catch(() => undefined);
        return;
      case "vault":
        if (this.vaultTimer !== null) this.d.clearTimer(this.vaultTimer);
        this.vaultTimer = this.d.setTimer(() => {
          this.vaultTimer = null;
          this.d.worker.vaultNudge();
        }, VAULT_DEBOUNCE_MS);
        return;
      case "alive":
      case "ignored":
        return;
    }
  }

  // -------------------------------------------------------------------------------------------------
  // The list and arrivals

  /**
   * Lists (one at a time), then the arrival rules. Review fix M3: lists asked for while one runs are
   * not merged: a catch-up list runs first, then a live one, and the live one only if its nudge's
   * `seq` is above the last completed list's. Arrivals count as live only when first seen in a list
   * started for such a nudge, and only by the core's rule (`isLive`; §5.3 "Live", D105 (b)): the
   * server's nudge and list alone never decide what is notified or lands on the clipboard.
   */
  async list(cause: ListCause, nudgeSeq: number | null = null): Promise<void> {
    if (this.listing) {
      if (cause === "live") this.pendingLiveSeq = Math.max(this.pendingLiveSeq ?? 0, nudgeSeq ?? 0);
      else this.pendingCatchUp = true;
      return this.listing;
    }
    const gen = this.gen;
    const run = this.listOnce(cause, nudgeSeq).finally(() => {
      // A list of an older unlock never touches the new session's state.
      if (gen !== this.gen || this.listing !== run) return;
      this.listing = null;
      if (this.pendingCatchUp) {
        this.pendingCatchUp = false;
        void this.list("catch_up").catch(() => undefined);
      } else if (this.pendingLiveSeq !== null) {
        const n = this.pendingLiveSeq;
        this.pendingLiveSeq = null;
        if (this.seq === null || n > this.seq) void this.list("live", n).catch(() => undefined);
      }
    });
    this.listing = run;
    return run;
  }

  private async listOnce(cause: ListCause, nudgeSeq: number | null): Promise<void> {
    const s = this.need();
    const gen = this.gen;
    const before = this.seq;
    // Live only for a nudge above what the last completed list already had.
    const live = cause === "live" && nudgeSeq !== null && (before === null || nudgeSeq > before);
    const effective: ListCause = cause === "live" && !live ? "catch_up" : cause;
    const raw = parsed(await this.track(() => s.listPastes()));
    if (gen !== this.gen) return;
    if (!isObj(raw) || !Array.isArray(raw["entries"])) throw new CodeError("bad_wasm_output");
    const summaries: PasteSummary[] = [];
    for (const e of raw["entries"] as unknown[]) {
      const p = parseSummary(e);
      if (!p) throw new CodeError("bad_wasm_output");
      summaries.push(p);
    }
    const first = !this.listedOnce;
    // D105 (b), audit run 2 (TM-R55): notified or auto-copied only what the core's rule passes: through
    // a nudge (not this unlock's first list), in no earlier list of this unlock, and with a
    // sender-bound creation time inside this unlock and the live window. The rest is listed only.
    const came = liveArrivals(summaries, this.known, live && !first, this.unlockStartedAt, this.d.now(), this.d.isLive);
    const prior = JSON.stringify(this.entries);
    this.entries = raw["entries"] as unknown[];
    // Seen from now on, whatever kind of list this was (a quiet list too): never replaced, so a paste
    // the server drops from one list and serves again in a later one doesn't look new.
    for (const x of summaries) this.known.add(x.pasteId);
    this.seq = typeof raw["seq"] === "number" ? raw["seq"] : this.seq;
    this.listedOnce = true;
    // Only a real change tells open popups to read the list again (they then don't list themselves).
    if (first || JSON.stringify(this.entries) !== prior) this.d.worker.changed();
    if (first) return;
    const settings = this.d.settings();
    const notify = toNotify(came, effective, settings.notifications);
    // A sender this browser can't name yet (a device enrolled since): read the names again, at most once a minute.
    if (notify.some((a) => !this.names.has(a.senderDeviceId))) await this.readNames(false).catch(() => undefined);
    if (gen !== this.gen) return;
    for (const a of notify) {
      this.d.worker.notify({ pasteId: a.pasteId, message: noticeText(a, this.names), canCopy: noticeCanCopy(a) });
    }
    const pick = autoCopyPick(came, effective, settings.autoCopy);
    if (pick) await this.autoCopy(pick, gen).catch(() => undefined);
  }

  /** §5.3: puts one live arrival on the clipboard (a targeted one-time paste is taken first). */
  private async autoCopy(p: PasteSummary, gen: number): Promise<void> {
    const s = this.need();
    if (p.oneTime && !p.taken) {
      const taken = parseSummary(parsed(await this.track(() => s.takePaste(p.pasteId))));
      if (gen !== this.gen) return;
      this.d.worker.changed();
      // Its kind shows only now. A one-time file (or image) is never copied: it stays in the list as
      // taken, with "Save as…" (review fix; the spec follows).
      if (!taken || taken.kind !== "text") return;
    }
    await this.copyPaste(p.pasteId, gen);
  }

  /** `GET /v1/paste-devices` (api §18.5a): the raw answer, and the names kept for notifications. */
  private async readNames(force: boolean): Promise<unknown> {
    const s = this.need();
    if (!force && this.d.now() - this.namesAt < 60_000) return null;
    const raw = parsed(await this.track(() => s.pasteDevices()));
    const p = parseDevices(raw);
    if (!p) throw new CodeError("bad_wasm_output");
    this.names = deviceNames(p.devices);
    this.namesAt = this.d.now();
    return raw;
  }

  /** Copies a text paste (Secret ones too: an explicit action, or live auto-copy). */
  private async copyPaste(id: string, gen: number): Promise<{ clearInMs: number | null }> {
    const s = this.need();
    const out = parsed(await this.track(() => s.pasteText(id, true)));
    if (gen !== this.gen) throw new CodeError("locked");
    if (!isObj(out) || !isStr(out["text"], 2_000_000) || !isBool(out["secret"])) throw new CodeError("bad_wasm_output");
    if (out["text"] === "") throw new CodeError("paste_empty");
    return this.d.copy(out["text"], out["secret"]);
  }

  /** The view the worker hands to the popup. */
  view(): unknown {
    return {
      mode: "standalone",
      state: this.stateName,
      live: this.live,
      polling: this.polling,
      reason: this.stateName === "unavailable" ? this.reason : null,
      max_file_bytes: this.maxFileBytes,
      max_lifetime_s: this.maxLifetimeS,
      entries: this.entries,
    };
  }

  private blobUrl(bytes: Uint8Array, type: string): string {
    const url = this.d.blob.create(bytes, type);
    bytes.fill(0);
    const t = this.d.setTimer(() => this.revoke(url), BLOB_TTL_MS);
    this.blobs.set(url, t);
    return url;
  }

  private revoke(url: string): void {
    const t = this.blobs.get(url);
    if (t === undefined) return;
    this.d.clearTimer(t);
    this.blobs.delete(url);
    this.d.blob.revoke(url);
  }

  /** An entry of the last list, or `paste_unknown`. */
  private entry(id: string): PasteSummary {
    for (const e of this.entries) {
      const s = parseSummary(e);
      if (s?.pasteId === id) return s;
    }
    throw new CodeError("paste_unknown");
  }

  private ready(): PasteSession {
    const s = this.need();
    if (this.stateName !== "ready") throw new CodeError(this.stateName === "starting" ? "busy" : `paste_${this.stateName}`);
    return s;
  }

  // -------------------------------------------------------------------------------------------------
  // The worker's requests (popup, context menus, notifications)

  readonly handlers: Readonly<Record<string, RpcHandler>> = {
    "paste.list": async (p) => {
      const o = params(p, ["refresh"]);
      if (!isBool(o["refresh"])) throw new CodeError("bad_request");
      if (o["refresh"] && this.stateName === "ready") await this.list("catch_up").catch(() => undefined);
      return this.view();
    },

    "paste.send": async (p) => {
      const o = params(p, ["draft", "text", "fileUrl"]);
      if (!isStr(o["draft"], 64 * 1024, 2)) throw new CodeError("bad_request");
      const s = this.ready();
      let content: Uint8Array;
      if (o["fileUrl"] !== null) {
        if (o["text"] !== null || !isStr(o["fileUrl"], 512) || !o["fileUrl"].startsWith(this.d.ownBlobPrefix)) throw new CodeError("bad_request");
        try {
          content = await this.d.blob.read(o["fileUrl"]);
        } catch {
          throw new CodeError("paste_file_unreadable");
        }
        if (this.maxFileBytes !== null && content.length > this.maxFileBytes) {
          content.fill(0);
          throw new CodeError("paste_file_too_large");
        }
      } else {
        // An empty text only with a page URL ("Send this page", §4).
        if (!isStr(o["text"], 2_000_000, 0)) throw new CodeError("bad_request");
        content = new TextEncoder().encode(o["text"]);
      }
      // The draft takes the server's limit (refused before encryption, §4).
      let draft: string;
      try {
        const d = JSON.parse(o["draft"]) as Record<string, unknown>;
        if (!isObj(d)) throw new Error("draft");
        if (o["fileUrl"] === null && content.length === 0 && !isStr(d["page_url"], 8192, 1)) throw new Error("empty");
        d["max_file_bytes"] = this.maxFileBytes;
        // D90 (paste.md §2): under the server's cap a default lifetime the cap doesn't allow is
        // clamped to the longest it does; a chosen one is refused (the server would refuse it).
        if (this.maxLifetimeS !== null && !withinCap(d["lifetime_ms"], this.maxLifetimeS)) {
          if (d["lifetime_chosen"] === true) throw new CodeError("paste_lifetime_cap");
          d["lifetime_ms"] = LIFETIME_MS[clampLifetime("never", this.maxLifetimeS)];
        }
        draft = JSON.stringify(d);
      } catch (e) {
        content.fill(0);
        if (errorCode(e) === "paste_lifetime_cap") throw e;
        throw new CodeError("bad_request");
      }
      let prepared: unknown;
      try {
        prepared = parsed(await this.readNow((x) => (x === s ? x.preparePaste(draft, content) : "")));
      } finally {
        content.fill(0);
      }
      if (!isObj(prepared) || !isB64Url(prepared["paste_id"], 64)) throw new CodeError("bad_wasm_output");
      const id = prepared["paste_id"];
      let summary: unknown;
      try {
        // Review fix M2: step by step (one 8 MiB part per call), so a fill or a match runs between.
        for (;;) {
          const st = parsed(await this.track(() => s.uploadPasteStep(id)));
          if (this.s !== s) throw new CodeError("locked");
          if (!isObj(st)) throw new CodeError("bad_wasm_output");
          if (st["done"] === true) {
            if (parseSummary(st["paste"]) === null) throw new CodeError("bad_wasm_output");
            summary = st["paste"];
            break;
          }
        }
      } catch (e) {
        // A failed send shows an error with no content; the sealed paste isn't kept for a resume.
        await this.dropPrepared(s, id);
        throw e;
      }
      // Sent from here: seen (the same unlock; a lock in between dropped the set).
      if (this.s === s) this.known.add(id);
      void this.list("catch_up").catch(() => undefined);
      return { paste: summary, auto_secret: prepared["auto_secret"] === true };
    },

    "paste.copy": async (p) => {
      const o = params(p, ["pasteId"]);
      const id = pasteId(o["pasteId"]);
      this.ready();
      const gen = this.gen;
      const e = this.entry(id);
      if (e.oneTime && !e.taken) {
        // §5.2: for one-time pastes Copy takes it.
        const s = this.need();
        const taken = parseSummary(parsed(await this.track(() => s.takePaste(id))));
        this.d.worker.changed();
        if (!taken || taken.kind !== "text") throw new CodeError("paste_not_text");
      }
      const r = await this.copyPaste(id, gen);
      void this.list("catch_up").catch(() => undefined);
      return r;
    },

    "paste.text": async (p) => {
      const o = params(p, ["pasteId", "reveal"]);
      const id = pasteId(o["pasteId"]);
      if (!isBool(o["reveal"])) throw new CodeError("bad_request");
      const s = this.ready();
      const out = parsed(await this.track(() => s.pasteText(id, o["reveal"] as boolean)));
      if (!isObj(out) || !isStr(out["text"], 2_000_000) || !isBool(out["secret"])) throw new CodeError("bad_wasm_output");
      return { text: out["text"], secret: out["secret"] };
    },

    "paste.take": async (p) => {
      const id = pasteId(params(p, ["pasteId"])["pasteId"]);
      const s = this.ready();
      const out = summaryOf(await this.track(() => s.takePaste(id)));
      await this.list("catch_up").catch(() => undefined);
      return out;
    },

    "paste.pin": async (p) => {
      const o = params(p, ["pasteId", "pinned"]);
      const id = pasteId(o["pasteId"]);
      if (!isBool(o["pinned"])) throw new CodeError("bad_request");
      const s = this.ready();
      const out = summaryOf(await this.track(() => s.setPastePinned(id, o["pinned"] as boolean)));
      await this.list("catch_up").catch(() => undefined);
      return out;
    },

    "paste.expiry": async (p) => {
      const o = params(p, ["pasteId", "lifetime"]);
      const id = pasteId(o["pasteId"]);
      if (!isLifetime(o["lifetime"])) throw new CodeError("bad_request");
      if (!lifetimesFor(this.maxLifetimeS).includes(o["lifetime"])) throw new CodeError("paste_lifetime_cap");
      const s = this.ready();
      const out = summaryOf(await this.track(() => s.setPasteExpiry(id, LIFETIME_MS[o["lifetime"] as keyof typeof LIFETIME_MS])));
      await this.list("catch_up").catch(() => undefined);
      return out;
    },

    "paste.delete": async (p) => {
      const id = pasteId(params(p, ["pasteId"])["pasteId"]);
      const s = this.ready();
      await this.track(() => s.deletePaste(id));
      await this.list("catch_up").catch(() => undefined);
      return null;
    },

    // An image preview (§10): sniffed by the bytes (no SVG), the header's sizes within the caps (a
    // GIF's first frame and its logical screen), then the browser's decoder, first frame only, into a
    // still PNG thumbnail. Kept for this unlock (not a Secret one's); a Secret image only after reveal.
    "paste.preview": async (p) => {
      const o = params(p, ["pasteId", "reveal"]);
      const id = pasteId(o["pasteId"]);
      if (!isBool(o["reveal"])) throw new CodeError("bad_request");
      const s = this.ready();
      const cached = this.thumbs.get(id);
      if (cached) return cached;
      const bytes = await this.download(s, id, o["reveal"] as boolean);
      try {
        const fmt = sniffImage(bytes);
        const size = fmt ? previewSize(bytes, fmt) : null;
        if (!fmt || !size) return { thumb: null };
        const thumb = await this.d.thumb(bytes, IMAGE_MIME[fmt], THUMB_PX);
        if (thumb === null || this.s !== s) return { thumb: null };
        const out = { thumb, width: size.width, height: size.height };
        const e = this.entries.map(parseSummary).find((x) => x?.pasteId === id);
        if (e && e.secret !== true && this.thumbs.size < MAX_THUMBS) this.thumbs.set(id, out);
        return out;
      } finally {
        bytes.fill(0);
      }
    },

    // "Save as…" (§10): a `blob:` download the popup starts and asks to revoke right after.
    "paste.save": async (p) => {
      const id = pasteId(params(p, ["pasteId"])["pasteId"]);
      const s = this.ready();
      const e = this.entry(id);
      const bytes = await this.download(s, id, true);
      return { url: this.blobUrl(bytes, "application/octet-stream"), name: safeFileName(e.fileName, this.d.now()) };
    },

    "paste.revoke": async (p) => {
      const o = params(p, ["url"]);
      if (!isStr(o["url"], 512)) throw new CodeError("bad_request");
      this.revoke(o["url"]);
      return null;
    },

    "paste.devices": async (p) => {
      params(p, []);
      this.ready();
      return this.readNames(true);
    },

    "paste.reset": async (p) => {
      params(p, []);
      const s = this.need();
      if (this.stateName !== "needs_reset" && this.stateName !== "rollback_detected") throw new CodeError("paste_no_reset_needed");
      await this.track(() => s.resetPasteRoot());
      await this.persist();
      this.start(s);
      return null;
    },
  };
}
