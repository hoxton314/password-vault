// D65 paired mode in the service worker: the stored pairing, the authenticated native session, the
// pairing attempt and the paired vault. index.ts wires it in with a few calls; the session state
// machine (session.ts) stays the one source of truth for locked/unlocked.
//
// Storage: chrome.storage.local `pv_pairing` = {pairingId, daemonKey (public), label}; the extension
// key E lives in IndexedDB (ext-key.ts). Nothing of this goes to storage.session.

import type * as platformTypes from "../platform/index.js";
import { CodeError } from "../shared/port-rpc.js";
import { LEN, MAX_LABEL, b64u, fixedBytes, isPairLabel, publicKeyBytes } from "../shared/nm-protocol.js";
import { hasExactly, isObj, isStr } from "../shared/validate.js";
import type { NativePortLike } from "./native-lock.js";
import { type Link, NativeSession, type Pairing, PairingAttempt, type ProbeResult, probe, sameBytes } from "./native-session.js";
import { pairedVault } from "./paired-vault.js";

export interface StoredPairing {
  readonly pairingId: string;
  readonly daemonKey: string;
  readonly label: string;
}

export function parseStoredPairing(v: unknown): Pairing | null {
  if (!isObj(v) || !hasExactly(v, ["pairingId", "daemonKey", "label"])) return null;
  const pairingId = fixedBytes(v["pairingId"], LEN.pairingId);
  const daemonKey = publicKeyBytes(v["daemonKey"]);
  if (!pairingId || !daemonKey || !isStr(v["label"], MAX_LABEL, 1)) return null;
  return { pairingId, daemonKey, label: v["label"] };
}

export function storedPairing(p: Pairing): StoredPairing {
  return { pairingId: b64u(p.pairingId), daemonKey: b64u(p.daemonKey), label: p.label };
}

export interface PairedModeDeps {
  readonly connect: () => NativePortLike;
  readonly keys: {
    generatePending(slot: string): Promise<Uint8Array>;
    promotePending(slot: string): Promise<void>;
    discardPending(slot: string): Promise<void>;
    /** Deletes every pending slot but `keep()`'s (review D65D-2). */
    discardPendingExcept(keep: () => readonly string[]): Promise<void>;
    forget(): Promise<void>;
    signActive(m: Uint8Array): Promise<Uint8Array>;
    verifyDaemon(k: Uint8Array, m: Uint8Array, s: Uint8Array): Promise<boolean>;
  };
  readonly local: Pick<typeof platformTypes.localStorage, "get" | "set" | "remove">;
  readonly storageKey: string;
  /** chrome.storage.local key of the owner's lock latch (D65B-3). */
  readonly latchKey: string;
  readonly onDaemonState: (unlocked: boolean) => void;
  /**
   * `not_paired` before authentication (D65B-2) or a `pairing_removed` event (D65C-2): ask the owner,
   * nothing deleted. Only the owner's "Forget" (`unpair`) forgets.
   */
  readonly onNotRecognised?: () => void;
  readonly onAlert: (code: string) => void;
  /** Phase 6: the daemon's `rotation_open` event (rotation.ts asks `rotation_pending_open`). */
  readonly onRotationOpen?: () => void;
  /** D72: the daemon's `pastes_changed` event (an open popup lists again). */
  readonly onPastesChanged?: () => void;
  readonly scheduleRetry: (ms: number) => void;
  readonly cancelRetry: () => void;
  readonly activeTabUrl: () => Promise<string | null>;
  readonly copyToClipboard: (value: string) => Promise<unknown>;
}

export class PairedMode {
  private current: Pairing | null = null;
  private attempt: { readonly a: PairingAttempt; readonly slot: string } | null = null;
  /** A finished attempt waiting for `accept` (its key is still pending in its own slot). */
  private held: { readonly slot: string; readonly pairing: Pairing } | null = null;
  readonly session: NativeSession;
  /**
   * D65B-3: the owner pressed Lock and the desktop app didn't confirm its own lock. While set, the
   * daemon's `unlocked` doesn't unlock this browser; only the owner's "Unlock in the desktop app"
   * (or a later confirmed lock) clears it. Persisted, so a worker restart keeps it.
   */
  private latched = false;

  constructor(private readonly d: PairedModeDeps) {
    this.session = new NativeSession({
      connect: d.connect,
      sign: (m) => d.keys.signActive(m),
      verify: (k, m, s) => d.keys.verifyDaemon(k, m, s),
      random: (n) => crypto.getRandomValues(new Uint8Array(n)),
      onDaemonState: d.onDaemonState,
      onNotRecognised: () => d.onNotRecognised?.(),
      onAlert: d.onAlert,
      onRotationOpen: () => d.onRotationOpen?.(),
      onPastesChanged: () => d.onPastesChanged?.(),
      scheduleRetry: d.scheduleRetry,
      cancelRetry: d.cancelRetry,
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
    });
  }

  get paired(): boolean {
    return this.current !== null;
  }

  get label(): string | null {
    return this.current?.label ?? null;
  }

  get link(): Link | null {
    return this.current ? this.session.link : null;
  }

  /** Loads the stored pairing (worker start). A malformed record is dropped. */
  async load(): Promise<boolean> {
    // Review D65D-2: no attempt survives a worker restart, so every pending key E is stale (e.g. a
    // pairing held behind the "key changed" screen when the worker stopped).
    await this.d.keys.discardPendingExcept(() => []).catch(() => undefined);
    this.latched = (await this.d.local.get(this.d.latchKey)) === true;
    const raw = await this.d.local.get(this.d.storageKey);
    if (raw === undefined) return false;
    const p = parseStoredPairing(raw);
    if (!p) {
      await this.d.local.remove(this.d.storageKey);
      return false;
    }
    this.current = p;
    return true;
  }

  /** Starts the authenticated session (if paired). */
  start(): void {
    if (this.current) this.session.start(this.current);
  }

  probe(): Promise<ProbeResult> {
    return probe(this.d.connect, (fn, ms) => setTimeout(fn, ms), (t) => clearTimeout(t as ReturnType<typeof setTimeout>));
  }

  /** Starts a pairing (replacing an open attempt); resolves with the 6-character code. */
  async begin(label: string): Promise<{ code: string }> {
    // Review D65D-1: only the fixed "<browser> on <system>" labels go to the desktop app.
    if (!isPairLabel(label)) throw new CodeError("bad_request");
    const old = this.attempt;
    this.cancel();
    // Review D65D-2: an attempt that already sent `pair_confirm` ends only on the daemon's answer.
    if (old) await old.a.done.then(
      () => undefined,
      () => undefined,
    );
    this.cancel();
    // D65B-6: each attempt's pending key has its own slot; only that attempt's `paired` promotes it,
    // and a cancelled attempt discards its own key, even one still being generated when it ended.
    const slot = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
    let over = false;
    const keys = this.d.keys;
    const a = new PairingAttempt(
      {
        connect: this.d.connect,
        newKey: async () => {
          const k = await keys.generatePending(slot);
          if (over) {
            await keys.discardPending(slot).catch(() => undefined);
            throw new Error("pair_cancelled");
          }
          return k;
        },
        verify: (k, m, sig) => keys.verifyDaemon(k, m, sig),
        random: (n) => crypto.getRandomValues(new Uint8Array(n)),
        onAlert: this.d.onAlert,
        setTimer: (fn, ms) => setTimeout(fn, ms),
        clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
      },
      label,
    );
    const at = { a, slot };
    this.attempt = at;
    a.done.catch(() => {
      over = true;
      void keys.discardPending(slot).catch(() => undefined);
      this.sweep();
    });
    return { code: await a.code };
  }

  /**
   * Waits for the open attempt's signed, provisional `paired` (v2.2): then the owner types the code 2
   * the desktop app shows (`confirm`). Nothing is pinned or stored here yet.
   */
  async wait(): Promise<void> {
    const at = this.attempt;
    if (!at) throw new CodeError("no_pairing");
    await at.a.verified;
    if (this.attempt !== at) throw new CodeError("pair_cancelled");
  }

  /**
   * v2.2: the owner's code 2. On a match the daemon stores the pairing and the result is held (nothing
   * pinned or promoted yet) until `accept`; a mismatch abandons the attempt (`pair_code_mismatch`).
   * `keyChanged`: this browser is paired already and the desktop app now answers with another key than
   * the pinned one (D65B-2): the owner must confirm first.
   */
  async confirm(code: string): Promise<{ pairing: Pairing; keyChanged: boolean }> {
    const at = this.attempt;
    if (!at) throw new CodeError("no_pairing");
    const r = await at.a.confirm(code);
    if (this.attempt !== at) {
      // Replaced between the daemon's answer and here (review D65D-2): its key goes too.
      void this.d.keys.discardPending(at.slot).catch(() => undefined);
      throw new CodeError("pair_cancelled");
    }
    this.attempt = null;
    const pairing: Pairing = { pairingId: r.pairingId, daemonKey: r.daemonKey, label: at.a.label };
    this.dropHeld();
    this.held = { slot: at.slot, pairing };
    return { pairing, keyChanged: this.current !== null && !sameBytes(this.current.daemonKey, r.daemonKey) };
  }

  /** Accepts the held pairing: its key becomes active and the record is stored (not yet live: `adopt`). */
  async accept(): Promise<Pairing> {
    const h = this.held;
    if (!h) throw new CodeError("no_pairing");
    this.held = null;
    await this.d.keys.promotePending(h.slot);
    await this.setLatch(false);
    await this.d.local.set(this.d.storageKey, storedPairing(h.pairing));
    return h.pairing;
  }

  /** Whether a finished pairing waits for `accept`. */
  get holding(): boolean {
    return this.held !== null;
  }

  cancel(): void {
    this.attempt?.a.cancel();
    this.attempt = null;
    this.dropHeld();
  }

  private dropHeld(): void {
    const h = this.held;
    this.held = null;
    if (h) {
      void this.d.keys.discardPending(h.slot).catch(() => undefined);
      this.sweep();
    }
  }

  /** Review D65D-2: drops pending keys of attempts that ended unpinned (all but the open and held ones). */
  private sweep(): void {
    void this.d.keys
      .discardPendingExcept(() => [this.attempt?.slot, this.held?.slot].filter((s): s is string => s !== undefined))
      .catch(() => undefined);
  }

  /** The owner's lock is latched (D65B-3): don't follow the daemon's `unlocked`. */
  get lockLatched(): boolean {
    return this.latched;
  }

  private async setLatch(v: boolean): Promise<void> {
    this.latched = v;
    if (v) await this.d.local.set(this.d.latchKey, true);
    else await this.d.local.remove(this.d.latchKey);
  }

  /**
   * Popup "Lock" (D65B-3): asks the daemon to lock. If it didn't confirm (link down, timeout, error),
   * latches this browser's lock. Returns whether the desktop app confirmed.
   */
  async ownerLock(): Promise<boolean> {
    const ok = await this.lockDaemon();
    await this.setLatch(!ok);
    return ok;
  }

  /** Switches this worker to the new pairing and starts its session. */
  adopt(p: Pairing): void {
    this.session.stop();
    this.current = p;
    this.session.start(p);
  }

  /** Forgets the pairing here: session closed, key E deleted, record removed. */
  async forget(): Promise<void> {
    this.session.stop();
    this.current = null;
    this.cancel();
    await this.setLatch(false);
    await this.d.local.remove(this.d.storageKey);
    await this.d.keys.forget().catch(() => undefined);
  }

  /** Popup "Unlock in the desktop app": connect if needed, then ask the daemon for its unlock prompt. */
  async unlockRequest(): Promise<void> {
    if (!this.current) throw new CodeError("not_paired");
    // The owner's explicit unlock releases the D65B-3 latch.
    await this.setLatch(false);
    this.session.retryAfterRefusal();
    await this.session.whenAuthenticated(8_000);
    await this.session.request("unlock_request", {});
  }

  /**
   * Popup footer "Open desktop app" (lead decision 6): native v2 `open_app`; the daemon opens or focuses
   * the vault window through its tray's launch path. Nothing secret comes back. Errors as the daemon
   * says them: `busy` (asked again within 2 s), `unsupported` (no tray launcher), `not_authenticated`.
   */
  async openApp(): Promise<void> {
    if (!this.current) throw new CodeError("not_paired");
    await this.session.whenAuthenticated(8_000);
    await this.session.openApp();
  }

  /**
   * Popup "Lock": locks the daemon. True only when the daemon answered `ok`; the caller locks locally
   * either way and keeps the lock latched when this is false (D65B-3).
   */
  async lockDaemon(): Promise<boolean> {
    if (this.session.link !== "authenticated") return false;
    try {
      await this.session.request("lock", {}, 5_000);
      return true;
    } catch {
      return false;
    }
  }

  vault(method: string, params: unknown, timeoutMs?: number): Promise<unknown> {
    // D24 paired: `reauth_required` means the owner refused the desktop app's prompt.
    const renamed = (e: unknown): never => {
      throw e instanceof CodeError && e.code === "reauth_required" ? new CodeError("desktop_not_confirmed") : e;
    };
    return pairedVault(
      {
        request: (type, fields, ms) => this.session.request(type, fields, ms),
        activeTabUrl: this.d.activeTabUrl,
        copyToClipboard: this.d.copyToClipboard,
      },
      method,
      params,
      timeoutMs,
    ).catch(renamed);
  }
}
