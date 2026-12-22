// Paired mode's link to the desktop app (D65; BRIEF-D65 "native-messaging protocol, version 2";
// TM-R42): pairing (`PairingAttempt`) and the mutually authenticated session (`NativeSession`) with
// its typed request client and events. Pure: the service worker passes the port, the key operations
// and the timers in, so the unit tests drive it with fakes.
//
// Session, once per native-messaging connection:
//   hello{protocol:2} → welcome{protocol:2}
//   auth_begin{pairing_id, ext_nonce} → auth_challenge{daemon_nonce, daemon_sig}
//     daemon_sig is verified against the PINNED daemon key before anything else is sent; a mismatch
//     drops the connection, raises an alert and stops (no retry: it is not a network hiccup).
//   auth_finish{ext_sig} → authenticated{state}
// Then paired requests (ids, timeouts) and events: `locked` / `unlocked` drive the session state
// (paired mode is unlocked exactly while the daemon is). `pairing_removed` carries no daemon proof
// (the host could inject it, review D65C-2), so it is handled like `not_paired`: the link stops as
// `not_recognised` and the owner chooses; nothing is forgotten on the host's word.
// Nothing from the host is acted on before `authenticated`, except what can only make us safer
// (a `locked` event, a dropped connection).

import { CodeError } from "../shared/port-rpc.js";
import {
  LEN,
  NM_PROTOCOL_V2,
  PAIR_DECISION_MS,
  authDaemonMessage,
  authExtMessage,
  b64u,
  codeEq,
  normaliseCode,
  pairCommit,
  pairRefusalCode,
  pairedMessage,
  pairingCode,
  pairingCode2,
  parseHostMessage,
  type HostMessage,
} from "../shared/nm-protocol.js";
import { type NativePortLike, backoffMs, isHostMissing } from "./native-lock.js";

/** What chrome.storage.local keeps for a pairing (no key material: E is in IndexedDB, D is public). */
export interface Pairing {
  readonly pairingId: Uint8Array;
  readonly daemonKey: Uint8Array;
  readonly label: string;
}

export type Link =
  /** No connection (host missing, daemon gone, between retries). */
  | "offline"
  /**
   * The native host answered but the desktop app (daemon) isn't running (`welcome {daemon_key: null,
   * state: "daemon_unavailable"}`): the port is dropped and we try again with the backoff.
   */
  | "not_running"
  /** Connected, handshake in progress. */
  | "connecting"
  /** Mutually authenticated: paired requests work. */
  | "authenticated"
  /** The host or daemon speaks only protocol 1: "update the desktop app". */
  | "outdated"
  /** The daemon's signature didn't verify: stopped until the owner acts. */
  | "refused"
  /**
   * `not_paired` to `auth_begin`, before any daemon signature was checked (D65B-2), or a
   * `pairing_removed` event (no daemon proof either, D65C-2): possibly the real desktop app forgot or
   * removed us, possibly something else answering for it. Nothing is deleted; stopped until the owner
   * chooses (pair again / forget) in the popup.
   */
  | "not_recognised";

export interface NativeSessionDeps {
  connect(): NativePortLike;
  /** Sign with the extension key E (P1363). */
  sign(message: Uint8Array): Promise<Uint8Array>;
  /** Verify with a P-256 public key (SEC1, 65 B), P1363 signature. */
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean>;
  random(n: number): Uint8Array;
  /** The daemon's lock state as this session knows it (false whenever not authenticated). */
  onDaemonState(unlocked: boolean): void;
  /**
   * Link `not_recognised`: `not_paired` before authentication, or a `pairing_removed` event (neither
   * carries a daemon proof; D65B-2, D65C-2). Ask the owner, delete nothing.
   */
  onNotRecognised?(): void;
  /** Something needs the owner's attention (`daemon_key_mismatch`). */
  onAlert(code: string): void;
  /** Phase 6: the desktop app's "Open" pushed `rotation_open` (authenticated sessions only). */
  onRotationOpen?(): void;
  /** D72: the daemon's paste list changed (`pastes_changed`, authenticated sessions only). */
  onPastesChanged?(): void;
  /** Link changed (popup status). */
  onLink?(link: Link): void;
  scheduleRetry(ms: number): void;
  cancelRetry(): void;
  setTimer(fn: () => void, ms: number): unknown;
  clearTimer(t: unknown): void;
}

interface PendingRequest {
  readonly resolve: (v: unknown) => void;
  readonly reject: (e: Error) => void;
  readonly timer: unknown;
}

type Phase =
  | { readonly name: "hello"; readonly id: number }
  | { readonly name: "auth_begin"; readonly id: number; readonly extNonce: Uint8Array }
  | { readonly name: "auth_finish"; readonly id: number }
  | { readonly name: "ready" };

/** Requests the extension may send on an authenticated connection (BRIEF-D65 "Paired requests"). */
export const PAIRED_REQUESTS = [
  "status",
  "unlock_request",
  "lock",
  "match",
  "search",
  "fill_values",
  "copy_value",
  "totp",
  "find_for_save",
  // D115 "Never here" (form-fill.md §13.2): additive; an older daemon answers `unsupported`.
  "never_save",
  "set_never_save",
  "save_login",
  "update_password",
  "allow_frame_origin",
  "writable_vaults",
  "passkey_create_preflight",
  "passkey_get_candidates",
  "passkey_get",
  "passkey_create_prepare",
  "passkey_create_commit",
  "passkey_create_discard",
  // Design v3 (lead decision 6): open/focus the vault window; answers `ok`, works while locked.
  "open_app",
  // Phase 6 rotation (docs/PHASE6-IPC.md §3; src/background/rotation-paired.ts).
  "rotation_queue",
  "rotation_current",
  "rotation_start",
  "rotation_record_discovery",
  "rotation_set_sub_step",
  "rotation_generate",
  "rotation_fill_values",
  "rotation_submitted",
  "rotation_outcome",
  "rotation_learn_url",
  "rotation_save_typed",
  // Lead decisions: the desktop's open target (consumed) and a preset as the item's generator override.
  "rotation_pending_open",
  "rotation_set_generator_policy",
  // The account theme (data-model §2.9): `{theme}` → `{changed}`; read through `status`'s `theme`.
  "set_theme",
  // Item icons (data-model §17, ICONS brief "Stage 2"): write after a fill/save, read for the popup.
  "set_item_icon",
  "item_icons",
  // F2 field corrections (form-fill.md §10.6): additive; an older daemon answers `unsupported`.
  "add_field_correction",
  "remove_field_correction",
  // F3 identities (form-fill.md §11.8): additive; an older daemon answers `unsupported`.
  "identities",
  "identity_values",
  "identity_id_value",
  "identity_save_offer",
  "save_identity",
  "update_identity",
  // F4 cards (form-fill.md §12.8): additive; an older daemon answers `unsupported`.
  "cards",
  "card_values",
  "card_save_offer",
  "save_card",
  "update_card",
  // F5 custom form recipes (form-fill.md §14.4): additive; an older daemon answers `unsupported`.
  "recipes",
  "recipe_values",
  "recipe_links",
  "save_recipe",
  // D72 Paste (paste.md §8.5; crates/pvault-daemon/src/nm/pastes.rs): additive; an older daemon
  // answers `unsupported`.
  "paste_list",
  "paste_get",
  "paste_send",
  "paste_take",
  "paste_pin",
  "paste_expiry",
  "paste_delete",
  // api.md §18.5a: the account's devices (targets, sender names).
  "paste_devices",
] as const;
export type PairedRequest = (typeof PAIRED_REQUESTS)[number];

export const DEFAULT_REQUEST_MS = 15_000;

export class NativeSession {
  private port: NativePortLike | null = null;
  private phase: Phase | null = null;
  private pairing: Pairing | null = null;
  private active = false;
  private attempt = 0;
  private nextId = 1;
  private readonly pending = new Map<number, PendingRequest>();
  private authWaiters: Array<{ readonly done: () => void; readonly fail: (code: string) => void }> = [];
  private linkState: Link = "offline";
  private unlocked = false;

  constructor(private readonly d: NativeSessionDeps) {}

  get link(): Link {
    return this.linkState;
  }

  /** The daemon is unlocked and this connection is authenticated. */
  get daemonUnlocked(): boolean {
    return this.linkState === "authenticated" && this.unlocked;
  }

  /** Starts (or restarts) the session for a pairing. */
  start(p: Pairing): void {
    this.pairing = p;
    this.active = true;
    this.attempt = 0;
    if (this.port === null) this.open();
  }

  /** Stops: closes the connection, fails pending requests, no retries. */
  stop(): void {
    this.active = false;
    this.pairing = null;
    this.d.cancelRetry();
    this.drop("daemon_unavailable");
    this.setLink("offline");
  }

  /** The retry timer fired, or the owner asked (popup): connect again if we are not connected. */
  retry(): void {
    if (!this.active || this.port !== null) return;
    if (this.linkState === "refused" || this.linkState === "not_recognised") return;
    this.open();
  }

  /**
   * Native v2 `open_app` (design v3, lead decision 6): `{"type":"open_app","id":N}` → `ok`. The window
   * opens asynchronously; errors `busy` / `unsupported` / `not_authenticated` reject as CodeError.
   */
  async openApp(): Promise<void> {
    await this.request("open_app", {}, 5_000);
  }

  /** After a `refused` link the owner may try again explicitly (popup "Unlock in the desktop app"). */
  retryAfterRefusal(): void {
    if (this.linkState === "refused" || this.linkState === "not_recognised") this.setLink("offline");
    this.retry();
  }

  /** Resolves once authenticated, or rejects after `ms`. */
  whenAuthenticated(ms: number): Promise<void> {
    if (this.linkState === "authenticated") return Promise.resolve();
    return new Promise<void>((resolve, reject) => {
      const t = this.d.setTimer(() => {
        this.authWaiters = this.authWaiters.filter((w) => w !== waiter);
        reject(new CodeError(this.linkState === "outdated" ? "desktop_outdated" : this.linkState === "not_running" ? "desktop_not_running" : "desktop_unavailable"));
      }, ms);
      const waiter = {
        done: (): void => {
          this.d.clearTimer(t);
          resolve();
        },
        fail: (code: string): void => {
          this.d.clearTimer(t);
          reject(new CodeError(code));
        },
      };
      this.authWaiters.push(waiter);
    });
  }

  /**
   * One paired request. Resolves with its payload (`result` of the answer, or the answer's other
   * fields), rejects with CodeError(<error code>), `not_authenticated` if the link isn't up, or
   * `timeout`.
   */
  request(type: PairedRequest, fields: Record<string, unknown>, timeoutMs = DEFAULT_REQUEST_MS): Promise<unknown> {
    const port = this.port;
    if (port === null || this.linkState !== "authenticated") return Promise.reject(new CodeError("not_authenticated"));
    const id = this.nextId++;
    return new Promise<unknown>((resolve, reject) => {
      const timer = this.d.setTimer(() => {
        this.pending.delete(id);
        reject(new CodeError("timeout"));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      port.post({ ...fields, type, id });
    });
  }

  private setLink(l: Link): void {
    if (this.linkState === l) return;
    this.linkState = l;
    this.d.onLink?.(l);
    if (l === "authenticated") for (const w of this.authWaiters.splice(0)) w.done();
    // No point waiting out the timeout: the desktop app isn't running (or is too old).
    if (l === "not_running" || l === "outdated") for (const w of this.authWaiters.splice(0)) w.fail(l === "not_running" ? "desktop_not_running" : "desktop_outdated");
  }

  private setUnlocked(v: boolean): void {
    const was = this.daemonUnlocked;
    this.unlocked = v;
    if (this.daemonUnlocked !== was) this.d.onDaemonState(this.daemonUnlocked);
  }

  /** Closes the port (if any) and fails everything in flight. */
  private drop(code: string): void {
    const p = this.port;
    this.port = null;
    this.phase = null;
    for (const [id, r] of this.pending) {
      this.d.clearTimer(r.timer);
      r.reject(new CodeError(code));
      this.pending.delete(id);
    }
    if (this.unlocked) {
      this.unlocked = false;
      this.d.onDaemonState(false);
    }
    p?.disconnect();
  }

  private open(): void {
    let port: NativePortLike;
    try {
      port = this.d.connect();
    } catch {
      this.d.scheduleRetry(backoffMs(this.attempt++, false));
      return;
    }
    this.port = port;
    this.nextId = 1;
    this.setLink("connecting");
    port.onMessage((m) => {
      if (this.port === port) void this.handle(port, parseHostMessage(m));
    });
    port.onDisconnect((error) => {
      if (this.port !== port) return;
      this.drop("daemon_unavailable");
      if (this.linkState !== "refused" && this.linkState !== "outdated" && this.linkState !== "not_running" && this.linkState !== "not_recognised") this.setLink("offline");
      if (this.active && this.linkState !== "refused" && this.linkState !== "not_recognised") {
        this.d.scheduleRetry(this.linkState === "outdated" ? backoffMs(99, false) : backoffMs(this.attempt++, isHostMissing(error)));
      }
    });
    const id = this.nextId++;
    this.phase = { name: "hello", id };
    port.post({ type: "hello", id, protocol: NM_PROTOCOL_V2 });
  }

  /** Ends this connection and schedules a reconnect (after `ms`, or the backoff). */
  private fail(port: NativePortLike, link: Link, retryMs: number | null): void {
    if (this.port !== port) return;
    this.drop("daemon_unavailable");
    this.setLink(link);
    if (this.active && retryMs !== null) this.d.scheduleRetry(retryMs);
  }

  private async handle(port: NativePortLike, m: HostMessage): Promise<void> {
    const phase = this.phase;
    const pairing = this.pairing;
    if (phase === null || pairing === null) return;

    // Events: `locked` / daemon going away are always safe to act on; the rest only once authenticated.
    if (m.kind === "event") {
      if (m.event === "locked" || (m.event === "state" && m.state !== "unlocked")) {
        this.setUnlocked(false);
        return;
      }
      if (m.event === "daemon_unavailable") {
        // The IPC connection behind the host is gone, and with it the authenticated client: start over.
        this.fail(port, "offline", backoffMs(0, false));
        return;
      }
      if (phase.name !== "ready") return;
      if (m.event === "unlocked" || (m.event === "state" && m.state === "unlocked")) this.setUnlocked(true);
      else if (m.event === "rotation_open") this.d.onRotationOpen?.();
      else if (m.event === "pastes_changed") this.d.onPastesChanged?.();
      else if (m.event === "pairing_removed") {
        // D65C-2: no daemon proof (the host can send it), so not a reason to forget key E or the pinned
        // daemon key. Like `not_paired`: stop, ask the owner (pair again / forget), delete nothing.
        this.fail(port, "not_recognised", null);
        this.d.cancelRetry();
        this.d.onNotRecognised?.();
      }
      return;
    }

    switch (phase.name) {
      case "hello":
        if (m.kind === "welcome" && (m.id === phase.id || m.id === null)) {
          if (m.protocol !== NM_PROTOCOL_V2) return this.fail(port, "outdated", backoffMs(99, false));
          // The host answers without a daemon behind it and keeps the port open: drop it and retry
          // later (otherwise we'd wait for an auth_challenge that never comes).
          if (m.daemonUnavailable) return this.fail(port, "not_running", backoffMs(this.attempt++, false));
          this.attempt = 0;
          const extNonce = this.d.random(LEN.nonce);
          const id = this.nextId++;
          this.phase = { name: "auth_begin", id, extNonce };
          port.post({ type: "auth_begin", id, pairing_id: b64u(pairing.pairingId), ext_nonce: b64u(extNonce) });
        } else if (m.kind === "error" && (m.id === phase.id || m.id === null)) {
          this.fail(port, m.code === "version_mismatch" ? "outdated" : "offline", backoffMs(m.code === "version_mismatch" ? 99 : this.attempt++, false));
        }
        return;
      case "auth_begin":
        if (m.kind === "auth_challenge" && m.id === phase.id) {
          const daemonMsg = authDaemonMessage(pairing.pairingId, phase.extNonce, m.daemonNonce);
          const ok = await this.d.verify(pairing.daemonKey, daemonMsg, m.daemonSig);
          if (this.port !== port || this.phase !== phase) return;
          if (!ok) {
            // Not our daemon (or a tampered relay): send nothing else, alert, and stop retrying.
            this.fail(port, "refused", null);
            this.d.cancelRetry();
            this.d.onAlert("daemon_key_mismatch");
            return;
          }
          const extSig = await this.d.sign(authExtMessage(pairing.pairingId, phase.extNonce, m.daemonNonce));
          if (this.port !== port || this.phase !== phase) return;
          const id = this.nextId++;
          this.phase = { name: "auth_finish", id };
          port.post({ type: "auth_finish", id, ext_sig: b64u(extSig) });
        } else if (m.kind === "error" && m.id === phase.id) {
          if (m.code === "not_paired") {
            // Unauthenticated (D65B-2): don't forget anything on the host's word; ask the owner.
            this.fail(port, "not_recognised", null);
            this.d.cancelRetry();
            this.d.onNotRecognised?.();
          } else {
            this.fail(port, "offline", backoffMs(this.attempt++, false));
          }
        }
        return;
      case "auth_finish":
        if (m.kind === "authenticated" && m.id === phase.id) {
          this.phase = { name: "ready" };
          this.setLink("authenticated");
          this.setUnlocked(m.state === "unlocked");
        } else if (m.kind === "error" && m.id === phase.id) {
          this.fail(port, "offline", backoffMs(this.attempt++, false));
        }
        return;
      case "ready": {
        if (m.kind !== "response" && m.kind !== "error") return;
        if (m.id === null) return;
        const r = this.pending.get(m.id);
        if (!r) return;
        this.pending.delete(m.id);
        this.d.clearTimer(r.timer);
        if (m.kind === "error") {
          if (m.code === "locked") this.setUnlocked(false);
          r.reject(new CodeError(m.code));
        } else r.resolve(m.payload);
        return;
      }
    }
  }
}

// ---------------------------------------------------------------------------------------------------
// Pairing (one attempt, on a connection of its own)

export interface PairingDeps {
  connect(): NativePortLike;
  /** A fresh pending extension key; returns its 65-byte public key. */
  newKey(): Promise<Uint8Array>;
  /** Verify with a P-256 public key (SEC1, 65 B), P1363 signature (the daemon's `paired` signature). */
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean>;
  random(n: number): Uint8Array;
  /** Something needs the owner's attention (`pair_unverified`). */
  onAlert?(code: string): void;
  setTimer(fn: () => void, ms: number): unknown;
  clearTimer(t: unknown): void;
}

export interface PairingResult {
  readonly pairingId: Uint8Array;
  readonly daemonKey: Uint8Array;
}

/** `pair_refused_cooldown`, with the daemon's `retry_after_s` (null when it didn't say). */
export class PairCooldownError extends CodeError {
  constructor(readonly retryAfterS: number | null) {
    super("pair_refused_cooldown");
  }
}

/**
 * One pairing, v2.1 + v2.2 (BRIEF-D65 "Pairing v2.1" / "Pairing v2.2", fixes D65A-1 / D65B-1 / D65C-3):
 *   hello → welcome{daemon_key}
 *   pair_begin{ext_key, label, commit = H(nm-pair-commit ‖ ext_nonce)} → pair_pending{pairing_id, daemon_nonce}
 *   pair_reveal{pairing_id, ext_nonce} → ok; only now is the code shown (it covers ext_nonce)
 *   … the owner types the code in the desktop app and touches …
 *   paired{pairing_id, daemon_sig} on the pair_begin id: daemon_sig is verified with the welcome's key
 *   (a missing or wrong signature refuses the pairing and raises an alert). It is provisional (v2.2):
 *   the desktop app now shows code 2 and the owner types it here (`confirm`). A match sends
 *   pair_confirm{pairing_id} → ok (the daemon stored it), and only then does `done` resolve; a
 *   mismatch (one try) or a cancel sends pair_abort{pairing_id} and pins nothing. A host that never
 *   raised the desktop app's prompt can't show code 2 (review D65C-3).
 */
export class PairingAttempt {
  /** The 6-character code, once the reveal was sent. */
  readonly code: Promise<string>;
  /** The daemon's signed (provisional) `paired` verified: ask the owner for code 2 (v2.2). */
  readonly verified: Promise<void>;
  /**
   * Confirmed and stored by the daemon, or a CodeError: `pair_refused_<reason>` (`cooldown`: a
   * PairCooldownError), `pair_unverified`, `pair_code_mismatch`, `desktop_outdated`, `desktop_unavailable`,
   * `desktop_not_running`.
   */
  readonly done: Promise<PairingResult>;
  private port: NativePortLike | null = null;
  private settled = false;
  private timer: unknown = null;
  /** After a verified `paired` (v2.2): what `confirm` needs. */
  private provisional: { readonly port: NativePortLike; readonly result: PairingResult; readonly code2: string; answered: boolean } | null = null;
  /**
   * Review D65D-2: `pair_confirm` was sent. From here on nothing sends `pair_abort` (the daemon may
   * already have stored the pairing): the attempt waits for the daemon's answer, and a `cancel` only
   * makes that answer end it unpinned.
   */
  private confirming = false;
  private cancelWhenAnswered = false;
  private resolveCode!: (c: string) => void;
  private rejectCode!: (e: Error) => void;
  private resolveVerified!: () => void;
  private rejectVerified!: (e: Error) => void;
  private resolveDone!: (r: PairingResult) => void;
  private rejectDone!: (e: Error) => void;

  constructor(
    private readonly d: PairingDeps,
    readonly label: string,
  ) {
    this.code = new Promise<string>((res, rej) => {
      this.resolveCode = res;
      this.rejectCode = rej;
    });
    this.verified = new Promise<void>((res, rej) => {
      this.resolveVerified = res;
      this.rejectVerified = rej;
    });
    this.done = new Promise<PairingResult>((res, rej) => {
      this.resolveDone = res;
      this.rejectDone = rej;
    });
    // Callers may look at only some of them.
    this.code.catch(() => undefined);
    this.verified.catch(() => undefined);
    this.done.catch(() => undefined);
    this.start();
  }

  cancel(): void {
    if (this.confirming) {
      this.cancelWhenAnswered = true;
      return;
    }
    this.finish(new CodeError("pair_cancelled"));
  }

  /**
   * v2.2: the owner typed code 2 (shown by the desktop app after the touch). Compared here, in constant
   * time, with the code computed over this pairing's transcript (Crockford look-alikes forgiven as the
   * daemon does). A match sends `pair_confirm` and resolves with `done`; a mismatch abandons the pairing
   * (`pair_abort`, `pair_code_mismatch`): one try only.
   */
  confirm(typed: string): Promise<PairingResult> {
    const p = this.provisional;
    if (this.settled || p === null) return Promise.reject(new CodeError("no_pairing"));
    if (p.answered) return this.done;
    p.answered = true;
    const n = normaliseCode(typed);
    if (n === null || !codeEq(n, p.code2)) {
      this.finish(new CodeError("pair_code_mismatch"));
      return this.done;
    }
    // Confirming (review D65D-2): the decision timer stops; the daemon answers at once (it stores
    // the pairing or refuses). Only a dead link ends the wait early, and a long safety timer ends it
    // without a `pair_abort`.
    this.confirming = true;
    if (this.timer !== null) this.d.clearTimer(this.timer);
    this.timer = this.d.setTimer(() => this.finish(new CodeError("pair_refused_timeout")), CONFIRM_ANSWER_MS);
    p.port.post({ type: "pair_confirm", id: CONFIRM_ID, pairing_id: b64u(p.result.pairingId) });
    return this.done;
  }

  private finish(r: PairingResult | Error): void {
    if (this.settled) return;
    this.settled = true;
    if (this.timer !== null) this.d.clearTimer(this.timer);
    const p = this.port;
    this.port = null;
    // v2.2: anything but the daemon's `ok` to `pair_confirm` discards a provisional pairing there,
    // except once `pair_confirm` went out (D65D-2: it may be stored; the owner removes it in the
    // desktop app's Paired browsers).
    if (r instanceof Error && this.provisional !== null && !this.confirming && p !== null) {
      p.post({ type: "pair_abort", id: ABORT_ID, pairing_id: b64u(this.provisional.result.pairingId) });
    }
    p?.disconnect();
    if (r instanceof Error) {
      this.rejectCode(r);
      this.rejectVerified(r);
      this.rejectDone(r);
    } else {
      this.rejectCode(new CodeError("pair_finished"));
      this.resolveDone(r);
    }
  }

  private start(): void {
    let port: NativePortLike;
    try {
      port = this.d.connect();
    } catch {
      this.finish(new CodeError("desktop_unavailable"));
      return;
    }
    this.port = port;
    this.timer = this.d.setTimer(() => this.finish(new CodeError("pair_refused_timeout")), PAIR_DECISION_MS);
    let daemonKey: Uint8Array | null = null;
    let extKey: Uint8Array | null = null;
    let extNonce: Uint8Array | null = null;
    let pairingId: Uint8Array | null = null;
    let daemonNonce: Uint8Array | null = null;
    let revealed = false;
    let welcomed = false;
    const HELLO = 1;
    const BEGIN = 2;
    const REVEAL = 3;
    port.onDisconnect((error) => {
      if (this.port !== port) return;
      this.finish(new CodeError(isHostMissing(error) ? "no_desktop_app" : "desktop_unavailable"));
    });
    port.onMessage((raw) => {
      if (this.port !== port) return;
      const m = parseHostMessage(raw);
      void (async () => {
        if (m.kind === "welcome" && !welcomed) {
          welcomed = true;
          if (m.protocol !== NM_PROTOCOL_V2) return this.finish(new CodeError("desktop_outdated"));
          // A v2 host without a running daemon: "Start the desktop app" (don't wait out the 3 min).
          if (m.daemonUnavailable || m.daemonKey === null) return this.finish(new CodeError("desktop_not_running"));
          const dk = m.daemonKey;
          let ek: Uint8Array;
          try {
            ek = await this.d.newKey();
          } catch {
            return this.finish(new CodeError("key_unavailable"));
          }
          const nonce = this.d.random(LEN.nonce);
          const commit = await pairCommit(nonce);
          if (this.port !== port) return;
          daemonKey = dk;
          extKey = ek;
          extNonce = nonce;
          port.post({ type: "pair_begin", id: BEGIN, ext_key: b64u(ek), label: this.label, commit: b64u(commit) });
          return;
        }
        if (m.kind === "pair_pending" && m.id === BEGIN && daemonKey && extKey && extNonce && pairingId === null) {
          pairingId = m.pairingId;
          daemonNonce = m.daemonNonce;
          // The host committed to pairing_id and daemon_nonce before it learns ext_nonce.
          port.post({ type: "pair_reveal", id: REVEAL, pairing_id: b64u(m.pairingId), ext_nonce: b64u(extNonce) });
          revealed = true;
          const code = await pairingCode(extKey, daemonKey, m.pairingId, m.daemonNonce, extNonce);
          if (this.port === port) this.resolveCode(code);
          return;
        }
        if (m.kind === "paired" && m.id === BEGIN && daemonKey && extKey && extNonce && pairingId && daemonNonce && revealed) {
          if (!sameBytes(m.pairingId, pairingId)) return this.finish(new CodeError("pair_mismatch"));
          const ok =
            m.daemonSig !== null && (await this.d.verify(daemonKey, pairedMessage(extKey, daemonKey, pairingId, daemonNonce, extNonce), m.daemonSig));
          if (this.port !== port) return;
          if (!ok) {
            // Not proven by the daemon whose key the welcome named: pin nothing (D65B-1).
            this.d.onAlert?.("pair_unverified");
            return this.finish(new CodeError("pair_unverified"));
          }
          // v2.2: provisional. The owner now types the code 2 the desktop app shows (`confirm`); the
          // owner gets a fresh decision time for it.
          const code2 = await pairingCode2(extKey, daemonKey, pairingId, daemonNonce, extNonce);
          if (this.port !== port || this.provisional !== null) return;
          this.provisional = { port, result: { pairingId, daemonKey }, code2, answered: false };
          if (this.timer !== null) this.d.clearTimer(this.timer);
          this.timer = this.d.setTimer(() => this.finish(new CodeError("pair_refused_timeout")), PAIR_DECISION_MS);
          this.resolveVerified();
          return;
        }
        if (m.kind === "response" && m.id === CONFIRM_ID && this.provisional?.answered) {
          // Cancelled while confirming (D65D-2): the daemon stored it, but nothing is pinned here.
          if (this.cancelWhenAnswered) return this.finish(new CodeError("pair_cancelled"));
          // The daemon stored the pairing: only now is anything pinned (by the caller).
          return this.finish(this.provisional.result);
        }
        if (m.kind === "error" && m.id === CONFIRM_ID && this.provisional?.answered) {
          if (m.code === "pair_refused") return this.finish(new CodeError(pairRefusalCode(m.reason)));
          return this.finish(new CodeError(m.code));
        }
        if (m.kind === "error" && (m.id === BEGIN || m.id === HELLO || m.id === REVEAL || m.id === null)) {
          if (m.code === "version_mismatch") return this.finish(new CodeError("desktop_outdated"));
          // The pairing cool-down answers `pair_begin` at once (no pair_pending): the attempt ends here,
          // with no code shown, no reveal sent, nothing pinned and no retry.
          if (m.code === "pair_refused" && m.reason === "cooldown") return this.finish(new PairCooldownError(m.retryAfterS));
          if (m.code === "pair_refused") return this.finish(new CodeError(pairRefusalCode(m.reason)));
          if (m.code === "locked") return this.finish(new CodeError("pair_refused_locked"));
          return this.finish(new CodeError(m.code));
        }
      })();
    });
    port.post({ type: "hello", id: HELLO, protocol: NM_PROTOCOL_V2 });
  }
}

/**
 * The request id of the pairing connection's v2.2 answer, `pair_confirm` or `pair_abort` (hello 1,
 * pair_begin 2, pair_reveal 3). An abort after a refused confirm reuses it: the connection is closed
 * by then and its answer is never read.
 */
const CONFIRM_ID = 4;
const ABORT_ID = CONFIRM_ID;
/** How long a sent `pair_confirm` waits for the daemon's answer (it answers at once; review D65D-2). */
export const CONFIRM_ANSWER_MS = 30_000;

export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

// ---------------------------------------------------------------------------------------------------
// Probe: which desktop app answers (setup tab first-run screen)

/** `not_running`: a protocol-2 host answered, but the desktop app isn't running. */
export type ProbeResult = "v2" | "not_running" | "outdated" | "none";

/** One hello{protocol:2} on a short-lived connection. */
export function probe(connect: () => NativePortLike, setTimer: (fn: () => void, ms: number) => unknown, clearTimer: (t: unknown) => void, ms = 5_000): Promise<ProbeResult> {
  return new Promise<ProbeResult>((resolve) => {
    let port: NativePortLike;
    try {
      port = connect();
    } catch {
      resolve("none");
      return;
    }
    let done = false;
    const end = (r: ProbeResult): void => {
      if (done) return;
      done = true;
      clearTimer(t);
      port.disconnect();
      resolve(r);
    };
    const t = setTimer(() => end("none"), ms);
    port.onDisconnect(() => end("none"));
    port.onMessage((raw) => {
      const m = parseHostMessage(raw);
      if (m.kind === "welcome") end(m.protocol !== NM_PROTOCOL_V2 ? "outdated" : m.daemonUnavailable ? "not_running" : "v2");
      else if (m.kind === "error") end(m.code === "version_mismatch" ? "outdated" : "none");
    });
    port.post({ type: "hello", id: 1, protocol: NM_PROTOCOL_V2 });
  });
}
