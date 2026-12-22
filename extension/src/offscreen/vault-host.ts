// The offscreen document's RPC surface for the service worker. Holds the one `VaultSession` (keys live
// only in this WASM instance, crypto §11) and at most one open `Enrolment`. Every parameter is checked
// here even though the service worker is trusted (TM-R27: never trust message shapes).
//
// Pure apart from the injected WASM API, transport and clipboard functions, so the unit tests run it
// against a fake binding.

import { b64ToBytes, bytesToB64 } from "../shared/b64.js";
import { MAX, isApprovalId, isSecretBytes } from "../shared/messages.js";
import { isThemeId } from "../shared/theme.js";
import { CodeError, type RpcHandler } from "../shared/port-rpc.js";
import { hasExactly, isB64Url, isBool, isInt, isObj, isStr, type Obj } from "../shared/validate.js";
import { type FirstHead, parseWasmHead } from "../shared/first-head.js";
import { parseDevices } from "../shared/paste.js";
import {
  parseFillValues,
  parseMatchResult,
  parseSaveDecision,
  parseSearchResult,
  parseTotp,
  parseWritableVaults,
} from "../shared/vault-types.js";
import { isFillWhich } from "../shared/rotation-autofill.js";
import { MAX_FAVICON_BYTES, iconSide, parseIconItems } from "../shared/item-icon.js";
import type { HibpPacer } from "./hibp-pacer.js";
import type { DeviceKey, Enrolment, Send, VaultSession, WasmApi } from "./wasm-api.js";
import { parseActions, parseNotices } from "../shared/actions.js";

/** Whether this build allows keyless mode (install-policy §1, `compiledPolicyJson().allow_keyless`). */
export function keylessBuild(wasm: WasmApi): boolean {
  try {
    const p = JSON.parse(wasm.compiledPolicyJson()) as unknown;
    return typeof p === "object" && p !== null && (p as Record<string, unknown>)["allow_keyless"] === true;
  } catch {
    return false;
  }
}

/** The device key store (device-key.ts `DeviceKeys`). */
export interface DeviceKeyStore {
  fresh(): Promise<DeviceKey>;
  commit(): Promise<void>;
  discard(): Promise<void>;
  active(): Promise<DeviceKey | null>;
}

export interface VaultHostDeps {
  readonly wasm: () => Promise<WasmApi>;
  readonly send: Send;
  readonly clientHeader: string;
  /** This device's WebCrypto signing key (crypto §8.1). */
  readonly deviceKeys: DeviceKeyStore;
  /** Writes text to the clipboard ("" clears). */
  readonly writeClipboard: (text: string) => boolean;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
  readonly clipboardClearMs: number;
  /** Phase 6 standalone HIBP pacing (hibp-pacer.ts): started with each session, stopped on wipe. */
  readonly hibp?: HibpPacer;
  /**
   * Aborts every API request in flight (transport.ts `abortAll`). Called by a lock before the session
   * is locked (P6E-7): a running call (an HIBP step) then ends at once, and the WASM drops the keys
   * then instead of when that request would have finished.
   */
  readonly abortRequests?: () => void;
  /** D72: the session started (unlock, enrolment) or ended (`null`): the paste service follows it. */
  readonly onSession?: (s: VaultSession | null) => void;
}

const enc = new TextEncoder();

function params(v: unknown, keys: readonly string[]): Obj {
  if (!isObj(v) || !hasExactly(v, keys)) throw new CodeError("bad_request");
  return v;
}

function str(v: unknown, max: number, min = 0): string {
  if (!isStr(v, max, min)) throw new CodeError("bad_request");
  return v;
}

function strOrNull(v: unknown, max: number): string | null {
  return v === null ? null : str(v, max);
}

/** The `approval_id` of the binding's `approvalJson()`, or null when it has none. */
function approvalIdOf(json: string): string | null {
  try {
    const v: unknown = JSON.parse(json);
    return isObj(v) && isApprovalId(v["approval_id"]) ? v["approval_id"] : null;
  } catch {
    return null;
  }
}

/**
 * The MP as SecretBytes (messages.ts, P4A-6) → a Uint8Array for the binding, which wipes it. The
 * message's own array is zeroed here.
 */
function secret(v: unknown): Uint8Array {
  if (!isSecretBytes(v, MAX.mpBytes)) throw new CodeError("bad_request");
  const out = Uint8Array.from(v);
  v.fill(0);
  return out;
}

function id(v: unknown): string {
  if (!isB64Url(v, 64)) throw new CodeError("bad_request");
  return v;
}

function parsed<T>(v: T | null): T {
  if (v === null) throw new CodeError("bad_wasm_output");
  return v;
}

export class VaultHost {
  private session: VaultSession | null = null;
  private enrolment: Enrolment | null = null;
  /** A keyless enrolment's approval id: the setup tab names it on every call (two tabs, one enrolment). */
  private enrolmentApproval: string | null = null;
  private clipboardTimer: unknown = null;
  /**
   * An item icon write in flight (data-model §17). The WASM session answers a synchronous call made
   * during an async one with `busy`, so the other handlers wait for it first (offscreen/index.ts,
   * `iconWriteSettled`): a background icon write never makes a match, fill or copy fail.
   */
  private iconWrite: Promise<unknown> | null = null;

  constructor(private readonly d: VaultHostDeps) {}

  /**
   * A sync the extension didn't ask for (a socket's `vault` nudge, `nudgeSync`) in flight: tracked like
   * an icon write, so a match, fill or search waits for it instead of failing `busy` (review fix H1).
   */
  private backgroundSync: Promise<unknown> | null = null;

  /**
   * Resolves true once no background call (an icon write, a nudge sync) is in flight, or false after
   * `maxMs` with one still running.
   */
  async iconWriteSettled(maxMs: number): Promise<boolean> {
    let timer: unknown = null;
    const late = new Promise<false>((r) => {
      timer = this.d.setTimer(() => r(false), maxMs);
    });
    try {
      for (;;) {
        const w = this.iconWrite ?? this.backgroundSync;
        if (!w) return true;
        const done = await Promise.race([w.then(() => true as const, () => true as const), late]);
        if (!done) return false;
        if (this.iconWrite === w) this.iconWrite = null;
        if (this.backgroundSync === w) this.backgroundSync = null;
      }
    } finally {
      this.d.clearTimer(timer);
    }
  }

  get unlocked(): boolean {
    return this.session !== null;
  }

  /** The unlocked session, for the passkey handlers (passkey-host.ts), or null. */
  get currentSession(): VaultSession | null {
    return this.session;
  }

  private need(): VaultSession {
    if (!this.session) throw new CodeError("locked");
    return this.session;
  }

  private dropEnrolment(): void {
    if (this.enrolment) {
      this.enrolment.free();
      // The fresh key of an enrolment that didn't finish is never used.
      void this.d.deviceKeys.discard().catch(() => undefined);
    }
    this.enrolment = null;
    this.enrolmentApproval = null;
  }

  /**
   * The keyless enrolment the calling tab started. Another setup tab's `enrolBegin` replaces the
   * enrolment (one per offscreen document): the first tab then gets `enrolment_replaced` instead of
   * polling or finishing an approval that isn't its own.
   */
  private boundEnrolment(p: unknown): Enrolment {
    const id = str(params(p, ["approvalId"])["approvalId"], 22, 22);
    const e = this.enrolment;
    if (!e) throw new CodeError("no_enrolment");
    if (this.enrolmentApproval !== id) throw new CodeError("enrolment_replaced");
    return e;
  }

  /**
   * Crypto §5.3 (D105 (h)): the head a freshly enrolled browser verified in its first sync, for the
   * setup tab's done screen; null when there is none (a re-enrolment that carried its state over) or
   * it can't be read. Called right after the enrolment finished, before anything else uses the
   * session. The writer is named from the account's device names (api §18.5a) when they can be read,
   * cleaned by the core; otherwise by its id. Never fails the enrolment.
   */
  private async firstHead(s: VaultSession): Promise<FirstHead | null> {
    try {
      const json = s.firstVerifiedHead();
      const h = json === undefined ? null : parseWasmHead(json);
      if (!h) return null;
      let name: string | null = null;
      try {
        const d = parseDevices(JSON.parse(await s.pasteDevices()) as unknown);
        const raw = d?.devices.find((x) => x.deviceId === h.writerDeviceId)?.name;
        const clean = raw === undefined ? "" : (await this.d.wasm()).cleanDisplayText(raw).trim();
        if (clean !== "") name = clean;
      } catch {
        // Offline or refused: the id.
      }
      return { seq: h.seq, createdAtMs: h.createdAtMs, writerDevice: name ?? h.writerDeviceId, userKeyEpoch: h.userKeyEpoch };
    } catch {
      return null;
    }
  }

  private async replaceSession(s: VaultSession): Promise<{ username: string; deviceState: string }> {
    await this.wipe();
    this.session = s;
    // PHASE6-IPC §2/§5: the first step right after unlock (the session has just synced).
    this.d.hibp?.start(() => s.hibpCheckStep());
    this.d.onSession?.(s);
    return { username: s.username(), deviceState: bytesToB64(s.deviceState()) };
  }

  /** Clears the clipboard now if a copy of ours is still waiting for its 30 s clear. No network. */
  clearClipboard(): void {
    if (this.clipboardTimer !== null) {
      this.d.clearTimer(this.clipboardTimer);
      this.clipboardTimer = null;
      this.d.writeClipboard("");
    }
  }

  /**
   * Lock: clear a pending clipboard FIRST (P4A-5: before any network call, which may hang until the
   * service worker closes this document), drop the session, then end the server session best effort
   * and free the WASM objects.
   */
  async wipe(): Promise<void> {
    this.clearClipboard();
    this.d.hibp?.stop();
    if (this.session) this.d.onSession?.(null);
    if (this.session) this.d.abortRequests?.();
    this.dropEnrolment();
    const s = this.session;
    this.session = null;
    if (s) {
      try {
        await s.lock();
      } catch {
        // Offline or already ended: the keys are wiped by free() either way.
      }
      s.free();
    }
  }

  /**
   * D72 paste copies (paste.md §1): a Secret paste gets the 30 s clear like every vault value; any
   * other paste stays on the clipboard (a pending clear of an earlier copy is cancelled: that value
   * was just replaced).
   */
  copyPaste(text: string, secret: boolean): { clearInMs: number | null } {
    if (secret) return this.copy(text);
    if (!this.d.writeClipboard(text)) throw new CodeError("clipboard_failed");
    if (this.clipboardTimer !== null) this.d.clearTimer(this.clipboardTimer);
    this.clipboardTimer = null;
    return { clearInMs: null };
  }

  private copy(text: string): { clearInMs: number } {
    if (!this.d.writeClipboard(text)) throw new CodeError("clipboard_failed");
    if (this.clipboardTimer !== null) this.d.clearTimer(this.clipboardTimer);
    // D22: cleared after 30 s. Without clipboardRead we can't check the clipboard still holds our value,
    // so it is cleared unconditionally (a later copy of ours restarts the timer).
    this.clipboardTimer = this.d.setTimer(() => {
      this.clipboardTimer = null;
      this.d.writeClipboard("");
    }, this.d.clipboardClearMs);
    return { clearInMs: this.d.clipboardClearMs };
  }

  readonly handlers: Readonly<Record<string, RpcHandler>> = {
    status: async (p) => {
      params(p, []);
      return { unlocked: this.session !== null, enrolling: this.enrolment !== null };
    },

    unlock: async (p) => {
      const o = params(p, ["mp", "deviceState"]);
      const mp = secret(o["mp"]);
      let state: Uint8Array;
      try {
        state = b64ToBytes(str(o["deviceState"], 1 << 20, 1));
      } catch {
        mp.fill(0);
        throw new CodeError("bad_request");
      }
      let key: DeviceKey | null;
      try {
        key = await this.d.deviceKeys.active();
      } catch {
        key = null;
      }
      // No key in IndexedDB (never made, or the browser data was cleared): set this browser up again.
      if (!key) {
        mp.fill(0);
        throw new CodeError("reenrol_required");
      }
      const wasm = await this.d.wasm();
      const s = await wasm.VaultSession.unlock(this.d.send, this.d.clientHeader, state, mp, key);
      return this.replaceSession(s);
    },

    // Review D65B-4: drop an old-kind state's KEK-wrapped seed (no keys needed, no network).
    stripLegacyDeviceKey: async (p) => {
      const o = params(p, ["deviceState"]);
      let state: Uint8Array;
      try {
        state = b64ToBytes(str(o["deviceState"], 1 << 20, 1));
      } catch {
        throw new CodeError("bad_request");
      }
      const wasm = await this.d.wasm();
      let out: Uint8Array | undefined;
      try {
        out = wasm.VaultSession.stripLegacyDeviceKey(state);
      } catch (e) {
        throw new CodeError(e instanceof Error && /^[a-z_]{1,64}$/.test(e.message) ? e.message : "bad_device_state");
      }
      return { deviceState: out === undefined ? null : bytesToB64(out) };
    },

    enrolBegin: async (p) => {
      const o = params(p, ["username", "deviceName", "mp", "previousDeviceState"]);
      const username = str(o["username"], MAX.username, 1);
      const deviceName = str(o["deviceName"], MAX.deviceName, 1);
      let previous: Uint8Array | null = null;
      try {
        previous = o["previousDeviceState"] === null ? null : b64ToBytes(str(o["previousDeviceState"], 1 << 20, 1));
      } catch {
        throw new CodeError("bad_request");
      }
      const mp = secret(o["mp"]);
      if (this.session) {
        mp.fill(0);
        throw new CodeError("already_unlocked");
      }
      this.dropEnrolment();
      let key: DeviceKey;
      try {
        key = await this.d.deviceKeys.fresh();
      } catch {
        mp.fill(0);
        throw new CodeError("device_key_failed");
      }
      let e: Enrolment;
      try {
        const wasm = await this.d.wasm();
        e = await wasm.Enrolment.begin(this.d.send, this.d.clientHeader, username, mp, deviceName, previous, key);
      } catch (err) {
        mp.fill(0);
        await this.d.deviceKeys.discard().catch(() => undefined);
        throw err;
      }
      this.enrolment = e;
      // Keyless account (crypto §26.4): an approval with a code to show instead of a ceremony.
      const approval = e.approvalJson();
      this.enrolmentApproval = approval === undefined ? null : approvalIdOf(approval);
      if (approval !== undefined && this.enrolmentApproval === null) {
        this.dropEnrolment();
        throw new CodeError("bad_wasm_output");
      }
      return { fingerprint: e.fingerprint(), ceremonyJson: approval === undefined ? e.ceremonyJson() : "", approvalJson: approval ?? null };
    },

    /** Keyless enrolment: the approval's state (`waiting`, `approved`, `denied`, `expired`, `used`). */
    enrolApprovalState: async (p) => {
      return this.boundEnrolment(p).approvalState();
    },

    /** Keyless enrolment, approved on another device: enrol/finish with `approval_id` + first sync. */
    enrolFinishApproved: async (p) => {
      const e = this.boundEnrolment(p);
      const s = await e.finishApproved();
      this.enrolment = null;
      this.enrolmentApproval = null;
      e.free();
      await this.d.deviceKeys.commit();
      const firstHead = await this.firstHead(s);
      return { ...(await this.replaceSession(s)), firstHead };
    },

    enrolFinish: async (p) => {
      const o = params(p, ["credentialJson"]);
      const cred = str(o["credentialJson"], MAX.credentialJson, 2);
      const e = this.enrolment;
      if (!e) throw new CodeError("no_enrolment");
      const s = await e.finish(cred);
      this.enrolment = null;
      e.free();
      // The server has the new key now: it becomes this browser's device key.
      await this.d.deviceKeys.commit();
      const firstHead = await this.firstHead(s);
      return { ...(await this.replaceSession(s)), firstHead };
    },

    /** `{kept: true}` when a keyless tab cancels an approval another tab has already replaced. */
    enrolCancel: async (p) => {
      const o = isObj(p) && "approvalId" in p ? params(p, ["approvalId"]) : (params(p, []), null);
      if (o !== null && str(o["approvalId"], 22, 22) !== this.enrolmentApproval) return { kept: true };
      this.dropEnrolment();
      return { kept: false };
    },

    lock: async (p) => {
      params(p, []);
      await this.wipe();
      return null;
    },

    clipboardClear: async (p) => {
      params(p, []);
      this.clearClipboard();
      return null;
    },

    sync: async (p) => {
      params(p, []);
      const s = this.need();
      await s.ensureFresh();
      const report = await s.sync();
      return { report: JSON.parse(report) as unknown, deviceState: bytesToB64(s.deviceState()) };
    },

    // Keyless mode (api.md §19.2): the open delayed actions, for the popup's read-only banners, and the
    // ended ones worth a notice (D89; the core picks them, `actionNotices()`). A build without keyless
    // mode (install-policy §1, `allow_keyless` false) asks nothing: no request is made.
    actions: async (p) => {
      params(p, []);
      const s = this.need();
      const wasm = await this.d.wasm();
      if (!keylessBuild(wasm)) return { actions: [], notices: [] };
      await s.ensureFresh();
      // The server's text is cleaned by the core (review L6, D95), here where the WASM is.
      const clean = (t: string): string => wasm.cleanDisplayText(t);
      const list = parseActions(JSON.parse(await s.actions()) as unknown, clean);
      if (list === null) throw new CodeError("bad_wasm_output");
      const notices = parseNotices(JSON.parse(await s.actionNotices()) as unknown, clean);
      if (notices === null) throw new CodeError("bad_wasm_output");
      return { actions: list, notices };
    },

    // Whether this build allows keyless mode (install-policy §1): the setup page's wording only. No
    // session and no request.
    keylessBuild: async (p) => {
      params(p, []);
      return { keyless: keylessBuild(await this.d.wasm()) };
    },

    // D72 `{"t":"vault"}` (paste.md §3): the vault's normal sync, tracked as a background call. Never
    // throws for a failed sync: `{ok: false, failure}` with the core's class (`verification`,
    // `session`, `other`; review fix M1) so the worker decides about the lock.
    nudgeSync: async (p) => {
      params(p, []);
      const s = this.need();
      const run = (async () => {
        await s.ensureFresh();
        await s.sync();
      })();
      this.backgroundSync = run;
      try {
        await run;
        return { ok: true, deviceState: bytesToB64(s.deviceState()) };
      } catch (e) {
        const code = e instanceof Error && /^[a-z0-9_]{1,64}$/.test(e.message) ? e.message : "internal";
        let failure: string | undefined;
        try {
          failure = this.session === s ? (s.lastSyncFailure?.() ?? undefined) : undefined;
        } catch {
          failure = undefined;
        }
        return { ok: false, code, failure: failure ?? "other" };
      } finally {
        if (this.backgroundSync === run) this.backgroundSync = null;
      }
    },

    // The account's UI theme (data-model §2.9): read from the synced vault (no network); set = an
    // ordinary commit, online only (`unknown_value` for anything but a theme id).
    theme: async (p) => {
      params(p, []);
      // `null` while the vault doesn't know it yet (before the first sync): the worker keeps its cache.
      return { theme: this.need().theme() ?? null };
    },

    setTheme: async (p) => {
      const o = params(p, ["theme"]);
      if (!isThemeId(o["theme"])) throw new CodeError("unknown_value");
      const s = this.need();
      await s.ensureFresh();
      const changed = await s.setTheme(o["theme"]);
      return { changed, deviceState: bytesToB64(s.deviceState()) };
    },

    // D115 "Never here" (form-fill §13.2): the account's list, applied by the core in `findForSave`.
    neverSave: async (p) => {
      const o = params(p, ["url"]);
      return { never: this.need().isNeverSave(str(o["url"], 8192, 1)) };
    },

    setNeverSave: async (p) => {
      const o = params(p, ["url", "on"]);
      if (!isBool(o["on"])) throw new CodeError("bad_request");
      const s = this.need();
      await s.ensureFresh();
      const changed = await s.setNeverSave(str(o["url"], 8192, 1), o["on"]);
      return { changed, deviceState: bytesToB64(s.deviceState()) };
    },

    match: async (p) => {
      const o = params(p, ["url", "topUrl"]);
      return parsed(parseMatchResult(this.need().matchWeb(str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192))));
    },

    search: async (p) => {
      const o = params(p, ["query"]);
      return parsed(parseSearchResult(this.need().search(str(o["query"], MAX.query))));
    },

    // Item icons (data-model §17). The worker reads `_favicon` only when `iconWanted` says so, then
    // hands the PNG to `setItemIcon`; the core re-checks the host rule, normalises the PNG and
    // rate-limits. `itemIcons` gives decoded RGBA for the popup's visible rows (≤ 40 per request), 64×64
    // or 32×32 for a legacy icon, with its width and height like NM `item_icons`.
    iconWanted: async (p) => {
      const o = params(p, ["vaultId", "itemId", "pageUrl"]);
      return this.need().iconWanted(id(o["vaultId"]), id(o["itemId"]), str(o["pageUrl"], 8192, 1));
    },

    setItemIcon: async (p) => {
      const o = params(p, ["vaultId", "itemId", "pageUrl", "png"]);
      const vaultId = id(o["vaultId"]);
      const itemId = id(o["itemId"]);
      const pageUrl = str(o["pageUrl"], 8192, 1);
      // Refused before decoding: base64 of more than 32 KiB.
      const b64 = str(o["png"], Math.ceil(MAX_FAVICON_BYTES / 3) * 4, 1);
      let png: Uint8Array;
      try {
        png = b64ToBytes(b64);
      } catch {
        throw new CodeError("bad_request");
      }
      if (png.length > MAX_FAVICON_BYTES) throw new CodeError("icon_too_large");
      const s = this.need();
      const run = (async () => {
        await s.ensureFresh();
        return s.setItemIcon(vaultId, itemId, pageUrl, png);
      })();
      this.iconWrite = run;
      let written: boolean;
      try {
        written = await run;
      } finally {
        if (this.iconWrite === run) this.iconWrite = null;
      }
      return written ? { written, deviceState: bytesToB64(s.deviceState()) } : { written };
    },

    itemIcons: async (p) => {
      const o = params(p, ["items"]);
      const items = parseIconItems(o["items"]);
      if (!items) throw new CodeError("bad_request");
      const s = this.need();
      const icons: Array<{ vault_id: string; item_id: string; width: number; height: number; rgba: string }> = [];
      for (const it of items) {
        let rgba: Uint8Array | undefined;
        try {
          rgba = s.itemIcon(it.vaultId, it.itemId);
        } catch (e) {
          // `busy` (another call in flight) / `locked`: the whole answer fails, so the popup doesn't
          // remember "no icon". unknown_item (deleted since the list was drawn), …: no icon for that row.
          const code = e instanceof Error ? e.message : "";
          if (code === "busy" || code === "locked") throw new CodeError(code);
          continue;
        }
        // Exactly 64×64 or 32×32 (legacy) RGBA; anything else: no icon for that row.
        const side = rgba instanceof Uint8Array ? iconSide(rgba) : null;
        if (rgba !== undefined && side !== null) icons.push({ vault_id: it.vaultId, item_id: it.itemId, width: side, height: side, rgba: bytesToB64(rgba) });
      }
      return { icons };
    },

    fillValues: async (p) => {
      // Phase 6: an optional `which` ("current" | "candidate", PHASE6-IPC §3); absent = current.
      // F1: an optional `usernameOnly: true` (identifier-only step): the answer carries no password.
      const keys = ["vaultId", "itemId", "url", "topUrl", "allowSibling"];
      if (isObj(p) && "which" in p) keys.push("which");
      if (isObj(p) && "usernameOnly" in p) keys.push("usernameOnly");
      const o = params(p, keys);
      if (typeof o["allowSibling"] !== "boolean") throw new CodeError("bad_request");
      if ("which" in o && !isFillWhich(o["which"])) throw new CodeError("bad_request");
      if ("usernameOnly" in o && o["usernameOnly"] !== true) throw new CodeError("bad_request");
      const args = [id(o["vaultId"]), id(o["itemId"]), str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192), o["allowSibling"]] as const;
      const json = o["which"] === "candidate" ? this.need().fillValues(...args, "candidate") : this.need().fillValues(...args);
      const v = parsed(parseFillValues(json));
      return o["usernameOnly"] === true ? { username: v.username, password: null } : v;
    },

    // TM-R25 manual fill of a search result on a host it doesn't match: the popup showed the warning and
    // the owner confirmed. No matcher check by design, but the binding allows it only into an https top
    // document (or a same-origin https frame of it), with the D24 gate (review B C4).
    manualFillValues: async (p) => {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl"]);
      const json = this.need().manualFillValues(id(o["vaultId"]), id(o["itemId"]), str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192));
      return parsed(parseFillValues(json));
    },

    writableVaults: async (p) => {
      params(p, []);
      return parsed(parseWritableVaults(this.need().writableVaults()));
    },

    reauthenticate: async (p) => {
      const o = params(p, ["vaultId", "itemId", "mp"]);
      const s = this.need();
      s.reauthenticate(id(o["vaultId"]), id(o["itemId"]), secret(o["mp"]));
      return null;
    },

    allowFrameOrigin: async (p) => {
      const o = params(p, ["vaultId", "itemId", "frameUrl", "topUrl"]);
      const s = this.need();
      await s.ensureFresh();
      await s.allowFrameOrigin(id(o["vaultId"]), id(o["itemId"]), str(o["frameUrl"], 8192, 1), str(o["topUrl"], 8192, 1));
      return { deviceState: bytesToB64(s.deviceState()) };
    },

    copy: async (p) => {
      const o = params(p, ["vaultId", "itemId", "field"]);
      const field = o["field"];
      if (field !== "username" && field !== "password" && field !== "totp") throw new CodeError("bad_request");
      const value = this.need().copyValue(id(o["vaultId"]), id(o["itemId"]), field);
      return this.copy(value);
    },

    totp: async (p) => {
      const o = params(p, ["vaultId", "itemId"]);
      return parsed(parseTotp(this.need().totp(id(o["vaultId"]), id(o["itemId"]))));
    },

    findForSave: async (p) => {
      const o = params(p, ["url", "username", "password"]);
      const pw = enc.encode(str(o["password"], MAX.password, 1));
      return parsed(parseSaveDecision(this.need().findForSave(str(o["url"], 8192, 1), str(o["username"], MAX.username), pw)));
    },

    /** Copies a value the owner already sees (the generator's output) with the same 30 s clear. */
    // D72 paired mode: a paste's text the desktop app returned (up to the paste body limit).
    copyPaste: async (p) => {
      const o = params(p, ["text", "secret"]);
      if (typeof o["secret"] !== "boolean") throw new CodeError("bad_request");
      return this.copyPaste(str(o["text"], 2_000_000, 1), o["secret"]);
    },

    copyText: async (p) => {
      const o = params(p, ["text"]);
      return this.copy(str(o["text"], MAX.password, 1));
    },

    saveLogin: async (p) => {
      const o = params(p, ["url", "username", "password", "title", "vaultId"]);
      const s = this.need();
      const vaultId = o["vaultId"] === null ? null : id(o["vaultId"]);
      await s.ensureFresh();
      const pw = enc.encode(str(o["password"], MAX.password, 1));
      const r = await s.saveLogin(str(o["url"], 8192, 1), str(o["username"], MAX.username), pw, strOrNull(o["title"], 1024), vaultId);
      return { item: JSON.parse(r) as unknown, deviceState: bytesToB64(s.deviceState()) };
    },

    updatePassword: async (p) => {
      const o = params(p, ["vaultId", "itemId", "url", "password"]);
      const s = this.need();
      const url = str(o["url"], 8192, 1);
      await s.ensureFresh();
      await s.updatePassword(id(o["vaultId"]), id(o["itemId"]), url, enc.encode(str(o["password"], MAX.password, 1)));
      return { deviceState: bytesToB64(s.deviceState()) };
    },

    // The form-field classifier (docs/spec/form-fill.md §2): pure, no session or keys, so it is served
    // in every mode and lock state. Page text in, field types out; never logged.
    // F2 (form-fill.md §10.4): `corrections` (optional, from the worker only: the match rows' sets)
    // are applied over the classifier.
    classify: async (p) => {
      const o = isObj(p) && "corrections" in p ? params(p, ["record", "corrections"]) : params(p, ["record"]);
      if (!isObj(o["record"])) throw new CodeError("bad_request");
      if (o["corrections"] !== undefined && !Array.isArray(o["corrections"])) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      let out: string;
      try {
        out = o["corrections"] === undefined ? wasm.classifyForm(JSON.stringify(o["record"])) : wasm.classifyForm(JSON.stringify(o["record"]), JSON.stringify(o["corrections"]));
      } catch {
        throw new CodeError("bad_request");
      }
      return JSON.parse(out) as unknown;
    },

    // F2 (form-fill.md §10.1): the core's anchor of one field of a record; pure like `classify`.
    fieldAnchor: async (p) => {
      const o = params(p, ["record", "group", "field"]);
      if (!isObj(o["record"]) || !isInt(o["group"], 0, 49) || !isInt(o["field"], 0, 199)) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      let out: string;
      try {
        out = wasm.fieldAnchor(JSON.stringify(o["record"]), o["group"], o["field"]);
      } catch {
        throw new CodeError("bad_request");
      }
      return JSON.parse(out) as unknown;
    },

    // F3 (form-fill.md §11): the plan, capture and coverage are pure like `classify`; values come in
    // only for the plan (the worker's call, for our own iframe), never logged.
    identityPlan: async (p) => {
      const o = isObj(p) && "choice" in p ? params(p, ["record", "group", "values", "choice"]) : params(p, ["record", "group", "values"]);
      if (!isObj(o["record"]) || !isInt(o["group"], 0, 49) || !isObj(o["values"])) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      let out: string;
      try {
        out = wasm.identityPlan(JSON.stringify(o));
      } catch {
        throw new CodeError("bad_request");
      }
      return JSON.parse(out) as unknown;
    },

    identityCapture: async (p) => {
      const o = params(p, ["record", "group", "typed"]);
      if (!isObj(o["record"]) || !isInt(o["group"], 0, 49) || !Array.isArray(o["typed"])) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      let out: string;
      try {
        out = wasm.identityCapture(JSON.stringify(o));
      } catch {
        throw new CodeError("bad_request");
      }
      return JSON.parse(out) as unknown;
    },

    identityCoverage: async (p) => {
      const o = params(p, ["record", "group", "kinds"]);
      if (!isObj(o["record"]) || !isInt(o["group"], 0, 49) || !Array.isArray(o["kinds"]) || o["kinds"].length > 16) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      try {
        return wasm.identityCoverage(JSON.stringify(o));
      } catch {
        throw new CodeError("bad_request");
      }
    },

    identities: async (p) => {
      const o = params(p, ["url", "topUrl"]);
      return JSON.parse(this.need().identities(str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192))) as unknown;
    },

    identityValues: async (p) => {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl"]);
      return JSON.parse(this.need().identityValues(id(o["vaultId"]), id(o["itemId"]), str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192))) as unknown;
    },

    identityIdValue: async (p) => {
      const o = params(p, ["vaultId", "itemId", "field", "url", "topUrl"]);
      const f = o["field"];
      if (f !== "national_id" && f !== "passport_no" && f !== "licence_no") throw new CodeError("bad_request");
      return { value: this.need().identityIdValue(id(o["vaultId"]), id(o["itemId"]), f, str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192)) };
    },

    identitySaveOffer: async (p) => {
      // The identities that work on this page (D122); `topUrl` goes along for the paired daemon.
      const o = params(p, ["captured", "url", "topUrl"]);
      if (!isObj(o["captured"])) throw new CodeError("bad_request");
      return JSON.parse(this.need().identitySaveOffer(str(o["url"], 8192, 1), JSON.stringify(o["captured"]))) as unknown;
    },

    saveIdentity: async (p) => {
      const o = params(p, ["captured", "url", "topUrl", "title", "vaultId"]);
      if (!isObj(o["captured"])) throw new CodeError("bad_request");
      const s = this.need();
      await s.ensureFresh();
      const r = await s.saveIdentity(JSON.stringify(o["captured"]), strOrNull(o["title"], 1024), o["vaultId"] === null ? null : id(o["vaultId"]));
      return { item: JSON.parse(r) as unknown, deviceState: bytesToB64(s.deviceState()) };
    },

    updateIdentity: async (p) => {
      const o = params(p, ["vaultId", "itemId", "captured", "url", "topUrl", "accepted"]);
      if (!isObj(o["captured"]) || !Array.isArray(o["accepted"])) throw new CodeError("bad_request");
      const s = this.need();
      await s.ensureFresh();
      await s.updateIdentity(id(o["vaultId"]), id(o["itemId"]), JSON.stringify(o["captured"]), JSON.stringify(o["accepted"]));
      return { deviceState: bytesToB64(s.deviceState()) };
    },

    // F5 (form-fill.md §14): the draft and the plan are pure like `classify`; they hold form values, never logged.
    recipeDraft: async (p) => {
      const o = params(p, ["record", "values"]);
      if (!isObj(o["record"]) || !Array.isArray(o["values"])) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      let out: string;
      try {
        out = wasm.recipeDraft(JSON.stringify(o));
      } catch {
        throw new CodeError("bad_request");
      }
      return JSON.parse(out) as unknown;
    },

    recipePlan: async (p) => {
      const o = params(p, ["record", "rows"]);
      if (!isObj(o["record"]) || !Array.isArray(o["rows"])) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      let out: string;
      try {
        out = wasm.recipePlan(JSON.stringify(o));
      } catch {
        throw new CodeError("bad_request");
      }
      return JSON.parse(out) as unknown;
    },

    recipes: async (p) => {
      const o = params(p, ["url", "topUrl"]);
      return JSON.parse(this.need().recipes(str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192))) as unknown;
    },

    recipeValues: async (p) => {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl"]);
      return JSON.parse(this.need().recipeValues(id(o["vaultId"]), id(o["itemId"]), str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192))) as unknown;
    },

    recipeLinks: async (p) => {
      const o = params(p, ["url", "topUrl", "form"]);
      if (!isObj(o["form"])) throw new CodeError("bad_request");
      return JSON.parse(this.need().recipeLinks(str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192), JSON.stringify(o["form"]))) as unknown;
    },

    saveRecipe: async (p) => {
      const o = params(p, ["url", "topUrl", "recipe", "vaultId"]);
      if (!isObj(o["recipe"])) throw new CodeError("bad_request");
      const s = this.need();
      await s.ensureFresh();
      const r = await s.saveRecipe(str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192), JSON.stringify(o["recipe"]), o["vaultId"] === null ? null : id(o["vaultId"]));
      return { item: JSON.parse(r) as unknown, deviceState: bytesToB64(s.deviceState()) };
    },

    // F4 (form-fill.md §12): the preview, fill and capture are pure like `classify`; card values come in
    // only for the fill (the worker's call, right after the PIN / MP), never logged.
    cardPreview: async (p) => {
      const o = params(p, ["record", "group", "card", "now_ms"]);
      if (!isObj(o["record"]) || !isInt(o["group"], 0, 49) || !isObj(o["card"]) || !isInt(o["now_ms"], 0, Number.MAX_SAFE_INTEGER)) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      let out: string;
      try {
        out = wasm.cardPreview(JSON.stringify(o));
      } catch {
        throw new CodeError("bad_request");
      }
      return JSON.parse(out) as unknown;
    },

    cardFill: async (p) => {
      const o = params(p, ["record", "group", "values", "fields"]);
      if (!isObj(o["record"]) || !isInt(o["group"], 0, 49) || !isObj(o["values"]) || !Array.isArray(o["fields"]) || o["fields"].length > 32) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      let out: string;
      try {
        out = wasm.cardFill(JSON.stringify(o));
      } catch {
        throw new CodeError("bad_request");
      }
      return JSON.parse(out) as unknown;
    },

    cardCapture: async (p) => {
      const o = params(p, ["record", "group", "typed"]);
      if (!isObj(o["record"]) || !isInt(o["group"], 0, 49) || !Array.isArray(o["typed"])) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      let out: string;
      try {
        out = wasm.cardCapture(JSON.stringify(o));
      } catch {
        throw new CodeError("bad_request");
      }
      return JSON.parse(out) as unknown;
    },

    cards: async (p) => {
      const o = params(p, ["url", "topUrl"]);
      return JSON.parse(this.need().cards(str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192))) as unknown;
    },

    cardValues: async (p) => {
      const o = params(p, ["vaultId", "itemId", "kinds", "url", "topUrl"]);
      if (!Array.isArray(o["kinds"]) || o["kinds"].length > 5 || !o["kinds"].every((k) => typeof k === "string")) throw new CodeError("bad_request");
      return JSON.parse(this.need().cardValues(id(o["vaultId"]), id(o["itemId"]), JSON.stringify(o["kinds"]), str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192))) as unknown;
    },

    cardSaveOffer: async (p) => {
      const o = params(p, ["captured", "url", "topUrl"]);
      if (!isObj(o["captured"])) throw new CodeError("bad_request");
      return JSON.parse(this.need().cardSaveOffer(JSON.stringify(o["captured"]))) as unknown;
    },

    saveCard: async (p) => {
      const o = params(p, ["captured", "url", "topUrl", "saveCvv", "vaultId"]);
      if (!isObj(o["captured"]) || typeof o["saveCvv"] !== "boolean") throw new CodeError("bad_request");
      const s = this.need();
      await s.ensureFresh();
      const r = await s.saveCard(JSON.stringify(o["captured"]), o["saveCvv"], o["vaultId"] === null ? null : id(o["vaultId"]));
      return { item: JSON.parse(r) as unknown, deviceState: bytesToB64(s.deviceState()) };
    },

    updateCard: async (p) => {
      const o = params(p, ["vaultId", "itemId", "captured", "url", "topUrl", "accepted"]);
      if (!isObj(o["captured"]) || !Array.isArray(o["accepted"])) throw new CodeError("bad_request");
      const s = this.need();
      await s.ensureFresh();
      await s.updateCard(id(o["vaultId"]), id(o["itemId"]), JSON.stringify(o["captured"]), JSON.stringify(o["accepted"]));
      return { deviceState: bytesToB64(s.deviceState()) };
    },

    // F2 (form-fill.md §10.5): the core checks every write rule (https, a match, editable, limits).
    addFieldCorrection: async (p) => {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl", "anchor", "kind"]);
      if (!isObj(o["anchor"])) throw new CodeError("bad_request");
      const s = this.need();
      await s.ensureFresh();
      await s.addFieldCorrection(id(o["vaultId"]), id(o["itemId"]), str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192) ?? undefined, JSON.stringify(o["anchor"]), str(o["kind"], 32, 1));
      return { deviceState: bytesToB64(s.deviceState()) };
    },

    removeFieldCorrection: async (p) => {
      const o = params(p, ["vaultId", "itemId", "correctionId"]);
      const s = this.need();
      await s.ensureFresh();
      const removed = await s.removeFieldCorrection(id(o["vaultId"]), id(o["itemId"]), str(o["correctionId"], 32, 1));
      return { removed, deviceState: bytesToB64(s.deviceState()) };
    },

    generatePassword: async (p) => {
      const o = params(p, ["minLength", "maxLength"]);
      const min = o["minLength"];
      const max = o["maxLength"];
      if ((min !== null && !isInt(min, 1, 1024)) || (max !== null && !isInt(max, 1, 1024))) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      const g = wasm.generate_password(undefined, min ?? undefined, max ?? undefined);
      try {
        return { value: g.value(), entropyBits: g.entropyBits };
      } finally {
        g.free();
      }
    },

    generatePassphrase: async (p) => {
      const o = params(p, ["words"]);
      if (!isInt(o["words"], 1, 64)) throw new CodeError("bad_request");
      const wasm = await this.d.wasm();
      const g = wasm.generate_passphrase(o["words"], undefined);
      try {
        return { value: g.value(), entropyBits: g.entropyBits };
      } finally {
        g.free();
      }
    },
  };
}
