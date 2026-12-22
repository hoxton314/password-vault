// Save/update prompt and generator fill, service worker side (BRIEF-P4 save agent; api.md §4.16,
// url-matching.md D7, threat-model TM-R25/TM-R27, DC-7, crypto §11).
//
//   content script ──content.saveCapture──▶ here ──save.capture──▶ offscreen stash (save-stash.ts)
//   top frame on load ──content.savePending──▶ here ──save.peek──▶ stash  → { show }
//   top frame ──content.saveBarOpen──▶ one-time token → save bar iframe (notify.html) ──port──▶ here
//   bar / popup "Save" | "Update" ──▶ here ──save.commit──▶ stash → core saveLogin / updatePassword
//
// The pending login (password included) lives only in the offscreen document; this module keeps no
// secrets, only which document of a tab is its top frame (to address fills and close the bar).
// Every lock wipes the stash and closes the offscreen document. A login submitted while locked is
// dropped (review A C3): no offscreen document is created or kept for it while locked, and the page
// never sees a "locked" bar (P4A-3). Only its site is remembered (form-fill.md §13.1), so the popup can
// say after the unlock that it wasn't saved.
//
// The bar shows only on the same host as the capture (P4A-3): a login submitted on one site doesn't
// announce itself to whatever site the tab goes to next. Elsewhere the pending save is in the popup,
// with a badge on the tab.
//
// Frames: only the top frame and frames same-origin with it are captured. Cross-origin frames
// (embedded sign-in) get no save prompt in v1 (D49 territory; the owner saves from the popup).
//
// Pure apart from the injected dependencies, so the unit tests run it with fakes.

import type { Port, Sender } from "../platform/index.js";
import {
  type GeneratedApply,
  NOTIFY_PATH,
  NOTIFY_PORT,
  type NotifyUpdate,
  type PendingSave,
  type SaveBarClose,
  type SavePing,
  parseNotifyMessage,
  parsePendingSave,
} from "../notify/protocol.js";
import type { ContentRequest, PageRequest, SessionStateName } from "../shared/messages.js";
import type { IdPendingView } from "../offscreen/identity-stash.js";
import { type CardPendingView, parseCardPendingView } from "../shared/card.js";
import { CodeError, errorCode } from "../shared/port-rpc.js";
import { isInt, isObj, isStr } from "../shared/validate.js";
import { type FrameContext, InlineTokens } from "./inline-tokens.js";
import type { Caller, Own } from "./senders.js";

/** Must match offscreen/save-stash.ts STASH_TTL_MS. */
export const SAVE_TTL_MS = 5 * 60_000;
export const SAVE_EXPIRY_ALARM = "pv_save_expiry";
const MAX_TABS = 256;
/** Form-fill.md §13.1: at most this many sites of logins missed while locked, for an hour. */
const MAX_MISSED = 8;
const MISSED_TTL_MS = 60 * 60_000;

/** A login submitted while locked: its site only, never the username or password. */
interface Missed {
  /** The form set a new password: announced also when a login for the site is saved. */
  fresh: boolean;
  at: number;
  /** Checked after the unlock: the popup shows it. */
  notice: boolean;
}

export interface RpcLike {
  call(method: string, params: unknown, timeoutMs?: number): Promise<unknown>;
}

export interface SaveDeps {
  /** Resolves once the worker's state is loaded. */
  readonly ready: () => Promise<void>;
  readonly state: () => SessionStateName;
  /** The offscreen document's RPC, creating the document if needed. */
  readonly offscreen: () => Promise<RpcLike>;
  /** The RPC if a document exists (waits briefly for its port), else null. Never creates one. */
  readonly offscreenIfAlive: () => Promise<RpcLike | null>;
  /** Persists the wrapped device state after a write (the username is the session's). */
  readonly persistDeviceState: (deviceState: unknown) => Promise<void>;
  readonly activeTab: () => Promise<{ tabId: number; url: string | undefined } | undefined>;
  readonly sendToDocument: (tabId: number, documentId: string, message: unknown) => Promise<unknown>;
  readonly sendToFrame: (tabId: number, frameId: number, message: unknown) => Promise<unknown>;
  readonly scheduleExpiryCheck: (ms: number) => void;
  /** Per-tab badge text, null clears (pending save not shown in the page, P4A-3). */
  readonly setTabBadge: (tabId: number, text: string | null) => Promise<void>;
  /** Locks the vault now (`reauth_locked` on the third wrong MP, P4B-6). */
  readonly lockNow: () => Promise<void>;
  /**
   * Item icons (data-model §17): called after a save or update captured in a top frame, with the page
   * it was captured on. Must not throw or wait (icon-capture.ts).
   */
  readonly afterSave?: (vaultId: string, itemId: string, pageUrl: string) => void;
  /** The vault call of the current mode (standalone session or desktop app); throws `locked`. */
  readonly vault: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  /** Keeps the missed sites over a worker restart (storage.session: RAM only); null removes them. */
  readonly storeMissed: (list: unknown[] | null) => Promise<void>;
  /** The number of announced missed logins changed (toolbar badge). */
  readonly missedChanged: () => void;
  readonly random: () => string;
  readonly now: () => number;
}

type ContentCaller = Extract<Caller, { kind: "content" }>;

function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

function originOf(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:" ? u.origin : null;
  } catch {
    return null;
  }
}

/**
 * Whether a frame may raise a save prompt: the top frame, or a frame whose origin equals the top
 * frame's (the browser reports both). Cross-origin frames: no prompt in v1.
 */
export function captureAllowed(c: { frameId: number; url: string; topUrl: string | undefined }): boolean {
  if (c.frameId === 0) return true;
  if (c.topUrl === undefined) return false;
  const a = originOf(c.url);
  return a !== null && a === originOf(c.topUrl);
}

/** The port name and browser-set sender of the save bar iframe: our own notify.html inside a tab. */
export function isNotifyPort(name: string, s: Sender, own: Own): boolean {
  if (name !== NOTIFY_PORT || s.id !== own.id || s.url === undefined) return false;
  let u: URL;
  try {
    u = new URL(s.url);
  } catch {
    return false;
  }
  // use_dynamic_url: the frame's URL carries the dynamic id, so only scheme + path are compared.
  return u.protocol === "chrome-extension:" && u.pathname === `/${NOTIFY_PATH}` && s.tabId !== undefined && s.frameId !== undefined && s.documentId !== undefined;
}

/** `too_many` says something else elsewhere (field corrections). */
function neverError(e: unknown): never {
  throw errorCode(e) === "too_many" ? new CodeError("never_full") : e;
}

interface TopDoc {
  readonly documentId: string;
  readonly url: string;
}

export class SaveFlow {
  private readonly tokens: InlineTokens;
  /** tabId → its top frame's document (browser-set, from the frame's own messages). */
  private readonly topDocs = new Map<number, TopDoc>();
  /** tabId → the document that asked for a save bar. */
  private readonly bars = new Map<number, string>();
  /** tabId → a capture still on its way to the stash. */
  private readonly inflight = new Map<number, Promise<void>>();
  /** Open save bar ports (closed on lock, P4A-7). */
  private readonly ports = new Set<Port>();
  /** Tabs with a "pending save" badge (bar not shown there). */
  private readonly badged = new Set<number>();
  /** origin → a login submitted there while locked (form-fill.md §13.1). */
  private readonly missed = new Map<string, Missed>();
  private resolving: Promise<void> | null = null;

  constructor(private readonly d: SaveDeps) {
    this.tokens = new InlineTokens(d.random, d.now);
  }

  private remember<V>(m: Map<number, V>, k: number, v: V): void {
    m.delete(k);
    m.set(k, v);
    while (m.size > MAX_TABS) {
      const first = m.keys().next();
      if (first.done) break;
      m.delete(first.value);
    }
  }

  // -------------------------------------------------------------------------------------------------
  // Content scripts

  async handleContent(req: Extract<ContentRequest, { type: "content.saveCapture" | "content.savePending" | "content.saveBarOpen" }>, c: ContentCaller): Promise<unknown> {
    switch (req.type) {
      case "content.saveCapture": {
        if (!captureAllowed(c)) return { action: "ignored" };
        // C3: nothing is kept while locked (no offscreen document for it, no "locked" bar).
        if (this.d.state() !== "unlocked") {
          await this.noteMissed(c.url, req.fresh === true);
          return { action: "ignored" };
        }
        const params = { tabId: c.tabId, url: c.url, username: req.username, password: req.password, generated: false, top: c.frameId === 0 };
        const run = async (): Promise<unknown> => {
          try {
            return await (await this.d.offscreen()).call("save.capture", params);
          } catch (e) {
            // A document that was closing (a lock just now) can still hold the port: try a fresh one once.
            if (errorCode(e) !== "disconnected") throw e;
            return (await this.d.offscreen()).call("save.capture", params);
          }
        };
        // The page that follows the submit may ask `content.savePending` before this is stashed
        // (creating the offscreen document while locked takes a moment): it waits for this.
        const p = run();
        const settled = p.then(
          () => undefined,
          () => undefined,
        );
        this.inflight.set(c.tabId, settled);
        void settled.then(() => {
          if (this.inflight.get(c.tabId) === settled) this.inflight.delete(c.tabId);
        });
        const r = await p;
        const action = isObj(r) && isStr(r["action"], 16) ? r["action"] : "ignored";
        // Only the action goes back to the page's process: no titles, no usernames.
        return { action };
      }
      case "content.savePending": {
        if (c.frameId !== 0) return { show: false };
        this.remember(this.topDocs, c.tabId, { documentId: c.documentId, url: c.url });
        if (this.d.state() !== "unlocked") return { show: false };
        await this.inflight.get(c.tabId);
        const p = await this.peek(c.tabId);
        // F3: a pending identity save (captured in any frame of this tab; its host is the top page's).
        const idp = await this.peekIdentity(c.tabId).catch(() => null);
        // F4: a pending card save (top frame or a same-origin frame; its host is the top page's).
        const cdp = await this.peekCard(c.tabId).catch(() => null);
        const here = (p !== null && p.host === hostOf(c.url)) || (idp !== null && idp.host === hostOf(c.url)) || (cdp !== null && cdp.host === hostOf(c.url));
        // Pending but for another site: popup + tab badge only (P4A-3).
        await this.badge(c.tabId, (p !== null || idp !== null || cdp !== null) && !here);
        return { show: here };
      }
      case "content.saveBarOpen": {
        if (c.frameId !== 0) throw new CodeError("not_top_frame");
        if (this.d.state() !== "unlocked") throw new CodeError("locked");
        this.remember(this.bars, c.tabId, c.documentId);
        const ctx: FrameContext = { tabId: c.tabId, frameId: c.frameId, documentId: c.documentId, url: c.url, topUrl: c.topUrl };
        return { token: this.tokens.issue(ctx) };
      }
    }
  }

  // -------------------------------------------------------------------------------------------------
  // Logins submitted while locked (form-fill.md §13.1): only their site is kept, in RAM.

  /** How many the popup has to announce (the toolbar badge). */
  get missedCount(): number {
    this.sweepMissed();
    return [...this.missed.values()].filter((m) => m.notice).length;
  }

  private sweepMissed(): void {
    const t = this.d.now();
    for (const [k, m] of this.missed) if (m.at + MISSED_TTL_MS <= t || m.at > t) this.missed.delete(k);
    while (this.missed.size > MAX_MISSED) {
      const first = this.missed.keys().next();
      if (first.done) break;
      this.missed.delete(first.value);
    }
  }

  private async saveMissed(): Promise<void> {
    this.sweepMissed();
    const list = [...this.missed].map(([origin, m]) => ({ origin, fresh: m.fresh, at: m.at, notice: m.notice }));
    await this.d.storeMissed(list.length > 0 ? list : null).catch(() => undefined);
    this.d.missedChanged();
  }

  private async noteMissed(url: string, fresh: boolean): Promise<void> {
    const origin = originOf(url);
    // No vault on this browser yet: nothing could have been saved.
    if (origin === null || this.d.state() === "no_device") return;
    const before = this.missed.get(origin);
    this.missed.delete(origin);
    this.missed.set(origin, { fresh: fresh || before?.fresh === true, at: this.d.now(), notice: false });
    await this.saveMissed();
  }

  /** After a lock cleared storage.session: the sites not announced yet stay (`gone`: no device, none do). */
  async keepMissed(gone: boolean): Promise<void> {
    if (gone) this.missed.clear();
    await this.saveMissed();
  }

  /** A restarted worker. Every value is checked again. */
  async restoreMissed(raw: unknown): Promise<void> {
    if (!Array.isArray(raw)) return;
    for (const v of raw.slice(0, MAX_MISSED)) {
      if (!isObj(v) || !isStr(v["origin"], 2048, 1) || originOf(v["origin"]) !== v["origin"] || typeof v["at"] !== "number") continue;
      this.missed.set(v["origin"], { fresh: v["fresh"] === true, at: v["at"], notice: v["notice"] === true && this.d.state() === "unlocked" });
    }
    await this.saveMissed();
  }

  /**
   * After an unlock: which of them to announce. Not one on the "Never here" list; a plain sign-in only
   * when no saved login matches the site (else it was almost always that login).
   */
  resolveMissed(): Promise<void> {
    this.resolving ??= this.resolveNow().finally(() => {
      this.resolving = null;
    });
    return this.resolving;
  }

  private async resolveNow(): Promise<void> {
    this.sweepMissed();
    for (const [origin, m] of [...this.missed]) {
      if (m.notice) continue;
      const url = `${origin}/`;
      try {
        const never = await this.neverSave(url);
        const r = never || m.fresh ? null : await this.d.vault("match", { url, topUrl: null }, 15_000);
        const known = isObj(r) && Array.isArray(r["matches"]) && r["matches"].length > 0;
        if (this.d.state() !== "unlocked") return;
        if (this.missed.get(origin) !== m) continue;
        if (never || known) this.missed.delete(origin);
        else m.notice = true;
      } catch {
        // Locked again or the vault isn't answering: checked at the popup's next question.
        continue;
      }
    }
    await this.saveMissed();
  }

  private async forgetMissed(host: string): Promise<void> {
    let changed = false;
    for (const origin of [...this.missed.keys()]) if (hostOf(origin) === host) changed = this.missed.delete(origin) || changed;
    if (changed) await this.saveMissed();
  }

  // -------------------------------------------------------------------------------------------------
  // "Never here" (D115, form-fill.md §13.2): the core applies the account's list in `findForSave`

  /** Whether the page's host is on the list. A desktop app from before it has none. */
  private async neverSave(url: string): Promise<boolean> {
    try {
      const r = await this.d.vault("neverSave", { url }, 10_000);
      return isObj(r) && r["never"] === true;
    } catch (e) {
      if (errorCode(e) === "unsupported") return false;
      throw e;
    }
  }

  private async never(tabId: number): Promise<void> {
    if (this.d.state() !== "unlocked") throw new CodeError("locked");
    const r = await (await this.d.offscreen()).call("save.never", { tabId }, 60_000).catch(neverError);
    const ds = isObj(r) ? r["deviceState"] : null;
    if (ds !== null && ds !== undefined) await this.d.persistDeviceState(ds);
  }

  private async peek(tabId: number): Promise<PendingSave | null> {
    const rpc = await this.d.offscreenIfAlive();
    if (!rpc) return null;
    const r = await rpc.call("save.peek", { tabId }, 10_000);
    return r === null ? null : parsePendingSave(r);
  }

  // -------------------------------------------------------------------------------------------------
  // F3 identity saves (form-fill.md §11.7): captured in any frame of an https page; the pending offer
  // lives in the offscreen stash (identity-stash.ts); the bar (top frame) and the popup answer it.

  /** `content.identityCapture`. */
  async identityCapture(req: Extract<ContentRequest, { type: "content.identityCapture" }>, c: ContentCaller): Promise<unknown> {
    // Nothing is kept while locked (C3); https pages only (as D39), the top page too.
    if (this.d.state() !== "unlocked") return { action: "ignored" };
    // §11.7: like a login capture, only the top frame or a frame of the top page's origin.
    if (!captureAllowed(c)) return { action: "ignored" };
    if (!c.url.startsWith("https:") || (c.topUrl !== undefined && !c.topUrl.startsWith("https:"))) return { action: "ignored" };
    const rpc = await this.d.offscreen();
    const r = await rpc.call("idsave.capture", { tabId: c.tabId, url: c.url, topUrl: c.frameId === 0 ? null : (c.topUrl ?? null), record: req.record, group: req.group, typed: req.typed }, 60_000);
    const kind = isObj(r) && isStr(r["kind"], 16) ? r["kind"] : "none";
    if (kind === "new" || kind === "update") {
      // Show the bar in the top frame now if it is still this page (an SPA); a navigation shows it on load.
      await this.d.sendToFrame(c.tabId, 0, { type: "save.ping" }).catch(() => undefined);
    }
    // Only whether something is pending goes back to the page's process.
    return { action: kind === "none" ? "none" : "pending" };
  }

  // -------------------------------------------------------------------------------------------------
  // F4 card saves (form-fill.md §12.7): captured in the top frame or a frame of the top page's origin
  // (never inside a cross-origin processor frame); the pending offer lives in the offscreen stash
  // (card-stash.ts, the number stays there); the bar (top frame) and the popup answer it.

  /** `content.cardCapture`. */
  async cardCapture(req: Extract<ContentRequest, { type: "content.cardCapture" }>, c: ContentCaller): Promise<unknown> {
    if (this.d.state() !== "unlocked") return { action: "ignored" };
    if (!captureAllowed(c)) return { action: "ignored" };
    if (!c.url.startsWith("https:") || (c.topUrl !== undefined && !c.topUrl.startsWith("https:"))) return { action: "ignored" };
    const rpc = await this.d.offscreen();
    const r = await rpc.call("cardsave.capture", { tabId: c.tabId, url: c.url, topUrl: c.frameId === 0 ? null : (c.topUrl ?? null), record: req.record, group: req.group, typed: req.typed }, 60_000);
    const kind = isObj(r) && isStr(r["kind"], 16) ? r["kind"] : "none";
    if (kind === "new" || kind === "update") await this.d.sendToFrame(c.tabId, 0, { type: "save.ping" }).catch(() => undefined);
    return { action: kind === "none" ? "none" : "pending" };
  }

  private async peekCard(tabId: number): Promise<CardPendingView | null> {
    const rpc = await this.d.offscreenIfAlive();
    if (!rpc) return null;
    return parseCardPendingView(await rpc.call("cardsave.peek", { tabId }, 10_000));
  }

  private async commitCard(tabId: number, action: "new" | "update", accepted: readonly string[], saveCvv: boolean, mp: number[] | null, vaultId: string | null): Promise<"saved" | "updated"> {
    if (this.d.state() !== "unlocked") throw new CodeError("locked");
    const rpc = await this.d.offscreen();
    const sent = rpc.call("cardsave.commit", { tabId, action, accepted: [...accepted], saveCvv, mp, vaultId }, 60_000);
    mp?.fill(0);
    let r: unknown;
    try {
      r = await sent;
    } catch (e) {
      if (errorCode(e) === "reauth_locked") await this.d.lockNow();
      throw e;
    }
    if (!isObj(r) || (r["done"] !== "saved" && r["done"] !== "updated")) throw new CodeError("bad_wasm_output");
    await this.d.persistDeviceState(r["deviceState"]);
    return r["done"];
  }

  /** The popup's `cardsave.*`. */
  async handleCardPage(req: Extract<PageRequest, { type: "cardsave.pending" | "cardsave.commit" | "cardsave.dismiss" }>): Promise<unknown> {
    const { tabId } = await this.tab();
    switch (req.type) {
      case "cardsave.pending":
        if (this.d.state() !== "unlocked") return null;
        return this.peekCard(tabId);
      case "cardsave.commit": {
        const done = await this.commitCard(tabId, req.action, req.accepted, req.saveCvv, req.mp, req.vaultId);
        this.closeBar(tabId);
        return { done };
      }
      case "cardsave.dismiss": {
        const rpc = await this.d.offscreenIfAlive();
        if (rpc) await rpc.call("cardsave.dismiss", { tabId }, 5_000);
        this.closeBar(tabId);
        return null;
      }
    }
  }

  private async peekIdentity(tabId: number): Promise<IdPendingView | null> {
    const rpc = await this.d.offscreenIfAlive();
    if (!rpc) return null;
    const r = await rpc.call("idsave.peek", { tabId }, 10_000);
    return isObj(r) ? (r as unknown as IdPendingView) : null;
  }

  private async commitIdentity(tabId: number, action: "new" | "update", accepted: readonly string[], country: string | null, mp: number[] | null, vaultId: string | null): Promise<"saved" | "updated"> {
    if (this.d.state() !== "unlocked") throw new CodeError("locked");
    const rpc = await this.d.offscreen();
    const sent = rpc.call("idsave.commit", { tabId, action, accepted: [...accepted], country, mp, vaultId }, 60_000);
    mp?.fill(0);
    let r: unknown;
    try {
      r = await sent;
    } catch (e) {
      if (errorCode(e) === "reauth_locked") await this.d.lockNow();
      throw e;
    }
    if (!isObj(r) || (r["done"] !== "saved" && r["done"] !== "updated")) throw new CodeError("bad_wasm_output");
    await this.d.persistDeviceState(r["deviceState"]);
    return r["done"];
  }

  /** The popup's `idsave.*`. */
  async handleIdentityPage(req: Extract<PageRequest, { type: "idsave.pending" | "idsave.commit" | "idsave.dismiss" }>): Promise<unknown> {
    const { tabId } = await this.tab();
    switch (req.type) {
      case "idsave.pending":
        if (this.d.state() !== "unlocked") return null;
        return this.peekIdentity(tabId);
      case "idsave.commit": {
        const done = await this.commitIdentity(tabId, req.action, req.accepted, req.country, req.mp, req.vaultId);
        this.closeBar(tabId);
        return { done };
      }
      case "idsave.dismiss": {
        const rpc = await this.d.offscreenIfAlive();
        if (rpc) await rpc.call("idsave.dismiss", { tabId }, 5_000);
        this.closeBar(tabId);
        return null;
      }
    }
  }

  private async badge(tabId: number, on: boolean): Promise<void> {
    if (on === this.badged.has(tabId)) return;
    if (on) {
      this.badged.add(tabId);
      this.d.scheduleExpiryCheck(SAVE_TTL_MS + 5_000);
    } else this.badged.delete(tabId);
    await this.d.setTabBadge(tabId, on ? "save" : null).catch(() => undefined);
  }

  private async commit(tabId: number, expect: "new" | "update" | "as_new", mp: number[] | null = null, vaultId: string | null = null): Promise<"saved" | "updated" | "same"> {
    if (this.d.state() !== "unlocked") throw new CodeError("locked");
    const rpc = await this.d.offscreen();
    const sent = rpc.call("save.commit", { tabId, expect, mp, vaultId }, 60_000);
    mp?.fill(0); // serialised by call() (P4A-6)
    let r: unknown;
    try {
      r = await sent;
    } catch (e) {
      if (errorCode(e) === "reauth_locked") await this.d.lockNow();
      throw e;
    }
    if (!isObj(r) || (r["done"] !== "saved" && r["done"] !== "updated" && r["done"] !== "same")) throw new CodeError("bad_wasm_output");
    if (r["done"] !== "same") {
      await this.d.persistDeviceState(r["deviceState"]);
      this.iconAfter(r["icon"]);
      if (isStr(r["host"], 300, 1)) await this.forgetMissed(r["host"]);
    }
    return r["done"];
  }

  /** Offers the page's favicon as the saved login's icon (fire-and-forget; never affects the save). */
  private iconAfter(t: unknown): void {
    if (!isObj(t) || !isStr(t["vaultId"], 64, 1) || !isStr(t["itemId"], 64, 1) || !isStr(t["pageUrl"], 8192, 1)) return;
    try {
      this.d.afterSave?.(t["vaultId"], t["itemId"], t["pageUrl"]);
    } catch {
      // Icons never touch the save.
    }
  }

  private async dismiss(tabId: number): Promise<void> {
    const rpc = await this.d.offscreenIfAlive();
    if (rpc) await rpc.call("save.dismiss", { tabId }, 5_000);
  }

  private closeBar(tabId: number): void {
    void this.badge(tabId, false);
    const doc = this.bars.get(tabId);
    if (doc === undefined) return;
    this.bars.delete(tabId);
    const m: SaveBarClose = { type: "save.barClose" };
    void this.d.sendToDocument(tabId, doc, m).catch(() => undefined);
  }

  // -------------------------------------------------------------------------------------------------
  // The save bar iframe (DC-7: context only over the port, after redeeming the one-time token)

  onNotifyPort(port: Port): void {
    let ctx: FrameContext | null = null;
    const post = (m: NotifyUpdate): void => port.post(m);
    const context = async (): Promise<void> => {
      if (!ctx) return;
      const pending = await this.peek(ctx.tabId);
      // F3: an identity offer is shown when no login save is pending in this tab.
      const identity = pending === null ? await this.peekIdentity(ctx.tabId).catch(() => null) : null;
      // F4: a card offer when neither a login nor an identity save is pending.
      const card = pending === null && identity === null ? await this.peekCard(ctx.tabId).catch(() => null) : null;
      post(identity ? { type: "notify.context", pending, identity } : card ? { type: "notify.context", pending, card } : { type: "notify.context", pending });
      if (pending === null && identity === null && card === null) this.closeBar(ctx.tabId);
    };
    this.ports.add(port);
    port.onDisconnect(() => this.ports.delete(port));
    port.onMessage((m) => {
      void (async () => {
        await this.d.ready();
        const msg = parseNotifyMessage(m);
        if (!msg) return port.disconnect();
        if (msg.type === "notify.hello") {
          if (ctx !== null || port.sender.tabId === undefined) return port.disconnect();
          ctx = this.tokens.redeem(msg.token, port.sender.tabId);
          // P4A-9: the token must have been posted in by the frame it was issued to.
          if (!ctx || originOf(ctx.url) !== msg.origin) {
            ctx = null;
            return port.disconnect();
          }
          try {
            await context();
          } catch (e) {
            post({ type: "notify.error", error: errorCode(e) });
          }
          return;
        }
        if (ctx === null) return port.disconnect();
        const tabId = ctx.tabId;
        try {
          switch (msg.type) {
            case "notify.refresh":
              await context();
              return;
            case "notify.never": {
              if (this.d.state() !== "unlocked") {
                await context();
                return;
              }
              await this.never(tabId);
              post({ type: "notify.result", done: "never" });
              this.closeBar(tabId);
              return;
            }
            case "notify.save":
            case "notify.saveNew":
            case "notify.update": {
              if (this.d.state() !== "unlocked") {
                await context();
                return;
              }
              const done = await this.commit(tabId, msg.type === "notify.save" ? "new" : msg.type === "notify.saveNew" ? "as_new" : "update");
              post({ type: "notify.result", done });
              this.closeBar(tabId);
              return;
            }
            case "notify.idSave":
            case "notify.idUpdate": {
              if (this.d.state() !== "unlocked") {
                await context();
                return;
              }
              const done = await this.commitIdentity(tabId, msg.type === "notify.idSave" ? "new" : "update", msg.accepted, msg.country, null, null);
              post({ type: "notify.result", done });
              this.closeBar(tabId);
              return;
            }
            case "notify.cardSave":
            case "notify.cardUpdate": {
              if (this.d.state() !== "unlocked") {
                await context();
                return;
              }
              const done = await this.commitCard(tabId, msg.type === "notify.cardSave" ? "new" : "update", msg.accepted, msg.saveCvv, null, null);
              post({ type: "notify.result", done });
              this.closeBar(tabId);
              return;
            }
            case "notify.dismiss":
              await this.dismiss(tabId);
              {
                const rpc = await this.d.offscreenIfAlive();
                if (rpc) await rpc.call("idsave.dismiss", { tabId }, 5_000).catch(() => undefined);
                if (rpc) await rpc.call("cardsave.dismiss", { tabId }, 5_000).catch(() => undefined);
              }
              post({ type: "notify.result", done: "dismissed" });
              this.closeBar(tabId);
              return;
          }
        } catch (e) {
          const code = errorCode(e);
          if (code === "save_changed" || code === "no_pending_save" || code === "locked" || code === "vault_choice_required" || code === "reauth_required") {
            if (code === "vault_choice_required" || code === "reauth_required") post({ type: "notify.error", error: code });
            else await context().catch(() => undefined);
          }
          else post({ type: "notify.error", error: code });
        }
      })();
    });
  }

  // -------------------------------------------------------------------------------------------------
  // Popup

  private async tab(): Promise<{ tabId: number; url: string | undefined }> {
    const t = await this.d.activeTab();
    if (!t) throw new CodeError("no_tab");
    return t;
  }

  /** The active tab's page origin as a URL, or null for anything but a web page. */
  private async pageUrl(): Promise<string | null> {
    const t = await this.d.activeTab();
    const origin = t?.url === undefined ? null : originOf(t.url);
    return origin === null ? null : `${origin}/`;
  }

  /** The tab's top document; asks the top frame to introduce itself if we don't know it yet. */
  private async topDoc(tabId: number, fresh = false): Promise<TopDoc> {
    if (fresh) this.topDocs.delete(tabId);
    let doc = this.topDocs.get(tabId);
    if (!doc) {
      const ping: SavePing = { type: "save.ping" };
      await this.d.sendToFrame(tabId, 0, ping).catch(() => undefined);
      doc = this.topDocs.get(tabId);
    }
    if (!doc) throw new CodeError("no_page");
    return doc;
  }

  async handlePage(req: Extract<PageRequest, { type: "save.pending" | "save.commit" | "save.dismiss" | "save.vaults" | "save.never" | "save.missed" | "save.missedDismiss" | "never.get" | "never.set" | "generated.copy" | "generated.fill" }>): Promise<unknown> {
    switch (req.type) {
      case "save.pending": {
        if (this.d.state() === "no_device") return null;
        return this.peek((await this.tab()).tabId);
      }
      case "save.commit": {
        const { tabId } = await this.tab();
        const done = await this.commit(tabId, req.action, req.mp, req.vaultId);
        this.closeBar(tabId);
        return { done };
      }
      case "save.vaults": {
        if (this.d.state() !== "unlocked") throw new CodeError("locked");
        // The current mode's vault: paired, the daemon knows them (the offscreen document has no session).
        return this.d.vault("writableVaults", {}, 10_000);
      }
      case "save.dismiss": {
        const { tabId } = await this.tab();
        await this.dismiss(tabId);
        this.closeBar(tabId);
        return null;
      }
      case "save.never": {
        const { tabId } = await this.tab();
        await this.never(tabId);
        this.closeBar(tabId);
        return null;
      }
      case "save.missed": {
        if (this.d.state() !== "unlocked") return { hosts: [] };
        await this.resolveMissed();
        return { hosts: [...new Set([...this.missed].filter(([, m]) => m.notice).map(([o]) => hostOf(o)))].reverse() };
      }
      case "save.missedDismiss":
        await this.forgetMissed(req.host);
        return null;
      case "never.get": {
        const url = await this.pageUrl();
        return url === null || this.d.state() !== "unlocked" ? { host: null, never: false } : { host: hostOf(url), never: await this.neverSave(url) };
      }
      case "never.set": {
        const url = await this.pageUrl();
        if (url === null) throw new CodeError("no_page");
        const r = await this.d.vault("setNeverSave", { url, on: req.on }, 60_000).catch(neverError);
        const ds = isObj(r) && r["changed"] === true ? r["deviceState"] : null;
        if (ds !== null && ds !== undefined) await this.d.persistDeviceState(ds);
        return null;
      }
      case "generated.copy": {
        if (this.d.state() !== "unlocked") throw new CodeError("locked");
        return (await this.d.offscreen()).call("copyText", { text: req.value });
      }
      case "generated.fill":
        return this.fillGenerated(req.value);
    }
  }

  private async fillGenerated(value: string): Promise<{ filled: number }> {
    if (this.d.state() !== "unlocked") throw new CodeError("locked");
    const tab = await this.tab();
    const send = async (doc: TopDoc): Promise<unknown> => {
      const origin = originOf(doc.url);
      if (origin === null) throw new CodeError("no_page");
      // The popup's activeTab URL, when the browser gives it, must agree with the frame's own URL.
      if (tab.url !== undefined && originOf(tab.url) !== origin) throw new CodeError("page_changed");
      const m: GeneratedApply = { type: "generated.apply", origin, password: value };
      return this.d.sendToDocument(tab.tabId, doc.documentId, m);
    };
    let doc = await this.topDoc(tab.tabId);
    let reply: unknown;
    try {
      reply = await send(doc);
    } catch (e) {
      if (e instanceof CodeError) throw e;
      // The document we knew is gone (navigation): ask the new one.
      doc = await this.topDoc(tab.tabId, true);
      reply = await send(doc);
    }
    if (!isObj(reply)) throw new CodeError("fill_failed");
    if (reply["ok"] !== true) throw new CodeError(isStr(reply["error"], 64) && /^[a-z_]+$/.test(reply["error"]) ? reply["error"] : "fill_failed");
    const filled = isInt(reply["filled"], 0, 100) ? reply["filled"] : 0;
    if (filled > 0) {
      // Stash it so the popup can still save it if the form's submit is never seen; a submit
      // replaces it with the real username.
      const rpc = await this.d.offscreen();
      await rpc.call("save.capture", { tabId: tab.tabId, url: doc.url, username: "", password: value, generated: true, top: true });
    }
    return { filled };
  }

  // -------------------------------------------------------------------------------------------------
  // Lock

  /**
   * On lock (P4A-7, C3): every save bar goes (its port and its element), and the tab badges with it.
   * The stash itself is wiped in the offscreen document by the worker's lock.
   */
  onLock(): void {
    for (const p of [...this.ports]) p.disconnect();
    this.ports.clear();
    for (const tabId of [...this.bars.keys()]) this.closeBar(tabId);
    for (const tabId of [...this.badged]) void this.badge(tabId, false);
    this.inflight.clear();
    // Form-fill.md §13.1: an announcement ends with the lock; what wasn't announced yet stays.
    for (const [k, m] of [...this.missed]) if (m.notice) this.missed.delete(k);
  }

  /** The expiry alarm: clear the badge of tabs whose pending save has run out. */
  async onExpiryAlarm(): Promise<void> {
    const rpc = this.d.state() === "unlocked" ? await this.d.offscreenIfAlive() : null;
    for (const tabId of [...this.badged]) {
      const p = rpc ? await rpc.call("save.peek", { tabId }, 5_000).catch(() => null) : null;
      if (p === null) await this.badge(tabId, false);
    }
    if (this.badged.size > 0) this.d.scheduleExpiryCheck(SAVE_TTL_MS + 5_000);
  }
}
