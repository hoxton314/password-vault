// The service worker's fill feature (url-matching §7.1, §8; TM-R25, TM-R27; DC-7, DC-8; D24, D49):
//
// - a registry of the frames whose content script reported login/OTP fields, keyed by the browser-set
//   tabId/frameId/documentId/url (never by anything a page or message says);
// - the inline iframe's port: context (plain matches only), fill and TOTP-fill requests;
// - the popup's per-frame matches, fills (plain, sibling "Fill once", TM-R25 manual), the D49 allow
//   sheet and the D24 re-prompt;
// - every fill: values from the offscreen session for the frame URL the browser reported, sent with
//   `fill.apply` to that one `documentId` with the origin the match was for; the content script refuses
//   on another origin; the fill counts only when an ack with the same `sender.documentId` arrives.
//
// Wired into index.ts with a few calls; the policy bits are in fill-policy.ts.

import type { Port } from "../platform/index.js";
import type { CorrectionKind, FillMode } from "../shared/messages.js";
import { CodeError, errorCode } from "../shared/port-rpc.js";
import type { FillWhich } from "../shared/rotation-autofill.js";
import { isObj, isStr } from "../shared/validate.js";
import { type FillValues, type MatchResult, parseFieldAnchor } from "../shared/vault-types.js";
import {
  AckWaiter,
  type FrameEntry,
  FrameRegistry,
  OTP_OFFER_MS,
  type PendingOtp,
  displayHost,
  findEligible,
  frameUrls,
  inlineRows,
  isInlineEligible,
  manualFillAllowed,
  originOf,
  otpOffer,
  whichOffered,
} from "./fill-policy.js";
import type { FrameContext } from "./inline-tokens.js";
import { ringState } from "../shared/totp-ring.js";
import type { PlanChoice } from "../shared/identity.js";

export interface FillDeps {
  /** Offscreen RPC; throws CodeError("locked") when not unlocked. */
  readonly vault: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  readonly sessionState: () => string;
  /** Locks the vault now (`reauth_locked`, P4B-6). */
  readonly lockNow: () => Promise<void>;
  readonly sendToDocument: (tabId: number, documentId: string, message: unknown) => Promise<unknown>;
  readonly sendToTab: (tabId: number, message: unknown) => Promise<void>;
  readonly activeTab: () => Promise<{ tabId: number; url: string | undefined } | undefined>;
  readonly redeem: (token: string, tabId: number) => FrameContext | null;
  readonly persistDeviceState: (deviceState: unknown) => Promise<void>;
  readonly randomId: () => string;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
  /**
   * Item icons (data-model §17): called after a delivered login fill with the filled document's URL
   * (browser-set) and whether it is the top frame. Must not throw or wait (icon-capture.ts).
   */
  readonly afterFill?: (vaultId: string, itemId: string, pageUrl: string, top: boolean) => void;
  /**
   * F2: the offscreen document's pure methods (`classify`, `fieldAnchor`): no session or keys, any
   * mode and lock state (form-fill.md §2).
   */
  readonly pure: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  /** F2: every tab (`fill.reclassify` after a correction changes, unlock and lock). */
  readonly allTabIds: () => Promise<number[]>;
  /**
   * D115 (form-fill.md §13.4): the locked menu's Unlock: the desktop app's prompt (paired) or the toolbar
   * popup; "none" where neither could be opened.
   */
  readonly requestUnlock?: () => Promise<"desktop" | "popup" | "none">;
  /** F3: identity fill (identity.ts); the inline iframe's `inline.identity*` messages go there. */
  readonly identity?: InlineIdentity;
  /** F4: card fill (card.ts); the inline iframe's `inline.card*` messages go there. */
  readonly card?: InlineCard;
}

/** The part of card.ts the inline port uses. */
export interface InlineCard {
  context(port: Port, ctx: FrameContext): Promise<Record<string, unknown> | null>;
  preview(port: Port, vaultId: string, itemId: string): Promise<unknown>;
  fill(port: Port, vaultId: string, itemId: string, fields: readonly number[]): Promise<unknown>;
}

/** The part of identity.ts the inline port uses. */
export interface InlineIdentity {
  context(port: Port, ctx: FrameContext): Promise<Record<string, unknown> | null>;
  plan(port: Port, vaultId: string, itemId: string, choice: PlanChoice): Promise<unknown>;
  fill(port: Port, vaultId: string, itemId: string, choice: PlanChoice): Promise<{ skipped: number }>;
  idFill(port: Port, vaultId: string, itemId: string): Promise<unknown>;
}

/** How long "Fix fields on this page" waits for the pick (form-fill.md §10.5). */
export const PICK_MS = 60_000;

/** The content caller as index.ts classifies it. */
export interface ContentFrame {
  readonly tabId: number;
  readonly frameId: number;
  readonly documentId: string;
  readonly url: string;
  readonly topUrl: string | undefined;
}

const ACK_TIMEOUT_MS = 5_000;
const ANNOUNCE_WAIT_MS = 300;

/**
 * `fillValues` parameters. `which` goes along only for the candidate, so an ordinary fill sends
 * exactly what it did before Phase 6.
 */
function fillParams(vaultId: string, itemId: string, u: { url: string; topUrl: string | null }, allowSibling: boolean, which: FillWhich, usernameOnly = false): Record<string, unknown> {
  const p: Record<string, unknown> = { vaultId, itemId, url: u.url, topUrl: u.topUrl, allowSibling };
  if (which === "candidate") p["which"] = which;
  // F1 identifier-only step: the answer carries no password (form-fill.md §7.1; the offscreen
  // document drops it, paired mode drops it in the worker as the daemon has no such mode).
  if (usernameOnly) p["usernameOnly"] = true;
  return p;
}

export class FillService {
  private readonly frames = new FrameRegistry();
  private readonly acks: AckWaiter;
  private readonly pendingOtp = new Map<number, PendingOtp>();
  /**
   * The one-time-code ring (lead-approved, board 14 E-InPage): per item, the period and when the current
   * period ends, from TOTP results this worker already got (a code filled here, the popup's quick view).
   * Numbers only; no code is ever fetched just to draw the ring, so without one the row has no ring.
   * Cleared on lock with the offers.
   */
  private readonly totpPeriods = new Map<string, { period: number; endsAt: number }>();
  /** Open inline iframe ports and the document each one is in (closed on lock, P4A-7). */
  private readonly inlinePorts = new Map<Port, { tabId: number; documentId: string } | null>();
  /** Bumped by every lock: a fill whose values were read before a lock is never delivered (P4A-7). */
  private epoch = 0;
  /**
   * F2: the item of each fill in flight, by `fillId`, so the content script's re-scan (`content.classify`
   * with that `fillId`, from that document only) gets that item's corrections (form-fill.md §10.4).
   */
  private readonly fillItems = new Map<string, { documentId: string; vaultId: string; itemId: string }>();
  /** F2: the popup's pending "Fix fields on this page" (one at a time). */
  private pendingPick: { tabId: number; vaultId: string; itemId: string; until: number } | null = null;

  constructor(private readonly d: FillDeps) {
    this.acks = new AckWaiter(d.setTimer, d.clearTimer);
  }

  /**
   * On lock (P4A-7): forget the TOTP offers (they name items), drop fills in flight (epoch), and close
   * every inline iframe we know of (its port, and the iframe element in its document).
   */
  onLock(): void {
    this.epoch++;
    this.pendingOtp.clear();
    this.fillItems.clear();
    this.pendingPick = null;
    this.totpPeriods.clear();
    for (const [port, doc] of [...this.inlinePorts]) {
      if (doc) void this.d.sendToDocument(doc.tabId, doc.documentId, { type: "fill.closeInline" }).catch(() => undefined);
      port.disconnect();
    }
    this.inlinePorts.clear();
  }

  private async match(url: string, frameId: number, topUrl: string | undefined): Promise<MatchResult> {
    const u = frameUrls(frameId, url, topUrl);
    if (!u) throw new CodeError("no_top_url");
    return (await this.d.vault("match", u)) as MatchResult;
  }

  // -------------------------------------------------------------------------------------------------
  // Content scripts

  /** `content.fillState`: register the frame, answer what to offer inline. */
  async frameState(c: ContentFrame, login: boolean, otp: boolean, usernameOnly = false, identity = false, card: readonly string[] = []): Promise<{ state: string; inline: number; otp: boolean }> {
    this.frames.put({ ...c, login, otp, usernameOnly: login && usernameOnly, identity, card: [...card], seen: this.d.now() });
    const state = this.d.sessionState();
    if (state !== "unlocked" || (!login && !otp)) return { state, inline: 0, otp: false };
    const r = await this.match(c.url, c.frameId, c.topUrl).catch(() => null);
    if (!r) return { state, inline: 0, otp: false };
    return {
      state,
      inline: login ? inlineRows(r).length : 0,
      otp: otpOffer(this.pendingOtp.get(c.tabId), otp, r, this.d.now()) !== null,
    };
  }

  /** F3: the frames of a tab that reported an identity group (browser-set data only). */
  identityFrames(tabId: number): FrameEntry[] {
    const all = this.frames.frames(tabId);
    const top = all.find((f) => f.frameId === 0);
    // Subframes only while their top page is still the tab's page.
    return all.filter((e) => e.identity === true && (e.frameId === 0 || top === undefined || e.topUrl === top.url));
  }

  /** F4: the frames of a tab that reported a card group, with their card types (browser-set data only). */
  cardFrames(tabId: number): Array<FrameEntry & { readonly card: readonly string[] }> {
    const all = this.frames.frames(tabId);
    const top = all.find((f) => f.frameId === 0);
    return all.filter((e): e is FrameEntry & { readonly card: readonly string[] } => (e.card?.length ?? 0) > 0 && (e.frameId === 0 || top === undefined || e.topUrl === top.url));
  }

  /** F3: an identity fill's ack wait (the same DC-8 rule as logins). */
  expectAck(fillId: string, documentId: string, ms: number): Promise<string> {
    return this.acks.expect(fillId, documentId, ms);
  }

  cancelAck(fillId: string, result: string): void {
    this.acks.cancel(fillId, result);
  }

  /** `content.fillAck`: accepted only from the document the fill was addressed to (DC-8). */
  onAck(c: ContentFrame, fillId: string, result: string): boolean {
    return this.acks.ack(fillId, c.documentId, result);
  }

  // -------------------------------------------------------------------------------------------------
  // Delivery

  /**
   * Sends values to one document and waits for its ack. Resolves "filled" or throws the reason.
   * `epoch`: the lock epoch when the fill started; values read before a lock are dropped (P4A-7).
   */
  private async deliver(
    target: { tabId: number; documentId: string; url: string },
    v: FillValues & { totp: string | null },
    epoch: number,
    item?: { vaultId: string; itemId: string },
  ): Promise<void> {
    const origin = originOf(target.url);
    if (origin === null) throw new CodeError("no_match");
    if (epoch !== this.epoch || this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const fillId = this.d.randomId();
    if (item) this.fillItems.set(fillId, { documentId: target.documentId, ...item });
    const acked = this.acks.expect(fillId, target.documentId, ACK_TIMEOUT_MS);
    try {
      await this.send(target, fillId, origin, v, acked);
    } finally {
      this.fillItems.delete(fillId);
    }
  }

  private async send(target: { tabId: number; documentId: string }, fillId: string, origin: string, v: FillValues & { totp: string | null }, acked: Promise<string>): Promise<void> {
    try {
      await this.d.sendToDocument(target.tabId, target.documentId, {
        type: "fill.apply",
        fillId,
        origin,
        username: v.username,
        password: v.password,
        totp: v.totp,
      });
    } catch {
      // The document is gone (navigated, closed): the fill is dropped (url-matching §7.1).
      this.acks.cancel(fillId, "frame_gone");
    }
    const result = await acked;
    if (result !== "filled") throw new CodeError(result);
  }

  /** Offers the page's favicon as the item's icon (fire-and-forget; never affects the fill). */
  private iconAfter(vaultId: string, itemId: string, pageUrl: string, frameId: number): void {
    try {
      this.d.afterFill?.(vaultId, itemId, pageUrl, frameId === 0);
    } catch {
      // Icons never touch the fill.
    }
  }

  private noteLoginFill(tabId: number, r: MatchResult | null, vaultId: string, itemId: string): void {
    const m = r?.matches.find((x) => x.vault_id === vaultId && x.item_id === itemId);
    if (m && m.has_totp && isInlineEligible(m)) {
      this.pendingOtp.set(tabId, { vaultId, itemId, title: m.title, until: this.d.now() + OTP_OFFER_MS });
    }
  }

  /**
   * Notes the period of a TOTP result for the ring (`r` = `{code, period, remaining_s}`; only the two
   * numbers are kept). Called for every TOTP result the worker relays (index.ts `vault.totp`, and the
   * inline code fill below).
   */
  noteTotp(vaultId: string, itemId: string, r: unknown): void {
    if (!isObj(r) || ringState(r["period"] as number, r["remaining_s"] as number, 0) === null) return;
    this.totpPeriods.set(`${vaultId}/${itemId}`, { period: r["period"] as number, endsAt: this.d.now() + (r["remaining_s"] as number) * 1000 });
  }

  /** `{period, remaining_s}` for the ring now, or nothing when no TOTP result for the item was seen. */
  private ringOf(vaultId: string, itemId: string): { period: number; remaining_s: number } | Record<string, never> {
    const t = this.totpPeriods.get(`${vaultId}/${itemId}`);
    if (!t) return {};
    const s = ringState(t.period, t.period, this.d.now() - (t.endsAt - t.period * 1000));
    return s ? { period: t.period, remaining_s: s.left } : {};
  }

  // -------------------------------------------------------------------------------------------------
  // Inline iframe (DC-7)

  onInlinePort(
    port: Port,
    ready: Promise<void>,
    parse: (m: unknown) => { type: string; token?: string; origin?: string; vaultId?: string; itemId?: string; which?: FillWhich; kind?: CorrectionKind; choice?: PlanChoice; fields?: readonly number[] } | null,
  ): void {
    let ctx: FrameContext | null = null;
    let busy = false;
    /** F3: the latest preview request that arrived while another call was in flight. */
    let queuedPlan: unknown = null;
    this.inlinePorts.set(port, null);
    port.onDisconnect(() => this.inlinePorts.delete(port));
    const handle = (m: unknown): void => {
      void (async () => {
        await ready;
        const msg = parse(m);
        if (!msg) return port.disconnect();
        if (msg.type === "inline.hello") {
          if (ctx !== null || port.sender.tabId === undefined || msg.token === undefined) return port.disconnect();
          ctx = this.d.redeem(msg.token, port.sender.tabId);
          // P4A-9: the token must have been posted in by the frame it was issued to.
          if (!ctx || originOf(ctx.url) !== msg.origin) {
            ctx = null;
            return port.disconnect();
          }
          if (this.inlinePorts.has(port)) this.inlinePorts.set(port, { tabId: ctx.tabId, documentId: ctx.documentId });
          return port.post(await this.inlineContext(ctx, port));
        }
        if (ctx === null) return port.disconnect();
        if (msg.type === "inline.close") {
          await this.d.sendToDocument(ctx.tabId, ctx.documentId, { type: "fill.closeInline" }).catch(() => undefined);
          return;
        }
        if (msg.type === "inline.unlock") {
          if (busy || this.d.sessionState() === "unlocked") return;
          busy = true;
          try {
            port.post({ type: "inline.unlock", where: (await this.d.requestUnlock?.().catch(() => "none" as const)) ?? "none" });
          } finally {
            busy = false;
          }
          return;
        }
        if (msg.type === "inline.teach" && msg.vaultId && msg.itemId && msg.kind) {
          if (busy) return;
          busy = true;
          try {
            await this.teach(ctx, msg.vaultId, msg.itemId, msg.kind);
            port.post({ type: "inline.taught", ok: true });
          } catch (e) {
            port.post({ type: "inline.taught", ok: false, error: errorCode(e) });
          } finally {
            busy = false;
          }
          return;
        }
        const cf = this.d.card;
        if (cf && (msg.type === "inline.cardPreview" || msg.type === "inline.cardFill") && msg.vaultId && msg.itemId) {
          if (busy) return;
          busy = true;
          try {
            if (msg.type === "inline.cardPreview") {
              const pv = await cf.preview(port, msg.vaultId, msg.itemId);
              port.post({ type: "inline.cardPreview", ok: true, vault_id: msg.vaultId, item_id: msg.itemId, ...(isObj(pv) ? pv : {}) });
            } else {
              const r = await cf.fill(port, msg.vaultId, msg.itemId, msg.fields ?? []);
              port.post({ type: "inline.result", ok: true, skipped: isObj(r) && typeof r["skipped"] === "number" ? r["skipped"] : 0 });
            }
          } catch (e) {
            port.post(msg.type === "inline.cardPreview" ? { type: "inline.cardPreview", ok: false, error: errorCode(e) } : { type: "inline.result", ok: false, error: errorCode(e) });
          } finally {
            busy = false;
          }
          return;
        }
        const idf = this.d.identity;
        if (idf && (msg.type === "inline.identityPlan" || msg.type === "inline.identityFill" || msg.type === "inline.identityIdFill") && msg.vaultId && msg.itemId) {
          if (busy) {
            // A picker change while a preview is in flight: the latest one runs when it finishes.
            if (msg.type === "inline.identityPlan") queuedPlan = m;
            return;
          }
          busy = true;
          try {
            if (msg.type === "inline.identityPlan") {
              const plan = await idf.plan(port, msg.vaultId, msg.itemId, msg.choice ?? { email: 0, phone: 0 });
              port.post({ type: "inline.identityPlan", ok: true, vault_id: msg.vaultId, item_id: msg.itemId, ...(isObj(plan) ? plan : {}) });
            } else if (msg.type === "inline.identityFill") {
              const r = await idf.fill(port, msg.vaultId, msg.itemId, msg.choice ?? { email: 0, phone: 0 });
              port.post({ type: "inline.result", ok: true, skipped: r.skipped });
            } else {
              await idf.idFill(port, msg.vaultId, msg.itemId);
              port.post({ type: "inline.result", ok: true });
            }
          } catch (e) {
            port.post(msg.type === "inline.identityPlan" ? { type: "inline.identityPlan", ok: false, error: errorCode(e) } : { type: "inline.result", ok: false, error: errorCode(e) });
          } finally {
            busy = false;
            const next = queuedPlan;
            queuedPlan = null;
            if (next !== null) handle(next);
          }
          return;
        }
        if ((msg.type === "inline.fill" || msg.type === "inline.fillOtp") && msg.vaultId && msg.itemId) {
          if (busy) return;
          busy = true;
          try {
            if (msg.type === "inline.fill") await this.inlineFill(ctx, msg.vaultId, msg.itemId, msg.which ?? "current");
            else await this.inlineFillOtp(ctx, msg.vaultId, msg.itemId);
            port.post({ type: "inline.result", ok: true });
          } catch (e) {
            port.post({ type: "inline.result", ok: false, error: errorCode(e) });
          } finally {
            busy = false;
          }
          return;
        }
        port.disconnect();
      })();
    };
    port.onMessage(handle);
  }

  private async inlineContext(ctx: FrameContext, port: Port): Promise<unknown> {
    const host = displayHost(ctx.url);
    const state = this.d.sessionState();
    // F3: what the field is for identities (null = not an identity field); never fails the context.
    const identity = this.d.identity && !ctx.teach && !ctx.card ? await this.d.identity.context(port, ctx).catch(() => null) : null;
    // F4: what the field is for cards (null = not a card field); never fails the context.
    const card = this.d.card && !ctx.teach && !ctx.identity ? await this.d.card.context(port, ctx).catch(() => null) : null;
    const withId = (o: Record<string, unknown>): Record<string, unknown> => {
      const a = identity ? { ...o, identity } : o;
      return card ? { ...a, card } : a;
    };
    if (state !== "unlocked") return withId({ type: "inline.context", state, host, matches: [], otp: null });
    if (ctx.identity || ctx.card) return withId({ type: "inline.context", state, host, matches: [], otp: null });
    try {
      const r = await this.match(ctx.url, ctx.frameId, ctx.topUrl);
      const entry = this.frames.byDocument(ctx.tabId, ctx.documentId);
      const otp = otpOffer(this.pendingOtp.get(ctx.tabId), entry?.otp ?? false, r, this.d.now());
      if (ctx.teach) {
        // F2 pick mode: straight to the teach view for the popup's item. A sensitive (D24) item's title
        // isn't shown in the page (DC-7): the view says "the item you chose".
        const m = r.matches.find((x) => x.vault_id === ctx.teach!.vaultId && x.item_id === ctx.teach!.itemId);
        if (!m) return { type: "inline.error", error: "no_match" };
        return { type: "inline.context", state, host, matches: [], otp: null, teach: { vault_id: m.vault_id, item_id: m.item_id, title: m.sensitive ? null : m.title } };
      }
      return withId({
        type: "inline.context",
        state,
        host,
        matches: entry?.login === false ? [] : inlineRows(r),
        // Additive `period` / `remaining_s` (numbers only) for the ring; never the code.
        otp: otp ? { vault_id: otp.vaultId, item_id: otp.itemId, title: otp.title, username: null, ...this.ringOf(otp.vaultId, otp.itemId) } : null,
      });
    } catch (e) {
      return { type: "inline.error", error: errorCode(e) };
    }
  }

  private async inlineFill(ctx: FrameContext, vaultId: string, itemId: string, which: FillWhich): Promise<void> {
    const epoch = this.epoch;
    const r = await this.match(ctx.url, ctx.frameId, ctx.topUrl);
    // The inline picker fills only what it may offer: a plain match (DC-7); the new password only of
    // an item shown as unconfirmed (Phase 6, rotation-agent §2.6 step 8).
    const m = findEligible(r, vaultId, itemId);
    if (!m || !whichOffered(m, which)) throw new CodeError("not_offered_inline");
    const u = frameUrls(ctx.frameId, ctx.url, ctx.topUrl)!;
    const usernameOnly = this.frames.byDocument(ctx.tabId, ctx.documentId)?.usernameOnly === true;
    const v = (await this.d.vault("fillValues", fillParams(vaultId, itemId, u, false, which, usernameOnly))) as FillValues;
    // Never a password to an identifier-only step, whatever the vault answered.
    await this.deliver(ctx, { ...v, password: usernameOnly ? null : v.password, totp: null }, epoch, { vaultId, itemId });
    this.noteLoginFill(ctx.tabId, r, vaultId, itemId);
    this.iconAfter(vaultId, itemId, ctx.url, ctx.frameId);
  }

  private async inlineFillOtp(ctx: FrameContext, vaultId: string, itemId: string): Promise<void> {
    const epoch = this.epoch;
    const r = await this.match(ctx.url, ctx.frameId, ctx.topUrl);
    const p = otpOffer(this.pendingOtp.get(ctx.tabId), true, r, this.d.now());
    if (!p || p.vaultId !== vaultId || p.itemId !== itemId) throw new CodeError("not_offered_inline");
    // `totpFor`: the frame's URLs go along so paired mode (D65) can scope the code to this page.
    const u = frameUrls(ctx.frameId, ctx.url, ctx.topUrl)!;
    const code = await this.d.vault("totpFor", { vaultId, itemId, url: u.url, topUrl: u.topUrl });
    if (!isObj(code) || !isStr(code["code"], 16, 1)) throw new CodeError("bad_wasm_output");
    this.noteTotp(vaultId, itemId, code);
    await this.deliver(ctx, { username: null, password: null, totp: code["code"] }, epoch, { vaultId, itemId });
    this.pendingOtp.delete(ctx.tabId);
  }

  // -------------------------------------------------------------------------------------------------
  // F2 field corrections (form-fill.md §10)

  /**
   * `content.classify` (form-fill.md §2, §10.4): the classifier, with the corrections of the frame's
   * matches while unlocked (one set per match; with `fillId`, only that fill's item, and only for the
   * document it was sent to). Locked, no match, or no correction: the plain classifier.
   */
  async classify(c: ContentFrame, record: Record<string, unknown>, fillId?: string): Promise<unknown> {
    let sets: unknown[][] | null = null;
    if (this.d.sessionState() === "unlocked") {
      const r = await this.match(c.url, c.frameId, c.topUrl).catch(() => null);
      if (r && fillId !== undefined) {
        const f = this.fillItems.get(fillId);
        if (f && f.documentId === c.documentId) {
          const m = r.matches.find((x) => x.vault_id === f.vaultId && x.item_id === f.itemId);
          sets = [[...(m?.field_corrections ?? [])]];
        }
      } else if (r) {
        sets = r.matches.map((m) => [...(m.field_corrections ?? [])]);
      }
    }
    const params = sets !== null && sets.some((x) => x.length > 0) ? { record, corrections: sets } : { record };
    return this.d.pure("classify", params, 5_000);
  }

  /** A fill in flight to `documentId` with this id (its re-scan bypasses the classify limiter). */
  isFill(documentId: string, fillId: string): boolean {
    return this.fillItems.get(fillId)?.documentId === documentId;
  }

  /** Every frame classifies again (a correction changed, unlock, lock). Never throws. */
  async reclassifyAll(): Promise<void> {
    const ids = await this.d.allTabIds().catch(() => [] as number[]);
    for (const id of ids) void this.d.sendToTab(id, { type: "fill.reclassify" }).catch(() => undefined);
  }

  /**
   * `inline.teach`: the field the iframe is open for is `kind` for the item. The item must be one the
   * iframe offers (a plain match) or, from pick mode, the popup's item; the anchor is built by the core
   * from the document's own record (the content script only says which field); the session (WASM or
   * the daemon) checks every write rule again (form-fill.md §10.5).
   */
  private async teach(ctx: FrameContext, vaultId: string, itemId: string, kind: CorrectionKind): Promise<void> {
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const r = await this.match(ctx.url, ctx.frameId, ctx.topUrl);
    const offered = ctx.teach ? ctx.teach.vaultId === vaultId && ctx.teach.itemId === itemId : inlineRows(r).some((m) => m.vault_id === vaultId && m.item_id === itemId);
    if (!offered || !r.matches.some((m) => m.vault_id === vaultId && m.item_id === itemId)) throw new CodeError("no_match");
    const reply = await this.d.sendToDocument(ctx.tabId, ctx.documentId, { type: "fill.teachAnchor" }).catch(() => null);
    const a = isObj(reply) && reply["ok"] === true && isObj(reply["result"]) ? reply["result"] : null;
    if (!a || !isObj(a["record"]) || typeof a["group"] !== "number" || typeof a["field"] !== "number") throw new CodeError("no_field");
    const anchor = parseFieldAnchor(await this.d.pure("fieldAnchor", { record: a["record"], group: a["group"], field: a["field"] }, 5_000));
    if (!anchor) throw new CodeError("no_field");
    const u = frameUrls(ctx.frameId, ctx.url, ctx.topUrl);
    if (!u) throw new CodeError("no_top_url");
    const out = await this.d.vault("addFieldCorrection", { vaultId, itemId, url: u.url, topUrl: u.topUrl, anchor, kind }, 30_000);
    if (isObj(out) && out["deviceState"]) await this.d.persistDeviceState(out["deviceState"]);
    void this.reclassifyAll();
  }

  /**
   * `tab.pickField` ("Fix fields on this page"): the item must match a frame of the active tab; the
   * tab's frames enter pick mode, and the first pick within [`PICK_MS`] opens the teach view.
   */
  async pickField(vaultId: string, itemId: string): Promise<unknown> {
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const tab = await this.tab();
    const frames = [{ frameId: 0, url: tab.url, topUrl: undefined as string | undefined }, ...this.frames.frames(tab.tabId).filter((e) => e.frameId !== 0 && e.topUrl === tab.url)];
    let found = false;
    for (const f of frames) {
      const r = await this.match(f.url, f.frameId, f.topUrl).catch(() => null);
      if (r?.matches.some((m) => m.vault_id === vaultId && m.item_id === itemId)) {
        found = true;
        break;
      }
    }
    if (!found) throw new CodeError("no_match");
    this.pendingPick = { tabId: tab.tabId, vaultId, itemId, until: this.d.now() + PICK_MS };
    await this.d.sendToTab(tab.tabId, { type: "fill.pick" }).catch(() => undefined);
    return { picking: true };
  }

  /**
   * `content.inlineOpen {pick: true}`: the frame's pick-mode click. Honoured once, for the tab of the
   * pending pick, and only when the item matches this frame; the token opens the teach view.
   */
  async pickToken(c: ContentFrame, issue: (ctx: FrameContext) => string): Promise<{ token: string }> {
    const p = this.pendingPick;
    if (!p || p.tabId !== c.tabId || p.until < this.d.now() || this.d.sessionState() !== "unlocked") throw new CodeError("no_pick");
    // A click in a frame the item doesn't match (an unrelated frame of the tab) doesn't use up the pick.
    const r = await this.match(c.url, c.frameId, c.topUrl);
    if (!r.matches.some((m) => m.vault_id === p.vaultId && m.item_id === p.itemId)) throw new CodeError("no_match");
    if (this.pendingPick !== p) throw new CodeError("no_pick");
    this.pendingPick = null;
    void this.d.sendToTab(c.tabId, { type: "fill.pickEnd" }).catch(() => undefined);
    return { token: issue({ tabId: c.tabId, frameId: c.frameId, documentId: c.documentId, url: c.url, topUrl: c.topUrl, teach: { vaultId: p.vaultId, itemId: p.itemId } }) };
  }

  /** `tab.removeCorrection`: the popup item view's Remove. */
  async removeCorrection(vaultId: string, itemId: string, correctionId: string): Promise<unknown> {
    const out = await this.d.vault("removeFieldCorrection", { vaultId, itemId, correctionId }, 30_000);
    if (isObj(out) && out["deviceState"]) await this.d.persistDeviceState(out["deviceState"]);
    void this.reclassifyAll();
    return { removed: isObj(out) && out["removed"] === true };
  }

  // -------------------------------------------------------------------------------------------------
  // Popup

  private async tab(): Promise<{ tabId: number; url: string }> {
    const t = await this.d.activeTab();
    if (!t?.url) throw new CodeError("no_tab_url");
    return { tabId: t.tabId, url: t.url };
  }

  /** `tab.frames`: per-frame matches for the active tab (the top frame always, then frames with fields). */
  async tabFrames(): Promise<unknown> {
    const tab = await this.tab();
    // Ask every frame to report again (worker restarts lose the registry; frames may have changed).
    this.frames.clearTab(tab.tabId);
    await this.d.sendToTab(tab.tabId, { type: "fill.announce" }).catch(() => undefined);
    await this.d.sleep(ANNOUNCE_WAIT_MS);
    let entries = this.frames.frames(tab.tabId);
    // Subframes are listed only while their top page is still the tab's page.
    entries = entries.filter((e) => e.frameId === 0 || e.topUrl === tab.url);
    const out: unknown[] = [];
    if (!entries.some((e) => e.frameId === 0)) {
      const r = await this.match(tab.url, 0, undefined);
      out.push(this.frameView(null, tab.url, tab.url, true, false, false, r));
    }
    for (const e of entries) {
      const r = await this.match(e.url, e.frameId, e.topUrl).catch(() => null);
      if (!r) continue;
      out.push(this.frameView(e.documentId, e.url, tab.url, e.frameId === 0, e.login, e.otp, r));
    }
    return { url: tab.url, host: displayHost(tab.url), frames: out };
  }

  private frameView(documentId: string | null, url: string, topUrl: string, top: boolean, login: boolean, otp: boolean, r: MatchResult): unknown {
    return {
      documentId,
      top,
      url,
      host: displayHost(url),
      topHost: displayHost(topUrl),
      origin: originOf(url),
      login,
      otp,
      matches: r.matches,
      siblings: r.siblings,
      context_warning: r.context_warning,
    };
  }

  private async entryFor(documentId: string): Promise<{ tabId: number; e: FrameEntry }> {
    const tab = await this.tab();
    const e = this.frames.byDocument(tab.tabId, documentId);
    if (!e) throw new CodeError("frame_gone");
    return { tabId: tab.tabId, e };
  }

  /** `tab.fillFrame`. `which` (Phase 6): "candidate" only with mode `match`, for an unconfirmed match. */
  async fillFrame(vaultId: string, itemId: string, documentId: string, mode: FillMode, which: FillWhich = "current"): Promise<unknown> {
    const epoch = this.epoch;
    if (which === "candidate" && mode !== "match") throw new CodeError("bad_request");
    const { tabId, e } = await this.entryFor(documentId);
    if (!e.login) throw new CodeError("no_field");
    let v: FillValues;
    let r: MatchResult | null = null;
    if (mode === "manual") {
      if (!manualFillAllowed(e.frameId, e.url)) throw new CodeError("manual_fill_not_allowed");
      const u = frameUrls(e.frameId, e.url, e.topUrl);
      if (!u) throw new CodeError("no_top_url");
      // The binding re-checks: https top document (or same-origin frame) only, D24 gate (review B C4).
      v = (await this.d.vault("manualFillValues", { vaultId, itemId, url: u.url, topUrl: u.topUrl })) as FillValues;
    } else {
      const u = frameUrls(e.frameId, e.url, e.topUrl);
      if (!u) throw new CodeError("no_top_url");
      r = (await this.d.vault("match", u)) as MatchResult;
      if (which === "candidate") {
        const m = r.matches.find((x) => x.vault_id === vaultId && x.item_id === itemId);
        if (!m || !whichOffered(m, which)) throw new CodeError("no_candidate");
      }
      v = (await this.d.vault("fillValues", fillParams(vaultId, itemId, u, mode === "sibling", which, e.usernameOnly === true))) as FillValues;
    }
    // Never a password to an identifier-only step (F1), whatever the vault answered (manual fill too).
    await this.deliver({ tabId, documentId, url: e.url }, { ...v, password: e.usernameOnly === true ? null : v.password, totp: null }, epoch, { vaultId, itemId });
    if (r) this.noteLoginFill(tabId, r, vaultId, itemId);
    // Icons only after a fill of an item saved for this page: never "Fill once" (a sibling) or a
    // TM-R25 manual fill of a non-matching login.
    if (mode === "match") this.iconAfter(vaultId, itemId, e.url, e.frameId);
    return { filled: true };
  }

  /** The old `tab.fill`: a plain fill into the top frame. */
  async fillTop(vaultId: string, itemId: string): Promise<unknown> {
    const tab = await this.tab();
    let top = this.frames.frames(tab.tabId).find((f) => f.frameId === 0);
    if (!top) {
      await this.d.sendToTab(tab.tabId, { type: "fill.announce" }).catch(() => undefined);
      await this.d.sleep(ANNOUNCE_WAIT_MS);
      top = this.frames.frames(tab.tabId).find((f) => f.frameId === 0);
    }
    if (!top) throw new CodeError("no_field");
    return this.fillFrame(vaultId, itemId, top.documentId, "match");
  }

  /** `tab.allowFrame`: the D49 confirm sheet's "Allow" for that frame's origin under the tab's top page. */
  async allowFrame(vaultId: string, itemId: string, documentId: string): Promise<unknown> {
    const { e } = await this.entryFor(documentId);
    const frameOrigin = originOf(e.url);
    if (e.frameId === 0 || e.topUrl === undefined || frameOrigin === null) throw new CodeError("not_cross_origin");
    // The binding takes the frame document's full URL and checks the item is copy_only there (P4B-3).
    const r = (await this.d.vault("allowFrameOrigin", { vaultId, itemId, frameUrl: e.url, topUrl: e.topUrl }, 60_000)) as unknown;
    if (isObj(r)) await this.d.persistDeviceState(r["deviceState"]);
    return { allowed: true };
  }

  /** `vault.reauth` (D24): the MP for one use of a sensitive item. */
  async reauth(vaultId: string, itemId: string, mp: number[]): Promise<unknown> {
    try {
      await this.d.vault("reauthenticate", { vaultId, itemId, mp }, 60_000);
    } catch (e) {
      // The third wrong MP in a row (P4B-6): the whole vault locks; a full unlock is needed.
      if (errorCode(e) === "reauth_locked") await this.d.lockNow();
      throw e;
    }
    return { ok: true };
  }
}
