// F4 payment-card fill, service worker side (docs/spec/form-fill.md §12.3–12.6; D69, D70):
//
// - the inline iframe on a card field gets the cards (overview facts only: brand, last four, expiry,
//   cardholder, whether a CVC is stored, the number's length and Luhn result; not host-bound, https
//   pages only), the field's card type, whether the frame's origin differs from the top page's, and
//   which card fields other frames of the tab report (one frame per field: each needs its own start);
// - `inline.cardPreview`: the core's preview on the frame's own record from the overview alone
//   (offscreen, pure); nothing secret, no PIN; the worker keeps that last preview per iframe;
// - `inline.cardFill`: a subset of the last preview's fillable fields (the owner may untick the CVC).
//   **Every fill** asks for the user verification (D70): paired, the daemon's `card_values` runs its own
//   prompt (quick-unlock PIN, MP fallback, D24 → MP); standalone there is no PIN (api.md §4.16), so the
//   MP, typed in the toolbar popup (DC-7): the step waits here (`card.pending`) until `card.reauth`. The
//   request names only the kinds of the fields being filled. Then the core's `card_fill` for those
//   fields only, and one `card.apply` to that one document (D69), acked by it (DC-8);
// - popup: the Cards section; its "Fill" opens the in-page preview in the top frame's card group only.
//
// Values live only for the one fill; nothing about a card is kept beyond the open iframe's last preview
// (overview facts); everything goes on lock.

import type { Port } from "../platform/index.js";
import {
  type CardRow,
  type CcType,
  type PreviewRow,
  cardMeta,
  cardRowWire,
  isCcType,
  kindsFor,
  parseCardFill,
  parseCardPreview,
  parseCardRows,
  parseCardValues,
} from "../shared/card.js";
import { CodeError, errorCode } from "../shared/port-rpc.js";
import { isInt, isObj } from "../shared/validate.js";
import { displayHost, frameUrls, originOf } from "./fill-policy.js";
import type { FrameContext } from "./inline-tokens.js";

export interface CardFrame {
  readonly frameId: number;
  readonly documentId: string;
  readonly url: string;
  readonly topUrl: string | undefined;
  readonly card: readonly string[];
}

export interface CardDeps {
  readonly vault: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  readonly pure: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  readonly sessionState: () => string;
  readonly paired: () => boolean;
  readonly lockNow: () => Promise<void>;
  readonly sendToDocument: (tabId: number, documentId: string, message: unknown) => Promise<unknown>;
  readonly activeTab: () => Promise<{ tabId: number; url: string | undefined } | undefined>;
  readonly expectAck: (fillId: string, documentId: string, ms: number) => Promise<string>;
  readonly cancelAck: (fillId: string, result: string) => void;
  /** The frames of a tab that reported card groups (fill.ts registry). */
  readonly cardFrames: (tabId: number) => readonly CardFrame[];
  readonly randomId: () => string;
  readonly now: () => number;
  /** F4 popout (D69, 2026-11-22): the toolbar popup (`chrome.action.openPopup`), false when refused. */
  readonly openActionPopup?: () => Promise<boolean>;
  /** …else a small extension window on `path`; its id, to close it after the fill. */
  readonly openWindow?: (path: string) => Promise<number>;
  readonly closeWindow?: (windowId: number) => Promise<void>;
  /** e2e (dev builds): skip the toolbar popup and use the window. */
  readonly forceWindow?: () => boolean;
}

/** How long a popout preview waits for the owner. */
export const POPOUT_MS = 180_000;

export const PENDING_MS = 120_000;
export const OPEN_MS = 10_000;
const ACK_MS = 8_000;
/** Waiting for the daemon's prompt (PIN / MP). */
const PROMPT_MS = 150_000;

interface Where {
  readonly record: Record<string, unknown>;
  readonly group: number;
  readonly field: number;
  readonly cc: CcType;
}

function parseWhere(v: unknown): Where | null {
  const r = isObj(v) && v["ok"] === true ? v["result"] : null;
  if (!isObj(r) || !isObj(r["record"]) || !isInt(r["group"], 0, 49) || !isInt(r["field"], 0, 199) || !isCcType(r["cc"])) return null;
  return { record: r["record"], group: r["group"], field: r["field"], cc: r["cc"] };
}

interface PortState {
  readonly ctx: FrameContext;
  readonly where: Where;
  rows: CardRow[];
  /** The last preview (no values in it): only its fillable fields can be filled. */
  last: { vaultId: string; itemId: string; rows: PreviewRow[] } | null;
}

interface Pending {
  readonly port: Port;
  readonly state: PortState;
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  readonly fields: readonly number[];
  readonly until: number;
}

/** A card preview for a frame too small for the inline iframe (D69, orchestrator 2026-11-22). */
interface Popout {
  readonly state: PortState;
  readonly until: number;
  windowId: number | null;
}

export class CardService {
  private readonly ports = new Map<Port, PortState>();
  /** token → popout, at most one per tab. */
  private readonly popouts = new Map<string, Popout>();
  private readonly pending = new Map<number, Pending>();
  private opening: { tabId: number; documentId: string; vaultId: string; itemId: string; until: number } | null = null;

  constructor(private readonly d: CardDeps) {}

  onLock(): void {
    for (const s of this.ports.values()) s.last = null;
    this.ports.clear();
    for (const t of [...this.popouts.keys()]) this.endPopout(t);
    this.pending.clear();
    this.opening = null;
  }

  private async cards(ctx: FrameContext): Promise<CardRow[]> {
    const u = frameUrls(ctx.frameId, ctx.url, ctx.topUrl);
    if (!u) throw new CodeError("no_top_url");
    const rows = parseCardRows(await this.d.vault("cards", u));
    if (!rows) throw new CodeError("bad_wasm_output");
    return rows;
  }

  /** The card fields other frames of the tab report (their origins and types), for the preview's line. */
  private elsewhere(ctx: FrameContext): Array<{ origin: string; cc: string[] }> {
    const out: Array<{ origin: string; cc: string[] }> = [];
    for (const f of this.d.cardFrames(ctx.tabId)) {
      if (f.documentId === ctx.documentId) continue;
      const o = originOf(f.url);
      if (o !== null && f.card.length > 0) out.push({ origin: o, cc: [...f.card].slice(0, 8) });
    }
    return out.slice(0, 8);
  }

  /** The card part of the inline context, or null when the field isn't a card field. */
  async context(port: Port, ctx: FrameContext): Promise<Record<string, unknown> | null> {
    const where = parseWhere(await this.d.sendToDocument(ctx.tabId, ctx.documentId, { type: "card.where" }).catch(() => null));
    if (!where) return null;
    const base: Record<string, unknown> = {
      field_cc: where.cc,
      frame_origin: ctx.topUrl !== undefined && originOf(ctx.url) !== originOf(ctx.topUrl) ? (originOf(ctx.url) ?? "") : null,
      elsewhere: this.elsewhere(ctx),
    };
    const httpsTop = ctx.topUrl === undefined || originOf(ctx.topUrl)?.startsWith("https:") === true;
    if (originOf(ctx.url)?.startsWith("https:") !== true || !httpsTop) return { ...base, cards: [], https: false };
    const state: PortState = { ctx, where, rows: [], last: null };
    this.ports.set(port, state);
    port.onDisconnect(() => this.ports.delete(port));
    if (this.d.sessionState() !== "unlocked") return { ...base, cards: [], https: true };
    const rows = await this.cards(ctx);
    state.rows = rows;
    let def = 0;
    const pre = ctx.card;
    if (pre) {
      const i = rows.findIndex((r) => r.vaultId === pre.vaultId && r.itemId === pre.itemId);
      if (i >= 0) def = i;
    }
    return { ...base, https: true, cards: rows.map(cardRowWire), default: def };
  }

  has(port: Port): boolean {
    return this.ports.has(port);
  }

  private rowOf(s: PortState, vaultId: string, itemId: string): CardRow {
    const r = s.rows.find((x) => x.vaultId === vaultId && x.itemId === itemId);
    if (!r) throw new CodeError("no_card");
    return r;
  }

  /** `inline.cardPreview`: the core's preview from the overview (nothing secret, no PIN). */
  async preview(port: Port, vaultId: string, itemId: string): Promise<unknown> {
    const s = this.ports.get(port);
    if (!s) throw new CodeError("no_card");
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const r = this.rowOf(s, vaultId, itemId);
    s.last = null;
    const p = parseCardPreview(await this.d.pure("cardPreview", { record: s.where.record, group: s.where.group, card: cardMeta(r), now_ms: this.d.now() }, 5_000));
    if (!p) throw new CodeError("bad_wasm_output");
    s.last = { vaultId, itemId, rows: [...p.rows] };
    return { rows: p.rows, expired: p.expired, fillable: p.fillable };
  }

  /** `inline.cardFill`: the verification every time, then those fields only, this frame only. */
  async fill(port: Port, vaultId: string, itemId: string, fields: readonly number[]): Promise<{ skipped: number } | { pending: true }> {
    const s = this.ports.get(port);
    if (!s) throw new CodeError("no_card");
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const last = s.last;
    if (!last || last.vaultId !== vaultId || last.itemId !== itemId) throw new CodeError("no_preview");
    // Only fields the preview listed as fillable.
    for (const f of fields) {
      const row = last.rows.find((r) => r.field === f);
      if (!row || row.skip !== null) throw new CodeError("no_preview");
    }
    if (fields.length === 0) throw new CodeError("nothing_to_fill");
    const r = this.rowOf(s, vaultId, itemId);
    if (!this.d.paired()) {
      // Standalone: the MP in the popup, every card fill (D70; DC-7).
      this.pending.set(s.ctx.tabId, { port, state: s, vaultId, itemId, title: r.title, fields: [...fields], until: this.d.now() + PENDING_MS });
      throw new CodeError("reauth_in_popup");
    }
    return this.deliverFill(s, vaultId, itemId, fields);
  }

  /** Standalone: uses up an unused re-auth grant (a frame gone, a changed preview; review L7). */
  private async dropGrant(s: PortState, vaultId: string, itemId: string): Promise<void> {
    if (this.d.paired()) return;
    const u = frameUrls(s.ctx.frameId, s.ctx.url, s.ctx.topUrl);
    if (!u) return;
    // The brand alone (overview data): the call consumes the grant; its answer is dropped.
    await this.d.vault("cardValues", { vaultId, itemId, kinds: ["brand"], url: u.url, topUrl: u.topUrl }, 10_000).catch(() => undefined);
  }

  private async deliverFill(s: PortState, vaultId: string, itemId: string, fields: readonly number[]): Promise<{ skipped: number }> {
    const last = s.last;
    // The PIN / MP was for this card's preview: anything else and nothing is released (review L8).
    if (!last || last.vaultId !== vaultId || last.itemId !== itemId) {
      await this.dropGrant(s, vaultId, itemId);
      throw new CodeError("no_preview");
    }
    const kinds = kindsFor(last.rows, fields);
    const u = frameUrls(s.ctx.frameId, s.ctx.url, s.ctx.topUrl)!;
    // Paired: the daemon prompts for the PIN (or the MP) before it answers; standalone: the session's
    // re-auth grant from `card.reauth`, used once.
    const values = parseCardValues(await this.d.vault("cardValues", { vaultId, itemId, kinds, url: u.url, topUrl: u.topUrl }, PROMPT_MS));
    if (!values) throw new CodeError("bad_wasm_output");
    const out = parseCardFill(await this.d.pure("cardFill", { record: s.where.record, group: s.where.group, values, fields: [...fields] }, 5_000));
    if (!out) throw new CodeError("bad_wasm_output");
    if ("error" in out) throw new CodeError(out.error);
    const origin = originOf(s.ctx.url);
    if (origin === null) throw new CodeError("no_match");
    const r = await this.deliver(s.ctx, { type: "card.apply", origin, writes: out.rows });
    s.last = null;
    return r;
  }

  private async deliver(ctx: FrameContext, m: Record<string, unknown>): Promise<{ skipped: number }> {
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const fillId = this.d.randomId();
    const acked = this.d.expectAck(fillId, ctx.documentId, ACK_MS);
    let reply: unknown = null;
    try {
      reply = await this.d.sendToDocument(ctx.tabId, ctx.documentId, { ...m, fillId });
    } catch {
      this.d.cancelAck(fillId, "frame_gone");
    }
    const result = await acked;
    if (result !== "filled") throw new CodeError(result);
    const skipped = isObj(reply) && isObj(reply["result"]) && isInt(reply["result"]["skipped"], 0, 200) ? reply["result"]["skipped"] : 0;
    return { skipped };
  }

  // -------------------------------------------------------------------------------------------------
  // Popout (D69, orchestrator 2026-11-22): a card field in a frame too small for the inline iframe
  // (DV3-4) gets its preview in the toolbar popup, else a small extension window. Only after a trusted
  // icon click that passed F0 in that frame; the fill stays bound to that exact document (tab, frame,
  // documentId), with the content script's origin, F0 and same-field re-checks; the PIN / MP on every
  // fill; the page only ever shows the masked preview, the values go to the frame alone.

  private endPopout(token: string): void {
    const p = this.popouts.get(token);
    this.popouts.delete(token);
    if (p && p.windowId !== null) void this.d.closeWindow?.(p.windowId).catch(() => undefined);
  }

  private livePopout(token: string): Popout {
    const p = this.popouts.get(token);
    if (!p || p.until < this.d.now() || this.d.sessionState() !== "unlocked") {
      if (p) this.endPopout(token);
      throw new CodeError("no_popout");
    }
    return p;
  }

  /** `content.cardPopout` from the frame whose icon was clicked. */
  async popout(c: { tabId: number; frameId: number; documentId: string; url: string; topUrl: string | undefined }): Promise<{ opened: "popup" | "window" }> {
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const ctx: FrameContext = { tabId: c.tabId, frameId: c.frameId, documentId: c.documentId, url: c.url, topUrl: c.topUrl };
    const where = parseWhere(await this.d.sendToDocument(c.tabId, c.documentId, { type: "card.where" }).catch(() => null));
    if (!where) throw new CodeError("no_field");
    const httpsTop = ctx.topUrl === undefined || originOf(ctx.topUrl)?.startsWith("https:") === true;
    if (originOf(ctx.url)?.startsWith("https:") !== true || !httpsTop) throw new CodeError("not_https");
    const rows = await this.cards(ctx);
    for (const [t, p] of [...this.popouts]) if (p.state.ctx.tabId === c.tabId) this.endPopout(t);
    const token = this.d.randomId();
    const pop: Popout = { state: { ctx, where, rows, last: null }, until: this.d.now() + POPOUT_MS, windowId: null };
    this.popouts.set(token, pop);
    if (!this.d.forceWindow?.() && (await this.d.openActionPopup?.()) === true) return { opened: "popup" };
    if (!this.d.openWindow) {
      this.endPopout(token);
      throw new CodeError("unavailable");
    }
    pop.windowId = await this.d.openWindow(`popup.html?card=${token}`);
    return { opened: "window" };
  }

  /** `card.popout {token}`: what the popup / window shows (null token: the active tab's, the toolbar popup). */
  async popoutView(token: string | null): Promise<unknown> {
    let t = token;
    if (t === null) {
      const tab = await this.d.activeTab();
      t = [...this.popouts].find(([, p]) => p.state.ctx.tabId === tab?.tabId)?.[0] ?? null;
      if (t === null) return null;
    }
    let p: Popout;
    try {
      p = this.livePopout(t);
    } catch {
      return null;
    }
    const ctx = p.state.ctx;
    return {
      token: t,
      field_cc: p.state.where.cc,
      frame_origin: originOf(ctx.url) ?? "",
      top_origin: originOf(ctx.topUrl ?? ctx.url) ?? "",
      paired: this.d.paired(),
      cards: p.state.rows.map(cardRowWire),
    };
  }

  /** `card.popoutPreview`: the masked preview (no PIN, nothing secret). */
  async popoutPreview(token: string, vaultId: string, itemId: string): Promise<unknown> {
    const p = this.livePopout(token);
    const s = p.state;
    const r = this.rowOf(s, vaultId, itemId);
    s.last = null;
    const pv = parseCardPreview(await this.d.pure("cardPreview", { record: s.where.record, group: s.where.group, card: cardMeta(r), now_ms: this.d.now() }, 5_000));
    if (!pv) throw new CodeError("bad_wasm_output");
    s.last = { vaultId, itemId, rows: [...pv.rows] };
    return { rows: pv.rows, expired: pv.expired, fillable: pv.fillable };
  }

  /** `card.popoutFill`: the PIN (paired, the daemon's prompt) or the MP (standalone, from the page) every time. */
  async popoutFill(token: string, vaultId: string, itemId: string, fields: readonly number[], mp: number[] | null): Promise<{ skipped: number }> {
    const p = this.livePopout(token);
    const s = p.state;
    const last = s.last;
    if (!last || last.vaultId !== vaultId || last.itemId !== itemId) throw new CodeError("no_preview");
    for (const f of fields) {
      const row = last.rows.find((r) => r.field === f);
      if (!row || row.skip !== null) throw new CodeError("no_preview");
    }
    this.rowOf(s, vaultId, itemId);
    if (!this.d.paired()) {
      if (mp === null) throw new CodeError("reauth_required");
      try {
        await this.d.vault("reauthenticate", { vaultId, itemId, mp }, 60_000);
      } catch (e) {
        if (errorCode(e) === "reauth_locked") await this.d.lockNow();
        throw e;
      }
    }
    const r = await this.deliverFill(s, vaultId, itemId, fields);
    this.endPopout(token);
    return r;
  }

  async popoutCancel(token: string): Promise<null> {
    this.endPopout(token);
    return null;
  }

  // -------------------------------------------------------------------------------------------------
  // Popup

  private async tab(): Promise<{ tabId: number; url: string }> {
    const t = await this.d.activeTab();
    if (!t?.url) throw new CodeError("no_tab_url");
    return { tabId: t.tabId, url: t.url };
  }

  /** `card.pending`: the fill waiting for the MP in this tab (no values). */
  async pendingView(): Promise<unknown> {
    const { tabId } = await this.tab();
    const p = this.pending.get(tabId);
    if (!p || p.until < this.d.now() || this.d.sessionState() !== "unlocked") {
      this.pending.delete(tabId);
      return null;
    }
    return { title: p.title, host: displayHost(p.state.ctx.url) };
  }

  async cancel(): Promise<null> {
    const { tabId } = await this.tab();
    const p = this.pending.get(tabId);
    this.pending.delete(tabId);
    if (p) this.post(p.port, { type: "inline.result", ok: false, error: "cancelled" });
    return null;
  }

  /** `card.reauth`: the popup's MP for the waiting fill; the fill then runs (and the grant is used up). */
  async reauth(mp: number[]): Promise<unknown> {
    const { tabId } = await this.tab();
    const p = this.pending.get(tabId);
    if (!p || p.until < this.d.now()) {
      this.pending.delete(tabId);
      throw new CodeError("no_pending");
    }
    try {
      await this.d.vault("reauthenticate", { vaultId: p.vaultId, itemId: p.itemId, mp }, 60_000);
    } catch (e) {
      if (errorCode(e) === "reauth_locked") await this.d.lockNow();
      throw e;
    }
    this.pending.delete(tabId);
    if (!this.ports.has(p.port)) {
      await this.dropGrant(p.state, p.vaultId, p.itemId);
      throw new CodeError("frame_gone");
    }
    try {
      const r = await this.deliverFill(p.state, p.vaultId, p.itemId, p.fields);
      this.post(p.port, { type: "inline.result", ok: true, skipped: r.skipped });
    } catch (e) {
      this.post(p.port, { type: "inline.result", ok: false, error: errorCode(e) });
      throw e;
    }
    return { done: "filled" };
  }

  private post(port: Port, m: unknown): void {
    try {
      port.post(m);
    } catch {
      // The iframe is gone.
    }
  }

  /** `tab.cards`: the cards, and whether the top frame has a card group (only there may the popup fill). */
  async tabCards(): Promise<unknown> {
    const tab = await this.tab();
    const frames = this.d.cardFrames(tab.tabId);
    const top = frames.find((f) => f.frameId === 0);
    const any = frames.length > 0;
    if (!any || this.d.sessionState() !== "unlocked" || !tab.url.startsWith("https:")) return { form: top !== undefined, elsewhere: any && top === undefined, cards: [] };
    const f = top ?? frames[0]!;
    const rows = await this.cards({ tabId: tab.tabId, frameId: f.frameId, documentId: f.documentId, url: f.url, topUrl: f.topUrl });
    return { form: top !== undefined, elsewhere: top === undefined, cards: rows.map(cardRowWire) };
  }

  /** `tab.cardFill`: asks the top frame to open the in-page preview on that card (never fills by itself). */
  async open(vaultId: string, itemId: string): Promise<unknown> {
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const tab = await this.tab();
    const f = this.d.cardFrames(tab.tabId).find((x) => x.frameId === 0);
    // A popup click is not inside a frame (D69): the top frame only.
    if (!f) throw new CodeError("no_field");
    this.opening = { tabId: tab.tabId, documentId: f.documentId, vaultId, itemId, until: this.d.now() + OPEN_MS };
    const r = await this.d.sendToDocument(tab.tabId, f.documentId, { type: "card.open" }).catch(() => null);
    const opened = isObj(r) && isObj(r["result"]) && r["result"]["opened"] === true;
    if (!opened) {
      this.opening = null;
      throw new CodeError("no_field");
    }
    return { opened: true };
  }

  /** `content.inlineOpen {card: true}`: the top frame's token for the popup's preview (once). */
  openToken(c: { tabId: number; frameId: number; documentId: string; url: string; topUrl: string | undefined }, issue: (ctx: FrameContext) => string): { token: string } {
    const o = this.opening;
    if (!o || o.tabId !== c.tabId || o.documentId !== c.documentId || c.frameId !== 0 || o.until < this.d.now() || this.d.sessionState() !== "unlocked") throw new CodeError("no_open");
    this.opening = null;
    return { token: issue({ tabId: c.tabId, frameId: c.frameId, documentId: c.documentId, url: c.url, topUrl: c.topUrl, card: { vaultId: o.vaultId, itemId: o.itemId } }) };
  }
}
