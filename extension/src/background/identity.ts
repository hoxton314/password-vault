// F3 identity and address fill, service worker side (docs/spec/form-fill.md §11.3, §11.6; D70):
//
// - the inline iframe on an identity field gets the identities (not host-bound: every non-trashed,
//   non-archived one, https pages only) with a default (the one that fills most fields, §11.6), the
//   field's identity type, and whether the frame's origin differs from the top page's;
// - `inline.identityPlan`: the identity's values (standalone WASM or the daemon) and the core's plan on
//   the frame's own record (offscreen, pure); the rows go back to our iframe only, and the worker keeps
//   that last preview per iframe;
// - `inline.identityFill`: exactly the last preview's rows with a value go to that one document
//   (`identity.apply`), acked by that document (DC-8); a fill never happens without a preview;
// - `inline.identityIdFill` (§11.3): one ID number into the one field the iframe is open for, after the
//   PIN / MP every time: paired, the daemon's own prompt (PIN, MP fallback); standalone there is no PIN
//   (api.md §4.16), so the MP, typed in the toolbar popup (DC-7: never in the page): the step waits
//   here (`identity.pending`) until the popup's `identity.reauth`;
// - D24: a sensitive identity's values need the re-auth too (standalone: the same popup step).
// - popup: the Identities section and its "Fill", which opens the in-page preview on that identity.
//
// No value is kept beyond the open iframe's last preview; everything goes on lock.

import type { Port } from "../platform/index.js";
import {
  type IdentityRow,
  type IdentityWrite,
  type PlanChoice,
  type PlanRow,
  defaultIdentity,
  identityRowWire,
  isIdNumberType,
  isIdType,
  parseIdentityRows,
  parseIdentityValues,
  parsePlan,
} from "../shared/identity.js";
import { CodeError, errorCode } from "../shared/port-rpc.js";
import { isInt, isObj, isStr } from "../shared/validate.js";
import { displayHost, frameUrls, originOf } from "./fill-policy.js";
import type { FrameContext } from "./inline-tokens.js";

export interface IdentityDeps {
  /** Offscreen (standalone) or daemon (paired) vault RPC; throws `locked` when not unlocked. */
  readonly vault: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  /** The offscreen document's pure methods (`identityPlan`, `identityCoverage`). */
  readonly pure: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  readonly sessionState: () => string;
  readonly paired: () => boolean;
  readonly lockNow: () => Promise<void>;
  readonly sendToDocument: (tabId: number, documentId: string, message: unknown) => Promise<unknown>;
  readonly activeTab: () => Promise<{ tabId: number; url: string | undefined } | undefined>;
  /** The fill acks (fill.ts `AckWaiter`): resolves with the document's result, or a timeout code. */
  readonly expectAck: (fillId: string, documentId: string, ms: number) => Promise<string>;
  readonly cancelAck: (fillId: string, result: string) => void;
  /** The frames of a tab that reported identity groups (fill.ts registry). */
  readonly identityFrames: (tabId: number) => ReadonlyArray<{ readonly frameId: number; readonly documentId: string; readonly url: string; readonly topUrl: string | undefined }>;
  readonly randomId: () => string;
  readonly now: () => number;
}

/** How long a step waits for the MP in the popup. */
export const PENDING_MS = 120_000;
/** How long the popup's "Fill" waits for the frame to open the preview. */
export const OPEN_MS = 10_000;
const ACK_MS = 8_000;
/** Waiting for the daemon's prompt (PIN / MP). */
const PROMPT_MS = 150_000;

/** What `identity.where` answered for the field the iframe is open for. */
interface Where {
  readonly record: Record<string, unknown>;
  readonly group: number;
  readonly field: number;
  readonly id: string;
}

function parseWhere(v: unknown): Where | null {
  const r = isObj(v) && v["ok"] === true ? v["result"] : null;
  if (!isObj(r) || !isObj(r["record"]) || !isInt(r["group"], 0, 49) || !isInt(r["field"], 0, 199) || !isIdType(r["id"])) return null;
  return { record: r["record"], group: r["group"], field: r["field"], id: r["id"] };
}

/** One open inline iframe's identity state. */
interface PortState {
  readonly ctx: FrameContext;
  readonly where: Where;
  rows: IdentityRow[];
  /** The last preview (values inside): only these rows can be filled. */
  last: { vaultId: string; itemId: string; choice: PlanChoice; rows: PlanRow[] } | null;
}

/** A step waiting for the MP in the popup (standalone). */
interface Pending {
  readonly kind: "plan" | "id";
  readonly port: Port;
  readonly state: PortState;
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  readonly choice: PlanChoice;
  readonly until: number;
}

export class IdentityService {
  private readonly ports = new Map<Port, PortState>();
  /** tabId → the step waiting for the popup's MP. */
  private readonly pending = new Map<number, Pending>();
  /** The popup's "Fill": the preview the frame should open next (one at a time). */
  private opening: { tabId: number; documentId: string; vaultId: string; itemId: string; until: number } | null = null;

  constructor(private readonly d: IdentityDeps) {}

  /** Lock: every preview, pending step and open request goes (values included). */
  onLock(): void {
    for (const s of this.ports.values()) s.last = null;
    this.ports.clear();
    this.pending.clear();
    this.opening = null;
  }

  private async identities(ctx: FrameContext): Promise<IdentityRow[]> {
    const u = frameUrls(ctx.frameId, ctx.url, ctx.topUrl);
    if (!u) throw new CodeError("no_top_url");
    const rows = parseIdentityRows(await this.d.vault("identities", u));
    if (!rows) throw new CodeError("bad_wasm_output");
    return rows;
  }

  /**
   * The identity part of the inline context for the field the iframe is open for, or null when it
   * isn't an identity field. Registers the port's state.
   */
  async context(port: Port, ctx: FrameContext): Promise<Record<string, unknown> | null> {
    const where = parseWhere(await this.d.sendToDocument(ctx.tabId, ctx.documentId, { type: "identity.where" }).catch(() => null));
    if (!where) return null;
    const idNumber = isIdNumberType(where.id);
    const base: Record<string, unknown> = {
      field_id: where.id,
      id_number: idNumber,
      // From the browser-set URLs (never the page's word): the frame's origin when it differs from the top's.
      frame_origin: ctx.topUrl !== undefined && originOf(ctx.url) !== originOf(ctx.topUrl) ? (originOf(ctx.url) ?? "") : null,
    };
    // http pages get no identity fill (§11.6, as D39 for logins).
    if (originOf(ctx.url)?.startsWith("https:") !== true) return { ...base, identities: [], https: false };
    const state: PortState = { ctx, where, rows: [], last: null };
    this.ports.set(port, state);
    port.onDisconnect(() => this.ports.delete(port));
    if (this.d.sessionState() !== "unlocked") return { ...base, identities: [], https: true };
    const rows = await this.identities(ctx);
    state.rows = rows;
    const coverage: number[] = [];
    for (const r of rows) {
      const c = r.kinds.length === 0 ? 0 : await this.d.pure("identityCoverage", { record: where.record, group: where.group, kinds: [...r.kinds] }, 5_000).catch(() => 0);
      coverage.push(isInt(c, 0, 200) ? c : 0);
    }
    let def = defaultIdentity(rows, coverage);
    // The popup's "Fill" on an identity: the preview starts there.
    const pre = ctx.identity;
    if (pre) {
      const i = rows.findIndex((r) => r.vaultId === pre.vaultId && r.itemId === pre.itemId);
      if (i >= 0) def = i;
    }
    return { ...base, https: true, identities: rows.map(identityRowWire), default: def };
  }

  /** Whether this port has identity state (fill.ts routes `inline.identity*` here). */
  has(port: Port): boolean {
    return this.ports.has(port);
  }

  private rowOf(s: PortState, vaultId: string, itemId: string): IdentityRow {
    const r = s.rows.find((x) => x.vaultId === vaultId && x.itemId === itemId);
    if (!r) throw new CodeError("no_identity");
    return r;
  }

  /** The plan rows plus the e-mails and phones to pick from (the identity's values: our iframe only). */
  private async planFor(s: PortState, vaultId: string, itemId: string, choice: PlanChoice): Promise<{ rows: PlanRow[]; emails: string[]; phones: string[] }> {
    const u = frameUrls(s.ctx.frameId, s.ctx.url, s.ctx.topUrl)!;
    const values = parseIdentityValues(await this.d.vault("identityValues", { vaultId, itemId, url: u.url, topUrl: u.topUrl }, PROMPT_MS));
    if (!values) throw new CodeError("bad_wasm_output");
    const rows = parsePlan(await this.d.pure("identityPlan", { record: s.where.record, group: s.where.group, values, choice }, 5_000));
    if (!rows) throw new CodeError("bad_wasm_output");
    s.last = { vaultId, itemId, choice, rows };
    return { rows, emails: [...values.emails], phones: [...values.phones] };
  }

  /** `inline.identityPlan`: the preview rows (values for our iframe only). */
  async plan(port: Port, vaultId: string, itemId: string, choice: PlanChoice): Promise<unknown> {
    const s = this.ports.get(port);
    if (!s) throw new CodeError("no_identity");
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const r = this.rowOf(s, vaultId, itemId);
    s.last = null;
    if (r.sensitive && !this.d.paired()) {
      // D24, standalone: the MP in the popup first (DC-7).
      this.wait(port, s, "plan", r, choice);
      throw new CodeError("reauth_in_popup");
    }
    return this.planFor(s, vaultId, itemId, choice);
  }

  private wait(port: Port, s: PortState, kind: Pending["kind"], r: IdentityRow, choice: PlanChoice): void {
    this.pending.set(s.ctx.tabId, { kind, port, state: s, vaultId: r.vaultId, itemId: r.itemId, title: r.title, choice, until: this.d.now() + PENDING_MS });
  }

  /** `inline.identityFill`: the last preview's rows with a value into that document. */
  async fill(port: Port, vaultId: string, itemId: string, choice: PlanChoice): Promise<{ skipped: number }> {
    const s = this.ports.get(port);
    if (!s) throw new CodeError("no_identity");
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const last = s.last;
    if (!last || last.vaultId !== vaultId || last.itemId !== itemId || last.choice.email !== choice.email || last.choice.phone !== choice.phone) throw new CodeError("no_preview");
    const writes: IdentityWrite[] = last.rows
      .filter((r) => r.value !== null && r.skip === null && !isIdNumberType(r.id))
      .map((r) => ({ field: r.field, id: r.id, value: r.value!, option: r.option }));
    if (writes.length === 0) throw new CodeError("nothing_to_fill");
    const origin = originOf(s.ctx.url);
    if (origin === null) throw new CodeError("no_match");
    const out = await this.deliver(s.ctx, { type: "identity.apply", origin, writes });
    s.last = null;
    return out;
  }

  /** `inline.identityIdFill` (§11.3). */
  async idFill(port: Port, vaultId: string, itemId: string): Promise<unknown> {
    const s = this.ports.get(port);
    if (!s) throw new CodeError("no_identity");
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    if (!isIdNumberType(s.where.id)) throw new CodeError("not_id_field");
    const r = this.rowOf(s, vaultId, itemId);
    if (!this.d.paired()) {
      // Standalone: the MP in the popup, every time.
      this.wait(port, s, "id", r, { email: 0, phone: 0 });
      throw new CodeError("reauth_in_popup");
    }
    return this.deliverId(s, vaultId, itemId);
  }

  private async deliverId(s: PortState, vaultId: string, itemId: string): Promise<unknown> {
    const u = frameUrls(s.ctx.frameId, s.ctx.url, s.ctx.topUrl)!;
    const v = await this.d.vault("identityIdValue", { vaultId, itemId, field: s.where.id, url: u.url, topUrl: u.topUrl }, PROMPT_MS);
    const value = isStr(v, 1024) ? v : isObj(v) && isStr(v["value"], 1024) ? v["value"] : null;
    if (value === null) throw new CodeError("bad_wasm_output");
    if (value === "") throw new CodeError("no_value");
    const origin = originOf(s.ctx.url);
    if (origin === null) throw new CodeError("no_match");
    return this.deliver(s.ctx, { type: "identity.applyOne", origin, id: s.where.id, value });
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
  // Popup

  private async tab(): Promise<{ tabId: number; url: string }> {
    const t = await this.d.activeTab();
    if (!t?.url) throw new CodeError("no_tab_url");
    return { tabId: t.tabId, url: t.url };
  }

  /** `identity.pending`: the step waiting for the MP in this tab, as the popup shows it (no values). */
  async pendingView(): Promise<unknown> {
    const { tabId } = await this.tab();
    const p = this.pending.get(tabId);
    if (!p || p.until < this.d.now() || this.d.sessionState() !== "unlocked") {
      this.pending.delete(tabId);
      return null;
    }
    return { kind: p.kind, title: p.title, host: displayHost(p.state.ctx.url), field: p.kind === "id" ? p.state.where.id : null };
  }

  /** `identity.cancel`. */
  async cancel(): Promise<null> {
    const { tabId } = await this.tab();
    const p = this.pending.get(tabId);
    this.pending.delete(tabId);
    if (p) this.post(p.port, p.kind === "plan" ? { type: "inline.identityPlan", ok: false, error: "cancelled" } : { type: "inline.result", ok: false, error: "cancelled" });
    return null;
  }

  /** `identity.reauth`: the popup's MP for the waiting step; the step then runs. */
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
      // The third wrong MP in a row (P4B-6): the whole vault locks.
      if (errorCode(e) === "reauth_locked") await this.d.lockNow();
      throw e;
    }
    this.pending.delete(tabId);
    if (!this.ports.has(p.port)) throw new CodeError("frame_gone");
    if (p.kind === "plan") {
      try {
        const plan = await this.planFor(p.state, p.vaultId, p.itemId, p.choice);
        this.post(p.port, { type: "inline.identityPlan", ok: true, vault_id: p.vaultId, item_id: p.itemId, ...plan });
      } catch (e) {
        this.post(p.port, { type: "inline.identityPlan", ok: false, error: errorCode(e) });
        throw e;
      }
      return { done: "shown" };
    }
    try {
      await this.deliverId(p.state, p.vaultId, p.itemId);
      this.post(p.port, { type: "inline.result", ok: true });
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

  /** `tab.identities`: the identities for the active tab, if a frame of it has an identity group. */
  async tabIdentities(): Promise<unknown> {
    const tab = await this.tab();
    const frames = this.d.identityFrames(tab.tabId);
    if (frames.length === 0 || this.d.sessionState() !== "unlocked" || !tab.url.startsWith("https:")) return { form: frames.length > 0, identities: [] };
    const top = frames.find((f) => f.frameId === 0) ?? frames[0]!;
    const rows = await this.identities({ tabId: tab.tabId, frameId: top.frameId, documentId: top.documentId, url: top.url, topUrl: top.topUrl });
    return { form: true, identities: rows.map(identityRowWire) };
  }

  /**
   * `tab.identityFill`: asks the frame (the top frame when it has an identity group, else the first one
   * that has) to open the in-page preview on that identity. Never fills by itself (§11.6).
   */
  async open(vaultId: string, itemId: string): Promise<unknown> {
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const tab = await this.tab();
    const frames = this.d.identityFrames(tab.tabId);
    const f = frames.find((x) => x.frameId === 0) ?? frames[0];
    if (!f) throw new CodeError("no_field");
    this.opening = { tabId: tab.tabId, documentId: f.documentId, vaultId, itemId, until: this.d.now() + OPEN_MS };
    const r = await this.d.sendToDocument(tab.tabId, f.documentId, { type: "identity.open" }).catch(() => null);
    const opened = isObj(r) && isObj(r["result"]) && r["result"]["opened"] === true;
    if (!opened) {
      this.opening = null;
      throw new CodeError("no_field");
    }
    return { opened: true };
  }

  /** `content.inlineOpen {identity: true}`: the frame's token for the popup's preview (once). */
  openToken(c: { tabId: number; frameId: number; documentId: string; url: string; topUrl: string | undefined }, issue: (ctx: FrameContext) => string): { token: string } {
    const o = this.opening;
    if (!o || o.tabId !== c.tabId || o.documentId !== c.documentId || o.until < this.d.now() || this.d.sessionState() !== "unlocked") throw new CodeError("no_open");
    this.opening = null;
    return { token: issue({ tabId: c.tabId, frameId: c.frameId, documentId: c.documentId, url: c.url, topUrl: c.topUrl, identity: { vaultId: o.vaultId, itemId: o.itemId } }) };
  }
}
