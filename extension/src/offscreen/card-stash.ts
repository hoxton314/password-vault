// F4 pending card saves (docs/spec/form-fill.md §12.7, D70: never silent), held only in the offscreen
// document's memory like the login and identity stashes: one entry per tab, dropped after 5 min, when
// the bar or the popup answers, and on lock (the document closes, TM-R19). Nothing is kept while locked
// (review A C3). The entry holds the card number (and a typed CVC) until then; it never leaves this
// document except in the write the owner asks for, and nothing about it is logged.
//
// The capture is the core's (`cardCapture`: a typed number passing Luhn plus an expiry), and so is the
// offer (`cardSaveOffer`: dedup by number; no offer when nothing is new, "Update <card>" when the number
// is known, else "Save card"). The CVC is written only when the owner ticks "Also save the security code".

import { MAX, isSecretBytes } from "../shared/messages.js";
import { CodeError, type RpcHandler } from "../shared/port-rpc.js";
import { parseTyped } from "../shared/identity.js";
import { type CardCaptured, type CardPendingView, type CardSaveOffer, expiryText, maskedCard, parseCardAccepted, parseCardCaptured, parseCardSaveOffer } from "../shared/card.js";
import { hasExactly, isB64Url, isHttpUrl, isInt, isObj, type Obj } from "../shared/validate.js";

export const CARD_STASH_TTL_MS = 5 * 60_000;
const MAX_ENTRIES = 32;

export interface CardStashVault {
  readonly unlocked: () => boolean;
  readonly paired: () => boolean;
  readonly cardCapture: RpcHandler;
  readonly cardSaveOffer: RpcHandler;
  readonly saveCard: RpcHandler;
  readonly updateCard: RpcHandler;
  readonly reauthenticate: RpcHandler;
}

export interface CardStashDeps {
  readonly vault: CardStashVault;
  readonly now: () => number;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
}

interface Entry {
  readonly url: string;
  readonly topUrl: string | null;
  readonly host: string;
  captured: CardCaptured;
  offer: CardSaveOffer;
  readonly timer: unknown;
  readonly expires: number;
}

function params(v: unknown, keys: readonly string[]): Obj {
  if (!isObj(v) || !hasExactly(v, keys)) throw new CodeError("bad_request");
  return v;
}

function tabId(v: unknown): number {
  if (!isInt(v, 0, 2 ** 31)) throw new CodeError("bad_request");
  return v;
}

export class CardStash {
  private readonly entries = new Map<number, Entry>();

  constructor(private readonly d: CardStashDeps) {}

  drop(tab: number): void {
    const e = this.entries.get(tab);
    if (!e) return;
    this.d.clearTimer(e.timer);
    this.entries.delete(tab);
    // Best effort: overwrite the number in the dropped entry's object.
    e.captured = { number: "", exp_month: 1, exp_year: 2000, cardholder: "", cvv: "", brand: "" };
  }

  wipe(): void {
    for (const k of [...this.entries.keys()]) this.drop(k);
  }

  get size(): number {
    return this.entries.size;
  }

  private live(tab: number): Entry | null {
    const e = this.entries.get(tab);
    if (!e) return null;
    if (e.expires <= this.d.now() || !this.d.vault.unlocked()) {
      this.drop(tab);
      return null;
    }
    return e;
  }

  private async offer(c: CardCaptured, url: string, topUrl: string | null): Promise<CardSaveOffer> {
    const o = parseCardSaveOffer(await this.d.vault.cardSaveOffer({ captured: c, url, topUrl }));
    if (!o) throw new CodeError("bad_wasm_output");
    return o;
  }

  /** A submitted card group: the core's capture and offer; kept only when there is something to offer. */
  async capture(tab: number, url: string, topUrl: string | null, record: Obj, group: number, typed: unknown): Promise<{ kind: string }> {
    this.drop(tab);
    if (!this.d.vault.unlocked()) throw new CodeError("locked");
    const t = parseTyped(typed);
    if (!t) throw new CodeError("bad_request");
    const c = parseCardCaptured(await this.d.vault.cardCapture({ record, group, typed: t }));
    if (!c) return { kind: "none" };
    const o = await this.offer(c, url, topUrl);
    if (o.kind === "none") return { kind: "none" };
    const timer = this.d.setTimer(() => this.drop(tab), CARD_STASH_TTL_MS);
    this.entries.set(tab, { url, topUrl, host: new URL(topUrl ?? url).hostname, captured: c, offer: o, timer, expires: this.d.now() + CARD_STASH_TTL_MS });
    while (this.entries.size > MAX_ENTRIES) {
      const first = this.entries.keys().next();
      if (first.done) break;
      this.drop(first.value);
    }
    return { kind: o.kind };
  }

  /** What the bar and the popup show: brand •••• last4, expiry, holder; never the number or the CVC. */
  peek(tab: number): CardPendingView | null {
    const e = this.live(tab);
    if (!e || e.offer.kind === "none") return null;
    const c = e.captured;
    const u = e.offer.update;
    return {
      host: e.host,
      kind: e.offer.kind,
      new_title: e.offer.newTitle,
      has_cvv: e.offer.hasCvv,
      summary: { card: maskedCard(c.brand, c.number.slice(-4)), expiry: expiryText(c.exp_month, c.exp_year), holder: c.cardholder },
      update: u ? { title: u.title, sensitive: u.sensitive && !this.d.vault.paired(), changes: u.changes.map((x) => ({ key: x.key, mode: x.mode, old: x.old, new: x.new, ticked: x.ticked })) } : null,
    };
  }

  /**
   * The owner's answer: "Save card" (`new`, with or without the CVC) or "Update <card>" (`update`, the
   * changes kept ticked; `cvv` among them only when ticked). The offer is asked again first; if it
   * changed, nothing is written and `save_changed` tells the UI to show the new one.
   */
  async commit(tab: number, action: "new" | "update", accepted: string[], saveCvv: boolean, mp: number[] | null, vaultId: string | null): Promise<{ done: "saved" | "updated"; deviceState: unknown }> {
    const e = this.live(tab);
    if (!e) throw new CodeError("no_pending_save");
    if (action === "new") {
      const r = await this.d.vault.saveCard({ captured: e.captured, url: e.url, topUrl: e.topUrl, saveCvv, vaultId });
      this.drop(tab);
      return { done: "saved", deviceState: isObj(r) ? r["deviceState"] : undefined };
    }
    const now = await this.offer(e.captured, e.url, e.topUrl);
    const u = now.update;
    const was = e.offer.update;
    if (now.kind !== "update" || !u || !was || u.vaultId !== was.vaultId || u.itemId !== was.itemId) {
      e.offer = now;
      throw new CodeError("save_changed");
    }
    if (accepted.length === 0) throw new CodeError("nothing_to_save");
    if (u.sensitive && !this.d.vault.paired()) {
      if (mp === null) throw new CodeError("reauth_required");
      await this.d.vault.reauthenticate({ vaultId: u.vaultId, itemId: u.itemId, mp });
    }
    const r = await this.d.vault.updateCard({ vaultId: u.vaultId, itemId: u.itemId, captured: e.captured, url: e.url, topUrl: e.topUrl, accepted });
    this.drop(tab);
    return { done: "updated", deviceState: isObj(r) ? r["deviceState"] : undefined };
  }

  readonly handlers: Readonly<Record<string, RpcHandler>> = {
    "cardsave.capture": async (p) => {
      const o = params(p, ["tabId", "url", "topUrl", "record", "group", "typed"]);
      if (!isHttpUrl(o["url"]) || !(o["topUrl"] === null || isHttpUrl(o["topUrl"])) || !isObj(o["record"]) || !isInt(o["group"], 0, 49)) throw new CodeError("bad_request");
      return this.capture(tabId(o["tabId"]), o["url"], o["topUrl"] as string | null, o["record"], o["group"], o["typed"]);
    },
    "cardsave.peek": async (p) => this.peek(tabId(params(p, ["tabId"])["tabId"])),
    "cardsave.commit": async (p) => {
      const o = params(p, ["tabId", "action", "accepted", "saveCvv", "mp", "vaultId"]);
      const accepted = parseCardAccepted(o["accepted"]);
      if ((o["action"] !== "new" && o["action"] !== "update") || !accepted || typeof o["saveCvv"] !== "boolean") throw new CodeError("bad_request");
      if (o["mp"] !== null && !isSecretBytes(o["mp"], MAX.mpBytes)) throw new CodeError("bad_request");
      if (o["vaultId"] !== null && !isB64Url(o["vaultId"], 64)) throw new CodeError("bad_request");
      return this.commit(tabId(o["tabId"]), o["action"], accepted, o["saveCvv"], o["mp"] as number[] | null, o["vaultId"] as string | null);
    },
    "cardsave.dismiss": async (p) => {
      this.drop(tabId(params(p, ["tabId"])["tabId"]));
      return null;
    },
  };
}

/** The card stash over the VaultHost's handlers; paired, its vault calls go through the worker. */
export function cardStashForHost(
  host: { readonly unlocked: boolean; readonly handlers: Readonly<Record<string, RpcHandler>> },
  paired: { readonly unlocked: () => boolean; readonly call: (method: string, params: unknown) => Promise<unknown> },
): CardStash {
  const isPaired = (): boolean => !host.unlocked && paired.unlocked();
  const h =
    (name: string): RpcHandler =>
    (p) =>
      isPaired() ? paired.call(name, p) : host.handlers[name]!(p);
  return new CardStash({
    vault: {
      unlocked: () => host.unlocked || paired.unlocked(),
      paired: isPaired,
      cardCapture: (p) => host.handlers["cardCapture"]!(p),
      cardSaveOffer: h("cardSaveOffer"),
      saveCard: h("saveCard"),
      updateCard: h("updateCard"),
      reauthenticate: h("reauthenticate"),
    },
    now: () => Date.now(),
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
  });
}
