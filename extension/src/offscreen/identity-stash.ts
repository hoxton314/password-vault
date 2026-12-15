// F3 pending identity saves (docs/spec/form-fill.md §11.7, D70: never silent), held only in the
// offscreen document's memory like the login stash (save-stash.ts): one entry per tab, dropped after
// 5 min, when the bar or the popup answers, and on lock (the document closes, TM-R19). Nothing is kept
// while locked (review A C3).
//
// The capture is the core's (`identityCapture`: never an ID number, a password or a card), and so is
// the offer (`identitySaveOffer`: no offer when nothing is new, "Update <identity>" when an identity
// has the same address, name or e-mail, else "Save address"). The bar and the popup show the offer;
// only their explicit answer writes.

import { MAX, isSecretBytes } from "../shared/messages.js";
import { CodeError, type RpcHandler } from "../shared/port-rpc.js";
import { type Captured, type SaveOffer, isCountryCode, parseAccepted, parseCaptured, parseSaveOffer, parseTyped } from "../shared/identity.js";
import { hasExactly, isB64Url, isHttpUrl, isInt, isObj, type Obj } from "../shared/validate.js";

export const ID_STASH_TTL_MS = 5 * 60_000;
const MAX_ENTRIES = 32;

export interface IdStashVault {
  readonly unlocked: () => boolean;
  /** Paired (D65): the daemon prompts for a sensitive update itself; no MP here. */
  readonly paired: () => boolean;
  readonly identityCapture: RpcHandler;
  readonly identitySaveOffer: RpcHandler;
  readonly saveIdentity: RpcHandler;
  readonly updateIdentity: RpcHandler;
  readonly reauthenticate: RpcHandler;
}

export interface IdStashDeps {
  readonly vault: IdStashVault;
  readonly now: () => number;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
}

interface Entry {
  readonly url: string;
  readonly topUrl: string | null;
  readonly host: string;
  readonly captured: Captured;
  offer: SaveOffer;
  readonly timer: unknown;
  readonly expires: number;
}

/** What the bar and the popup show (the owner's own values, in extension-origin UI only). */
export interface IdPendingView {
  readonly host: string;
  readonly kind: "new" | "update";
  readonly new_title: string;
  readonly needs_country: boolean;
  /** One line each: the name, the address, the e-mail and the phone of the capture. */
  readonly summary: { readonly name: string; readonly address: string; readonly email: string; readonly phone: string };
  readonly update: { readonly title: string; readonly sensitive: boolean; readonly changes: ReadonlyArray<{ key: string; mode: string; old: string | null; new: string }> } | null;
}

function params(v: unknown, keys: readonly string[]): Obj {
  if (!isObj(v) || !hasExactly(v, keys)) throw new CodeError("bad_request");
  return v;
}

function tabId(v: unknown): number {
  if (!isInt(v, 0, 2 ** 31)) throw new CodeError("bad_request");
  return v;
}

function summary(c: Captured): IdPendingView["summary"] {
  const name = `${c["given_name"] ?? ""} ${c["family_name"] ?? ""}`.trim();
  const line = [c["line1"], c["line2"]].filter((x) => x).join(", ");
  const address = [line, `${c["postal_code"] ?? ""} ${c["city"] ?? ""}`.trim()].filter((x) => x).join(", ");
  return { name, address, email: c["email"] ?? "", phone: c["phone"] ?? "" };
}

export class IdentityStash {
  private readonly entries = new Map<number, Entry>();

  constructor(private readonly d: IdStashDeps) {}

  drop(tab: number): void {
    const e = this.entries.get(tab);
    if (!e) return;
    this.d.clearTimer(e.timer);
    this.entries.delete(tab);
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

  private async offer(c: Captured, url: string, topUrl: string | null): Promise<SaveOffer> {
    const o = parseSaveOffer(await this.d.vault.identitySaveOffer({ captured: c, url, topUrl }));
    if (!o) throw new CodeError("bad_wasm_output");
    return o;
  }

  /** A submitted identity group: the core's capture and offer; kept only when there is something to offer. */
  async capture(tab: number, url: string, topUrl: string | null, record: Obj, group: number, typed: unknown): Promise<{ kind: string }> {
    this.drop(tab);
    if (!this.d.vault.unlocked()) throw new CodeError("locked");
    const t = parseTyped(typed);
    if (!t) throw new CodeError("bad_request");
    const c = parseCaptured(await this.d.vault.identityCapture({ record, group, typed: t }));
    if (!c) return { kind: "none" };
    const o = await this.offer(c, url, topUrl);
    if (o.kind === "none") return { kind: "none" };
    const timer = this.d.setTimer(() => this.drop(tab), ID_STASH_TTL_MS);
    // The bar shows in the tab's top frame (any frame may capture, §11.6–11.7): its host is the top page's.
    this.entries.set(tab, { url, topUrl, host: new URL(topUrl ?? url).hostname, captured: c, offer: o, timer, expires: this.d.now() + ID_STASH_TTL_MS });
    while (this.entries.size > MAX_ENTRIES) {
      const first = this.entries.keys().next();
      if (first.done) break;
      this.drop(first.value);
    }
    return { kind: o.kind };
  }

  peek(tab: number): IdPendingView | null {
    const e = this.live(tab);
    if (!e || e.offer.kind === "none") return null;
    const u = e.offer.update;
    return {
      host: e.host,
      kind: e.offer.kind,
      new_title: e.offer.newTitle,
      needs_country: e.offer.needsCountry,
      summary: summary(e.captured),
      update: u ? { title: u.title, sensitive: u.sensitive && !this.d.vault.paired(), changes: u.changes.map((c) => ({ key: c.key, mode: c.mode, old: c.old, new: c.new })) } : null,
    };
  }

  /**
   * The owner's answer: "Save address" / "Save as new" (`new`) or "Update <identity>" (`update`, the
   * changes kept ticked). The offer is asked again first; if it changed (a sync, another device),
   * nothing is written and `save_changed` tells the UI to show the new one.
   */
  async commit(tab: number, action: "new" | "update", accepted: string[], country: string | null, mp: number[] | null, vaultId: string | null): Promise<{ done: "saved" | "updated"; deviceState: unknown }> {
    const e = this.live(tab);
    if (!e) throw new CodeError("no_pending_save");
    const c: Captured = country !== null && (e.captured["country"] ?? "") === "" ? { ...e.captured, country } : e.captured;
    if ((c["country"] ?? "") === "") throw new CodeError("country_required");
    if (action === "new") {
      const r = await this.d.vault.saveIdentity({ captured: c, url: e.url, topUrl: e.topUrl, title: e.offer.newTitle || null, vaultId });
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
      // D24, standalone: only the popup commits it, with the MP it asked for (P4A-2).
      if (mp === null) throw new CodeError("reauth_required");
      await this.d.vault.reauthenticate({ vaultId: u.vaultId, itemId: u.itemId, mp });
    }
    const r = await this.d.vault.updateIdentity({ vaultId: u.vaultId, itemId: u.itemId, captured: c, url: e.url, topUrl: e.topUrl, accepted });
    this.drop(tab);
    return { done: "updated", deviceState: isObj(r) ? r["deviceState"] : undefined };
  }

  readonly handlers: Readonly<Record<string, RpcHandler>> = {
    "idsave.capture": async (p) => {
      const o = params(p, ["tabId", "url", "topUrl", "record", "group", "typed"]);
      if (!isHttpUrl(o["url"]) || !(o["topUrl"] === null || isHttpUrl(o["topUrl"])) || !isObj(o["record"]) || !isInt(o["group"], 0, 49)) throw new CodeError("bad_request");
      return this.capture(tabId(o["tabId"]), o["url"], o["topUrl"] as string | null, o["record"], o["group"], o["typed"]);
    },
    "idsave.peek": async (p) => this.peek(tabId(params(p, ["tabId"])["tabId"])),
    "idsave.commit": async (p) => {
      const o = params(p, ["tabId", "action", "accepted", "country", "mp", "vaultId"]);
      const accepted = parseAccepted(o["accepted"]);
      if ((o["action"] !== "new" && o["action"] !== "update") || !accepted) throw new CodeError("bad_request");
      if (o["country"] !== null && !isCountryCode(o["country"])) throw new CodeError("bad_request");
      if (o["mp"] !== null && !isSecretBytes(o["mp"], MAX.mpBytes)) throw new CodeError("bad_request");
      if (o["vaultId"] !== null && !isB64Url(o["vaultId"], 64)) throw new CodeError("bad_request");
      return this.commit(tabId(o["tabId"]), o["action"], accepted, o["country"] as string | null, o["mp"] as number[] | null, o["vaultId"] as string | null);
    },
    "idsave.dismiss": async (p) => {
      this.drop(tabId(params(p, ["tabId"])["tabId"]));
      return null;
    },
  };
}

/** The identity stash over the VaultHost's handlers; paired, its vault calls go through the worker. */
export function idStashForHost(
  host: { readonly unlocked: boolean; readonly handlers: Readonly<Record<string, RpcHandler>> },
  paired: { readonly unlocked: () => boolean; readonly call: (method: string, params: unknown) => Promise<unknown> },
): IdentityStash {
  const isPaired = (): boolean => !host.unlocked && paired.unlocked();
  const h =
    (name: string): RpcHandler =>
    (p) =>
      isPaired() ? paired.call(name, p) : host.handlers[name]!(p);
  return new IdentityStash({
    vault: {
      unlocked: () => host.unlocked || paired.unlocked(),
      paired: isPaired,
      // Pure: the offscreen document's own WASM in either mode.
      identityCapture: (p) => host.handlers["identityCapture"]!(p),
      identitySaveOffer: h("identitySaveOffer"),
      saveIdentity: h("saveIdentity"),
      updateIdentity: h("updateIdentity"),
      reauthenticate: h("reauthenticate"),
    },
    now: () => Date.now(),
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
  });
}
