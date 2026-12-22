// Pending saves (save/update prompt), held only in the offscreen document's memory: never in
// chrome.storage, never in the service worker (crypto §11, DC-23). One entry per tab, dropped after
// 5 min, when the prompt is answered, on lock (`save.wipe`, then the document closes, TM-R19).
//
// Only while unlocked (review A C3): a login submitted while the vault is locked is not kept (no
// offscreen document is created or kept for it), so "lock = no offscreen document" holds literally and
// a page can't tell from a "locked" bar that the vault is locked (P4A-3). The decision
// (new/update/same) is made by the core (`findForSave`, url-matching.md, D7) at capture, and again at
// commit time. An update of a sensitive (D24) item needs the MP: only the popup can commit it, with
// the MP it asked for (P4A-2, review A C6); the in-page bar only points there.
//
// Pure apart from the injected vault calls and timers, so the unit tests run it with fakes.

import { MAX, isSecretBytes } from "../shared/messages.js";
import { CodeError, type RpcHandler } from "../shared/port-rpc.js";
import { hasExactly, isB64Url, isBool, isHttpUrl, isInt, isObj, isStr, type Obj } from "../shared/validate.js";
import { flaggedOf, suppressUpdate } from "../shared/rotation-autofill.js";
import { type SaveDecision, parseSaveDecision } from "../shared/vault-types.js";

/** 5 minutes (BRIEF-P4 save agent). */
export const STASH_TTL_MS = 5 * 60_000;
/** Bounded: one entry per tab, oldest dropped first. */
const MAX_ENTRIES = 32;

/** The vault calls the stash needs (VaultHost's handlers in production). */
export interface StashVault {
  readonly unlocked: () => boolean;
  /** `{url, username, password}` → SaveDecision. */
  readonly findForSave: RpcHandler;
  /** `{url, topUrl}` → MatchResult (only used to find the username of a username-less change form). */
  readonly match: RpcHandler;
  /** `{url, username, password, title, vaultId}` → `{item, deviceState}`. */
  readonly saveLogin: RpcHandler;
  /** `{vaultId, itemId, url, password}` → `{deviceState}`. */
  readonly updatePassword: RpcHandler;
  /** `{url, on}` → `{changed, deviceState}` ("Never here", D115). */
  readonly setNeverSave: RpcHandler;
  /** `{vaultId, itemId, mp}` (D24 re-auth for one use). */
  readonly reauthenticate: RpcHandler;
}

export interface StashDeps {
  readonly vault: StashVault;
  readonly now: () => number;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
  readonly ttlMs?: number;
}

/** What a pending login means here: `never` (D115) became `same`, or `new` for a generated password. */
type Decision = Exclude<SaveDecision, { readonly action: "never" }>;

interface Entry {
  readonly url: string;
  readonly host: string;
  username: string;
  readonly password: string;
  readonly generated: boolean;
  /**
   * The password came from the generator, also when the site's form was submitted since. The owner made
   * it here, so the "Never here" list doesn't stop the offer: it would be lost (D115).
   */
  readonly made: boolean;
  /** Captured in the tab's top frame (item icons: only a top-level page offers its favicon). */
  readonly top: boolean;
  decision: Decision | null;
  readonly expires: number;
  readonly timer: unknown;
}

/** What the prompt shows. No secrets. `sensitive`: an update of a D24 item, popup + MP only. */
export interface PendingView {
  readonly host: string;
  readonly username: string;
  readonly action: "new" | "update";
  readonly generated: boolean;
  readonly sensitive: boolean;
}

/**
 * `icon` (data-model §17): the saved/updated login and the top-level page it was saved on, for the
 * worker's favicon capture; null when the capture wasn't in the top frame or the item is unknown.
 */
export type CommitResult =
  | { readonly done: "saved" | "updated"; readonly deviceState: unknown; readonly icon: IconTarget | null; readonly host: string }
  | { readonly done: "same" };

export interface IconTarget {
  readonly vaultId: string;
  readonly itemId: string;
  readonly pageUrl: string;
}

function params(v: unknown, keys: readonly string[]): Obj {
  if (!isObj(v) || !hasExactly(v, keys)) throw new CodeError("bad_request");
  return v;
}

function tabId(v: unknown): number {
  if (!isInt(v, 0, 2 ** 31)) throw new CodeError("bad_request");
  return v;
}

/** The host as the prompt shows it: the URL parser's hostname, i.e. punycode for IDNs. */
export function displayHost(url: string): string {
  return new URL(url).hostname;
}

export class SaveStash {
  private readonly entries = new Map<number, Entry>();
  private readonly ttl: number;

  constructor(private readonly d: StashDeps) {
    this.ttl = d.ttlMs ?? STASH_TTL_MS;
  }

  get size(): number {
    this.sweep();
    return this.entries.size;
  }

  private sweep(): void {
    const t = this.d.now();
    for (const [k, e] of this.entries) if (e.expires <= t) this.drop(k);
  }

  drop(tab: number): void {
    const e = this.entries.get(tab);
    if (!e) return;
    this.d.clearTimer(e.timer);
    this.entries.delete(tab);
  }

  /** Drops everything (lock; the document closing does the same). */
  wipe(): void {
    for (const k of [...this.entries.keys()]) this.drop(k);
  }

  private live(tab: number): Entry | null {
    this.sweep();
    return this.entries.get(tab) ?? null;
  }

  /** Asks the core what this login means; fills in the username of a username-less change form. */
  private async decide(e: Entry): Promise<Decision> {
    if (e.username === "" && !e.generated) {
      // A change-password form often has no username field: if exactly one login with a username
      // matches the page, that's the account (the core picks the matches).
      const m = await this.d.vault.match({ url: e.url, topUrl: null });
      const matches = isObj(m) && Array.isArray(m["matches"]) ? m["matches"] : [];
      const named = matches.filter((x): x is Obj => isObj(x) && isStr(x["username"], MAX.username, 1));
      const names = new Set(named.map((x) => x["username"] as string));
      if (names.size === 1) e.username = [...names][0]!;
    }
    const r = await this.d.vault.findForSave({ url: e.url, username: e.username, password: e.password });
    // VaultHost already validated it; re-check the shape here (TM-R27).
    const d = isObj(r) ? parseSaveDecision(JSON.stringify(r)) : null;
    if (!d) throw new CodeError("bad_wasm_output");
    if (d.action === "never") return { action: e.made ? "new" : "same" };
    if (d.action === "update") {
      // rotation-agent §2.6 last paragraph (Phase 6): no "Update password?" for an item being rotated,
      // so the prompt doesn't race the rotation flow. Treated like `same`: no bar, nothing pending.
      // The match result was validated by VaultHost / the paired mapping already.
      if (suppressUpdate(d, flaggedOf(await this.d.vault.match({ url: e.url, topUrl: null })))) return { action: "same" };
    }
    return d;
  }

  /**
   * Records a submitted (or generated) login for a tab, replacing what the tab had. Returns the
   * action the prompt should offer; `same` = nothing to do and nothing stashed.
   */
  async capture(tab: number, url: string, username: string, password: string, generated: boolean, top = false): Promise<{ action: PendingView["action"] | "same" }> {
    if (!isHttpUrl(url) || !isStr(username, MAX.username) || !isStr(password, MAX.password, 1)) throw new CodeError("bad_request");
    const before = this.live(tab);
    const made = generated || (before !== null && before.made && before.password === password);
    this.drop(tab);
    // C3: nothing is kept while locked.
    if (!this.d.vault.unlocked()) throw new CodeError("locked");
    const timer = this.d.setTimer(() => this.drop(tab), this.ttl);
    const e: Entry = { url, host: displayHost(url), username, password, generated, made, top, decision: null, expires: this.d.now() + this.ttl, timer };
    this.entries.set(tab, e);
    while (this.entries.size > MAX_ENTRIES) {
      const first = this.entries.keys().next();
      if (first.done) break;
      this.drop(first.value);
    }
    try {
      e.decision = await this.decide(e);
    } catch (err) {
      this.drop(tab);
      throw err;
    }
    if (e.decision.action === "same") {
      this.drop(tab);
      return { action: "same" };
    }
    return { action: e.decision.action };
  }

  /** The tab's pending save. Null = nothing. */
  async peek(tab: number): Promise<PendingView | null> {
    const e = this.live(tab);
    if (!e) return null;
    if (!this.d.vault.unlocked()) {
      this.wipe();
      return null;
    }
    if (e.decision === null) {
      try {
        e.decision = await this.decide(e);
      } catch (err) {
        this.drop(tab);
        throw err;
      }
    }
    if (e.decision.action === "same") {
      this.drop(tab);
      return null;
    }
    return {
      host: e.host,
      username: e.username,
      action: e.decision.action,
      generated: e.generated,
      sensitive: e.decision.action === "update" && e.decision.sensitive === true,
    };
  }

  /**
   * The owner's "Save" (`expect` new) or "Update" (`expect` update). The decision is made again
   * first: if it changed since the prompt was shown (a sync, another device), nothing is written and
   * `save_changed` tells the prompt to show the new state. A sensitive (D24) item is updated only
   * with `mp` (the popup's re-prompt); without it `reauth_required`, and nothing is written.
   * `as_new` (D115, "Save as new" on an update prompt): a second login whatever the match says; it
   * changes nothing of the saved one, so a sensitive one needs no MP either.
   */
  async commit(tab: number, expect: "new" | "update" | "as_new", mp: number[] | null = null, vaultId: string | null = null): Promise<CommitResult> {
    const e = this.live(tab);
    if (!e) throw new CodeError("no_pending_save");
    if (!this.d.vault.unlocked()) throw new CodeError("locked");
    const d = await this.decide(e);
    e.decision = d;
    if (d.action === "same") {
      this.drop(tab);
      return { done: "same" };
    }
    if (expect !== "as_new" && d.action !== expect) throw new CodeError("save_changed");
    if (d.action !== "update" || expect === "as_new") {
      // vaultId null = the account's only writable vault; `vault_choice_required` asks the popup (P4B-5).
      const r = await this.d.vault.saveLogin({ url: e.url, username: e.username, password: e.password, title: null, vaultId });
      this.drop(tab);
      const item = isObj(r) && isObj(r["item"]) ? r["item"] : null;
      const icon = e.top && item && isB64Url(item["vault_id"], 64) && isB64Url(item["item_id"], 64) ? { vaultId: item["vault_id"], itemId: item["item_id"], pageUrl: e.url } : null;
      return { done: "saved", deviceState: isObj(r) ? r["deviceState"] : undefined, icon, host: e.host };
    }
    if (d.sensitive === true) {
      if (mp === null) throw new CodeError("reauth_required");
      await this.d.vault.reauthenticate({ vaultId: d.vault_id, itemId: d.item_id, mp });
    }
    const r = await this.d.vault.updatePassword({ vaultId: d.vault_id, itemId: d.item_id, url: e.url, password: e.password });
    this.drop(tab);
    return { done: "updated", deviceState: isObj(r) ? r["deviceState"] : undefined, icon: e.top ? { vaultId: d.vault_id, itemId: d.item_id, pageUrl: e.url } : null, host: e.host };
  }

  /** "Never here" (D115): the pending login's host goes on the account's list; the login is dropped. */
  async never(tab: number): Promise<{ deviceState: unknown }> {
    const e = this.live(tab);
    if (!e) throw new CodeError("no_pending_save");
    if (!this.d.vault.unlocked()) throw new CodeError("locked");
    const r = await this.d.vault.setNeverSave({ url: e.url, on: true });
    this.drop(tab);
    return { deviceState: isObj(r) && r["changed"] === true ? r["deviceState"] : null };
  }

  /** RPC handlers for the service worker (`save.*`). */
  readonly handlers: Readonly<Record<string, RpcHandler>> = {
    "save.capture": async (p) => {
      // `top` (item icons): the capture came from the tab's top frame; absent = false.
      const o = isObj(p) && "top" in p ? params(p, ["tabId", "url", "username", "password", "generated", "top"]) : params(p, ["tabId", "url", "username", "password", "generated"]);
      if (!isBool(o["generated"]) || ("top" in o && !isBool(o["top"]))) throw new CodeError("bad_request");
      return this.capture(tabId(o["tabId"]), o["url"] as string, o["username"] as string, o["password"] as string, o["generated"], o["top"] === true);
    },
    "save.peek": async (p) => this.peek(tabId(params(p, ["tabId"])["tabId"])),
    "save.commit": async (p) => {
      const o = params(p, ["tabId", "expect", "mp", "vaultId"]);
      if (o["expect"] !== "new" && o["expect"] !== "update" && o["expect"] !== "as_new") throw new CodeError("bad_request");
      const mp = o["mp"];
      if (mp !== null && !isSecretBytes(mp, MAX.mpBytes)) throw new CodeError("bad_request");
      const vaultId = o["vaultId"];
      if (vaultId !== null && !isB64Url(vaultId, 64)) throw new CodeError("bad_request");
      return this.commit(tabId(o["tabId"]), o["expect"], mp, vaultId);
    },
    "save.never": async (p) => this.never(tabId(params(p, ["tabId"])["tabId"])),
    "save.dismiss": async (p) => {
      this.drop(tabId(params(p, ["tabId"])["tabId"]));
      return null;
    },
    "save.count": async (p) => {
      params(p, []);
      return this.size;
    },
    "save.wipe": async (p) => {
      params(p, []);
      this.wipe();
      return null;
    },
  };
}

/**
 * D65 paired mode: no VaultSession here; the stash's vault calls go back to the service worker, which
 * runs them against the desktop app. The pending login itself still stays only in this document.
 */
export interface PairedBridge {
  /** The worker said the paired vault is unlocked (`paired.state`). */
  readonly unlocked: () => boolean;
  readonly call: (method: string, params: unknown) => Promise<unknown>;
}

/** The stash over a VaultHost's handlers (offscreen/index.ts registers `save.*` with this). */
export function stashForHost(host: { readonly unlocked: boolean; readonly handlers: Readonly<Record<string, RpcHandler>> }, paired?: PairedBridge): SaveStash {
  const h =
    (name: string): RpcHandler =>
    (p) =>
      !host.unlocked && paired?.unlocked() ? paired.call(name, p) : host.handlers[name]!(p);
  return new SaveStash({
    vault: {
      unlocked: () => host.unlocked || (paired?.unlocked() ?? false),
      findForSave: h("findForSave"),
      match: h("match"),
      saveLogin: h("saveLogin"),
      updatePassword: h("updatePassword"),
      setNeverSave: h("setNeverSave"),
      reauthenticate: h("reauthenticate"),
    },
    now: () => Date.now(),
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
  });
}
