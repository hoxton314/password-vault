// Pure rules of the fill feature (url-matching §7.1, §8; TM-R25; DC-7, DC-8; D24, D49). No browser
// APIs, so the unit tests run them directly.

import { type FillWhich, fillChoices } from "../shared/rotation-autofill.js";
import type { MatchEntry, MatchResult } from "../shared/vault-types.js";

/**
 * Whether a match may be offered in the page (the inline iframe): no flag at all (not copy_only, not a
 * cross-origin frame even when allowed, not an http page, …) and not sensitive (D24). Everything else is
 * the toolbar popup's (DC-7: "fills for D24 items and anything flagged go through the toolbar popup
 * only"; url-matching §8 "What the clients may do with results"). Siblings are never in `matches`.
 */
export function isInlineEligible(m: MatchEntry): boolean {
  if (m.sensitive) return false;
  for (const v of Object.values(m.flags)) if (v === true) return false;
  return true;
}

/** What the inline iframe gets: title and username only, no flags, no ids of anything it can't fill. */
export interface InlineRow {
  readonly vault_id: string;
  readonly item_id: string;
  readonly title: string;
  readonly username: string | null;
  /**
   * Phase 6: only on the two rows of an item whose password change is unconfirmed ("Current" / "New
   * (unconfirmed)", rotation-agent §2.6 step 8); absent on every other row.
   */
  readonly which?: FillWhich;
}

export function inlineRows(r: MatchResult): InlineRow[] {
  return r.matches.filter(isInlineEligible).flatMap((m) => {
    const row = { vault_id: m.vault_id, item_id: m.item_id, title: m.title, username: m.username };
    const choices = fillChoices(m);
    return choices.length > 1 ? choices.map((which) => ({ ...row, which })) : [row];
  });
}

/**
 * Phase 6: whether `which` may be filled for this match. The candidate only for an item shown as
 * unconfirmed (the rotation's own fill is the side panel's `rotation_fill_values`, M1); the backend
 * checks again that a candidate exists (`no_candidate`).
 */
export function whichOffered(m: MatchEntry, which: FillWhich): boolean {
  return fillChoices(m).includes(which);
}

export function findEligible(r: MatchResult, vaultId: string, itemId: string): MatchEntry | null {
  return r.matches.find((m) => m.vault_id === vaultId && m.item_id === itemId && isInlineEligible(m)) ?? null;
}

/** The (url, topUrl) pair for the core: topUrl null = the top frame. Null when a subframe has no top URL. */
export function frameUrls(frameId: number, url: string, topUrl: string | undefined): { url: string; topUrl: string | null } | null {
  if (frameId === 0) return { url, topUrl: null };
  if (topUrl === undefined) return null;
  return { url, topUrl };
}

/** How long after a login fill the TOTP code is offered in that tab (PLAN §4 OTP: "right after"). */
export const OTP_OFFER_MS = 120_000;

export interface PendingOtp {
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  readonly until: number;
}

/**
 * The TOTP offer for a frame: a login fill of an item with TOTP happened in this tab within
 * OTP_OFFER_MS, the frame has an OTP field, and the item is still a plain match for this frame (the code
 * goes to the same site the password went to, never elsewhere).
 */
export function otpOffer(p: PendingOtp | undefined, frameHasOtp: boolean, r: MatchResult | null, now: number): PendingOtp | null {
  if (!p || !frameHasOtp || r === null || now > p.until) return null;
  return findEligible(r, p.vaultId, p.itemId) ? p : null;
}

/**
 * TM-R25 manual fill (a search result on a host it doesn't match): only into the top frame of an https
 * page, so an https login never lands on an http page (D39) and never in a frame.
 */
export function manualFillAllowed(frameId: number, url: string): boolean {
  if (frameId !== 0) return false;
  try {
    return new URL(url).protocol === "https:";
  } catch {
    return false;
  }
}

/** `scheme://host[:port]` of an http(s) URL, or null. */
export function originOf(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:" ? u.origin : null;
  } catch {
    return null;
  }
}

/** The host as the browser shows it in a URL: IDNs in punycode (TM-R25). */
export function displayHost(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

interface AckWait {
  readonly documentId: string;
  readonly resolve: (result: string) => void;
  readonly timer: unknown;
}

/**
 * DC-8: a fill counts only when the document it was addressed to acknowledges it. `expect` registers a
 * fill id for one documentId; `ack` resolves it only if the sender's browser-set documentId matches.
 */
export class AckWaiter {
  private readonly open = new Map<string, AckWait>();

  constructor(
    private readonly setTimer: (fn: () => void, ms: number) => unknown,
    private readonly clearTimer: (t: unknown) => void,
  ) {}

  expect(fillId: string, documentId: string, timeoutMs: number): Promise<string> {
    return new Promise((resolve) => {
      const timer = this.setTimer(() => {
        this.open.delete(fillId);
        resolve("fill_unconfirmed");
      }, timeoutMs);
      this.open.set(fillId, { documentId, resolve, timer });
    });
  }

  /** True if the ack was accepted. An ack from another document is ignored (the wait goes on). */
  ack(fillId: string, senderDocumentId: string, result: string): boolean {
    const w = this.open.get(fillId);
    if (!w || w.documentId !== senderDocumentId) return false;
    this.open.delete(fillId);
    this.clearTimer(w.timer);
    w.resolve(result);
    return true;
  }

  cancel(fillId: string, result: string): void {
    const w = this.open.get(fillId);
    if (!w) return;
    this.open.delete(fillId);
    this.clearTimer(w.timer);
    w.resolve(result);
  }
}

/** A frame that reported login/OTP fields (browser-set data only). */
export interface FrameEntry {
  readonly tabId: number;
  readonly frameId: number;
  readonly documentId: string;
  readonly url: string;
  readonly topUrl: string | undefined;
  readonly login: boolean;
  readonly otp: boolean;
  /** F1: the frame's login is an identifier-only step; its fills carry no password (form-fill.md §7.1). */
  readonly usernameOnly?: boolean;
  /** F3: the frame has an identity group (form-fill.md §11.5). */
  readonly identity?: boolean;
  /** F4: the card types of the frame's card groups (form-fill.md §12.2). */
  readonly card?: readonly string[];
  readonly seen: number;
}

/** Per tab, the latest document per frame. */
export class FrameRegistry {
  private readonly tabs = new Map<number, Map<number, FrameEntry>>();

  put(e: FrameEntry): void {
    let t = this.tabs.get(e.tabId);
    if (!t) {
      t = new Map();
      this.tabs.set(e.tabId, t);
    }
    if (e.frameId === 0) {
      // A new top document: subframes of the old one are gone.
      const old = t.get(0);
      if (old && old.documentId !== e.documentId) t.clear();
    }
    t.set(e.frameId, e);
    if (this.tabs.size > 256) {
      const first = this.tabs.keys().next();
      if (!first.done) this.tabs.delete(first.value);
    }
  }

  clearTab(tabId: number): void {
    this.tabs.delete(tabId);
  }

  frames(tabId: number): FrameEntry[] {
    return [...(this.tabs.get(tabId)?.values() ?? [])].sort((a, b) => a.frameId - b.frameId);
  }

  byDocument(tabId: number, documentId: string): FrameEntry | null {
    for (const e of this.tabs.get(tabId)?.values() ?? []) if (e.documentId === documentId) return e;
    return null;
  }
}
