// The service worker's passkey flow (PLAN §4 "Passkeys (D5b)", TM-R26, TM-R27, DC-7).
//
//   content `passkey.request` → vault-independent checks from browser data → the in-page bubble
//   ("Use passkey?" / "Save passkey?", passkey-bubble.html, an extension-origin iframe the calling
//   frame's content script inserts; internal development note "Other surfaces") → its view: preflight / candidates
//   in the offscreen WASM (or the desktop app, paired) → the owner picks and acts:
//     standalone: "Verify" opens the passkey window (pages/passkey.html, extension origin, not
//       page-embedded) where the owner types the MP (DC-7: never in the page) and confirms;
//     paired (D65): "Sign in" / "Save passkey" → the desktop app's own prompt verifies;
//   → `passkeyCreatePrepare` + `passkeyCreateCommit` / `passkeyGet` → the credential JSON back to the
//   content script → the page.
//
// - **User verification on every use (TM-R26, C2).** Standalone: every create and every assertion
//   needs the MP typed in the passkey window (the WASM refuses without it, `uv_required`), and UV = 1
//   only then. Paired: the desktop app asks in its prompt for every create and assertion and sets UV
//   only then; the extension sends `uv: true` (paired-vault.ts) and shows "Confirm in the desktop app".
// - **The window is the fallback** where no bubble can be shown (`showBubble` answers false: no
//   document element, a hidden document, a frame too small for the bubble, a bubble that wasn't laid
//   out at full size; content/passkey-bubble.ts), or when the bubble doesn't check in within
//   BUBBLE_CONNECT_MS (its iframe blocked or never loaded). The window then does everything itself.
// - The calling frame's URL is `sender.url`, the top page's `sender.tab.url` (senders.ts); the request
//   carries only the options, the frame's permissions-policy delegation and its ancestor origins. The
//   core checks the RP ID against that frame (https, PSL, no IPs).
// - **No oracle (review P4C-1).** Whether the page gets "native" or our UI is decided only from facts
//   that don't depend on the vault: a device is set up, the frame chain and its delegation
//   (cross-origin anywhere in the chain needs `publickey-credentials-<op>`, review P4C-6), and a cheap
//   look at the options (RP ID under the frame's host, ES256 offered, no security-key-only request).
//   Everything that does depend on the vault (locked or not, which passkeys exist, the core's own
//   checks) is computed only when the bubble or window asks for its view, and is shown there, in
//   extension-origin UI the page can't read, at a fixed size: "Unlock …", "No passkey for this
//   site", or the accounts. Nothing ends the request without the owner (or the page's own abort, a
//   lock, the timeout), so a page sees the same thing whatever the vault holds. Whether the bubble or
//   the window is used depends only on the page's own geometry and loading, never on the vault.
//   Residual: a page can tell that the extension is installed and set up.
// - **No keyjacking (review P4C-2).** A request is refused (NotAllowedError, like Chromium's own
//   WebAuthn) unless the calling tab is the active tab of a focused, not minimised window; at most
//   one open request per tab (a second one from the same document is refused, one from a new document
//   in the tab replaces it); a third cancelled request (cancel, bubble or window closed, abort,
//   timeout, replaced) within 60 s refuses that tab's requests for 60 s. The bubble's buttons work
//   only after it has been fully visible in one place for 600 ms (IntersectionObserver v2, re-armed on
//   every move, trusted clicks only; passkey/bubble.ts), the window's after it has been focused and
//   visible for 600 ms (pages/passkey.ts). The page has the focus while the bubble shows, so a key
//   press never reaches the bubble.
// - **Commit only while live (review P4C-4).** A create is prepared in the WASM under the request
//   token, the worker re-checks that the request is still open, then commits; a second confirm while
//   one runs gets the same answer; a request that ends meanwhile discards the prepared passkey.
// - The third wrong MP locks the vault (review P4C-3), as in fill and save. A lock ends every request
//   and closes the bubble's port.
//
// Pure apart from the injected deps, so the unit tests run it with fakes.

import {
  BUBBLE_PATH,
  BUBBLE_PORT,
  type BubbleUpdate,
  type CandidateView,
  type Outcome,
  type PasskeyOp,
  type PromptView,
  isPasskeyContentType,
  parseBubbleMessage,
  isPasskeyPageType,
  parsePasskeyContentRequest,
  parsePasskeyPageRequest,
} from "../passkey/protocol.js";
import { type Reply, type SessionStateName, err, ok } from "../shared/messages.js";
import { CodeError, errorCode } from "../shared/port-rpc.js";
import { type Obj, hasExactly, isB64Url, isBool, isObj, isStr } from "../shared/validate.js";
import type { Caller } from "./senders.js";
import { pairedCredentialOk } from "./paired-passkey-check.js";

/** How long a request waits for the owner. */
export const PASSKEY_TIMEOUT_MS = 5 * 60_000;
export const PASSKEY_PAGE = "pages/passkey.html";
/** How long the bubble has to check in over its port before the window is used instead. */
export const BUBBLE_CONNECT_MS = 3_000;

/** The bubble's port as the worker sees it (platform.Port). */
export interface BubblePort {
  readonly sender: { readonly tabId: number | undefined };
  post(message: BubbleUpdate): void;
  onMessage(fn: (message: unknown) => void): void;
  onDisconnect(fn: (error: string | undefined) => void): void;
  disconnect(): void;
}

export interface PasskeyDeps {
  readonly vault: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  readonly sessionState: () => SessionStateName;
  readonly openWindow: (path: string) => Promise<{ windowId: number; tabId: number }>;
  readonly closeWindow: (windowId: number) => Promise<void>;
  readonly persistDeviceState: (deviceState: unknown) => Promise<void>;
  readonly randomToken: () => string;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
  /** Locks the vault (the third wrong MP, review P4C-3). */
  readonly lockNow: () => Promise<void>;
  /** The tab and its window as the browser reports them now (review P4C-2), or null if gone. */
  readonly tabState: (tabId: number) => Promise<TabState | null>;
  readonly now: () => number;
  /**
   * Asks the calling document to show the bubble with this one-time token (DC-7); false when it
   * can't (the window is used). Absent: always the window.
   */
  readonly showBubble?: (tabId: number, documentId: string, token: string) => Promise<boolean>;
  /** Removes the bubble from that document (the window took over). */
  readonly closeBubble?: (tabId: number, documentId: string) => Promise<void>;
  /** Paired with the desktop app (D65): it verifies the owner, the extension asks for no MP. */
  readonly paired?: () => boolean;
  /**
   * Paired with a desktop app that serves no passkeys (Windows, D103): every request goes to the
   * browser's own WebAuthn. Vault-independent, like the other "native" facts (review P4C-1).
   */
  readonly noPasskeys?: () => boolean;
  /**
   * The vault server's own origin (shared/server-origin.ts `serverOrigin`): a request from it, or for its host as
   * the RP ID, always goes to the browser (lead, 2026-11-18). Absent/null: no such origin.
   */
  readonly serverOrigin?: string | null;
}

/** What `tabState` reports (platform/windows.ts). */
export interface TabState {
  readonly active: boolean;
  readonly windowFocused: boolean;
  readonly windowState: string;
}

/** Review P4C-2: the calling tab must be in front of the owner when it asks. */
export function inForeground(t: TabState | null): boolean {
  return t !== null && t.active && t.windowFocused && t.windowState !== "minimized";
}

/** Cancelled requests per tab before the cooldown (review P4C-2). */
export const CANCEL_LIMIT = 3;
/** The window the cancels are counted in, and how long the tab is refused after. */
export const CANCEL_WINDOW_MS = 60_000;

type ContentCaller = Extract<Caller, { kind: "content" }>;

interface Candidate {
  readonly vaultId: string;
  readonly itemId: string;
  readonly credentialId: string;
}

interface Pending {
  readonly token: string;
  readonly op: PasskeyOp;
  readonly optionsJson: string;
  readonly frameUrl: string;
  readonly topUrl: string | null;
  readonly ancestors: readonly string[];
  readonly tabId: number;
  readonly documentId: string;
  readonly origin: string;
  /** The top origin when the request is cross-origin. */
  readonly topOrigin: string | null;
  /** The RP ID from the cheap look (A-labels), shown until the core's is known. */
  readonly rpId: string;
  /** The window's view, computed when it first asks while unlocked. */
  view: PromptView | null;
  candidates: readonly Candidate[];
  windowId: number | null;
  windowTabId: number | null;
  /** The window is being opened (bubble "Verify" or the fallback). */
  windowOpening: boolean;
  /** The bubble's one-time token until it is redeemed. */
  bubbleToken: string | null;
  /** The bubble's port once it checked in. */
  bubble: BubblePort | null;
  bubbleTimer: unknown;
  /** get: the account picked in the bubble (the window starts on it). */
  choice: number;
  readonly timer: unknown;
  readonly resolve: (o: Outcome) => void;
  /** The running confirm (review P4C-4: a second confirm gets the same answer). */
  confirming: Promise<unknown> | null;
  /** A create was prepared in the WASM under `token` (discard it if the request ends). */
  prepared: boolean;
}

/** Errors the window shows and lets the owner retry (or cancel). */
const RETRYABLE = new Set([
  "invalid_credentials",
  "uv_required",
  "reauth_required",
  // Paired: the desktop app's prompt was refused (paired-mode.ts maps `reauth_required` to this).
  "desktop_not_confirmed",
  "vault_choice_required",
  "not_writable",
  "transport",
  "server_identity",
  "server_unverified",
  "busy",
  "bad_request",
]);

function originOf(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.origin : null;
  } catch {
    return null;
  }
}

const NATIVE: Outcome = { action: "native" };
const NOT_ALLOWED: Outcome = { action: "error", name: "NotAllowedError" };
const ABORTED: Outcome = { action: "error", name: "AbortError" };

/**
 * The calling frame's chain from browser data (review P4C-6): the frame's origin, the top origin
 * (null for the top page) and whether any ancestor is cross-origin. `ancestors` (content-reported,
 * nearest first) must end with the browser's top origin (or a masked `"null"`) for a subframe and be
 * empty for the top page; otherwise null (the browser answers).
 */
export function frameChain(
  frameUrl: string,
  topUrl: string | null,
  ancestors: readonly string[],
): { origin: string; topOrigin: string | null; crossOrigin: boolean } | null {
  const origin = originOf(frameUrl);
  if (origin === null) return null;
  if (topUrl === null) return ancestors.length === 0 ? { origin, topOrigin: null, crossOrigin: false } : null;
  const topOrigin = originOf(topUrl);
  if (topOrigin === null || ancestors.length === 0) return null;
  const last = ancestors[ancestors.length - 1];
  if (last !== topOrigin && last !== "null") return null;
  const crossOrigin = topOrigin !== origin || ancestors.some((a) => a !== origin);
  return { origin, topOrigin, crossOrigin };
}

/**
 * The cheap, vault-independent look at the options (review P4C-1): the RP ID (A-labels) when it is
 * the frame's host or a parent domain of it, ES256 is offered (create) and the RP didn't ask for a
 * security key; else null and the browser answers. The core redoes every check (PSL, sizes, …); what
 * only it refuses is shown in the window.
 */
export function precheck(op: PasskeyOp, optionsJson: string, frameHost: string): { rpId: string } | null {
  let o: unknown;
  try {
    o = JSON.parse(optionsJson);
  } catch {
    return null;
  }
  if (!isObj(o)) return null;
  const raw = op === "create" ? (isObj(o["rp"]) ? o["rp"]["id"] : undefined) : o["rpId"];
  const given = raw === undefined ? frameHost : raw;
  if (!isStr(given, 253, 1) || /[\/:@?#%\s\\]/.test(given) || given.endsWith(".")) return null;
  let rpId: string;
  try {
    rpId = new URL(`https://${given}/`).hostname;
  } catch {
    return null;
  }
  if (rpId === "" || rpId.startsWith("[") || /^[0-9.]+$/.test(rpId) || !rpId.includes(".")) return null;
  if (frameHost !== rpId && !frameHost.endsWith(`.${rpId}`)) return null;
  if (op === "create") {
    const params = o["pubKeyCredParams"];
    if (!Array.isArray(params)) return null;
    if (params.length > 0 && !params.some((p: unknown) => isObj(p) && p["alg"] === -7)) return null;
    const sel = o["authenticatorSelection"];
    if (isObj(sel) && sel["authenticatorAttachment"] === "cross-platform") return null;
  }
  return { rpId };
}

// --- WASM output shapes (pvault-wasm client/session/passkey.rs) -------------------------------------

const str = (v: unknown, max = 2048): v is string => isStr(v, max);

/** The create preflight → the window's view parts, or null when malformed. */
export function parseCreatePreflight(v: unknown): Omit<PromptView, "op" | "origin" | "topOrigin" | "locked" | "problem" | "choice"> | null {
  if (!isObj(v) || !str(v["rp_id"], 256) || !str(v["rp_name"]) || !str(v["user_name"]) || !isBool(v["uv_required"]) || !isBool(v["excluded"])) {
    return null;
  }
  const t = v["target"];
  if (!isObj(t)) return null;
  let addTo: string | null = null;
  let sensitive = false;
  let vaults: Array<{ vaultId: string; name: string }> | null = null;
  if (t["action"] === "add") {
    if (!str(t["title"]) || !isBool(t["sensitive"])) return null;
    addTo = t["title"];
    sensitive = t["sensitive"];
  } else if (t["action"] === "new") {
    const vs = t["vaults"];
    if (vs !== null) {
      if (!Array.isArray(vs) || vs.length > 64) return null;
      vaults = [];
      for (const x of vs as unknown[]) {
        if (!isObj(x) || !isB64Url(x["vault_id"], 64) || !str(x["name"], 1024)) return null;
        vaults.push({ vaultId: x["vault_id"], name: x["name"] });
      }
    }
  } else {
    return null;
  }
  return {
    rpId: v["rp_id"],
    uvRequired: v["uv_required"],
    userName: v["user_name"],
    excluded: v["excluded"],
    addTo,
    vaults,
    sensitive,
    candidates: [],
  };
}

/** The get candidates → (rpId, uvRequired, view rows, ids), or null when malformed. */
export function parseGetCandidates(v: unknown): { rpId: string; uvRequired: boolean; views: CandidateView[]; ids: Candidate[] } | null {
  if (!isObj(v) || !str(v["rp_id"], 256) || !isBool(v["uv_required"]) || !Array.isArray(v["candidates"])) return null;
  const views: CandidateView[] = [];
  const ids: Candidate[] = [];
  for (const c of (v["candidates"] as unknown[]).slice(0, 256)) {
    if (!isObj(c)) return null;
    const x: Obj = c;
    if (!isB64Url(x["vault_id"], 64) || !isB64Url(x["item_id"], 64) || !isB64Url(x["credential_id"], 1400)) return null;
    if (!str(x["user_name"]) || !str(x["title"]) || !isBool(x["sensitive"])) return null;
    views.push({ userName: x["user_name"], title: x["title"], sensitive: x["sensitive"] });
    ids.push({ vaultId: x["vault_id"], itemId: x["item_id"], credentialId: x["credential_id"] });
  }
  return { rpId: v["rp_id"], uvRequired: v["uv_required"], views, ids };
}

export class PasskeyFlow {
  private readonly pending = new Map<string, Pending>();
  /** Recent cancels per tab, and tabs refused until a time (review P4C-2). */
  private readonly cancels = new Map<number, number[]>();
  private readonly blockedUntil = new Map<number, number>();

  constructor(private readonly d: PasskeyDeps) {}

  /** A passkey message from a content script or the confirm window, else null (not ours). */
  route(message: unknown, caller: Caller): Promise<Reply> | null {
    if (caller.kind === "content" && isPasskeyContentType(message)) {
      const req = parsePasskeyContentRequest(message);
      if (!req) return Promise.resolve(err("bad_request"));
      if (req.type === "passkey.abort") {
        this.abortDocument(caller.documentId);
        return Promise.resolve(ok(null));
      }
      return this.request(req.op, req.optionsJson, req.delegated, req.ancestors, caller).then(ok, (e) => err(errorCode(e)));
    }
    if (caller.kind === "page" && caller.page === "passkey") {
      // Anything else goes to the router's table (PAGE_ALLOWED.passkey: only `state.get`, D65).
      if (!isPasskeyPageType(message)) return null;
      return this.page(message, caller.tabId).then(ok, (e) => err(errorCode(e)));
    }
    return null;
  }

  private async request(op: PasskeyOp, optionsJson: string, delegated: boolean, ancestors: readonly string[], c: ContentCaller): Promise<Outcome> {
    // Only vault-independent facts below (review P4C-1).
    if (this.d.sessionState() === "no_device" || (this.d.noPasskeys?.() ?? false)) return NATIVE;
    const frameUrl = c.url;
    const topUrl = c.frameId === 0 ? null : (c.topUrl ?? null);
    if (c.frameId !== 0 && topUrl === null) return NATIVE;
    const chain = frameChain(frameUrl, topUrl, ancestors);
    if (chain === null) return NATIVE;
    // The vault server's own origin is never served (lead, 2026-11-18; the shim and the isolated script
    // already leave it alone, this is the backstop): the web viewer's security key is the browser's.
    const own = this.d.serverOrigin ?? null;
    if (own !== null && chain.origin === own) return NATIVE;
    // TM-R26, review P4C-6: cross-origin anywhere in the chain only with delegation (the frame's
    // permissions policy already reflects every level).
    if (chain.crossOrigin && !delegated) return NATIVE;
    const pre = precheck(op, optionsJson, new URL(frameUrl).hostname);
    if (pre === null) return NATIVE;
    // Nor a passkey for the server's own host as the RP ID (from a subdomain of it, say): the vault
    // never serves or stores credentials for its own server.
    if (own !== null && pre.rpId === new URL(own).hostname) return NATIVE;

    // Review P4C-2: a tab in cooldown, or one not in front of the owner, is refused.
    const until = this.blockedUntil.get(c.tabId);
    if (until !== undefined) {
      if (this.d.now() < until) return NOT_ALLOWED;
      this.blockedUntil.delete(c.tabId);
    }
    if (!inForeground(await this.d.tabState(c.tabId))) return NOT_ALLOWED;
    // One open request per tab: the same document waits for its first one; a new document in the
    // tab (a navigation) replaces it, which counts as a cancel.
    for (const p of [...this.pending.values()]) {
      if (p.tabId !== c.tabId) continue;
      if (p.documentId === c.documentId) return NOT_ALLOWED;
      this.cancel(p, NOT_ALLOWED);
      if (this.blockedUntil.has(c.tabId)) return NOT_ALLOWED;
    }

    const token = this.d.randomToken();
    const outcome = new Promise<Outcome>((resolve) => {
      const p: Pending = {
        token,
        op,
        optionsJson,
        frameUrl,
        topUrl,
        ancestors: topUrl === null ? [] : [...ancestors],
        tabId: c.tabId,
        documentId: c.documentId,
        origin: chain.origin,
        topOrigin: chain.crossOrigin ? chain.topOrigin : null,
        rpId: pre.rpId,
        view: null,
        candidates: [],
        windowId: null,
        windowTabId: null,
        windowOpening: false,
        bubbleToken: null,
        bubble: null,
        bubbleTimer: null,
        choice: 0,
        timer: this.d.setTimer(() => {
          const q = this.pending.get(token);
          if (q) this.cancel(q, NOT_ALLOWED);
        }, PASSKEY_TIMEOUT_MS),
        resolve,
        confirming: null,
        prepared: false,
      };
      this.pending.set(token, p);
    });
    const p = this.pending.get(token);
    if (p && !(await this.tryBubble(p))) await this.openWindowFor(p);
    return outcome;
  }

  /**
   * DC-7 bubble in the calling document: true when the content script shows it (the window is then
   * used only if the bubble doesn't check in within BUBBLE_CONNECT_MS, or for "Verify").
   */
  private async tryBubble(p: Pending): Promise<boolean> {
    if (!this.d.showBubble) return false;
    const bt = this.d.randomToken();
    p.bubbleToken = bt;
    let shown = false;
    try {
      shown = await this.d.showBubble(p.tabId, p.documentId, bt);
    } catch {
      shown = false;
    }
    if (!this.live(p)) return true;
    if (!shown) {
      p.bubbleToken = null;
      return false;
    }
    p.bubbleTimer = this.d.setTimer(() => {
      if (this.live(p) && p.bubble === null && p.windowId === null && !p.windowOpening) {
        // Never checked in (the iframe was blocked or didn't load): the window takes over.
        p.bubbleToken = null;
        void this.d.closeBubble?.(p.tabId, p.documentId).catch(() => undefined);
        void this.openWindowFor(p);
      }
    }, BUBBLE_CONNECT_MS);
    return true;
  }

  /** Opens the passkey window for this request (once). */
  private async openWindowFor(p: Pending): Promise<void> {
    if (p.windowId !== null || p.windowOpening || !this.live(p)) return;
    p.windowOpening = true;
    try {
      const w = await this.d.openWindow(`${PASSKEY_PAGE}?t=${p.token}`);
      p.windowOpening = false;
      if (this.live(p)) {
        p.windowId = w.windowId;
        p.windowTabId = w.tabId;
      } else {
        await this.d.closeWindow(w.windowId);
      }
    } catch {
      p.windowOpening = false;
      this.finish(p, NOT_ALLOWED);
    }
  }

  private live(p: Pending): boolean {
    return this.pending.get(p.token) === p;
  }

  private finish(p: Pending, o: Outcome): void {
    if (!this.live(p)) return;
    this.pending.delete(p.token);
    this.d.clearTimer(p.timer);
    if (p.bubbleTimer !== null) this.d.clearTimer(p.bubbleTimer);
    p.bubbleToken = null;
    if (p.windowId !== null) void this.d.closeWindow(p.windowId);
    // The content script removes the bubble when the outcome arrives; its port goes now.
    const b = p.bubble;
    p.bubble = null;
    b?.disconnect();
    if (p.prepared && o.action !== "credential") {
      void this.d.vault("passkeyCreateDiscard", { requestId: p.token }).catch(() => undefined);
    }
    p.resolve(o);
  }

  /** Ends a request the owner (or the page) didn't complete; counts towards the tab's cooldown. */
  private cancel(p: Pending, o: Outcome): void {
    if (!this.live(p)) return;
    this.finish(p, o);
    const now = this.d.now();
    const recent = (this.cancels.get(p.tabId) ?? []).filter((t) => now - t < CANCEL_WINDOW_MS);
    recent.push(now);
    if (recent.length >= CANCEL_LIMIT) {
      this.cancels.delete(p.tabId);
      this.blockedUntil.set(p.tabId, now + CANCEL_WINDOW_MS);
    } else {
      this.cancels.set(p.tabId, recent);
    }
  }

  private abortDocument(documentId: string): void {
    for (const p of [...this.pending.values()]) if (p.documentId === documentId) this.cancel(p, ABORTED);
  }

  /** The passkey window was closed (by the owner or the browser). */
  onWindowRemoved(windowId: number): void {
    for (const p of [...this.pending.values()]) if (p.windowId === windowId) this.cancel(p, NOT_ALLOWED);
  }

  /** Lock (TM-R19): every pending request fails. */
  onLock(): void {
    for (const p of [...this.pending.values()]) this.finish(p, NOT_ALLOWED);
  }

  private baseView(p: Pending): PromptView {
    return {
      op: p.op,
      rpId: p.rpId,
      origin: p.origin,
      topOrigin: p.topOrigin,
      uvRequired: false,
      userName: null,
      excluded: false,
      addTo: null,
      vaults: null,
      sensitive: false,
      candidates: [],
      choice: 0,
      locked: false,
      problem: null,
    };
  }

  /** The bubble's or window's view: computed (and kept) the first time one asks while unlocked. */
  private async view(p: Pending): Promise<PromptView> {
    const v = await this.computeView(p);
    return v.choice === p.choice ? v : { ...v, choice: p.choice };
  }

  private async computeView(p: Pending): Promise<PromptView> {
    if (p.view !== null) return p.view;
    const base = this.baseView(p);
    if (this.d.sessionState() !== "unlocked") return { ...base, locked: true };
    const params = { optionsJson: p.optionsJson, frameUrl: p.frameUrl, topUrl: p.topUrl, ancestors: p.ancestors };
    let view: PromptView;
    try {
      if (p.op === "create") {
        const pre = parseCreatePreflight(await this.d.vault("passkeyCreatePreflight", params));
        view = pre ? { ...base, ...pre } : { ...base, problem: "bad_wasm_output" };
      } else {
        const g = parseGetCandidates(await this.d.vault("passkeyGetCandidates", params));
        if (!g) {
          view = { ...base, problem: "bad_wasm_output" };
        } else {
          p.candidates = g.ids;
          view = { ...base, rpId: g.rpId, uvRequired: g.uvRequired, candidates: g.views, problem: g.ids.length === 0 ? "no_passkey" : null };
        }
      }
    } catch (e) {
      const code = errorCode(e);
      // Locked meanwhile: ask again after the unlock. Anything else (the RP ID refused by the PSL, bad
      // options, no writable vault) is shown; the owner hands it to the browser or cancels.
      if (code === "locked" || code === "offscreen_unavailable") return { ...base, locked: true };
      view = { ...base, problem: code };
    }
    if (this.live(p)) p.view = view;
    return view;
  }

  private async page(message: unknown, tabId: number | undefined): Promise<unknown> {
    const req = parsePasskeyPageRequest(message);
    if (!req) throw new CodeError("bad_request");
    const p = this.pending.get(req.token);
    // Only the window opened for this request (its own tab) may see or answer it.
    if (!p || p.windowTabId === null || tabId !== p.windowTabId) throw new CodeError("no_request");
    if (req.type === "passkey.prompt") return this.view(p);
    switch (req.answer) {
      case "cancel":
        this.cancel(p, NOT_ALLOWED);
        return { done: true };
      case "native":
        this.finish(p, NATIVE);
        return { done: true };
      case "confirm":
        return this.confirm(p, req.choice, req.mp, req.vaultId);
    }
  }

  /** The owner's confirm (window, or paired bubble); one at a time per request (review P4C-4). */
  private confirm(p: Pending, choice: number | null, mp: string | null, vaultId: string | null): Promise<unknown> {
    const v = p.view;
    if (v === null || v.locked || v.problem !== null) return Promise.reject(new CodeError("not_ready"));
    if (p.confirming === null) {
      const run = p.op === "create" ? this.confirmCreate(p, mp, vaultId) : this.confirmGet(p, choice, mp);
      p.confirming = run;
      run.catch(() => {
        // A retryable error leaves the request open for another try.
        if (p.confirming === run) p.confirming = null;
      });
    }
    return p.confirming;
  }

  // -------------------------------------------------------------------------------------------------
  // The in-page bubble (DC-7: context only over the port, after redeeming the one-time token)

  /** A port named BUBBLE_PORT from our own passkey-bubble.html in a tab (checked by the router). */
  onBubblePort(port: BubblePort): void {
    let p: Pending | null = null;
    port.onDisconnect(() => {
      const q = p;
      if (q === null || q.bubble !== port) return;
      q.bubble = null;
      // The bubble went away (the page removed it, or navigated) with no window to take over.
      if (this.live(q) && q.windowId === null && !q.windowOpening) this.cancel(q, NOT_ALLOWED);
    });
    port.onMessage((m) => {
      void (async () => {
        const msg = parseBubbleMessage(m);
        if (!msg) return port.disconnect();
        if (msg.type === "pkb.hello") {
          if (p !== null) return port.disconnect();
          const q = [...this.pending.values()].find((x) => x.bubbleToken !== null && x.bubbleToken === msg.token);
          if (!q) return port.disconnect();
          q.bubbleToken = null; // one time
          // The token must come back from the calling frame's tab, posted in by that frame's origin
          // (P4A-9), and only while no other bubble or window serves the request.
          if (port.sender.tabId !== q.tabId || msg.origin !== q.origin || q.bubble !== null || q.windowId !== null || q.windowOpening) {
            return port.disconnect();
          }
          p = q;
          q.bubble = port;
          if (q.bubbleTimer !== null) this.d.clearTimer(q.bubbleTimer);
          q.bubbleTimer = null;
          return this.postView(q, port);
        }
        const q = p;
        if (q === null || !this.live(q) || q.bubble !== port) return port.disconnect();
        if (msg.type === "pkb.refresh") return this.postView(q, port);
        return this.bubbleAnswer(q, port, msg.answer, msg.choice, msg.vaultId);
      })();
    });
  }

  private async postView(p: Pending, port: BubblePort): Promise<void> {
    const view = await this.view(p);
    if (this.live(p) && p.bubble === port) port.post({ type: "pkb.view", view, paired: this.d.paired?.() ?? false });
  }

  private async bubbleAnswer(p: Pending, port: BubblePort, answer: string, choice: number | null, vaultId: string | null): Promise<void> {
    const paired = this.d.paired?.() ?? false;
    switch (answer) {
      case "cancel":
        this.cancel(p, NOT_ALLOWED);
        return;
      case "native":
        this.finish(p, NATIVE);
        return;
      case "verify": {
        // Standalone: the MP is typed in the passkey window, never in the page (DC-7).
        const v = p.view;
        if (paired || v === null || v.locked || v.problem !== null) {
          port.post({ type: "pkb.error", error: paired ? "paired_mode" : "not_ready" });
          return;
        }
        if (choice !== null) {
          if (choice >= v.candidates.length && v.op === "get") return port.post({ type: "pkb.error", error: "bad_request" });
          p.choice = choice;
        }
        // A vault to pick (create) is asked in the window too.
        port.post({ type: "pkb.status", status: "window" });
        await this.openWindowFor(p);
        return;
      }
      case "confirm": {
        const v = p.view;
        // Standalone, a confirm without the MP is only the OK of an excluded create (nothing is made:
        // InvalidStateError). Everything else needs "Verify".
        if (!paired && !(v !== null && v.op === "create" && v.excluded)) {
          port.post({ type: "pkb.error", error: "verify_required" });
          return;
        }
        if (paired) port.post({ type: "pkb.status", status: "desktop" });
        try {
          await this.confirm(p, choice, null, vaultId);
        } catch (e) {
          if (this.live(p) && p.bubble === port) port.post({ type: "pkb.error", error: errorCode(e) });
        }
        return;
      }
    }
  }

  private async fail(p: Pending, e: unknown): Promise<never> {
    const code = errorCode(e);
    if (code === "passkey_excluded") {
      this.finish(p, { action: "error", name: "InvalidStateError" });
    } else if (!RETRYABLE.has(code)) {
      this.finish(p, NOT_ALLOWED);
    }
    // Review P4C-3: the third wrong MP locks, as in fill and save (P4B-6).
    if (code === "reauth_locked") await this.d.lockNow();
    throw new CodeError(code);
  }

  private async confirmCreate(p: Pending, mp: string | null, vaultId: string | null): Promise<unknown> {
    try {
      await this.d.vault(
        "passkeyCreatePrepare",
        { optionsJson: p.optionsJson, frameUrl: p.frameUrl, topUrl: p.topUrl, ancestors: p.ancestors, mp, vaultId, requestId: p.token },
        120_000,
      );
    } catch (e) {
      return this.fail(p, e);
    }
    // Review P4C-4: commit only if the request is still open now (not aborted, replaced, timed out,
    // locked); otherwise the prepared passkey is dropped.
    if (!this.live(p)) {
      void this.d.vault("passkeyCreateDiscard", { requestId: p.token }).catch(() => undefined);
      throw new CodeError("no_request");
    }
    p.prepared = true;
    let r: unknown;
    try {
      r = await this.d.vault("passkeyCreateCommit", { requestId: p.token }, 120_000);
    } catch (e) {
      p.prepared = false; // the WASM dropped it
      return this.fail(p, e);
    }
    if (!isObj(r) || !hasExactly(r, ["result", "deviceState"]) || !isObj(r["result"]) || !isObj(r["result"]["credential"])) {
      this.finish(p, NOT_ALLOWED);
      throw new CodeError("bad_wasm_output");
    }
    await this.d.persistDeviceState(r["deviceState"]);
    const credentialJson = JSON.stringify(r["result"]["credential"]);
    // D65 paired: the desktop app's response is checked before the page gets it (review B C3).
    if ((this.d.paired?.() ?? false) && !(await pairedCredentialOk("create", credentialJson, p.rpId))) {
      this.finish(p, NOT_ALLOWED);
      throw new CodeError("bad_daemon_output");
    }
    // Committed: the credential is delivered even if the page aborted during the commit call (the
    // shim already rejected it then; the residual is in the review's Resolution).
    this.finish(p, { action: "credential", credentialJson });
    return { done: true };
  }

  private async confirmGet(p: Pending, choice: number | null, mp: string | null): Promise<unknown> {
    const c = choice === null ? undefined : p.candidates[choice];
    if (!c) throw new CodeError("bad_request");
    let r: unknown;
    try {
      r = await this.d.vault(
        "passkeyGet",
        {
          optionsJson: p.optionsJson,
          vaultId: c.vaultId,
          itemId: c.itemId,
          credentialId: c.credentialId,
          frameUrl: p.frameUrl,
          topUrl: p.topUrl,
          ancestors: p.ancestors,
          mp,
        },
        120_000,
      );
    } catch (e) {
      return this.fail(p, e);
    }
    if (!isObj(r) || !isStr(r["credentialJson"], 16 * 1024, 2)) {
      this.finish(p, NOT_ALLOWED);
      throw new CodeError("bad_wasm_output");
    }
    // D65 paired: rpIdHash, UV and the credential id are checked before the page gets it (review B C3).
    if ((this.d.paired?.() ?? false) && !(await pairedCredentialOk("get", r["credentialJson"], p.rpId, { credentialId: c.credentialId, optionsJson: p.optionsJson }))) {
      this.finish(p, NOT_ALLOWED);
      throw new CodeError("bad_daemon_output");
    }
    this.finish(p, { action: "credential", credentialJson: r["credentialJson"] });
    return { done: true };
  }
}

/** The port name and browser-set sender of the bubble iframe: our own passkey-bubble.html in a tab. */
export function isBubblePort(
  name: string,
  s: { readonly id: string | undefined; readonly url: string | undefined; readonly tabId: number | undefined; readonly frameId: number | undefined; readonly documentId: string | undefined },
  own: { readonly id: string },
): boolean {
  if (name !== BUBBLE_PORT || s.id !== own.id || s.url === undefined) return false;
  let u: URL;
  try {
    u = new URL(s.url);
  } catch {
    return false;
  }
  // use_dynamic_url: the frame's URL carries the dynamic id, so only scheme + path are compared.
  return u.protocol === "chrome-extension:" && u.pathname === `/${BUBBLE_PATH}` && s.tabId !== undefined && s.frameId !== undefined && s.documentId !== undefined;
}
