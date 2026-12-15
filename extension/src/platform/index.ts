// The single browser module (D15, PLAN §4 "Edge extension"): every use of the `chrome.*` extension API
// goes through here, so a Firefox/Chrome build is a packaging step. Nothing outside src/platform/ may
// reference `chrome.` (scripts/check-platform.mjs, run by `npm run lint` and the unit tests).
//
// The wrappers are thin and typed: they turn callback/lastError APIs into promises and turn the
// browser's `MessageSender` into our own `Sender` (fields copied only when the browser set them).
// No policy lives here; the sender checks are in src/background/senders.ts.

/** Browser-reported facts about a message's sender. Never filled from a message payload. */
export interface Sender {
  readonly id: string | undefined;
  readonly origin: string | undefined;
  readonly url: string | undefined;
  readonly tabId: number | undefined;
  /** The sender tab's top-level URL as the browser reports it (needs host permission or activeTab). */
  readonly tabUrl: string | undefined;
  readonly frameId: number | undefined;
  readonly documentId: string | undefined;
  readonly documentLifecycle: string | undefined;
}

function toSender(s: chrome.runtime.MessageSender | undefined): Sender {
  const x = (s ?? {}) as chrome.runtime.MessageSender & { documentId?: string; documentLifecycle?: string };
  return {
    id: typeof x.id === "string" ? x.id : undefined,
    origin: typeof x.origin === "string" ? x.origin : undefined,
    url: typeof x.url === "string" ? x.url : undefined,
    tabId: typeof x.tab?.id === "number" ? x.tab.id : undefined,
    tabUrl: typeof x.tab?.url === "string" ? x.tab.url : undefined,
    frameId: typeof x.frameId === "number" ? x.frameId : undefined,
    documentId: typeof x.documentId === "string" ? x.documentId : undefined,
    documentLifecycle: typeof x.documentLifecycle === "string" ? x.documentLifecycle : undefined,
  };
}

// ---------------------------------------------------------------------------------------------------
// runtime

/** This extension's ID (pinned by the manifest `key`; build.mjs derives the same value as `BUILD.extensionId`). */
export function extensionId(): string {
  return chrome.runtime.id;
}

/** `chrome-extension://<id>`: the origin of every extension page. */
export function extensionOrigin(): string {
  return new URL(chrome.runtime.getURL("/")).origin;
}

/** Absolute URL of a packaged file. */
export function extensionUrl(path: string): string {
  return chrome.runtime.getURL(path);
}

/**
 * The shadow root of `e`, open or closed (content scripts only; `chrome.dom`). The visibility check
 * (content/fill-visibility.ts) looks into a page's closed shadow roots for overlays; null when the
 * browser has no such API or `e` hosts no shadow root.
 */
export function shadowRootOf(e: Element): ShadowRoot | null {
  if (e.shadowRoot) return e.shadowRoot;
  try {
    const dom = (chrome as unknown as { dom?: { openOrClosedShadowRoot?: (x: HTMLElement) => ShadowRoot | null } }).dom;
    return e instanceof HTMLElement && dom?.openOrClosedShadowRoot ? dom.openOrClosedShadowRoot(e) : null;
  } catch {
    return null;
  }
}

/**
 * Item icons (data-model §17): the browser's own favicon for `pageUrl` at `size` px (64, or 32 as the
 * fallback), from its favicon cache
 * (`favicon` permission, `_favicon/`). Extension contexts only (the worker); `_favicon/*` is not web
 * accessible, so pages can't probe it. No network request, no cookies.
 */
export function fetchFavicon(pageUrl: string, size: 32 | 64): Promise<Response> {
  return fetch(chrome.runtime.getURL("/_favicon/?pageUrl=" + encodeURIComponent(pageUrl) + "&size=" + String(size)), { credentials: "omit" });
}

export type MessageHandler = (message: unknown, sender: Sender) => Promise<unknown> | undefined;

/**
 * Listens for one-off messages. The handler returns a promise for messages it answers, or
 * `undefined` to leave the message to another listener.
 */
export function onMessage(handler: MessageHandler): void {
  chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
    const p = handler(message, toSender(sender));
    if (p === undefined) return false;
    p.then(sendResponse, () => sendResponse(undefined));
    return true;
  });
}

/** Sends a one-off message to the extension (service worker and pages). */
export async function sendMessage(message: unknown): Promise<unknown> {
  return chrome.runtime.sendMessage(message);
}

/** A runtime or native-messaging port, with the browser sender of its other end. */
export interface Port {
  readonly name: string;
  readonly sender: Sender;
  post(message: unknown): void;
  onMessage(fn: (message: unknown) => void): void;
  /** `error` is the browser's lastError message, when it gave one. */
  onDisconnect(fn: (error: string | undefined) => void): void;
  disconnect(): void;
}

function wrapPort(p: chrome.runtime.Port): Port {
  let connected = true;
  p.onDisconnect.addListener(() => {
    connected = false;
  });
  return {
    name: p.name,
    sender: toSender(p.sender),
    post(message) {
      if (connected) p.postMessage(message);
    },
    onMessage(fn) {
      p.onMessage.addListener((m: unknown) => fn(m));
    },
    onDisconnect(fn) {
      p.onDisconnect.addListener(() => {
        const err = chrome.runtime.lastError?.message;
        fn(err);
      });
    },
    disconnect() {
      connected = false;
      p.disconnect();
    },
  };
}

/** Opens a port to the service worker (from an extension page or content script). */
export function connect(name: string): Port {
  return wrapPort(chrome.runtime.connect({ name }));
}

/** Listens for ports opened by our own pages, frames and content scripts. */
export function onConnect(fn: (port: Port) => void): void {
  chrome.runtime.onConnect.addListener((p) => fn(wrapPort(p)));
}

/** `runtime.connectNative`. A missing host shows up as an immediate disconnect with an error. */
export function connectNative(host: string): Port {
  return wrapPort(chrome.runtime.connectNative(host));
}

/** Whether an offscreen document of ours exists (`runtime.getContexts`, Chromium ≥ 116). */
export async function hasOffscreenDocument(): Promise<boolean> {
  const contexts = await chrome.runtime.getContexts({
    contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT],
  });
  return contexts.length > 0;
}

/** Runs once per install/update and per browser start. */
export function onStartup(fn: () => void): void {
  chrome.runtime.onStartup.addListener(fn);
  chrome.runtime.onInstalled.addListener(() => fn());
}

// ---------------------------------------------------------------------------------------------------
// offscreen

/**
 * Creates the offscreen document. Reason CLIPBOARD (it writes and clears the clipboard, D22); unlike
 * AUDIO_PLAYBACK it has no idle timeout, so the document (and the keys in its WASM instance) lives
 * until we close it or the browser kills it.
 */
export async function createOffscreenDocument(path: string, justification: string): Promise<void> {
  await chrome.offscreen.createDocument({
    url: path,
    reasons: [chrome.offscreen.Reason.CLIPBOARD],
    justification,
  });
}

export async function closeOffscreenDocument(): Promise<void> {
  try {
    await chrome.offscreen.closeDocument();
  } catch {
    // None open: nothing to close.
  }
}

// ---------------------------------------------------------------------------------------------------
// storage

/** `chrome.storage.session`: in memory, cleared at browser exit (D30). Default access level only. */
export const sessionStorage = {
  async get(key: string): Promise<unknown> {
    const r = await chrome.storage.session.get(key);
    return r[key];
  },
  async set(key: string, value: unknown): Promise<void> {
    await chrome.storage.session.set({ [key]: value });
  },
  async remove(key: string): Promise<void> {
    await chrome.storage.session.remove(key);
  },
  async clear(): Promise<void> {
    await chrome.storage.session.clear();
  },
};

/** `chrome.storage.local`: persistent device state (wrapped, data-model §7) and UI preferences. */
export const localStorage = {
  async get(key: string): Promise<unknown> {
    const r = await chrome.storage.local.get(key);
    return r[key];
  },
  async set(key: string, value: unknown): Promise<void> {
    await chrome.storage.local.set({ [key]: value });
  },
  async remove(key: string): Promise<void> {
    await chrome.storage.local.remove(key);
  },
};

/**
 * Restricts `chrome.storage.local` to trusted extension contexts (worker, popup, extension pages
 * and frames), as `storage.session` is by default (audit run 1, N1). By default `local` is also
 * open to content scripts, i.e. to every web renderer the extension's isolated world runs in, and
 * it holds the device state (verifier high-water marks, the remembered KDF record), the pinned
 * daemon key and the IP alert. Content scripts never read storage (in-page-style.ts), so nothing
 * changes for them. A browser that refuses the call is logged and left as it is.
 */
export async function restrictLocalStorage(): Promise<void> {
  try {
    await chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  } catch (e) {
    console.warn("pvault: chrome.storage.local access level not restricted", e);
  }
}

/** Calls `fn` when a key of the given storage area changes (for pages that show state). */
export function onStorageChanged(area: "session" | "local", fn: (key: string) => void): void {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== area) return;
    for (const k of Object.keys(changes)) fn(k);
  });
}

// ---------------------------------------------------------------------------------------------------
// webRequest

export interface ResponseStartedDetails {
  readonly requestId: string;
  readonly url: string;
  readonly ip: string | undefined;
  readonly initiator: string | undefined;
  readonly tabId: number;
  readonly fromCache: boolean;
  readonly statusCode: number;
}

export interface SendHeadersDetails {
  readonly requestId: string;
  readonly url: string;
  readonly initiator: string | undefined;
  readonly headers: ReadonlyArray<readonly [string, string]>;
}

/** `webRequest.onSendHeaders` with request headers, for URLs matching `urlPatterns`. */
export function onRequestSendHeaders(urlPatterns: string[], fn: (d: SendHeadersDetails) => void): void {
  chrome.webRequest.onSendHeaders.addListener(
    (d) => {
      fn({
        requestId: d.requestId,
        url: d.url,
        initiator: d.initiator,
        headers: (d.requestHeaders ?? []).map((h) => [h.name.toLowerCase(), h.value ?? ""] as const),
      });
    },
    { urls: urlPatterns },
    ["requestHeaders"],
  );
}

/** `webRequest.onResponseStarted` (carries the server `ip`), for URLs matching `urlPatterns`. */
export function onResponseStarted(urlPatterns: string[], fn: (d: ResponseStartedDetails) => void): void {
  chrome.webRequest.onResponseStarted.addListener(
    (d) => {
      fn({
        requestId: d.requestId,
        url: d.url,
        ip: d.ip,
        initiator: d.initiator,
        tabId: d.tabId,
        fromCache: d.fromCache,
        statusCode: d.statusCode,
      });
    },
    { urls: urlPatterns },
  );
}

/** `webRequest.onErrorOccurred`, for URLs matching `urlPatterns`. */
export function onRequestError(urlPatterns: string[], fn: (requestId: string) => void): void {
  chrome.webRequest.onErrorOccurred.addListener((d) => fn(d.requestId), { urls: urlPatterns });
}

// ---------------------------------------------------------------------------------------------------
// idle (D22)

export type IdleState = "active" | "idle" | "locked";

export function setIdleDetectionInterval(seconds: number): void {
  chrome.idle.setDetectionInterval(seconds);
}

export function onIdleStateChanged(fn: (state: IdleState) => void): void {
  chrome.idle.onStateChanged.addListener((s) => fn(s as IdleState));
}

// ---------------------------------------------------------------------------------------------------
// alarms

export async function createAlarm(name: string, delayMs: number): Promise<void> {
  // Chromium's minimum is 30 s (0.5 min) for packed extensions.
  await chrome.alarms.create(name, { delayInMinutes: Math.max(0.5, delayMs / 60_000) });
}

export async function clearAlarm(name: string): Promise<void> {
  await chrome.alarms.clear(name);
}

export function onAlarm(fn: (name: string) => void): void {
  chrome.alarms.onAlarm.addListener((a) => fn(a.name));
}

// ---------------------------------------------------------------------------------------------------
// action (toolbar badge)

export async function setBadge(text: string, color: string): Promise<void> {
  await chrome.action.setBadgeText({ text });
  await chrome.action.setBadgeBackgroundColor({ color });
}

// ---------------------------------------------------------------------------------------------------
// tabs

export interface ActiveTab {
  readonly tabId: number;
  /** Present when the popup's `activeTab` grant (or a host permission) covers the tab. */
  readonly url: string | undefined;
}

/** Opens the toolbar popup (`chrome.action.openPopup`); false where the browser refuses it. */
export async function openActionPopup(): Promise<boolean> {
  try {
    await chrome.action.openPopup();
    return true;
  } catch {
    return false;
  }
}

export async function activeTab(): Promise<ActiveTab | undefined> {
  const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (t?.id === undefined) return undefined;
  return { tabId: t.id, url: typeof t.url === "string" ? t.url : undefined };
}

/** The ids of every open tab (no URLs needed): for the lock broadcast (P4A-7). */
export async function allTabIds(): Promise<number[]> {
  const tabs = await chrome.tabs.query({});
  return tabs.map((t) => t.id).filter((id): id is number => typeof id === "number");
}

/** A per-tab badge (pending save on a page that didn't show the bar, P4A-3); null clears it. */
export async function setTabBadge(tabId: number, text: string | null): Promise<void> {
  // null text = back to the global badge (chrome.action docs); the typings only say string.
  await chrome.action.setBadgeText({ tabId, text: text as string });
}

/** Opens an extension page in a new tab. */
export async function openExtensionTab(path: string): Promise<void> {
  await chrome.tabs.create({ url: chrome.runtime.getURL(path) });
}

/**
 * Sends a message to every frame of a tab (no secrets: the fill feature's `fill.announce` only). Fills
 * use `sendToDocument`.
 */
export async function sendToTab(tabId: number, message: unknown): Promise<void> {
  await chrome.tabs.sendMessage(tabId, message);
}

/** Sends a message to one document of a tab, addressed by `documentId` (never only by frameId). */
export async function sendToDocument(tabId: number, documentId: string, message: unknown): Promise<unknown> {
  return chrome.tabs.sendMessage(tabId, message, { documentId });
}

/**
 * Sends a message to one frame of a tab by frameId. Only for messages that carry nothing and ask the
 * frame to introduce itself (its documentId then comes with its own message); everything else goes
 * through `sendToDocument`.
 */
export async function sendToFrame(tabId: number, frameId: number, message: unknown): Promise<unknown> {
  return chrome.tabs.sendMessage(tabId, message, { frameId });
}

// ---------------------------------------------------------------------------------------------------
// clipboard (offscreen document only: it has DOM but no `navigator.clipboard` focus)

/**
 * Writes text (or "" to clear) to the clipboard from the offscreen document. Offscreen documents have
 * no focus, so `navigator.clipboard` refuses; `execCommand("copy")` with a `copy` handler works and
 * needs only the `clipboardWrite` permission.
 */
export function writeClipboardFromOffscreen(text: string): boolean {
  const onCopy = (e: ClipboardEvent): void => {
    e.clipboardData?.setData("text/plain", text);
    e.preventDefault();
  };
  document.addEventListener("copy", onCopy);
  try {
    return document.execCommand("copy");
  } finally {
    document.removeEventListener("copy", onCopy);
  }
}
