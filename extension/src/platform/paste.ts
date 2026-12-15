// D72 Paste: the browser APIs the paste feature uses (D15: only src/platform/ touches `chrome.*`):
// `notifications` (opt-in paste notifications, paste.md §5.2: sender and kind only), the page
// context menus ("Send selection / link / this page to my devices", §4), opening a paste's link in a
// new tab (on a click only, §10), and the `webRequest` events of the paste socket's handshake
// (api.md §18.6).

// `notifications` is an optional permission (granted when the owner turns paste notifications on):
// the API exists only once it is granted, so every use checks, and the listeners are added then too.

type NotificationsApi = typeof chrome.notifications;

function notificationsApi(): NotificationsApi | undefined {
  return (chrome as unknown as { notifications?: NotificationsApi }).notifications;
}

/** Asks for the permission (from a click in an extension page); true when it is granted. */
export async function requestNotifications(): Promise<boolean> {
  try {
    return await chrome.permissions.request({ permissions: ["notifications"] });
  } catch {
    return false;
  }
}

export async function hasNotifications(): Promise<boolean> {
  try {
    return await chrome.permissions.contains({ permissions: ["notifications"] });
  } catch {
    return false;
  }
}

const buttonFns: Array<(id: string, index: number) => void> = [];
const clickFns: Array<(id: string) => void> = [];
let listening = false;

function listen(): void {
  const n = notificationsApi();
  if (listening || !n) return;
  listening = true;
  n.onButtonClicked.addListener((id, index) => {
    for (const f of buttonFns) f(id, index);
  });
  n.onClicked.addListener((id) => {
    for (const f of clickFns) f(id);
  });
}

// Granted later in this worker's life: listen from then on.
chrome.permissions?.onAdded?.addListener((p) => {
  if (p.permissions?.includes("notifications")) listen();
});

/** Creates (or replaces) a basic notification, if the permission is granted. `iconUrl` a PNG (data URL). */
export async function showNotification(id: string, iconUrl: string, title: string, message: string, buttons: readonly string[]): Promise<void> {
  const n = notificationsApi();
  if (!n) return;
  listen();
  await n.create(id, {
    type: "basic",
    iconUrl,
    title,
    message,
    buttons: buttons.slice(0, 2).map((t) => ({ title: t })),
    // No content is ever shown; nothing needs to stay on screen.
    requireInteraction: false,
    silent: false,
  });
}

export async function clearNotification(id: string): Promise<void> {
  await notificationsApi()?.clear(id);
}

/** Every notification of ours that is still shown (their ids). */
export async function notificationIds(): Promise<string[]> {
  const n = notificationsApi();
  return n ? Object.keys(await n.getAll()) : [];
}

export function onNotificationButton(fn: (id: string, index: number) => void): void {
  buttonFns.push(fn);
  listen();
}

export function onNotificationClicked(fn: (id: string) => void): void {
  clickFns.push(fn);
  listen();
}

export type PageMenuContext = "selection" | "link" | "page";

/** A page context-menu item (http and https pages only). Replaces an item with the same id. */
export function createPageMenuItem(id: string, title: string, context: PageMenuContext): void {
  chrome.contextMenus.remove(id, () => {
    void chrome.runtime.lastError;
    chrome.contextMenus.create({ id, title, contexts: [context], documentUrlPatterns: ["http://*/*", "https://*/*"] }, () => void chrome.runtime.lastError);
  });
}

export function setMenuItemEnabled(id: string, enabled: boolean): void {
  chrome.contextMenus.update(id, { enabled }, () => void chrome.runtime.lastError);
}

/** What a page context-menu click carries (browser-set). */
export interface PageMenuClick {
  readonly menuItemId: string;
  readonly selectionText: string | undefined;
  readonly linkUrl: string | undefined;
  readonly pageUrl: string | undefined;
  readonly tabId: number | undefined;
  readonly tabUrl: string | undefined;
}

export function onPageMenuClicked(fn: (c: PageMenuClick) => void): void {
  chrome.contextMenus.onClicked.addListener((info, tab) =>
    fn({
      menuItemId: String(info.menuItemId),
      selectionText: typeof info.selectionText === "string" ? info.selectionText : undefined,
      linkUrl: typeof info.linkUrl === "string" ? info.linkUrl : undefined,
      pageUrl: typeof info.pageUrl === "string" ? info.pageUrl : undefined,
      tabId: tab?.id,
      tabUrl: typeof tab?.url === "string" ? tab.url : undefined,
    }),
  );
}

/** Opens `url` in a new tab (the caller checked it is http(s)). */
export async function openTab(url: string): Promise<void> {
  await chrome.tabs.create({ url });
}

/** `webRequest.onCompleted` (also carries the server `ip`), for URLs matching `urlPatterns`. */
export function onRequestCompleted(
  urlPatterns: string[],
  fn: (d: { readonly requestId: string; readonly url: string; readonly ip: string | undefined; readonly initiator: string | undefined; readonly fromCache: boolean }) => void,
): void {
  chrome.webRequest.onCompleted.addListener((d) => fn({ requestId: d.requestId, url: d.url, ip: d.ip, initiator: d.initiator, fromCache: d.fromCache }), { urls: urlPatterns });
}

/**
 * A tab's own badge text, or null when it shows the global one (so restoring it doesn't pin the
 * global badge on the tab).
 */
export async function tabOwnBadge(tabId: number): Promise<string | null> {
  const [own, global] = await Promise.all([chrome.action.getBadgeText({ tabId }), chrome.action.getBadgeText({})]);
  return own === global ? null : own;
}
