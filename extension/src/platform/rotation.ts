// Browser APIs of the Phase 6 rotation side panel, kept in the platform module (D15): `sidePanel`
// (per-tab panel, opened only from a user gesture: the popup's "Continue rotating" button or the
// action context menu, lead decision Q1), `contextMenus` (that menu item), and the tab events and
// navigation the panel's "Open" steps use. Navigation never authorises a fill (rotation rule 2).

export const SIDE_PANEL_PATH = "sidepanel.html";

/** Enables (or disables) the rotation panel for one tab. */
export async function setTabPanel(tabId: number, enabled: boolean): Promise<void> {
  await chrome.sidePanel.setOptions({ tabId, path: SIDE_PANEL_PATH, enabled });
}

/**
 * Opens the panel for `tabId`. Must run in a user gesture (the click's own task): the enable is sent
 * first without waiting, so the gesture isn't lost on an await (the API calls arrive in order).
 */
export function openTabPanel(tabId: number): Promise<void> {
  void chrome.sidePanel.setOptions({ tabId, path: SIDE_PANEL_PATH, enabled: true });
  return chrome.sidePanel.open({ tabId });
}

/** The toolbar action's context-menu item (created once per install/update; idempotent). */
export function createActionMenuItem(id: string, title: string): void {
  chrome.contextMenus.remove(id, () => {
    void chrome.runtime.lastError;
    chrome.contextMenus.create({ id, title, contexts: ["action"] }, () => void chrome.runtime.lastError);
  });
}

/** A click on one of our context-menu items: its id and the tab it was used on (a user gesture). */
export function onMenuClicked(fn: (id: string, tabId: number | undefined) => void): void {
  chrome.contextMenus.onClicked.addListener((info, tab) => fn(String(info.menuItemId), tab?.id));
}

export function onInstalled(fn: () => void): void {
  chrome.runtime.onInstalled.addListener(() => fn());
}

/** The active tab became `tabId`. */
export function onTabActivated(fn: (tabId: number) => void): void {
  chrome.tabs.onActivated.addListener((i) => fn(i.tabId));
}

/** A tab navigated (`url` set) or finished loading (`complete`). */
export function onTabUpdated(fn: (tabId: number, url: string | undefined, complete: boolean) => void): void {
  chrome.tabs.onUpdated.addListener((tabId, info) => {
    if (info.url !== undefined || info.status === "complete") fn(tabId, info.url, info.status === "complete");
  });
}

export function onTabRemoved(fn: (tabId: number) => void): void {
  chrome.tabs.onRemoved.addListener((tabId) => fn(tabId));
}

export async function tabUrl(tabId: number): Promise<string | undefined> {
  try {
    const t = await chrome.tabs.get(tabId);
    return typeof t.url === "string" ? t.url : undefined;
  } catch {
    return undefined;
  }
}

/** Navigates a tab (the panel's "Open"; navigation only). */
export async function navigateTab(tabId: number, url: string): Promise<void> {
  await chrome.tabs.update(tabId, { url });
}

/** Opens `url` in a new, active tab (the desktop's open target, paired); returns its id. */
export async function createTab(url: string): Promise<number | undefined> {
  const t = await chrome.tabs.create({ url, active: true });
  return t.id;
}
