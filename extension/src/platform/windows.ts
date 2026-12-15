// Popup windows for extension pages (the passkey confirm window, PLAN §4 "Passkeys (D5b)"). Part of
// the platform module (D15): the only `chrome.windows` use. `windows.create` and `onRemoved` need no
// permission.

export interface OpenedWindow {
  readonly windowId: number;
  /** The tab of the window's page (the confirm page's `sender.tab.id`). */
  readonly tabId: number;
}

/** Opens a packaged extension page in a small focused popup window. */
export async function openPopupWindow(path: string, width: number, height: number): Promise<OpenedWindow> {
  const w = await chrome.windows.create({ url: chrome.runtime.getURL(path), type: "popup", width, height, focused: true });
  const tabId = w?.tabs?.[0]?.id;
  if (w?.id === undefined || tabId === undefined) throw new Error("window_failed");
  return { windowId: w.id, tabId };
}

/** Closes a window; already closed is fine. */
export async function closeWindow(windowId: number): Promise<void> {
  try {
    await chrome.windows.remove(windowId);
  } catch {
    // gone
  }
}

/** Listens for closed windows. Register at the worker's top level (MV3). */
export function onWindowRemoved(fn: (windowId: number) => void): void {
  chrome.windows.onRemoved.addListener(fn);
}

/**
 * A tab's place in front of the user now (review P4C-2): whether it is its window's active tab, and
 * whether that window is focused and not minimised. `null` when the tab or window is gone. Needs no
 * permission (`active` and `windowId` aren't gated by `tabs`).
 */
export async function tabState(tabId: number): Promise<{ active: boolean; windowFocused: boolean; windowState: string } | null> {
  try {
    const tab = await chrome.tabs.get(tabId);
    const win = await chrome.windows.get(tab.windowId);
    return { active: tab.active === true, windowFocused: win.focused === true, windowState: String(win.state ?? "normal") };
  } catch {
    return null;
  }
}
