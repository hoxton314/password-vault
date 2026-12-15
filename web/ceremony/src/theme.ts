// The account's UI theme on /ceremony (data-model §2.9): the web viewer on this origin caches it in
// its IndexedDB (`pvault-viewer` / `device` / `theme`); this page only reads that one key, read-only,
// and never creates the database (a browser that never ran the viewer stays graphite). Nothing else of
// the viewer's data is touched, nothing is written, and no URL parameter can choose the theme.

import { THEME_KEY, type ThemeId, VIEWER_DB, VIEWER_STORE, themeFromCached } from "./logic.js";

function readCached(): Promise<unknown> {
  return new Promise((resolve) => {
    let open: IDBOpenDBRequest;
    try {
      open = indexedDB.open(VIEWER_DB);
    } catch {
      resolve(undefined);
      return;
    }
    // A database that doesn't exist yet would be created: abort that (no viewer here, nothing cached).
    open.onupgradeneeded = () => open.transaction?.abort();
    open.onerror = () => resolve(undefined);
    open.onblocked = () => resolve(undefined);
    open.onsuccess = () => {
      const db = open.result;
      // Let go at once if the viewer deletes or upgrades it ("Forget this browser").
      db.onversionchange = () => db.close();
      try {
        if (!db.objectStoreNames.contains(VIEWER_STORE)) {
          db.close();
          resolve(undefined);
          return;
        }
        const get = db.transaction(VIEWER_STORE, "readonly").objectStore(VIEWER_STORE).get(THEME_KEY);
        get.onsuccess = () => {
          db.close();
          resolve(get.result);
        };
        get.onerror = () => {
          db.close();
          resolve(undefined);
        };
      } catch {
        db.close();
        resolve(undefined);
      }
    };
  });
}

/** Draws the page in the cached account theme (graphite when there is none or it can't be read). */
export async function applyCachedTheme(): Promise<ThemeId> {
  let t: ThemeId = "graphite";
  try {
    t = themeFromCached(await readCached());
  } catch {
    // graphite
  }
  document.documentElement.setAttribute("data-theme", t);
  return t;
}
