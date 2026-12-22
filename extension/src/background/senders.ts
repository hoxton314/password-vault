// Sender checks for the service worker's router (TM-R27, DC-7, DC-8). Pure: takes the browser-set
// `Sender` (src/platform) and our own ID/origin, returns who is talking or null.
//
// - Extension pages (popup, setup tab) must have `sender.id === runtime.id` and
//   `sender.origin === chrome-extension://<own id>`, and are told apart by the path of `sender.url`.
//   The offscreen document and the inline iframe never use one-off messages: they talk over ports,
//   checked by `classifyPort`.
// - Content scripts: `sender.id === runtime.id`, a tab, a `documentId`, a `frameId`, and an http(s)
//   `sender.url`. The frame URL used for matching is `sender.url` (browser-set), never the payload.
//   They may only ask about their own frame (messages.ts `ContentRequest`).

import type { Sender } from "../platform/index.js";
import type { ContentRequestType, PageRequestType } from "../shared/messages.js";
import { RECIPE_PAGE_TYPES } from "../shared/recipe.js";
import { ROTATION_PAGE_TYPES } from "../shared/rotation-types.js";

export type PageKind = "popup" | "setup" | "passkey" | "sidepanel";

export type Caller =
  | { readonly kind: "page"; readonly page: PageKind; readonly tabId: number | undefined }
  | {
      readonly kind: "content";
      readonly tabId: number;
      readonly frameId: number;
      readonly documentId: string;
      /** The frame's URL, from the browser. */
      readonly url: string;
      /** The tab's top-level URL, from the browser, when it reports it. */
      readonly topUrl: string | undefined;
    };

export interface Own {
  readonly id: string;
  /** `chrome-extension://<id>` */
  readonly origin: string;
}

const PAGE_PATHS: Readonly<Record<string, PageKind>> = {
  "/popup.html": "popup",
  "/pages/setup.html": "setup",
  // The passkey confirm window (src/background/passkey.ts routes its messages).
  "/pages/passkey.html": "passkey",
  // Phase 6: the rotation side panel (an extension page; no tab when shown as a side panel).
  "/sidepanel.html": "sidepanel",
};

/** `scheme://host` of a URL. (`URL.origin` is "null" for non-special schemes outside Chromium.) */
function originOf(u: URL): string {
  return `${u.protocol}//${u.host}`;
}

function pathOf(url: string, origin: string): string | null {
  try {
    const u = new URL(url);
    if (originOf(u) !== origin) return null;
    return u.pathname;
  } catch {
    return null;
  }
}

function isHttpUrl(url: string): boolean {
  try {
    const p = new URL(url).protocol;
    return p === "http:" || p === "https:";
  } catch {
    return false;
  }
}

/** Who sent a one-off message, or null to drop it. */
export function classifySender(s: Sender, own: Own): Caller | null {
  if (s.id !== own.id) return null;
  if (s.origin === own.origin) {
    if (s.url === undefined) return null;
    const path = pathOf(s.url, own.origin);
    if (path === null) return null;
    const page = Object.hasOwn(PAGE_PATHS, path) ? PAGE_PATHS[path] : undefined;
    if (page === undefined) return null;
    // The setup page is always in a tab. The popup normally isn't, but popup.html opened in a tab
    // (the e2e tests do this) is still our own page: none of our pages is web-accessible.
    if ((page === "setup" || page === "passkey") && s.tabId === undefined) return null;
    return { kind: "page", page, tabId: s.tabId };
  }
  // A content script: every browser-set field must be there.
  if (s.tabId === undefined || s.frameId === undefined || s.documentId === undefined || s.url === undefined) {
    return null;
  }
  if (!isHttpUrl(s.url)) return null;
  // The frame's origin, when the browser gives it, must agree with its URL (opaque origins excluded).
  if (s.origin !== undefined && s.origin !== new URL(s.url).origin) return null;
  if (s.documentLifecycle !== undefined && s.documentLifecycle !== "active") return null;
  return {
    kind: "content",
    tabId: s.tabId,
    frameId: s.frameId,
    documentId: s.documentId,
    url: s.url,
    topUrl: s.tabUrl,
  };
}

/** Which page may send which request. Everything not listed is refused (`not_allowed`). */
export const PAGE_ALLOWED: Readonly<Record<PageKind, readonly PageRequestType[]>> = {
  popup: [
    "state.get",
    "unlock",
    "lock",
    "tab.matches",
    "tab.fill",
    "vault.search",
    // Item icons for the list rows and the item header (data-model §17); the popup only.
    "vault.itemIcons",
    "vault.copy",
    "vault.totp",
    "generate.password",
    "generate.passphrase",
    "alert.dismiss",
    "tab.frames",
    "tab.fillFrame",
    "tab.allowFrame",
    // F2 field corrections (form-fill.md §10.5): pick mode and the item view's Remove.
    "tab.pickField",
    "tab.removeCorrection",
    "vault.reauth",
    // F3 identities (form-fill.md §11): the Identities section, the MP for an ID-number fill or a
    // sensitive identity (standalone; DC-7: never in the page), the pending "Save address".
    "tab.identities",
    "tab.identityFill",
    "identity.pending",
    "identity.reauth",
    "identity.cancel",
    "idsave.pending",
    "idsave.commit",
    "idsave.dismiss",
    // F4 cards (form-fill.md §12): the Cards section, the MP for a card fill (standalone, every time;
    // DC-7), the pending "Save card".
    "tab.cards",
    "tab.cardFill",
    "card.pending",
    "card.reauth",
    "card.cancel",
    "cardsave.pending",
    "cardsave.commit",
    "cardsave.dismiss",
    // F4 (D69, 2026-11-22): the card preview of a frame too small for the inline iframe.
    "card.popout",
    "card.popoutPreview",
    "card.popoutFill",
    "card.popoutCancel",
    // F5 custom form recipes (form-fill.md §14): the popup only.
    ...RECIPE_PAGE_TYPES,
    "save.pending",
    "save.commit",
    "save.dismiss",
    "save.vaults",
    // D115 (form-fill.md §13): "Never here", its undo, and the logins missed while locked.
    "save.never",
    "never.get",
    "never.set",
    "save.missed",
    "save.missedDismiss",
    "generated.copy",
    "generated.fill",
    // D65 paired mode. Pairing itself runs only in the setup tab (the code is shown there).
    "native.probe",
    "unpair",
    "unlock.desktop",
    // Design v3 popup: "Clear now" (decision 4) and the footer's "Open desktop app" (decision 6).
    "clipboard.clear",
    "desktop.open",
    // Settings → Theme (data-model §2.9).
    "theme.set",
    // Phase 6: "Continue rotating <title>" (lead decision Q1) asks for the tab's rotation.
    "rotation.panel",
    // D72 Paste: the popup's "Paste" tab (src/popup/paste.ts).
    "paste.list",
    "paste.send",
    "paste.copy",
    "paste.text",
    "paste.take",
    "paste.pin",
    "paste.expiry",
    "paste.delete",
    "paste.preview",
    "paste.save",
    "paste.revoke",
    "paste.reset",
    "paste.settings",
    "paste.setSettings",
    "paste.devices",
    // Keyless mode: the open delayed actions as read-only banners (api.md §19.2).
    "account.actions",
  ],
  setup: [
    "state.get",
    "unlock",
    "lock",
    "enrol.begin",
    "enrol.finish",
    "enrol.cancel",
    // Keyless mode (crypto §26.4): the approval code is shown on the setup page, which polls.
    "enrol.approvalState",
    "enrol.finishApproved",
    // The re-enrol lead names YubiKeys only in a build without keyless mode (IP-9 L7).
    "build.keyless",
    "alert.dismiss",
    // D65: the first-run choice and the pairing screen.
    "native.probe",
    "pair.begin",
    "pair.wait",
    "pair.confirm",
    "pair.accept",
    "pair.cancel",
  ],
  // `passkey.*` messages (src/passkey/protocol.ts) are routed before this table; `state.get` tells the
  // window whether the vault is paired (D65: no MP field there, the desktop app asks).
  passkey: ["state.get"],
  // Phase 6 rotation side panel: its own requests, the D24 re-auth grant (standalone, rule 6: the MP is
  // typed in the panel, an extension page). Unlocking stays in the popup.
  sidepanel: ["state.get", "vault.reauth", ...ROTATION_PAGE_TYPES],
};

export const CONTENT_ALLOWED: readonly ContentRequestType[] = [
  "content.inlineOpen",
  "content.saveCapture",
  "content.fillState",
  "content.fillAck",
  "content.savePending",
  "content.saveBarOpen",
  "content.rotationForm",
  "content.classify",
  "content.identityCapture",
  "content.cardCapture",
  "content.cardPopout",
  "content.recipeForm",
];

export type PortKind = "offscreen" | "inline";

/**
 * Who opened a port. The offscreen document: own id + origin, url = offscreen.html, no tab. The inline
 * iframe: own id + origin, url = inline.html (with `use_dynamic_url` the browser reports the dynamic
 * id's URL, so only the path is compared), inside a tab, with a frame and document.
 */
export function classifyPort(
  name: string,
  s: Sender,
  own: Own,
  names: { readonly offscreen: string; readonly inline: string },
): PortKind | null {
  if (s.id !== own.id || s.url === undefined) return null;
  let u: URL;
  try {
    u = new URL(s.url);
  } catch {
    return null;
  }
  if (u.protocol !== "chrome-extension:") return null;
  if (name === names.offscreen) {
    if (s.origin !== own.origin || originOf(u) !== own.origin) return null;
    return u.pathname === "/offscreen.html" && s.tabId === undefined ? "offscreen" : null;
  }
  if (name === names.inline) {
    if (u.pathname !== "/inline.html") return null;
    if (s.tabId === undefined || s.frameId === undefined || s.documentId === undefined) return null;
    return "inline";
  }
  return null;
}
