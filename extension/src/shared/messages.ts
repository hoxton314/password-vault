// The message protocol between the extension's contexts (TM-R27, DC-7, DC-8):
//
//   popup / setup page ──runtime.sendMessage──▶ service worker ──port RPC──▶ offscreen (WASM, keys)
//   content script     ──runtime.sendMessage──▶ service worker
//   inline iframe      ──runtime.Port─────────▶ service worker (context only via port + one-time token)
//   service worker     ──tabs.sendMessage({documentId})──▶ content script (fills)
//
// Every message is `unknown` until a parser here accepts it; parsers refuse extra keys and bound
// every string. Who may send what is decided in src/background/senders.ts from browser-set sender
// fields; nothing a message carries says who sent it or which page it is about.

import { type FillWhich, isFillWhich } from "./rotation-autofill.js";
import { type RotationFormReport, type RotationPageRequest, parseRotationFormReport, parseRotationPageRequest } from "./rotation-types.js";
import { type ThemeId, isThemeId } from "./theme.js";
import { parseIconItems } from "./item-icon.js";
import { isCountryCode, parseAccepted, parseChoice, parseTyped } from "./identity.js";
import { isCcType, parseCardAccepted } from "./card.js";
import { type RecipeFormReport, type RecipePageRequest, parseRecipeFormReport, parseRecipePageRequest } from "./recipe.js";
import { type Lifetime, type PasteSettings, MAX_TITLE_CHARS, MAX_TEXT_BYTES, isLifetime } from "./paste.js";
import { type Obj, hasExactly, isB64Url, isInt, isObj, isStr } from "./validate.js";

/**
 * Every answer from the service worker: a result or a stable snake_case error code. `retry_after_s`
 * only with `pair_refused_cooldown` (the daemon's pairing cool-down, seconds left), when it said.
 */
export type Reply<T = unknown> =
  | { readonly ok: true; readonly result: T }
  | { readonly ok: false; readonly error: string; readonly retry_after_s?: number };

export function ok<T>(result: T): Reply<T> {
  return { ok: true, result };
}

export function err(error: string, retryAfterS?: number | null): Reply<never> {
  return retryAfterS === undefined || retryAfterS === null ? { ok: false, error } : { ok: false, error, retry_after_s: retryAfterS };
}

export function parseReply(v: unknown): Reply<unknown> | null {
  if (!isObj(v)) return null;
  if (v["ok"] === true && hasExactly(v, ["ok", "result"])) return { ok: true, result: v["result"] };
  if (v["ok"] === false && hasExactly(v, ["ok", "error"]) && isErrorCode(v["error"])) {
    return { ok: false, error: v["error"] };
  }
  if (v["ok"] === false && hasExactly(v, ["ok", "error", "retry_after_s"]) && isErrorCode(v["error"]) && isInt(v["retry_after_s"], 0, MAX_RETRY_AFTER_S)) {
    return { ok: false, error: v["error"], retry_after_s: v["retry_after_s"] };
  }
  return null;
}

/** Upper bound for a `retry_after_s` taken from the daemon (a day; the daemon's cool-down is 5 min). */
export const MAX_RETRY_AFTER_S = 86_400;

export function isErrorCode(v: unknown): v is string {
  return isStr(v, 64, 1) && /^[a-z0-9_]+$/.test(v);
}

// Limits for strings that come from users and pages.
export const MAX = {
  mp: 1024,
  /** The master password as UTF-8 bytes (SecretBytes). */
  mpBytes: 4096,
  username: 256,
  deviceName: 64,
  query: 256,
  credentialJson: 64 * 1024,
  password: 4096,
  token: 64,
} as const;

/**
 * A secret (the master password) as its UTF-8 bytes in a plain number array (P4A-6, crypto §11).
 * Measured (Chromium 159, MV3): runtime messages and ports are JSON-serialised, so a `Uint8Array`
 * arrives as `{"0":…,"1":…}`; a number array survives and, unlike a string, every copy can be zeroed
 * after use (`wipeBytes`). The input field's string and the browser's own IPC copies remain (residual).
 */
export type SecretBytes = number[];

export function isSecretBytes(v: unknown, max: number): v is SecretBytes {
  if (!Array.isArray(v) || v.length < 1 || v.length > max) return false;
  for (const b of v) if (typeof b !== "number" || !Number.isInteger(b) || b < 0 || b > 255) return false;
  return true;
}

/** Encodes a string the user typed into SecretBytes (the caller clears the input). */
export function secretBytes(s: string): SecretBytes {
  const u = new TextEncoder().encode(s);
  const out = Array.from(u);
  u.fill(0);
  return out;
}

/** Zeroes a byte array in place (after it was posted or copied). */
export function wipeBytes(b: { fill(v: number): unknown } | null | undefined): void {
  b?.fill(0);
}

export type CopyField = "username" | "password" | "totp";
const COPY_FIELDS: readonly CopyField[] = ["username", "password", "totp"];

// ---------------------------------------------------------------------------------------------------
// Extension pages (popup, setup tab) → service worker

export type PageRequest =
  | { readonly type: "state.get" }
  | { readonly type: "unlock"; readonly mp: SecretBytes }
  | { readonly type: "lock" }
  | { readonly type: "enrol.begin"; readonly username: string; readonly deviceName: string; readonly mp: SecretBytes }
  | { readonly type: "enrol.finish"; readonly credentialJson: string }
  /** `approvalId`: a keyless setup tab cancels only its own enrolment (another tab may have replaced it). */
  | { readonly type: "enrol.cancel"; readonly approvalId?: string }
  /** Keyless account (crypto §26.4): the approval's state (`waiting`, `approved`, …), polled every 2 s. */
  | { readonly type: "enrol.approvalState"; readonly approvalId: string }
  /** Keyless account: finish the enrolment once another device approved it. */
  | { readonly type: "enrol.finishApproved"; readonly approvalId: string }
  /** Keyless account (api.md §19.2): the open delayed actions, `{actions: ActionView[]}` (read-only). */
  | { readonly type: "account.actions" }
  /** Whether this build allows keyless mode (install-policy §1), `{keyless: boolean}`: wording only. */
  | { readonly type: "build.keyless" }
  | { readonly type: "tab.matches" }
  | { readonly type: "tab.fill"; readonly vaultId: string; readonly itemId: string }
  | { readonly type: "vault.search"; readonly query: string }
  /**
   * Item icons (data-model §17) for the popup's visible list rows and its item header: ≤ 40 items →
   * `{icons: [{vault_id, item_id, width, height, rgba}]}` (base64 of 64×64 RGBA, or 32×32 for a legacy
   * icon; only items that have one).
   */
  | { readonly type: "vault.itemIcons"; readonly items: ReadonlyArray<{ readonly vaultId: string; readonly itemId: string }> }
  /** `approve` (D116): the owner said "copy anyway" for a login that doesn't match the page (paired). */
  | { readonly type: "vault.copy"; readonly vaultId: string; readonly itemId: string; readonly field: CopyField; readonly approve?: true }
  | { readonly type: "vault.totp"; readonly vaultId: string; readonly itemId: string }
  | { readonly type: "generate.password"; readonly minLength: number | null; readonly maxLength: number | null }
  | { readonly type: "generate.passphrase"; readonly words: number }
  | { readonly type: "alert.dismiss" }
  // Fill (popup, autofill feature; fill-messages.ts)
  /** Matches for every frame of the active tab that reported login/OTP fields (url-matching §7.1). */
  | { readonly type: "tab.frames" }
  /**
   * Fill into one document of the active tab (DC-8). `mode`: see FillMode. `which` (Phase 6, optional,
   * absent = current): "candidate" fills an unconfirmed rotation's new password (mode `match` only).
   */
  | { readonly type: "tab.fillFrame"; readonly vaultId: string; readonly itemId: string; readonly documentId: string; readonly mode: FillMode; readonly which?: FillWhich }
  /** D49 confirm sheet: allow the item in that frame's origin under the tab's top page. */
  | { readonly type: "tab.allowFrame"; readonly vaultId: string; readonly itemId: string; readonly documentId: string }
  /** F2 (form-fill.md §10.5): "Fix fields on this page" for a matched item: the tab's frames enter pick mode. */
  | { readonly type: "tab.pickField"; readonly vaultId: string; readonly itemId: string }
  /** F2: the popup item view's Remove of one field correction. */
  | { readonly type: "tab.removeCorrection"; readonly vaultId: string; readonly itemId: string; readonly correctionId: string }
  /** D24: the MP again before one use of a sensitive item (popup only, DC-7). */
  | { readonly type: "vault.reauth"; readonly vaultId: string; readonly itemId: string; readonly mp: SecretBytes }
  // Save/update prompt and generator (src/background/save.ts)
  | { readonly type: "save.pending" }
  /** `mp`: only for the update of a sensitive (D24) item, asked for in the popup (P4A-2). */
  /** `vaultId`: the popup's choice after `vault_choice_required` (P4B-5), else null. */
  /** `as_new` (D115): "Save as new" on an "Update password?" prompt: a second login, the old one unchanged. */
  | { readonly type: "save.commit"; readonly action: "new" | "update" | "as_new"; readonly mp: SecretBytes | null; readonly vaultId: string | null }
  /** The vaults a new login may go to (`vault_choice_required`). */
  | { readonly type: "save.vaults" }
  | { readonly type: "save.dismiss" }
  /** D115 "Never here": the pending new login is dropped and its host goes on the account's list. */
  | { readonly type: "save.never" }
  /** The list for the active tab's page: `{host, never}` (`host` null: not a web page). */
  | { readonly type: "never.get" }
  | { readonly type: "never.set"; readonly on: boolean }
  /** Logins submitted while locked, so not saved (form-fill.md §13.1): `{hosts}`. */
  | { readonly type: "save.missed" }
  | { readonly type: "save.missedDismiss"; readonly host: string }
  | { readonly type: "generated.copy"; readonly value: string }
  | { readonly type: "generated.fill"; readonly value: string }
  // Paired mode (D65): pairing with the desktop app and its lock follow (src/background/native-session.ts)
  /** Which desktop app answers on native messaging: `{desktop: "v2" | "outdated" | "none"}`. */
  | { readonly type: "native.probe" }
  /** Starts a pairing; answers `{code}` (6 characters) once the daemon raised its prompt. */
  | { readonly type: "pair.begin"; readonly label: string }
  /**
   * Waits for the desktop app's decision on the open pairing: `{confirm: true}` once it approved (v2.2:
   * the owner now types the code 2 it shows, `pair.confirm`), or `pair_refused_<reason>`.
   */
  | { readonly type: "pair.wait" }
  /**
   * v2.2: the code 2 the owner typed. A match: the new StateView (or `daemon_key_changed`); a mismatch
   * abandons the pairing (`pair_code_mismatch`).
   */
  | { readonly type: "pair.confirm"; readonly code: string }
  /** After `daemon_key_changed` (D65B-2): the owner accepts the desktop app's new key. */
  | { readonly type: "pair.accept" }
  | { readonly type: "pair.cancel" }
  /** Forgets the pairing here (the desktop app's "Paired browsers" list still has it). */
  | { readonly type: "unpair" }
  /** Asks the desktop app to show its unlock prompt (D61); the unlock arrives as an event. */
  | { readonly type: "unlock.desktop" }
  // Design v3 popup (board 14 E-Popup, lead decisions 4 and 6)
  /** "Clear now": clears a copy of ours still waiting for its 30 s clear (the offscreen `clipboardClear`). */
  | { readonly type: "clipboard.clear" }
  /** Footer "Open desktop app" (paired only): native v2 `open_app`, the daemon opens/focuses its window. */
  | { readonly type: "desktop.open" }
  /**
   * Settings → Theme (data-model §2.9): writes the account's theme. Standalone `VaultSession.setTheme`,
   * paired the daemon's `set_theme`; unlocked and online only.
   */
  | { readonly type: "theme.set"; readonly theme: ThemeId }
  // F3 identities (docs/spec/form-fill.md §11; src/background/identity.ts)
  /** The identities for the active tab (when one of its frames has an identity group): `{identities, form}`. */
  | { readonly type: "tab.identities" }
  /** "Fill" on an identity: opens the in-page preview on that identity (never fills by itself, §11.6). */
  | { readonly type: "tab.identityFill"; readonly vaultId: string; readonly itemId: string }
  /** A step waiting for the MP here (standalone: an ID-number fill or a sensitive identity's preview). */
  | { readonly type: "identity.pending" }
  /** The MP for that step (popup only, DC-7). */
  | { readonly type: "identity.reauth"; readonly mp: SecretBytes }
  | { readonly type: "identity.cancel" }
  /** The tab's pending "Save address" / "Update <identity>" (§11.7). */
  | { readonly type: "idsave.pending" }
  /**
   * `accepted`: the change keys kept ticked (update); `country`: the owner's pick when the form had none;
   * `mp`: a sensitive identity's update (standalone); `vaultId`: after `vault_choice_required`.
   */
  | {
      readonly type: "idsave.commit";
      readonly action: "new" | "update";
      readonly accepted: readonly string[];
      readonly country: string | null;
      readonly mp: SecretBytes | null;
      readonly vaultId: string | null;
    }
  | { readonly type: "idsave.dismiss" }
  // F5 custom form recipes (docs/spec/form-fill.md §14; src/background/recipes.ts)
  | RecipePageRequest
  // F4 cards (docs/spec/form-fill.md §12; src/background/card.ts)
  /** The cards for the active tab: `{cards, form}` (`form`: the top frame has a card group, §12.3). */
  | { readonly type: "tab.cards" }
  /** "Fill" on a card: opens the in-page preview in the top frame's card group (never fills by itself). */
  | { readonly type: "tab.cardFill"; readonly vaultId: string; readonly itemId: string }
  /** A card fill waiting for the MP here (standalone: every card fill, D70; DC-7). */
  | { readonly type: "card.pending" }
  | { readonly type: "card.reauth"; readonly mp: SecretBytes }
  | { readonly type: "card.cancel" }
  /** The tab's pending "Save card" / "Update <card>" (§12.7). */
  | { readonly type: "cardsave.pending" }
  /** `accepted`: change keys kept ticked (update); `saveCvv`: "Also save the security code" (new). */
  | {
      readonly type: "cardsave.commit";
      readonly action: "new" | "update";
      readonly accepted: readonly string[];
      readonly saveCvv: boolean;
      readonly mp: SecretBytes | null;
      readonly vaultId: string | null;
    }
  | { readonly type: "cardsave.dismiss" }
  /**
   * F4 (D69, orchestrator 2026-11-22): the card preview of a frame too small for the inline iframe, in
   * the toolbar popup or a small extension window. `token` = the window's (from its URL), null = the
   * active tab's pending one (the toolbar popup). Masked preview only; values never come here.
   */
  | { readonly type: "card.popout"; readonly token: string | null }
  | { readonly type: "card.popoutPreview"; readonly token: string; readonly vaultId: string; readonly itemId: string }
  /** `mp`: standalone (no quick-unlock PIN): the master password for this one fill; paired: null. */
  | { readonly type: "card.popoutFill"; readonly token: string; readonly vaultId: string; readonly itemId: string; readonly fields: readonly number[]; readonly mp: SecretBytes | null }
  | { readonly type: "card.popoutCancel"; readonly token: string }
  // D72 Paste (popup "Paste" tab; src/background/paste.ts, shapes in src/shared/paste.ts)
  /**
   * The list view (standalone: the offscreen document's; paired: the desktop app's `paste_list`).
   * `refresh`: list on the server first (standalone; the popup opening), else the last list.
   */
  | { readonly type: "paste.list"; readonly refresh: boolean }
  /** A send from the composer: `text`, or (standalone) `fileUrl`, a `blob:` URL of the popup's own. */
  | {
      readonly type: "paste.send";
      readonly text: string | null;
      readonly fileUrl: string | null;
      readonly fileName: string | null;
      readonly fileMime: string | null;
      readonly composer: ComposerWire;
    }
  /** Copy (the copy-and-clear path; Secret pastes cleared after 30 s). `take`: a waiting one-time paste. */
  | { readonly type: "paste.copy"; readonly pasteId: string; readonly take: boolean }
  /** A paste's text on an explicit click (Reveal, "show all"); a Secret one only with `reveal`. */
  | { readonly type: "paste.text"; readonly pasteId: string; readonly reveal: boolean }
  | { readonly type: "paste.take"; readonly pasteId: string }
  | { readonly type: "paste.pin"; readonly pasteId: string; readonly pinned: boolean }
  | { readonly type: "paste.expiry"; readonly pasteId: string; readonly lifetime: Lifetime }
  | { readonly type: "paste.delete"; readonly pasteId: string }
  /** Standalone: an image preview as a short-lived `blob:` URL (§10); a Secret image only with `reveal`. */
  | { readonly type: "paste.preview"; readonly pasteId: string; readonly reveal: boolean }
  /** Standalone: "Save as…" as a `blob:` URL the popup downloads, then revokes (`paste.revoke`). */
  | { readonly type: "paste.save"; readonly pasteId: string }
  | { readonly type: "paste.revoke"; readonly url: string }
  /** Standalone: a paste reset (needs reset, rollback). */
  | { readonly type: "paste.reset" }
  /** The account's devices for "Send to <device>" and sender names (api §18.5a): `{device_id, devices}`. */
  | { readonly type: "paste.devices" }
  /** The per-device paste settings (§9). */
  | { readonly type: "paste.settings" }
  | { readonly type: "paste.setSettings"; readonly settings: PasteSettings }
  // Phase 6 rotation side panel (src/sidepanel, src/background/rotation.ts; shapes in rotation-types.ts)
  | RotationPageRequest;

/** The composer's choices (paste.md §2, §4), as `paste.send` carries them. */
export interface ComposerWire {
  readonly secret: boolean;
  readonly once: boolean;
  readonly pinned: boolean;
  readonly lifetime: Lifetime;
  readonly lifetimeChosen: boolean;
  readonly title: string;
  /** A device id (api §18.5a), or null = all my devices. */
  readonly target: string | null;
}

function isComposerWire(v: unknown): v is ComposerWire {
  return (
    isObj(v) &&
    hasExactly(v, ["secret", "once", "pinned", "lifetime", "lifetimeChosen", "title", "target"]) &&
    (v["target"] === null || isB64Url(v["target"], 64)) &&
    typeof v["secret"] === "boolean" &&
    typeof v["once"] === "boolean" &&
    typeof v["pinned"] === "boolean" &&
    isLifetime(v["lifetime"]) &&
    typeof v["lifetimeChosen"] === "boolean" &&
    isStr(v["title"], MAX_TITLE_CHARS * 2)
  );
}

function isPasteSettings(v: unknown): v is PasteSettings {
  return (
    isObj(v) &&
    hasExactly(v, ["notifications", "autoCopy", "defaultLifetime"]) &&
    typeof v["notifications"] === "boolean" &&
    typeof v["autoCopy"] === "boolean" &&
    isLifetime(v["defaultLifetime"])
  );
}

/** A `blob:` URL of the extension's own origin (the popup's file for a send). */
const OWN_BLOB_URL = new RegExp("^blob:chrome-extension://[a-p]{32}/[0-9a-f-]{36}$");

export function isOwnBlobUrl(v: unknown): v is string {
  return isStr(v, 256, 1) && OWN_BLOB_URL.test(v);
}

/**
 * How the popup asks for a fill: `match` = the matcher must allow a fill there; `sibling` = "Fill
 * once" for a sibling after its confirm sheet (url-matching §8); `manual` = a search result on a host
 * it doesn't match, after the TM-R25 warning (https top frame only).
 */
export type FillMode = "match" | "sibling" | "manual";
const FILL_MODES: readonly FillMode[] = ["match", "sibling", "manual"];

export type PageRequestType = PageRequest["type"];

function ids(m: Obj): boolean {
  return isB64Url(m["vaultId"], 64) && isB64Url(m["itemId"], 64);
}

/** A keyless enrolment's approval id (16 bytes, unpadded base64url). */
export function isApprovalId(v: unknown): v is string {
  return isStr(v, 22, 22) && /^[A-Za-z0-9_-]{22}$/.test(v);
}

function intOrNull(v: unknown, min: number, max: number): boolean {
  return v === null || isInt(v, min, max);
}

/** Parses a message from an extension page, or returns null. */
export function parsePageRequest(m: unknown): PageRequest | null {
  if (!isObj(m) || !isStr(m["type"], 32)) return null;
  switch (m["type"]) {
    case "state.get":
    case "lock":
    case "account.actions":
    case "build.keyless":
    case "tab.matches":
    case "alert.dismiss":
    case "native.probe":
    case "pair.wait":
    case "pair.accept":
    case "pair.cancel":
    case "unpair":
    case "unlock.desktop":
    case "clipboard.clear":
    case "desktop.open":
      return hasExactly(m, ["type"]) ? (m as PageRequest) : null;
    case "theme.set":
      return hasExactly(m, ["type", "theme"]) && isThemeId(m["theme"]) ? (m as PageRequest) : null;
    case "pair.begin":
      return hasExactly(m, ["type", "label"]) && isStr(m["label"], 64, 1) ? (m as PageRequest) : null;
    case "pair.confirm":
      return hasExactly(m, ["type", "code"]) && isStr(m["code"], 32) ? (m as PageRequest) : null;
    case "unlock":
      return hasExactly(m, ["type", "mp"]) && isSecretBytes(m["mp"], MAX.mpBytes) ? (m as PageRequest) : null;
    case "enrol.begin":
      return hasExactly(m, ["type", "username", "deviceName", "mp"]) &&
        isStr(m["username"], MAX.username, 1) &&
        isStr(m["deviceName"], MAX.deviceName, 1) &&
        isSecretBytes(m["mp"], MAX.mpBytes)
        ? (m as PageRequest)
        : null;
    case "enrol.cancel":
      return hasExactly(m, ["type"]) || (hasExactly(m, ["type", "approvalId"]) && isApprovalId(m["approvalId"])) ? (m as PageRequest) : null;
    case "enrol.approvalState":
    case "enrol.finishApproved":
      return hasExactly(m, ["type", "approvalId"]) && isApprovalId(m["approvalId"]) ? (m as PageRequest) : null;
    case "enrol.finish":
      return hasExactly(m, ["type", "credentialJson"]) && isStr(m["credentialJson"], MAX.credentialJson, 2)
        ? (m as PageRequest)
        : null;
    case "tab.fill":
    case "vault.totp":
      return hasExactly(m, ["type", "vaultId", "itemId"]) && ids(m) ? (m as PageRequest) : null;
    case "vault.copy":
      return (hasExactly(m, ["type", "vaultId", "itemId", "field"]) || (hasExactly(m, ["type", "vaultId", "itemId", "field", "approve"]) && m["approve"] === true)) &&
        ids(m) &&
        COPY_FIELDS.includes(m["field"] as CopyField)
        ? (m as PageRequest)
        : null;
    case "vault.search":
      return hasExactly(m, ["type", "query"]) && isStr(m["query"], MAX.query) ? (m as PageRequest) : null;
    case "vault.itemIcons":
      return hasExactly(m, ["type", "items"]) && parseIconItems(m["items"]) !== null ? (m as PageRequest) : null;
    case "generate.password":
      return hasExactly(m, ["type", "minLength", "maxLength"]) &&
        intOrNull(m["minLength"], 1, 1024) &&
        intOrNull(m["maxLength"], 1, 1024)
        ? (m as PageRequest)
        : null;
    case "generate.passphrase":
      return hasExactly(m, ["type", "words"]) && isInt(m["words"], 1, 64) ? (m as PageRequest) : null;
    case "tab.frames":
      return hasExactly(m, ["type"]) ? (m as PageRequest) : null;
    case "tab.fillFrame":
      return (hasExactly(m, ["type", "vaultId", "itemId", "documentId", "mode"]) ||
        (hasExactly(m, ["type", "vaultId", "itemId", "documentId", "mode", "which"]) && isFillWhich(m["which"]))) &&
        ids(m) &&
        isDocumentId(m["documentId"]) &&
        FILL_MODES.includes(m["mode"] as FillMode)
        ? (m as PageRequest)
        : null;
    case "tab.allowFrame":
      return hasExactly(m, ["type", "vaultId", "itemId", "documentId"]) && ids(m) && isDocumentId(m["documentId"])
        ? (m as PageRequest)
        : null;
    case "tab.pickField":
      return hasExactly(m, ["type", "vaultId", "itemId"]) && ids(m) ? (m as PageRequest) : null;
    case "tab.removeCorrection":
      return hasExactly(m, ["type", "vaultId", "itemId", "correctionId"]) && ids(m) && isB64Url(m["correctionId"], 32) ? (m as PageRequest) : null;
    case "vault.reauth":
      return hasExactly(m, ["type", "vaultId", "itemId", "mp"]) && ids(m) && isSecretBytes(m["mp"], MAX.mpBytes) ? (m as PageRequest) : null;
    case "never.set":
      return hasExactly(m, ["type", "on"]) && typeof m["on"] === "boolean" ? (m as PageRequest) : null;
    case "save.missedDismiss":
      return hasExactly(m, ["type", "host"]) && isStr(m["host"], 300, 1) ? (m as PageRequest) : null;
    case "save.pending":
    case "save.dismiss":
    case "save.vaults":
    case "save.never":
    case "save.missed":
    case "never.get":
      return hasExactly(m, ["type"]) ? (m as PageRequest) : null;
    case "tab.identities":
    case "identity.pending":
    case "identity.cancel":
    case "idsave.pending":
    case "idsave.dismiss":
      return hasExactly(m, ["type"]) ? (m as PageRequest) : null;
    case "tab.recipes":
    case "recipe.preview":
    case "recipe.fill":
    case "recipe.draft":
    case "recipe.save":
      return parseRecipePageRequest(m);
    case "tab.identityFill":
      return hasExactly(m, ["type", "vaultId", "itemId"]) && ids(m) ? (m as PageRequest) : null;
    case "tab.cards":
    case "card.pending":
    case "card.cancel":
    case "cardsave.pending":
    case "cardsave.dismiss":
      return hasExactly(m, ["type"]) ? (m as PageRequest) : null;
    case "tab.cardFill":
      return hasExactly(m, ["type", "vaultId", "itemId"]) && ids(m) ? (m as PageRequest) : null;
    case "card.reauth":
      return hasExactly(m, ["type", "mp"]) && isSecretBytes(m["mp"], MAX.mpBytes) ? (m as PageRequest) : null;
    case "card.popout":
      return hasExactly(m, ["type", "token"]) && (m["token"] === null || isPopoutToken(m["token"])) ? (m as PageRequest) : null;
    case "card.popoutPreview":
      return hasExactly(m, ["type", "token", "vaultId", "itemId"]) && isPopoutToken(m["token"]) && ids(m) ? (m as PageRequest) : null;
    case "card.popoutCancel":
      return hasExactly(m, ["type", "token"]) && isPopoutToken(m["token"]) ? (m as PageRequest) : null;
    case "card.popoutFill":
      return hasExactly(m, ["type", "token", "vaultId", "itemId", "fields", "mp"]) &&
        isPopoutToken(m["token"]) &&
        ids(m) &&
        Array.isArray(m["fields"]) &&
        m["fields"].length > 0 &&
        m["fields"].length <= 32 &&
        m["fields"].every((f) => isInt(f, 0, 199)) &&
        new Set(m["fields"]).size === m["fields"].length &&
        (m["mp"] === null || isSecretBytes(m["mp"], MAX.mpBytes))
        ? (m as PageRequest)
        : null;
    case "cardsave.commit":
      return hasExactly(m, ["type", "action", "accepted", "saveCvv", "mp", "vaultId"]) &&
        (m["action"] === "new" || m["action"] === "update") &&
        parseCardAccepted(m["accepted"]) !== null &&
        typeof m["saveCvv"] === "boolean" &&
        (m["mp"] === null || isSecretBytes(m["mp"], MAX.mpBytes)) &&
        (m["vaultId"] === null || isB64Url(m["vaultId"], 64))
        ? (m as PageRequest)
        : null;
    case "identity.reauth":
      return hasExactly(m, ["type", "mp"]) && isSecretBytes(m["mp"], MAX.mpBytes) ? (m as PageRequest) : null;
    case "idsave.commit":
      return hasExactly(m, ["type", "action", "accepted", "country", "mp", "vaultId"]) &&
        (m["action"] === "new" || m["action"] === "update") &&
        parseAccepted(m["accepted"]) !== null &&
        (m["country"] === null || isCountryCode(m["country"])) &&
        (m["mp"] === null || isSecretBytes(m["mp"], MAX.mpBytes)) &&
        (m["vaultId"] === null || isB64Url(m["vaultId"], 64))
        ? (m as PageRequest)
        : null;
    case "save.commit":
      return hasExactly(m, ["type", "action", "mp", "vaultId"]) &&
        (m["action"] === "new" || m["action"] === "update" || m["action"] === "as_new") &&
        (m["mp"] === null || isSecretBytes(m["mp"], MAX.mpBytes)) &&
        (m["vaultId"] === null || isB64Url(m["vaultId"], 64))
        ? (m as PageRequest)
        : null;
    case "generated.copy":
    case "generated.fill":
      return hasExactly(m, ["type", "value"]) && isStr(m["value"], MAX.password, 1) ? (m as PageRequest) : null;
    case "paste.list":
      return hasExactly(m, ["type", "refresh"]) && typeof m["refresh"] === "boolean" ? (m as PageRequest) : null;
    case "paste.reset":
    case "paste.settings":
    case "paste.devices":
      return hasExactly(m, ["type"]) ? (m as PageRequest) : null;
    case "paste.send": {
      if (!hasExactly(m, ["type", "text", "fileUrl", "fileName", "fileMime", "composer"]) || !isComposerWire(m["composer"])) return null;
      const text = m["text"] === null || isStr(m["text"], MAX_TEXT_BYTES, 1);
      const file = m["fileUrl"] === null ? m["fileName"] === null && m["fileMime"] === null : isOwnBlobUrl(m["fileUrl"]) && isStr(m["fileName"], 1024) && isStr(m["fileMime"], 255);
      return text && file && (m["text"] === null) !== (m["fileUrl"] === null) ? (m as PageRequest) : null;
    }
    case "paste.copy":
      return hasExactly(m, ["type", "pasteId", "take"]) && isB64Url(m["pasteId"], 64) && typeof m["take"] === "boolean" ? (m as PageRequest) : null;
    case "paste.text":
    case "paste.preview":
      return hasExactly(m, ["type", "pasteId", "reveal"]) && isB64Url(m["pasteId"], 64) && typeof m["reveal"] === "boolean" ? (m as PageRequest) : null;
    case "paste.take":
    case "paste.delete":
    case "paste.save":
      return hasExactly(m, ["type", "pasteId"]) && isB64Url(m["pasteId"], 64) ? (m as PageRequest) : null;
    case "paste.pin":
      return hasExactly(m, ["type", "pasteId", "pinned"]) && isB64Url(m["pasteId"], 64) && typeof m["pinned"] === "boolean" ? (m as PageRequest) : null;
    case "paste.expiry":
      return hasExactly(m, ["type", "pasteId", "lifetime"]) && isB64Url(m["pasteId"], 64) && isLifetime(m["lifetime"]) ? (m as PageRequest) : null;
    case "paste.revoke":
      return hasExactly(m, ["type", "url"]) && isStr(m["url"], 256, 1) && m["url"].startsWith("blob:") ? (m as PageRequest) : null;
    case "paste.setSettings":
      return hasExactly(m, ["type", "settings"]) && isPasteSettings(m["settings"]) ? (m as PageRequest) : null;
    default:
      // Phase 6 rotation: `rotation.*` (rotation-types.ts).
      return m["type"].startsWith("rotation.") ? parseRotationPageRequest(m) : null;
  }
}

/** A card popout's token (32 lower-case hex digits). */
export function isPopoutToken(v: unknown): v is string {
  return isStr(v, 32, 32) && /^[0-9a-f]+$/.test(v);
}

/** Chromium's documentId: 32 upper-case hex digits. */
export function isDocumentId(v: unknown): v is string {
  return isStr(v, 64, 16) && /^[0-9A-F]+$/i.test(v);
}

// ---------------------------------------------------------------------------------------------------
// Content script → service worker. A content script can only ask about its own frame: the frame's
// URL, tab, frame and document come from the browser's `MessageSender`, never from the payload.

export type ContentRequest =
  /**
   * A one-time token for the inline iframe this frame is about to create (DC-7). `pick` (F2): opened by
   * a pick-mode click; the worker honours it only while the popup's "Fix fields on this page" is pending
   * for this tab, and the iframe then opens on the teach view for that item.
   */
  | { readonly type: "content.inlineOpen"; readonly pick?: true; readonly identity?: true; readonly card?: true }
  /** A submitted login, for the save/update prompt (feature agent). */
  /** `fresh`: the form set a new password (sign-up or change), form-fill.md §13.1; absent = a sign-in. */
  | { readonly type: "content.saveCapture"; readonly username: string; readonly password: string; readonly fresh?: true }
  /**
   * This frame has visible login / OTP fields: registers it as a fill target, answers what to offer.
   * `usernameOnly` (F1, optional): its only login is an identifier-only step (form-fill.md §7.1), so a
   * fill into it carries no password.
   */
  | { readonly type: "content.fillState"; readonly login: boolean; readonly otp: boolean; readonly usernameOnly?: boolean; readonly identity?: boolean; readonly card?: readonly string[] }
  /** The outcome of a `fill.apply`; the worker checks `sender.documentId` (DC-8). */
  | { readonly type: "content.fillAck"; readonly fillId: string; readonly result: string }
  /** Top frame, on load: is a save pending for this tab (show the bar)? Also records the frame's documentId. */
  | { readonly type: "content.savePending" }
  /** A one-time token for the save bar iframe this (top) frame is about to create (DC-7). */
  | { readonly type: "content.saveBarOpen" }
  /**
   * F1: this frame's form feature record (docs/spec/form-fill.md §3) for the classifier; the answer is
   * the classification. Page text and layout only, never a value. The core checks the shape.
   */
  | { readonly type: "content.classify"; readonly record: Record<string, unknown>; readonly fillId?: string }
  /**
   * F3 (form-fill.md §11.7): a submitted identity group: the record, the group and the fields the owner
   * typed (or changed after a vault fill). The core builds the capture; nothing is kept while locked.
   */
  | { readonly type: "content.identityCapture"; readonly record: Record<string, unknown>; readonly group: number; readonly typed: ReadonlyArray<{ readonly field: number; readonly value: string; readonly option_text: string; readonly filled: boolean }> }
  /**
   * F4 (form-fill.md §12.7): a submitted card group: the record, the group and the card fields the owner
   * typed. Holds the card number: the worker passes it to the offscreen stash only (never logged).
   */
  | { readonly type: "content.cardPopout" }
  | { readonly type: "content.cardCapture"; readonly record: Record<string, unknown>; readonly group: number; readonly typed: ReadonlyArray<{ readonly field: number; readonly value: string; readonly option_text: string; readonly filled: boolean }> }
  /** Phase 6: this frame has a change-password form (answer to `rotation.probe`; rotation-types.ts). */
  | RotationFormReport
  /** F5: this frame has a form (answer to `recipe.probe`; recipe.ts). Counts only. */
  | RecipeFormReport;

export type ContentRequestType = ContentRequest["type"];

export function parseContentRequest(m: unknown): ContentRequest | null {
  if (!isObj(m) || !isStr(m["type"], 32)) return null;
  switch (m["type"]) {
    case "content.inlineOpen":
      return hasExactly(m, ["type"]) ||
        (hasExactly(m, ["type", "pick"]) && m["pick"] === true) ||
        (hasExactly(m, ["type", "identity"]) && m["identity"] === true) ||
        (hasExactly(m, ["type", "card"]) && m["card"] === true)
        ? (m as ContentRequest)
        : null;
    case "content.savePending":
    case "content.saveBarOpen":
    case "content.cardPopout":
      return hasExactly(m, ["type"]) ? (m as ContentRequest) : null;
    case "content.saveCapture":
      return (hasExactly(m, ["type", "username", "password"]) || (hasExactly(m, ["type", "username", "password", "fresh"]) && m["fresh"] === true)) &&
        isStr(m["username"], MAX.username) &&
        isStr(m["password"], MAX.password, 1)
        ? (m as ContentRequest)
        : null;
    case "content.fillState": {
      // `usernameOnly` (F1), `identity` (F3) and `card` (F4) are optional; nothing else is allowed.
      const keys = Object.keys(m);
      const known = ["type", "login", "otp", "usernameOnly", "identity", "card"];
      return keys.every((k) => known.includes(k)) &&
        typeof m["login"] === "boolean" &&
        typeof m["otp"] === "boolean" &&
        (m["usernameOnly"] === undefined || typeof m["usernameOnly"] === "boolean") &&
        (m["identity"] === undefined || typeof m["identity"] === "boolean") &&
        (m["card"] === undefined || (Array.isArray(m["card"]) && m["card"].length <= 8 && m["card"].every(isCcType)))
        ? (m as ContentRequest)
        : null;
    }
    case "content.fillAck":
      return hasExactly(m, ["type", "fillId", "result"]) && isFillId(m["fillId"]) && isErrorCode(m["result"])
        ? (m as ContentRequest)
        : null;
    case "content.classify":
      // `fillId` (F2): the re-scan of a `fill.apply`; the worker applies only that fill's item's corrections.
      return (hasExactly(m, ["type", "record"]) || (hasExactly(m, ["type", "record", "fillId"]) && isFillId(m["fillId"]))) &&
        isObj(m["record"]) &&
        jsonSize(m["record"]) <= MAX_RECORD_JSON
        ? (m as ContentRequest)
        : null;
    case "content.identityCapture":
      return hasExactly(m, ["type", "record", "group", "typed"]) && isObj(m["record"]) && jsonSize(m["record"]) <= MAX_RECORD_JSON && isInt(m["group"], 0, 49) && parseTyped(m["typed"]) !== null
        ? (m as ContentRequest)
        : null;
    case "content.cardCapture":
      return hasExactly(m, ["type", "record", "group", "typed"]) && isObj(m["record"]) && jsonSize(m["record"]) <= MAX_RECORD_JSON && isInt(m["group"], 0, 49) && parseTyped(m["typed"]) !== null
        ? (m as ContentRequest)
        : null;
    case "content.rotationForm":
      return parseRotationFormReport(m);
    case "content.recipeForm":
      return parseRecipeFormReport(m);
    default:
      return null;
  }
}

/** The largest feature record the worker relays (form-fill.md §2; the core checks the rest). */
export const MAX_RECORD_JSON = 256 * 1024;

function jsonSize(v: unknown): number {
  try {
    return JSON.stringify(v).length;
  } catch {
    return Infinity;
  }
}

export function isFillId(v: unknown): v is string {
  return isStr(v, 64, 16) && /^[0-9a-f]+$/.test(v);
}

// ---------------------------------------------------------------------------------------------------
// Inline iframe ↔ service worker (over the `pvault-inline` port)

export type InlineMessage =
  /** `origin`: of the window that posted the token in (the page's frame), checked by the worker (P4A-9). */
  | { readonly type: "inline.hello"; readonly token: string; readonly origin: string }
  /** `which` (Phase 6, optional, absent = current): the "New (unconfirmed)" row sends "candidate". */
  | { readonly type: "inline.fill"; readonly vaultId: string; readonly itemId: string; readonly which?: FillWhich }
  /** The TOTP code offered after a login fill (fill-otp.ts). */
  | { readonly type: "inline.fillOtp"; readonly vaultId: string; readonly itemId: string }
  /** F2 (form-fill.md §10.5): the field the iframe is open for is `kind` for this item. */
  | { readonly type: "inline.teach"; readonly vaultId: string; readonly itemId: string; readonly kind: CorrectionKind }
  /** F3 (§11.6): the preview of an identity on the group the iframe is open for. */
  | { readonly type: "inline.identityPlan"; readonly vaultId: string; readonly itemId: string; readonly choice: { readonly email: number; readonly phone: number } }
  /** F3: Fill the last preview's rows (the same identity and picks). */
  | { readonly type: "inline.identityFill"; readonly vaultId: string; readonly itemId: string; readonly choice: { readonly email: number; readonly phone: number } }
  /** F3 (§11.3): the ID number of this identity into the one field the iframe is open for (PIN / MP). */
  | { readonly type: "inline.identityIdFill"; readonly vaultId: string; readonly itemId: string }
  /** F4 (§12.5): the preview of a card on the group the iframe is open for (no secret in it). */
  | { readonly type: "inline.cardPreview"; readonly vaultId: string; readonly itemId: string }
  /** F4: Fill these previewed fields (the owner may untick the CVC): PIN / MP every time, this frame only. */
  | { readonly type: "inline.cardFill"; readonly vaultId: string; readonly itemId: string; readonly fields: readonly number[] }
  /** The locked menu's Unlock (D115, form-fill.md §13.4): asks for the unlock prompt; no credential here. */
  | { readonly type: "inline.unlock" }
  | { readonly type: "inline.close" };

/** What a field correction says a field is (form-fill.md §10.3). */
export type CorrectionKind = "username" | "current_password" | "new_password" | "otp" | "ignore";
export const CORRECTION_KINDS: readonly CorrectionKind[] = ["username", "current_password", "new_password", "otp", "ignore"];

export function isCorrectionKind(v: unknown): v is CorrectionKind {
  return typeof v === "string" && (CORRECTION_KINDS as readonly string[]).includes(v);
}

export function parseInlineMessage(m: unknown): InlineMessage | null {
  if (!isObj(m) || !isStr(m["type"], 32)) return null;
  switch (m["type"]) {
    case "inline.hello":
      return hasExactly(m, ["type", "token", "origin"]) && isStr(m["token"], MAX.token, 32) && /^[0-9a-f]+$/.test(m["token"]) && isStr(m["origin"], 2048, 1)
        ? (m as InlineMessage)
        : null;
    case "inline.fill":
      return (hasExactly(m, ["type", "vaultId", "itemId"]) || (hasExactly(m, ["type", "vaultId", "itemId", "which"]) && isFillWhich(m["which"]))) && ids(m)
        ? (m as InlineMessage)
        : null;
    case "inline.fillOtp":
      return hasExactly(m, ["type", "vaultId", "itemId"]) && ids(m) ? (m as InlineMessage) : null;
    case "inline.teach":
      return hasExactly(m, ["type", "vaultId", "itemId", "kind"]) && ids(m) && isCorrectionKind(m["kind"]) ? (m as InlineMessage) : null;
    case "inline.identityPlan":
    case "inline.identityFill":
      return hasExactly(m, ["type", "vaultId", "itemId", "choice"]) && ids(m) && parseChoice(m["choice"]) !== null ? (m as InlineMessage) : null;
    case "inline.identityIdFill":
    case "inline.cardPreview":
      return hasExactly(m, ["type", "vaultId", "itemId"]) && ids(m) ? (m as InlineMessage) : null;
    case "inline.cardFill":
      return hasExactly(m, ["type", "vaultId", "itemId", "fields"]) &&
        ids(m) &&
        Array.isArray(m["fields"]) &&
        m["fields"].length > 0 &&
        m["fields"].length <= 32 &&
        m["fields"].every((f) => isInt(f, 0, 199)) &&
        new Set(m["fields"]).size === m["fields"].length
        ? (m as InlineMessage)
        : null;
    case "inline.unlock":
    case "inline.close":
      return hasExactly(m, ["type"]) ? (m as InlineMessage) : null;
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------------------------------
// Service worker → content script (tabs.sendMessage with {documentId}, DC-8)

export interface FillApply {
  readonly type: "fill.apply";
  /** Echoed in `content.fillAck`. */
  readonly fillId: string;
  /** The origin the item was matched for; the content script re-checks `location.origin` (DC-8). */
  readonly origin: string;
  readonly username: string | null;
  readonly password: string | null;
  /** A TOTP code for the page's one-time-code field. */
  readonly totp: string | null;
}

/** Worker → content scripts of a tab: report your fill state again (`content.fillState`). */
export interface FillAnnounce {
  readonly type: "fill.announce";
}

/** Worker → one document: close the inline iframe (the iframe asked, `inline.close`). */
export interface FillCloseInline {
  readonly type: "fill.closeInline";
}

/**
 * F2 (form-fill.md §10.4–10.5), worker → content scripts: `fill.reclassify` = classify again even if
 * the record didn't change (a correction was added or removed, unlock, lock); `fill.pick` = enter pick
 * mode ("Fix fields on this page"); `fill.pickEnd` = leave it; `fill.teachAnchor` = answer the current
 * record and the index of the field the inline iframe is open for.
 */
export interface FillF2Control {
  readonly type: "fill.reclassify" | "fill.pick" | "fill.pickEnd" | "fill.teachAnchor" | "identity.where" | "identity.open" | "card.where" | "card.open";
}

/** Sent to the content script that asked for an inline token, for it to post into the iframe. */
export interface InlineToken {
  readonly token: string;
}

export function parseFillApply(m: unknown): FillApply | null {
  if (!isObj(m) || m["type"] !== "fill.apply" || !hasExactly(m, ["type", "fillId", "origin", "username", "password", "totp"])) {
    return null;
  }
  const strOrNull = (v: unknown, max: number): boolean => v === null || isStr(v, max);
  return isFillId(m["fillId"]) &&
    isStr(m["origin"], 2048, 1) &&
    strOrNull(m["username"], MAX.username) &&
    strOrNull(m["password"], MAX.password) &&
    (m["totp"] === null || (isStr(m["totp"], 16, 1) && /^[0-9A-Za-z]+$/.test(m["totp"])))
    ? (m as unknown as FillApply)
    : null;
}

export function parseFillControl(m: unknown): FillAnnounce | FillCloseInline | FillF2Control | null {
  if (!isObj(m) || !hasExactly(m, ["type"])) return null;
  const t = m["type"];
  return t === "fill.announce" ||
    t === "fill.closeInline" ||
    t === "fill.reclassify" ||
    t === "fill.pick" ||
    t === "fill.pickEnd" ||
    t === "fill.teachAnchor" ||
    // F3: `identity.where` = what the field the inline iframe is open for is (its group's record, the
    // field's identity type); `identity.open` = open the in-page preview (the popup's "Fill", §11.6).
    t === "identity.where" ||
    t === "identity.open" ||
    // F4: the same for the card field the iframe is open for / the popup's card "Fill" (§12.3).
    t === "card.where" ||
    t === "card.open"
    ? (m as unknown as FillAnnounce | FillCloseInline | FillF2Control)
    : null;
}

// ---------------------------------------------------------------------------------------------------
// Session state as pages see it (no secrets)

export type SessionStateName = "no_device" | "locked" | "unlocking" | "unlocked";

export interface StateView {
  readonly state: SessionStateName;
  readonly username: string | null;
  /** Why the last lock happened, while locked (`idle`, `screen_locked`, `daemon_locked`, …). */
  readonly lockReason: string | null;
  /** Set when something needs the owner's attention, e.g. `server_ip_mismatch`. */
  readonly alert: string | null;
  /** True while an enrolment is open in the offscreen document. */
  readonly enrolling: boolean;
  /** Whether the Linux daemon's lock is being followed (TM-R47; unauthenticated hint, P4B-9). */
  readonly nativeLock: "connected" | "not_connected";
  /** The last unlock said the server's KDF record changed: offer "set up this browser again" (P4B-1). */
  readonly reenrol: boolean;
  /** D65: `paired` = a thin client of the desktop app (no keys here, lock follows the daemon). */
  readonly mode: "standalone" | "paired";
  /** Paired mode: the label this browser was paired under. */
  readonly pairedLabel: string | null;
  /** Paired mode: the native-messaging session's state (native-session.ts `Link`). */
  readonly desktopLink: DesktopLink | null;
}

export type DesktopLink = "offline" | "not_running" | "connecting" | "authenticated" | "outdated" | "refused" | "not_recognised";
const DESKTOP_LINKS: readonly DesktopLink[] = ["offline", "not_running", "connecting", "authenticated", "outdated", "refused", "not_recognised"];

export function parseStateView(v: unknown): StateView | null {
  if (!isObj(v) || !hasExactly(v, ["state", "username", "lockReason", "alert", "enrolling", "nativeLock", "reenrol", "mode", "pairedLabel", "desktopLink"])) return null;
  const states: readonly SessionStateName[] = ["no_device", "locked", "unlocking", "unlocked"];
  const strOrNull = (x: unknown): boolean => x === null || isStr(x, 256);
  if (!states.includes(v["state"] as SessionStateName)) return null;
  if (!strOrNull(v["username"]) || !strOrNull(v["lockReason"]) || !strOrNull(v["alert"])) return null;
  if (typeof v["enrolling"] !== "boolean") return null;
  if (v["nativeLock"] !== "connected" && v["nativeLock"] !== "not_connected") return null;
  if (typeof v["reenrol"] !== "boolean") return null;
  if (v["mode"] !== "standalone" && v["mode"] !== "paired") return null;
  if (!strOrNull(v["pairedLabel"])) return null;
  if (v["desktopLink"] !== null && !DESKTOP_LINKS.includes(v["desktopLink"] as DesktopLink)) return null;
  return v as unknown as StateView;
}
