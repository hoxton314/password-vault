// Paired mode's vault (D65): the service worker's vault RPCs (the same method names and parameter
// shapes the offscreen VaultHost serves, src/offscreen/vault-host.ts and passkey-host.ts) mapped onto
// native-messaging protocol v2 requests, with the same result shapes, so fill, save and passkey code
// don't know which mode they run in. The daemon matches and decides; values come back for one item
// at a time and are validated exactly like WASM outputs (src/shared/vault-types.ts).
//
// Not available paired (BRIEF-D65): `manualFillValues` (TM-R25 fill of a non-matching search result)
// and copies of items that don't match the tab: `origin_mismatch` → the popup says "open the desktop
// app". `reauthenticate`: no MP in the extension, the daemon asks in its own prompt (D24).

import { MAX } from "../shared/messages.js";
import { CodeError } from "../shared/port-rpc.js";
import { hasExactly, isB64Url, isBool, isHttpUrl, isObj, isStr, type Obj } from "../shared/validate.js";
import {
  parseFillValues,
  parseFieldAnchor,
  parseMatchResult,
  parseSaveDecision,
  parseSearchResult,
  parseTotp,
  parseWritableVaults,
} from "../shared/vault-types.js";
import { isFillWhich } from "../shared/rotation-autofill.js";
import { isIdNumberType, parseAccepted, parseCaptured, parseIdentityRows, parseIdentityValues, parseSaveOffer } from "../shared/identity.js";
import { parseRecipeLinks, parseRecipeRows, recipeRowWire } from "../shared/recipe.js";
import { cardRowWire, isCardKind, parseCardAccepted, parseCardCaptured, parseCardRows, parseCardSaveOffer, parseCardValues } from "../shared/card.js";
import { setThemeChanged, statusTheme } from "../shared/nm-protocol.js";
import { isThemeId } from "../shared/theme.js";
import { MAX_FAVICON_BYTES, parseIconItems, parseItemIcons } from "../shared/item-icon.js";
import { b64ToBytes, bytesToB64, bytesToB64Url } from "../shared/b64.js";
import type { PairedRequest } from "./native-session.js";
import { isRotationMethod, pairedRotation } from "./rotation-paired.js";

export interface PairedVaultDeps {
  request(type: PairedRequest, fields: Record<string, unknown>, timeoutMs?: number): Promise<unknown>;
  /** The active tab's URL (browser-set), for popup copies/TOTP: values only for the page shown. */
  activeTabUrl(): Promise<string | null>;
  /** Writes a value to the clipboard with the 30 s clear (the offscreen document's `copyText`). */
  copyToClipboard(value: string): Promise<unknown>;
}

/** Waits for a desktop prompt (D24 MP, UV): longer than a plain lookup. */
const PROMPT_MS = 150_000;

function params(v: unknown, keys: readonly string[]): Obj {
  if (!isObj(v) || !hasExactly(v, keys)) throw new CodeError("bad_request");
  return v;
}

function str(v: unknown, max: number, min = 0): string {
  if (!isStr(v, max, min)) throw new CodeError("bad_request");
  return v;
}

function url(v: unknown): string {
  if (!isHttpUrl(v)) throw new CodeError("bad_request");
  return v;
}

function urlOrNull(v: unknown): string | null {
  return v === null ? null : url(v);
}

function id(v: unknown, max = 64): string {
  if (!isB64Url(v, max)) throw new CodeError("bad_request");
  return v;
}

function idOrNull(v: unknown): string | null {
  return v === null ? null : id(v);
}

/** A daemon answer through the same parser as the WASM's JSON string, or `bad_daemon_output`. */
function via<T>(parse: (s: string) => T | null, v: unknown): T {
  let s: string;
  try {
    s = JSON.stringify(v);
  } catch {
    throw new CodeError("bad_daemon_output");
  }
  const r = typeof s === "string" ? parse(s) : null;
  if (r === null) throw new CodeError("bad_daemon_output");
  return r;
}

/** A value answer: a string, or `{value}`. */
function valueOf(v: unknown): string {
  if (isStr(v, MAX.password, 1)) return v;
  if (isObj(v) && isStr(v["value"], MAX.password, 1)) return v["value"];
  throw new CodeError("bad_daemon_output");
}

/**
 * C2 (TM-R26 per-use UV): every paired create and assertion asks the desktop app to verify the owner,
 * whatever the page's `userVerification`. The daemon asks for the MP in its prompt for every one anyway
 * and ignores the field (docs/linux-fill.md "Protocol 2"); sending `true` states the intent.
 */
const VERIFY_EVERY_USE = true;

function ancestors(v: unknown): string[] {
  if (!Array.isArray(v) || v.length > 32 || !v.every((x: unknown) => isStr(x, 2048))) throw new CodeError("bad_request");
  return [...(v as string[])];
}

/** The tab URL for a popup value request, or `no_tab_url`. */
async function tabUrl(d: PairedVaultDeps): Promise<string> {
  const u = await d.activeTabUrl();
  if (u === null || !isHttpUrl(u)) throw new CodeError("no_tab_url");
  return u;
}

/** Methods the paired vault serves (anything else: `not_available_paired`). */
export async function pairedVault(d: PairedVaultDeps, method: string, p: unknown, timeoutMs?: number): Promise<unknown> {
  switch (method) {
    case "match": {
      const o = params(p, ["url", "topUrl"]);
      return via(parseMatchResult, await d.request("match", { url: str(o["url"], 8192, 1), top_url: o["topUrl"] === null ? null : str(o["topUrl"], 8192) }, timeoutMs));
    }
    case "search": {
      const o = params(p, ["query"]);
      return via(parseSearchResult, await d.request("search", { query: str(o["query"], MAX.query) }, timeoutMs));
    }
    case "fillValues": {
      // Phase 6: an optional `which` ("current" | "candidate", PHASE6-IPC §3), sent only when given.
      // F1: an optional `usernameOnly: true`. The daemon's `fill_values` has no such mode (protocol 2),
      // so its password is dropped here, in the worker, before anything else sees it.
      const withWhich = isObj(p) && "which" in p;
      const keys = ["vaultId", "itemId", "url", "topUrl", "allowSibling"];
      if (withWhich) keys.push("which");
      if (isObj(p) && "usernameOnly" in p) keys.push("usernameOnly");
      const o = params(p, keys);
      if (!isBool(o["allowSibling"])) throw new CodeError("bad_request");
      if (withWhich && !isFillWhich(o["which"])) throw new CodeError("bad_request");
      if ("usernameOnly" in o && o["usernameOnly"] !== true) throw new CodeError("bad_request");
      const r = await d.request(
        "fill_values",
        {
          vault_id: id(o["vaultId"]),
          item_id: id(o["itemId"]),
          url: str(o["url"], 8192, 1),
          top_url: o["topUrl"] === null ? null : str(o["topUrl"], 8192),
          allow_sibling: o["allowSibling"],
          ...(withWhich ? { which: o["which"] } : {}),
        },
        PROMPT_MS,
      );
      const v = via(parseFillValues, r);
      return o["usernameOnly"] === true ? { username: v.username, password: null } : v;
    }
    case "manualFillValues":
      throw new CodeError("origin_mismatch");
    case "reauthenticate":
      // D24 in paired mode: the daemon's own prompt asks; the extension never takes the MP.
      throw new CodeError("not_available_paired");
    case "copy": {
      // `approve` (D116, form-fill §13.5): the owner said "copy anyway" for a login that doesn't match
      // the page; the daemon asks in its own prompt. An older daemon ignores it (`origin_mismatch`).
      const o = params(p, isObj(p) && "approve" in p ? ["vaultId", "itemId", "field", "approve"] : ["vaultId", "itemId", "field"]);
      if ("approve" in o && o["approve"] !== true) throw new CodeError("bad_request");
      const approve = o["approve"] === true ? { approve: true } : {};
      const field = o["field"];
      if (field !== "username" && field !== "password" && field !== "totp") throw new CodeError("bad_request");
      const pageUrl = await tabUrl(d);
      const r = await d.request("copy_value", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), field, url: pageUrl, top_url: null, ...approve }, PROMPT_MS);
      return d.copyToClipboard(valueOf(r));
    }
    case "totp": {
      // The popup's TOTP display: for the tab's page.
      const o = params(p, ["vaultId", "itemId"]);
      const pageUrl = await tabUrl(d);
      return via(parseTotp, await d.request("totp", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), url: pageUrl, top_url: null }, PROMPT_MS));
    }
    case "totpFor": {
      // A fill's TOTP: for the frame it goes into.
      const o = params(p, ["vaultId", "itemId", "url", "topUrl"]);
      return via(
        parseTotp,
        await d.request("totp", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), url: str(o["url"], 8192, 1), top_url: o["topUrl"] === null ? null : str(o["topUrl"], 8192) }, PROMPT_MS),
      );
    }
    case "findForSave": {
      const o = params(p, ["url", "username", "password"]);
      const dec = via(parseSaveDecision, await d.request("find_for_save", { url: str(o["url"], 8192, 1), username: str(o["username"], MAX.username), password: str(o["password"], MAX.password, 1) }, timeoutMs));
      // D24: the daemon asks for the MP in its prompt on the update itself, so the extension's own
      // "MP before updating a sensitive item" step (save-stash, popup) doesn't apply.
      return dec.action === "update" ? { ...dec, sensitive: false } : dec;
    }
    case "saveLogin": {
      const o = params(p, ["url", "username", "password", "title", "vaultId"]);
      const item = await d.request(
        "save_login",
        {
          url: str(o["url"], 8192, 1),
          username: str(o["username"], MAX.username),
          password: str(o["password"], MAX.password, 1),
          title: o["title"] === null ? null : str(o["title"], 1024),
          vault_id: idOrNull(o["vaultId"]),
        },
        PROMPT_MS,
      );
      return { item, deviceState: null };
    }
    case "updatePassword": {
      const o = params(p, ["vaultId", "itemId", "url", "password"]);
      await d.request("update_password", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), url: str(o["url"], 8192, 1), password: str(o["password"], MAX.password, 1) }, PROMPT_MS);
      return { deviceState: null };
    }
    case "writableVaults":
      params(p, []);
      return via(parseWritableVaults, await d.request("writable_vaults", {}, timeoutMs));
    case "allowFrameOrigin": {
      const o = params(p, ["vaultId", "itemId", "frameUrl", "topUrl"]);
      await d.request("allow_frame_origin", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), frame_url: str(o["frameUrl"], 8192, 1), top_url: str(o["topUrl"], 8192, 1) }, PROMPT_MS);
      return { deviceState: null };
    }
    case "addFieldCorrection": {
      // F2 (form-fill.md §10.6): `add_field_correction {vault_id, item_id, url, top_url, anchor, kind}`;
      // the daemon runs the core's write rules and rate limit; no prompt. An older daemon: `unsupported`.
      const o = params(p, ["vaultId", "itemId", "url", "topUrl", "anchor", "kind"]);
      const anchor = parseFieldAnchor(o["anchor"]);
      if (!anchor) throw new CodeError("bad_request");
      await d.request("add_field_correction", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), anchor, kind: str(o["kind"], 32, 1) }, timeoutMs);
      return { deviceState: null };
    }
    case "removeFieldCorrection": {
      const o = params(p, ["vaultId", "itemId", "correctionId"]);
      await d.request("remove_field_correction", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), correction_id: id(o["correctionId"], 32) }, timeoutMs);
      return { removed: true, deviceState: null };
    }
    // F3 identities (form-fill.md §11.8). Values come back for one identity at a time; the daemon asks
    // for the MP itself for a D24 identity, and runs the PIN / MP step for every ID number (§11.3).
    case "identities": {
      const o = params(p, ["url", "topUrl"]);
      const rows = parseIdentityRows(await d.request("identities", { url: url(o["url"]), top_url: urlOrNull(o["topUrl"]) }, timeoutMs));
      if (!rows) throw new CodeError("bad_daemon_output");
      return rows.map((r) => ({ vault_id: r.vaultId, item_id: r.itemId, title: r.title, email: r.email, city: r.city, sensitive: r.sensitive, kinds: [...r.kinds] }));
    }
    case "identityValues": {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl"]);
      const v = parseIdentityValues(await d.request("identity_values", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), url: url(o["url"]), top_url: urlOrNull(o["topUrl"]) }, PROMPT_MS));
      if (!v) throw new CodeError("bad_daemon_output");
      return v;
    }
    case "identityIdValue": {
      const o = params(p, ["vaultId", "itemId", "field", "url", "topUrl"]);
      if (!isIdNumberType(o["field"])) throw new CodeError("bad_request");
      const r = await d.request("identity_id_value", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), field: o["field"], url: url(o["url"]), top_url: urlOrNull(o["topUrl"]) }, PROMPT_MS);
      if (!isObj(r) || !isStr(r["value"], 1024)) throw new CodeError("bad_daemon_output");
      return { value: r["value"] };
    }
    case "identitySaveOffer": {
      const o = params(p, ["captured", "url", "topUrl"]);
      const c = parseCaptured(o["captured"]);
      if (!c) throw new CodeError("bad_request");
      const offer = await d.request("identity_save_offer", { url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), captured: c }, timeoutMs);
      if (!parseSaveOffer(offer)) throw new CodeError("bad_daemon_output");
      return offer;
    }
    case "saveIdentity": {
      const o = params(p, ["captured", "url", "topUrl", "title", "vaultId"]);
      const c = parseCaptured(o["captured"]);
      if (!c) throw new CodeError("bad_request");
      const item = await d.request(
        "save_identity",
        { url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), captured: c, title: o["title"] === null ? null : str(o["title"], 1024), vault_id: idOrNull(o["vaultId"]) },
        PROMPT_MS,
      );
      return { item, deviceState: null };
    }
    case "updateIdentity": {
      const o = params(p, ["vaultId", "itemId", "captured", "url", "topUrl", "accepted"]);
      const c = parseCaptured(o["captured"]);
      const accepted = parseAccepted(o["accepted"]);
      if (!c || !accepted) throw new CodeError("bad_request");
      await d.request("update_identity", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), captured: c, accepted }, PROMPT_MS);
      return { deviceState: null };
    }
    // F4 cards (form-fill.md §12.8). The daemon runs the PIN / MP step for every `card_values` (D70) and
    // releases only the asked kinds; rows and offers carry no number, CVV or PIN.
    case "cards": {
      const o = params(p, ["url", "topUrl"]);
      const rows = parseCardRows(await d.request("cards", { url: url(o["url"]), top_url: urlOrNull(o["topUrl"]) }, timeoutMs));
      if (!rows) throw new CodeError("bad_daemon_output");
      return rows.map(cardRowWire);
    }
    case "cardValues": {
      const o = params(p, ["vaultId", "itemId", "kinds", "url", "topUrl"]);
      const kinds = o["kinds"];
      if (!Array.isArray(kinds) || kinds.length === 0 || kinds.length > 5 || !kinds.every(isCardKind)) throw new CodeError("bad_request");
      const v = parseCardValues(await d.request("card_values", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), fields: [...kinds] }, PROMPT_MS));
      if (!v) throw new CodeError("bad_daemon_output");
      return v;
    }
    case "cardSaveOffer": {
      const o = params(p, ["captured", "url", "topUrl"]);
      const c = parseCardCaptured(o["captured"]);
      if (!c) throw new CodeError("bad_request");
      const offer = await d.request("card_save_offer", { url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), captured: c }, timeoutMs);
      if (!parseCardSaveOffer(offer)) throw new CodeError("bad_daemon_output");
      return offer;
    }
    case "saveCard": {
      const o = params(p, ["captured", "url", "topUrl", "saveCvv", "vaultId"]);
      const c = parseCardCaptured(o["captured"]);
      if (!c || typeof o["saveCvv"] !== "boolean") throw new CodeError("bad_request");
      const item = await d.request("save_card", { url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), captured: c, save_cvv: o["saveCvv"], vault_id: idOrNull(o["vaultId"]) }, PROMPT_MS);
      return { item, deviceState: null };
    }
    case "updateCard": {
      const o = params(p, ["vaultId", "itemId", "captured", "url", "topUrl", "accepted"]);
      const c = parseCardCaptured(o["captured"]);
      const accepted = parseCardAccepted(o["accepted"]);
      if (!c || !accepted) throw new CodeError("bad_request");
      await d.request("update_card", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), captured: c, accepted }, PROMPT_MS);
      return { deviceState: null };
    }
    // F5 custom form recipes (form-fill.md §14.4). The daemon checks the page, asks for the MP itself for
    // a D24 recipe, and runs the core's checks on a save; the plan and the draft are the offscreen WASM's.
    case "recipes": {
      const o = params(p, ["url", "topUrl"]);
      const rows = parseRecipeRows(await d.request("recipes", { url: url(o["url"]), top_url: urlOrNull(o["topUrl"]) }, timeoutMs));
      if (!rows) throw new CodeError("bad_daemon_output");
      return rows.map(recipeRowWire);
    }
    case "recipeValues": {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl"]);
      // Rows for `recipePlan` only: the core parses them.
      const v = await d.request("recipe_values", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), url: url(o["url"]), top_url: urlOrNull(o["topUrl"]) }, PROMPT_MS);
      if (!Array.isArray(v)) throw new CodeError("bad_daemon_output");
      return v;
    }
    case "recipeLinks": {
      const o = params(p, ["url", "topUrl", "form"]);
      const f = o["form"];
      if (!isObj(f) || !isObj(f["record"]) || !Array.isArray(f["values"])) throw new CodeError("bad_request");
      const v = await d.request("recipe_links", { url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), form: f }, timeoutMs);
      if (!parseRecipeLinks(v, f["values"].length)) throw new CodeError("bad_daemon_output");
      return v;
    }
    case "saveRecipe": {
      const o = params(p, ["url", "topUrl", "recipe", "vaultId"]);
      if (!isObj(o["recipe"])) throw new CodeError("bad_request");
      const vaultId = idOrNull(o["vaultId"]);
      const item = await d.request("save_recipe", { url: url(o["url"]), top_url: urlOrNull(o["topUrl"]), recipe: o["recipe"], ...(vaultId === null ? {} : { vault_id: vaultId }) }, PROMPT_MS);
      return { item, deviceState: null };
    }
    case "passkeyCreatePreflight":
    case "passkeyGetCandidates": {
      const o = params(p, ["optionsJson", "frameUrl", "topUrl", "ancestors"]);
      return d.request(
        method === "passkeyCreatePreflight" ? "passkey_create_preflight" : "passkey_get_candidates",
        { options_json: str(o["optionsJson"], 64 * 1024, 2), frame_url: url(o["frameUrl"]), top_url: urlOrNull(o["topUrl"]), ancestor_origins: ancestors(o["ancestors"]) },
        timeoutMs,
      );
    }
    case "passkeyCreatePrepare": {
      // `mp` is ignored (no MP in the extension paired); the desktop app verifies every use (C2).
      const o = params(p, ["optionsJson", "frameUrl", "topUrl", "ancestors", "mp", "vaultId", "requestId"]);
      const options = str(o["optionsJson"], 64 * 1024, 2);
      await d.request(
        "passkey_create_prepare",
        {
          options_json: options,
          frame_url: url(o["frameUrl"]),
          top_url: urlOrNull(o["topUrl"]),
          ancestor_origins: ancestors(o["ancestors"]),
          vault_id: idOrNull(o["vaultId"]),
          request_id: str(o["requestId"], 64, 32),
          uv: VERIFY_EVERY_USE,
        },
        PROMPT_MS,
      );
      return null;
    }
    case "passkeyCreateCommit": {
      const o = params(p, ["requestId"]);
      const result = await d.request("passkey_create_commit", { request_id: str(o["requestId"], 64, 32) }, PROMPT_MS);
      return { result, deviceState: null };
    }
    case "passkeyCreateDiscard": {
      const o = params(p, ["requestId"]);
      await d.request("passkey_create_discard", { request_id: str(o["requestId"], 64, 32) }, timeoutMs);
      return null;
    }
    case "passkeyGet": {
      const o = params(p, ["optionsJson", "vaultId", "itemId", "credentialId", "frameUrl", "topUrl", "ancestors", "mp"]);
      const options = str(o["optionsJson"], 64 * 1024, 2);
      const r = await d.request(
        "passkey_get",
        {
          options_json: options,
          vault_id: id(o["vaultId"]),
          item_id: id(o["itemId"]),
          credential_id: id(o["credentialId"], 1400),
          frame_url: url(o["frameUrl"]),
          top_url: urlOrNull(o["topUrl"]),
          ancestor_origins: ancestors(o["ancestors"]),
          uv: VERIFY_EVERY_USE,
        },
        PROMPT_MS,
      );
      const credentialJson = isStr(r, 16 * 1024, 2) ? r : isObj(r) && isStr(r["credential_json"], 16 * 1024, 2) ? r["credential_json"] : null;
      if (credentialJson === null) throw new CodeError("bad_daemon_output");
      return { credentialJson };
    }
    case "theme": {
      // The account theme (data-model §2.9) from the daemon's `status` (works locked too): `{state,
      // theme}`; an unknown theme is the default, as with any stored value; none (an older desktop
      // app) is null, and the worker keeps its cached theme.
      params(p, []);
      return { theme: statusTheme(await d.request("status", {}, timeoutMs)) };
    }
    case "setTheme": {
      // `{type:"set_theme", id, theme}` → `{type:"set_theme", id, changed}`; needs the vault unlocked
      // (`locked`), another value is `unknown_value`.
      const o = params(p, ["theme"]);
      if (!isThemeId(o["theme"])) throw new CodeError("unknown_value");
      const changed = setThemeChanged(await d.request("set_theme", { theme: o["theme"] }, timeoutMs));
      if (changed === null) throw new CodeError("bad_daemon_output");
      return { changed, deviceState: null };
    }
    case "neverSave": {
      // D115 (form-fill §13.2): `never_save {url}` → `{never}`. An older daemon: `unsupported`.
      const o = params(p, ["url"]);
      const r = await d.request("never_save", { url: url(o["url"]) }, timeoutMs);
      if (!isObj(r) || !isBool(r["never"])) throw new CodeError("bad_daemon_output");
      return { never: r["never"] };
    }
    case "setNeverSave": {
      const o = params(p, ["url", "on"]);
      if (!isBool(o["on"])) throw new CodeError("bad_request");
      const r = await d.request("set_never_save", { url: url(o["url"]), on: o["on"] }, timeoutMs);
      if (!isObj(r) || !isBool(r["changed"])) throw new CodeError("bad_daemon_output");
      return { changed: r["changed"], deviceState: null };
    }
    case "setItemIcon": {
      // Item icons (data-model §17, ICONS brief "Stage 2"): `{vault_id, item_id, page_url, png}` →
      // `{written}`. The daemon re-checks the host rule against the item, ignores it while locked,
      // never prompts and rate-limits per connection; refusals come back as `icon_*` codes.
      const o = params(p, ["vaultId", "itemId", "pageUrl", "png"]);
      // Protocol 2 carries binary as base64url without padding (≤ 32 KiB: the daemon refuses > 43692 chars).
      let bytes: Uint8Array;
      try {
        bytes = b64ToBytes(str(o["png"], Math.ceil(MAX_FAVICON_BYTES / 3) * 4, 1));
      } catch {
        throw new CodeError("bad_request");
      }
      if (bytes.length > MAX_FAVICON_BYTES) throw new CodeError("icon_too_large");
      const png = bytesToB64Url(bytes);
      const r = await d.request("set_item_icon", { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]), page_url: url(o["pageUrl"]), png }, timeoutMs);
      if (!isObj(r) || !isBool(r["written"])) throw new CodeError("bad_daemon_output");
      return { written: r["written"] };
    }
    case "itemIcons": {
      // `{items: [{vault_id, item_id}]}` (≤ 40) → `{icons: [{vault_id, item_id, width, height, rgba}]}`
      // (width == height, 64 or 32 for a legacy icon; rgba base64url, no padding, width × height × 4
      // bytes), from the daemon's RAM cache; only items with a stored valid icon are listed.
      const o = params(p, ["items"]);
      const items = parseIconItems(o["items"]);
      if (!items) throw new CodeError("bad_request");
      const r = await d.request("item_icons", { items: items.map((i) => ({ vault_id: i.vaultId, item_id: i.itemId })) }, timeoutMs);
      const icons = parseItemIcons(r);
      if (icons === null) throw new CodeError("bad_daemon_output");
      // Only what was asked for goes on to the popup.
      const asked = new Set(items.map((i) => `${i.vaultId}/${i.itemId}`));
      return {
        icons: icons
          .filter((i) => asked.has(`${i.vaultId}/${i.itemId}`))
          .map((i) => ({ vault_id: i.vaultId, item_id: i.itemId, width: i.side, height: i.side, rgba: bytesToB64(i.rgba) })),
      };
    }
    default:
      // Phase 6 rotation kinds (rotation-paired.ts).
      if (isRotationMethod(method)) return pairedRotation(d, method, p, timeoutMs);
      throw new CodeError("not_available_paired");
  }
}

/** The vault methods the offscreen save stash may run through the worker in paired mode. */
export const STASH_METHODS: readonly string[] = ["findForSave", "match", "saveLogin", "updatePassword", "setNeverSave", "identitySaveOffer", "saveIdentity", "updateIdentity", "cardSaveOffer", "saveCard", "updateCard"];
