// Item icon capture (data-model §17, ICONS brief), service worker side. After a fill or a save the
// extension did on the top frame of an https page, the browser's own favicon for that page is offered
// to the core as the login's icon:
//
//   standalone: VaultSession.iconWanted (host rule, writable, no icon or one older than 30 days) →
//               `_favicon` → not the browser's default icon → VaultSession.setItemIcon (the core
//               re-checks everything, normalises the PNG and rate-limits)
//   paired:     `_favicon` → not the default → NM `set_item_icon` (the daemon decides, D65)
//
// The only source is `chrome-extension://<id>/_favicon/?pageUrl=…&size=64` (`size=32` only when the
// 64 px request fails or gives nothing usable; ICONS brief stage 3), read with fetch from the worker:
// the browser's favicon cache, no network request. Never `tab.favIconUrl`, never the page's
// <link rel=icon>, nothing sent to the page. Answers over 32 KiB are dropped. The default-icon check
// compares with the browser's default at the same size as the answer. Fire-and-forget: an icon
// failure never touches the fill or save. Each capture logs one line to the worker console (`log`):
// what started it, the outcome code, the page's host and why `_favicon` gave nothing (an HTTP
// status, empty, …) or the refusal code. Never a full URL, an item name or the icon bytes.

import { bytesToB64 } from "../shared/b64.js";
import { isObj } from "../shared/validate.js";
import { errorCode } from "../shared/port-rpc.js";
import { DEFAULT_ICON_PAGE, FAVICON_SIZES, type FaviconMiss, type FaviconSize, MAX_FAVICON_BYTES, type BodyLike, bytesEqual, captureEligible, readCapped } from "../shared/item-icon.js";

export interface IconCaptureDeps {
  /** The worker's vault RPC (offscreen standalone, the desktop app paired). */
  readonly vault: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  readonly paired: () => boolean;
  /**
   * `_favicon` for a page at `size` px as at most MAX_FAVICON_BYTES bytes, or null (none, too large,
   * error; `note` hears why).
   */
  readonly favicon: (pageUrl: string, size: FaviconSize, note?: (miss: FaviconMiss) => void) => Promise<Uint8Array | null>;
  /** Standalone: the write moved the device state on. */
  readonly persistDeviceState: (deviceState: unknown) => Promise<void>;
  /** One line per capture for the worker console (no URL beyond the host, no names, no bytes). */
  readonly log?: (line: string) => void;
}

/** What started a capture. */
export type CaptureSource = "save" | "fill";

/** What one capture did (logged by code, with `detail`). */
export type CaptureOutcome = "not_eligible" | "busy" | "not_wanted" | "no_icon" | "no_default" | "default_icon" | "written" | "unchanged" | "failed";

const SET_TIMEOUT_MS = 30_000;

/**
 * Reads `_favicon` for a page through `fetchUrl` (the platform's fetch of the extension URL), capped
 * at MAX_FAVICON_BYTES. Never throws.
 */
export async function readFavicon(fetchUrl: () => Promise<BodyLike>, note?: (miss: FaviconMiss) => void): Promise<Uint8Array | null> {
  let r: BodyLike;
  try {
    r = await fetchUrl();
  } catch {
    note?.("fetch_error");
    return null;
  }
  return readCapped(r, MAX_FAVICON_BYTES, note);
}

/** The page's host for the log, or "?" (never the path or query). */
function hostOf(pageUrl: string): string {
  try {
    return new URL(pageUrl).host || "?";
  } catch {
    return "?";
  }
}

export class IconCapture {
  /**
   * The browser's default icon (`_favicon` of a never-visited page) by size, per worker lifetime,
   * with why a failed read gave nothing (every waiter logs the real reason).
   */
  private readonly defaultIcon = new Map<FaviconSize, Promise<{ bytes: Uint8Array | null; why: FaviconMiss | "error" }>>();
  /** Items with a capture in flight (one at a time per item). */
  private readonly busy = new Set<string>();

  constructor(private readonly d: IconCaptureDeps) {}

  /** After a fill or save the extension did. Never throws, never waits: the caller goes on at once. */
  afterUse(vaultId: string, itemId: string, pageUrl: string, top: boolean, source: CaptureSource = "fill"): void {
    void this.capture(vaultId, itemId, pageUrl, top, source).catch(() => undefined);
  }

  private defaultBytes(size: FaviconSize): Promise<{ bytes: Uint8Array | null; why: FaviconMiss | "error" }> {
    let p = this.defaultIcon.get(size);
    if (p === undefined) {
      let why: FaviconMiss | "error" = "empty";
      const q = this.d
        .favicon(DEFAULT_ICON_PAGE, size, (m) => (why = m))
        .catch(() => ((why = "error"), null))
        .then((bytes) => ({ bytes, why }));
      this.defaultIcon.set(size, q);
      // A failed read is tried again next time.
      void q.then((r) => {
        if (r.bytes === null && this.defaultIcon.get(size) === q) this.defaultIcon.delete(size);
      });
      p = q;
    }
    return p;
  }

  /** The page's favicon: 64 px, else (that request failed or gave nothing usable) 32 px. */
  private async pageIcon(pageUrl: string, misses: string[]): Promise<{ png: Uint8Array; size: FaviconSize } | null> {
    for (const size of FAVICON_SIZES) {
      let why: FaviconMiss | "error" = "empty";
      const png = await this.d.favicon(pageUrl, size, (m) => (why = m)).catch(() => ((why = "error"), null));
      if (png !== null) return { png, size };
      misses.push(`${String(size)}=${why}`);
    }
    return null;
  }

  async capture(vaultId: string, itemId: string, pageUrl: string, top: boolean, source: CaptureSource = "fill"): Promise<CaptureOutcome> {
    const detail: string[] = [];
    const out = await this.run(vaultId, itemId, pageUrl, top, detail);
    try {
      this.d.log?.(`pvault icon ${source}: ${out} host=${hostOf(pageUrl)}${top ? "" : " frame=sub"}${detail.length > 0 ? " " + detail.join(" ") : ""}`);
    } catch {
      // Logging never matters to the outcome.
    }
    return out;
  }

  private async run(vaultId: string, itemId: string, pageUrl: string, top: boolean, detail: string[]): Promise<CaptureOutcome> {
    if (!captureEligible(pageUrl, top)) return "not_eligible";
    const k = `${vaultId}/${itemId}`;
    if (this.busy.has(k)) return "busy";
    this.busy.add(k);
    try {
      const paired = this.d.paired();
      detail.push(paired ? "mode=paired" : "mode=standalone");
      if (!paired) {
        // The core says whether this fill could write an icon at all; no `_favicon` read otherwise.
        const wanted = await this.d.vault("iconWanted", { vaultId, itemId, pageUrl }).catch(() => false);
        if (wanted !== true) return "not_wanted";
      }
      const got = await this.pageIcon(pageUrl, detail);
      if (got === null) return "no_icon";
      const { png, size } = got;
      detail.push(`size=${String(size)}`, `bytes=${String(png.length)}`);
      // Can't tell it from the browser's default globe (at the answer's size): store nothing.
      const { bytes: def, why: defWhy } = await this.defaultBytes(size);
      if (def === null) {
        detail.push(`default=${defWhy}`);
        return "no_default";
      }
      if (bytesEqual(png, def)) return "default_icon";
      let r: unknown;
      try {
        r = await this.d.vault("setItemIcon", { vaultId, itemId, pageUrl, png: bytesToB64(png) }, SET_TIMEOUT_MS);
      } catch (e) {
        detail.push(`code=${errorCode(e)}`);
        return "failed";
      }
      if (!isObj(r) || typeof r["written"] !== "boolean") {
        detail.push("code=bad_answer");
        return "failed";
      }
      if (!r["written"]) return "unchanged";
      if (!paired && r["deviceState"] !== undefined && r["deviceState"] !== null) await this.d.persistDeviceState(r["deviceState"]).catch(() => undefined);
      return "written";
    } catch (e) {
      detail.push(`code=${errorCode(e)}`);
      return "failed";
    } finally {
      this.busy.delete(k);
    }
  }
}
