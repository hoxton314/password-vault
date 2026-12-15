// Item icons (data-model §17, ICONS brief): the pure parts shared by the worker (capture), the offscreen
// document and the popup (display).
//
// - Capture: the browser's own favicon cache (`_favicon/`, read from the extension context only; never
//   the network, never the page), asked at 64 px (32 px only if that gives nothing), bounded to 32 KiB,
//   compared with the browser's default icon at the same size. The core (WASM standalone, the daemon
//   paired) decides everything else: host rule, https, refresh, rate limit.
// - Display: straight-alpha RGBA decoded by the core (clients never parse PNG), 64×64 (32×32 for a
//   legacy icon), drawn on a <canvas> whose backing store is the tile's CSS size × devicePixelRatio,
//   scaled with the browser's high-quality smoothing (never nearest neighbour; ICONS brief stage 3),
//   from ImageData (no blob:/data: URLs, no CSP change), cached in page memory by the row's icon key. Lists and the item header only: never in-page UI, prompts, confirm sheets, passkey
//   sheets, pairing, rotation, unlock or re-auth (test/unit/item-icon.test.ts checks the sources).

import { b64ToBytes } from "./b64.js";
import { isB64Url, isObj, isStr } from "./validate.js";

/** Stored icon edge in pixels (core `ICON_SIZE`). */
export const ICON_PX = 64;
/** A legacy stored icon's edge (stage 2, before icons-sharp): still shown, scaled smoothly. */
export const LEGACY_ICON_PX = 32;
/** The edges the core hands out (always square). */
export const ICON_SIDES: readonly number[] = [ICON_PX, LEGACY_ICON_PX];
/** 64 × 64 × 4. */
export const ICON_RGBA_LEN = ICON_PX * ICON_PX * 4;
/** 32 × 32 × 4. */
export const LEGACY_ICON_RGBA_LEN = LEGACY_ICON_PX * LEGACY_ICON_PX * 4;
/** The largest `_favicon` answer passed on (core `MAX_INPUT_BYTES`); anything larger is dropped. */
export const MAX_FAVICON_BYTES = 32 * 1024;
/** At most this many items per `itemIcons` / NM `item_icons` request. */
export const MAX_ICON_BATCH = 40;
/** base64 / base64url length of the largest RGBA (16384 bytes, padded). */
const MAX_RGBA_B64 = Math.ceil(ICON_RGBA_LEN / 3) * 4;
/** `_favicon` sizes, in the order they are asked: 64 first, 32 only if 64 gives nothing usable. */
export const FAVICON_SIZES = [64, 32] as const;
export type FaviconSize = (typeof FAVICON_SIZES)[number];

/**
 * The edge of a square RGBA the core handed out: 64 (16384 bytes) or 32 (4096 bytes, legacy), else
 * null (anything else is refused: letter tile).
 */
export function iconSide(rgba: Uint8Array): number | null {
  if (rgba.length === ICON_RGBA_LEN) return ICON_PX;
  if (rgba.length === LEGACY_ICON_RGBA_LEN) return LEGACY_ICON_PX;
  return null;
}

/** A row's icon key: hex SHA-256 of the stored icon (core `matcher::view::icon_key`). */
export function isIconKey(v: unknown): v is string {
  return typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
}

/** The key a list row carries, or null (absent, null or malformed: no icon, letter tile). */
export function iconKeyOf(v: unknown): string | null {
  return isIconKey(v) ? v : null;
}

/**
 * Whether a fill or save on this page may lead to an icon read at all: the top frame of an https page.
 * The core checks the host rule and the rest; this only keeps `_favicon` from being read for frames
 * and plain-http pages.
 */
export function captureEligible(pageUrl: string, top: boolean): boolean {
  if (!top) return false;
  try {
    const u = new URL(pageUrl);
    return u.protocol === "https:" && u.hostname !== "";
  } catch {
    return false;
  }
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** What `readCapped` needs of a fetch `Response` (`status` only for the capture log). */
export type BodyLike = Pick<Response, "ok" | "headers" | "body"> & { readonly status?: number };

/**
 * The response body if it is a 2xx of 1..`max` bytes, else null (stops reading past `max`). Never
 * throws.
 */
export async function readCapped(r: BodyLike, max: number = MAX_FAVICON_BYTES, note?: (miss: FaviconMiss) => void): Promise<Uint8Array | null> {
  const miss = (m: FaviconMiss): null => {
    note?.(m);
    return null;
  };
  try {
    if (!r.ok) return miss(`http${typeof r.status === "number" ? String(r.status) : ""}`);
    if (r.body === null) return miss("no_body");
    const len = r.headers.get("content-length");
    if (len !== null && /^\d+$/.test(len) && Number(len) > max) {
      await r.body.getReader().cancel().catch(() => undefined);
      return miss("too_large");
    }
    const reader = r.body.getReader();
    const parts: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.length;
      if (total > max) {
        await reader.cancel().catch(() => undefined);
        return miss("too_large");
      }
      parts.push(value);
    }
    if (total === 0) return miss("empty");
    const out = new Uint8Array(total);
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  } catch {
    return miss("read_error");
  }
}

/**
 * Why a `_favicon` read gave nothing, for the worker's capture log: `http<status>` (`http404`…), no
 * body, over the cap, an empty body, a failed read or fetch. Never a URL.
 */
export type FaviconMiss = `http${string}` | "no_body" | "too_large" | "empty" | "read_error" | "fetch_error";

/** The `_favicon` page URL that stands for "never visited": its answer is the browser's default icon. */
export const DEFAULT_ICON_PAGE = "https://pvault-default.invalid/";

/** One decoded icon: `side` × `side` RGBA (64, or 32 for a legacy icon). */
export interface ItemIconPixels {
  readonly vaultId: string;
  readonly itemId: string;
  readonly side: number;
  readonly rgba: Uint8Array;
}

/**
 * An `itemIcons` answer `{icons: [{vault_id, item_id, width, height, rgba}]}` (`width` == `height`,
 * 64 or 32 for a legacy icon; `rgba` = width × height × 4 bytes as base64 or base64url, padded or
 * not: NM `item_icons` sends base64url, the offscreen handler base64). Entries that don't validate
 * are dropped; a malformed answer is null.
 */
export function parseItemIcons(v: unknown): ItemIconPixels[] | null {
  if (!isObj(v) || !Array.isArray(v["icons"]) || v["icons"].length > MAX_ICON_BATCH) return null;
  const out: ItemIconPixels[] = [];
  for (const x of v["icons"]) {
    if (!isObj(x) || !isB64Url(x["vault_id"], 64) || !isB64Url(x["item_id"], 64) || !isStr(x["rgba"], MAX_RGBA_B64, 1)) continue;
    const w = x["width"];
    const h = x["height"];
    if (typeof w !== "number" || w !== h || !ICON_SIDES.includes(w)) continue;
    let rgba: Uint8Array;
    try {
      rgba = b64ToBytes(x["rgba"]);
    } catch {
      continue;
    }
    if (rgba.length !== w * w * 4) continue;
    out.push({ vaultId: x["vault_id"], itemId: x["item_id"], side: w, rgba });
  }
  return out;
}

/** `[{vaultId, itemId}]` of at most MAX_ICON_BATCH well-formed ids, else null. */
export function parseIconItems(v: unknown): Array<{ vaultId: string; itemId: string }> | null {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_ICON_BATCH) return null;
  const out: Array<{ vaultId: string; itemId: string }> = [];
  for (const x of v) {
    if (!isObj(x) || Object.keys(x).length !== 2 || !isB64Url(x["vaultId"], 64) || !isB64Url(x["itemId"], 64)) return null;
    out.push({ vaultId: x["vaultId"], itemId: x["itemId"] });
  }
  return out;
}

/** What a list row asks the loader for. */
export interface IconWant {
  readonly vaultId: string;
  readonly itemId: string;
  /** The row's icon key; null = the row has none (nothing is fetched), undefined = unknown (item header). */
  readonly key: string | null | undefined;
}

/**
 * The page's icon store (RAM only, dropped with the page): RGBA by icon key, at most `max` entries;
 * `null` = asked and the core had none (bad stored bytes): letter tile, not asked again.
 */
export class IconCache {
  private readonly m = new Map<string, Uint8Array | null>();
  constructor(private readonly max = 500) {}

  has(key: string): boolean {
    return this.m.has(key);
  }

  get(key: string): Uint8Array | null | undefined {
    return this.m.get(key);
  }

  set(key: string, rgba: Uint8Array | null): void {
    this.m.delete(key);
    this.m.set(key, rgba);
    while (this.m.size > this.max) {
      const first = this.m.keys().next();
      if (first.done) break;
      this.m.delete(first.value);
    }
  }

  clear(): void {
    this.m.clear();
  }

  get size(): number {
    return this.m.size;
  }
}

/** Fetches decoded icons for up to MAX_ICON_BATCH items (the worker's `vault.itemIcons`). */
export type IconFetch = (items: ReadonlyArray<{ vaultId: string; itemId: string }>) => Promise<ItemIconPixels[] | null>;

/**
 * Collects the icons the visible rows want, fetches each key once (batches of ≤ 40, one batch per
 * flush), and hands the pixels to the row's callback. Rows without a key get nothing (letter tile).
 * Rows with an unknown key (the item header opened from a match row) are fetched by id and not cached.
 */
export class IconLoader {
  readonly cache: IconCache;
  private queue: Array<{ want: IconWant; done: (rgba: Uint8Array) => void }> = [];
  private scheduled = false;
  /** Bumped by `reset` (lock): answers of requests started before it are dropped. */
  private generation = 0;
  private readonly waiting = new Map<string, Array<(rgba: Uint8Array) => void>>();

  constructor(
    private readonly fetch: IconFetch,
    private readonly schedule: (fn: () => void) => void = (fn) => void Promise.resolve().then(fn),
    cache?: IconCache,
  ) {
    this.cache = cache ?? new IconCache();
  }

  /** Asks for a row's icon; `done` runs (maybe synchronously, from the cache) only when there is one. */
  want(w: IconWant, done: (rgba: Uint8Array) => void): void {
    if (w.key === null) return;
    if (w.key !== undefined) {
      const hit = this.cache.get(w.key);
      if (hit !== undefined) {
        if (hit !== null) done(hit);
        return;
      }
      const waiters = this.waiting.get(w.key);
      if (waiters) {
        waiters.push(done);
        return;
      }
      this.waiting.set(w.key, [done]);
    }
    this.queue.push({ want: w, done });
    if (!this.scheduled) {
      this.scheduled = true;
      this.schedule(() => this.flush());
    }
  }

  /** Lock / sign-out: forget every icon, waiter and queued request; late answers are dropped. */
  reset(): void {
    this.generation++;
    this.cache.clear();
    this.waiting.clear();
    this.queue = [];
  }

  private flush(): void {
    this.scheduled = false;
    const all = this.queue;
    this.queue = [];
    for (let i = 0; i < all.length; i += MAX_ICON_BATCH) void this.fetchBatch(all.slice(i, i + MAX_ICON_BATCH));
  }

  private async fetchBatch(batch: Array<{ want: IconWant; done: (rgba: Uint8Array) => void }>): Promise<void> {
    const gen = this.generation;
    let got: ItemIconPixels[] | null = null;
    try {
      got = await this.fetch(batch.map((b) => ({ vaultId: b.want.vaultId, itemId: b.want.itemId })));
    } catch {
      got = null;
    }
    // A lock came meanwhile: nothing is cached or drawn from this answer.
    if (gen !== this.generation) return;
    for (const b of batch) {
      const hit = got?.find((g) => g.vaultId === b.want.vaultId && g.itemId === b.want.itemId) ?? null;
      const key = b.want.key;
      if (key === undefined || key === null) {
        if (hit) b.done(hit.rgba);
        continue;
      }
      // A failed request isn't remembered (asked again next time); an answer without it is.
      if (got !== null) this.cache.set(key, hit ? hit.rgba : null);
      const waiters = this.waiting.get(key) ?? [];
      this.waiting.delete(key);
      if (hit) for (const w of waiters) w(hit.rgba);
    }
  }
}

/** The 2D context parts `paintIcon` uses. */
export interface IconContext {
  imageSmoothingEnabled: boolean;
  imageSmoothingQuality: ImageSmoothingQuality;
  clearRect(x: number, y: number, w: number, h: number): void;
  putImageData(img: ImageData, x: number, y: number): void;
  drawImage(src: CanvasImageSource, sx: number, sy: number, sw: number, sh: number, dx: number, dy: number, dw: number, dh: number): void;
}

/** The canvas parts `paintIcon` uses (an HTMLCanvasElement in pages, a fake in tests). */
export interface IconCanvas {
  width: number;
  height: number;
  getContext(kind: "2d"): IconContext | null;
}

/** Largest backing store edge (a 44 px tile at 8× zoom × DPR would still fit). */
export const MAX_BACKING_PX = 512;

/**
 * The canvas backing store edge for a tile of `cssPx` CSS pixels at `dpr`: physical pixels, rounded,
 * at least 1 and at most MAX_BACKING_PX. A non-finite or non-positive input counts as 1.
 */
export function backingPx(cssPx: number, dpr: number): number {
  const c = Number.isFinite(cssPx) && cssPx > 0 ? cssPx : 1;
  const d = Number.isFinite(dpr) && dpr > 0 ? dpr : 1;
  return Math.min(MAX_BACKING_PX, Math.max(1, Math.round(c * d)));
}

/** What `paintIcon` needs from the page: a scratch canvas for the stored pixels, and ImageData. */
export interface PaintDeps {
  /** A `side` × `side` canvas (document.createElement("canvas") in pages). */
  readonly scratch: (side: number) => (IconCanvas & CanvasImageSource) | null;
  readonly makeImage: (data: Uint8ClampedArray<ArrayBuffer>, w: number, h: number) => ImageData;
}

/** In a page: an off-DOM canvas and real ImageData. */
export const DOM_PAINT: PaintDeps = {
  scratch: (side) => {
    const c = document.createElement("canvas");
    c.width = side;
    c.height = side;
    return c as unknown as IconCanvas & HTMLCanvasElement;
  },
  makeImage: (d, w, h) => new ImageData(d, w, h),
};

/**
 * Draws a stored icon (64×64, or 32×32 legacy) on `canvas` for a tile of `cssPx` CSS pixels at `dpr`:
 * the backing store is set to `backingPx(cssPx, dpr)` (the CSS size stays the tile class's), the
 * RGBA goes onto a scratch canvas at its own size, and is drawn scaled with smoothing on, quality
 * "high" (never nearest neighbour). False (leave the letter tile) for a wrong length or no 2D context.
 */
export function paintIcon(canvas: IconCanvas, rgba: Uint8Array, cssPx: number, dpr: number, deps: PaintDeps = DOM_PAINT): boolean {
  const side = iconSide(rgba);
  if (side === null) return false;
  const src = deps.scratch(side);
  const sctx = src?.getContext("2d") ?? null;
  if (!src || !sctx) return false;
  sctx.putImageData(deps.makeImage(new Uint8ClampedArray(rgba), side, side), 0, 0);
  const px = backingPx(cssPx, dpr);
  canvas.width = px;
  canvas.height = px;
  const ctx = canvas.getContext("2d");
  if (!ctx) return false;
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = "high";
  ctx.clearRect(0, 0, px, px);
  ctx.drawImage(src, 0, 0, side, side, 0, 0, px, px);
  return true;
}

/**
 * Calls `fn` whenever `devicePixelRatio` changes (another screen, browser zoom), until the returned
 * stop function runs. `win` is `window` in pages; a fake in tests.
 */
export function onDprChange(
  win: { readonly devicePixelRatio: number; matchMedia(q: string): { addEventListener(t: "change", f: () => void, o?: { once: boolean }): void; removeEventListener(t: "change", f: () => void): void } },
  fn: () => void,
): () => void {
  let stopped = false;
  let current: { mq: ReturnType<typeof win.matchMedia>; f: () => void } | null = null;
  const arm = (): void => {
    if (stopped) return;
    const mq = win.matchMedia(`(resolution: ${win.devicePixelRatio}dppx)`);
    const f = (): void => {
      current = null;
      if (stopped) return;
      fn();
      arm();
    };
    current = { mq, f };
    mq.addEventListener("change", f, { once: true });
  };
  arm();
  return () => {
    stopped = true;
    if (current) current.mq.removeEventListener("change", current.f);
    current = null;
  };
}
