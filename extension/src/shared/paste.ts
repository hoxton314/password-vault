// Paste (D72, docs/spec/paste.md): the pure rules the popup, the offscreen document and the service
// worker share. No `chrome.*`, no DOM: parsers for the list (the WASM's `listPastes` and the desktop
// app's `paste_list` have the same summary shape), the composer rules (§2, §4), list shaping and
// masking (§5.1, §6), the notification and auto-copy rules (§5.2, §5.3), the per-device settings
// (§9), file names (§10) and image sniffing (§10).

import { type Obj, hasOnly, isBool, isB64Url, isInt, isObj, isStr } from "./validate.js";

// ---------------------------------------------------------------------------------------------------
// Lifetimes (D72 P8)

/** The composer's lifetime choices (§2), in the order shown. `never` = never expires. */
export const LIFETIMES = ["10m", "1h", "1d", "7d", "30d", "never"] as const;
export type Lifetime = (typeof LIFETIMES)[number];

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** ms from now, or null for never. */
export const LIFETIME_MS: Readonly<Record<Lifetime, number | null>> = {
  "10m": 10 * MINUTE,
  "1h": HOUR,
  "1d": DAY,
  "7d": 7 * DAY,
  "30d": 30 * DAY,
  never: null,
};

export const LIFETIME_LABEL: Readonly<Record<Lifetime, string>> = {
  "10m": "10 minutes",
  "1h": "1 hour",
  "1d": "1 day",
  "7d": "7 days",
  "30d": "30 days",
  never: "Never expires",
};

export function isLifetime(v: unknown): v is Lifetime {
  return typeof v === "string" && (LIFETIMES as readonly string[]).includes(v);
}

/**
 * D90 (2), paste.md §2: the choices offered under the server's paste lifetime cap
 * (`GET /v1/meta` `paste_max_lifetime_s`; `null` / missing = the `never` cap or a server before D90).
 * "Never" only without a cap; no finite choice longer than the cap (the shortest cap, 1 day, keeps
 * 10 min, 1 h and 1 day).
 */
export function lifetimesFor(maxLifetimeS: number | null | undefined): readonly Lifetime[] {
  if (maxLifetimeS === null || maxLifetimeS === undefined) return LIFETIMES;
  return LIFETIMES.filter((l) => {
    const ms = LIFETIME_MS[l];
    return ms !== null && ms <= maxLifetimeS * 1000;
  });
}

/** A saved default that the cap doesn't offer becomes the longest choice it does (paste.md §2). */
export function clampLifetime(l: Lifetime, maxLifetimeS: number | null | undefined): Lifetime {
  const offered = lifetimesFor(maxLifetimeS);
  if (offered.includes(l)) return l;
  return offered[offered.length - 1] ?? "10m";
}

/** Whether a draft's `lifetime_ms` (`null` = never) is within the cap in seconds (D90). */
export function withinCap(lifetimeMs: unknown, maxLifetimeS: number): boolean {
  return typeof lifetimeMs === "number" && lifetimeMs <= maxLifetimeS * 1000;
}

/** Default lifetime of a new paste (D72 P8). */
export const DEFAULT_LIFETIME: Lifetime = "7d";

// ---------------------------------------------------------------------------------------------------
// Settings (§9; per device, non-secret, chrome.storage.local)

export interface PasteSettings {
  /** §5.2: system notifications for pastes from other devices (opt-in). */
  readonly notifications: boolean;
  /** §5.3: put live pastes from other devices on the clipboard (opt-in, standalone only). */
  readonly autoCopy: boolean;
  readonly defaultLifetime: Lifetime;
}

export const DEFAULT_SETTINGS: PasteSettings = { notifications: false, autoCopy: false, defaultLifetime: DEFAULT_LIFETIME };

/** Settings read back from storage (untrusted): anything malformed falls back to the defaults (off). */
export function parseSettings(v: unknown): PasteSettings {
  if (!isObj(v)) return DEFAULT_SETTINGS;
  return {
    notifications: v["notifications"] === true,
    autoCopy: v["autoCopy"] === true,
    defaultLifetime: isLifetime(v["defaultLifetime"]) ? v["defaultLifetime"] : DEFAULT_LIFETIME,
  };
}

// ---------------------------------------------------------------------------------------------------
// The composer (§2, §4)

export interface Composer {
  readonly secret: boolean;
  readonly once: boolean;
  readonly pinned: boolean;
  readonly lifetime: Lifetime;
  /** The user picked the lifetime (an auto-Secret match then keeps it). */
  readonly lifetimeChosen: boolean;
  readonly title: string;
  /** "Send to <device>": a device id from `paste-devices`, or null for all my devices. */
  readonly target: string | null;
}

/** A fresh composer with the device defaults: Secret off, one-time off, all my devices. */
export function newComposer(s: PasteSettings): Composer {
  return { secret: false, once: false, pinned: false, lifetime: s.defaultLifetime, lifetimeChosen: false, title: "", target: null };
}

/**
 * Turning Secret on switches one-time on and the lifetime to 10 min (D72 P5); the user may change
 * both afterwards. Turning it off changes nothing else.
 */
export function setSecret(c: Composer, on: boolean): Composer {
  if (!on) return { ...c, secret: false };
  return { ...c, secret: true, once: true, lifetime: "10m", lifetimeChosen: true };
}

export function setLifetime(c: Composer, l: Lifetime): Composer {
  return { ...c, lifetime: l, lifetimeChosen: true };
}

/** The longest title (data-model §18.1, in characters). */
export const MAX_TITLE_CHARS = 256;
/** A text paste's largest body (the details-part limit); text above it is refused before sending. */
export const MAX_TEXT_BYTES = 1_000_000;

/** Why a draft can't be sent, or null. */
export function composerProblem(text: string, file: { readonly size: number } | null, maxFileBytes: number): string | null {
  if (file) {
    if (file.size > maxFileBytes) return "paste_file_too_large";
    return null;
  }
  if (text.trim() === "") return "paste_empty";
  if (new TextEncoder().encode(text).length > MAX_TEXT_BYTES) return "paste_too_long";
  return null;
}

/** The standalone draft JSON (pvault-wasm `preparePaste`). */
export function draftJson(
  c: Composer,
  o: {
    readonly file: { readonly name: string; readonly mime: string } | null;
    readonly source: "typed" | "page" | "share" | "clipboard";
    readonly pageUrl: string | null;
    readonly maxFileBytes: number | null;
  },
): string {
  const title = [...c.title.trim()].slice(0, MAX_TITLE_CHARS).join("");
  return JSON.stringify({
    file: o.file ? { name: o.file.name, mime: o.file.mime } : null,
    secret: c.secret,
    once: c.once,
    pinned: c.pinned,
    lifetime_ms: LIFETIME_MS[c.lifetime],
    lifetime_chosen: c.lifetimeChosen,
    target: c.target,
    title: title === "" ? null : title,
    source: o.source,
    page_url: o.pageUrl,
    // §4: a text paste that matches a vault secret is marked Secret (crypto §23.7).
    auto_secret: o.file === null,
    max_file_bytes: o.maxFileBytes,
  });
}

// ---------------------------------------------------------------------------------------------------
// The list (§5.1)

export type PasteKind = "text" | "image" | "file";

export interface PasteSummary {
  readonly pasteId: string;
  readonly senderDeviceId: string;
  readonly senderName: string | null;
  readonly fromThisDevice: boolean;
  readonly targetDeviceId: string | null;
  readonly targetName: string | null;
  readonly toThisDevice: boolean;
  readonly createdAt: number | null;
  /** The sender's clock, bound in the record (crypto §23.3): the input of the liveness rule (§5.3). */
  readonly clientCreatedAt: number | null;
  readonly expiresAt: number | null;
  readonly pinned: boolean;
  readonly oneTime: boolean;
  readonly taken: boolean;
  readonly state: "not_opened" | "opened" | "unreadable";
  readonly secret: boolean | null;
  readonly kind: PasteKind | null;
  readonly size: number | null;
  readonly title: string | null;
  readonly fileName: string | null;
  readonly preview: string | null;
  readonly previewTruncated: boolean;
  readonly pageUrl: string | null;
  readonly link: boolean;
}

export type PasteServiceState = "off" | "starting" | "ready" | "needs_reset" | "rollback_detected" | "unavailable" | "unknown";
const SERVICE_STATES: readonly PasteServiceState[] = ["off", "starting", "ready", "needs_reset", "rollback_detected", "unavailable", "unknown"];

export interface PasteListView {
  readonly mode: "standalone" | "paired";
  readonly state: PasteServiceState;
  /** Delivered live (socket) rather than by polling. */
  readonly live: boolean;
  readonly maxFileBytes: number | null;
  /** The server's paste lifetime cap in seconds (D90; `null` = none): see {@link lifetimesFor}. */
  readonly maxLifetimeS: number | null;
  readonly entries: readonly PasteSummary[];
}

const SUMMARY_KEYS = [
  "paste_id",
  "sender_device_id",
  "sender_name",
  "from_this_device",
  "target_device_id",
  "target_name",
  "to_this_device",
  "created_at",
  "client_created_at",
  "expires_at",
  "pinned",
  "one_time",
  "taken",
  "state",
  "unreadable",
  "secret",
  "kind",
  "size",
  "title",
  "file_name",
  "mime",
  "preview",
  "preview_truncated",
  "page_url",
  "link",
  "source",
  "has_file",
];

function strOrNull(v: unknown, max: number): v is string | null | undefined {
  return v === null || v === undefined || isStr(v, max);
}

function numOrNull(v: unknown): v is number | null | undefined {
  return v === null || v === undefined || isInt(v);
}

/** One summary (WASM or desktop app), or null when anything is malformed. */
export function parseSummary(v: unknown): PasteSummary | null {
  if (!isObj(v) || !hasOnly(v, SUMMARY_KEYS)) return null;
  const o: Obj = v;
  if (!isB64Url(o["paste_id"], 64) || !isB64Url(o["sender_device_id"], 64)) return null;
  if (!(o["target_device_id"] === null || o["target_device_id"] === undefined || isB64Url(o["target_device_id"], 64))) return null;
  if (!strOrNull(o["sender_name"], 256) || !strOrNull(o["target_name"], 256)) return null;
  if (!numOrNull(o["created_at"]) || !numOrNull(o["client_created_at"]) || !numOrNull(o["expires_at"]) || !numOrNull(o["size"])) return null;
  for (const k of ["from_this_device", "to_this_device", "pinned", "one_time", "taken", "preview_truncated", "link"]) {
    if (!(o[k] === undefined || isBool(o[k]))) return null;
  }
  if (!(o["secret"] === null || o["secret"] === undefined || isBool(o["secret"]))) return null;
  const state = o["state"];
  if (state !== "not_opened" && state !== "opened" && state !== "unreadable" && state !== "unknown") return null;
  const kind = o["kind"];
  if (!(kind === null || kind === undefined || kind === "text" || kind === "image" || kind === "file" || kind === "unknown")) return null;
  if (!strOrNull(o["title"], 1024) || !strOrNull(o["file_name"], 1024) || !strOrNull(o["mime"], 1024)) return null;
  if (!strOrNull(o["preview"], 1024) || !strOrNull(o["page_url"], 9000) || !strOrNull(o["unreadable"], 64) || !strOrNull(o["source"], 64)) return null;
  const secret = o["secret"] === true ? true : o["secret"] === false ? false : null;
  return {
    pasteId: o["paste_id"] as string,
    senderDeviceId: o["sender_device_id"] as string,
    senderName: (o["sender_name"] as string | null | undefined) ?? null,
    fromThisDevice: o["from_this_device"] === true,
    targetDeviceId: (o["target_device_id"] as string | null | undefined) ?? null,
    targetName: (o["target_name"] as string | null | undefined) ?? null,
    toThisDevice: o["to_this_device"] === true,
    createdAt: (o["created_at"] as number | null | undefined) ?? null,
    clientCreatedAt: (o["client_created_at"] as number | null | undefined) ?? null,
    expiresAt: (o["expires_at"] as number | null | undefined) ?? null,
    pinned: o["pinned"] === true,
    oneTime: o["one_time"] === true,
    taken: o["taken"] === true,
    state: state === "unknown" ? "unreadable" : state,
    secret,
    kind: kind === "text" || kind === "image" || kind === "file" ? kind : kind === "unknown" ? "file" : null,
    size: (o["size"] as number | null | undefined) ?? null,
    // §6 "masked everywhere": a Secret paste's title and file name are never shown (review fix).
    title: secret === true ? null : ((o["title"] as string | null | undefined) ?? null),
    fileName: secret === true ? null : ((o["file_name"] as string | null | undefined) ?? null),
    // Masked here too, whatever the source sent (§6).
    preview: secret === true ? null : ((o["preview"] as string | null | undefined) ?? null),
    previewTruncated: secret !== true && o["preview_truncated"] === true,
    pageUrl: secret === true ? null : ((o["page_url"] as string | null | undefined) ?? null),
    link: secret !== true && o["link"] === true,
  };
}

/** A list answer (`{state?, live?, seq?, max_file_bytes?, max_lifetime_s?, entries}`), or null. */
export function parseListView(v: unknown, mode: "standalone" | "paired"): PasteListView | null {
  if (!isObj(v) || !Array.isArray(v["entries"]) || v["entries"].length > 10_000) return null;
  const entries: PasteSummary[] = [];
  for (const e of v["entries"]) {
    const s = parseSummary(e);
    if (!s) return null;
    entries.push(s);
  }
  const state = SERVICE_STATES.includes(v["state"] as PasteServiceState) ? (v["state"] as PasteServiceState) : "ready";
  const max = isInt(v["max_file_bytes"], 0) ? v["max_file_bytes"] : null;
  // D90: the lifetime cap (seconds, at least a day); anything else reads as no cap.
  const cap = isInt(v["max_lifetime_s"], 86_400) ? v["max_lifetime_s"] : null;
  return { mode, state, live: v["live"] === true, maxFileBytes: max, maxLifetimeS: cap, entries };
}

/** The mask a Secret paste shows instead of its text (§5.1). */
export const MASK = "••••••";

/** Device names by id (`paste-devices`, api §18.5a): display only. */
export type DeviceNames = ReadonlyMap<string, string>;
const NO_NAMES: DeviceNames = new Map();

/** "this device", the device's name, or "another device" when it isn't known (paste.md §5.1). */
export function senderLabel(s: PasteSummary, names: DeviceNames = NO_NAMES): string {
  if (s.fromThisDevice) return "this device";
  return s.senderName ?? names.get(s.senderDeviceId) ?? "another device";
}

/** "to this device" / "to <name>" / "to another device", or null for all devices. */
export function targetLabel(s: PasteSummary, names: DeviceNames = NO_NAMES): string | null {
  if (s.targetDeviceId === null) return null;
  if (s.toThisDevice) return "to this device";
  return `to ${s.targetName ?? names.get(s.targetDeviceId) ?? "another device"}`;
}

/** One device of `paste-devices` (api §18.5a). */
export interface PasteDevice {
  readonly deviceId: string;
  readonly name: string;
  readonly platform: string;
}

/** `{device_id (this one), devices: [{device_id, name, platform}]}` (WASM `pasteDevices`, the desktop app's `paste_devices`), or null. */
export function parseDevices(v: unknown): { readonly me: string; readonly devices: readonly PasteDevice[] } | null {
  if (!isObj(v) || !isB64Url(v["device_id"], 64) || !Array.isArray(v["devices"]) || v["devices"].length > 1000) return null;
  const devices: PasteDevice[] = [];
  for (const d of v["devices"] as unknown[]) {
    if (!isObj(d) || !isB64Url(d["device_id"], 64) || !isStr(d["name"], 256) || !isStr(d["platform"], 64)) return null;
    devices.push({ deviceId: d["device_id"], name: d["name"], platform: d["platform"] });
  }
  return { me: v["device_id"], devices };
}

export function deviceNames(devices: readonly PasteDevice[]): DeviceNames {
  return new Map(devices.map((d) => [d.deviceId, d.name] as const));
}

/** The composer's targets: every listed device but this one, by name (paste.md §2 "Send to <device>"). */
export function targetChoices(devices: readonly PasteDevice[], me: string): PasteDevice[] {
  return devices.filter((d) => d.deviceId !== me).sort((a, b) => a.name.localeCompare(b.name) || (a.deviceId < b.deviceId ? -1 : 1));
}

/** "1.2 KB", "340 KB", "2.1 MB" (decimal, as the spec writes them). */
export function sizeLabel(n: number): string {
  const units = ["KB", "MB", "GB"];
  if (n < 1000) return `${n} B`;
  let v = n / 1000;
  let i = 0;
  while (v >= 1000 && i + 1 < units.length) {
    v /= 1000;
    i++;
  }
  return `${v < 10 ? v.toFixed(1) : v.toFixed(0)} ${units[i]}`;
}

/** "text, 1.2 KB" / "image, 340 KB" / "file, 2.1 MB"; "paste" while not opened. */
export function kindLabel(s: PasteSummary): string {
  if (s.kind === null) return s.oneTime ? "one-time paste" : "paste";
  return s.size === null ? s.kind : `${s.kind}, ${sizeLabel(s.size)}`;
}

function ago(ms: number): string {
  if (ms < MINUTE) return "just now";
  if (ms < HOUR) return `${Math.floor(ms / MINUTE)} min ago`;
  if (ms < DAY) return `${Math.floor(ms / HOUR)} h ago`;
  return `${Math.floor(ms / DAY)} d ago`;
}

/** "just now", "5 min ago", "3 h ago", "2 d ago". */
export function relativeTime(at: number | null, now: number): string {
  return at === null ? "" : ago(Math.max(0, now - at));
}

/** "expires in 9 min" / "in 3 h" / "in 6 d" / "never expires" / "expired". */
export function lifetimeLeft(expiresAt: number | null, now: number): string {
  if (expiresAt === null) return "never expires";
  const left = expiresAt - now;
  if (left <= 0) return "expired";
  if (left < HOUR) return `expires in ${Math.max(1, Math.ceil(left / MINUTE))} min`;
  if (left < DAY) return `expires in ${Math.ceil(left / HOUR)} h`;
  return `expires in ${Math.ceil(left / DAY)} d`;
}

/** The badges of a row, in order. */
export function badges(s: PasteSummary, names: DeviceNames = NO_NAMES): string[] {
  const out: string[] = [];
  if (s.pinned) out.push("Pinned");
  if (s.secret === true) out.push("Secret");
  if (s.oneTime) out.push(s.taken ? "One-time, taken" : "One-time");
  const t = targetLabel(s, names);
  if (t) out.push(t);
  return out;
}

/** The row's heading: "One-time paste from X" for an untaken one-time paste (§2), else the title or kind. */
export function rowHeading(s: PasteSummary, names: DeviceNames = NO_NAMES): string {
  if (s.state === "unreadable") return "Unreadable paste";
  if (s.oneTime && !s.taken && s.state === "not_opened") return `One-time paste from ${senderLabel(s, names)}`;
  if (s.secret === true && s.kind === "image") return "Secret image";
  if (s.secret === true && s.kind === "file") return "Secret file";
  if (s.title) return s.title;
  if (s.fileName && s.kind !== "text") return s.fileName;
  if (s.secret === true) return "Secret paste";
  return s.kind === "text" || s.kind === null ? "Text" : s.kind === "image" ? "Image" : "File";
}

/** The text a row shows under its heading (masked for Secret, §6), or null. */
export function rowPreview(s: PasteSummary): string | null {
  if (s.state !== "opened") return null;
  if (s.secret === true) return s.kind === "text" ? MASK : null;
  if (s.kind === "text") return s.preview ?? (s.pageUrl ?? "");
  return null;
}

/** What a row offers (§5.1); `paired` paste files go to the desktop app (§8.5). */
export interface RowActions {
  readonly copy: boolean;
  readonly reveal: boolean;
  readonly take: boolean;
  readonly save: boolean;
  readonly preview: boolean;
  readonly openLink: boolean;
  readonly openInDesktop: boolean;
}

export function rowActions(s: PasteSummary, mode: "standalone" | "paired"): RowActions {
  const unreadable = s.state === "unreadable";
  const waiting = s.oneTime && !s.taken && s.state === "not_opened";
  const opened = s.state === "opened";
  const file = s.kind === "image" || s.kind === "file";
  return {
    copy: !unreadable && (waiting || (opened && s.kind === "text")),
    reveal: !unreadable && (waiting || (opened && s.secret === true && (s.kind === "text" || (mode === "standalone" && s.kind === "image")))),
    take: !unreadable && waiting,
    save: mode === "standalone" && opened && file,
    preview: mode === "standalone" && opened && s.kind === "image" && s.secret !== true,
    openLink: opened && s.link && linkTarget(s) !== null,
    openInDesktop: mode === "paired" && opened && file,
  };
}

/** The `http(s)` URL "Open" may hand to a new tab (the whole text, or `page_url`), or null (§10). */
export function linkTarget(s: PasteSummary): string | null {
  if (s.secret === true || !s.link) return null;
  const t = (s.kind === "text" && s.preview && !s.previewTruncated ? s.preview : s.pageUrl ?? "").trim();
  return isOpenableLink(t) ? t : null;
}

export function isOpenableLink(t: string): boolean {
  if (t.length < 8 || t.length > 8192 || /[\s\u0000-\u001f\u007f]/.test(t)) return false;
  const lower = t.slice(0, 8).toLowerCase();
  if (!lower.startsWith("https://") && !lower.startsWith("http://")) return false;
  try {
    const u = new URL(t);
    return (u.protocol === "https:" || u.protocol === "http:") && u.hostname !== "";
  } catch {
    return false;
  }
}

/** A client-side filter over the decrypted list: text (previews), titles and file names (§5.1). */
export function filterEntries(entries: readonly PasteSummary[], query: string): PasteSummary[] {
  const q = query.trim().toLowerCase();
  if (q === "") return [...entries];
  return entries.filter((s) =>
    [s.title, s.fileName, s.secret === true ? null : s.preview, s.secret === true ? null : s.pageUrl].some((x) => x !== null && x.toLowerCase().includes(q)),
  );
}

/** Long text is collapsed after 20 lines (§10); `more` says whether lines were left out. */
export function collapseLines(text: string, max = 20): { readonly text: string; readonly more: boolean } {
  const lines = text.split("\n");
  if (lines.length <= max) return { text, more: false };
  return { text: lines.slice(0, max).join("\n"), more: true };
}

/** How long a revealed Secret stays shown (§6). */
export const REVEAL_MS = 30_000;

// ---------------------------------------------------------------------------------------------------
// Arrivals: notifications (§5.2) and auto-copy (§5.3)

/** How a list came: the first after an unlock, a live nudge, or a poll/reconnect (catch-up). */
export type ListCause = "unlock" | "live" | "catch_up";

/** Entries of `list` not in `known`, newest first (unreadable ones never count). */
export function arrivals(list: readonly PasteSummary[], known: ReadonlySet<string>): PasteSummary[] {
  return list
    .filter((s) => !known.has(s.pasteId) && s.state !== "unreadable")
    .sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0) || (a.pasteId < b.pasteId ? -1 : 1));
}

/**
 * The core's liveness rule (`pvault_core::paste::is_live_arrival` through the WASM `pasteIsLive`;
 * paste.md §5.3 "Live", D105 (b)). The rule lives there and is never restated here.
 */
export type IsLive = (viaNudge: boolean, seenBefore: boolean, clientCreatedAt: number, unlockStartedAt: number, now: number) => boolean;

const NONE: ReadonlySet<string> = new Set();

/**
 * The entries of `list` that may be notified or auto-copied (§5.2, §5.3; TM-R55), newest first: the
 * ones `isLive` passes. `seen`: every paste an earlier list of this unlock held; `viaNudge`: the list
 * was started for a `paste` nudge and isn't this unlock's first. A summary without a
 * `client_created_at` is never live (the rule gets a value that isn't a time). Everything else is
 * listed only.
 */
export function liveArrivals(
  list: readonly PasteSummary[],
  seen: ReadonlySet<string>,
  viaNudge: boolean,
  unlockStartedAt: number,
  now: number,
  isLive: IsLive,
): PasteSummary[] {
  return arrivals(list, NONE).filter((s) => isLive(viaNudge, seen.has(s.pasteId), s.clientCreatedAt ?? Number.NaN, unlockStartedAt, now));
}

/** From another device, and untargeted or targeted at this device. */
export function forMe(s: PasteSummary): boolean {
  return !s.fromThisDevice && (s.targetDeviceId === null || s.toThisDevice);
}

/**
 * The arrivals a notification is raised for (§5.2): only with the setting on, only for a list started
 * for a nudge (never the first list after an unlock, a reconnect, a poll or an own change: what came
 * meanwhile only shows in the list), only for this device. `a` are the live arrivals ({@link liveArrivals}).
 */
export function toNotify(a: readonly PasteSummary[], cause: ListCause, on: boolean): PasteSummary[] {
  if (!on || cause !== "live") return [];
  return a.filter(forMe);
}

/**
 * The one arrival auto-copy applies (§5.3): live only (a nudge, never catch-up), the newest one for
 * this device that is text (a browser copy path holds text only), and a one-time paste only when it
 * is targeted at this device (it is then taken). Never a file.
 */
export function autoCopyPick(a: readonly PasteSummary[], cause: ListCause, on: boolean): PasteSummary | null {
  if (!on || cause !== "live") return null;
  for (const s of a) {
    if (!forMe(s)) continue;
    if (s.oneTime && !s.taken) {
      // Its kind is known only once taken; a one-time file is never copied (checked after the take).
      if (s.toThisDevice) return s;
      continue;
    }
    if (s.kind === "text") return s;
  }
  return null;
}

/** A notification's text (§5.2): sender and kind only, never content, a title, a name or a URL. */
export function noticeText(s: PasteSummary, names: DeviceNames = NO_NAMES): string {
  const from = senderLabel(s, names);
  if (s.secret === true) return `Secret paste from ${from}`;
  if (s.oneTime && !s.taken) return `One-time paste from ${from}`;
  const what = s.kind === null ? "paste" : s.kind;
  return s.size === null ? `Paste from ${from} · ${what}` : `Paste from ${from} · ${what}, ${sizeLabel(s.size)}`;
}

/** Whether a notification's Copy applies (text and images; one-time = it takes it, §5.2). */
export function noticeCanCopy(s: PasteSummary): boolean {
  return (s.oneTime && !s.taken) || s.kind === "text";
}

// ---------------------------------------------------------------------------------------------------
// Files (§10)

/** A safe name for "Save as": the last path component, no leading dots or control/format characters. */
export function safeFileName(name: string | null, now: number): string {
  const last = (name ?? "").split(/[/\\]/).pop() ?? "";
  // Control characters and bidi / format characters (Unicode Cf), which would show another name.
  const clean = last.replace(/[\p{Cc}\p{Cf}]/gu, "").trim().replace(/^\.+/, "").trim();
  if (clean === "") return `paste-${new Date(now).toISOString().slice(0, 10)}`;
  return [...clean].slice(0, 200).join("");
}

export type ImageFormat = "png" | "jpeg" | "gif" | "webp";
export const IMAGE_MIME: Readonly<Record<ImageFormat, string>> = { png: "image/png", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp" };

/** The image format by the bytes (§10: never by the MIME field); SVG and everything else: null. */
export function sniffImage(b: Uint8Array): ImageFormat | null {
  const starts = (sig: readonly number[], at = 0): boolean => b.length >= at + sig.length && sig.every((x, i) => b[at + i] === x);
  if (starts([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return "png";
  if (starts([0xff, 0xd8, 0xff])) return "jpeg";
  if (starts([0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) || starts([0x47, 0x49, 0x46, 0x38, 0x39, 0x61])) return "gif";
  if (starts([0x52, 0x49, 0x46, 0x46]) && starts([0x57, 0x45, 0x42, 0x50], 8)) return "webp";
  return null;
}

/** The preview caps (§10, §14): 8192 px a side, 16 Mpx. */
export const PREVIEW_MAX_SIDE = 8192;
export const PREVIEW_MAX_PIXELS = 16_000_000;

const u16be = (b: Uint8Array, i: number): number => (b[i]! << 8) | b[i + 1]!;
const u16le = (b: Uint8Array, i: number): number => b[i]! | (b[i + 1]! << 8);
const u24le = (b: Uint8Array, i: number): number => b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16);
const u32be = (b: Uint8Array, i: number): number => ((b[i]! << 24) >>> 0) + (b[i + 1]! << 16) + (b[i + 2]! << 8) + b[i + 3]!;

/**
 * The image's size from its header, before any decoding (§10), or null when the header can't be read.
 * GIF: the first frame's own size, never the logical screen (§14).
 */
export function imageSize(b: Uint8Array, f: ImageFormat): { readonly width: number; readonly height: number } | null {
  try {
    switch (f) {
      case "png":
        // IHDR right after the signature: length(4) "IHDR"(4) width(4) height(4).
        if (b.length < 24 || String.fromCharCode(...b.subarray(12, 16)) !== "IHDR") return null;
        return { width: u32be(b, 16), height: u32be(b, 20) };
      case "gif": {
        // Header(6) + logical screen descriptor(7) + optional global colour table, then extensions,
        // then the first image descriptor (0x2C): left(2) top(2) width(2) height(2).
        if (b.length < 13) return null;
        let i = 13;
        if (b[10]! & 0x80) i += 3 * (1 << ((b[10]! & 0x07) + 1));
        while (i < b.length) {
          const t = b[i]!;
          if (t === 0x2c) return i + 9 <= b.length ? { width: u16le(b, i + 5), height: u16le(b, i + 7) } : null;
          if (t !== 0x21 || i + 2 >= b.length) return null;
          i += 2;
          // Sub-blocks until the zero-length terminator.
          while (i < b.length && b[i] !== 0) i += b[i]! + 1;
          i += 1;
        }
        return null;
      }
      case "jpeg": {
        let i = 2;
        while (i + 9 < b.length) {
          if (b[i] !== 0xff) return null;
          const m = b[i + 1]!;
          if (m === 0xff) {
            i += 1;
            continue;
          }
          if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7)) {
            i += 2;
            continue;
          }
          const len = u16be(b, i + 2);
          // SOF0–SOF15 except DHT (C4), JPG (C8) and DAC (CC).
          if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) return { width: u16be(b, i + 7), height: u16be(b, i + 5) };
          if (m === 0xd9 || m === 0xda || len < 2) return null;
          i += 2 + len;
        }
        return null;
      }
      case "webp": {
        if (b.length < 30) return null;
        const chunk = String.fromCharCode(...b.subarray(12, 16));
        if (chunk === "VP8X") return { width: u24le(b, 24) + 1, height: u24le(b, 27) + 1 };
        if (chunk === "VP8L") {
          if (b[20] !== 0x2f) return null;
          const bits = b[21]! | (b[22]! << 8) | (b[23]! << 16) | (b[24]! << 24);
          return { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
        }
        if (chunk === "VP8 ") {
          if (b[23] !== 0x9d || b[24] !== 0x01 || b[25] !== 0x2a) return null;
          return { width: u16le(b, 26) & 0x3fff, height: u16le(b, 28) & 0x3fff };
        }
        return null;
      }
    }
  } catch {
    return null;
  }
}

/** A GIF's logical screen size (bytes 6–9), or null. */
function gifScreen(b: Uint8Array): { readonly width: number; readonly height: number } | null {
  return b.length >= 10 ? { width: u16le(b, 6), height: u16le(b, 8) } : null;
}

/**
 * The size a preview decodes, when every size the header names is within the caps (§10, §14): for a
 * GIF both its first frame and its logical screen (review fix); null = no preview, a file.
 */
export function previewSize(b: Uint8Array, f: ImageFormat): { readonly width: number; readonly height: number } | null {
  const size = imageSize(b, f);
  if (!previewAllowed(size)) return null;
  if (f === "gif" && !previewAllowed(gifScreen(b))) return null;
  return size;
}

/** Auto-previews only for images up to this size (review fix M2); larger ones preview on a click. */
export const AUTO_PREVIEW_MAX_BYTES = 8 * 1024 * 1024;

/** Whether an image previews without a click. */
export function autoPreview(s: PasteSummary): boolean {
  return s.kind === "image" && s.secret !== true && s.state === "opened" && s.size !== null && s.size <= AUTO_PREVIEW_MAX_BYTES;
}

/** Whether an image of this size may be decoded for a preview (§10, §14). */
export function previewAllowed(size: { readonly width: number; readonly height: number } | null): boolean {
  if (!size) return false;
  const { width: w, height: h } = size;
  return w >= 1 && h >= 1 && w <= PREVIEW_MAX_SIDE && h <= PREVIEW_MAX_SIDE && w * h <= PREVIEW_MAX_PIXELS;
}

/** The side lengths of a thumbnail that fits `max` px (never larger than the image). */
export function fitThumb(w: number, h: number, max = 256): { readonly width: number; readonly height: number } {
  const s = Math.min(1, max / Math.max(w, h));
  return { width: Math.max(1, Math.round(w * s)), height: Math.max(1, Math.round(h * s)) };
}

// ---------------------------------------------------------------------------------------------------
// Paired mode (§8.5): the desktop app's `paste_*` requests

/** The daemon's lifetime word for a choice (`paste_send`, `paste_expiry`). */
export function pairedLifetime(l: Lifetime): string {
  return l;
}

/** The lifetime choice for a number of ms (standalone `setPasteExpiry`), or null for never. */
export function lifetimeMs(l: Lifetime): number | null {
  return LIFETIME_MS[l];
}
