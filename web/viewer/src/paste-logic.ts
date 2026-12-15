// Paste (D72, docs/spec/paste.md §8.7): the pure rules of the viewer's Paste page. No DOM, no WASM:
// parsers for the WASM's paste JSON (`listPastes`, `pasteDevices`, `pasteText`, `preparePaste`), the
// composer rules (§2, §4), list shaping and masking (§5.1, §6, §15), the arrival rules for
// notifications and auto-copy (§5.2, §5.3), the per-device settings (§9), file names and image
// sniffing (§10), and the paste routes the viewer's transport lets through (api.md §18.1, P6).
//
// The same rules as the extension's `extension/src/shared/paste.ts` (phase 3), restated for the
// viewer's build (the two bundles share no source). Every crypto, record and matching step stays in
// pvault-core (WASM).

// ---------------------------------------------------------------------------------------------------
// Small validators (the WASM's JSON is trusted to be well formed, but never to be any shape)

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isStr(v: unknown, max: number): v is string {
  return typeof v === "string" && v.length <= max;
}

function isInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function isB64Url(v: unknown, max = 64): v is string {
  return typeof v === "string" && v.length >= 1 && v.length <= max && /^[A-Za-z0-9_-]+$/.test(v);
}

function strOrNull(v: unknown, max: number): string | null | false {
  if (v === null || v === undefined) return null;
  return isStr(v, max) ? v : false;
}

function intOrNull(v: unknown): number | null | false {
  if (v === null || v === undefined) return null;
  return isInt(v) ? v : false;
}

/** JSON.parse that never throws (null on bad input). */
export function parseJson(s: string): unknown {
  try {
    return JSON.parse(s) as unknown;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------------
// Lifetimes (D72 P8, §2)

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

/** "Change lifetime" choices on a row (§2: "Keep forever", "Expire in 1 h"). */
export const EXPIRY_LABEL: Readonly<Record<Lifetime, string>> = {
  "10m": "Expire in 10 min",
  "1h": "Expire in 1 h",
  "1d": "Expire in 1 day",
  "7d": "Expire in 7 days",
  "30d": "Expire in 30 days",
  never: "Keep forever",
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

export const DEFAULT_LIFETIME: Lifetime = "7d";

// ---------------------------------------------------------------------------------------------------
// Settings (§9; per device, non-secret)

export interface PasteSettings {
  /** §5.2: notifications for pastes from other devices (opt-in; the Notification API, tab open). */
  readonly notifications: boolean;
  /** §5.3: put live text pastes from other devices on the clipboard (opt-in; only with focus). */
  readonly autoCopy: boolean;
  readonly defaultLifetime: Lifetime;
}

export const DEFAULT_SETTINGS: PasteSettings = { notifications: false, autoCopy: false, defaultLifetime: DEFAULT_LIFETIME };

/** Settings read back from storage (untrusted): anything malformed is the default (off). */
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
  /** The user picked the lifetime (an auto-Secret match then keeps it, §4). */
  readonly lifetimeChosen: boolean;
  readonly title: string;
  /** "Send to <device>": a device id, or null for all my devices. */
  readonly target: string | null;
}

/** A fresh composer with the device defaults (§2): Secret off, one-time off, all my devices. */
export function newComposer(s: PasteSettings): Composer {
  return { secret: false, once: false, pinned: false, lifetime: s.defaultLifetime, lifetimeChosen: false, title: "", target: null };
}

/** Secret on switches one-time on and the lifetime to 10 min (D72 P5); off changes nothing else. */
export function setSecret(c: Composer, on: boolean): Composer {
  if (!on) return { ...c, secret: false };
  return { ...c, secret: true, once: true, lifetime: "10m", lifetimeChosen: true };
}

export function setLifetime(c: Composer, l: Lifetime): Composer {
  return { ...c, lifetime: l, lifetimeChosen: true };
}

/** The longest title (data-model §18.1), in characters. */
export const MAX_TITLE_CHARS = 256;
/** A text paste's largest body; longer text is refused before sealing. */
export const MAX_TEXT_BYTES = 1_000_000;
/** The server's default file limit (data-model §18.3) until `/v1/meta` says otherwise. */
export const DEFAULT_MAX_FILE_BYTES = 100 * 1024 * 1024;

/** Why a draft can't be sent (an error code), or null. */
export function composerProblem(text: string, file: { readonly size: number } | null, maxFileBytes: number): string | null {
  if (file) return file.size > maxFileBytes ? "paste_file_too_large" : file.size === 0 ? "paste_empty" : null;
  if (text.trim() === "") return "paste_empty";
  if (new TextEncoder().encode(text).length > MAX_TEXT_BYTES) return "paste_too_long";
  return null;
}

/** The draft JSON of pvault-wasm `preparePaste` (a viewer send: `source: "typed"`). */
export function draftJson(c: Composer, file: { readonly name: string; readonly mime: string } | null, maxFileBytes: number | null): string {
  const title = [...c.title.trim()].slice(0, MAX_TITLE_CHARS).join("");
  return JSON.stringify({
    file: file ? { name: file.name, mime: file.mime } : null,
    secret: c.secret,
    once: c.once,
    pinned: c.pinned,
    lifetime_ms: LIFETIME_MS[c.lifetime],
    lifetime_chosen: c.lifetimeChosen,
    target: c.target,
    title: title === "" ? null : title,
    source: "typed",
    page_url: null,
    // §4: a text paste that matches a vault secret is marked Secret (crypto §23.7, in the core).
    auto_secret: file === null,
    max_file_bytes: maxFileBytes,
  });
}

/** `preparePaste`'s answer `{paste_id, auto_secret, one_time, lifetime_ms}`, or null. */
export function parsePrepared(json: string): { readonly pasteId: string; readonly autoSecret: boolean } | null {
  const v = parseJson(json);
  if (!isObj(v) || !isB64Url(v["paste_id"])) return null;
  return { pasteId: v["paste_id"], autoSecret: v["auto_secret"] === true };
}

/** One `uploadPasteStep` answer: `{done: false, sent, total}` or `{done: true, paste}`. */
export function parseUploadStep(json: string): { readonly done: boolean; readonly sent: number; readonly total: number } | null {
  const v = parseJson(json);
  if (!isObj(v) || typeof v["done"] !== "boolean") return null;
  if (v["done"]) return { done: true, sent: 0, total: 0 };
  return isInt(v["sent"]) && isInt(v["total"]) ? { done: false, sent: v["sent"], total: v["total"] } : null;
}

/** One `pasteFileStep` answer `{done, received, total}`. */
export function parseFileStep(json: string): { readonly done: boolean; readonly received: number; readonly total: number } | null {
  const v = parseJson(json);
  if (!isObj(v) || typeof v["done"] !== "boolean" || !isInt(v["received"]) || !isInt(v["total"])) return null;
  return { done: v["done"], received: v["received"], total: v["total"] };
}

/** `pasteText`'s `{paste_id, text, secret}`: the text (a secret), or null. */
export function parsePasteText(json: string): string | null {
  const v = parseJson(json);
  return isObj(v) && typeof v["text"] === "string" ? v["text"] : null;
}

/** "Uploading… 40 %" for a step answer. */
export function progressText(verb: string, done: number, total: number): string {
  if (total <= 0) return `${verb}…`;
  return `${verb}… ${Math.min(100, Math.floor((done * 100) / total))} %`;
}

// ---------------------------------------------------------------------------------------------------
// The list (§5.1)

export type PasteKind = "text" | "image" | "file";

/**
 * One paste as the page shows it. A Secret paste's title, file name, preview and page URL are
 * **not** here (§6, §15); the core leaves them out of a Secret paste's summary too, so the viewer
 * never shows them, also after a reveal (as the extension).
 */
export interface PasteSummary {
  readonly pasteId: string;
  readonly senderDeviceId: string;
  readonly fromThisDevice: boolean;
  readonly targetDeviceId: string | null;
  readonly toThisDevice: boolean;
  readonly createdAt: number | null;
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
  readonly mime: string | null;
  readonly preview: string | null;
  readonly previewTruncated: boolean;
  readonly pageUrl: string | null;
  readonly link: boolean;
}

/** One WASM summary (`listPastes`, `openPaste`, `takePaste`), or null when anything is malformed. */
export function parseSummary(v: unknown): PasteSummary | null {
  if (!isObj(v)) return null;
  if (!isB64Url(v["paste_id"]) || !isB64Url(v["sender_device_id"])) return null;
  const target = v["target_device_id"];
  if (!(target === null || target === undefined || isB64Url(target))) return null;
  const createdAt = intOrNull(v["created_at"]);
  const expiresAt = intOrNull(v["expires_at"]);
  const size = intOrNull(v["size"]);
  if (createdAt === false || expiresAt === false || size === false) return null;
  for (const k of ["from_this_device", "to_this_device", "pinned", "one_time", "taken", "preview_truncated", "link"]) {
    if (!(v[k] === undefined || typeof v[k] === "boolean")) return null;
  }
  const secretRaw = v["secret"];
  if (!(secretRaw === null || secretRaw === undefined || typeof secretRaw === "boolean")) return null;
  const st = v["state"];
  if (st !== "not_opened" && st !== "opened" && st !== "unreadable" && st !== "unknown") return null;
  const k = v["kind"];
  if (!(k === null || k === undefined || k === "text" || k === "image" || k === "file" || k === "unknown")) return null;
  const title = strOrNull(v["title"], 1024);
  const fileName = strOrNull(v["file_name"], 1024);
  const mime = strOrNull(v["mime"], 256);
  const preview = strOrNull(v["preview"], 1024);
  const pageUrl = strOrNull(v["page_url"], 9000);
  if (title === false || fileName === false || mime === false || preview === false || pageUrl === false) return null;
  const secret = secretRaw === true ? true : secretRaw === false ? false : null;
  const masked = secret === true;
  return {
    pasteId: v["paste_id"],
    senderDeviceId: v["sender_device_id"],
    fromThisDevice: v["from_this_device"] === true,
    targetDeviceId: (target as string | null | undefined) ?? null,
    toThisDevice: v["to_this_device"] === true,
    createdAt,
    expiresAt,
    pinned: v["pinned"] === true,
    oneTime: v["one_time"] === true,
    taken: v["taken"] === true,
    state: st === "unknown" ? "unreadable" : st,
    secret,
    kind: k === "text" || k === "image" || k === "file" ? k : k === "unknown" ? "file" : null,
    size,
    title: masked ? null : title,
    fileName: masked ? null : fileName,
    mime: masked ? null : mime,
    preview: masked ? null : preview,
    previewTruncated: !masked && v["preview_truncated"] === true,
    pageUrl: masked ? null : pageUrl,
    link: !masked && v["link"] === true,
  };
}

export interface PasteList {
  readonly seq: number | null;
  readonly entries: readonly PasteSummary[];
}

/** `listPastes`' `{seq, device_id, entries}`, or null. Entries that don't parse are left out. */
export function parseList(json: string): PasteList | null {
  const v = parseJson(json);
  if (!isObj(v) || !Array.isArray(v["entries"]) || v["entries"].length > 10_000) return null;
  const entries: PasteSummary[] = [];
  for (const e of v["entries"] as unknown[]) {
    const s = parseSummary(e);
    if (s !== null) entries.push(s);
  }
  return { seq: isInt(v["seq"]) ? v["seq"] : null, entries: sortEntries(entries) };
}

/** Pinned first, then newest first (§5.1; the server's order, kept after local changes). */
export function sortEntries(entries: readonly PasteSummary[]): PasteSummary[] {
  return [...entries].sort((a, b) => Number(b.pinned) - Number(a.pinned) || (b.createdAt ?? 0) - (a.createdAt ?? 0) || (a.pasteId < b.pasteId ? -1 : a.pasteId > b.pasteId ? 1 : 0));
}

/** Replaces one entry (after open, take, pin, expiry) and keeps the order. */
export function withEntry(entries: readonly PasteSummary[], s: PasteSummary): PasteSummary[] {
  const out = entries.filter((e) => e.pasteId !== s.pasteId);
  out.push(s);
  return sortEntries(out);
}

/** The mask a Secret paste shows instead of its text (§5.1). */
export const MASK = "••••••";

/** One device of `pasteDevices` (api §18.5a). */
export interface PasteDevice {
  readonly deviceId: string;
  readonly name: string;
  readonly platform: string;
}

/** `{device_id (this one), devices: [{device_id, name, platform}]}`, or null. */
export function parseDevices(json: string): { readonly me: string; readonly devices: readonly PasteDevice[] } | null {
  const v = parseJson(json);
  if (!isObj(v) || !isB64Url(v["device_id"]) || !Array.isArray(v["devices"]) || v["devices"].length > 1000) return null;
  const devices: PasteDevice[] = [];
  for (const d of v["devices"] as unknown[]) {
    if (!isObj(d) || !isB64Url(d["device_id"]) || !isStr(d["name"], 256) || !isStr(d["platform"], 64)) return null;
    devices.push({ deviceId: d["device_id"], name: d["name"], platform: d["platform"] });
  }
  return { me: v["device_id"], devices };
}

export type DeviceNames = ReadonlyMap<string, string>;

export function deviceNames(devices: readonly PasteDevice[]): DeviceNames {
  return new Map(devices.map((d) => [d.deviceId, d.name] as const));
}

/** The composer's targets: every device but this one, by name (§2 "Send to <device>"). */
export function targetChoices(devices: readonly PasteDevice[], me: string): PasteDevice[] {
  return devices.filter((d) => d.deviceId !== me).sort((a, b) => a.name.localeCompare(b.name) || (a.deviceId < b.deviceId ? -1 : 1));
}

/** "this device", the device's name, or "another device" (§5.1). */
export function senderLabel(s: PasteSummary, names: DeviceNames): string {
  if (s.fromThisDevice) return "this device";
  return names.get(s.senderDeviceId) ?? "another device";
}

/** "to this device" / "to <name>", or null when sent to all devices. */
export function targetLabel(s: PasteSummary, names: DeviceNames): string | null {
  if (s.targetDeviceId === null) return null;
  if (s.toThisDevice) return "to this device";
  return `to ${names.get(s.targetDeviceId) ?? "another device"}`;
}

/** "1.2 KB", "340 KB", "2.1 MB" (decimal, as the spec writes them). */
export function sizeLabel(n: number): string {
  if (n < 1000) return `${n} B`;
  const units = ["KB", "MB", "GB"];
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

/** "just now", "5 min ago", "3 h ago", "2 d ago". */
export function relativeTime(at: number | null, now: number): string {
  if (at === null) return "";
  const ms = Math.max(0, now - at);
  if (ms < MINUTE) return "just now";
  if (ms < HOUR) return `${Math.floor(ms / MINUTE)} min ago`;
  if (ms < DAY) return `${Math.floor(ms / HOUR)} h ago`;
  return `${Math.floor(ms / DAY)} d ago`;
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

/** The meta line: "from <device> · 5 min ago · text, 1.2 KB · expires in 6 d". */
export function metaLine(s: PasteSummary, names: DeviceNames, now: number): string {
  const parts = [`from ${senderLabel(s, names)}`];
  const t = relativeTime(s.createdAt, now);
  if (t !== "") parts.push(t);
  parts.push(kindLabel(s), lifetimeLeft(s.expiresAt, now));
  return parts.join(" · ");
}

/** The badges of a row, in order (§5.1). */
export function badges(s: PasteSummary, names: DeviceNames): string[] {
  const out: string[] = [];
  if (s.pinned) out.push("Pinned");
  if (s.secret === true) out.push("Secret");
  if (s.oneTime) out.push(s.taken ? "One-time, taken" : "One-time");
  const t = targetLabel(s, names);
  if (t !== null) out.push(t);
  return out;
}

/**
 * The row's heading: "One-time paste from X" while untaken (§2); "Secret paste / image / file" (§6,
 * §15: never its title or file name); otherwise the title, file name or kind.
 */
export function rowHeading(s: PasteSummary, names: DeviceNames): string {
  if (s.state === "unreadable") return "Unreadable paste";
  if (s.oneTime && !s.taken && s.state === "not_opened") return `One-time paste from ${senderLabel(s, names)}`;
  if (s.secret === true) return s.kind === "image" ? "Secret image" : s.kind === "file" ? "Secret file" : "Secret paste";
  if (s.title) return s.title;
  if (s.fileName && s.kind !== "text") return s.fileName;
  return s.kind === "image" ? "Image" : s.kind === "file" ? "File" : "Text";
}

/** The text a row shows under its heading: the preview (§5.1), `••••••` for Secret text, or null. */
export function rowPreview(s: PasteSummary): string | null {
  if (s.state !== "opened") return null;
  if (s.secret === true) return s.kind === "text" ? MASK : null;
  if (s.kind === "text") return s.preview ?? s.pageUrl ?? "";
  if (s.kind === "file" && s.fileName) return s.fileName;
  return null;
}

/** What a row offers (§5.1; the viewer has no "Save to vault": native apps only). */
export interface RowActions {
  readonly copy: boolean;
  readonly reveal: boolean;
  readonly take: boolean;
  readonly save: boolean;
  readonly openLink: boolean;
}

export function rowActions(s: PasteSummary): RowActions {
  const unreadable = s.state === "unreadable";
  const waiting = s.oneTime && !s.taken && s.state === "not_opened";
  const opened = s.state === "opened";
  const file = s.kind === "image" || s.kind === "file";
  return {
    copy: !unreadable && (waiting || (opened && s.kind === "text")),
    reveal: !unreadable && (waiting || (opened && s.secret === true && (s.kind === "text" || s.kind === "image"))),
    take: !unreadable && waiting,
    save: !unreadable && opened && file,
    openLink: opened && linkTarget(s) !== null,
  };
}

/** The `http(s)` URL "Open" links to (the whole text, or `page_url`), or null (§10). */
export function linkTarget(s: PasteSummary): string | null {
  if (s.secret === true || !s.link) return null;
  const t = (s.kind === "text" && s.preview && !s.previewTruncated ? s.preview : (s.pageUrl ?? "")).trim();
  return isOpenableLink(t) ? t : null;
}

export function isOpenableLink(t: string): boolean {
  if (t.length < 8 || t.length > 8192 || /[\s\u0000-\u001f\u007f]/.test(t)) return false;
  // (A regex, not a URL literal: the build refuses absolute URLs in the bundle.)
  if (!/^https?:\/\//i.test(t)) return false;
  try {
    const u = new URL(t);
    return (u.protocol === "https:" || u.protocol === "http:") && u.hostname !== "" && u.username === "" && u.password === "";
  } catch {
    return false;
  }
}

/** The client-side filter over the decrypted list: text previews, titles and file names (§5.1). */
export function filterEntries(entries: readonly PasteSummary[], query: string): PasteSummary[] {
  const q = query.trim().toLowerCase();
  if (q === "") return [...entries];
  return entries.filter((s) => [s.title, s.fileName, s.preview, s.pageUrl].some((x) => x !== null && x.toLowerCase().includes(q)));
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

/** How a list came: the first after sign-in, a live nudge, or a poll / reconnect (catch-up). */
export type ListCause = "unlock" | "live" | "catch_up";

/** Entries of `list` not in `known`, newest first (unreadable ones never count). */
export function arrivals(list: readonly PasteSummary[], known: ReadonlySet<string>): PasteSummary[] {
  return list
    .filter((s) => !known.has(s.pasteId) && s.state !== "unreadable")
    .sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0) || (a.pasteId < b.pasteId ? -1 : 1));
}

/** From another device, and untargeted or targeted at this device. */
export function forMe(s: PasteSummary): boolean {
  return !s.fromThisDevice && (s.targetDeviceId === null || s.toThisDevice);
}

/**
 * The cause of a list (§15): `live` only for a list started for a nudge whose `seq` is above the last
 * completed list's; the first list after sign-in is `unlock`; everything else is catch-up.
 */
export function listCause(trigger: "unlock" | "nudge" | "other", nudgeSeq: number | null, lastSeq: number | null): ListCause {
  if (trigger === "unlock") return "unlock";
  if (trigger === "nudge" && nudgeSeq !== null && (lastSeq === null || nudgeSeq > lastSeq)) return "live";
  return "catch_up";
}

/** The arrivals a notification is raised for (§5.2): setting on, never on the first list, only mine. */
export function toNotify(a: readonly PasteSummary[], cause: ListCause, on: boolean): PasteSummary[] {
  if (!on || cause === "unlock") return [];
  return a.filter(forMe);
}

/**
 * The one arrival auto-copy applies (§5.3): live only, the newest for this device that is text (a
 * page's clipboard path holds text only); a one-time paste only when targeted at this device (it is
 * then taken; a file found after the take is kept taken, never copied, §15). Never a file.
 */
export function autoCopyPick(a: readonly PasteSummary[], cause: ListCause, on: boolean): PasteSummary | null {
  if (!on || cause !== "live") return null;
  for (const s of a) {
    if (!forMe(s)) continue;
    if (s.oneTime && !s.taken) {
      if (s.toThisDevice) return s;
      continue;
    }
    if (s.kind === "text") return s;
  }
  return null;
}

/** A notification's text (§5.2): sender and kind only, never content, a title, a name or a URL. */
export function noticeText(s: PasteSummary, names: DeviceNames): string {
  const from = senderLabel(s, names);
  if (s.secret === true) return `Secret paste from ${from}`;
  if (s.oneTime && !s.taken) return `One-time paste from ${from}`;
  const what = s.kind ?? "paste";
  return s.size === null ? `Paste from ${from} · ${what}` : `Paste from ${from} · ${what}, ${sizeLabel(s.size)}`;
}

// ---------------------------------------------------------------------------------------------------
// Files (§10)

/** A safe name for "Save as": the last path component, no leading dots, control or format characters. */
export function safeFileName(name: string | null, now: number): string {
  const last = (name ?? "").split(/[/\\]/).pop() ?? "";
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
/** Images up to this size preview on their own; larger ones on a click (§15). */
export const AUTO_PREVIEW_MAX_BYTES = 8 * 1024 * 1024;
/** A thumbnail's longest side, in CSS px. */
export const THUMB_PX = 256;

const u16be = (b: Uint8Array, i: number): number => (b[i]! << 8) | b[i + 1]!;
const u16le = (b: Uint8Array, i: number): number => b[i]! | (b[i + 1]! << 8);
const u24le = (b: Uint8Array, i: number): number => b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16);
const u32be = (b: Uint8Array, i: number): number => ((b[i]! << 24) >>> 0) + (b[i + 1]! << 16) + (b[i + 2]! << 8) + b[i + 3]!;

/** The image's size from its header, before any decoding (§10); GIF: its first frame (§14). */
export function imageSize(b: Uint8Array, f: ImageFormat): { readonly width: number; readonly height: number } | null {
  try {
    switch (f) {
      case "png":
        if (b.length < 24 || String.fromCharCode(...b.subarray(12, 16)) !== "IHDR") return null;
        return { width: u32be(b, 16), height: u32be(b, 20) };
      case "gif": {
        if (b.length < 13) return null;
        let i = 13;
        if (b[10]! & 0x80) i += 3 * (1 << ((b[10]! & 0x07) + 1));
        while (i < b.length) {
          const t = b[i]!;
          if (t === 0x2c) return i + 9 <= b.length ? { width: u16le(b, i + 5), height: u16le(b, i + 7) } : null;
          if (t !== 0x21 || i + 2 >= b.length) return null;
          i += 2;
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

/** Whether an image of this size may be decoded for a preview (§10, §14). */
export function previewAllowed(size: { readonly width: number; readonly height: number } | null): boolean {
  if (!size) return false;
  const { width: w, height: h } = size;
  return w >= 1 && h >= 1 && w <= PREVIEW_MAX_SIDE && h <= PREVIEW_MAX_SIDE && w * h <= PREVIEW_MAX_PIXELS;
}

/** The size a preview decodes when every size the header names is within the caps (a GIF: frame and screen). */
export function previewSize(b: Uint8Array, f: ImageFormat): { readonly width: number; readonly height: number } | null {
  const size = imageSize(b, f);
  if (!previewAllowed(size)) return null;
  if (f === "gif" && !previewAllowed(b.length >= 10 ? { width: u16le(b, 6), height: u16le(b, 8) } : null)) return null;
  return size;
}

/** Whether an image previews without a click (not Secret, ≤ 8 MiB, §15). */
export function autoPreview(s: PasteSummary): boolean {
  return s.kind === "image" && s.secret !== true && s.state === "opened" && s.size !== null && s.size <= AUTO_PREVIEW_MAX_BYTES;
}

/** A thumbnail's side lengths within `max` px (never larger than the image). */
export function fitThumb(w: number, h: number, max = THUMB_PX): { readonly width: number; readonly height: number } {
  const s = Math.min(1, max / Math.max(w, h));
  return { width: Math.max(1, Math.round(w * s)), height: Math.max(1, Math.round(h * s)) };
}

// ---------------------------------------------------------------------------------------------------
// Errors (no message ever carries content)

const PASTE_ERRORS: Readonly<Record<string, string>> = {
  paste_empty: "Type or paste something to send.",
  paste_too_long: "That text is too long to send.",
  paste_file_too_large: "That file is larger than the server allows.",
  paste_lifetime_cap: "This server limits how long a paste may live: choose a shorter lifetime.",
  paste_file_unreadable: "The file couldn't be read.",
  paste_one_time: "Take this one-time paste first.",
  paste_not_text: "Only text pastes can be copied.",
  paste_not_file: "That paste isn't a file.",
  not_found: "That paste is gone. The list was updated.",
  paste_root_epoch: "Another device reset the pastes. Send it again.",
  reveal_required: "Reveal it first.",
  too_many_prepared: "Too many sends at once. Try again.",
  too_large: "The server refused it: too large, or too many pastes. Delete some first.",
  paste_invalid_lifetime: "That lifetime isn't allowed.",
  paste_unavailable: "Pastes aren't available right now. Trying again.",
  rate_limited: "Too many sends in a minute. Try again shortly.",
};

/** The page's text for a paste error code, or null when the viewer's general table has it. */
export function pasteErrorText(code: string): string | null {
  return PASTE_ERRORS[code] ?? null;
}

/** The paste root's state as the page shows it. */
export type RootState = "starting" | "ready" | "needs_reset" | "rollback_detected" | "unavailable";

/** The root state an `ensurePasteRoot` failure leaves (crypto §23.2), or null for a session-level error. */
export function rootStateForError(code: string): RootState | null {
  if (code === "paste_root_rollback") return "rollback_detected";
  if (code === "paste_root_stale_epoch" || code === "paste_root_signature_invalid") return "needs_reset";
  return null;
}

export const ROOT_TEXT: Readonly<Record<"needs_reset" | "rollback_detected", string>> = {
  needs_reset: "Pastes need a reset: they were sealed for an older key of your account. A reset deletes every paste.",
  rollback_detected: "The server served older paste keys than this browser has seen, so pastes are off. A reset makes new ones and deletes every paste.",
};

/** §6 "Limits, said in the UI's help text". */
export const SECRET_HELP =
  "Secret pastes are masked until you reveal them and cleared from the clipboard after 30 seconds. Text that exactly matches a password in your vault is marked Secret by itself; a password the vault doesn't hold, or one inside a longer text, isn't detected.";

// ---------------------------------------------------------------------------------------------------
// The paste routes (api.md §18.1, D72 P6): the viewer's narrow write exception, pastes only

const ID = "[A-Za-z0-9_-]{22}";
const PASTE = new RegExp(`^/v1/pastes/${ID}$`);
const PASTE_PART = new RegExp(`^/v1/pastes/${ID}/parts/(0|[1-9][0-9]{0,4})$`);
const PASTE_POST = new RegExp(`^/v1/pastes/${ID}/(complete|take)$`);
const PASTE_BLOB = new RegExp(`^/v1/pastes/${ID}/blob$`);

/**
 * Whether a request is one of the paste routes (api.md §18.3–18.5a): paste-root get/put, paste
 * create, parts, complete, list, get, take, blob, update, delete, and the paste devices. Never an item,
 * vault or device write (D38 holds for everything else).
 */
export function allowedPasteCall(method: string, path: string): boolean {
  if (path.includes("?")) return false;
  switch (method) {
    case "GET":
      return path === "/v1/paste-root" || path === "/v1/pastes" || path === "/v1/paste-devices" || PASTE.test(path) || PASTE_BLOB.test(path);
    case "PUT":
      return path === "/v1/paste-root" || PASTE_PART.test(path);
    case "POST":
      return path === "/v1/pastes" || PASTE_POST.test(path);
    case "PATCH":
    case "DELETE":
      return PASTE.test(path);
    default:
      return false;
  }
}
