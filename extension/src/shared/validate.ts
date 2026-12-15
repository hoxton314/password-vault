// Small runtime validators. Every message is `unknown` until one of these says otherwise: message
// shapes are never trusted (TM-R27), not even from our own contexts.

export type Obj = Record<string, unknown>;

export function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** A string of at most `max` UTF-16 units (and at least `min`). */
export function isStr(v: unknown, max = 4096, min = 0): v is string {
  return typeof v === "string" && v.length >= min && v.length <= max;
}

export function isInt(v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= min && v <= max;
}

export function isBool(v: unknown): v is boolean {
  return typeof v === "boolean";
}

/** base64url without padding (ids, api.md §1.3). */
export function isB64Url(v: unknown, max = 512): v is string {
  return isStr(v, max, 1) && /^[A-Za-z0-9_-]+$/.test(v);
}

/** Only the listed keys, all present with the right types. Extra keys are refused. */
export function hasExactly(o: Obj, keys: readonly string[]): boolean {
  const k = Object.keys(o);
  return k.length === keys.length && k.every((x) => keys.includes(x));
}

/** At most the listed keys. */
export function hasOnly(o: Obj, keys: readonly string[]): boolean {
  return Object.keys(o).every((x) => keys.includes(x));
}

/** An http(s) URL string the URL parser accepts. */
export function isHttpUrl(v: unknown): v is string {
  if (!isStr(v, 8192, 1)) return false;
  try {
    const u = new URL(v);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}
