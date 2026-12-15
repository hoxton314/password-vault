// What the viewer keeps on this browser profile (data-model §7, web viewer row): IndexedDB database
// `pvault-viewer` on https://vault.example.com, one object store `device`:
//
//   "active"  {alg, privateKey: CryptoKey (non-extractable), publicKey}  this device's DeviceSignKP
//   "pending" the same, for an enrolment that hasn't finished
//   "state"   {username, state: Uint8Array}  the WASM device state (account record + verifier state;
//             no key material, no token) and the username to show on the sign-in form
//   "paste_settings" {notifications, autoCopy, defaultLifetime}  this browser's paste settings (D72,
//             paste.md §9; non-secret, orchestrator 2026-11-25), parsed strictly by paste-logic.ts
//             `parseSettings` (anything malformed = the defaults, everything off); never a paste
//   "theme"   "graphite" | "signal" | "kreatura"  the account's UI theme as last read after a sign-in or sync
//             (data-model §2.9, not a secret), for the sign-in page and /ceremony, which reads it
//             read-only; read back through `themeId` (= themeFromCache)
//
// No session token (the session is the HttpOnly `__Host-pvault` cookie, api.md §1.5), no Cache
// Storage, no service worker, no localStorage. "Forget this browser" deletes the whole database.
//
// The key pair: Ed25519 where the browser has it, else ECDSA P-256 (crypto §8.1), the private key
// non-extractable; the binding gets the public key, the algorithm and a `sign` function. Same approach
// as the extension's offscreen/device-key.ts. An enrolment makes a fresh `pending` key; it replaces the
// `active` one only once the server finished the enrolment, so a failed or cancelled enrolment leaves a
// working device as it was.

import type { DeviceKey } from "pvault-wasm-glue";

export interface StoredKey {
  readonly alg: 1 | 2;
  readonly privateKey: CryptoKey;
  readonly publicKey: Uint8Array;
}

export interface StoredState {
  readonly username: string;
  readonly state: Uint8Array;
}

export const DB_NAME = "pvault-viewer";
const STORE = "device";
const ACTIVE = "active";
const PENDING = "pending";
const STATE = "state";
const THEME = "theme";
const PASTE_SETTINGS = "paste_settings";

const ED25519: Algorithm = { name: "Ed25519" };
const P256: EcKeyGenParams = { name: "ECDSA", namedCurve: "P-256" };
const P256_SIGN: EcdsaParams = { name: "ECDSA", hash: "SHA-256" };

/** The order `n` of the P-256 group. */
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

function toBig(b: Uint8Array): bigint {
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
}

function fromBig(v: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** A P-256 P1363 signature with `s` normalised to low-S (crypto §8.1; WebCrypto doesn't normalise). */
function lowS(sig: Uint8Array): Uint8Array {
  if (sig.length !== 64) throw new Error("signer_failed");
  const s = toBig(sig.subarray(32));
  if (s <= P256_HALF_N) return Uint8Array.from(sig);
  const out = new Uint8Array(64);
  out.set(sig.subarray(0, 32), 0);
  out.set(fromBig(P256_N - s, 32), 32);
  return out;
}

function isStoredKey(v: unknown): v is StoredKey {
  if (typeof v !== "object" || v === null) return false;
  const k = v as Partial<StoredKey>;
  return (k.alg === 1 || k.alg === 2) && k.privateKey instanceof CryptoKey && k.publicKey instanceof Uint8Array;
}

function isStoredState(v: unknown): v is StoredState {
  if (typeof v !== "object" || v === null) return false;
  const s = v as Partial<StoredState>;
  return typeof s.username === "string" && s.state instanceof Uint8Array;
}

async function generate(): Promise<StoredKey> {
  let pair: CryptoKeyPair;
  let alg: 1 | 2;
  try {
    pair = (await crypto.subtle.generateKey(ED25519, false, ["sign", "verify"])) as CryptoKeyPair;
    alg = 1;
  } catch {
    pair = await crypto.subtle.generateKey(P256, false, ["sign", "verify"]);
    alg = 2;
  }
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { alg, privateKey: pair.privateKey, publicKey };
}

/** The `DeviceKey` the binding takes, signing with `k`. */
function deviceKey(k: StoredKey): DeviceKey {
  return {
    alg: k.alg,
    publicKey: Uint8Array.from(k.publicKey),
    sign: async (message: Uint8Array) => {
      const m = new Uint8Array(message);
      if (k.alg === 1) return new Uint8Array(await crypto.subtle.sign(ED25519, k.privateKey, m));
      return lowS(new Uint8Array(await crypto.subtle.sign(P256_SIGN, k.privateKey, m)));
    },
  };
}

function req<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(new Error("storage"));
  });
}

let dbPromise: Promise<IDBDatabase> | null = null;
let onForgotten: () => void = () => undefined;
/**
 * Set once the database is being deleted (here or by another tab): no later write may open it again,
 * which would recreate it after "Forget this browser" (review V5). Lasts until the page reloads.
 */
let closed = false;

/** What the page does when another tab deletes the database (default: nothing). */
export function whenForgotten(f: () => void): void {
  onForgotten = f;
}

function db(): Promise<IDBDatabase> {
  if (closed) return Promise.reject(new Error("storage"));
  dbPromise ??= new Promise<IDBDatabase>((resolve, reject) => {
    const open = indexedDB.open(DB_NAME, 1);
    open.onupgradeneeded = () => {
      if (!open.result.objectStoreNames.contains(STORE)) open.result.createObjectStore(STORE);
    };
    open.onsuccess = () => {
      const d = open.result;
      // "Forget this browser" in another tab deletes the database: let go of it at once, and reload
      // (this tab is on a revoked device now). Otherwise the deletion waits for this tab (review M1).
      d.onversionchange = () => {
        closed = true;
        d.close();
        dbPromise = null;
        onForgotten();
      };
      resolve(d);
    };
    open.onerror = () => reject(new Error("storage"));
  }).catch((e: unknown) => {
    dbPromise = null;
    throw e;
  });
  return dbPromise;
}

async function get(name: string): Promise<unknown> {
  const d = await db();
  return (await req(d.transaction(STORE, "readonly").objectStore(STORE).get(name))) as unknown;
}

async function put(name: string, value: unknown): Promise<void> {
  const d = await db();
  await req(d.transaction(STORE, "readwrite").objectStore(STORE).put(value, name));
}

async function del(name: string): Promise<void> {
  const d = await db();
  await req(d.transaction(STORE, "readwrite").objectStore(STORE).delete(name));
}

/** This device's key, or null (never enrolled here, or the browser data was cleared). */
export async function activeKey(): Promise<DeviceKey | null> {
  const k = await get(ACTIVE);
  return isStoredKey(k) ? deviceKey(k) : null;
}

/** A fresh pending key for an enrolment (replaces any earlier pending one). */
export async function freshKey(): Promise<{ key: DeviceKey; stored: StoredKey }> {
  const k = await generate();
  await put(PENDING, { alg: k.alg, privateKey: k.privateKey, publicKey: k.publicKey });
  return { key: deviceKey(k), stored: k };
}

function samePublicKey(v: unknown, k: StoredKey): boolean {
  if (!isStoredKey(v) || v.publicKey.length !== k.publicKey.length) return false;
  return v.publicKey.every((b, i) => b === k.publicKey[i]);
}

/**
 * The enrolled key `k` becomes this device's key, exactly that one (not whatever is `pending` by now:
 * another tab may have started its own enrolment); `pending` is removed only if it is still `k`.
 */
export async function commitKey(k: StoredKey): Promise<void> {
  await put(ACTIVE, { alg: k.alg, privateKey: k.privateKey, publicKey: k.publicKey });
  if (samePublicKey(await get(PENDING), k)) await del(PENDING);
}

/** Drops the pending key `k` of an enrolment that didn't finish (only if it is still the pending one). */
export async function discardPending(k: StoredKey): Promise<void> {
  if (samePublicKey(await get(PENDING), k)) await del(PENDING);
}

export async function loadState(): Promise<StoredState | null> {
  const s = await get(STATE);
  return isStoredState(s) ? s : null;
}

export async function saveState(username: string, state: Uint8Array): Promise<void> {
  await put(STATE, { username, state: Uint8Array.from(state) });
}

/** The cached account theme as stored (untrusted: parse it with logic.ts `themeId`, equal to themeFromCache), or undefined. */
export async function loadTheme(): Promise<string | undefined> {
  const t = await get(THEME);
  return typeof t === "string" ? t : undefined;
}

export async function saveTheme(theme: string): Promise<void> {
  if ((await get(THEME)) !== theme) await put(THEME, theme);
}

/** The stored paste settings as stored (untrusted: parse them with paste-logic.ts `parseSettings`). */
export async function loadPasteSettings(): Promise<unknown> {
  return get(PASTE_SETTINGS);
}

/** Stores this browser's paste settings (three plain values, never a paste). */
export async function savePasteSettings(v: { notifications: boolean; autoCopy: boolean; defaultLifetime: string }): Promise<void> {
  await put(PASTE_SETTINGS, { notifications: v.notifications === true, autoCopy: v.autoCopy === true, defaultLifetime: String(v.defaultLifetime) });
}

/**
 * Deletes the whole database ("Forget this browser"): the CryptoKey and the device state. `true` once
 * it is gone; `false` if it is still blocked after `timeoutMs` (another tab that doesn't let go; the
 * deletion then completes when that tab closes).
 */
export async function wipe(timeoutMs = 5000): Promise<boolean> {
  closed = true;
  const d = dbPromise !== null ? await dbPromise.catch(() => null) : null;
  onForgotten = () => undefined;
  if (d !== null) {
    d.onversionchange = null;
    d.close();
  }
  dbPromise = null;
  return new Promise<boolean>((resolve) => {
    const t = setTimeout(() => resolve(false), timeoutMs);
    const r = indexedDB.deleteDatabase(DB_NAME);
    r.onsuccess = () => {
      clearTimeout(t);
      resolve(true);
    };
    r.onerror = () => {
      clearTimeout(t);
      resolve(false);
    };
  });
}
