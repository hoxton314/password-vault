// The extension's `DeviceSignKP` (crypto §8.1, row "Extension / web viewer"): a WebCrypto key pair whose
// private key is **non-extractable**, kept in the extension's IndexedDB (database `pvault-device`, apart
// from the D65 pairing key in ext-key.ts). Ed25519 where the browser has it (Chromium ≥ 137), else ECDSA
// P-256. Only this file touches that database; the key is used from the offscreen document, where the
// WASM runs. The private key never reaches WASM or chrome.storage: the binding gets the public key, the
// algorithm and a `sign` function (wasm-api.ts `DeviceKey`).
//
// Enrolment (and re-enrolment) makes a fresh `pending` key; it replaces the `active` one only once the
// server finished the enrolment, so a failed or cancelled enrolment leaves the current device working.

import type { DeviceKey } from "./wasm-api.js";

/** Where the key pairs are kept (IndexedDB in the extension; a map in the unit tests). */
export interface KeyStore {
  get(name: string): Promise<unknown>;
  put(name: string, value: StoredKey): Promise<void>;
  del(name: string): Promise<void>;
}

/** What is stored: CryptoKeys are structured-cloneable, the private one stays non-extractable. */
export interface StoredKey {
  readonly alg: 1 | 2;
  readonly privateKey: CryptoKey;
  readonly publicKey: Uint8Array;
}

const ACTIVE = "active";
const PENDING = "pending";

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

/**
 * A P-256 P1363 signature (`r ‖ s`, 64 bytes) with `s` replaced by `n − s` when it is high (crypto §8.1:
 * the client normalises to low-S; the server refuses high-S, and WebCrypto doesn't normalise). The
 * binding normalises again and checks the signature before it is sent.
 */
export function lowS(sig: Uint8Array): Uint8Array {
  if (sig.length !== 64) throw new Error("bad_signature");
  const s = toBig(sig.subarray(32));
  if (s <= P256_HALF_N) return Uint8Array.from(sig);
  const out = new Uint8Array(64);
  out.set(sig.subarray(0, 32), 0);
  out.set(fromBig(P256_N - s, 32), 32);
  return out;
}

function isStored(v: unknown): v is StoredKey {
  if (typeof v !== "object" || v === null) return false;
  const k = v as Partial<StoredKey>;
  return (k.alg === 1 || k.alg === 2) && k.privateKey instanceof CryptoKey && k.publicKey instanceof Uint8Array;
}

/** A new key pair: Ed25519 when supported, else P-256; the private key non-extractable. */
async function generate(subtle: SubtleCrypto): Promise<StoredKey> {
  let pair: CryptoKeyPair;
  let alg: 1 | 2;
  try {
    pair = (await subtle.generateKey(ED25519, false, ["sign", "verify"])) as CryptoKeyPair;
    alg = 1;
  } catch {
    pair = await subtle.generateKey(P256, false, ["sign", "verify"]);
    alg = 2;
  }
  const publicKey = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  return { alg, privateKey: pair.privateKey, publicKey };
}

/** The `DeviceKey` the binding takes, signing with `k`. */
export function deviceKey(k: StoredKey, subtle: SubtleCrypto = crypto.subtle): DeviceKey {
  return {
    alg: k.alg,
    publicKey: Uint8Array.from(k.publicKey),
    sign: async (message: Uint8Array) => {
      const m = new Uint8Array(message);
      if (k.alg === 1) return new Uint8Array(await subtle.sign(ED25519, k.privateKey, m));
      return lowS(new Uint8Array(await subtle.sign(P256_SIGN, k.privateKey, m)));
    },
  };
}

export class DeviceKeys {
  constructor(
    private readonly store: KeyStore,
    private readonly subtle: SubtleCrypto = crypto.subtle,
  ) {}

  /** A fresh pending key for an enrolment (replaces any earlier pending one). */
  async fresh(): Promise<DeviceKey> {
    const k = await generate(this.subtle);
    await this.store.put(PENDING, k);
    return deviceKey(k, this.subtle);
  }

  /** The pending key becomes this device's key (after enrol/finish succeeded). */
  async commit(): Promise<void> {
    const k = await this.store.get(PENDING);
    if (!isStored(k)) throw new Error("no_pending_key");
    await this.store.put(ACTIVE, k);
    await this.store.del(PENDING);
  }

  async discard(): Promise<void> {
    await this.store.del(PENDING);
  }

  /** This device's key, or null (never enrolled with a WebCrypto key, or the browser data was cleared). */
  async active(): Promise<DeviceKey | null> {
    const k = await this.store.get(ACTIVE);
    return isStored(k) ? deviceKey(k, this.subtle) : null;
  }

  /** Deletes both keys. */
  async forget(): Promise<void> {
    await this.store.del(ACTIVE);
    await this.store.del(PENDING);
  }
}

// --- IndexedDB -------------------------------------------------------------------------------------

const DB_NAME = "pvault-device";
const STORE = "keys";

function req<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error ?? new Error("idb_error"));
  });
}

/** The extension's IndexedDB store of device keys. */
export function idbStore(): KeyStore {
  let dbPromise: Promise<IDBDatabase> | null = null;
  const db = (): Promise<IDBDatabase> => {
    dbPromise ??= new Promise<IDBDatabase>((resolve, reject) => {
      const open = indexedDB.open(DB_NAME, 1);
      open.onupgradeneeded = () => {
        if (!open.result.objectStoreNames.contains(STORE)) open.result.createObjectStore(STORE);
      };
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error ?? new Error("idb_open_failed"));
    }).catch((e: unknown) => {
      dbPromise = null;
      throw e;
    });
    return dbPromise;
  };
  return {
    async get(name) {
      const d = await db();
      return (await req(d.transaction(STORE, "readonly").objectStore(STORE).get(name))) as unknown;
    },
    async put(name, value) {
      const d = await db();
      await req(d.transaction(STORE, "readwrite").objectStore(STORE).put({ alg: value.alg, privateKey: value.privateKey, publicKey: value.publicKey }, name));
    },
    async del(name) {
      const d = await db();
      await req(d.transaction(STORE, "readwrite").objectStore(STORE).delete(name));
    },
  };
}
