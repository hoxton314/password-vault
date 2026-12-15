// The extension's pairing key `E` (D65, TM-R42): a WebCrypto ECDSA P-256 key pair whose private key is
// non-extractable, kept in the extension's IndexedDB (a CryptoKey is structured-cloneable; the private
// key material never reaches JS). Only this file touches its database (`pvault-nm`). Never in chrome.storage.
//
// A new pairing generates a pending key under its attempt's own slot (`pending:<slot>`); it replaces the
// `active` one only once that attempt's `paired` was accepted, so a refused or cancelled pairing leaves
// the current pairing working, and a quick Cancel → Start again can't promote another attempt's key
// (D65B-6). Slots left behind (a worker restart while a pairing waited, review D65D-2) are swept at
// worker start and whenever an attempt ends unpinned. The device signing key
// (crypto §8.1) is in its own database, offscreen/device-key.ts.
//
// Accepted residual (D65, threat-model X9): same-uid malware with the browser profile can use the key.

const DB_NAME = "pvault-nm";
const STORE = "keys";
const ACTIVE = "active";
/** Prefix of the pending slots (a bare `pending` is the pre-D65B-6 single slot, cleaned up too). */
const PENDING = "pending";
const pendingName = (slot: string): string => `${PENDING}:${slot}`;

const ALG: EcKeyGenParams = { name: "ECDSA", namedCurve: "P-256" };
const SIGN: EcdsaParams = { name: "ECDSA", hash: "SHA-256" };

function req<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error ?? new Error("idb_error"));
  });
}

let dbPromise: Promise<IDBDatabase> | null = null;

function db(): Promise<IDBDatabase> {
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
}

async function get(name: string): Promise<CryptoKeyPair | null> {
  const d = await db();
  const v = (await req(d.transaction(STORE, "readonly").objectStore(STORE).get(name))) as unknown;
  if (typeof v !== "object" || v === null) return null;
  const k = v as Partial<CryptoKeyPair>;
  return k.privateKey instanceof CryptoKey && k.publicKey instanceof CryptoKey ? (k as CryptoKeyPair) : null;
}

async function put(name: string, k: CryptoKeyPair): Promise<void> {
  const d = await db();
  await req(d.transaction(STORE, "readwrite").objectStore(STORE).put({ privateKey: k.privateKey, publicKey: k.publicKey }, name));
}

async function del(name: string): Promise<void> {
  const d = await db();
  await req(d.transaction(STORE, "readwrite").objectStore(STORE).delete(name));
}

async function delRange(r: IDBKeyRange): Promise<void> {
  const d = await db();
  await req(d.transaction(STORE, "readwrite").objectStore(STORE).delete(r));
}

async function rawPublic(k: CryptoKeyPair): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.exportKey("raw", k.publicKey));
}

/** A new pending key pair for one attempt (private key non-extractable). Returns its 65-byte public key. */
export async function generatePending(slot: string): Promise<Uint8Array> {
  const k = await crypto.subtle.generateKey(ALG, false, ["sign", "verify"]);
  await put(pendingName(slot), k);
  return rawPublic(k);
}

/** That attempt's pending key becomes the active one (after its `paired`). */
export async function promotePending(slot: string): Promise<void> {
  const k = await get(pendingName(slot));
  if (!k) throw new Error("no_pending_key");
  await put(ACTIVE, k);
  await del(pendingName(slot));
}

export async function discardPending(slot: string): Promise<void> {
  await del(pendingName(slot));
}

/**
 * Deletes every pending slot but the ones `keep()` names, read inside the same transaction so a slot an
 * attempt is just writing is never caught (review D65D-2: at worker start nothing is kept; when an
 * attempt ends unpinned, the open attempt's and the held one's slots are).
 */
export async function discardPendingExcept(keep: () => readonly string[]): Promise<void> {
  const d = await db();
  await new Promise<void>((resolve, reject) => {
    const tx = d.transaction(STORE, "readwrite");
    const store = tx.objectStore(STORE);
    const all = store.getAllKeys(IDBKeyRange.bound(PENDING, `${PENDING}:\uffff`));
    all.onsuccess = () => {
      const kept = new Set(keep().map(pendingName));
      for (const k of all.result) if (typeof k === "string" && !kept.has(k)) store.delete(k);
    };
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("idb_error"));
    tx.onabort = () => reject(tx.error ?? new Error("idb_abort"));
  });
}

/** Deletes the active key and every pending one (unpair, pairing removed). */
export async function forget(): Promise<void> {
  await del(ACTIVE);
  // `pending` and every `pending:<slot>`.
  await delRange(IDBKeyRange.bound(PENDING, `${PENDING}:\uffff`));
}

export async function hasActive(): Promise<boolean> {
  return (await get(ACTIVE)) !== null;
}

/** Signs with the active key: ECDSA P-256 / SHA-256, 64-byte P1363 (r ‖ s). */
export async function signActive(message: Uint8Array): Promise<Uint8Array> {
  const k = await get(ACTIVE);
  if (!k) throw new Error("no_pairing_key");
  return new Uint8Array(await crypto.subtle.sign(SIGN, k.privateKey, new Uint8Array(message)));
}

/** Verifies a daemon signature against the pinned daemon key (65-byte SEC1). False on any error. */
export async function verifyDaemon(daemonKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  try {
    const pub = await crypto.subtle.importKey("raw", new Uint8Array(daemonKey), ALG, false, ["verify"]);
    return await crypto.subtle.verify(SIGN, pub, new Uint8Array(signature), new Uint8Array(message));
  } catch {
    return false;
  }
}
