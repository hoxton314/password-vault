// The extension's device key (crypto §8.1): a non-extractable WebCrypto key, Ed25519 else P-256 with
// low-S signatures, kept as pending until the enrolment finishes. Node's WebCrypto stands in for the
// browser's; the IndexedDB store is replaced by a map (the browser e2e uses the real one).
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { describe, it } from "node:test";
import { DeviceKeys, lowS, type KeyStore, type StoredKey } from "../../src/offscreen/device-key.js";

const subtle = webcrypto.subtle as unknown as SubtleCrypto;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function store(): KeyStore & { m: Map<string, StoredKey> } {
  const m = new Map<string, StoredKey>();
  return {
    m,
    get: async (n) => m.get(n),
    put: async (n, v) => {
      m.set(n, v);
    },
    del: async (n) => {
      m.delete(n);
    },
  };
}

/** WebCrypto without Ed25519 (an older browser): generateKey refuses it. */
function noEd25519(): SubtleCrypto {
  return new Proxy(subtle, {
    get(t, p) {
      if (p === "generateKey") {
        return (alg: AlgorithmIdentifier, ex: boolean, use: KeyUsage[]) => {
          if ((alg as Algorithm).name === "Ed25519") return Promise.reject(new Error("NotSupportedError"));
          return t.generateKey(alg as EcKeyGenParams, ex, use);
        };
      }
      const v = Reflect.get(t, p) as unknown;
      return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(t) : v;
    },
  });
}

const ab = (b: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(b);
const big = (b: Uint8Array): bigint => b.reduce((v, x) => (v << 8n) | BigInt(x), 0n);
const bytes = (v: bigint): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => Number((v >> BigInt(8 * (31 - i))) & 0xffn));

describe("device key", () => {
  it("is Ed25519 where supported, private key non-extractable, signatures verify", async () => {
    const s = store();
    const keys = new DeviceKeys(s, subtle);
    const k = await keys.fresh();
    assert.equal(k.alg, 1);
    assert.equal(k.publicKey.length, 32);
    const stored = s.m.get("pending")!;
    assert.equal(stored.privateKey.extractable, false);
    await assert.rejects(subtle.exportKey("pkcs8", stored.privateKey));
    const msg = new TextEncoder().encode("pvault/v1/device-login");
    const sig = await k.sign(msg);
    assert.equal(sig.length, 64);
    const pub = await subtle.importKey("raw", ab(k.publicKey), { name: "Ed25519" }, false, ["verify"]);
    assert.ok(await subtle.verify({ name: "Ed25519" }, pub, ab(sig), msg));
  });

  it("falls back to P-256 with low-S P1363 signatures", async () => {
    const sub = noEd25519();
    const keys = new DeviceKeys(store(), sub);
    const k = await keys.fresh();
    assert.equal(k.alg, 2);
    assert.equal(k.publicKey.length, 65);
    assert.equal(k.publicKey[0], 4, "uncompressed SEC1");
    const pub = await subtle.importKey("raw", ab(k.publicKey), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    for (let i = 0; i < 16; i++) {
      const msg = new TextEncoder().encode(`message ${i}`);
      const sig = await k.sign(msg);
      assert.ok(big(sig.subarray(32)) <= N >> 1n, "low-S");
      assert.ok(await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, ab(sig), msg));
    }
  });

  it("lowS turns s into n − s only when s is high", () => {
    const r = new Uint8Array(32).fill(7);
    const low = 5n;
    const sig = new Uint8Array(64);
    sig.set(r, 0);
    sig.set(bytes(low), 32);
    assert.deepEqual(lowS(sig), sig);
    const high = new Uint8Array(64);
    high.set(r, 0);
    high.set(bytes(N - low), 32);
    const n = lowS(high);
    assert.deepEqual(n.subarray(0, 32), r);
    assert.equal(big(n.subarray(32)), low);
    const half = new Uint8Array(64);
    half.set(bytes(N >> 1n), 32);
    assert.deepEqual(lowS(half), half, "n/2 itself is low");
    assert.throws(() => lowS(new Uint8Array(63)));
  });

  it("pending becomes active only on commit; discard and forget", async () => {
    const s = store();
    const keys = new DeviceKeys(s, subtle);
    assert.equal(await keys.active(), null);
    const a = await keys.fresh();
    assert.equal(await keys.active(), null, "not before the enrolment finished");
    await keys.commit();
    assert.deepEqual((await keys.active())!.publicKey, a.publicKey);
    const b = await keys.fresh();
    assert.notDeepEqual(b.publicKey, a.publicKey, "re-enrolment makes a fresh key");
    await keys.discard();
    assert.deepEqual((await keys.active())!.publicKey, a.publicKey, "a cancelled re-enrolment keeps the old key");
    await assert.rejects(keys.commit(), /no_pending_key/);
    await keys.forget();
    assert.equal(await keys.active(), null);
  });
});
