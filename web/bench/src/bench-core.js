// Argon2id benchmark through the WASM core (crypto.md §2.2, §14 OPEN-1). Shared by the page
// (bench.js) and the Node runner (../node-bench.mjs), so both time exactly the same calls.
//
// Each run is one `unlock()`: the §2.3 pre-login checks, then MP → MK (Argon2id) → AuthKey, KEK
// (HKDF). The HKDF and the checks are microseconds; the time is Argon2id. The MP is synthetic.

/** The two settings OPEN-1 needs measured (crypto.md §2.2/§2.3: default = floor, and the ceiling). */
export const CONFIGS = [
  { name: "default", mKib: 65536, t: 3, runs: 5 },
  { name: "ceiling", mKib: 262144, t: 10, runs: 3 },
];

const SYNTHETIC_MP = "pvault bench synthetic passphrase, not a real password";

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function u32be(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
}

/** The 29-byte KdfParams record (crypto.md §2.2): alg 0x01 ‖ m_kib ‖ t ‖ p = 1 ‖ salt (16, random). */
function kdfParams(mKib, t) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return b64url(Uint8Array.from([1, ...u32be(mKib), ...u32be(t), ...u32be(1), ...salt]));
}

export function median(xs) {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

/**
 * Runs one setting `runs` times. `wasm` is the module namespace (`unlock`), `memory` the instance's
 * `WebAssembly.Memory`. `onRun(i, ms)` is called after each run (the page uses it to repaint).
 * Never throws: a failure is returned in `error` (e.g. `kdf_out_of_memory`, or a trap after which
 * the instance is unusable until reload).
 */
export async function runConfig(wasm, memory, cfg, runs, onRun) {
  const times = [];
  const before = memory.buffer.byteLength;
  let error = null;
  for (let i = 0; i < runs; i++) {
    const accountId = b64url(crypto.getRandomValues(new Uint8Array(16)));
    const params = kdfParams(cfg.mKib, cfg.t);
    const mp = new TextEncoder().encode(SYNTHETIC_MP); // unlock() zeroes it
    let keys = null;
    const t0 = performance.now();
    try {
      keys = wasm.unlock(accountId, params, undefined, mp);
    } catch (e) {
      error = String(e && e.message ? e.message : e);
      break;
    }
    const ms = performance.now() - t0;
    keys.free(); // wipes the keys
    if (mp.some((b) => b !== 0)) {
      error = "MP buffer was not zeroed";
      break;
    }
    times.push(ms);
    if (onRun) await onRun(i, ms);
  }
  return {
    name: cfg.name,
    m_kib: cfg.mKib,
    t: cfg.t,
    runs_ms: times.map((x) => Math.round(x)),
    median_ms: times.length ? Math.round(median(times)) : null,
    min_ms: times.length ? Math.round(Math.min(...times)) : null,
    max_ms: times.length ? Math.round(Math.max(...times)) : null,
    wasm_memory_before_mib: Math.round(before / 1048576),
    wasm_memory_after_mib: Math.round(memory.buffer.byteLength / 1048576),
    error,
  };
}
