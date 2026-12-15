// The extension's public keys and IDs have one source (scripts/lib/extension-keys.mjs: the deployment
// profile's PVAULT_EXTENSION_KEYS directory, default keys/), and no file names an ID: a copy would go
// stale when the keys change.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";

interface KeyEntry {
  readonly file: string;
  readonly key: string;
  readonly id: string;
}
interface Keys {
  readonly dir: string;
  readonly prod: KeyEntry;
  readonly dev: KeyEntry;
}
interface Lib {
  readonly KEYS_KEY: string;
  readonly KEY_FILES: { readonly prod: string; readonly dev: string };
  extensionIdOfKey(key: string): string;
  extensionKeysDir(): string;
  loadExtensionKeys(): Keys;
}

// Compiled to build/test/test/unit/; the library and the tree stay where they are.
const repo = new URL("../../../../../", import.meta.url);
const lib = (await import(new URL("scripts/lib/extension-keys.mjs", repo).href)) as Lib;

// A throwaway RSA-2048 public key (its private half was never stored) and the ID it gives, computed
// independently (Python hashlib). Not a key of any build.
const VECTOR_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA00L6hBY/IT4gcaRFOKOpgvuGsk4Ygm6XHs/Yyv4IcoT0dj9PkUuxQns6vE299ItpE2qm5IOf1T86xV6M5RR2lq0dUSLA99+dwCCEapdJe/YNymtUKmcT0+lhGti4xcuThppFKzBNUb+PG3U0pIWWzijFgqKjI0TtZs3PIrOsuye4uupIKZn1lE5VfY1E4DYwJgg3ostGVc/UvhSrRrXhKCykrXcrW2Xefa4bVQXmrDQia0ke5URIJ797kB4/D++xf9bR76HaN1MqlFCdg7AsOg2ycY/wtD2meRuczH4tvCtWgnO4Jl/0Hg5y/uOj/kHw/gyPDexIYodbMX8OEG0z6wIDAQAB";
const VECTOR_ID = "hondlcoedndcjdeenlgimgfjdogglcdg";

/** Runs `f` with PVAULT_EXTENSION_KEYS set to `dir` (`undefined`: unset), then restores it. */
function withKeysDir<T>(dir: string | undefined, f: () => T): T {
  const before = process.env[lib.KEYS_KEY];
  if (dir === undefined) delete process.env[lib.KEYS_KEY];
  else process.env[lib.KEYS_KEY] = dir;
  try {
    return f();
  } finally {
    if (before === undefined) delete process.env[lib.KEYS_KEY];
    else process.env[lib.KEYS_KEY] = before;
  }
}

describe("extension keys and IDs", () => {
  it("derives the ID from the key (SHA-256 of the DER key, 32 hex digits as a-p)", () => {
    assert.equal(lib.extensionIdOfKey(VECTOR_KEY), VECTOR_ID);
    assert.equal(lib.extensionIdOfKey(`${VECTOR_KEY}\n`), VECTOR_ID);
    for (const bad of ["", "not a key", VECTOR_KEY.slice(4), `${VECTOR_KEY.slice(0, -4)}!!!!`]) {
      assert.throws(() => lib.extensionIdOfKey(bad), /not a base64 DER public key/, JSON.stringify(bad));
    }
  });

  it("the configured keys give two different IDs", () => {
    const keys = lib.loadExtensionKeys();
    assert.match(keys.prod.id, /^[a-p]{32}$/);
    assert.match(keys.dev.id, /^[a-p]{32}$/);
    assert.notEqual(keys.prod.id, keys.dev.id);
    assert.equal(keys.prod.id, lib.extensionIdOfKey(readFileSync(keys.prod.file, "utf8")));
    assert.equal(keys.dev.id, lib.extensionIdOfKey(readFileSync(keys.dev.file, "utf8")));
  });

  it("PVAULT_EXTENSION_KEYS names the directory; the default is extension/keys", () => {
    const inTree = fileURLToPath(new URL("extension/keys", repo));
    // Whatever the profile file says, an environment variable wins.
    assert.equal(withKeysDir("extension/keys", () => lib.extensionKeysDir()), inTree);
    const dir = mkdtempSync(join(tmpdir(), "pvault-extkeys-"));
    try {
      assert.equal(withKeysDir(dir, () => lib.extensionKeysDir()), dir);
      assert.throws(() => withKeysDir(dir, () => lib.loadExtensionKeys()), /can't read/);
      writeFileSync(join(dir, lib.KEY_FILES.prod), VECTOR_KEY);
      writeFileSync(join(dir, lib.KEY_FILES.dev), VECTOR_KEY);
      // review P4B-8: a dev build must never have the prod ID.
      assert.throws(() => withKeysDir(dir, () => lib.loadExtensionKeys()), /the same key/);
      writeFileSync(join(dir, lib.KEY_FILES.dev), readFileSync(join(inTree, lib.KEY_FILES.dev), "utf8"));
      const keys = withKeysDir(dir, () => lib.loadExtensionKeys());
      assert.equal(keys.dir, dir);
      assert.equal(keys.prod.id, VECTOR_ID);
      assert.equal(keys.dev.id, lib.extensionIdOfKey(readFileSync(join(inTree, lib.KEY_FILES.dev), "utf8")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("no file in the tree names an ID of the configured or the in-tree keys", () => {
    const ids = new Set<string>();
    for (const dir of [undefined, "extension/keys"]) {
      const keys = withKeysDir(dir, () => lib.loadExtensionKeys());
      ids.add(keys.prod.id).add(keys.dev.id);
    }
    // Build output, and the gitignored machine-local files (never read by a test).
    const SKIP = new Set([".git", "node_modules", "target", "dist", "build", ".gradle", "DerivedData", "profile.env", "host.env", "local.env", "CLAUDE.local.md"]);
    const root = fileURLToPath(repo);
    const hits: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (SKIP.has(entry.name)) continue;
        const path = join(dir, entry.name);
        if (entry.isDirectory()) walk(path);
        else if (entry.isFile() && statSync(path).size < 4_000_000) {
          const text = readFileSync(path, "latin1");
          for (const id of ids) if (text.includes(id)) hits.push(`${path.slice(root.length)}: ${id}`);
        }
      }
    };
    walk(root);
    assert.deepEqual(hits, [], "derive the ID from the key file (scripts/lib/extension-keys.mjs) instead of writing it down");
  });
});
