// The browser extension's public keys and the extension ids they give: the one source for every
// build step, script and test that needs a key or an id (extension/build.mjs, the e2e runner).
// deploy/setup.sh derives the prod id the same way in shell.
//
// The keys are two files, `extension-pub.b64` (prod) and `extension-dev-pub.b64` (dev), each the
// public key as base64 DER (the manifest's `key`). They are read from the directory named by the
// deployment profile's PVAULT_EXTENSION_KEYS (environment, else the profile file; a relative path is
// taken from the repository root), default the in-tree `extension/keys/`. See docs/SELF-HOSTING.md §3.
//
// An extension id is the first 32 hex digits of SHA-256 of the DER key, written with a-p for 0-f.
//
//   node scripts/lib/extension-keys.mjs [prod|dev]    prints the id (both, with their key files, without an argument)
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { profileValue } from "./profile.mjs";

const root = resolve(import.meta.dirname, "..", "..");
export const KEYS_KEY = "PVAULT_EXTENSION_KEYS";
export const KEY_FILES = { prod: "extension-pub.b64", dev: "extension-dev-pub.b64" };

/** The extension id of a public key (base64 DER, as in the manifest's `key`). */
export function extensionIdOfKey(keyB64) {
  const text = keyB64.trim();
  const der = Buffer.from(text, "base64");
  // A DER SubjectPublicKeyInfo is a SEQUENCE; `Buffer.from` skips what isn't base64, so compare back.
  if (der.length < 32 || der[0] !== 0x30 || der.toString("base64") !== text) throw new Error("not a base64 DER public key");
  const hex = createHash("sha256").update(der).digest("hex").slice(0, 32);
  return [...hex].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
}

/** The directory the key files are read from (absolute). */
export function extensionKeysDir() {
  const dir = profileValue(KEYS_KEY);
  if (dir === null) return join(root, "extension", "keys");
  return isAbsolute(dir) ? dir : resolve(root, dir);
}

/** `{ dir, prod: { file, key, id }, dev: { file, key, id } }`; throws when a file is missing or isn't
 *  a key, or when both builds would get the same id (review P4B-8: a dev build must never have the
 *  prod id). */
export function loadExtensionKeys() {
  const dir = extensionKeysDir();
  const one = (name) => {
    const file = join(dir, KEY_FILES[name]);
    let key;
    try {
      key = readFileSync(file, "utf8").trim();
    } catch (e) {
      throw new Error(`extension ${name} public key: can't read ${file} (${KEYS_KEY} or extension/keys/, docs/SELF-HOSTING.md): ${e.message}`);
    }
    try {
      return { file, key, id: extensionIdOfKey(key) };
    } catch (e) {
      throw new Error(`extension ${name} public key ${file}: ${e.message}`);
    }
  };
  const keys = { dir, prod: one("prod"), dev: one("dev") };
  if (keys.prod.id === keys.dev.id) throw new Error(`extension keys in ${dir}: the prod and the dev key are the same key`);
  return keys;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const which = process.argv[2];
  if (process.argv.length > 3 || (which !== undefined && which !== "prod" && which !== "dev")) {
    console.error("usage: node scripts/lib/extension-keys.mjs [prod|dev]");
    process.exit(2);
  }
  try {
    const keys = loadExtensionKeys();
    if (which) console.log(keys[which].id);
    else for (const name of ["prod", "dev"]) console.log(`${name} ${keys[name].id} ${keys[name].file}`);
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}
