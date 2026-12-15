// Machine-local settings for the dev and build scripts (the Node side of scripts/lib/local-env.sh):
// `localSetting(key)` returns the value from the environment, else from the file named by
// PVAULT_LOCAL_ENV, else from the gitignored local.env at the repo root (see local.env.example),
// else "". The file is parsed, never executed.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..", "..");

export function localSetting(key) {
  const fromEnv = process.env[key];
  if (fromEnv) return fromEnv;
  let text;
  try {
    text = readFileSync(process.env.PVAULT_LOCAL_ENV || join(root, "local.env"), "utf8");
  } catch {
    return "";
  }
  let value = "";
  for (const line of text.split("\n")) {
    const m = line.match(/^\s*([A-Z0-9_]+)=(.*?)\s*$/);
    if (m && m[1] === key) value = m[2];
  }
  return value;
}
