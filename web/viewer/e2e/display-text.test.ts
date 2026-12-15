// D95: the banners' server text is cleaned by the core (`pvault_core::text::clean_display_text`,
// review L6) through the real WASM module the page bundles (build-wasm.sh output: PVAULT_WASM_DIR, or
// ./wasm as e2e/run.mjs uses), not by a list of the viewer's own. No browser needed: Node loads the
// module. Synthetic data only.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseActions, parseNotices } from "../src/keyless.js";

const WASM_DIR = process.env["PVAULT_WASM_DIR"] ?? fileURLToPath(new URL("../../../wasm/", import.meta.url));

interface Glue {
  initSync(input: { module: BufferSource }): unknown;
  cleanDisplayText(text: string): string;
}

async function loadWasm(): Promise<Glue> {
  const glue = (await import(pathToFileURL(join(WASM_DIR, "pvault_wasm.js")).href)) as Glue;
  glue.initSync({ module: readFileSync(join(WASM_DIR, "pvault_wasm_bg.wasm")) });
  return glue;
}

const action = (name: string, deviceName: string): Record<string, unknown> => ({
  action_id: "YWN0aW9u",
  kind: "revoke",
  state: "pending",
  not_before: 86_401_000,
  claim_until: null,
  started_by: { device_id: "ZGV2MQ", name, platform: "linux" },
  summary: { device_name: deviceName },
});

test("D95: the banners' text is the core's cleaning (WASM cleanDisplayText)", async () => {
  const wasm = await loadWasm();
  const cases: Array<[string, string]> = [
    ["Alice's phone", "Alice's phone"],
    ["pay‮fdp.exe", "payfdp.exe"],
    ["a⁦b⁩c", "abc"],
    ["a​b‌c‍d⁠e﻿f", "abcdef"],
    ["l‎r‏a؜", "lra"],
    ["c1\u0080\u009F\u007F", "c1"],
    // A tab or line break is a space now (the old TS list removed it).
    ["two\nlines\r\tand\u0085nel", "two lines  and nel"],
    ["Zażółć gęślą 日本 👍", "Zażółć gęślą 日本 👍"],
  ];
  for (const [input, want] of cases) {
    assert.equal(wasm.cleanDisplayText(input), want, JSON.stringify(input));
    const [v] = parseActions(JSON.stringify([action(input, input)]), wasm.cleanDisplayText)!;
    assert.equal(v!.startedByName, want);
    assert.equal(v!.summary["device_name"], want);
    const [n] = parseNotices(JSON.stringify([{ ...action("x", input), state: "cancelled", end_reason: "key_added" }]), wasm.cleanDisplayText)!;
    assert.equal(n!.summary["device_name"], want);
  }
});
