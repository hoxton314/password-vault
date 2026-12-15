// D95: the banners' server text is cleaned by the core (`pvault_core::text::clean_display_text`,
// review L6) through the real WASM module of this build (dist/dev/wasm, the one the offscreen document
// loads), not by a list of the extension's own. No browser needed: Node loads the module.
// Synthetic data only.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseActions, parseNotices } from "../src/shared/actions.js";

const WASM_DIR = fileURLToPath(new URL("../../../dist/dev/wasm/", import.meta.url));

interface Glue {
  initSync(input: { module: BufferSource }): unknown;
  cleanDisplayText(text: string): string;
}

async function loadWasm(): Promise<Glue> {
  const glue = (await import(pathToFileURL(`${WASM_DIR}pvault_wasm.js`).href)) as Glue;
  glue.initSync({ module: readFileSync(`${WASM_DIR}pvault_wasm_bg.wasm`) });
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

describe("display text through the core (WASM cleanDisplayText, D95)", () => {
  it("the banners' text is the core's cleaning", async () => {
    const wasm = await loadWasm();
    const clean = (t: string): string => wasm.cleanDisplayText(t);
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
      const [v] = parseActions([action(input, input)], clean)!;
      assert.equal(v!.startedByName, want);
      assert.equal(v!.summary["device_name"], want);
      const [n] = parseNotices([{ ...action("x", input), state: "cancelled", end_reason: "key_added" }], clean)!;
      assert.equal(n!.summary["device_name"], want);
    }
  });
});
