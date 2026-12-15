// Runs the same benchmark as the page, in Node, against web/bench/dist (run build.sh first):
//
//   node web/bench/node-bench.mjs [default-runs] [ceiling-runs]
//
// Node 20+ (global crypto, performance, TextEncoder).
import { readFile } from "node:fs/promises";
import init, * as pvault from "./dist/pkg/pvault_wasm.js";
import { CONFIGS, runConfig } from "./dist/bench-core.js";

const bytes = await readFile(new URL("./dist/pkg/pvault_wasm_bg.wasm", import.meta.url));
const { memory } = await init({ module_or_path: bytes });
const build = JSON.parse(await readFile(new URL("./dist/build.json", import.meta.url), "utf8"));

const runs = { default: Number(process.argv[2]) || 5, ceiling: Number(process.argv[3]) || 3 };
const results = {};
for (const cfg of CONFIGS) {
  results[cfg.name] = await runConfig(pvault, memory, cfg, runs[cfg.name]);
  console.error(JSON.stringify(results[cfg.name]));
}
console.log(
  JSON.stringify(
    { bench: "pvault argon2id", runtime: `node ${process.version}`, arch: process.arch, build, results },
    null,
    2,
  ),
);
