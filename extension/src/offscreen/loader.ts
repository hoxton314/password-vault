// Loads the generated WASM module (wasm-bindgen --target web), packaged at wasm/pvault_wasm.js next to
// offscreen.js. The import is by URL at run time, so esbuild leaves it alone; the extension CSP allows
// 'wasm-unsafe-eval' for the instantiation and nothing else.

import { PATHS } from "../shared/constants.js";
import type { WasmApi, WasmModule } from "./wasm-api.js";

export async function loadWasm(): Promise<WasmApi> {
  const url = new URL(PATHS.wasmModule, import.meta.url).href;
  const mod = (await import(url)) as WasmModule;
  await mod.default();
  return mod;
}
