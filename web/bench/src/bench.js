// The /bench page (crypto.md §14 OPEN-1). Plain JS, no framework, nothing loaded from elsewhere.
import init, * as pvault from "./pkg/pvault_wasm.js";
import { CONFIGS, runConfig } from "./bench-core.js";

const $ = (id) => document.getElementById(id);
const state = { env: {}, results: {}, probe: null, build: null };
let wasmMemory = null;
let busy = false;

function setStatus(text, bad) {
  $("status").textContent = text;
  $("status").className = bad ? "bad" : "";
}

function nextFrame() {
  return new Promise((r) => setTimeout(r, 30));
}

function environment() {
  const n = navigator;
  return {
    user_agent: n.userAgent,
    platform: n.userAgentData ? n.userAgentData.platform : n.platform,
    hardware_concurrency: n.hardwareConcurrency ?? null,
    device_memory_gib: n.deviceMemory ?? null, // Chromium only
    js_heap_limit_mib: performance.memory // Chromium only
      ? Math.round(performance.memory.jsHeapSizeLimit / 1048576)
      : null,
    secure_context: window.isSecureContext,
    pvault_wasm_version: pvault.version(),
  };
}

function render() {
  const env = $("env");
  env.replaceChildren();
  const rows = { ...state.env, build: state.build ? `${state.build.commit} (${state.build.built})` : "?" };
  if (state.probe) rows.max_wasm_memory = state.probe;
  for (const [k, v] of Object.entries(rows)) {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v === null ? "n/a" : String(v);
    env.append(dt, dd);
  }

  const body = $("results");
  body.replaceChildren();
  for (const cfg of CONFIGS) {
    const r = state.results[cfg.name];
    const tr = document.createElement("tr");
    const cells = [
      `${cfg.name} (${cfg.mKib / 1024} MiB, t=${cfg.t})`,
      r && r.median_ms !== null ? `${r.median_ms} ms` : "–",
      r && r.min_ms !== null ? `${r.min_ms}–${r.max_ms}` : "–",
      r ? r.runs_ms.join(", ") + (r.error ? ` ✗ ${r.error}` : "") : "–",
      r ? `${r.wasm_memory_before_mib} → ${r.wasm_memory_after_mib} MiB` : "–",
    ];
    for (const c of cells) {
      const td = document.createElement("td");
      td.textContent = c;
      if (r && r.error && c.includes("✗")) td.className = "bad";
      tr.append(td);
    }
    body.append(tr);
  }

  $("report").value = JSON.stringify(
    { bench: "pvault argon2id", date: new Date().toISOString(), ...state },
    null,
    2,
  );
}

function setButtons(enabled) {
  for (const id of ["run-all", "run-default", "run-ceiling", "probe", "copy"]) {
    $(id).disabled = !enabled;
  }
}

async function run(names) {
  if (busy) return;
  busy = true;
  setButtons(false);
  for (const cfg of CONFIGS.filter((c) => names.includes(c.name))) {
    const runs = Math.max(1, Math.min(20, Number($(`runs-${cfg.name}`).value) || cfg.runs));
    setStatus(`Running ${cfg.name}: run 1 of ${runs}…`);
    await nextFrame();
    const r = await runConfig(pvault, wasmMemory, cfg, runs, async (i, ms) => {
      setStatus(`Running ${cfg.name}: run ${i + 1} took ${Math.round(ms)} ms…`);
      await nextFrame();
    });
    state.results[cfg.name] = r;
    render();
    if (r.error) {
      setStatus(`${cfg.name} failed: ${r.error}. Copy the results; reload before running again.`, true);
      break;
    }
  }
  if (!Object.values(state.results).some((r) => r.error)) setStatus("Done. Copy the results.");
  busy = false;
  setButtons(true);
}

// Grows a separate memory (not the core's) in 64 MiB steps until the browser refuses, then drops it.
async function probe() {
  if (busy) return;
  busy = true;
  setButtons(false);
  const step = 1024; // pages of 64 KiB = 64 MiB
  let mem = null;
  let pages = 0;
  let stop = "reached 4 GiB (the wasm32 limit)";
  try {
    // No `maximum`: some engines reserve address space for it up front.
    mem = new WebAssembly.Memory({ initial: 0 });
    while (pages + step <= 65536) {
      setStatus(`Probing: ${(pages * 64) / 1024} MiB…`);
      await nextFrame();
      mem.grow(step);
      pages += step;
    }
  } catch (e) {
    stop = `${e.name}: ${e.message}`;
  }
  mem = null;
  state.probe = `${(pages * 64) / 1024} MiB, then ${stop}`;
  setStatus("Probe done.");
  render();
  busy = false;
  setButtons(true);
}

async function copy() {
  const text = $("report").value;
  let ok = false;
  try {
    // Not available over plain http (not a secure context); the fallback below works there.
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    const ta = $("report");
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, text.length);
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
  }
  $("copied").textContent = ok ? "Copied." : "Select the text below and copy it by hand.";
}

async function main() {
  try {
    const exports = await init({ module_or_path: new URL("./pkg/pvault_wasm_bg.wasm", import.meta.url) });
    wasmMemory = exports.memory;
  } catch (e) {
    setStatus(`WASM failed to load: ${e}`, true);
    return;
  }
  try {
    state.build = await (await fetch("./build.json", { cache: "no-store" })).json();
  } catch {
    state.build = null;
  }
  state.env = environment();
  render();
  $("run-all").onclick = () => run(["default", "ceiling"]);
  $("run-default").onclick = () => run(["default"]);
  $("run-ceiling").onclick = () => run(["ceiling"]);
  $("probe").onclick = probe;
  $("copy").onclick = copy;
  setButtons(true);
  setStatus("Ready.");
}

main();
