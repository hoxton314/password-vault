// Item icons (data-model §17, ICONS brief): the capture decision (top frame, https, the core's
// iconWanted, `_favicon` at 64 px with the 32 px fallback, the default-icon skip at the same size, the
// 32 KiB cap, standalone vs paired routing, failures swallowed), the offscreen and paired RPCs (64×64
// or legacy 32×32 RGBA, ≤ 40 per request), the save hook, the display fallback (letter tile unless the
// core gave pixels), the drawing (backing store at CSS size × devicePixelRatio, smooth scaling, never
// nearest neighbour), and that the security surfaces never render an icon.

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, it } from "node:test";
import { IconCapture, readFavicon } from "../../src/background/icon-capture.js";
import { pairedVault } from "../../src/background/paired-vault.js";
import { PAGE_ALLOWED } from "../../src/background/senders.js";
import { SaveStash } from "../../src/offscreen/save-stash.js";
import { VaultHost } from "../../src/offscreen/vault-host.js";
import { matchRowIconKey, parseFrames, searchRowIconKey } from "../../src/popup/matches.js";
import { headerShowsIcon } from "../../src/popup/item.js";
import { b64ToBytes, bytesToB64, bytesToB64Url } from "../../src/shared/b64.js";
import {
  DEFAULT_ICON_PAGE,
  ICON_RGBA_LEN,
  IconCache,
  IconLoader,
  LEGACY_ICON_RGBA_LEN,
  MAX_BACKING_PX,
  MAX_FAVICON_BYTES,
  MAX_ICON_BATCH,
  backingPx,
  captureEligible,
  iconKeyOf,
  iconSide,
  onDprChange,
  paintIcon,
  parseItemIcons,
  readCapped,
} from "../../src/shared/item-icon.js";
import { parsePageRequest } from "../../src/shared/messages.js";
import { parseSearchResult } from "../../src/shared/vault-types.js";
import { IID, VID, fakeWasm } from "./fake-wasm.js";

const PAGE = "https://login.example/signin";
const KEY = "ab".repeat(32);
const RGBA = new Uint8Array(ICON_RGBA_LEN).fill(5);
const LEGACY_RGBA = new Uint8Array(LEGACY_ICON_RGBA_LEN).fill(6);
const SITE_PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]);
const SITE_PNG32 = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 3, 2, 1]);
const DEFAULT_PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 9, 9, 9]);
const DEFAULT_PNG32 = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 8, 8, 8]);

type Answer = Uint8Array | null | "throw";

/** `site` / `def` = the 64 px answers, `site32` / `def32` the 32 px ones; reads are logged `size:url`. */
function capture(
  o: { paired?: boolean; wanted?: unknown; site?: Answer; site32?: Answer; def?: Uint8Array | null; def32?: Uint8Array | null; setReply?: unknown; vaultThrows?: string[] } = {},
) {
  const calls: Array<[string, unknown]> = [];
  const reads: string[] = [];
  const persisted: unknown[] = [];
  const logs: string[] = [];
  const cap = new IconCapture({
    log: (l) => void logs.push(l),
    vault: async (method, params) => {
      calls.push([method, params]);
      if (o.vaultThrows?.includes(method)) throw new Error("icon_rate_limited");
      if (method === "iconWanted") return o.wanted ?? true;
      if (method === "setItemIcon") return o.setReply ?? (o.paired ? { written: true } : { written: true, deviceState: "AQID" });
      throw new Error("unexpected");
    },
    paired: () => o.paired ?? false,
    favicon: async (u, size, note) => {
      reads.push(`${size}:${u}`);
      if (u === DEFAULT_ICON_PAGE) {
        const d = size === 64 ? o.def : o.def32;
        if (d === null) note?.("http404");
        return d === undefined ? (size === 64 ? DEFAULT_PNG : DEFAULT_PNG32) : d;
      }
      const s = size === 64 ? o.site : o.site32;
      if (s === "throw") throw new Error("boom");
      if (s === null) note?.("empty");
      return s === undefined ? (size === 64 ? SITE_PNG : SITE_PNG32) : s;
    },
    persistDeviceState: async (d) => void persisted.push(d),
  });
  return { cap, calls, reads, persisted, logs };
}

describe("item icons: capture decision", () => {
  it("only the top frame of an https page", () => {
    assert.ok(captureEligible("https://login.example/x", true));
    assert.equal(captureEligible("https://login.example/x", false), false, "subframe");
    assert.equal(captureEligible("http://login.example/x", true), false, "plain http");
    assert.equal(captureEligible("chrome-extension://abc/popup.html", true), false);
    assert.equal(captureEligible("file:///etc/passwd", true), false);
    assert.equal(captureEligible("not a url", true), false);
  });

  it("standalone: asks iconWanted first, reads _favicon, skips nothing else, stores and persists", async () => {
    const t = capture();
    assert.equal(await t.cap.capture(VID, IID, PAGE, true), "written");
    assert.deepEqual(t.calls[0], ["iconWanted", { vaultId: VID, itemId: IID, pageUrl: PAGE }]);
    assert.deepEqual(t.reads, [`64:${PAGE}`, `64:${DEFAULT_ICON_PAGE}`], "64 px served: 32 px never asked");
    const [m, p] = t.calls[1]!;
    assert.equal(m, "setItemIcon");
    assert.deepEqual(Object.keys(p as object).sort(), ["itemId", "pageUrl", "png", "vaultId"]);
    assert.deepEqual(b64ToBytes((p as { png: string }).png), SITE_PNG);
    assert.deepEqual(t.persisted, ["AQID"]);
  });

  it("standalone: not wanted (host rule, fresh icon, read-only…) = no _favicon read at all", async () => {
    for (const wanted of [false, undefined, "yes", null]) {
      const t = capture({ wanted: wanted ?? false });
      assert.equal(await t.cap.capture(VID, IID, PAGE, true), "not_wanted");
      assert.deepEqual(t.reads, []);
      assert.ok(!t.calls.some(([m]) => m === "setItemIcon"));
    }
  });

  it("frames and http pages never read _favicon nor ask the core", async () => {
    const t = capture();
    assert.equal(await t.cap.capture(VID, IID, PAGE, false), "not_eligible");
    assert.equal(await t.cap.capture(VID, IID, "http://login.example/", true), "not_eligible");
    assert.deepEqual(t.reads, []);
    assert.deepEqual(t.calls, []);
  });

  it("the browser's default icon is never stored, and its lookup is cached per worker", async () => {
    const t = capture({ site: DEFAULT_PNG.slice() });
    assert.equal(await t.cap.capture(VID, IID, PAGE, true), "default_icon");
    assert.equal(await t.cap.capture(VID, IID, PAGE, true), "default_icon");
    assert.equal(t.reads.filter((u) => u === `64:${DEFAULT_ICON_PAGE}`).length, 1);
    assert.ok(!t.reads.some((u) => u.startsWith("32:")), "the default at 64 is an answer: no 32 px fallback");
    assert.ok(!t.calls.some(([m]) => m === "setItemIcon"));
  });

  it("no default to compare with = nothing stored (it could be the globe); retried next time", async () => {
    const t = capture({ def: null });
    assert.equal(await t.cap.capture(VID, IID, PAGE, true), "no_default");
    assert.equal(await t.cap.capture(VID, IID, PAGE, true), "no_default");
    assert.equal(t.reads.filter((u) => u === `64:${DEFAULT_ICON_PAGE}`).length, 2);
    assert.ok(!t.calls.some(([m]) => m === "setItemIcon"));
  });

  it("paired: no iconWanted, the daemon decides; no device state", async () => {
    const t = capture({ paired: true });
    assert.equal(await t.cap.capture(VID, IID, PAGE, true), "written");
    assert.deepEqual(t.calls.map(([m]) => m), ["setItemIcon"]);
    assert.deepEqual(t.persisted, []);
    const u = capture({ paired: true, setReply: { written: false } });
    assert.equal(await u.cap.capture(VID, IID, PAGE, true), "unchanged");
  });

  it("failures are swallowed: no favicon, a throwing read, a refused write, a bad answer", async () => {
    assert.equal(await capture({ site: null, site32: null }).cap.capture(VID, IID, PAGE, true), "no_icon");
    assert.equal(await capture({ site: "throw", site32: "throw" }).cap.capture(VID, IID, PAGE, true), "no_icon");
    // A repeat within 60 s: the core / daemon throws `icon_rate_limited` (icons-desktop 2cd5764), swallowed.
    assert.equal(await capture({ vaultThrows: ["setItemIcon"] }).cap.capture(VID, IID, PAGE, true), "failed");
    assert.equal(await capture({ paired: true, vaultThrows: ["setItemIcon"] }).cap.capture(VID, IID, PAGE, true), "failed");
    assert.equal(await capture({ vaultThrows: ["iconWanted"] }).cap.capture(VID, IID, PAGE, true), "not_wanted");
    assert.equal(await capture({ setReply: { written: "yes" } }).cap.capture(VID, IID, PAGE, true), "failed");
    // afterUse returns at once and never throws, whatever happens behind it.
    const t = capture({ vaultThrows: ["iconWanted", "setItemIcon"], site: "throw", site32: "throw" });
    assert.equal(t.cap.afterUse(VID, IID, PAGE, true), undefined);
  });

  it("one capture per item at a time", async () => {
    const t = capture();
    const [a, b] = await Promise.all([t.cap.capture(VID, IID, PAGE, true), t.cap.capture(VID, IID, PAGE, true)]);
    assert.deepEqual([a, b].sort(), ["busy", "written"]);
  });

  it("size=64 first; size=32 only when 64 fails or gives nothing, compared with the default at 32", async () => {
    for (const site of [null, "throw"] as const) {
      const t = capture({ site });
      assert.equal(await t.cap.capture(VID, IID, PAGE, true), "written");
      assert.deepEqual(t.reads, [`64:${PAGE}`, `32:${PAGE}`, `32:${DEFAULT_ICON_PAGE}`], String(site));
      assert.deepEqual(b64ToBytes((t.calls[1]![1] as { png: string }).png), SITE_PNG32);
    }
    // The 32 px answer is the browser's default at 32 (not at 64): nothing stored.
    const d32 = capture({ site: null, site32: DEFAULT_PNG32.slice() });
    assert.equal(await d32.cap.capture(VID, IID, PAGE, true), "default_icon");
    assert.ok(!d32.reads.includes(`64:${DEFAULT_ICON_PAGE}`), "never compared across sizes");
    // A 32 px answer equal to the 64 px default isn't the 32 px default: stored.
    const x32 = capture({ site: null, site32: DEFAULT_PNG.slice() });
    assert.equal(await x32.cap.capture(VID, IID, PAGE, true), "written");
    // A 64 px answer equal to the 32 px default isn't the 64 px default: stored.
    const x64 = capture({ site: DEFAULT_PNG32.slice() });
    assert.equal(await x64.cap.capture(VID, IID, PAGE, true), "written");
    assert.deepEqual(x64.reads, [`64:${PAGE}`, `64:${DEFAULT_ICON_PAGE}`]);
    // No 32 px default to compare with: nothing stored.
    assert.equal(await capture({ site: null, def32: null }).cap.capture(VID, IID, PAGE, true), "no_default");
    // Paired takes the same path.
    const pd = capture({ paired: true, site: null });
    assert.equal(await pd.cap.capture(VID, IID, PAGE, true), "written");
    assert.deepEqual(pd.reads, [`64:${PAGE}`, `32:${PAGE}`, `32:${DEFAULT_ICON_PAGE}`]);
  });

  it("_favicon answers are capped at 32 KiB, by header and while streaming", async () => {
    assert.equal(MAX_FAVICON_BYTES, 32 * 1024);
    const ok = new Uint8Array(MAX_FAVICON_BYTES).fill(1);
    assert.equal((await readCapped(new Response(ok)))?.length, MAX_FAVICON_BYTES);
    assert.equal(await readCapped(new Response(new Uint8Array(MAX_FAVICON_BYTES + 1))), null);
    const lying = new Response(new Uint8Array(MAX_FAVICON_BYTES + 10), { headers: { "content-length": "10" } });
    assert.equal(await readCapped(lying), null, "a wrong length header doesn't get past the cap");
    assert.equal(await readCapped(new Response(new Uint8Array(4), { headers: { "content-length": String(MAX_FAVICON_BYTES + 1) } })), null);
    assert.equal(await readCapped(new Response(new Uint8Array(0))), null);
    assert.equal(await readCapped(new Response(SITE_PNG, { status: 404 })), null);
    assert.deepEqual(await readFavicon(async () => new Response(SITE_PNG)), SITE_PNG);
    assert.equal(await readFavicon(async () => Promise.reject(new Error("net"))), null);
  });

  it("an empty _favicon answer says why (the capture log), never a URL", async () => {
    const why = async (r: Response | "reject"): Promise<string[]> => {
      const got: string[] = [];
      const b = await readFavicon(async () => (r === "reject" ? Promise.reject(new Error("https://secret.example/x")) : r), (m) => void got.push(m));
      assert.equal(b, null);
      return got;
    };
    assert.deepEqual(await why(new Response(SITE_PNG, { status: 404 })), ["http404"]);
    assert.deepEqual(await why(new Response(new Uint8Array(0))), ["empty"]);
    assert.deepEqual(await why(new Response(new Uint8Array(MAX_FAVICON_BYTES + 1))), ["too_large"]);
    assert.deepEqual(await why("reject"), ["fetch_error"]);
    // A good answer says nothing.
    const quiet: string[] = [];
    assert.deepEqual(await readFavicon(async () => new Response(SITE_PNG), (m) => void quiet.push(m)), SITE_PNG);
    assert.deepEqual(quiet, []);
  });
});

describe("item icons: capture log (owner diagnosis, icons-capture-fix)", () => {
  const SECRET_PAGE = "https://login.example/signin?next=/inbox&token=s3cr3t#frag";

  it("one line per capture: source, outcome, host, mode; never the path, query, ids or bytes", async () => {
    const t = capture({ paired: true });
    assert.equal(await t.cap.capture(VID, IID, SECRET_PAGE, true, "save"), "written");
    assert.deepEqual(t.logs, ["pvault icon save: written host=login.example mode=paired size=64 bytes=7"]);
    const line = t.logs.join("\n");
    for (const bad of ["signin", "token", "s3cr3t", "inbox", "frag", VID, IID]) assert.ok(!line.includes(bad), bad);
  });

  it("every silent outcome now says why", async () => {
    const line = async (o: Parameters<typeof capture>[0], url = PAGE, top = true): Promise<string> => {
      const t = capture(o);
      await t.cap.capture(VID, IID, url, top, "fill");
      assert.equal(t.logs.length, 1);
      return t.logs[0]!;
    };
    assert.equal(await line({}, "http://login.example/"), "pvault icon fill: not_eligible host=login.example");
    assert.equal(await line({}, PAGE, false), "pvault icon fill: not_eligible host=login.example frame=sub");
    assert.equal(await line({ paired: true, site: null, site32: null }), "pvault icon fill: no_icon host=login.example mode=paired 64=empty 32=empty");
    assert.equal(await line({ paired: true, site: "throw", site32: "throw" }), "pvault icon fill: no_icon host=login.example mode=paired 64=error 32=error");
    assert.equal(await line({ paired: true, def: null }), "pvault icon fill: no_default host=login.example mode=paired size=64 bytes=7 default=http404");
    assert.equal(await line({ paired: true, site: DEFAULT_PNG.slice() }), "pvault icon fill: default_icon host=login.example mode=paired size=64 bytes=7");
    assert.equal(await line({ paired: true, vaultThrows: ["setItemIcon"] }), "pvault icon fill: failed host=login.example mode=paired size=64 bytes=7 code=icon_rate_limited");
    assert.equal(await line({ paired: true, setReply: { written: false } }), "pvault icon fill: unchanged host=login.example mode=paired size=64 bytes=7");
    assert.equal(await line({ paired: true, setReply: "nope" }), "pvault icon fill: failed host=login.example mode=paired size=64 bytes=7 code=bad_answer");
    assert.equal(await line({ wanted: false }), "pvault icon fill: not_wanted host=login.example mode=standalone");
  });

  it("concurrent captures waiting on one failed default read all log its real reason", async () => {
    const t = capture({ paired: true, def: null });
    const IID2 = IID.slice(0, -1) + (IID.endsWith("A") ? "B" : "A");
    await Promise.all([t.cap.capture(VID, IID, PAGE, true, "fill"), t.cap.capture(VID, IID2, PAGE, true, "fill")]);
    assert.equal(t.logs.length, 2);
    for (const l of t.logs) assert.ok(l.endsWith("default=http404"), l);
  });

  it("a throwing logger never changes the outcome", async () => {
    const cap = new IconCapture({
      vault: async () => ({ written: true }),
      paired: () => true,
      favicon: async (u) => (u === DEFAULT_ICON_PAGE ? DEFAULT_PNG : SITE_PNG),
      persistDeviceState: async () => undefined,
      log: () => {
        throw new Error("console gone");
      },
    });
    assert.equal(await cap.capture(VID, IID, PAGE, true, "save"), "written");
  });
});

describe("item icons: save hook", () => {
  function stash(): SaveStash {
    return new SaveStash({
      vault: {
        unlocked: () => true,
        findForSave: async () => ({ action: "new" }),
        match: async () => ({ matches: [], siblings: [], context_warning: null }),
        saveLogin: async () => ({ item: { vault_id: VID, item_id: IID }, deviceState: "AQID" }),
        updatePassword: async () => ({ deviceState: "AQID" }),
        setNeverSave: async () => null,
        reauthenticate: async () => null,
      },
      now: () => 0,
      setTimer: () => 1,
      clearTimer: () => undefined,
    });
  }

  it("a save captured in the top frame names the saved item and its page; other frames don't", async () => {
    const s = stash();
    await s.capture(1, PAGE, "alice", "pw", false, true);
    assert.deepEqual(await s.commit(1, "new"), { done: "saved", deviceState: "AQID", icon: { vaultId: VID, itemId: IID, pageUrl: PAGE }, host: "login.example" });
    await s.capture(2, PAGE, "alice", "pw", false, false);
    assert.deepEqual(await s.commit(2, "new"), { done: "saved", deviceState: "AQID", icon: null, host: "login.example" });
    await s.handlers["save.capture"]!({ tabId: 3, url: PAGE, username: "a", password: "p", generated: false, top: true });
    assert.deepEqual(((await s.commit(3, "new")) as { icon: unknown }).icon, { vaultId: VID, itemId: IID, pageUrl: PAGE });
    await assert.rejects(s.handlers["save.capture"]!({ tabId: 3, url: PAGE, username: "a", password: "p", generated: false, top: "yes" }), { message: "bad_request" });
  });

  it("paired (D65): the worker's saveLogin answer {item: NM save_login result, deviceState: null} names the item too", async () => {
    // The daemon's `save_login` result is `{vault_id, item_id}` (base64url ids, 22 chars).
    const nmVault = "q8b9ZbmGQpWqW5V3hUuS4g";
    const nmItem = "Xw2v3cJ0RbGQ6f1i0j9K_A";
    const s = new SaveStash({
      vault: {
        unlocked: () => true,
        findForSave: async () => ({ action: "new" }),
        match: async () => ({ matches: [], siblings: [], context_warning: null }),
        saveLogin: async () => ({ item: { vault_id: nmVault, item_id: nmItem }, deviceState: null }),
        updatePassword: async () => ({ deviceState: null }),
        setNeverSave: async () => null,
        reauthenticate: async () => null,
      },
      now: () => 0,
      setTimer: () => 1,
      clearTimer: () => undefined,
    });
    await s.handlers["save.capture"]!({ tabId: 1, url: PAGE, username: "a", password: "p", generated: false, top: true });
    assert.deepEqual(await s.commit(1, "new"), { done: "saved", deviceState: null, icon: { vaultId: nmVault, itemId: nmItem, pageUrl: PAGE }, host: "login.example" });
  });
});

describe("item icons: offscreen RPCs (standalone)", () => {
  async function unlocked(icon = false, iconGate?: Promise<void>) {
    const { api, log } = fakeWasm({ icon, ...(iconGate ? { iconGate } : {}) });
    const h = new VaultHost({
      wasm: async () => api,
      send: async () => {
        throw new Error("transport");
      },
      clientHeader: "extension/0.0.0",
      deviceKeys: { fresh: async () => key, commit: async () => undefined, discard: async () => undefined, active: async () => key },
      writeClipboard: () => true,
      setTimer: () => 1,
      clearTimer: () => undefined,
      clipboardClearMs: 30_000,
    });
    const key = { alg: 1 as const, publicKey: new Uint8Array(32), sign: async () => new Uint8Array(64) };
    await h.handlers["unlock"]!({ mp: [1, 2, 3], deviceState: "AQID" });
    return { h, log };
  }

  it("iconWanted, setItemIcon (cap before decoding), itemIcons (RGBA only for items that have one)", async () => {
    const { h, log } = await unlocked();
    assert.equal(await h.handlers["iconWanted"]!({ vaultId: VID, itemId: IID, pageUrl: "https://login.example/a" }), true);
    assert.deepEqual(await h.handlers["itemIcons"]!({ items: [{ vaultId: VID, itemId: IID }] }), { icons: [] });
    const big = bytesToB64(new Uint8Array(MAX_FAVICON_BYTES + 1));
    await assert.rejects(h.handlers["setItemIcon"]!({ vaultId: VID, itemId: IID, pageUrl: PAGE, png: big }), /bad_request|icon_too_large/);
    assert.ok(!log.calls.some((c) => c.startsWith("setItemIcon")), "refused before the core saw it");
    assert.deepEqual(await h.handlers["setItemIcon"]!({ vaultId: VID, itemId: IID, pageUrl: PAGE, png: bytesToB64(SITE_PNG) }), { written: true, deviceState: "AQID" });
    const r = (await h.handlers["itemIcons"]!({ items: [{ vaultId: VID, itemId: IID }, { vaultId: VID, itemId: "b3RoZXI" }] })) as { icons: Array<{ rgba: string; width: number; height: number }> };
    assert.equal(r.icons.length, 1, "an unknown item is skipped, not an error");
    assert.equal(b64ToBytes(r.icons[0]!.rgba).length, ICON_RGBA_LEN);
    assert.deepEqual([r.icons[0]!.width, r.icons[0]!.height], [64, 64]);
    // 32 KiB exactly reaches the core.
    await h.handlers["setItemIcon"]!({ vaultId: VID, itemId: IID, pageUrl: PAGE, png: bytesToB64(new Uint8Array(MAX_FAVICON_BYTES).fill(1)) });
    assert.ok(log.calls.includes(`setItemIcon:${MAX_FAVICON_BYTES}`));
    assert.equal(((await h.handlers["itemIcons"]!({ items: Array.from({ length: 40 }, () => ({ vaultId: VID, itemId: IID })) })) as { icons: unknown[] }).icons.length, 40);
    await assert.rejects(h.handlers["itemIcons"]!({ items: Array.from({ length: 41 }, () => ({ vaultId: VID, itemId: IID })) }), /bad_request/);
    await assert.rejects(h.handlers["setItemIcon"]!({ vaultId: VID, itemId: IID, pageUrl: PAGE }), /bad_request/);
  });
});

describe("item icons: offscreen itemIcons shapes", () => {
  async function serving(icon: Uint8Array) {
    const { api } = fakeWasm({ icon });
    const key = { alg: 1 as const, publicKey: new Uint8Array(32), sign: async () => new Uint8Array(64) };
    const h = new VaultHost({
      wasm: async () => api,
      send: async () => {
        throw new Error("transport");
      },
      clientHeader: "extension/0.0.0",
      deviceKeys: { fresh: async () => key, commit: async () => undefined, discard: async () => undefined, active: async () => key },
      writeClipboard: () => true,
      setTimer: () => 1,
      clearTimer: () => undefined,
      clipboardClearMs: 30_000,
    });
    await h.handlers["unlock"]!({ mp: [1], deviceState: "AQID" });
    return (await h.handlers["itemIcons"]!({ items: [{ vaultId: VID, itemId: IID }] })) as { icons: Array<{ width: number; height: number; rgba: string }> };
  }

  it("64×64 (16384 B) and legacy 32×32 (4096 B) pass with their size; any other length is no icon", async () => {
    const a = await serving(new Uint8Array(16384).fill(1));
    assert.deepEqual([a.icons[0]!.width, a.icons[0]!.height, b64ToBytes(a.icons[0]!.rgba).length], [64, 64, 16384]);
    const b = await serving(new Uint8Array(4096).fill(1));
    assert.deepEqual([b.icons[0]!.width, b.icons[0]!.height, b64ToBytes(b.icons[0]!.rgba).length], [32, 32, 4096]);
    for (const n of [0, 4, 4095, 4097, 9216, 16383, 16385, 65536]) assert.deepEqual((await serving(new Uint8Array(n))).icons, [], String(n));
  });
});

describe("item icons: a background write never makes other calls fail with busy", () => {
  it("iconWriteSettled waits for the write in flight", async () => {
    let open!: () => void;
    const gate = new Promise<void>((r) => (open = r));
    const { h } = await (async () => {
      const { api } = fakeWasm({ iconGate: gate });
      const key = { alg: 1 as const, publicKey: new Uint8Array(32), sign: async () => new Uint8Array(64) };
      const host = new VaultHost({
        wasm: async () => api,
        send: async () => {
          throw new Error("transport");
        },
        clientHeader: "extension/0.0.0",
        deviceKeys: { fresh: async () => key, commit: async () => undefined, discard: async () => undefined, active: async () => key },
        writeClipboard: () => true,
        setTimer: (fn, ms) => setTimeout(fn, ms),
        clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
        clipboardClearMs: 30_000,
      });
      await host.handlers["unlock"]!({ mp: [1], deviceState: "AQID" });
      return { h: host };
    })();
    assert.equal(await h.iconWriteSettled(10), true, "nothing in flight");
    const w = h.handlers["setItemIcon"]!({ vaultId: VID, itemId: IID, pageUrl: PAGE, png: bytesToB64(SITE_PNG) });
    await new Promise((r) => setImmediate(r));
    assert.equal(await h.iconWriteSettled(20), false, "still writing: a caller gives up with busy after the wait");
    const waiting = h.iconWriteSettled(5_000);
    open();
    assert.equal(await waiting, true);
    assert.deepEqual(await w, { written: true, deviceState: "AQID" });
  });
});

describe("item icons: paired RPCs (NM set_item_icon / item_icons)", () => {
  function fake(answers: Record<string, unknown>) {
    const sent: Array<{ type: string; fields: Record<string, unknown> }> = [];
    return {
      sent,
      deps: {
        request: async (type: string, fields: Record<string, unknown>) => {
          sent.push({ type, fields });
          const a = answers[type];
          if (a instanceof Error) throw a;
          return a;
        },
        activeTabUrl: async () => null,
        copyToClipboard: async () => null,
      },
    };
  }

  it("set_item_icon: snake_case fields, the PNG as base64url without padding, `{written}` validated", async () => {
    const f = fake({ set_item_icon: { written: true } });
    const png = bytesToB64(SITE_PNG);
    assert.deepEqual(await pairedVault(f.deps, "setItemIcon", { vaultId: VID, itemId: IID, pageUrl: PAGE, png }), { written: true });
    assert.deepEqual(f.sent[0], { type: "set_item_icon", fields: { vault_id: VID, item_id: IID, page_url: PAGE, png: bytesToB64Url(SITE_PNG) } });
    assert.doesNotMatch(f.sent[0]!.fields["png"] as string, /[+/=]/);
    const big = bytesToB64(new Uint8Array(MAX_FAVICON_BYTES));
    await pairedVault(f.deps, "setItemIcon", { vaultId: VID, itemId: IID, pageUrl: PAGE, png: big });
    assert.ok((f.sent[1]!.fields["png"] as string).length <= 43692, "32 KiB passes, within the daemon's limit");
    await assert.rejects(pairedVault(f.deps, "setItemIcon", { vaultId: VID, itemId: IID, pageUrl: PAGE, png: bytesToB64(new Uint8Array(MAX_FAVICON_BYTES + 1)) }), /bad_request|icon_too_large/);
    assert.equal(f.sent.length, 2, "over 32 KiB never reaches the daemon");
    await assert.rejects(pairedVault(fake({ set_item_icon: {} }).deps, "setItemIcon", { vaultId: VID, itemId: IID, pageUrl: PAGE, png }), /bad_daemon_output/);
    await assert.rejects(pairedVault(f.deps, "setItemIcon", { vaultId: VID, itemId: IID, pageUrl: PAGE, png: "A".repeat(60_000) }), /bad_request/);
    await assert.rejects(pairedVault(f.deps, "iconWanted", { vaultId: VID, itemId: IID, pageUrl: PAGE }), /not_available_paired/);
  });

  it("item_icons: ≤ 40, answers validated ({width, height} 64 or 32, w×h×4 RGBA, base64url), only the asked items pass", async () => {
    const rgba = bytesToB64(RGBA);
    const rgbaUrl = bytesToB64Url(RGBA);
    const IID2 = "c2Vjb25k";
    const f = fake({
      item_icons: {
        icons: [
          { vault_id: VID, item_id: IID, width: 64, height: 64, rgba: rgbaUrl },
          { vault_id: VID, item_id: IID2, width: 32, height: 32, rgba: bytesToB64Url(LEGACY_RGBA) },
          { vault_id: VID, item_id: "b3RoZXI", width: 64, height: 64, rgba: rgbaUrl },
          { vault_id: VID, item_id: IID, width: 64, height: 64, rgba: bytesToB64(new Uint8Array(10)) },
        ],
      },
    });
    const r = (await pairedVault(f.deps, "itemIcons", { items: [{ vaultId: VID, itemId: IID }, { vaultId: VID, itemId: IID2 }] })) as { icons: unknown[] };
    assert.deepEqual(f.sent[0], { type: "item_icons", fields: { items: [{ vault_id: VID, item_id: IID }, { vault_id: VID, item_id: IID2 }] } });
    assert.deepEqual(r.icons, [
      { vault_id: VID, item_id: IID, width: 64, height: 64, rgba },
      { vault_id: VID, item_id: IID2, width: 32, height: 32, rgba: bytesToB64(LEGACY_RGBA) },
    ]);
    await assert.rejects(pairedVault(fake({ item_icons: { icons: "x" } }).deps, "itemIcons", { items: [{ vaultId: VID, itemId: IID }] }), /bad_daemon_output/);
    await assert.rejects(pairedVault(f.deps, "itemIcons", { items: [] }), /bad_request/);
    const forty = Array.from({ length: 40 }, () => ({ vaultId: VID, itemId: IID }));
    await pairedVault(fake({ item_icons: { icons: [] } }).deps, "itemIcons", { items: forty });
    await assert.rejects(pairedVault(f.deps, "itemIcons", { items: [...forty, { vaultId: VID, itemId: IID }] }), /bad_request/);
  });
});

describe("item icons: popup data", () => {
  it("search rows carry a well-formed icon key or null; match rows never have one", () => {
    const row = { vault_id: VID, item_id: IID, title: "T", username: "u", hosts: ["a.test"], has_totp: false };
    assert.equal(parseSearchResult(JSON.stringify([{ ...row, icon: KEY }]))![0]!.icon, KEY);
    assert.equal(parseSearchResult(JSON.stringify([{ ...row, icon: null }]))![0]!.icon, null);
    assert.equal(parseSearchResult(JSON.stringify([row]))![0]!.icon, null);
    assert.equal(parseSearchResult(JSON.stringify([{ ...row, icon: "AB".repeat(32) }]))![0]!.icon, null, "upper-case hex is not a key");
    assert.equal(iconKeyOf("ab"), null);
    const frames = parseFrames({
      frames: [{ documentId: null, top: true, url: PAGE, host: "login.example", topHost: "login.example", login: true, matches: [{ vault_id: VID, item_id: IID, title: "T", icon: KEY }], siblings: [] }],
    });
    assert.equal(frames![0]!.matches[0]!.iconKey, undefined, "the match list itself carries no key (in-page UI shares it)");
  });

  it("popup match rows ask for their icon by item (owner 2026-11-19); sibling rows never do", () => {
    assert.equal(matchRowIconKey(VID, IID), `item:${VID}/${IID}`);
    assert.notEqual(matchRowIconKey(VID, IID), matchRowIconKey(VID, IID + "x"));
    const src = readFileSync(join(import.meta.dirname, "..", "..", "..", "..", "src", "popup", "matches.ts"), "utf8");
    const body = (name: string): string => {
      const i = src.indexOf(`function ${name}(`);
      assert.ok(i >= 0, name);
      return src.slice(i, src.indexOf("\n}\n", i));
    };
    assert.match(body("matchRow"), /iconKey: w === "candidate" \? null : matchRowIconKey\(e\.vaultId, e\.itemId\)/, "the candidate row keeps the letter");
    assert.ok(!body("siblingRow").includes("iconKey"), "sibling rows (TM-R25) keep the letter");
    assert.ok(!body("siblingRow").includes("matchRowIconKey"));
  });

  it("a search result not saved for the page (a fill context) draws no icon in its row", () => {
    assert.equal(searchRowIconKey(KEY, false), KEY);
    assert.equal(searchRowIconKey(KEY, true), null);
    assert.equal(searchRowIconKey(null, false), null);
    const src = readFileSync(join(import.meta.dirname, "..", "..", "..", "..", "src", "popup", "matches.ts"), "utf8");
    assert.match(src, /rowOpen\(\{ \.\.\.e, iconKey: searchRowIconKey\(e\.iconKey \?\? null, nonMatching\) \}/);
  });

  it("vault.itemIcons: popup only, 1..40 well-formed ids", () => {
    assert.ok(PAGE_ALLOWED.popup.includes("vault.itemIcons"));
    for (const k of ["setup", "passkey", "sidepanel"] as const) assert.ok(!(PAGE_ALLOWED[k] as readonly string[]).includes("vault.itemIcons"), k);
    const ok = { type: "vault.itemIcons", items: [{ vaultId: VID, itemId: IID }] };
    assert.deepEqual(parsePageRequest(ok), ok);
    assert.equal(MAX_ICON_BATCH, 40);
    const forty = { type: "vault.itemIcons", items: Array.from({ length: 40 }, () => ({ vaultId: VID, itemId: IID })) };
    assert.deepEqual(parsePageRequest(forty), forty);
    for (const bad of [
      { type: "vault.itemIcons", items: [] },
      { type: "vault.itemIcons", items: Array.from({ length: 41 }, () => ({ vaultId: VID, itemId: IID })) },
      { type: "vault.itemIcons", items: [{ vaultId: VID, itemId: IID, x: 1 }] },
      { type: "vault.itemIcons", items: [{ vaultId: "bad id!", itemId: IID }] },
      { type: "vault.itemIcons", items: [{ vaultId: VID, itemId: IID }], extra: 1 },
    ]) {
      assert.equal(parsePageRequest(bad), null, JSON.stringify(bad).slice(0, 80));
    }
  });

  it("parseItemIcons: 64×64 (16384 B) and 32×32 (4096 B) only, width == height, length checked; refuses more than 40", () => {
    const rgba = bytesToB64(RGBA);
    const legacy = bytesToB64(LEGACY_RGBA);
    const e = (o: Record<string, unknown>) => ({ vault_id: VID, item_id: IID, width: 64, height: 64, rgba, ...o });
    const got = parseItemIcons({ icons: [e({}), e({ width: 32, height: 32, rgba: legacy }), e({ rgba: "!!" })] })!;
    assert.deepEqual(
      got.map((g) => [g.side, g.rgba.length]),
      [
        [64, 16384],
        [32, 4096],
      ],
    );
    for (const bad of [
      e({ width: 64, height: 32 }),
      e({ width: 32, height: 64, rgba: legacy }),
      e({ width: 32, height: 32 }),
      e({ rgba: legacy }),
      e({ width: 48, height: 48, rgba: bytesToB64(new Uint8Array(48 * 48 * 4)) }),
      e({ width: 128, height: 128, rgba: bytesToB64(new Uint8Array(65536)) }),
      e({ width: "64", height: "64" }),
      e({ width: undefined }),
      e({ rgba: bytesToB64(new Uint8Array(16383)) }),
      e({ rgba: bytesToB64(new Uint8Array(16385)) }),
    ]) {
      assert.deepEqual(parseItemIcons({ icons: [bad] }), [], JSON.stringify({ ...bad, rgba: undefined }));
    }
    assert.equal(parseItemIcons({ icons: Array.from({ length: 40 }, () => e({})) })!.length, 40);
    assert.equal(parseItemIcons({ icons: Array.from({ length: 41 }, () => e({})) }), null);
    assert.equal(parseItemIcons(null), null);
  });

  it("iconSide: 16384 → 64, 4096 → 32, nothing else", () => {
    assert.equal(iconSide(RGBA), 64);
    assert.equal(iconSide(LEGACY_RGBA), 32);
    for (const n of [0, 4, 4095, 4097, 16383, 16385, 36864, 65536]) assert.equal(iconSide(new Uint8Array(n)), null, String(n));
  });
});

describe("item icons: quick view header", () => {
  it("the letter for a rotation fill, a non-matching item, and while any confirmation sheet is open", () => {
    assert.equal(headerShowsIcon({}, false), true);
    assert.equal(headerShowsIcon({}, true), false, "Fill once / TM-R25 warning / D24 prompt open");
    assert.equal(headerShowsIcon({ candidate: true }, false), false);
    assert.equal(headerShowsIcon({ nonMatching: true }, false), false);
    assert.equal(headerShowsIcon({ nonMatching: true }, true), false);
  });
});

describe("item icons: display fallback", () => {
  function loader(answer: (items: ReadonlyArray<{ vaultId: string; itemId: string }>) => Array<{ vaultId: string; itemId: string; side: number; rgba: Uint8Array }> | null) {
    const asked: Array<ReadonlyArray<{ vaultId: string; itemId: string }>> = [];
    const queued: Array<() => void> = [];
    const l = new IconLoader(
      async (items) => {
        asked.push(items);
        const r = answer(items);
        if (r === null) throw new Error("locked");
        return r;
      },
      (fn) => queued.push(fn),
    );
    const flush = async (): Promise<void> => {
      for (const f of queued.splice(0)) f();
      for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    };
    return { l, asked, flush };
  }

  it("no key = letter tile, nothing fetched; a key is fetched once and served from the page cache", async () => {
    const t = loader((items) => items.map((i) => ({ ...i, side: 64, rgba: RGBA })));
    const drawn: Uint8Array[] = [];
    t.l.want({ vaultId: VID, itemId: IID, key: null }, (x) => drawn.push(x));
    await t.flush();
    assert.equal(t.asked.length, 0);
    t.l.want({ vaultId: VID, itemId: IID, key: KEY }, (x) => drawn.push(x));
    t.l.want({ vaultId: VID, itemId: IID, key: KEY }, (x) => drawn.push(x));
    await t.flush();
    assert.equal(t.asked.length, 1);
    assert.equal(t.asked[0]!.length, 1, "the same key twice is one request item");
    assert.equal(drawn.length, 2);
    t.l.want({ vaultId: VID, itemId: IID, key: KEY }, (x) => drawn.push(x));
    assert.equal(drawn.length, 3, "cache hit draws at once");
    assert.equal(t.asked.length, 1);
  });

  it("batches of at most 40; an item the core has no icon for stays a letter and isn't asked again", async () => {
    const t = loader(() => []);
    const drawn: Uint8Array[] = [];
    for (let i = 0; i < 120; i++) t.l.want({ vaultId: VID, itemId: IID, key: i.toString(16).padStart(64, "0") }, (x) => drawn.push(x));
    await t.flush();
    assert.deepEqual(t.asked.map((b) => b.length), [40, 40, 40]);
    assert.equal(drawn.length, 0);
    t.l.want({ vaultId: VID, itemId: IID, key: "0".repeat(64) }, (x) => drawn.push(x));
    await t.flush();
    assert.equal(t.asked.length, 3);
  });

  it("a failed request draws nothing and is asked again later; an unknown key (item header) isn't cached", async () => {
    let fail = true;
    const t = loader((items) => (fail ? null : items.map((i) => ({ ...i, side: 64, rgba: RGBA }))));
    const drawn: Uint8Array[] = [];
    t.l.want({ vaultId: VID, itemId: IID, key: KEY }, (x) => drawn.push(x));
    await t.flush();
    assert.equal(drawn.length, 0);
    fail = false;
    t.l.want({ vaultId: VID, itemId: IID, key: KEY }, (x) => drawn.push(x));
    await t.flush();
    assert.equal(drawn.length, 1);
    t.l.want({ vaultId: VID, itemId: IID, key: undefined }, (x) => drawn.push(x));
    await t.flush();
    assert.equal(drawn.length, 2);
    assert.equal(t.l.cache.size, 1);
  });

  it("lock (reset): an answer that arrives afterwards neither refills the cache nor draws", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const queued: Array<() => void> = [];
    const l = new IconLoader(
      async (items) => {
        await gate;
        return items.map((i) => ({ ...i, side: 64, rgba: RGBA }));
      },
      (fn) => queued.push(fn),
    );
    const drawn: Uint8Array[] = [];
    l.want({ vaultId: VID, itemId: IID, key: KEY }, (x) => drawn.push(x));
    for (const f of queued.splice(0)) f();
    l.reset();
    release();
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    assert.equal(drawn.length, 0);
    assert.equal(l.cache.size, 0);
    // After the lock, the same key is asked again (no stale waiter left behind).
    let asked = 0;
    const l2 = new IconLoader(async (items) => (asked++, items.map((i) => ({ ...i, side: 64, rgba: RGBA }))), (fn) => queued.push(fn));
    l2.want({ vaultId: VID, itemId: IID, key: KEY }, () => undefined);
    l2.reset();
    l2.want({ vaultId: VID, itemId: IID, key: KEY }, (x) => drawn.push(x));
    for (const f of queued.splice(0)) f();
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    assert.equal(drawn.length, 1);
    assert.equal(asked, 1, "the queue was emptied by the lock");
  });

  it("the page cache is bounded and cleared on lock", () => {
    const c = new IconCache(2);
    c.set("a", RGBA);
    c.set("b", null);
    c.set("c", RGBA);
    assert.equal(c.has("a"), false);
    assert.equal(c.size, 2);
    c.clear();
    assert.equal(c.size, 0);
  });

});

describe("item icons: drawing at physical pixels, smoothly", () => {
  type Op = [string, ...unknown[]];
  function fakeCanvas(name: string, ops: Op[], noCtx = false) {
    const ctx = {
      imageSmoothingEnabled: false,
      imageSmoothingQuality: "low" as ImageSmoothingQuality,
      clearRect: (...a: number[]) => void ops.push([`${name}.clearRect`, ...a]),
      putImageData: (img: ImageData, x: number, y: number) => void ops.push([`${name}.putImageData`, img.width, img.height, x, y]),
      drawImage: (src: unknown, ...a: number[]) => void ops.push([`${name}.drawImage`, (src as { name: string }).name, ctx.imageSmoothingEnabled, ctx.imageSmoothingQuality, ...a]),
    };
    return { name, width: 0, height: 0, ctx, getContext: () => (noCtx ? null : ctx) };
  }
  function deps(ops: Op[]) {
    const scratches: Array<ReturnType<typeof fakeCanvas>> = [];
    return {
      scratches,
      d: {
        scratch: (side: number) => {
          const c = fakeCanvas("scratch", ops);
          c.width = side;
          c.height = side;
          scratches.push(c);
          return c as unknown as ReturnType<typeof fakeCanvas> & HTMLCanvasElement;
        },
        makeImage: (data: Uint8ClampedArray, w: number, h: number) => ({ data, width: w, height: h }) as unknown as ImageData,
      },
    };
  }

  it("backing store = CSS size × devicePixelRatio (rounded, bounded)", () => {
    assert.equal(backingPx(26, 1), 26);
    assert.equal(backingPx(26, 2), 52);
    assert.equal(backingPx(26, 1.5), 39);
    assert.equal(backingPx(28, 1.25), 35);
    assert.equal(backingPx(22, 1.75), 39, "38.5 rounds up");
    assert.equal(backingPx(44, 3), 132);
    assert.equal(backingPx(0, 2), 2);
    assert.equal(backingPx(26, 0), 26);
    assert.equal(backingPx(Number.NaN, Number.NaN), 1);
    assert.equal(backingPx(1000, 4), MAX_BACKING_PX);
  });

  it("64×64: stored pixels on a 64×64 scratch canvas, drawn scaled with smoothing on, quality high", () => {
    for (const [css, dpr, px] of [
      [26, 1, 26],
      [26, 2, 52],
      [28, 1.5, 42],
      [44, 3, 132],
    ] as const) {
      const ops: Op[] = [];
      const { d, scratches } = deps(ops);
      const c = fakeCanvas("tile", ops);
      assert.equal(paintIcon(c, RGBA, css, dpr, d), true);
      assert.deepEqual([c.width, c.height], [px, px], `${css}@${dpr}`);
      assert.deepEqual([scratches[0]!.width, scratches[0]!.height], [64, 64]);
      assert.deepEqual(ops, [
        ["scratch.putImageData", 64, 64, 0, 0],
        ["tile.clearRect", 0, 0, px, px],
        ["tile.drawImage", "scratch", true, "high", 0, 0, 64, 64, 0, 0, px, px],
      ]);
    }
  });

  it("legacy 32×32 is drawn from its own size, smoothly (upscaled by the browser's filter, never blocky)", () => {
    const ops: Op[] = [];
    const { d } = deps(ops);
    const c = fakeCanvas("tile", ops);
    assert.equal(paintIcon(c, LEGACY_RGBA, 26, 2, d), true);
    assert.deepEqual(ops.at(-1), ["tile.drawImage", "scratch", true, "high", 0, 0, 32, 32, 0, 0, 52, 52]);
    assert.deepEqual(ops[0], ["scratch.putImageData", 32, 32, 0, 0]);
  });

  it("anything but 16384 or 4096 bytes, or no 2D context, leaves the letter tile", () => {
    for (const n of [0, 10, 4095, 4097, 16383, 16385, 65536]) {
      const ops: Op[] = [];
      const c = fakeCanvas("tile", ops);
      assert.equal(paintIcon(c, new Uint8Array(n), 26, 1, deps(ops).d), false, String(n));
      assert.deepEqual(ops, []);
      assert.equal(c.width, 0, "the canvas isn't touched");
    }
    const ops: Op[] = [];
    assert.equal(paintIcon(fakeCanvas("tile", ops, true), RGBA, 26, 1, deps(ops).d), false);
  });

  it("onDprChange: redraws on every ratio change (re-armed for the new ratio), stops when asked", () => {
    const listeners: Array<{ q: string; f: () => void; removed: boolean }> = [];
    const win = {
      devicePixelRatio: 1,
      matchMedia: (q: string) => ({
        addEventListener: (_t: "change", f: () => void) => void listeners.push({ q, f, removed: false }),
        removeEventListener: (_t: "change", f: () => void) => {
          for (const l of listeners) if (l.f === f) l.removed = true;
        },
      }),
    };
    let n = 0;
    const stop = onDprChange(win, () => n++);
    assert.deepEqual(listeners.map((l) => l.q), ["(resolution: 1dppx)"]);
    win.devicePixelRatio = 2;
    listeners[0]!.f();
    assert.equal(n, 1);
    assert.equal(listeners[1]!.q, "(resolution: 2dppx)");
    win.devicePixelRatio = 1.5;
    listeners[1]!.f();
    assert.equal(n, 2);
    stop();
    assert.equal(listeners[2]!.removed, true);
    listeners[2]!.f();
    assert.equal(n, 2, "stopped");
  });
});

describe("item icons: manifest", () => {
  it('adds only "favicon": no host permission, `_favicon/*` not web accessible', () => {
    const m = JSON.parse(readFileSync(join(import.meta.dirname, "..", "..", "..", "..", "manifest.template.json"), "utf8")) as {
      permissions: string[];
      optional_permissions: string[];
      host_permissions: unknown;
      web_accessible_resources: Array<{ resources: string[] }>;
    };
    assert.deepEqual(m.permissions, ["storage", "offscreen", "idle", "webRequest", "alarms", "clipboardWrite", "nativeMessaging", "activeTab", "tabs", "sidePanel", "contextMenus", "favicon"]);
    // D72 Paste: "notifications" only when the owner turns paste notifications on (paste.md §5.2), so an
    // update asks for nothing new.
    assert.deepEqual(m.optional_permissions, ["notifications"]);
    assert.equal(m.host_permissions, "@HOST_PERMISSIONS@", "host permissions come from build.mjs, unchanged");
    for (const w of m.web_accessible_resources) assert.ok(!w.resources.some((r) => r.includes("_favicon")), JSON.stringify(w.resources));
  });
});

describe("item icons: never on a security surface", () => {
  // Compiled to build/test/test/unit/; the sources stay where they are.
  const src = join(import.meta.dirname, "..", "..", "..", "..", "src");
  const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? files(join(dir, d.name)) : d.name.endsWith(".ts") ? [join(dir, d.name)] : []));
  // What draws or fetches icons. A file that uses none of these can't show one.
  const DISPLAY = [/item-icon\.js/, /\.\/icons\.js/, /vault\.itemIcons/, /\bImageData\b/, /["']canvas["']/, /withIcon\(/, /headerTile\(/];
  // The only files that may: the popup's icon module, its list (search rows) and the item header,
  // the shared helpers, and the worker/offscreen plumbing (capture + RPCs, no drawing).
  const ALLOWED = new Set([
    "popup/icons.ts",
    "popup/matches.ts",
    "popup/item.ts",
    "popup/index.ts",
    "shared/item-icon.ts",
    "shared/messages.ts",
    "shared/vault-types.ts",
    "background/icon-capture.ts",
    "background/paired-vault.ts",
    "background/senders.ts",
    "background/index.ts",
    "offscreen/vault-host.ts",
  ]);

  it("in-page UI, save bar, prompts, passkey sheets, pairing, rotation panel, setup and unlock don't touch icons", () => {
    const offenders: string[] = [];
    for (const f of files(src)) {
      const rel = relative(src, f).split("\\").join("/");
      if (ALLOWED.has(rel)) continue;
      const text = readFileSync(f, "utf8");
      for (const re of DISPLAY) if (re.test(text)) offenders.push(`${rel}: ${re}`);
    }
    assert.deepEqual(offenders, []);
    // The surfaces named in the brief exist where this test looks.
    for (const d of ["inline", "notify", "passkey", "content", "pages", "sidepanel"]) assert.ok(files(join(src, d)).length > 0, d);
    for (const f of ["popup/save.ts", "popup/rotation.ts", "popup/paired.ts"]) assert.ok(files(join(src, "popup")).some((x) => x.endsWith(f)), f);
  });

  it("no nearest-neighbour / pixelated rendering anywhere (sources and stylesheets)", () => {
    const root = join(src, "..");
    const css = (dir: string): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? css(join(dir, d.name)) : d.name.endsWith(".css") || d.name.endsWith(".html") ? [join(dir, d.name)] : []));
    const NEAREST = [/pixelated/i, /crisp-edges/i, /optimize-contrast/i, /optimizeSpeed/, /imageSmoothingEnabled\s*=\s*false/, /imageSmoothingQuality\s*=\s*["'](?:low|medium)["']/];
    const offenders: string[] = [];
    for (const f of [...files(src), ...css(join(root, "static"))]) {
      const text = readFileSync(f, "utf8");
      for (const re of NEAREST) if (re.test(text)) offenders.push(`${relative(root, f)}: ${re}`);
    }
    assert.deepEqual(offenders, []);
    // The one drawing path turns smoothing on at "high" and draws through drawImage.
    const shared = readFileSync(join(src, "shared/item-icon.ts"), "utf8");
    assert.match(shared, /ctx\.imageSmoothingEnabled = true;/);
    assert.match(shared, /ctx\.imageSmoothingQuality = "high";/);
    assert.match(shared, /ctx\.drawImage\(src, 0, 0, side, side, 0, 0, px, px\)/);
    // The popup draws only through paintIcon (no direct putImageData on the visible canvas).
    const popupIcons = readFileSync(join(src, "popup/icons.ts"), "utf8");
    assert.ok(!/putImageData|drawImage/.test(popupIcons));
    assert.match(popupIcons, /paintIcon\(c, rgba, cssPx, window\.devicePixelRatio\)/);
  });

  it("only the popup draws: index.ts (worker) and the other plumbing never draw", () => {
    for (const rel of ["background/index.ts", "background/icon-capture.ts", "offscreen/vault-host.ts", "background/paired-vault.ts"]) {
      const text = readFileSync(join(src, rel), "utf8");
      assert.ok(!/\bImageData\b|["']canvas["']|withIcon\(/.test(text), rel);
    }
  });

  it("popup: icons only on search rows and the item header, never the match rows' sheets, re-auth or save panel", () => {
    const matches = readFileSync(join(src, "popup/matches.ts"), "utf8");
    // The one place a row gets an icon: rowOpen, and only with a string key (search rows).
    assert.equal(matches.match(/withIcon\(/g)?.length, 1);
    assert.match(matches, /typeof e\.iconKey === "string" \? withIcon\(/);
    const item = readFileSync(join(src, "popup/item.ts"), "utf8");
    assert.equal(item.match(/withIcon\(/g)?.length, 1);
    assert.match(item, /if \(!headerShowsIcon\(item, false\)\) return \{ node: letter/);
    // Any sheet in the view's slot (Fill once, the TM-R25 warning, the D24 prompt) → the letter.
    assert.match(item, /new MutationObserver\(\(\) => head\.sheet\(slot\.childElementCount > 0\)\)/);
    assert.match(item, /sheetWatch\.observe\(slot, \{ childList: true \}\)/);
    // Siblings and search results not saved for the tab's host open as non-matching.
    assert.match(matches, /fill: docId \? \(s, o\) => fillOnce\(s, o, docId\) : null, nonMatching: true \}/);
    assert.match(matches, /const nonMatching = !matching && top !== null;/);
    // Prompts the popup draws itself carry no icon.
    for (const rel of ["popup/save.ts", "popup/rotation.ts", "popup/paired.ts", "popup/ui.ts", "popup/generator.ts", "popup/status.ts"]) {
      assert.ok(!/icons\.js|withIcon|headerTile/.test(readFileSync(join(src, rel), "utf8")), rel);
    }
  });
});
