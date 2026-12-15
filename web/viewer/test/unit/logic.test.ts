import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import {
  assertionToJSON,
  b64urlDecode,
  b64urlEncode,
  codeOf,
  deviceName,
  endReasonText,
  errorText,
  groupCode,
  hueOf,
  cachedIcon,
  ICON_CACHE_MAX,
  ICON_RGBA_LEN,
  LEGACY_ICON_RGBA_LEN,
  MAX_BACKING_PX,
  backingPx,
  dprQuery,
  iconKeyOf,
  iconSide,
  paintIcon,
  IDLE_LIMIT_MS,
  idleMinutesLeft,
  INITIAL_VIEW,
  isApiPath,
  FORBIDDEN_HEADERS,
  allowedCall,
  listHead,
  parseCeremony,
  parseEndReason,
  parseItem,
  parseList,
  parseTotp,
  recoveryPending,
  reduceView,
  requestOptionsFromJSON,
  rowSubline,
  searchPlaceholder,
  sessionVerdict,
  clipboardStep,
  CLIPBOARD_CLEAR_MS,
  statusLine,
  tileLetter,
} from "../../src/logic.js";

const buf = (...b: number[]): ArrayBuffer => new Uint8Array(b).buffer;

test("base64url round trip, strict", () => {
  const b = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
  assert.equal(b64urlEncode(b), "AAEC-vv8_f7_");
  assert.deepEqual(b64urlDecode("AAEC-vv8_f7_"), b);
  assert.equal(b64urlDecode("AAE="), null, "no padding");
  assert.equal(b64urlDecode("AAF"), null, "non-canonical tail");
  assert.equal(b64urlDecode("A+B/"), null, "not url-safe");
});

test("ceremony JSON", () => {
  const c = parseCeremony(JSON.stringify({ ceremony_id: "x", kind: "login", options: { challenge: "AA" }, expires_at: 5 }));
  assert.deepEqual(c, { ceremonyId: "x", kind: "login", options: { challenge: "AA" }, expiresAt: 5 });
  assert.equal(parseCeremony("{}"), null);
  assert.equal(parseCeremony("not json"), null);
});

test("request options from JSON: binary members decoded, the rest passed through", () => {
  const o = requestOptionsFromJSON({
    challenge: "AAEC",
    rpId: "vault.example.com",
    userVerification: "required",
    hints: ["security-key"],
    allowCredentials: [{ type: "public-key", id: "AQI", transports: ["usb", 7] }],
    extensions: { x: 1 },
  });
  assert.deepEqual([...new Uint8Array(o.challenge as ArrayBuffer)], [0, 1, 2]);
  assert.equal(o.userVerification, "required");
  assert.deepEqual((o as unknown as { hints: string[] }).hints, ["security-key"]);
  assert.deepEqual([...new Uint8Array(o.allowCredentials?.[0]?.id as ArrayBuffer)], [1, 2]);
  assert.deepEqual(o.allowCredentials?.[0]?.transports, ["usb"]);
  assert.deepEqual(o.extensions, { x: 1 });
  const none = requestOptionsFromJSON({ challenge: "AA", allowCredentials: null });
  assert.equal("allowCredentials" in none, false);
  assert.throws(() => requestOptionsFromJSON({ challenge: "A=" }), /challenge/);
  assert.throws(() => requestOptionsFromJSON({ challenge: "AA", allowCredentials: {} }), /list/);
});

test("assertion to JSON", () => {
  const j = assertionToJSON({
    id: "AQI",
    rawId: buf(1, 2),
    type: "public-key",
    authenticatorAttachment: "cross-platform",
    response: { clientDataJSON: buf(3), authenticatorData: buf(4), signature: buf(5), userHandle: buf(6) },
    getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array([7]) } }, flag: true }),
  });
  assert.deepEqual(j, {
    id: "AQI",
    rawId: "AQI",
    type: "public-key",
    response: { clientDataJSON: "Aw", authenticatorData: "BA", signature: "BQ", userHandle: "Bg" },
    clientExtensionResults: { prf: { results: { first: "Bw" } }, flag: true },
    authenticatorAttachment: "cross-platform",
  });
  const noHandle = assertionToJSON({
    id: "AQI",
    rawId: buf(1, 2),
    type: "public-key",
    response: { clientDataJSON: buf(3), authenticatorData: buf(4), signature: buf(5), userHandle: null },
    getClientExtensionResults: () => ({}),
  });
  assert.equal("userHandle" in (noHandle["response"] as object), false);
});

test("every error code has plain words and an action", () => {
  const cases: [string, string, RegExp][] = [
    ["invalid_credentials", "mp", /Wrong username or master password/],
    ["reenrol_required", "reenrol", /^Set up this browser again: enter your master password and touch your key\.$/],
    ["bad_device_state", "reenrol", /Set up this browser again/],
    ["native_reanchor_required", "native", /^Open Password Vault on your computer\.$/],
    ["restore_below_hwm", "native", /Open Password Vault on your computer/],
    ["kdf_downgraded", "native", /Open Password Vault on your computer/],
    ["rollback", "verify", /didn't verify/],
    ["fork", "verify", /didn't verify/],
    ["session_ended", "session", /^Your session ended\. Sign in again\.$/],
    ["session_expired", "session", /session ended/],
    ["device_revoked", "session", /session ended/],
    ["locked", "session", /session ended/],
    ["reauth_locked", "session", /Too many wrong master passwords/],
    ["transport", "retry", /Tailscale/],
    ["rate_limited", "retry", /Too many attempts/],
    ["webauthn_failed", "mp", /security key's answer/],
    ["ceremony_expired", "mp", /expired/],
    ["busy", "retry", /Still working/],
    ["binary_value", "retry", /desktop app/],
    ["newer_version", "retry", /^This item was saved by a newer version\. Open it in the desktop app\.$/],
    ["unexpected_token", "session", /session ended/],
    ["not_a_web_session", "session", /session ended/],
    ["kdf_changed_mp_refused", "mp", /changed on another device/],
    ["something_new", "retry", /\(something_new\)/],
  ];
  for (const [code, action, re] of cases) {
    const e = errorText(code);
    assert.equal(e.action, action, code);
    assert.match(e.text, re, code);
  }
  assert.equal(codeOf(new Error("session_ended")), "session_ended");
  assert.equal(codeOf(new Error("Some text with spaces")), "unknown");
  assert.equal(codeOf("transport"), "transport");
  assert.equal(codeOf(42), "unknown");
});

test("end reasons: only the known codes cross the reload", () => {
  for (const r of ["idle", "absolute", "session", "verify", "native", "forgotten", "forgotten_offline", "forgotten_blocked"]) assert.equal(parseEndReason(r), r);
  assert.equal(parseEndReason(null), null);
  assert.equal(parseEndReason("<b>x</b>"), null);
  assert.equal(endReasonText("idle", 15).strong, "Signed out after 15 minutes without activity.");
  assert.equal(endReasonText("absolute", 15).strong, "Your 12-hour web session ended.");
  assert.equal(endReasonText("absolute", 15).rest, "Sign in again.");
  assert.equal(endReasonText("session", 15).strong, "Your session ended.");
  assert.match(endReasonText("forgotten_offline", 15).rest, /desktop app's device list/);
});

test("idle timer: 15 minutes, the countdown, the 12 h end first", () => {
  assert.equal(IDLE_LIMIT_MS, 15 * 60_000);
  const t0 = 1_000_000;
  const abs = t0 + 12 * 3600_000;
  assert.equal(sessionVerdict(t0, t0, abs), "ok");
  assert.equal(sessionVerdict(t0 + IDLE_LIMIT_MS - 1, t0, abs), "ok");
  assert.equal(sessionVerdict(t0 + IDLE_LIMIT_MS, t0, abs), "idle");
  assert.equal(sessionVerdict(abs, abs - 1000, abs), "absolute");
  assert.equal(sessionVerdict(abs + IDLE_LIMIT_MS, t0, abs), "absolute", "both: the 12 h end wins");
  assert.equal(idleMinutesLeft(t0, t0), 15);
  assert.equal(idleMinutesLeft(t0 + 1, t0), 15);
  assert.equal(idleMinutesLeft(t0 + 60_000, t0), 14);
  assert.equal(idleMinutesLeft(t0 + 5 * 60_000, t0), 10);
  assert.equal(idleMinutesLeft(t0 + IDLE_LIMIT_MS - 1, t0), 1);
  assert.equal(idleMinutesLeft(t0 + IDLE_LIMIT_MS + 5, t0), 1);
  assert.equal(statusLine(9), "Read-only · signs out in 9 min");
});

test("clipboard clear: kept until cleared or replaced, needs focus, 30 s or ending", () => {
  const t0 = 1_000_000;
  const record = { digest: "d1", at: t0 };
  const base = { record, now: t0 + CLIPBOARD_CLEAR_MS, ending: false, hasFocus: true, current: "d1" as string | undefined };
  assert.equal(clipboardStep(base), "clear");
  assert.equal(clipboardStep({ ...base, current: undefined }), "clear", "can't read: clear (best effort)");
  assert.equal(clipboardStep({ ...base, current: "d2" }), "forget", "replaced since: never cleared later");
  assert.equal(clipboardStep({ ...base, now: t0 + CLIPBOARD_CLEAR_MS - 1 }), "wait", "before 30 s");
  assert.equal(clipboardStep({ ...base, now: t0 + 1, current: "d2" }), "forget", "replaced, even early");
  // No focus at 30 s: the record stays, and the next focus (any time later) clears it (review V1).
  assert.equal(clipboardStep({ ...base, hasFocus: false }), "wait");
  assert.equal(clipboardStep({ ...base, hasFocus: false, current: undefined }), "wait");
  assert.equal(clipboardStep({ ...base, now: t0 + 10 * 60_000 }), "clear", "focus back much later");
  // Lock / sign out / forget clear at once, before the 30 s.
  assert.equal(clipboardStep({ ...base, now: t0 + 1, ending: true }), "clear");
  assert.equal(clipboardStep({ ...base, now: t0 + 1, ending: true, hasFocus: false }), "wait");
});

test("item icons: the row's key, decoded once per key, letter tile on anything wrong (data-model §17)", () => {
  const key = "0f".repeat(32);
  const rows = parseList(
    JSON.stringify([
      { vault_id: "v", item_id: "a", type: "login", title: "Forge", hosts: [], icon: key },
      { vault_id: "v", item_id: "b", type: "login", title: "Mail", hosts: [], icon: null },
      { vault_id: "v", item_id: "c", type: "login", title: "Bank", hosts: [], icon: "0F".repeat(32) },
      { vault_id: "v", item_id: "d", type: "secure_note", title: "Note", hosts: [] },
    ]),
  );
  assert.deepEqual(rows.map((r) => r.icon), [key, null, null, null]);
  assert.equal(iconKeyOf(42), null);
  const cache = new Map<string, Uint8Array | null>();
  let loads = 0;
  const rgba = new Uint8Array(ICON_RGBA_LEN).fill(3);
  assert.equal(cachedIcon(cache, null, () => (loads++, rgba)), null, "no key: nothing asked");
  assert.equal(loads, 0);
  assert.equal(cachedIcon(cache, key, () => (loads++, rgba)), rgba);
  assert.equal(cachedIcon(cache, key, () => (loads++, rgba)), rgba);
  assert.equal(loads, 1, "decoded once per key");
  assert.equal(cachedIcon(cache, "1".repeat(64), () => undefined), null, "the core had none");
  assert.equal(cachedIcon(cache, "2".repeat(64), () => new Uint8Array(10)), null, "wrong size");
  const legacy = new Uint8Array(LEGACY_ICON_RGBA_LEN).fill(4);
  assert.equal(cachedIcon(cache, "4".repeat(64), () => legacy), legacy, "a legacy 32×32 icon is shown");
  for (const n of [4095, 4097, 16383, 16385, 65536]) assert.equal(cachedIcon(cache, "5" + n.toString(16).padStart(63, "0"), () => new Uint8Array(n)), null, String(n));
  assert.equal(
    cachedIcon(cache, "3".repeat(64), () => {
      throw new Error("busy");
    }),
    null,
  );
  assert.equal(cachedIcon(cache, "3".repeat(64), () => rgba), rgba, "an error isn't remembered");
  for (let i = 0; i < ICON_CACHE_MAX + 10; i++) cachedIcon(cache, "e" + i.toString(16).padStart(63, "0"), () => rgba);
  assert.equal(cache.size, ICON_CACHE_MAX, "bounded");
});

test("item icons (stage 3): 64×64 or legacy 32×32 only; backing store = CSS size × devicePixelRatio", () => {
  assert.equal(ICON_RGBA_LEN, 16384);
  assert.equal(iconSide(new Uint8Array(16384)), 64);
  assert.equal(iconSide(new Uint8Array(4096)), 32);
  for (const n of [0, 4, 4095, 4097, 9216, 16383, 16385, 65536]) assert.equal(iconSide(new Uint8Array(n)), null, String(n));
  assert.equal(backingPx(28, 1), 28);
  assert.equal(backingPx(28, 2), 56);
  assert.equal(backingPx(44, 1.5), 66);
  assert.equal(backingPx(28, 1.25), 35);
  assert.equal(backingPx(0, 2), 2);
  assert.equal(backingPx(Number.NaN, 0), 1);
  assert.equal(backingPx(1000, 3), MAX_BACKING_PX);
  assert.equal(dprQuery(1.5), "(resolution: 1.5dppx)");
});

test("item icons (stage 3): drawn scaled from the stored size with smoothing on, quality high", () => {
  type Op = unknown[];
  const make = (name: string, ops: Op[], noCtx = false) => {
    const ctx = {
      imageSmoothingEnabled: false,
      imageSmoothingQuality: "low" as ImageSmoothingQuality,
      clearRect: (...a: number[]) => void ops.push([`${name}.clearRect`, ...a]),
      putImageData: (img: ImageData, x: number, y: number) => void ops.push([`${name}.putImageData`, img.width, img.height, x, y]),
      drawImage: (src: unknown, ...a: number[]) => void ops.push([`${name}.drawImage`, (src as { name: string }).name, ctx.imageSmoothingEnabled, ctx.imageSmoothingQuality, ...a]),
    };
    return { name, width: 0, height: 0, getContext: () => (noCtx ? null : ctx) };
  };
  const deps = (ops: Op[]) => ({
    scratch: (side: number) => Object.assign(make("scratch", ops), { width: side, height: side }) as unknown as ReturnType<typeof make> & HTMLCanvasElement,
    makeImage: (data: Uint8ClampedArray, w: number, h: number) => ({ data, width: w, height: h }) as unknown as ImageData,
  });
  for (const [len, side, css, dpr, px] of [
    [16384, 64, 28, 1, 28],
    [16384, 64, 28, 2, 56],
    [16384, 64, 44, 1.5, 66],
    [4096, 32, 44, 2, 88],
  ] as const) {
    const ops: Op[] = [];
    const c = make("tile", ops);
    assert.equal(paintIcon(c, new Uint8Array(len), css, dpr, deps(ops)), true);
    assert.deepEqual([c.width, c.height], [px, px]);
    assert.deepEqual(ops, [
      ["scratch.putImageData", side, side, 0, 0],
      ["tile.clearRect", 0, 0, px, px],
      ["tile.drawImage", "scratch", true, "high", 0, 0, side, side, 0, 0, px, px],
    ]);
  }
  for (const n of [0, 10, 4095, 16385]) {
    const ops: Op[] = [];
    const c = make("tile", ops);
    assert.equal(paintIcon(c, new Uint8Array(n), 28, 2, deps(ops)), false);
    assert.deepEqual([ops.length, c.width], [0, 0]);
  }
  const ops: Op[] = [];
  assert.equal(paintIcon(make("tile", ops, true), new Uint8Array(16384), 28, 2, deps(ops)), false);
});

test("item icons (stage 3): no nearest-neighbour / pixelated rendering in the viewer's sources", () => {
  const dir = join(import.meta.dirname, "..", "..", "..", "..", "src");
  const NEAREST = [/pixelated/i, /crisp-edges/i, /optimize-contrast/i, /optimizeSpeed/, /imageSmoothingEnabled\s*=\s*false/, /imageSmoothingQuality\s*=\s*["'](?:low|medium)["']/];
  const offenders: string[] = [];
  for (const f of readdirSync(dir)) {
    if (!/\.(ts|css|html)$/.test(f)) continue;
    const text = readFileSync(join(dir, f), "utf8");
    for (const re of NEAREST) if (re.test(text)) offenders.push(`${f}: ${re}`);
  }
  assert.deepEqual(offenders, []);
  const main = readFileSync(join(dir, "main.ts"), "utf8");
  // The visible canvas is drawn only through paintIcon (smooth), at the tile's size × devicePixelRatio.
  assert.ok(!/putImageData|drawImage/.test(main));
  assert.match(main, /paintIcon\(c, rgba, cssPx, window\.devicePixelRatio, DOM_PAINT\)/);
  assert.match(main, /paintIcon\(c, d\.rgba, d\.cssPx, window\.devicePixelRatio, DOM_PAINT\)/);
});

test("list: parse, lines, head, placeholder, tiles", () => {
  const rows = parseList(
    JSON.stringify([
      { vault_id: "v", item_id: "a", type: "login", title: "Forge", subtitle: "alice", hosts: ["git.example.com"], sensitive: false },
      { vault_id: "v", item_id: "b", type: "secure_note", title: "Wifi", subtitle: null, hosts: [], sensitive: true },
      { vault_id: "v", item_id: "c", type: "mystery", title: "X", hosts: [] },
      { item_id: "broken" },
    ]),
  );
  assert.equal(rows.length, 3);
  assert.equal(rowSubline(rows[0]!), "alice · git.example.com");
  assert.equal(rowSubline(rows[1]!), "Secure note");
  assert.equal(rows[2]!.type, "unknown");
  assert.deepEqual(parseList("nope"), []);
  assert.equal(listHead("for", 3), "3 results for “for”");
  assert.equal(listHead(" for ", 1), "1 result for “for”");
  assert.equal(listHead("", 7), "7 items");
  assert.equal(searchPlaceholder(412), "Search 412 items");
  assert.equal(tileLetter("  forge"), "F");
  assert.equal(tileLetter("łódź"), "Ł");
  assert.equal(tileLetter("--"), "?");
  assert.equal(hueOf("Forge"), hueOf("forge"));
});

test("view state: query, open, back (narrow), gone", () => {
  let s = reduceView(INITIAL_VIEW, { kind: "query", query: "for" });
  assert.deepEqual(s, { query: "for", open: null, showItem: false });
  s = reduceView(s, { kind: "open", vaultId: "v", itemId: "a" });
  assert.deepEqual(s, { query: "for", open: { vaultId: "v", itemId: "a" }, showItem: true });
  s = reduceView(s, { kind: "back" });
  assert.deepEqual(s, { query: "for", open: { vaultId: "v", itemId: "a" }, showItem: false });
  s = reduceView(s, { kind: "query", query: "fo" });
  assert.equal(s.showItem, false);
  assert.deepEqual(reduceView(s, { kind: "gone" }).open, null);
});

test("item: concealed values never carry a value", () => {
  const i = parseItem(
    JSON.stringify({
      vault_id: "v",
      item_id: "i",
      type: "login",
      title: "Forge",
      subtitle: "alice",
      urls: ["https://git.example.com"],
      hosts: ["git.example.com"],
      has_totp: true,
      sensitive: false,
      attachment_count: 2,
      fields: [
        { id: "username", label: "Username", kind: "text", concealed: false, copyable: true, value: "alice" },
        { id: "password", label: "Password", kind: "hidden", concealed: true, copyable: true, value: "leaked?" },
        { id: "otp", label: "One-time code", kind: "otp", concealed: true, copyable: true, value: null },
      ],
    }),
  );
  assert.ok(i);
  assert.equal(i.fields[0]?.value, "alice");
  assert.equal(i.fields[1]?.value, null, "a concealed value is dropped even if present");
  assert.equal(i.attachmentCount, 2);
  assert.equal(parseItem("{}"), null);
});

test("TOTP and recovery parsing", () => {
  assert.deepEqual(parseTotp('{"code":"482913","period":30,"remaining_s":12}'), { code: "482913", period: 30, remainingS: 12 });
  assert.equal(parseTotp('{"code":1}'), null);
  assert.equal(groupCode("482913"), "482 913");
  assert.equal(groupCode("12345678"), "1234 5678");
  assert.equal(groupCode("12345"), "12345");
  assert.equal(recoveryPending('{"recovery":null}'), false);
  assert.equal(recoveryPending('{"recovery":{"state":"pending"}}'), true);
  assert.equal(recoveryPending('{"recovery":{"state":"claimed"}}'), true);
  assert.equal(recoveryPending('{"recovery":{"state":"cancelled"}}'), false);
  assert.equal(recoveryPending("garbage"), false);
});

test("device name from userAgentData or the UA string", () => {
  assert.equal(deviceName({ brands: [{ brand: "Not A Brand" }, { brand: "Google Chrome" }, { brand: "Chromium" }], platform: "Linux" }, ""), "Chrome on Linux");
  assert.equal(deviceName({ brands: [{ brand: "Microsoft Edge" }, { brand: "Chromium" }], platform: "Windows" }, ""), "Edge on Windows");
  assert.equal(
    deviceName(undefined, "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"),
    "Firefox on Linux",
  );
  assert.equal(
    deviceName(undefined, "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"),
    "Safari on iPhone",
  );
  assert.equal(
    deviceName(undefined, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"),
    "Safari on macOS",
  );
  assert.equal(deviceName(undefined, ""), "Browser");
});

test("transport path and header rules", () => {
  assert.ok(isApiPath("/v1/sync?after=3"));
  assert.ok(!isApiPath("/assets/x.js"));
  assert.ok(!isApiPath("/v1/../admin"));
  assert.ok(!isApiPath("/v1/a//b"));
  assert.ok(!isApiPath("/v1/%2e%2e/x"));
  assert.ok(!isApiPath("https://evil.example/v1/x"));
  assert.ok(FORBIDDEN_HEADERS.has("authorization"));
  assert.ok(FORBIDDEN_HEADERS.has("cookie"));
});

test("the transport's read-only allowlist", () => {
  const v = "AAAAAAAAAAAAAAAAAAAAAA";
  for (const p of ["/v1/meta", "/v1/sync", "/v1/sync?account_after=3", `/v1/vaults/${v}/items?after=0`, `/v1/vaults/${v}/manifests`]) {
    assert.ok(allowedCall("GET", p, false), p);
  }
  for (const p of ["/v1/prelogin", "/v1/auth/challenge", "/v1/auth/login", "/v1/enrol/begin", "/v1/enrol/finish", "/v1/session/refresh", "/v1/session/end", `/v1/ceremonies/${v}`]) {
    assert.ok(allowedCall("POST", p, false), p);
  }
  assert.ok(!allowedCall("POST", `/v1/devices/${v}/revoke`, false), "no revoke outside Forget");
  assert.ok(allowedCall("POST", `/v1/devices/${v}/revoke`, true));
  for (const [m, p] of [
    ["POST", `/v1/vaults/${v}/commit`],
    ["PATCH", `/v1/devices/${v}`],
    ["DELETE", `/v1/vaults/${v}`],
    ["PUT", "/v1/session/end"],
    ["GET", "/v1/devices"],
    ["GET", "/v1/audit"],
    ["POST", "/v1/recover/x/cancel"],
    ["POST", "/v1/session/end?x=1"],
    ["POST", "/v1/account/mp"],
    ["GET", "/assets/viewer.js"],
    // Keyless (IP-8): reads only; never approve, deny or cancel.
    ["POST", `/v1/approvals/${v}/approve`],
    ["POST", `/v1/approvals/${v}/deny`],
    ["POST", `/v1/actions/${v}/cancel`],
    ["GET", "/v1/actions?open=0"],
    ["GET", "/v1/actions?"],
    ["GET", "/v1/actions?open=1&x=1"],
    ["POST", "/v1/actions"],
    ["GET", `/v1/approvals/${v}/state?x=1`],
    ["GET", "/v1/approvals/short/state"],
    ["GET", "/v1/security-keys"],
  ] as const) {
    assert.ok(!allowedCall(m, p, true), `${m} ${p}`);
  }
  // Keyless (IP-8): the approval's state while a sign-in waits, and the open actions for banners.
  assert.ok(allowedCall("GET", `/v1/approvals/${v}/state`, false));
  assert.ok(allowedCall("GET", "/v1/actions?open=1", false));
  // IP-9 L7: the full list for the ended-action notices (still GET only, read-only).
  assert.ok(allowedCall("GET", "/v1/actions", false));
});
