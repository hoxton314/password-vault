// D65 native-messaging protocol v2: byte strings, pairing code and validators against the fixed
// vectors in fixtures/nm-vectors.json (generated independently by scripts/gen-nm-vectors.mjs with
// Node crypto; the daemon side checks the same file).

import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, verify as nodeVerify } from "node:crypto";
import { describe, it } from "node:test";
import {
  authDaemonMessage,
  authExtMessage,
  crockford32,
  fixedBytes,
  codeEq,
  normaliseCode,
  pairCode2Input,
  pairCodeInput,
  pairCommit,
  pairRefusalCode,
  pairedMessage,
  pairingCode,
  pairingCode2,
  parseHostMessage,
  publicKeyBytes,
} from "../../src/shared/nm-protocol.js";
import { errorText, pairCooldownText } from "../../src/shared/dom.js";
import { VECTORS } from "./nm-vectors.js";

const b = (s: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(s, "base64url"));
const hex = (x: Uint8Array): string => Buffer.from(x).toString("hex");
const u = (x: Uint8Array): string => Buffer.from(x).toString("base64url");

describe("nm protocol v2 byte strings (vectors)", () => {
  const p = VECTORS.pairing_v21;
  const a = VECTORS.auth;

  it("v2.1 pairing: commit, code input, digest and code (the code covers ext_nonce)", async () => {
    assert.equal(hex(await pairCommit(b(p.ext_nonce))), p.commit_hex);
    assert.equal(u(await pairCommit(b(p.ext_nonce))), p.commit);
    const input = pairCodeInput(b(p.ext_key), b(p.daemon_key), b(p.pairing_id), b(p.daemon_nonce), b(p.ext_nonce));
    assert.equal(hex(input), p.code_input_hex);
    assert.equal(crockford32(new Uint8Array(Buffer.from(p.code_sha256_hex, "hex"))), p.code_crockford_base32_full);
    assert.equal(await pairingCode(b(p.ext_key), b(p.daemon_key), b(p.pairing_id), b(p.daemon_nonce), b(p.ext_nonce)), p.code);
    assert.match(p.code, /^[0-9A-HJKMNP-TV-Z]{6}$/);
    // The v2 code (no ext_nonce) is a different one.
    assert.notEqual(p.code, VECTORS.pairing.code);
  });

  it("v2.2 code 2: input, digest and code (same fields as the code, its own label)", async () => {
    const q = VECTORS.pairing_v22;
    const input = pairCode2Input(b(p.ext_key), b(p.daemon_key), b(p.pairing_id), b(p.daemon_nonce), b(p.ext_nonce));
    assert.equal(hex(input), q.code2_input_hex);
    assert.equal(hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(input)))), q.code2_sha256_hex);
    assert.equal(crockford32(new Uint8Array(Buffer.from(q.code2_sha256_hex, "hex"))), q.code2_crockford_base32_full);
    assert.equal(await pairingCode2(b(p.ext_key), b(p.daemon_key), b(p.pairing_id), b(p.daemon_nonce), b(p.ext_nonce)), q.code2);
    assert.notEqual(q.code2, p.code);
    assert.deepEqual(VECTORS.messages["pair_confirm"], { type: "pair_confirm", id: 4, pairing_id: p.pairing_id });
    assert.deepEqual(VECTORS.messages["pair_abort"], { type: "pair_abort", id: 4, pairing_id: p.pairing_id });
  });

  it("v2.2 typed codes: normalised like the daemon's, compared in full", () => {
    assert.equal(normaliseCode(" ab-c o1 l"), "ABC011");
    // Review D65D-3: the same cases the daemon's normalise_code is tested against; ASCII only.
    assert.ok(VECTORS.code_normalise.cases.length >= 10);
    for (const c of VECTORS.code_normalise.cases) assert.equal(normaliseCode(c.typed), c.canonical, JSON.stringify(c.typed));
    assert.ok(codeEq("ABC011", "ABC011"));
    assert.equal(codeEq("ABC011", "ABC012"), false);
    assert.equal(codeEq("ABC01", "ABC011"), false);
  });

  it("v2.1 `paired` message and its daemon signature", async () => {
    const m = pairedMessage(b(p.ext_key), b(p.daemon_key), b(p.pairing_id), b(p.daemon_nonce), b(p.ext_nonce));
    assert.equal(hex(m), p.paired_message_hex);
    const k = await crypto.subtle.importKey("raw", b(p.daemon_key), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const alg = { name: "ECDSA", hash: "SHA-256" };
    const mm = new Uint8Array(m);
    assert.ok(await crypto.subtle.verify(alg, k, b(p.daemon_sig), mm));
    assert.equal(await crypto.subtle.verify(alg, k, b(p.daemon_sig_by_unrelated_key), mm), false);
    // Domain separation: the auth signature is not a `paired` signature.
    assert.equal(await crypto.subtle.verify(alg, k, b(a.daemon_sig), mm), false);
  });

  it("auth messages", () => {
    assert.equal(hex(authDaemonMessage(b(a.pairing_id), b(a.ext_nonce), b(a.daemon_nonce))), a.daemon_message_hex);
    assert.equal(hex(authExtMessage(b(a.pairing_id), b(a.ext_nonce), b(a.daemon_nonce))), a.ext_message_hex);
  });

  it("refuses wrong field lengths", () => {
    assert.throws(() => authDaemonMessage(new Uint8Array(15), b(a.ext_nonce), b(a.daemon_nonce)), /bad_field_length/);
    assert.throws(() => pairCodeInput(new Uint8Array(33), b(p.daemon_key), b(p.pairing_id), b(p.daemon_nonce), b(p.ext_nonce)), /bad_field_length/);
    assert.throws(() => pairCodeInput(b(p.ext_key), b(p.daemon_key), b(p.pairing_id), b(p.daemon_nonce), new Uint8Array(31)), /bad_field_length/);
  });

  it("the vector signatures verify (P1363) with Node and WebCrypto, the unrelated one doesn't", async () => {
    const dPub = createPublicKey(createPrivateKey({ key: Buffer.from(VECTORS.keys.daemon.private_key_pkcs8, "base64url"), format: "der", type: "pkcs8" }));
    const msg = new Uint8Array(Buffer.from(a.daemon_message_hex, "hex"));
    assert.ok(nodeVerify("sha256", msg, { key: dPub, dsaEncoding: "ieee-p1363" }, b(a.daemon_sig)));
    const k = await crypto.subtle.importKey("raw", b(VECTORS.keys.daemon.public_key), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const alg = { name: "ECDSA", hash: "SHA-256" };
    assert.ok(await crypto.subtle.verify(alg, k, b(a.daemon_sig), msg));
    assert.equal(await crypto.subtle.verify(alg, k, b(a.daemon_sig_by_unrelated_key), msg), false);
    const e = await crypto.subtle.importKey("raw", b(VECTORS.keys.extension.public_key), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    assert.ok(await crypto.subtle.verify(alg, e, b(a.ext_sig), new Uint8Array(Buffer.from(a.ext_message_hex, "hex"))));
  });

  it("crockford base32", () => {
    assert.equal(crockford32(new Uint8Array([0, 0, 0, 0, 0])), "00000000");
    assert.equal(crockford32(new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff])), "ZZZZZZZZ");
    assert.equal(crockford32(new Uint8Array([0x08])), "10"); // 00001 000(00)
  });
});

describe("nm protocol v2 validators", () => {
  const m = VECTORS.messages;

  it("parses the vector messages", () => {
    const w = parseHostMessage(m["welcome"]);
    assert.equal(w.kind, "welcome");
    assert.ok(w.kind === "welcome" && w.protocol === 2 && w.daemonKey?.length === 65);
    assert.equal(parseHostMessage(m["pair_pending"]).kind, "pair_pending");
    const pd = parseHostMessage(m["paired"]);
    assert.ok(pd.kind === "paired" && pd.daemonSig?.length === 64, "v2.1 `paired` carries the daemon's signature");
    const unsigned = parseHostMessage({ type: "paired", id: 2, pairing_id: VECTORS.pairing.pairing_id });
    assert.ok(unsigned.kind === "paired" && unsigned.daemonSig === null, "parsed, with no signature (then refused)");
    const br = parseHostMessage(m["pair_refused_bad_reveal"]);
    assert.ok(br.kind === "error" && pairRefusalCode(br.reason) === "pair_refused_bad_reveal");
    assert.equal(parseHostMessage(m["pair_reveal_ok"]).kind, "response");
    assert.equal(parseHostMessage(m["auth_challenge"]).kind, "auth_challenge");
    assert.equal(parseHostMessage(m["authenticated"]).kind, "authenticated");
    const r = parseHostMessage(m["pair_refused"]);
    assert.ok(r.kind === "error" && r.code === "pair_refused" && r.reason === "denied");
  });

  it("refuses malformed binary fields", () => {
    assert.equal(parseHostMessage({ ...m["auth_challenge"], daemon_sig: "AAAA" }).kind, "other");
    assert.equal(parseHostMessage({ ...m["pair_pending"], pairing_id: `${m["pair_pending"]!["pairing_id"]}=` }).kind, "other");
    assert.equal(parseHostMessage({ ...m["welcome"], daemon_key: "AA" }).kind, "other");
    // A compressed or non-SEC1 key is refused.
    const k = b(VECTORS.keys.daemon.public_key);
    k[0] = 0x02;
    assert.equal(publicKeyBytes(Buffer.from(k).toString("base64url")), null);
    assert.equal(fixedBytes("a+b/", 3), null);
  });

  it("plain answers carry `result` or their other fields", () => {
    assert.deepEqual(parseHostMessage({ type: "result", id: 7, result: { matches: [] } }), { kind: "response", id: 7, payload: { matches: [] } });
    assert.deepEqual(parseHostMessage({ type: "status", id: 8, state: "locked" }), { kind: "response", id: 8, payload: { state: "locked" } });
    assert.deepEqual(parseHostMessage({ type: "ok", id: 9 }), { kind: "response", id: 9, payload: {} });
    assert.equal(parseHostMessage({ type: "result", result: 1 }).kind, "other");
  });

  it("events", () => {
    assert.deepEqual(parseHostMessage({ type: "event", event: "pairing_removed" }), { kind: "event", event: "pairing_removed", state: null });
    assert.equal(parseHostMessage({ type: "event", event: "weird" }).kind, "other");
  });

  it("the pairing cool-down: reason `cooldown` with `retry_after_s` kept next to it", () => {
    const c = parseHostMessage({ type: "error", id: 2, code: "pair_refused", message: "x", details: { reason: "cooldown", retry_after_s: 300 } });
    assert.deepEqual(c, { kind: "error", id: 2, code: "pair_refused", reason: "cooldown", retryAfterS: 300 });
    assert.equal(pairRefusalCode("cooldown"), "pair_refused_cooldown");
    const none = parseHostMessage({ type: "error", id: 2, code: "pair_refused", message: "x", details: { reason: "cooldown" } });
    assert.ok(none.kind === "error" && none.reason === "cooldown" && none.retryAfterS === null);
    // Not a whole, bounded number of seconds: dropped, the refusal stays.
    for (const bad of [-1, 1.5, "300", null, 86_401]) {
      const x = parseHostMessage({ type: "error", id: 2, code: "pair_refused", details: { reason: "cooldown", retry_after_s: bad } });
      assert.ok(x.kind === "error" && x.reason === "cooldown" && x.retryAfterS === null, String(bad));
    }
    const other = parseHostMessage(m["pair_refused"]);
    assert.ok(other.kind === "error" && other.retryAfterS === null);
  });

  it("the pairing cool-down's text: whole minutes, rounded up, at least 1", () => {
    assert.equal(pairCooldownText(300), "Too many pairing attempts; try again in 5 min");
    assert.equal(pairCooldownText(299), "Too many pairing attempts; try again in 5 min");
    assert.equal(pairCooldownText(301), "Too many pairing attempts; try again in 6 min");
    assert.equal(pairCooldownText(60), "Too many pairing attempts; try again in 1 min");
    assert.equal(pairCooldownText(1), "Too many pairing attempts; try again in 1 min");
    assert.equal(pairCooldownText(0), "Too many pairing attempts; try again in 1 min");
    assert.equal(pairCooldownText(null), "Too many pairing attempts; try again later.");
    assert.equal(pairCooldownText(undefined), "Too many pairing attempts; try again later.");
    assert.equal(errorText("pair_refused_cooldown"), "Too many pairing attempts; try again later.");
  });

  it("refusal codes", () => {
    assert.equal(pairRefusalCode("no_touch"), "pair_refused_no_touch");
    assert.equal(pairRefusalCode("something"), "pair_refused");
    assert.equal(pairRefusalCode(null), "pair_refused");
  });
});
