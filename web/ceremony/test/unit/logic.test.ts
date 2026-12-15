import assert from "node:assert/strict";
import { test } from "node:test";
import {
  afterSuccess,
  apiErrorText,
  b64urlDecode,
  b64urlEncode,
  callbackUrl,
  creationOptionsFromJSON,
  credentialToJSON,
  type CredentialLike,
  describe,
  ownRegistration,
  parseApiError,
  parseCeremony,
  parseFragment,
  parseRegistered,
  requestOptionsFromJSON,
  webauthnErrorText,
} from "../../src/logic.js";

const ID = "AAECAwQFBgcICQoLDA0ODw"; // 16 bytes 0x00..0x0f

const buf = (...b: number[]): ArrayBuffer => new Uint8Array(b).buffer;

test("base64url round trip, strict", () => {
  for (const n of [0, 1, 2, 3, 16, 31, 32, 33]) {
    const b = new Uint8Array(n).map((_, i) => (i * 37 + 250) & 0xff);
    const s = b64urlEncode(b);
    assert.match(s, /^[A-Za-z0-9_-]*$/);
    assert.deepEqual(b64urlDecode(s), b);
  }
  assert.equal(b64urlDecode("AA=="), null, "padding refused");
  assert.equal(b64urlDecode("A+/="), null, "standard alphabet refused");
  assert.equal(b64urlDecode("AB"), null, "non-canonical tail refused");
  assert.equal(b64urlDecode("A"), null);
});

test("fragment: only #id=<16-byte base64url>", () => {
  assert.equal(parseFragment(`#id=${ID}`), ID);
  assert.equal(parseFragment(`id=${ID}`), ID);
  assert.equal(parseFragment(`#id=${ID}&x=1`), ID, "other parameters are ignored");
  for (const bad of ["", "#", "#id=", `#id=${ID}A`, `#id=${ID.slice(1)}`, `#id=${ID}&id=${ID}`, "#id=AAECAwQFBgcICQoLDA0OD+", `#ID=${ID}`, "#id=AAECAwQFBgcICQoLDA0ODx"]) {
    assert.equal(parseFragment(bad), null, bad);
  }
});

test("callback URL carries only the id", () => {
  assert.equal(callbackUrl(ID), `pvault-auth://ceremony-done?id=${ID}`);
  assert.throws(() => callbackUrl("x&secret=1"));
});

test("afterSuccess: registrations wait for the user, assertions return", () => {
  assert.equal(afterSuccess("key_add"), "confirm");
  assert.equal(afterSuccess("signup_register"), "confirm");
  assert.equal(afterSuccess("enrol"), "redirect");
  assert.equal(afterSuccess("stepup"), "redirect");
  assert.equal(afterSuccess("login"), "redirect");
});

test("parseCeremony: the GET /v1/ceremonies/{id} shape", () => {
  const c = parseCeremony({
    ceremony_id: ID,
    kind: "enrol",
    purpose: null,
    device_name: "Pixel 9",
    platform: "android",
    fingerprint: "1a2b 3c4d 5e6f 7a8b",
    options: { challenge: "AAAA", rpId: "vault.example.com" },
    expires_at: 1_700_000_000_000,
    satisfied: false,
    registered: null,
    future_field: 1,
  });
  assert.ok(c);
  assert.equal(c.kind, "enrol");
  assert.equal(c.fingerprint, "1a2b 3c4d 5e6f 7a8b");
  assert.equal(c.registered, null);
  const r = parseCeremony({
    kind: "key_add",
    options: {},
    expires_at: 1,
    satisfied: true,
    registered: { credential_id: "AQID", credential_fingerprint: "0000 1111 2222 3333", aaguid: "x", model: "YubiKey 5 NFC" },
  });
  assert.equal(r?.registered?.model, "YubiKey 5 NFC");
  assert.equal(parseCeremony({ kind: "nope", options: {}, expires_at: 1, satisfied: false }), null);
  assert.equal(parseCeremony({ kind: "enrol", options: null, expires_at: 1, satisfied: false }), null);
  assert.equal(parseCeremony("x"), null);
});

test("describe names the step-up purpose", () => {
  assert.match(describe({ kind: "stepup", purpose: "revoke" }).what, /sign out another device/);
  assert.match(describe({ kind: "stepup", purpose: "unknown" }).what, /confirm an action/);
  assert.equal(describe({ kind: "enrol", purpose: null }).title, "Add a new device");
});

test("creation options: binary members decoded, the rest passed through", () => {
  const json = {
    rp: { id: "vault.example.com", name: "vault.example.com" },
    user: { id: ID, name: "owner", displayName: "owner" },
    challenge: "AQIDBA",
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    timeout: 300000,
    attestation: "direct",
    excludeCredentials: [{ type: "public-key", id: "BQYH", transports: ["usb"] }],
    authenticatorSelection: { authenticatorAttachment: "cross-platform", residentKey: "discouraged", userVerification: "required" },
    hints: ["security-key"],
    extensions: { credentialProtectionPolicy: "userVerificationRequired", enforceCredentialProtectionPolicy: true, credProps: true },
  };
  const o = creationOptionsFromJSON(json);
  assert.deepEqual([...new Uint8Array(o.challenge as ArrayBuffer)], [1, 2, 3, 4]);
  assert.deepEqual([...new Uint8Array(o.user.id as ArrayBuffer)], [...Array(16).keys()]);
  assert.deepEqual([...new Uint8Array(o.excludeCredentials?.[0]?.id as ArrayBuffer)], [5, 6, 7]);
  assert.deepEqual(o.excludeCredentials?.[0]?.transports, ["usb"]);
  assert.equal(o.authenticatorSelection?.userVerification, "required");
  assert.deepEqual((o as unknown as { hints: string[] }).hints, ["security-key"]);
  assert.deepEqual(o.extensions, json.extensions);
  assert.equal(o.user.name, "owner");
  assert.throws(() => creationOptionsFromJSON({ ...json, challenge: "a+b" }));
  assert.throws(() => creationOptionsFromJSON({ ...json, user: "x" }));
});

test("request options: challenge and allowCredentials decoded", () => {
  const o = requestOptionsFromJSON({
    challenge: "AQID",
    rpId: "vault.example.com",
    allowCredentials: [{ type: "public-key", id: "CAkK" }],
    userVerification: "required",
    hints: ["security-key"],
    timeout: 300000,
  });
  assert.deepEqual([...new Uint8Array(o.challenge as ArrayBuffer)], [1, 2, 3]);
  assert.deepEqual([...new Uint8Array(o.allowCredentials?.[0]?.id as ArrayBuffer)], [8, 9, 10]);
  assert.equal(o.userVerification, "required");
  assert.equal(o.rpId, "vault.example.com");
  const none = requestOptionsFromJSON({ challenge: "AQID" });
  assert.equal("allowCredentials" in none, false);
});

test("credential toJSON: assertion", () => {
  const c: CredentialLike = {
    id: "AQI",
    rawId: buf(1, 2),
    type: "public-key",
    authenticatorAttachment: "cross-platform",
    response: { clientDataJSON: buf(123, 125), authenticatorData: buf(9), signature: buf(7, 7), userHandle: buf(0) },
    getClientExtensionResults: () => ({}),
  };
  assert.deepEqual(credentialToJSON(c), {
    id: "AQI",
    rawId: "AQI",
    type: "public-key",
    authenticatorAttachment: "cross-platform",
    response: { clientDataJSON: "e30", authenticatorData: "CQ", signature: "Bwc", userHandle: "AA" },
    clientExtensionResults: {},
  });
});

test("credential toJSON: attestation, with extension outputs", () => {
  const c: CredentialLike = {
    id: "AQI",
    rawId: buf(1, 2),
    type: "public-key",
    authenticatorAttachment: null,
    response: { clientDataJSON: buf(123, 125), attestationObject: buf(0xa0), getTransports: () => ["usb", "nfc"] },
    getClientExtensionResults: () => ({ credProps: { rk: false }, hmacCreateSecret: true, prf: { results: { first: new Uint8Array([1]) } } }),
  };
  assert.deepEqual(credentialToJSON(c), {
    id: "AQI",
    rawId: "AQI",
    type: "public-key",
    response: { clientDataJSON: "e30", attestationObject: "oA", transports: ["usb", "nfc"] },
    clientExtensionResults: { credProps: { rk: false }, hmacCreateSecret: true, prf: { results: { first: "AQ" } } },
  });
});

test("API errors map to clear, final-or-retry texts", () => {
  const e = (status: number, code: string | null, reason?: string, retry?: number) =>
    apiErrorText(parseApiError(status, code === null ? null : { error: { code, message: "x", retry_after_s: retry ?? null, details: reason ? { reason } : {} } }));
  assert.equal(e(410, "ceremony_expired").final, true);
  assert.match(e(410, "ceremony_expired").text, /expired/);
  assert.equal(e(404, "not_found").final, true);
  assert.equal(e(400, "bad_request").final, true);
  const w = e(422, "webauthn_failed", "not_allowed_authenticator");
  assert.equal(w.final, false);
  assert.match(w.text, /YubiKey 5/);
  assert.match(e(422, "webauthn_failed", "something_new").text, /wasn't accepted/);
  // api.md §20.1 MDS refusals (IP-8) and §20.2's 503 before a verified list exists.
  assert.match(e(422, "webauthn_failed", "not_certified").text, /isn't FIDO certified/);
  assert.match(e(422, "webauthn_failed", "compromised_model").text, /known security problem/);
  const m = e(503, "mds_unavailable");
  assert.equal(m.final, false);
  assert.match(m.text, /can't check security key models/);
  assert.match(e(429, "rate_limited", undefined, 42).text, /42 seconds/);
  assert.equal(e(404, null).final, true, "status fallback without a body");
  assert.equal(e(500, null).final, false);
});

test("WebAuthn errors map by DOMException name", () => {
  assert.match(webauthnErrorText("NotAllowedError", false), /Cancelled/);
  assert.match(webauthnErrorText("InvalidStateError", true), /already registered/);
  assert.match(webauthnErrorText("Whatever", false), /failed/);
});

test("ownRegistration: only the key this page's create() returned (review P78G-1)", () => {
  const reg = parseRegistered({ credential_id: "AQID", credential_fingerprint: "1a2b 3c4d 5e6f 7a8b", aaguid: "x", model: "YubiKey 5" });
  assert.ok(reg);
  assert.equal(ownRegistration(reg, "AQID"), reg);
  assert.equal(ownRegistration(reg, "AQIE"), null, "another key answered");
  assert.equal(ownRegistration(reg, "AQI"), null, "a prefix is not the same id");
  assert.equal(ownRegistration(null, "AQID"), null, "no registered key named");
  assert.equal(ownRegistration(reg, ""), null, "no own id");
  const padded = parseRegistered({ credential_id: "AQID=", credential_fingerprint: "f", model: "m" });
  assert.equal(ownRegistration(padded, "AQID"), null, "only the canonical form matches");
});
