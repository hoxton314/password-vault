import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { b64ToBytes, b64UrlToBytes, bytesToB64, bytesToB64Url } from "../../src/shared/b64.js";
import { assertionToJSON, parseCeremony, requestOptionsFromJSON } from "../../src/shared/webauthn-json.js";

function ab(bytes: number[]): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

describe("base64", () => {
  it("round-trips every length and matches Node's encoder", () => {
    for (let n = 0; n < 70; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + n) & 255);
      assert.equal(bytesToB64(b), Buffer.from(b).toString("base64"));
      assert.equal(bytesToB64Url(b), Buffer.from(b).toString("base64url"));
      assert.deepEqual(b64ToBytes(bytesToB64(b)), b);
      assert.deepEqual(b64UrlToBytes(bytesToB64Url(b)), b);
    }
  });
  it("refuses garbage", () => {
    assert.throws(() => b64ToBytes("a"));
    assert.throws(() => b64ToBytes("ab$d"));
    assert.throws(() => b64UrlToBytes("ab+d"));
  });
});

describe("requestOptionsFromJSON", () => {
  it("decodes the binary members and keeps the rest", () => {
    const o = requestOptionsFromJSON({
      challenge: "AAECAw",
      timeout: 300000,
      rpId: "vault.example.com",
      allowCredentials: [{ type: "public-key", id: "_-8", transports: ["usb", "nfc"] }],
      userVerification: "required",
      hints: ["security-key"],
      extensions: { uvm: true },
    });
    assert.deepEqual(new Uint8Array(o.challenge as ArrayBuffer), new Uint8Array([0, 1, 2, 3]));
    assert.equal(o.rpId, "vault.example.com");
    assert.equal(o.userVerification, "required");
    assert.equal(o.timeout, 300000);
    const c = o.allowCredentials![0]!;
    assert.deepEqual(new Uint8Array(c.id as ArrayBuffer), new Uint8Array([0xff, 0xef]));
    assert.deepEqual(c.transports, ["usb", "nfc"]);
    assert.deepEqual((o as { hints?: string[] }).hints, ["security-key"]);
    assert.deepEqual(o.extensions, { uvm: true });
  });
});

describe("assertionToJSON", () => {
  it("encodes an assertion like PublicKeyCredential.toJSON()", () => {
    const j = assertionToJSON({
      id: "AQI",
      rawId: ab([1, 2]),
      type: "public-key",
      authenticatorAttachment: "cross-platform",
      response: { clientDataJSON: ab([123, 125]), authenticatorData: ab([9]), signature: ab([250, 251]), userHandle: ab([7, 7]) },
      getClientExtensionResults: () => ({}),
    });
    assert.deepEqual(j, {
      id: "AQI",
      rawId: "AQI",
      type: "public-key",
      authenticatorAttachment: "cross-platform",
      response: { clientDataJSON: "e30", authenticatorData: "CQ", signature: "-vs", userHandle: "Bwc" },
      clientExtensionResults: {},
    });
  });
  it("omits a null userHandle", () => {
    const j = assertionToJSON({
      id: "AQ",
      rawId: ab([1]),
      type: "public-key",
      response: { clientDataJSON: ab([]), authenticatorData: ab([]), signature: ab([]), userHandle: null },
      getClientExtensionResults: () => ({ uvm: [] }),
    });
    assert.equal("userHandle" in (j["response"] as object), false);
    assert.equal("authenticatorAttachment" in j, false);
  });
});

describe("parseCeremony", () => {
  const options = { challenge: "AAECAw", rpId: "vault.example.com", allowCredentials: [{ type: "public-key", id: "AQ" }] };
  it("accepts options as the publicKey member or wrapped", () => {
    const a = parseCeremony(JSON.stringify({ ceremony_id: "c1", kind: "enrol_device", options, expires_at: 1 }));
    assert.equal(a?.ceremonyId, "c1");
    assert.equal(a?.options.challenge, "AAECAw");
    const b = parseCeremony(JSON.stringify({ ceremony_id: "c1", kind: "enrol_device", options: { publicKey: options } }));
    assert.equal(b?.options.rpId, "vault.example.com");
  });
  it("refuses malformed ceremonies", () => {
    assert.equal(parseCeremony("not json"), null);
    assert.equal(parseCeremony(JSON.stringify({ kind: "x", options })), null);
    assert.equal(parseCeremony(JSON.stringify({ ceremony_id: "c", kind: "x", options: {} })), null);
    assert.equal(parseCeremony(JSON.stringify({ ceremony_id: "c", kind: "x", options: { ...options, allowCredentials: [{}] } })), null);
  });
});
