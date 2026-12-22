// D65: the worker's vault RPCs mapped onto protocol v2 requests (paired-vault.ts), the stored pairing
// record, and the session state machine's paired transition.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseStoredPairing, storedPairing } from "../../src/background/paired-mode.js";
import { pairedVault } from "../../src/background/paired-vault.js";
import { transition } from "../../src/background/session.js";
import { CodeError } from "../../src/shared/port-rpc.js";
import { VECTORS } from "./nm-vectors.js";

const VID = "dmF1bHQ";
const IID = "aXRlbQ";

function fake(answers: Record<string, unknown>, tabUrl: string | null = "https://login.example.test/") {
  const sent: Array<{ type: string; fields: Record<string, unknown> }> = [];
  const copied: string[] = [];
  return {
    sent,
    copied,
    deps: {
      request: async (type: string, fields: Record<string, unknown>) => {
        sent.push({ type, fields });
        const a = answers[type];
        if (a instanceof Error) throw a;
        return a;
      },
      activeTabUrl: async () => tabUrl,
      copyToClipboard: async (v: string) => {
        copied.push(v);
        return { clearInMs: 30_000 };
      },
    },
  };
}

const MATCH = {
  matches: [{ vault_id: VID, item_id: IID, title: "T", username: "u", tier: "exact_host", flags: {}, has_totp: false, sensitive: false }],
  siblings: [],
  context_warning: null,
};

describe("paired vault mapping (D65)", () => {
  it("match / fill_values: snake_case requests, WASM-shaped results, validated", async () => {
    const f = fake({ match: MATCH, fill_values: { username: "u", password: "synthetic-pw" } });
    const m = await pairedVault(f.deps, "match", { url: "https://login.example.test/", topUrl: null });
    assert.deepEqual(f.sent[0], { type: "match", fields: { url: "https://login.example.test/", top_url: null } });
    assert.equal((m as { matches: unknown[] }).matches.length, 1);
    const v = await pairedVault(f.deps, "fillValues", { vaultId: VID, itemId: IID, url: "https://login.example.test/", topUrl: null, allowSibling: false });
    assert.deepEqual(v, { username: "u", password: "synthetic-pw" });
    assert.deepEqual(f.sent[1]!.fields, { vault_id: VID, item_id: IID, url: "https://login.example.test/", top_url: null, allow_sibling: false });
  });

  it("F1 identifier-only step: the daemon has no such mode, so the worker drops its password", async () => {
    const f = fake({ match: MATCH, fill_values: { username: "u", password: "synthetic-pw" } });
    const v = await pairedVault(f.deps, "fillValues", { vaultId: VID, itemId: IID, url: "https://login.example.test/", topUrl: null, allowSibling: false, usernameOnly: true });
    assert.deepEqual(v, { username: "u", password: null });
    // The daemon request is the unchanged protocol-2 `fill_values`.
    assert.deepEqual(f.sent[0]!.fields, { vault_id: VID, item_id: IID, url: "https://login.example.test/", top_url: null, allow_sibling: false });
    await assert.rejects(pairedVault(f.deps, "fillValues", { vaultId: VID, itemId: IID, url: "https://a.test/", topUrl: null, allowSibling: false, usernameOnly: false }), /bad_request/);
  });

  it("a malformed daemon answer is refused like a malformed WASM output", async () => {
    const f = fake({ match: { matches: "nope" }, fill_values: { username: 1 } });
    await assert.rejects(pairedVault(f.deps, "match", { url: "https://a.test/", topUrl: null }), /bad_daemon_output/);
    await assert.rejects(pairedVault(f.deps, "fillValues", { vaultId: VID, itemId: IID, url: "https://a.test/", topUrl: null, allowSibling: false }), /bad_daemon_output/);
  });

  it("D116 copy: `approve` goes along only when the owner said so", async () => {
    const f = fake({ copy_value: { value: "synthetic-pw" } });
    await pairedVault(f.deps, "copy", { vaultId: VID, itemId: IID, field: "password", approve: true });
    assert.equal(f.sent[0]!.fields["approve"], true);
    await pairedVault(f.deps, "copy", { vaultId: VID, itemId: IID, field: "password" });
    assert.equal("approve" in f.sent[1]!.fields, false);
    await assert.rejects(pairedVault(f.deps, "copy", { vaultId: VID, itemId: IID, field: "password", approve: false }), /bad_request/);
  });

  it("D115 never list: never_save / set_never_save and find_for_save's `never`", async () => {
    const f = fake({ never_save: { never: true }, set_never_save: { changed: true }, find_for_save: { action: "never" } });
    assert.deepEqual(await pairedVault(f.deps, "neverSave", { url: "https://a.test/" }), { never: true });
    assert.deepEqual(await pairedVault(f.deps, "setNeverSave", { url: "https://a.test/", on: true }), { changed: true, deviceState: null });
    assert.deepEqual(f.sent[1], { type: "set_never_save", fields: { url: "https://a.test/", on: true } });
    assert.deepEqual(await pairedVault(f.deps, "findForSave", { url: "https://a.test/", username: "u", password: "p" }), { action: "never" });
    await assert.rejects(pairedVault(fake({ never_save: {} }).deps, "neverSave", { url: "https://a.test/" }), /bad_daemon_output/);
  });

  it("copy: scoped to the active tab's URL, value goes to the clipboard, not back to the popup", async () => {
    const f = fake({ copy_value: { value: "synthetic-pw" } });
    const r = await pairedVault(f.deps, "copy", { vaultId: VID, itemId: IID, field: "password" });
    assert.deepEqual(r, { clearInMs: 30_000 });
    assert.deepEqual(f.copied, ["synthetic-pw"]);
    assert.deepEqual(f.sent[0]!.fields, { vault_id: VID, item_id: IID, field: "password", url: "https://login.example.test/", top_url: null });
    const g = fake({ copy_value: new CodeError("origin_mismatch") });
    await assert.rejects(pairedVault(g.deps, "copy", { vaultId: VID, itemId: IID, field: "password" }), /origin_mismatch/);
    assert.deepEqual(g.copied, []);
    const h = fake({}, null);
    await assert.rejects(pairedVault(h.deps, "copy", { vaultId: VID, itemId: IID, field: "password" }), /no_tab_url/);
    assert.deepEqual(h.sent, []);
  });

  it("manual fill and reauth aren't available paired; nothing reaches the daemon", async () => {
    const f = fake({});
    await assert.rejects(pairedVault(f.deps, "manualFillValues", { vaultId: VID, itemId: IID, url: "https://a.test/", topUrl: null }), /origin_mismatch/);
    await assert.rejects(pairedVault(f.deps, "reauthenticate", { vaultId: VID, itemId: IID, mp: [1] }), /not_available_paired/);
    await assert.rejects(pairedVault(f.deps, "signOut", {}), /not_available_paired/);
    assert.deepEqual(f.sent, []);
  });

  it("totp: the popup's for the tab, the fill's for its frame", async () => {
    const code = { code: "123456", period: 30, remaining_s: 10 };
    const f = fake({ totp: code });
    assert.deepEqual(await pairedVault(f.deps, "totp", { vaultId: VID, itemId: IID }), code);
    assert.equal(f.sent[0]!.fields["url"], "https://login.example.test/");
    await pairedVault(f.deps, "totpFor", { vaultId: VID, itemId: IID, url: "https://frame.example.test/", topUrl: "https://login.example.test/" });
    assert.deepEqual(f.sent[1]!.fields, { vault_id: VID, item_id: IID, url: "https://frame.example.test/", top_url: "https://login.example.test/" });
  });

  it("save: the decision's `sensitive` is dropped (the daemon prompts), results carry no device state", async () => {
    const f = fake({ find_for_save: { action: "update", vault_id: VID, item_id: IID, sensitive: true }, save_login: { item_id: IID }, update_password: {} });
    const d = await pairedVault(f.deps, "findForSave", { url: "https://a.test/", username: "u", password: "p" });
    assert.equal((d as { sensitive: boolean }).sensitive, false);
    assert.deepEqual(await pairedVault(f.deps, "saveLogin", { url: "https://a.test/", username: "u", password: "p", title: null, vaultId: null }), { item: { item_id: IID }, deviceState: null });
    assert.deepEqual(f.sent[1]!.fields, { url: "https://a.test/", username: "u", password: "p", title: null, vault_id: null });
    assert.deepEqual(await pairedVault(f.deps, "updatePassword", { vaultId: VID, itemId: IID, url: "https://a.test/", password: "p" }), { deviceState: null });
  });

  it("passkeys: no mp on the wire, uv on every use whatever the page asks (C2)", async () => {
    const f = fake({ passkey_get: { credential_json: '{"id":"x"}' }, passkey_create_prepare: null, passkey_create_commit: { credential: {} } });
    const opts = JSON.stringify({ challenge: "AA", rpId: "a.test", userVerification: "required" });
    const g = await pairedVault(f.deps, "passkeyGet", {
      optionsJson: opts,
      vaultId: VID,
      itemId: IID,
      credentialId: "Y3JlZA",
      frameUrl: "https://a.test/",
      topUrl: null,
      ancestors: [],
      mp: "ignored",
    });
    assert.deepEqual(g, { credentialJson: '{"id":"x"}' });
    assert.equal(f.sent[0]!.fields["uv"], true);
    assert.ok(!("mp" in f.sent[0]!.fields));
    await pairedVault(f.deps, "passkeyCreatePrepare", {
      optionsJson: JSON.stringify({ authenticatorSelection: { userVerification: "preferred" } }),
      frameUrl: "https://a.test/",
      topUrl: null,
      ancestors: [],
      mp: null,
      vaultId: null,
      requestId: "a".repeat(32),
    });
    assert.equal(f.sent[1]!.fields["uv"], true, "verified although the page only prefers UV");
    assert.deepEqual(await pairedVault(f.deps, "passkeyCreateCommit", { requestId: "a".repeat(32) }), { result: { credential: {} }, deviceState: null });
  });
});

describe("stored pairing", () => {
  it("round-trips and refuses malformed records", () => {
    const p = { pairingId: new Uint8Array(Buffer.from(VECTORS.pairing.pairing_id, "base64url")), daemonKey: new Uint8Array(Buffer.from(VECTORS.keys.daemon.public_key, "base64url")), label: "Edge on Linux" };
    const s = storedPairing(p);
    assert.deepEqual(parseStoredPairing(s), p);
    assert.equal(parseStoredPairing({ ...s, extra: 1 }), null);
    assert.equal(parseStoredPairing({ ...s, daemonKey: VECTORS.pairing.pairing_id }), null);
    assert.equal(parseStoredPairing({ ...s, label: "" }), null);
  });
});

describe("session: paired transition", () => {
  it("locked → unlocked by the daemon; not from other states", () => {
    const e = { type: "paired_unlocked", label: "Edge on Linux", now: 5 } as const;
    assert.deepEqual(transition({ name: "locked", reason: null }, e, true), { name: "unlocked", username: "Edge on Linux", since: 5 });
    assert.equal(transition({ name: "no_device" }, e, true), null);
    assert.equal(transition({ name: "unlocking" }, e, true), null);
    assert.deepEqual(transition({ name: "unlocked", username: "x", since: 1 }, { type: "lock", reason: "unpaired" }, false), { name: "no_device" });
  });
});
