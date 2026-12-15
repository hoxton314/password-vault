// Parsers for the binding's JSON output (src/shared/vault-types.ts), against the shapes
// crates/pvault-wasm/src/client/view.rs actually emits (found by the real-server e2e tests: siblings
// have no `tier`, rows carry `sensitive`, siblings `stored_host`).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseMatchResult } from "../../src/shared/vault-types.js";

const flags = { insecure_page: false, cross_origin_frame: false, copy_only: false, app_unpinned: false, non_unique_host: true, possibly_framed: false };
const VID = "17WtCaMQRIOF_vboG2-flQ";
const IID = "AAAAAAAAAAAAAAAAAAAAAA";

describe("parseMatchResult", () => {
  it("accepts siblings without a tier and keeps sensitive / stored_host", () => {
    const r = parseMatchResult(
      JSON.stringify({
        matches: [{ vault_id: VID, item_id: IID, title: "A", username: "a", tier: "host", flags, has_totp: true, sensitive: true }],
        siblings: [{ vault_id: VID, item_id: IID, title: "B", username: null, flags, has_totp: false, sensitive: false, stored_host: "shop.example.test" }],
        context_warning: null,
      }),
    );
    assert.ok(r);
    assert.equal(r.matches[0]!.tier, "host");
    assert.equal(r.matches[0]!.sensitive, true);
    assert.equal(r.matches[0]!.stored_host, null);
    assert.equal(r.siblings[0]!.tier, null);
    assert.equal(r.siblings[0]!.stored_host, "shop.example.test");
  });

  it("still rejects wrong types", () => {
    const bad = (row: Record<string, unknown>) =>
      parseMatchResult(JSON.stringify({ matches: [{ vault_id: VID, item_id: IID, title: "A", username: null, flags, has_totp: false, ...row }], siblings: [], context_warning: null }));
    assert.equal(bad({ tier: 3 }), null);
    assert.equal(bad({ sensitive: "yes" }), null);
    assert.equal(bad({ stored_host: 1 }), null);
  });
});
