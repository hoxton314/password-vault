// The D65 protocol v2 / v2.1 / v2.2 vectors (fixtures/nm-vectors.json, scripts/gen-nm-vectors.mjs). Tests run from
// extension/ (npm run test:unit), so the path is relative to it.

import { readFileSync } from "node:fs";

export interface Vectors {
  keys: Record<"daemon" | "extension" | "unrelated", { private_key_pkcs8: string; public_key: string }>;
  pairing: { ext_key: string; daemon_key: string; pairing_id: string; daemon_nonce: string; code_input_hex: string; code_sha256_hex: string; code_crockford_base32_full: string; code: string };
  pairing_v21: {
    ext_key: string;
    daemon_key: string;
    pairing_id: string;
    daemon_nonce: string;
    ext_nonce: string;
    label: string;
    commit_input_hex: string;
    commit: string;
    commit_hex: string;
    code_input_hex: string;
    code_sha256_hex: string;
    code_crockford_base32_full: string;
    code: string;
    paired_message_hex: string;
    daemon_sig: string;
    daemon_sig_by_unrelated_key: string;
  };
  /** Pairing v2.2 (review D65C-3): code 2 over pairing_v21's keys, id and nonces. */
  pairing_v22: { description: string; code2_input_hex: string; code2_sha256_hex: string; code2_crockford_base32_full: string; code2: string };
  /** Review D65D-1: the only labels `pair_begin` may carry. */
  pair_labels: { description: string; valid: string[]; invalid: string[] };
  /** Review D65D-3: typed code → canonical form, or null (no match). */
  code_normalise: { description: string; cases: Array<{ typed: string; canonical: string | null }> };
  auth: { pairing_id: string; ext_nonce: string; daemon_nonce: string; daemon_message_hex: string; ext_message_hex: string; daemon_sig: string; ext_sig: string; daemon_sig_by_unrelated_key: string };
  messages: Record<string, Record<string, unknown>>;
}

export const VECTORS = JSON.parse(readFileSync("test/unit/fixtures/nm-vectors.json", "utf8")) as Vectors;
