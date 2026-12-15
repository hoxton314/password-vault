// Usage: node scripts/gen-nm-vectors.mjs <out.json> [<reuse.json>]
// Generates the D65 native-messaging v2 / v2.1 / v2.2 test vectors (independent of the extension's TS code).
// With <reuse.json>, its keys, ids and nonces are kept (so earlier vectors stay valid) and only the
// v2.1 pairing fields (ext pair nonce, commit, code, `paired` signature) and v2.2's code 2 are added
// (or recomputed: they are deterministic); else all is fresh.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const b64u = (b) => Buffer.from(b).toString("base64url");
const unb64u = (s) => Buffer.from(s, "base64url");
const rawPub = (k) => {
  const jwk = k.export({ format: "jwk" });
  return Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
};
function crock(buf) {
  const A = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  let bits = "";
  for (const b of buf) bits += b.toString(2).padStart(8, "0");
  // Standard Crockford: the last group is zero-padded to 5 bits.
  bits = bits.padEnd(Math.ceil(bits.length / 5) * 5, "0");
  let out = "";
  for (let i = 0; i + 5 <= bits.length; i += 5) out += A[parseInt(bits.slice(i, i + 5), 2)];
  return out;
}
const lbl = (s, ...parts) => Buffer.concat([Buffer.from(s, "utf8"), Buffer.from([0]), ...parts]);
const sha = (b) => createHash("sha256").update(b).digest();

// Review D65D-1: the only labels the daemon accepts in `pair_begin` (exactly "<browser> on <system>").
const BROWSERS = ["Edge", "Chrome", "Chromium", "Brave"];
const SYSTEMS = ["Linux", "Windows", "macOS", "ChromeOS"];
const PAIR_LABELS = {
  description:
    "Review D65D-1: pair_begin's label must be exactly \"<browser> on <system>\" with browser in {Edge, Chrome, Chromium, Brave} and system in {Linux, Windows, macOS, ChromeOS}; anything else is bad_request. `valid` is the whole set.",
  valid: BROWSERS.flatMap((b) => SYSTEMS.map((o) => `${b} on ${o}`)),
  invalid: [
    "",
    "Edge",
    "Chrome on this computer",
    "edge on linux",
    " Edge on Linux",
    "Edge on Linux ",
    "Edge  on Linux",
    "Edge on Linux on Linux",
    "Firefox on Linux",
    "Code for your browser: 554SGJ",
    "Edge on \u202eLinux",
    "\uff25dge on Linux",
    "Edge on Linux\u0000",
  ],
};
// Review D65D-3: a typed code in canonical form, ASCII only (spaces and hyphens dropped, upper case,
// O -> 0, I/L -> 1); any other character means no match (null).
const CODE_NORMALISE = {
  description:
    "Review D65D-3: typed code -> canonical form (or null = no match). ASCII only: ' ' and '-' are dropped, letters upper-cased, O -> 0, I and L -> 1; any character other than an ASCII letter, digit, space or hyphen gives null.",
  cases: [
    { typed: "abc123", canonical: "ABC123" },
    { typed: " ab-c o1 l", canonical: "ABC011" },
    { typed: "ABC 123", canonical: "ABC123" },
    { typed: "a-b-c-1-2-3", canonical: "ABC123" },
    { typed: "oOiIlL", canonical: "001111" },
    { typed: "uU", canonical: "UU" },
    { typed: "", canonical: "" },
    { typed: "\tABC123", canonical: null },
    { typed: "ABC123\n", canonical: null },
    { typed: "ABC123\u00a0", canonical: null },
    { typed: "\ufeffABC123", canonical: null },
    { typed: "\u00dfABC12", canonical: null },
    { typed: "\u0131BC123", canonical: null },
    { typed: "\u017fBC123", canonical: null },
    { typed: "\uff21BC123", canonical: null },
    { typed: "ABC\u2014123", canonical: null },
    { typed: "AB_C123", canonical: null },
  ],
};

const reuse = process.argv[3] ? JSON.parse(readFileSync(process.argv[3], "utf8")) : null;
const pair = (name) => {
  if (!reuse) return generateKeyPairSync("ec", { namedCurve: "P-256" });
  const privateKey = createPrivateKey({ key: unb64u(reuse.keys[name].private_key_pkcs8), format: "der", type: "pkcs8" });
  return { privateKey, publicKey: createPublicKey(privateKey) };
};
const d = pair("daemon");
const e = pair("extension");
const other = pair("unrelated");
const daemonKey = rawPub(d.publicKey);
const extKey = rawPub(e.publicKey);
const pairingId = reuse ? unb64u(reuse.pairing.pairing_id) : randomBytes(16);
const pairNonce = reuse ? unb64u(reuse.pairing.daemon_nonce) : randomBytes(32);
const extNonce = reuse ? unb64u(reuse.auth.ext_nonce) : randomBytes(32);
const daemonNonce = reuse ? unb64u(reuse.auth.daemon_nonce) : randomBytes(32);
const pairExtNonce = reuse?.pairing_v21 ? unb64u(reuse.pairing_v21.ext_nonce) : randomBytes(32);

// v2 (superseded for pairing by v2.1; the auth vectors are unchanged).
const pairInput = lbl("pvault/v1/nm-pair", extKey, daemonKey, pairingId, pairNonce);
const pairDigest = sha(pairInput);
const code = crock(pairDigest).slice(0, 6);
// v2.1: commit-then-reveal, the code covers ext_nonce, `paired` is signed by the daemon.
const commitInput = lbl("pvault/v1/nm-pair-commit", pairExtNonce);
const commit = sha(commitInput);
const pairInput21 = lbl("pvault/v1/nm-pair", extKey, daemonKey, pairingId, pairNonce, pairExtNonce);
const pairDigest21 = sha(pairInput21);
const code21 = crock(pairDigest21).slice(0, 6);
const pairedMsg = lbl("pvault/v1/nm-paired", extKey, daemonKey, pairingId, pairNonce, pairExtNonce);
// v2.2: code 2, shown by the daemon after the touch and typed into the extension (same fields as code 1).
const code2Input = lbl("pvault/v1/nm-pair-d2e", extKey, daemonKey, pairingId, pairNonce, pairExtNonce);
const code2Digest = sha(code2Input);
const code2 = crock(code2Digest).slice(0, 6);

const authDaemon = lbl("pvault/v1/nm-auth/daemon", pairingId, extNonce, daemonNonce);
const authExt = lbl("pvault/v1/nm-auth/ext", pairingId, extNonce, daemonNonce);
const sigOpts = (key) => ({ key, dsaEncoding: "ieee-p1363" });
const daemonSig = reuse ? unb64u(reuse.auth.daemon_sig) : sign("sha256", authDaemon, sigOpts(d.privateKey));
const extSig = reuse ? unb64u(reuse.auth.ext_sig) : sign("sha256", authExt, sigOpts(e.privateKey));
const wrongSig = reuse ? unb64u(reuse.auth.daemon_sig_by_unrelated_key) : sign("sha256", authDaemon, sigOpts(other.privateKey));
const pairedSig = reuse?.pairing_v21 ? unb64u(reuse.pairing_v21.daemon_sig) : sign("sha256", pairedMsg, sigOpts(d.privateKey));
const pairedWrong = reuse?.pairing_v21 ? unb64u(reuse.pairing_v21.daemon_sig_by_unrelated_key) : sign("sha256", pairedMsg, sigOpts(other.privateKey));
for (const [k, m, s, want] of [
  [d.publicKey, authDaemon, daemonSig, true],
  [e.publicKey, authExt, extSig, true],
  [d.publicKey, authDaemon, wrongSig, false],
  [d.publicKey, pairedMsg, pairedSig, true],
  [d.publicKey, pairedMsg, pairedWrong, false],
  [d.publicKey, authDaemon, pairedSig, false],
]) {
  if (verify("sha256", m, sigOpts(k), s) !== want) throw new Error("self-check");
}
const der = (k) => k.export({ format: "der", type: "pkcs8" });

const v = {
  description:
    "D65 native-messaging protocol v2 + v2.1 (commit-then-reveal pairing) test vectors (extension <-> daemon). Generated by the extension agent with Node crypto, independent of either implementation. Binary fields: base64url without padding unless *_hex. Signatures: ECDSA P-256/SHA-256, IEEE P1363 r||s (64 B); ECDSA is randomized, so check that the given signatures VERIFY and that your own signatures verify under the other side; byte strings and the code must match exactly. `pairing` is the superseded v2 code (no ext_nonce); `pairing_v21` is the current pairing (BRIEF-D65 \"Pairing v2.1\").",
  keys: {
    daemon: { private_key_pkcs8: b64u(der(d.privateKey)), public_key: b64u(daemonKey) },
    extension: { private_key_pkcs8: b64u(der(e.privateKey)), public_key: b64u(extKey) },
    unrelated: { private_key_pkcs8: b64u(der(other.privateKey)), public_key: b64u(rawPub(other.publicKey)) },
  },
  pairing: {
    ext_key: b64u(extKey),
    daemon_key: b64u(daemonKey),
    pairing_id: b64u(pairingId),
    daemon_nonce: b64u(pairNonce),
    label: "Edge on Linux",
    code_input_hex: pairInput.toString("hex"),
    code_sha256_hex: pairDigest.toString("hex"),
    code_crockford_base32_full: crock(pairDigest),
    code,
  },
  pairing_v21: {
    ext_key: b64u(extKey),
    daemon_key: b64u(daemonKey),
    pairing_id: b64u(pairingId),
    daemon_nonce: b64u(pairNonce),
    ext_nonce: b64u(pairExtNonce),
    label: "Edge on Linux",
    commit_input_hex: commitInput.toString("hex"),
    commit: b64u(commit),
    commit_hex: commit.toString("hex"),
    code_input_hex: pairInput21.toString("hex"),
    code_sha256_hex: pairDigest21.toString("hex"),
    code_crockford_base32_full: crock(pairDigest21),
    code: code21,
    paired_message_hex: pairedMsg.toString("hex"),
    daemon_sig: b64u(pairedSig),
    daemon_sig_by_unrelated_key: b64u(pairedWrong),
  },
  pairing_v22: {
    description:
      "Pairing v2.2 (BRIEF-D65 \"Pairing v2.2\", review D65C-3): code 2 = the first 6 Crockford base32 characters of SHA-256(\"pvault/v1/nm-pair-d2e\" || 0x00 || ext_key || daemon_key || pairing_id || daemon_nonce || ext_nonce), over pairing_v21's keys, id and nonces. The daemon shows it after the touch; the owner types it into the extension.",
    code2_input_hex: code2Input.toString("hex"),
    code2_sha256_hex: code2Digest.toString("hex"),
    code2_crockford_base32_full: crock(code2Digest),
    code2,
  },
  pair_labels: PAIR_LABELS,
  code_normalise: CODE_NORMALISE,
  auth: {
    pairing_id: b64u(pairingId),
    ext_nonce: b64u(extNonce),
    daemon_nonce: b64u(daemonNonce),
    daemon_message_hex: authDaemon.toString("hex"),
    ext_message_hex: authExt.toString("hex"),
    daemon_sig: b64u(daemonSig),
    ext_sig: b64u(extSig),
    daemon_sig_by_unrelated_key: b64u(wrongSig),
  },
  messages: {
    "hello": { type: "hello", id: 1, protocol: 2 },
    "welcome": { type: "welcome", id: 1, protocol: 2, host_version: "0.1.0", state: "unlocked", daemon_key: b64u(daemonKey) },
    "pair_begin": { type: "pair_begin", id: 2, ext_key: b64u(extKey), label: "Edge on Linux", commit: b64u(commit) },
    "pair_pending": { type: "pair_pending", id: 2, pairing_id: b64u(pairingId), daemon_nonce: b64u(pairNonce) },
    "pair_reveal": { type: "pair_reveal", id: 3, pairing_id: b64u(pairingId), ext_nonce: b64u(pairExtNonce) },
    "pair_reveal_ok": { type: "ok", id: 3 },
    "paired": { type: "paired", id: 2, pairing_id: b64u(pairingId), daemon_sig: b64u(pairedSig) },
    "pair_confirm": { type: "pair_confirm", id: 4, pairing_id: b64u(pairingId) },
    "pair_confirm_ok": { type: "ok", id: 4 },
    "pair_abort": { type: "pair_abort", id: 4, pairing_id: b64u(pairingId) },
    "pair_abort_ok": { type: "ok", id: 4 },
    "pair_refused": { type: "error", id: 2, code: "pair_refused", message: "denied in the desktop app", details: { reason: "denied" } },
    "pair_refused_bad_reveal": { type: "error", id: 2, code: "pair_refused", message: "the revealed nonce does not match the commitment", details: { reason: "bad_reveal" } },
    "auth_begin": { type: "auth_begin", id: 2, pairing_id: b64u(pairingId), ext_nonce: b64u(extNonce) },
    "auth_challenge": { type: "auth_challenge", id: 2, daemon_nonce: b64u(daemonNonce), daemon_sig: b64u(daemonSig) },
    "auth_finish": { type: "auth_finish", id: 3, ext_sig: b64u(extSig) },
    "authenticated": { type: "authenticated", id: 3, state: "unlocked" },
  },
};
writeFileSync(process.argv[2], JSON.stringify(v, null, 2) + "\n");
console.log("code v2.1", code21, "code 2 (v2.2)", code2);
