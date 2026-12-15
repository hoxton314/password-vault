// A scriptable fake desktop daemon behind the fake native host (native-host.ts) for the D65 e2e tests:
// native-messaging protocol v2 with pairing v2.1 (BRIEF-D65 "Pairing v2.1": commit-then-reveal, a signed
// `paired`) and v2.2 ("Pairing v2.2": `paired` is provisional, the "prompt" shows code 2, `pair_confirm`
// stores, `pair_abort` discards) with a real P-256 daemon key (Node crypto), real signature
// checks of the extension's `ext_sig`, and answers the test sets (pair ok / refusals / locked / values
// / events). The pairing code is computed here independently of the extension's code.

import { type KeyObject, createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";

export interface Conn {
  readonly n: number;
  send(msg: unknown): void;
  close(): void;
}

type Msg = Record<string, unknown>;
/** A handler for a paired request: `{result}` or `{error, reason?}`, or a promise of one (a prompt). */
type Reply = { result: unknown } | { error: string; reason?: string };
export type Answer = (fields: Msg) => Reply | Promise<Reply>;

interface PendingPair {
  readonly conn: Conn;
  readonly id: unknown;
  readonly pairingId: Buffer;
  readonly daemonNonce: Buffer;
  readonly extKey: Buffer;
  readonly label: string;
  readonly commit: Buffer;
  /** Known only after a good `pair_reveal` (v2.1: no prompt before it). */
  code: string | null;
  extNonce: Buffer | null;
  wrong: number;
  /** v2.2: after the owner's code and touch, the code 2 the daemon's prompt shows (`paired` sent). */
  code2: string | null;
}

interface ConnState {
  stage: "new" | "hello" | "challenged" | "authenticated";
  pairingId?: string;
  extNonce?: Buffer;
  daemonNonce?: Buffer;
}

const b64u = (b: Uint8Array): string => Buffer.from(b).toString("base64url");
const fromB64u = (s: unknown): Buffer => Buffer.from(typeof s === "string" ? s : "", "base64url");

function crockford(buf: Uint8Array): string {
  const A = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  let bits = "";
  for (const x of buf) bits += x.toString(2).padStart(8, "0");
  let out = "";
  for (let i = 0; i + 5 <= bits.length; i += 5) out += A[parseInt(bits.slice(i, i + 5), 2)];
  return out;
}

function rawPublic(k: KeyObject): Buffer {
  const j = k.export({ format: "jwk" });
  return Buffer.concat([Buffer.from([4]), Buffer.from(j.x!, "base64url"), Buffer.from(j.y!, "base64url")]);
}

function publicFromRaw(raw: Buffer): KeyObject {
  return createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64u(raw.subarray(1, 33)), y: b64u(raw.subarray(33, 65)) }, format: "jwk" });
}

/** The daemon's pairing labels (pvault_native::ipc::text::pair_label), written out independently. */
const PAIR_LABEL = /^(Edge|Chrome|Chromium|Brave|goon) on (Linux|Windows|macOS|ChromeOS)$/;
const labelled = (label: string, ...parts: Buffer[]): Buffer => Buffer.concat([Buffer.from(label, "utf8"), Buffer.from([0]), ...parts]);

export class FakeDaemon {
  private key = generateKeyPairSync("ec", { namedCurve: "P-256" });
  private readonly other = generateKeyPairSync("ec", { namedCurve: "P-256" });
  daemonKey = rawPublic(this.key.publicKey);
  /** `lock` answers an error (the popup's Lock doesn't reach the daemon, D65B-3). */
  lockFails = false;
  /** false = answer `hello{protocol:2}` with version_mismatch (an old desktop app). */
  v2 = true;
  /**
   * false = the desktop app isn't running: the host answers `hello{2}` with `welcome {daemon_key: null,
   * state: "daemon_unavailable"}` and keeps the port open (crates/pvault-nm-host), as the real one does.
   */
  running = true;
  /** `hello` messages answered while not running (the extension's retries). */
  helloWhileDown = 0;
  unlocked = true;
  /** Item icons: `set_item_icon` requests seen (png base64url), and the RGBA (base64url) `item_icons` serves by item id. */
  setItemIconRequests: Array<{ itemId: string; pageUrl: string; pngB64: string }> = [];
  icons = new Map<string, string>();
  /** Last accepted `set_item_icon` per item (ms), for the 60 s per-item limit. */
  private readonly iconWrites = new Map<string, number>();
  /** The account theme `status` reports and `set_theme` changes (data-model §2.9). */
  theme = "graphite";
  setThemeRequests = 0;
  /** Sign `daemon_sig` with an unrelated key (a fake daemon / tampered relay). */
  tamper = false;
  /** How `paired` is signed: `none` = no daemon_sig, `wrong` = by an unrelated key (v2.1 tests). */
  pairedSig: "ok" | "none" | "wrong" = "ok";
  /**
   * The daemon's pairing cool-down (nm/limit.rs): non-null = every `pair_begin` is refused at once with
   * `pair_refused` / `cooldown`, `retry_after_s` = `retryAfterS` (left out when null).
   */
  pairCooldown: { retryAfterS: number | null } | null = null;
  readonly pairings = new Map<string, { extKey: Buffer; label: string }>();
  readonly answers: Record<string, Answer> = {};
  /** Every message the extension sent, per connection (`n` = connection number). */
  readonly log: Array<{ n: number; msg: Msg }> = [];
  unlockRequests = 0;
  /** `open_app` requests answered (design v3 footer "Open desktop app"). */
  openAppRequests = 0;
  /** Non-null: `open_app` answers this error (`busy`, `unsupported`) instead of `ok`. */
  openAppError: string | null = null;
  /** v2.2: pairings discarded by `pair_abort` (each counts toward the real daemon's limit). */
  aborts = 0;
  pending: PendingPair | null = null;
  private readonly conns = new Map<Conn, ConnState>();

  attach(c: Conn): void {
    this.conns.set(c, { stage: "new" });
  }

  detach(c: Conn): void {
    this.conns.delete(c);
    if (this.pending?.conn === c) this.pending = null;
  }

  authenticated(): Conn[] {
    return [...this.conns].filter(([, s]) => s.stage === "authenticated").map(([c]) => c);
  }

  /** Pushes an event to every authenticated connection. */
  event(event: string, extra: Msg = {}): void {
    for (const c of this.authenticated()) c.send({ type: "event", event, ...extra });
  }

  setUnlocked(v: boolean): void {
    this.unlocked = v;
    this.event(v ? "unlocked" : "locked", v ? {} : { reason: "user" });
  }

  /**
   * The owner types `code` into the pairing prompt and touches the key: a provisional `paired` (v2.2),
   * and the prompt now shows code 2 (`pending.code2`); `pair_confirm` stores the pairing.
   */
  typeCode(code: string): "paired" | "wrong" | "refused" | "none" {
    const p = this.pending;
    if (!p || p.code === null || p.extNonce === null || p.code2 !== null) return "none";
    if (code !== p.code) {
      p.wrong++;
      if (p.wrong >= 3) {
        this.refuse("wrong_code");
        return "refused";
      }
      return "wrong";
    }
    p.code2 = crockford(createHash("sha256").update(labelled("pvault/v1/nm-pair-d2e", p.extKey, this.daemonKey, p.pairingId, p.daemonNonce, p.extNonce)).digest()).slice(0, 6);
    const m = labelled("pvault/v1/nm-paired", p.extKey, this.daemonKey, p.pairingId, p.daemonNonce, p.extNonce);
    const sig = sign("sha256", m, { key: this.pairedSig === "wrong" ? this.other.privateKey : this.key.privateKey, dsaEncoding: "ieee-p1363" });
    p.conn.send({ type: "paired", id: p.id, pairing_id: b64u(p.pairingId), ...(this.pairedSig === "none" ? {} : { daemon_sig: b64u(sig) }) });
    return "paired";
  }

  refuse(reason: string): void {
    const p = this.pending;
    if (!p) throw new Error("no pending pairing");
    this.pending = null;
    p.conn.send({ type: "error", id: p.id, code: "pair_refused", message: `refused: ${reason}`, details: { reason } });
  }

  /** Desktop "Paired browsers → Remove": revoke now, push pairing_removed, close. */
  /** The desktop app's identity key is new (reinstalled / data reset); its pairings are gone. */
  rotateKey(): void {
    this.key = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.daemonKey = rawPublic(this.key.publicKey);
    this.pairings.clear();
  }

  removeAll(): void {
    this.pairings.clear();
    for (const c of this.authenticated()) {
      c.send({ type: "event", event: "pairing_removed" });
      this.conns.set(c, { stage: "new" });
    }
  }

  async waitFor(pred: () => boolean, ms = 15_000, what = "condition"): Promise<void> {
    const end = Date.now() + ms;
    while (!pred()) {
      if (Date.now() > end) throw new Error(`fake daemon: ${what} not met within ${ms} ms`);
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  handle(c: Conn, msg: Msg): void {
    this.log.push({ n: c.n, msg });
    const s = this.conns.get(c);
    if (!s) return;
    const id = msg["id"];
    const error = (code: string, reason?: string): void =>
      c.send({ type: "error", id, code, message: code, ...(reason ? { details: { reason } } : {}) });
    switch (msg["type"]) {
      case "hello":
        if (msg["protocol"] === 1) {
          c.send({ type: "welcome", id, protocol: 1, host_version: "0.0.0-e2e", state: this.unlocked ? "unlocked" : "locked" });
          return;
        }
        if (!this.v2) return error("version_mismatch");
        if (!this.running) {
          this.helloWhileDown++;
          c.send({ type: "welcome", id, protocol: 2, host_version: "0.0.0-e2e", state: "daemon_unavailable", daemon_key: null });
          return;
        }
        s.stage = "hello";
        c.send({ type: "welcome", id, protocol: 2, host_version: "0.0.0-e2e", state: this.unlocked ? "unlocked" : "locked", daemon_key: b64u(this.daemonKey) });
        return;
      case "pair_begin": {
        if (s.stage === "new") return error("not_authenticated");
        if (!this.unlocked) return error("locked");
        if (this.pairCooldown) {
          const r = this.pairCooldown.retryAfterS;
          c.send({ type: "error", id, code: "pair_refused", message: "pairing cool-down", details: { reason: "cooldown", ...(r === null ? {} : { retry_after_s: r }) } });
          return;
        }
        const extKey = fromB64u(msg["ext_key"]);
        if (extKey.length !== 65 || extKey[0] !== 4) return error("bad_request");
        const commit = fromB64u(msg["commit"]);
        if (commit.length !== 32) return error("bad_request");
        // Review D65D-1: like the daemon, only the fixed "<browser> on <system>" labels.
        if (!PAIR_LABEL.test(String(msg["label"] ?? ""))) return error("bad_request");
        const pairingId = randomBytes(16);
        const nonce = randomBytes(32);
        this.pending = { conn: c, id, pairingId, daemonNonce: nonce, extKey, label: String(msg["label"] ?? ""), commit, code: null, extNonce: null, wrong: 0, code2: null };
        c.send({ type: "pair_pending", id, pairing_id: b64u(pairingId), daemon_nonce: b64u(nonce) });
        return;
      }
      case "pair_reveal": {
        const p = this.pending;
        if (!p || p.conn !== c || p.code !== null || fromB64u(msg["pairing_id"]).compare(p.pairingId) !== 0) return error("bad_request");
        const extNonce = fromB64u(msg["ext_nonce"]);
        const want = createHash("sha256").update(labelled("pvault/v1/nm-pair-commit", extNonce)).digest();
        if (extNonce.length !== 32 || want.compare(p.commit) !== 0) {
          // The pending pair_begin answers bad_reveal (BRIEF-D65 v2.1 step 3).
          c.send({ type: "ok", id });
          this.refuse("bad_reveal");
          return;
        }
        const digest = createHash("sha256").update(labelled("pvault/v1/nm-pair", p.extKey, this.daemonKey, p.pairingId, p.daemonNonce, extNonce)).digest();
        p.extNonce = extNonce;
        p.code = crockford(digest).slice(0, 6);
        c.send({ type: "ok", id });
        return;
      }
      case "pair_confirm":
      case "pair_abort": {
        const p = this.pending;
        if (!p || p.conn !== c || fromB64u(msg["pairing_id"]).compare(p.pairingId) !== 0) return error("unknown_pairing");
        if (p.code2 === null) return error("bad_request");
        this.pending = null;
        if (msg["type"] === "pair_confirm") this.pairings.set(b64u(p.pairingId), { extKey: p.extKey, label: p.label });
        else this.aborts++;
        c.send({ type: "ok", id });
        return;
      }
      case "auth_begin": {
        if (s.stage !== "hello") return error("not_authenticated");
        const pid = String(msg["pairing_id"] ?? "");
        if (!this.pairings.has(pid)) return error("not_paired");
        const extNonce = fromB64u(msg["ext_nonce"]);
        if (extNonce.length !== 32) return error("bad_request");
        const daemonNonce = randomBytes(32);
        const m = labelled("pvault/v1/nm-auth/daemon", fromB64u(pid), extNonce, daemonNonce);
        const sig = sign("sha256", m, { key: this.tamper ? this.other.privateKey : this.key.privateKey, dsaEncoding: "ieee-p1363" });
        Object.assign(s, { stage: "challenged", pairingId: pid, extNonce, daemonNonce });
        c.send({ type: "auth_challenge", id, daemon_nonce: b64u(daemonNonce), daemon_sig: b64u(sig) });
        return;
      }
      case "auth_finish": {
        if (s.stage !== "challenged") return error("not_authenticated");
        const p = this.pairings.get(s.pairingId!);
        if (!p) return error("not_paired");
        const m = labelled("pvault/v1/nm-auth/ext", fromB64u(s.pairingId), s.extNonce!, s.daemonNonce!);
        const ok = verify("sha256", m, { key: publicFromRaw(p.extKey), dsaEncoding: "ieee-p1363" }, fromB64u(msg["ext_sig"]));
        if (!ok) {
          error("auth_failed");
          c.close();
          return;
        }
        s.stage = "authenticated";
        c.send({ type: "authenticated", id, state: this.unlocked ? "unlocked" : "locked" });
        return;
      }
      default:
        break;
    }
    if (s.stage !== "authenticated") return error("not_authenticated");
    const type = String(msg["type"]);
    if (type === "status") return c.send({ type: "status", id, state: this.unlocked ? "unlocked" : "locked", theme: this.theme });
    // As the desktop agent's daemon: `{type, id, theme}` → `{type, id, changed}`; unlocked only.
    if (type === "set_theme") {
      this.setThemeRequests++;
      if (Object.keys(msg).some((k) => k !== "type" && k !== "id" && k !== "theme")) return error("bad_request");
      if (msg["theme"] !== "graphite" && msg["theme"] !== "signal" && msg["theme"] !== "kreatura") return error("unknown_value");
      if (!this.unlocked) return error("locked");
      const changed = msg["theme"] !== this.theme;
      this.theme = msg["theme"];
      return c.send({ type: "set_theme", id, changed });
    }
    // Item icons (ICONS brief "Stage 2", "Stage 3"): `set_item_icon` → `{written}`; `item_icons` (≤ 40)
    // → `{icons: [{vault_id, item_id, width, height, rgba}]}` from `this.icons` (base64url RGBA by item
    // id; width = height = sqrt(bytes / 4): 64, or 32 for a legacy icon). Locked: `locked`, as the daemon.
    if (type === "set_item_icon") {
      if (!this.unlocked) return error("locked");
      const png = msg["png"];
      if (typeof png !== "string" || typeof msg["page_url"] !== "string") return error("bad_request");
      // Protocol 2 binary: base64url without padding; the daemon refuses more than 43692 chars (32 KiB).
      if (!/^[A-Za-z0-9_-]+$/.test(png)) return error("bad_request");
      if (png.length > 43692) return error("icon_too_large");
      // As the daemon (icons-desktop 2cd5764): a repeat for the same item within 60 s is refused
      // `icon_rate_limited` before decoding.
      const last = this.iconWrites.get(String(msg["item_id"]));
      if (last !== undefined && Date.now() - last < 60_000) return error("icon_rate_limited");
      this.iconWrites.set(String(msg["item_id"]), Date.now());
      this.setItemIconRequests.push({ itemId: String(msg["item_id"]), pageUrl: msg["page_url"], pngB64: png });
      return c.send({ type: "result", id, result: { written: true } });
    }
    if (type === "item_icons") {
      if (!this.unlocked) return error("locked");
      const items = Array.isArray(msg["items"]) ? (msg["items"] as Array<Record<string, unknown>>) : [];
      if (items.length < 1 || items.length > 40) return error("bad_request");
      const icons = items.flatMap((i) => {
        const rgba = this.icons.get(String(i["item_id"]));
        if (!rgba) return [];
        const side = Math.round(Math.sqrt(Buffer.from(rgba, "base64url").length / 4));
        return [{ vault_id: i["vault_id"], item_id: i["item_id"], width: side, height: side, rgba }];
      });
      return c.send({ type: "result", id, result: { icons } });
    }
    if (type === "unlock_request") {
      this.unlockRequests++;
      return c.send({ type: "ok", id });
    }
    // Like crates/pvault-daemon nm: `open_app` takes no fields, answers `ok`, works while locked; a
    // second one within 2 s is `busy`, no tray launcher is `unsupported`.
    if (type === "open_app") {
      if (Object.keys(msg).some((k) => k !== "type" && k !== "id")) return error("bad_request");
      if (this.openAppError) return error(this.openAppError);
      this.openAppRequests++;
      return c.send({ type: "ok", id });
    }
    if (type === "lock") {
      if (this.lockFails) return error("internal");
      c.send({ type: "ok", id });
      this.setUnlocked(false);
      return;
    }
    if (!this.unlocked) return error("locked");
    const a = this.answers[type];
    if (!a) return error("not_implemented");
    const fields: Msg = { ...msg };
    delete fields["type"];
    delete fields["id"];
    void Promise.resolve(a(fields)).then((r) => {
      if ("error" in r) return error(r.error, r.reason);
      // The real daemon answers `copy_value` with the bare value string (crates/pvault-daemon nm).
      const result = type === "copy_value" && typeof r.result === "object" && r.result !== null && "value" in r.result ? (r.result as { value: unknown }).value : r.result;
      c.send({ type: "result", id, result });
    });
  }
}
