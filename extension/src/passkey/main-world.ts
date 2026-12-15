// MAIN-world passkey shim (`passkey-main.js`, content script with `world: "MAIN"`, `document_start`,
// every https frame; PLAN §4 "Passkeys (D5b)", TM-R26). Wraps `navigator.credentials.create/get` for
// `publicKey` requests and asks the extension (through the isolated content script) to answer them.
//
// - The channel to the isolated script is a `MessageChannel` port it hands over once, at
//   document_start, in a message whose `source` must be this window; the handover never carries data,
//   and this listener runs first (capture, registered before any page script) and stops the event, so
//   page listeners never see the port. Requests and answers go over the port only.
// - The options are read once at entry into a frozen copy (serialize.ts snapshots, review P4C-1): the
//   JSON for the extension and the browser's own call on the native fallback both come from it, so
//   page getters can't change a value later and can't tell whether anyone looked again. Everything security-relevant (the frame's origin, the top origin, the RP ID check) is
//   decided by the worker and the core from browser data, not from anything here: this code runs in
//   the page's realm and the page can tamper with it, which only spoils its own request.
// - Anything we don't answer goes to the browser's own implementation (`conditional` / `silent`
//   mediation, no channel, options we can't serialise, the extension saying "native"): non-WebAuthn
//   requests with the page's arguments, WebAuthn ones with the frozen copy (`publicKey`, `mediation`,
//   `signal`; other top-level members of a mixed request are dropped).
// - On the vault server's own origin (`serverOrigin`, the build's API base) nothing is wrapped at all
//   (lead, 2026-11-18): the web viewer's security key (D5a) is the browser's, and the page sees the
//   browser's own functions. The isolated script hands over no port there and the worker refuses too.

import { BUILD } from "../shared/config.js";
import { isServerOrigin } from "../shared/server-origin.js";
import { PORT_MARKER, type PasskeyOp, type ShimReply, parseShimReply } from "./protocol.js";
import { creationOptionsToJSON, credentialFromJSON, requestOptionsToJSON, snapshotCreation, snapshotRequest } from "./serialize.js";

(() => {
  const g = globalThis as typeof globalThis & {
    CredentialsContainer?: { prototype: CredentialsContainer };
    PublicKeyCredential?: { prototype: object };
    AuthenticatorAttestationResponse?: { prototype: object };
    AuthenticatorAssertionResponse?: { prototype: object };
  };
  // The vault server's own pages: untouched (read before any page script runs).
  if (isServerOrigin(BUILD, window.location.origin)) return;
  const container = g.CredentialsContainer?.prototype;
  if (!container || !g.PublicKeyCredential || !g.AuthenticatorAttestationResponse || !g.AuthenticatorAssertionResponse) return;
  const protos = {
    credential: g.PublicKeyCredential.prototype,
    attestation: g.AuthenticatorAttestationResponse.prototype,
    assertion: g.AuthenticatorAssertionResponse.prototype,
  };
  // Captured before page scripts run.
  const apply = Reflect.apply;
  const DomException = DOMException;
  const PromiseCtor = Promise;
  const origCreate = container.create;
  const origGet = container.get;
  const addListener = EventTarget.prototype.addEventListener;
  const removeListener = EventTarget.prototype.removeEventListener;
  const win = window;

  let port: MessagePort | null = null;
  const pending = new Map<number, (r: ShimReply) => void>();
  let nextId = 1;

  const onHandover = (e: MessageEvent): void => {
    if (port !== null || e.source !== win || e.data !== PORT_MARKER || e.ports.length !== 1) return;
    e.stopImmediatePropagation();
    const p = e.ports[0]!;
    port = p;
    p.onmessage = (m: MessageEvent) => {
      const r = parseShimReply(m.data);
      if (!r) return;
      const done = pending.get(r.id);
      if (done) {
        pending.delete(r.id);
        done(r);
      }
    };
    apply(removeListener, win, ["message", onHandover, true]);
  };
  apply(addListener, win, ["message", onHandover, true]);

  function wrap(op: PasskeyOp, orig: Function) {
    return function (this: unknown, options?: unknown): Promise<Credential | null> {
      const native = (opts: unknown): Promise<Credential | null> => apply(orig, this, [opts]) as Promise<Credential | null>;
      let json: string;
      let signal: AbortSignal | undefined;
      // The frozen copy (review P4C-1): every path after this point, including the browser's own
      // call, gets it instead of the page's object.
      let frozen: Record<string, unknown>;
      try {
        if (port === null || typeof options !== "object" || options === null) return native(options);
        const o = options as Record<string, unknown>;
        const pk = o["publicKey"];
        // Not a WebAuthn request (password, federated, …): the browser's, untouched.
        if (pk === undefined || pk === null) return native(options);
        const m = o["mediation"];
        const mediation = m === undefined ? undefined : String(m);
        const s = o["signal"];
        frozen = { publicKey: pk };
        if (mediation !== undefined) frozen["mediation"] = mediation;
        if (s !== undefined) frozen["signal"] = s;
        // Autofill-UI (`conditional`) and no-UI (`silent`) requests stay with the browser, which then
        // reads `publicKey` itself, once.
        if (mediation === "conditional" || mediation === "silent") return native(frozen);
        signal = s instanceof AbortSignal ? s : undefined;
        if (signal?.aborted) return native(frozen);
        frozen["publicKey"] = op === "create" ? snapshotCreation(pk) : snapshotRequest(pk);
      } catch (e) {
        // A getter threw or the dictionary is malformed: the error the browser would give too.
        return PromiseCtor.reject(e);
      }
      try {
        json = op === "create" ? creationOptionsToJSON(frozen["publicKey"]) : requestOptionsToJSON(frozen["publicKey"]);
      } catch {
        // Not something we can answer: the browser, with the frozen copy.
        return native(frozen);
      }
      const ch = port;
      const id = nextId++;
      return new PromiseCtor<Credential | null>((resolve, reject) => {
        pending.set(id, (r) => {
          if (r.action === "native") {
            native(frozen).then(resolve, reject);
          } else if (r.action === "credential") {
            try {
              resolve(credentialFromJSON(r.credentialJson, op, protos) as Credential);
            } catch {
              reject(new DomException("The operation either timed out or was not allowed.", "NotAllowedError"));
            }
          } else {
            const msg = r.name === "InvalidStateError" ? "The authenticator already holds a credential for this account." : "The operation either timed out or was not allowed.";
            reject(new DomException(msg, r.name));
          }
        });
        if (signal) {
          const sig = signal;
          apply(addListener, sig, [
            "abort",
            () => {
              if (!pending.delete(id)) return;
              ch.postMessage({ id, abort: true });
              reject(new DomException("The operation was aborted.", "AbortError"));
            },
            { once: true },
          ]);
        }
        ch.postMessage({ id, op, options: json });
      });
    };
  }

  Object.defineProperty(container, "create", { value: wrap("create", origCreate), writable: true, configurable: true, enumerable: true });
  Object.defineProperty(container, "get", { value: wrap("get", origGet), writable: true, configurable: true, enumerable: true });
})();
