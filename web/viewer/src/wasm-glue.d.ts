// The part of the wasm-bindgen output (`pvault_wasm.js`, `--target web`, built by build-wasm.sh)
// the viewer uses. build.mjs maps the module name "pvault-wasm-glue" to that file, so the page
// type-checks without the generated code; the signatures follow its pvault_wasm.d.ts (the classes
// WebEnrolment, WebLogin, WebSession of crates/pvault-wasm/src/web/js.rs). Errors are rejected
// promises / thrown Errors whose `message` is a stable code.

declare module "pvault-wasm-glue" {
  /** One API request; rejecting = no response (the binding reports `transport`). Header names lower-case. */
  export type SendFn = (req: {
    method: string;
    path: string;
    headers: [string, string][];
    body: Uint8Array | null;
  }) => Promise<{ status: number; headers: [string, string][]; body: Uint8Array }>;

  /** The device key: a non-extractable WebCrypto key (1 = Ed25519, 2 = ECDSA P-256). */
  export interface DeviceKey {
    alg: 1 | 2;
    publicKey: Uint8Array;
    sign: (message: Uint8Array) => Promise<Uint8Array>;
  }

  export class WebEnrolment {
    private constructor();
    free(): void;
    static begin(
      send: SendFn,
      clientHeader: string,
      username: string,
      mp: Uint8Array,
      deviceName: string,
      previousDeviceState: Uint8Array | null,
      deviceKey: DeviceKey,
    ): Promise<WebEnrolment>;
    /** The ceremony JSON; `""` on a keyless account (an approval instead, below). */
    ceremonyJson(): string;
    fingerprint(): string;
    finish(credentialJson: string): Promise<WebSession>;
    /** A keyless account's approval (crypto §26.4): `{code, expires_at, fingerprint}` JSON, or undefined. */
    approvalJson(): string | undefined;
    /** `waiting`, `approved`, `denied`, `expired`, `used` (poll every 2 s). */
    approvalState(): Promise<string>;
    /** enrol/finish with `approval_id` + first sync, once approved. */
    finishApproved(): Promise<WebSession>;
    cancel(): void;
  }

  export class WebLogin {
    private constructor();
    free(): void;
    static begin(send: SendFn, clientHeader: string, deviceState: Uint8Array, mp: Uint8Array, deviceKey: DeviceKey): Promise<WebLogin>;
    /** The `login` ceremony JSON; `""` on a keyless account (an approval at every sign-in, below). */
    ceremonyJson(): string;
    finish(credentialJson: string): Promise<WebSession>;
    /** A keyless account's approval (crypto §26.4): `{code, expires_at, fingerprint}` JSON, or undefined. */
    approvalJson(): string | undefined;
    /** `waiting`, `approved`, `denied`, `expired`, `used` (poll every 2 s). */
    approvalState(): Promise<string>;
    /** `auth/login` again with `approval_id` (AuthKey and device signature re-sent), once approved. */
    finishApproved(): Promise<WebSession>;
    cancel(): void;
  }

  export class WebSession {
    private constructor();
    free(): void;
    absoluteExpiresAt(): number;
    copyValue(vaultId: string, itemId: string, field: string): string;
    deviceState(): Uint8Array;
    ensureFresh(): Promise<void>;
    item(vaultId: string, itemId: string): string;
    lock(): Promise<void>;
    reauthenticate(vaultId: string, itemId: string, mp: Uint8Array): void;
    search(query: string): string;
    sessionJson(): string;
    signOut(): Promise<void>;
    forgetDevice(): Promise<void>;
    sync(): Promise<string>;
    /** The open delayed actions (api.md §19.2) as a JSON array, read-only; `keyless_not_allowed` in a build without keyless mode. */
    actions(): Promise<string>;
    /** The ended delayed actions still worth a notice (D89; the core's `ended_notices`) as a JSON array, read-only. */
    actionNotices(): Promise<string>;
    tokenExpiresAt(): number;
    /** The account's UI theme (data-model §2.9): "graphite", "signal" or "kreatura". Read-only here. */
    theme(): string | undefined;
    totp(vaultId: string, itemId: string): string;
    /**
     * The codes list (api.md §22, AP-D4), **secrets**: JSON `[{vault_id, item_id, title, issuer, label,
     * digits, period, sensitive, code, remaining_s}]`, TOTP only, sorted by title; a sensitive row has
     * `code: null` (its code via `totp` after `reauthenticate`). Read again when `remaining_s` runs out.
     */
    otpList(): string;
    /** A login's passkeys, read only: JSON `[{credential_id_b64, rp_id, user_name, user_display_name, label, created_at, last_used_at}]`. */
    passkeys(vaultId: string, itemId: string): string;
    username(): string;
    /**
     * A login's icon (data-model §17) as straight-alpha RGBA at its stored size: 64×64 (16384 bytes),
     * or 32×32 (4096 bytes) for a legacy icon, always square; or undefined (none,
     * or stored bytes that fail the core's check). Read-only: the viewer never writes icons.
     */
    itemIcon(vaultId: string, itemId: string): Uint8Array | undefined;
    // ---- pastes (D72 P6: the viewer reads and writes pastes, never items; crates/pvault-wasm
    // src/client/js.rs `paste_methods!`). Content-bearing calls are marked.
    /** JSON `{state: "missing" | "ready" | "needs_reset", paste_root_epoch, user_key_epoch}`. */
    pasteRootStatus(): Promise<string>;
    /** Verifies and opens the paste root, or creates it; the root epoch. Persist the state after. */
    ensurePasteRoot(): Promise<number>;
    /** Resets the paste root (every paste deleted, api §18.3); the new epoch. Persist the state after. */
    resetPasteRoot(): Promise<number>;
    /** JSON `{device_id (this device), devices: [{device_id, name, platform}]}`. */
    pasteDevices(): Promise<string>;
    pasteMaxFileBytes(): Promise<number>;
    /** The server's paste lifetime cap in seconds (`GET /v1/meta`, D90); null = none. */
    pasteMaxLifetimeS(): Promise<number | null>;
    /**
     * Seals a paste; JSON `{paste_id, auto_secret, one_time, lifetime_ms}`. `content` is zeroed once the
     * session is free; on `busy` / `locked` it is left untouched (retry with it, or zero it).
     */
    preparePaste(draftJson: string, content: Uint8Array): string;
    uploadPaste(pasteId: string): Promise<string>;
    /** JSON `{done: false, sent, total}` or `{done: true, paste}`. */
    uploadPasteStep(pasteId: string): Promise<string>;
    /** JSON `{done, received, total}`; once done, `pasteFileTake`. */
    pasteFileStep(pasteId: string, reveal: boolean): Promise<string>;
    /** **Content**: the decrypted bytes of a finished download. */
    pasteFileTake(pasteId: string): Uint8Array;
    dropPasteFile(pasteId: string): boolean;
    dropPreparedPaste(pasteId: string): boolean;
    /** JSON `{seq, device_id, entries: [summary]}`. */
    listPastes(): Promise<string>;
    pasteSeq(): number | undefined;
    openPaste(pasteId: string): Promise<string>;
    /** **A secret**: JSON `{paste_id, text, secret}`; a Secret paste needs `reveal`. */
    pasteText(pasteId: string, reveal: boolean): Promise<string>;
    takePaste(pasteId: string): Promise<string>;
    /** **Content**: a file paste's bytes in one go. */
    pasteFile(pasteId: string, reveal: boolean): Promise<Uint8Array>;
    setPastePinned(pasteId: string, pinned: boolean): Promise<string>;
    /** `lifetimeMs` 60 s – 366 days, or null = never expires. */
    setPasteExpiry(pasteId: string, lifetimeMs: number | null): Promise<string>;
    deletePaste(pasteId: string): Promise<void>;
    /** `text` (UTF-8) is zeroed once the session is free; untouched on `busy` / `locked`. */
    matchesVaultSecret(text: Uint8Array): boolean;
  }

  /** One `/v1/ws` server frame as JSON `{"t":"ready"|"paste"|"vault"|"alive"|"ignored", …}` (never throws). */
  export function parseWsMessage(frame: string): string;

  /** This build's compiled install policy (install-policy §1): `{allow_keyless, …}` JSON. */
  export function compiledPolicyJson(): string;
  /** Server text for display (`pvault_core::text::clean_display_text`, review L6): C0/C1 controls,
   *  bidi controls and zero-width characters removed, a tab or line break turned into a space. */
  export function cleanDisplayText(text: string): string;

  /** A cached theme value, parsed: "graphite", "signal" or "kreatura"; anything else (or undefined) is "graphite". */
  export function themeFromCache(value?: string | null): string;

  export default function init(module_or_path?: { module_or_path: Response | Promise<Response> }): Promise<unknown>;
}
