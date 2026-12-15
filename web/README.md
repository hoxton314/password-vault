# web

The static web app served by `pvault-server` at `https://vault.example.com` (api.md §1.10), baked
into the server image (TM-R12). Vanilla TypeScript (D10), crypto from `pvault-core` as WASM.

| Path | What |
|---|---|
| [`viewer/`](viewer/README.md) | `/`: the web viewer (Phase 5, D38: quick lookup, read and copy; D43: master password + YubiKey at every sign-in) |
| [`ceremony/`](ceremony/README.md) | `/ceremony`: the WebAuthn handoff page for Android and the iOS fallback (api.md §4.5) |
| `shared/` | System C v2 tokens, the self-hosted `@font-face` rules, and the build helpers both pages use (`build-helpers.mjs`: hashes, SRI, fonts) |
| `bench/` | the `/bench` Argon2id page (OPEN-1 measurements; not served by the server) |

Both pages build reproducibly into hashed assets with SRI, refuse HTML sinks and inline styles, and
load nothing from another origin. `deploy/Containerfile` builds both into `/usr/share/pvault/web`.
