# Pinned FIDO MDS signing roots (api.md §20.2)

The MDS BLOB's `x5c` chain must end at one of these. Each file is pinned by the SHA-256 of its DER in
`../mod.rs` (`PINNED_ROOTS`); a mismatch disables MDS.

| File | Subject | Validity | SHA-256 (DER) |
|---|---|---|---|
| `globalsign-root-r46.der` | `C=BE, O=GlobalSign nv-sa, CN=GlobalSign Root R46` | 2019-03-20 – 2046-03-20 | `4fa3126d8d3a11d1c4855a4f807cbad6cf919d3a5a88b03bea2c6372d93c40c9` |
| `globalsign-root-r3.der` | `OU=GlobalSign Root CA - R3, O=GlobalSign, CN=GlobalSign` | 2009-03-18 – 2029-03-18 | `cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b` |

Provenance: downloaded 2026-11-25 from GlobalSign over HTTPS
(`https://secure.globalsign.com/cacert/rootr46.crt`, `…/root-r3.crt`); the fingerprints match
Debian's `ca-certificates` copies (`/etc/ssl/certs/GlobalSign_Root_R46.pem`,
`GlobalSign_Root_CA_-_R3.pem`). R46 is the root FIDO documents; the live BLOB's `x5c` (2026-11-25)
ends with R46 cross-signed by R3, so both are accepted, as `fido-mds` does. These are certificates
only, no FIDO metadata (D86: no MDS data in any build).
