# FIDO MDS3 fixture: **test data only**

Captured once from `https://mds3.fidoalliance.org/` on **2026-11-25 21:26:36 UTC** (HTTP `Date`),
for `tests/mds_ip2b.rs` (orchestrator decision 2026-11-25: a real BLOB as a test fixture). It is
**never loaded at runtime**: the server ships no BLOB and no fallback (D86, api.md §20.2); it only
uses what `pvault-admin mds fetch` / `import` verified and stored.

| File | What | SHA-256 |
|---|---|---|
| `blob-2026-11-25.jwt.gz` | the BLOB (`gzip -9 -n`; uncompressed SHA-256 `249feb898909acb807bb035641bea72b159900d9385f13bcad5a08f8d5691710`, 11 365 407 B, `no` as printed by the test) | `b21c08fef7004e39db7ad7a5717f53239d5893490321e2f211a54237564efddc` |
| `rootr46.crl` | GlobalSign Root R46 CRL (valid 2026-10-07 → 2027-01-15) | `16736ee5acdb8f200195025c4ef7c55a73b70f34a85a995ee9a1152c60cbbe62` |
| `gsgccr46evtlsca2025.crl` | GlobalSign GCC R46 EV TLS CA 2025 CRL (2026-11-25 → 2026-12-02) | `d2fff2e73e202014e271e0ec10a7a1269462b6a8329787fab08b85c4a8fc57d2` |
| `root-r3.crl` | GlobalSign Root CA R3 CRL (not on this chain; a CRL that matches no certificate) | `90a6036552a89c71b29eff88f6e1dd87c1bc79cdb3b036074aa04155b386617f` |

The chain (inspected 2026-12): leaf subject CN and SAN DNS `mds.fidoalliance.org` (EV) → GlobalSign
GCC R46 EV TLS CA 2025 → GlobalSign Root R46. The verifier pins the leaf name (IP-9 review M2,
`mds::is_mds_signer`; `real_blob_signer_is_pinned` checks it against this fixture), not the
year-named intermediate.

The tests verify at the capture time, so the fixture keeps working after the CRLs and the leaf
(`mds.fidoalliance.org`, until 2027-03-08) expire. The BLOB is the FIDO Alliance's, under its MDS
terms; it is in the repository for testing the verifier only.
