# Vendored: 2fa.directory site list (vault health "missing 2FA", PLAN §4, owner answer Q3 2026-11-18)

- Source: https://api.2fa.directory/v4/all.json, generated from https://github.com/2factorauth/twofactorauth
  (master at `9b39477ccf259f022f694b4f14ed79c529b1039d`, 2026-10-24). Fetched 2026-11-18.
- Raw file sha256 `07f0d10c72ce77d86656e2401103e39292e7cc0138c465de865883a5c1f21e36` (3371 entries; not committed).
- Derived `two_factor_sites.txt` (sha256 `67c645187a24c86771c8d37f87fde04ffe94c73a4bef51b7c71f36b1a213f3a5`): one domain per line, sorted, the entries whose `methods`
  include `totp` or `u2f` (the 2FA the vault can hold: a TOTP seed in the item, or a security key/passkey).
  SMS-, e-mail-, call- and custom-app-only sites are left out (choice made, owner to confirm).
  Filter: `sorted(k for k, v in d.items() if {"totp", "u2f"} & set(v.get("methods", [])))`.
- Licence: MIT (`LICENSE.md`, upstream copy), GPL-3.0-or-later compatible (D17).
- Never fetched at runtime. Update = re-run the filter on a newer snapshot, update this file and the sha256 test.
