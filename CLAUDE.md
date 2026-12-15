# password-vault — notes for coding agents and contributors

Read `docs/PLAN.md` first: decisions (§1), design (§2–5), phases and how to orchestrate them (§6), and the
questions still open (§7). The specifications are in `docs/spec/` (start at `docs/spec/README.md`). Code follows the
spec; a needed spec change is agreed first and recorded in the spec file.

- The numbered decisions (D1, D2, …) in `docs/PLAN.md` §1 were made by the project owner. Don't
  reopen them; raise a concern and ask.
- **Never make your own design decisions where the spec or PLAN already says how something works.** If
  the spec's way is hard, slow, blocked or seems wrong, or you lack the information to decide: **ask**
  (an agent asks the session that orchestrates it and waits for that piece; don't build an alternative
  meanwhile; a contributor asks in the issue or pull request). "Deferred" means not built, never
  replaced by something else. A `SPEC-DEVIATION:` needs that OK first, not after. Choices the spec
  genuinely leaves open are listed in the pull request as "choice made, to confirm".
- All crypto, matching and vault logic lives in `crates/pvault-core`. Clients never reimplement it.
- No home-made cryptography. Known primitives from maintained crates, with test vectors.
- Never commit secrets, real passwords, exported CSVs, signing keys, database files or machine-local
  configuration (`local.env`, `deploy/profile.env`, `deploy/host.env`, `CLAUDE.local.md` are
  gitignored). Test data is synthetic, and examples use placeholders (`vault.example.com`,
  `100.64.0.10`, `alice@example.com`).
- Never log or print secret values, in code or in a session. An agent helping with password rotation must
  not be given plaintext passwords (PLAN §4, "Import and rotation").
- The server's address is compiled into every client from the deployment profile
  (`deploy/profile.env`, see `docs/SELF-HOSTING.md`); never hard-code a host name or address in code.
- Rust comes from `rust-toolchain.toml` (with `wasm32-unknown-unknown`, clippy, rustfmt); Node is 20.
  A cargo target dir is 5–10 GB: with several parallel agents, give each its own `CARGO_TARGET_DIR`
  and delete it when the work is merged. CI (`.github/workflows/`) is the gate before merging.
- Root steps go into a rerunnable script under `deploy/` (or `scripts/`) for a human to run; an agent
  session doesn't use sudo.
- With parallel sessions or agents: one writer per top-level directory; reviews by a fresh, read-only agent.
- Keep `docs/PLAN.md` current.
- Machine-specific notes for your own setup (where things are built, which hosts to use) go into a
  gitignored `CLAUDE.local.md` next to this file; it is optional.
