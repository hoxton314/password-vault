# Phase 0 — decisions for the owner

Collected by the orchestrating session from the spec documents. Each item names where it comes from.

**Answered by the owner on 2026-11-12; recorded as D26–D55 in `docs/PLAN.md` §1.** Summary:

| Item | Answer | D | Item | Answer | D |
|---|---|---|---|---|---|
| A1 | whois shim | D26 | B8 | defaults accepted | D39 |
| A2 | unix socket | D27 | B9 | test in the iOS phase | D40 |
| A3 | handoff mode | D28 | B10 | one-time token | D41 |
| A4 | **development-signed iOS builds** (not the Safari sheet) | D29 | B11 | YubiKey step-up | D42 |
| A5 | counts as RAM | D30 | B12 | YubiKey every web sign-in | D43 |
| A6 | persist KdfParams + HWM | D31 | B13 | accepted | D44 |
| B1 | **split only, no pepper** | D32 | B14 | allowed | D45 |
| B2 | **≥ 80 bits** | D33 | B15 | touch + Hyprland permissions | D46 |
| B3 | 24 h cool-down | D34 | B16 | explicit device list | D47 |
| B4 | X-Wing | D35 | B17 | separate OS user | D48 |
| B5 | UI policy | D36 | B18 | copy-only, per-item allow | D49 |
| B6 | **credentials also in Google + Apple password managers; no CLI reader** | D37 | B19 | queue first, agent later | D50 |
| B7 | **native apps manage, extension is the daily driver, web app is a viewer** | D38 | — | build order: desktop first | D51 |

Follow-up questions from the revision pass (2026-11-12): YubiKey PIN **required** (D52); no touch for rotation
fills you start (D53); sign-out needs no YubiKey (D54); **Mac mini trusted, phone network-paired, weekly
re-install over Wi-Fi** (D55).

Phase 1 follow-up (2026-11-12): the MP strength rule was refined after `zxcvbn` turned out to cap at
about 10^19 guesses: EFF words + the rest ≥ 80 bits, or a pattern-free random string with length ×
log2(classes) ≥ 80 bits (D56).

Phase 2 (2026-11-13): `webauthn-rs` with scoped dependency-policy exceptions (D57); all YubiKey 5
series allowed (D58).

Bold = differs from the recommendation; the specs must be revised to match. C2, C3, C7 and the tailscaled
socket mode went to separate the server sessions on 2026-11-12.

## A. Changes to how an existing decision is implemented

| # | Decision | Proposal | Source |
|---|---|---|---|
| A1 | D23 "container gets read access to the tailscaled socket" | A `:ro` mount restricts nothing (verified): a uid-0 container gets full write access, including Funnel. Instead: a host-side **whois shim** (stdlib Python, own socket, one route) and the server checks `login`, `tagged=false`, `self=false`. Same check, safer plumbing. | research/tailscale-gate.md, TM-R11 |
| A2 | §5 "listens on 127.0.0.1:3460" | Caddy → server over a **unix socket**. A loopback TCP port can be reached by any host process and by podman-bridge containers (coworkers' CI jobs), which could also forge the forwarded peer header. | TM-R9, tailscale-gate.md |
| A3 | D12 "agent never sees secrets" | Holds only for a cooperative agent **without page-scripting tools**; a hijacked agent that can run page JS can read a filled field (detectable, not preventable). Choose: accept with the mitigations in rotation-agent.md, or **handoff mode** (agent navigates, you press fill). Unattended agent mode is ruled out either way. | rotation-agent.md C1–C2 |
| A4 | D14 TestFlight + D5a YubiKey on iOS | Native security-key prompt needs Apple's CDN to fetch the association file, which can't reach the tailnet. With TestFlight, the YubiKey step is a **Safari sheet** (ASWebAuthenticationSession). Native prompts would need a public static host. Recommend: accept the sheet; prototype it in Phase 3. | research/client-platforms.md |
| A5 | D3 "RAM only" in the extension | An MV3 service worker dies after ~30 s idle, so the unlocked session must live in `chrome.storage.session` (in-memory, cleared on browser exit, never written to disk). Confirm this counts as RAM. | research/client-platforms.md |
| A6 | D20 on-device metadata | Remembered `KdfParams` and the manifest high-water mark (`HWM`) must persist on each device to stop downgrade and rollback. Neither is secret. Confirm D20 covers them. | crypto.md C6 |

## B. New choices

| # | Question | Recommendation | Source |
|---|---|---|---|
| B1 | D19 auth-key split vs OPAQUE | Review (CR-22): **keep the split**, and add a server-side pepper key kept out of backups (wraps `bundle_kek`, peppers `AuthHash`), which gives OPAQUE's main benefit (stolen backups don't allow offline MP guessing) more cheaply. | crypto.md C1–C2 |
| B2 | Minimum master-password strength | Enforce ≥ 70 bits (threat model and review agree). | TM-R15, crypto OPEN-2 |
| B3 | Recovery cool-down | The kit is a full takeover token. Add a cancellable 24 h delay with Pushover alerts before a recovery takes effect? | TM OPEN-2, C1; crypto C3 |
| B4 | Post-quantum / harvest-now | Either a symmetric self-grant (`UserSymKey`), or hybrid HPKE with X-Wing (ML-KEM + X25519), which `hpke` 0.14+ already ships (review CR-23). Recommend X-Wing: one mechanism that also covers sharing later. | crypto.md C4 |
| B5 | D24 sensitive entries | UI policy enforced by the core/daemon, not cryptography. Accept? | crypto.md C7, TM-R37 |
| B6 | Bootstrap lock-out (D3) | Keep Tailscale/Google, Cloudflare, router and the server sudo credentials on paper too. Optional offline break-glass reader for backups in the CLI. | TM C2, OPEN-6 |
| B8 | URL-matching defaults | https logins never offered on http pages; `host` ignores the port except on loopback (pick `host+port` to separate services on one host); imported `www.` entries will show as "sibling" once per site until you tap "Also use on this host". Accept? | url-matching.md concerns 3, 5, 6 |
| B9 | iOS QuickType bar | iOS, not our matcher, chooses what the QuickType bar suggests, probably by domain, which could break D7 on that surface. Verify early in Phase 7; stop registering identities if iOS is broader than our rule. | url-matching.md concern 1 |
| B7 | Web app trusts server code | Review CR-1: the extension **cannot** verify the bundle the page actually runs in MV3. Recommend: the **extension page is the daily vault UI** on desktop (same code as the web app, shipped inside the extension); the hosted web app stays for first-run, recovery and devices without the extension, with a warning that it trusts the server. | TM 4.1, TM-R7 |

| B10 | Sign-up lock | Sign-up needs a one-time token the deploy script writes to a root-only file (`sudo cat`); after the first account, creation is closed for good. | api.md concern 1 |
| B11 | Device key without user presence | A stolen or copied device key (e.g. a key file on the desktop readable by any alice process) can open sessions, and, per review CR-5, **revoke all other devices and block recovery**. Recommend: device ops that revoke, cancel recovery or change keys need a YubiKey step-up; bind the device key to biometrics where the platform allows. | api.md concern 2 |
| B12 | Web sign-in friction | The web app asks for a YubiKey at every sign-in; extension and native apps don't. | api.md concern 4 |
| B13 | Extra server-visible metadata | Reboot times (`boot_marker`), unlock times, Tailscale node per request, attachment downloads, HIBP batch timing; device names and YubiKey nicknames are plaintext. Accept? | api.md concerns 5, 10 |
| B14 | iOS identity store | Registering passkeys for the QuickType bar puts credential ids and user handles on the device, beyond the letter of D20 (site + username). Allow? | api.md concern 9 |

| B15 | Approvals on Linux | Review DC-4: on Hyprland any program running as you can focus an approval prompt and press Enter. Recommend: keyring, ssh-agent and rotation approvals need a fingerprint or YubiKey touch, and Hyprland's `ecosystem:enforce_permissions` on. |
| B16 | Which devices pass the gate | Review DC-2: "any device on my Tailscale login" includes the Mac (runs coworker CI as alice), a smart-home hub, the KVM appliance, Windows, the desktop. Recommend: an explicit list of vault-client devices in both Caddy and the server. |
| B17 | Rotation agent isolation | Review DC-5 (adds to A3): Claude Code has a shell, so it could approve its own fills or patch the extension. Recommend: the agent runs as a separate OS user with its own browser profile, never the vault's profile. |
| B18 | Cross-origin frames | Review DC-13: url-matching allows a fill into a cross-origin frame after a deliberate action; TM-R25 forbids it. Recommend: forbid by default, allow per item for a listed frame origin. |
| B19 | Is agent mode still worth it? | After the review, the agent only finds change-password pages; the change itself happens in your own browser with a touch per fill. Recommend: build the rotation queue in Phase 5 without the agent, add the agent later if finding pages proves to be the slow part. | rotation-agent.md §4.5, new concern |

## C. The server findings outside this repo

| # | Finding | Status |
|---|---|---|
| C1 | `owner_ips()`/`user_ips()` in `the host vhost helper` included the server's own IP, so any local process (incl. the `claude` user) passed the owner gates on home/pc/webapp1/ha.example.com. | **Fixed and live** (2026-11-12): the four setup scripts were re-run; the server now gets 403 on pc/home/webapp1/smart-home-hub. |
| C2 | Both CI runners are instance-wide; coworkers' jobs can reach the podman bridge and, on the Mac, run as alice next to the Apple Distribution cert. Scope before Phase 2 (release builds) and Phase 7. | **Owner, 2026-11-12: keep both instance-wide; everyone on the Git host is trusted. Revisit the Mac at Phase 7.** TM-R30/TM-R44 become accepted risks. Separate finding: the Linux runner's `.runner` credential is world-readable (0644). |
| C3 | `/etc/sudoers.d/claude` gives the agent user a path to root; review it. | **Fixed and live** (2026-11-12): it was `NOPASSWD:ALL`; removed with the `sudo` group membership. TM C4 |
| C4 | The remote-agent daemon on the desktop runs as alice and Bob's devices reach it with a password only. | TM C3 |
| C6 | Caddy's admin API on `127.0.0.1:2019` has no auth (verified: GET → 200 as alice). Any local user or host-network container can rewrite Caddy's config: drop every `remote_ip` gate, or serve a fake vault page on the real hostname. | **Fixed and live** (2026-11-12): `the Caddy admin-socket setup` moved admin to a caddy-only unix socket; :2019 is closed. |
| C7 | nftables accepts all `tailscale0` traffic, so Bob's devices (`dst:*`) reach the CI cache on :4001. | **Fixed and live** (2026-11-12): tailnet traffic to :4001/:4002 dropped. Also live: the tailscaled LocalAPI socket is now limited to root + group `tailscale-api` (was 0666). review DC-24 |
| C5 | Your Team org blocks Remote Control; it may also block Claude in Chrome, which agent mode (Phase 5) needs. Check first. | rotation-agent.md C4 |

## D. Cross-spec inconsistencies to reconcile (orchestrator)

- ~~RecoveryKey size~~: resolved, crypto.md moved to 256 bits (TM-R16).
- ~~Forked manifest chain with higher seq~~: resolved, crypto.md §5.1 now verifies the prev_hash chain from the HWM.
- MP strength threshold (B2).
