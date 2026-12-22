# URL matching

Status: Phase 0 draft, 2026-11-12, revised after review round 1 (`review/deploy-clients.md`, see §16) and
after the owner's decisions D26–D55 (see §17), then aligned with the Phase 1 core (see §18).
Owner of this file: the url-matching spec agent.
Decisions: D7 (per-entry rule, default exact host), D3, D20, D24, D38 (client roles), D39 (URL defaults),
D40/D45 (iOS QuickType), D49 (cross-origin frames), D51 (phases) in [PLAN.md](../PLAN.md).
Test table: [url-matching-cases.json](url-matching-cases.json).

The matcher decides which logins a client offers for a web page or an app. It is the product's main
phishing defence: a user who trusts the extension's suggestion will type nothing by hand, so a wrong
suggestion is a leaked password. Everything in this document is implemented **once**, in
`crates/pvault-core` (module `matcher`). The extension calls it through WASM, iOS and Android through
UniFFI, the Linux daemon, CLI and desktop app natively. A client **must not** parse, compare or regex-match
URLs itself to decide what to offer. It may parse URLs for display.

Who uses what (D38): the **extension** is the daily driver and the main caller of `match_items` (autofill,
save prompts, the sibling and frame confirm sheets). The **native apps** (Linux desktop first, D51; later
iOS, Android, macOS/Windows) hold the item editor, so `validate_entry`, `lint_regex` and `preview` (§12)
run there, and iOS and Android also match for their own autofill (§7.2, §7.3). The **web viewer** (Phase 5)
is read-and-copy only: it never fills, never edits URL entries or match rules, and has no page context to
match against. It may show an item's URL entries, using the core's normalised form for display.

## 1. Scope

In scope: what a stored URL entry means, how a page or app context is normalised, the match modes, the
sibling-subdomain hint, ranking, frames, Android and iOS contexts, and the shared test table.

Out of scope:

- **Passkeys.** Which passkey is offered follows WebAuthn's RP ID rules (an RP ID may be a registrable
  suffix of the page's host). The browser or OS enforces them; D7 does not apply. See Concerns.
- **When to fill.** The matcher returns candidates and flags. The fill policy (on load, on click) is a
  client concern, constrained by §8.
- The **lookalike warning** (§10, OPEN-4) is advisory and separate from matching.

## 2. Terms

| Term | Meaning |
|---|---|
| URL entry | One element of a login item's `urls` list: a stored value plus a match rule. |
| Context | What the matcher is asked about: a web URL (with an optional top-level URL), an Android app, or an iOS service identifier. |
| Normalised URL | Output of §4: scheme, host, port, path, query. No userinfo, no fragment. |
| Host | ASCII host after §4: lower-case A-labels, canonical IPv4, or bracketed RFC 5952 IPv6. |
| Effective port | The explicit port, or the scheme's default (80 for http, 443 for https). |
| Registrable domain | Public suffix plus one label, from the embedded PSL with the private section. `None` for IPs, for hosts that are themselves public suffixes, and for single-label hosts. |
| Loopback host | `localhost`, any `*.localhost`, `127.0.0.0/8`, `[::1]`, `0.0.0.0`, `[::]`, and IPv4-mapped loopback `[::ffff:127.0.0.0/104]`. |
| Port-strict host | A host on which `host` and `domain` modes also compare effective ports (DC-15; `host+port` and `prefix` always do): every loopback host, every IP literal, every single-label host, and every host whose public suffix comes only from the PSL's implicit `*` rule (TLD not in the list), plus the special-use names `.local`, `.lan`, `.internal`, `.home.arpa` whatever the PSL says. |
| Non-unique host | A name or address that means different machines on different networks: single-label hosts, the non-PSL and special-use TLDs above, and the IP ranges `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `fc00::/7`, `fe80::/10`. Loopback is not counted. Results on such a page carry `non_unique_host`. |
| No-sibling host | A page host on which sibling hints are suppressed (DC-16): the core's bundled list of user-content hosts, plus the account's own list (§8). |
| Result | Per item: `match` (with a tier), `sibling`, or `no_match`, plus flags. |

## 3. Data model

A login item holds an ordered list of URL entries. The list is inside the encrypted item payload
(`data-model.md` owns the envelope); the server never sees it.

```text
UrlEntry =
  | Web {
      value: String,        // as typed or imported; for `regex`, the pattern
      mode:  WebMode,       // default Host
    }
  | AndroidApp {
      package:    String,             // application id, e.g. "com.example.app"
      cert_sha256: Vec<[u8; 32]>,     // pinned signing-cert digests; may be empty
    }

WebMode = Host | HostPort | Domain | Prefix | Regex | Never
```

- `mode` defaults to `Host` (D7). Importers (every CSV format of rotation-agent §1) **must** create `Host` entries.
- `value` is stored as the user typed it, not in normalised form, so a later fix to normalisation applies
  to old entries. The editor shows the normalised form next to it.
- A scheme-less `value` (common in CSV exports: `example.com`) is read as `https://` + value.
- **iOS has no rule kind of its own.** iOS hands the provider extension service identifiers that are
  domains or URLs (`ASCredentialServiceIdentifier`, types `.domain` and `.URL`). For apps those come from
  the app's associated domains, which the OS has verified. They are matched against `Web` entries (§7.3).
- `cert_sha256` is SHA-256 over the DER signing certificate, the same digest Digital Asset Links uses.
  Input in hex is accepted with or without colons, any case; it is stored as 32 bytes.
- **Allowed frame origins** (D49, item level, not per URL entry):
  `allowed_frame_origins: Vec<AllowedFrameOrigin>`, where
  `AllowedFrameOrigin { origin: String, top: String }`. `origin` is a serialized origin
  (`scheme://host[:port]`, WHATWG serialization: no path, no trailing slash, default port omitted),
  stored after the §4 normalisation, so `https://login.example.net:443` and `https://login.example.net`
  are the same entry. `top` is the registrable domain of the top-level page the frame may be embedded in
  (the exact host when the top page has none). Empty by default. An element that fails validation
  (not an http(s) origin, has a path, query or userinfo, unparseable `top`) is kept, shown with an error
  and inert. The field lives in the encrypted item payload next to `urls` (`data-model.md`). See §7.1.
- There is **no equivalent-domains list** (D7). Two hosts are related only through the PSL (`Domain`
  mode, sibling hint).
- An entry that fails validation is kept and shown with an error, and is **inert**: it never matches and
  never produces a sibling. Invalid cases: unparseable value, scheme other than http/https, invalid regex
  (§6), invalid package name.

Package name grammar (Android application id): `[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+`,
at most 255 bytes, compared case-sensitively.

## 4. Normalisation

The same function normalises the stored `value` (for every mode except `Regex` and `AndroidApp`) and the
web context URL. Steps, in order. Any failure makes the stored entry inert, or makes the page match
nothing.

1. **Length.** Reject input over 8 KiB for stored values and 64 KiB for page URLs. (Pages with longer
   URLs exist; they are data:/blob: or pathological, and get nothing.)
2. **Scheme defaulting** (stored value only): if the input has no `scheme:` prefix that the WHATWG
   parser would accept as a scheme, prepend `https://`. The test is WHATWG's "scheme start": after
   leading C0 controls and spaces are stripped and tabs and newlines removed, the input begins with
   `ALPHA *(ALPHA / DIGIT / "+" / "-" / ".")` followed by `:`.
   **Consequence: a scheme-less `host:port` is not defaulted.** `example.com:8080` and `localhost:3000`
   parse as scheme `example.com` / `localhost`, fail the scheme gate (step 4), and the entry is inert. An
   input starting with a digit (`192.168.1.1:8443`) has no scheme and is defaulted as usual. Changing
   this would mean guessing against WHATWG, which every browser follows, so the core keeps the rule and
   the **editor must hint**: when a stored value fails step 4 and `https://` + the value would normalise,
   it suggests "Did you mean https://example.com:8080?". The entry as typed stays inert.
3. **WHATWG URL parse** with the `url` crate (no base URL). This alone does, as browsers do:
   strip leading/trailing C0 control and space, remove tab and newline anywhere; lower-case the scheme;
   treat `\` as `/` in special schemes; percent-decode the host and run **UTS #46 domain-to-ASCII**
   (non-transitional, CheckHyphens off, CheckBidi and CheckJoiners on, as WHATWG specifies), which also
   maps case, NFC-normalises, maps full-width forms and U+3002 to `.`, and drops ignored code points such
   as U+00AD; reject forbidden host code points (`@`, space, `%` after decoding, and so on); parse IPv4 in
   all WHATWG forms (`0x7f.1`, `0177.0.0.1`, `2130706433`) to dotted decimal; serialise IPv6 per RFC 5952
   (lower-case, longest zero run compressed); reject IPv6 zone ids; drop the port if it equals the
   scheme's default; reject ports above 65535; resolve `.` and `..` path segments, including the
   percent-encoded forms `%2e`; percent-encode path and query per the WHATWG encode sets.
4. **Scheme gate.** The scheme must be `http` or `https`. Everything else is not a context and not a
   valid stored value: `file:`, `data:`, `blob:`, `javascript:`, `about:`, `view-source:`,
   `chrome-extension:`, `moz-extension:`, `edge:`, `chrome:`, `ftp:`, `ws:`, `wss:`, `filesystem:`, and
   non-special schemes like `android://` or `ssh://`. (See §7.1 for blob/about frames.)
5. **Host required.** A missing or empty host fails.
6. **Trailing dot.** If the host is a domain ending in `.`, remove exactly one dot. If the result is empty
   or still contains an empty label (`example.com..`), fail. `example.com.` and `example.com` are the same
   DNS name and certificates for one are valid for the other.
7. **Userinfo.** Discard username and password. They do not change where the connection goes. The editor
   warns if a stored value had them.
8. **Fragment.** Discard.
9. **Percent-encoding (used by `Prefix`; also applied to the string `Regex` sees).** In path and query:
   decode escapes of RFC 3986 unreserved characters (`A-Z a-z 0-9 - . _ ~`), upper-case the hex digits of
   every remaining escape. Never decode `%2F`, `%3F`, `%23`, `%25` or any other reserved character: that
   would change the structure. (RFC 3986 §6.2.2.)

Not done, on purpose:

- **No confusable folding.** Lookalike characters stay distinct. Folding would create matches; the
  matcher only ever removes them. Lookalikes are a display and warning problem (§10).
- **No `www.` stripping**, no case folding of paths, no query-parameter reordering.
- **No IPv4-mapped IPv6 unification**: `[::ffff:192.0.2.10]` is not `192.0.2.10`.
- **No `localhost` ↔ `127.0.0.1` aliasing.**

Output: `NormUrl { scheme, host: Host, port: Option<u16>, path, query: Option<String> }`, where
`Host = Domain(String) | V4([u8;4]) | V6([u16;8])`. The canonical string form is
`scheme://host[:port]path[?query]`, which is what `Regex` sees and what the editor previews.

### Scheme policy

| Stored | Page | Result |
|---|---|---|
| https | https | eligible |
| http | https | eligible (upgrade), ranks below an exact-scheme match |
| http | http | eligible, flag `insecure_page` (not for loopback hosts) |
| https | http | **not eligible**, no sibling either |

Decided (D39): an https login is never offered on an http page. An attacker who can force a
downgrade (captive portal, hostile Wi-Fi, a `http://` link on a site without HSTS) gets nothing. A user
whose device really is http-only stores `http://…`; that entry then works on both. `Regex` is the one mode
where the user's pattern decides the scheme; a regex that allows `http` gets `insecure_page` (§6).

## 5. Match modes

Let `S` be the normalised stored URL, `P` the normalised page URL. In every mode except `Never` and
`Regex`, the scheme policy above applies first.

### `host` (default)

`S.host == P.host`. On a **port-strict host** (§2) the effective ports must also be equal. Elsewhere,
that is on public hostnames the PSL knows, the port is ignored. The path, query and fragment of both
sides are ignored.

Why port-strict: on loopback, any local process can bind a port. An IP literal or an intranet name is
typically one machine with many services and possibly many local users (the server itself serves the LAN DNS resolver,
a media server, lan-paste and others on `192.0.2.64`), and private addresses repeat across networks, so a
stored `http://192.168.1.1` router login must not be offered on a café's `192.168.1.1:8443` (DC-15).
On a public hostname a different port is the same operator, and browsers scope cookies the same way.
Users who need port separation there choose `host+port`. This default is decided (D39).

### `host+port`

`S.host == P.host` and the ports are equal. Ports compare as follows: if both URLs omit the port (each at
its scheme default), they are equal even across the http→https upgrade; otherwise compare effective
ports numerically. So `http://example.com` matches `https://example.com`, and `https://example.com` does
not match `https://example.com:80`.

### `domain`

`rd(S.host) == rd(P.host)`, where `rd` is the registrable domain, and on a **port-strict** page host (§2)
the effective ports must also be equal: `app.localhost`, `nas.lan` and `corp.test` get a registrable
domain from the PSL's implicit `*` rule, but any local process (or another service on the same intranet
name) can bind another port, so the reason for port-strictness holds there too (audit run 1, C6). If
`rd(S.host)` is `None` (an IP, a public suffix such as `github.io` or `co.uk`, a single-label host such
as `nas` or `localhost`), the mode falls back to `host` exactly, including the port-strict rule. The editor must warn when that
happens ("this host is a public suffix; whole-domain matching would cover other people's sites, so it
matches only this host").

The PSL **private section is included**. `alice.github.io` and `bob.github.io` are different registrable
domains, so a `domain` rule for one never matches the other. Wildcard and exception rules apply as the
PSL algorithm defines (`*.ck` makes `example.ck` a suffix; `!www.ck` makes `www.ck` registrable). Hosts
with a TLD not in the list (`.test`, `.lan`, `.internal`) use the default rule `*`.

### `prefix`

1. Scheme policy as above.
2. `S.host == P.host` and ports equal by the `host+port` rule.
3. If `S.query` is `None`: `P.path` starts with `S.path` **at a segment boundary**: either equal, or
   `S.path` ends in `/`, or the next character of `P.path` is `/`. `P.query` is ignored.
   `/app` covers `/app`, `/app/`, `/app/x`; not `/application`. `/app/` does not cover `/app`.
4. If `S.query` is `Some(q)`: `P.path == S.path`, and `P.query` equals `q` or starts with `q` followed
   by `&`.

Comparison is on normalised, byte-exact strings: paths are case-sensitive.

`prefix` narrows **suggestions**; it is not a security boundary. Pages on one origin share cookies and
can script each other (`/~bob/` can read `/~alice/`). The editor says so next to the mode: "Starts with
narrows which logins are suggested. It does not protect against other pages on the same site." (DC-32)

### `regex`

See §6.

### `never`

The entry never matches and never produces a sibling. It keeps a URL on the item for display and "open
in browser" only. It does **not** veto the item's other entries (see OPEN-5).

### Android apps

`AndroidApp` entries match only Android app contexts (§7.2):

1. `package == ctx.package`, byte-exact.
2. If `cert_sha256` is non-empty: if the app has **one** current signer, it or a certificate in its
   signing lineage (APK v3 key rotation) must be pinned; if it has **several** current signers, every
   one of them must be pinned (lineage does not apply). If the client supplied no signers: no match.
3. If `cert_sha256` is empty: match with flag `app_unpinned`. The client must require a deliberate action
   to fill, and after a fill must offer to pin the app's current signer. A new app entry created by the
   save flow pins the signer automatically.
4. Pinning is trust on first use, so a sideloaded impostor present first would get pinned (DC-33). The
   pin prompt (and the save flow) **must** show the signer digest and the installer package
   (`PackageManager.getInstallSourceInfo`), and warn plainly when the installer is not Google Play or
   another store the owner has listed as expected.
5. Web content inside the app (DC-9) is handled before any of this: see §7.2.

App entries never produce siblings. Web entries never match app contexts, except through the trusted
browser route in §7.2.

## 6. Regex

- **Engine.** Rust `regex` crate: finite automata, linear time in the input, no backreferences, no
  look-around. A pattern using those fails to compile and the entry is inert.
- **Subject.** The canonical string of the normalised page URL (§4): `scheme://host[:port]path[?query]`,
  ASCII only, no userinfo, no fragment, hosts as A-labels, dot segments resolved, unreserved escapes
  decoded.
- **Anchoring.** Always a full match. The core compiles `\A(?:` + pattern + `)\z`. `\A`/`\z` are used
  instead of `^`/`$` so that a `(?m)` flag inside the pattern cannot weaken them. A user who wants
  "contains" writes `.*` explicitly.
- **The pattern must be a complete regex on its own** (security fix, Phase 1). The core first compiles
  the pattern alone, with the same limits, and the entry is inert if that fails; only then does it
  compile the anchored form. Without this, wrapping by string concatenation could be escaped: an
  unbalanced `)` closes the anchoring group early. For example `x)|(?:https://example\.com/.*` becomes
  `\A(?:x)|(?:https://example\.com/.*)\z`. Its second alternative is anchored only at the end, so it
  also matches `https://evil.test/?u=https://example.com/`: exactly what full anchoring (re-003) is there
  to stop, and the canary check doesn't catch it.
- **Case.** Case-sensitive by default; `(?i)` is allowed. The host is already lower-case.
- **Pattern rules.** At most 1024 bytes; ASCII only (a non-ASCII literal can never match the subject, so
  it is rejected with a hint to use the punycode form); compiled with `RegexBuilder` `size_limit` 1 MiB,
  `dfa_size_limit` 1 MiB, `nest_limit` 64. Any compile error makes the entry inert and the editor shows it.
- **Canary check.** A pattern that fully matches any of the fixed canary URLs
  (`https://canary.invalid/`, `http://canary.invalid/`, `https://canary.invalid/x?y=z`) is rejected as
  "matches every site". This catches `.*`, `https://.*` and similar. It does not catch subtler mistakes.
- **Scheme.** No scheme policy is applied; the pattern decides. A match on an `http` page carries
  `insecure_page`. The editor lints a pattern that does not start with a literal `https://`.
- **Siblings.** Regex entries never produce siblings: there is no stored host to compare.
- **Lints** (editor, through a core function, warnings not errors): unescaped `.` before the first `/`
  after the scheme (`https://login.example.com/.*` also matches `login-example.com`); no literal `/`
  after the host (`https://example\.com.*` matches `example.com.evil.test`); `.*` or `[^/]*` inside the
  authority. A regex entry has **no live preview list**: the editor only says whether the pattern is
  valid (`validate_entry`: compiles, within the limits, matches no canary URL) and shows the lints
  (owner, 2026-12-19). There is no test-URL field.
- **Same behaviour everywhere.** TS, Swift and Kotlin never compile a regex for matching. They call the
  core's `match_*` functions, which run the Rust engine inside WASM or the UniFFI library. Compiled
  regexes are cached in the core per session, keyed by pattern.

The table includes two cases marked HAZARD (`re-016`, `re-017`) that document what an unescaped dot and a
missing slash really do. They are expected to **match**: the defence is the lint, not a silent rewrite.

## 7. Contexts

```text
Context =
  | Web     { url: String, top_url: Option<String> }
  | Android { package: String, signers: Vec<[u8;32]>, lineage: Vec<[u8;32]>,
              web_domain: Option<String>, web_scheme: Option<String>,
              in_webview: bool }     // focused node or an ancestor is a WebView
  | IosService { kind: Domain | Url, identifier: String }
```

### 7.1 Web pages and frames (extension)

- The context URL is the URL of the **document that contains the field**, i.e. the frame, not the tab.
  A login form in an attacker's iframe on `example.com` gets nothing for `example.com`, and the reverse.
- The extension passes the tab's top-level URL as `top_url`. If the frame's origin (scheme, host, port)
  differs from the top-level origin, every result carries `cross_origin_frame`. That includes same-site
  frames (`accounts.example.com` inside `www.example.com`).
- **Cross-origin fill is copy-only by default** (D49, same rule as TM-R25). A result with
  `cross_origin_frame` also carries `copy_only` unless the item's `allowed_frame_origins` (§3) has an
  element whose `origin` equals the frame's normalised origin exactly (scheme, host and effective port)
  and whose `top` equals the top page's registrable domain (or its exact host when it has none). The
  allowance only removes `copy_only` from a match the item's URL entries already produced; it never
  creates a match or a sibling (frm-014).
  - **Never inside a plain-http top page on a public host** (fail closed, D39's spirit: no https
    credential on an http page). When `top_url` is `http:` and its host is neither loopback nor
    port-strict (§5), no allowance applies and the match keeps `copy_only`, so anyone on the path who
    forges that top page gets copy at most. Loopback and port-strict (LAN) top hosts keep allowances.
    Proposed table cases are in §18.
  - With `copy_only` the client lists the item with both hosts named ("login.example.net, inside
    example.com") and offers copy, never fill.
  - Without `copy_only` (a listed origin) it fills only after the usual deliberate action, from the
    toolbar popup or the in-page picker, never inline on focus. `cross_origin_frame` stays set.
  - An element is added to `allowed_frame_origins` only from the native item editor (D38) or from an
    extension confirm sheet that names both the frame origin and the top domain ("Allow filling
    login.example.net when it is inside example.com?"). A page cannot add one.
- **Fill binding (DC-8).** The match is for one document, so the fill must reach that document and no
  other. The extension addresses the fill message by `documentId` (Chromium 106+), not by `frameId`,
  and the message carries the origin the match was computed for. The content script compares that with
  its own `location.origin` and refuses on any difference. The background checks `sender.documentId` on
  the acknowledgement. A navigation between offer and fill therefore drops the fill.
- If `top_url` fails the scheme gate (a `file:` page embedding a login frame), nothing is offered.
- Frames with no URL of their own (`about:blank`, `about:srcdoc`) and `blob:`/`data:` documents get
  nothing, even though browsers give them an inherited origin. The extension may still offer "copy".
- The extension takes the frame URL from the browser (`runtime.MessageSender.url` / `frameId` via
  `webNavigation`), never from a value the page's script can set.

### 7.2 Android

- **Native apps.** The `AutofillService` (from `AssistStructure`) and the Credential Manager provider
  (from `CallingAppInfo`) give the package name and signing info. The Android client fills `signers` and
  `lineage` from `SigningInfo` and passes them through.
- **Browsers.** `ViewNode.getWebDomain()` is set by the app that draws the view, so **any app can claim
  any web domain**. The core honours `web_domain` only if the package and a current signer are on the
  core's **trusted browser list** (a data file in `pvault-core`, package + cert digests, in the spirit of
  Google's privileged-apps list for Credential Manager). Then the context becomes
  `Web { url: web_scheme + "://" + web_domain + "/" }`. If `web_scheme` is missing it is taken as
  `http` (fails safe; see OPEN-6).
- **Web content in other apps (DC-9, AutoSpill).** If the package is **not** a trusted browser and the
  focused node or any ancestor has a `webDomain` or is a WebView (`in_webview`), the result is
  `no_match` for every item: neither the app's own `AndroidApp` entries (that would put the app's
  password into whatever page the app's in-app browser shows) nor the claimed domain. The core returns
  a context warning naming the app and the claimed domain, and the client offers only manual search and
  copy. The Android client **must** walk the ancestors of the focused node to set `in_webview`.
- **Trusted-browser list rules (DC-29).** List only browsers with native autofill-framework integration,
  not ones served through autofill compatibility mode (which scrapes the address bar, and can report
  text that is not the committed origin). `webDomain` cannot tell a frame from the top page, so every
  Android browser context carries `possibly_framed`: no inline suggestion for D24 (sensitive) items,
  and the picker shows the reported host prominently. Per-browser observed behaviour (scheme reported,
  frame behaviour) is recorded next to each entry.
- **Platform-converted domains (DC-17).** `webDomain` arrives already converted by the browser. See §7.4.
- No automatic web ↔ app association: an `https://example.com` entry is not offered in
  `com.example.app`. The save flow adds an `AndroidApp` entry to the item instead. (OPEN-3.)
- Inline suggestion chips list unflagged `match` results only (§8). Siblings appear only in the full picker after an
  explicit "show other subdomains" step.

### 7.3 iOS / iPadOS

- `.domain` identifier `d` → `Web { url: "https://" + d + "/" }`. `.URL` identifier → `Web { url }`.
- So `prefix` entries with a path match a domain identifier only when the prefix is `/`, and `regex`
  entries see `https://d/`.
- The OS has verified an app's associated domains before it hands them over, so they are trusted.
- `AndroidApp` entries never match iOS contexts.
- Identifiers arrive already IDNA-converted by iOS; see §7.4.
- **QuickType is allowed, subject to a Phase 7 verification gate (D40, D45, DC-18).** The provider may
  register identities in `ASCredentialIdentityStore`, including passkey identities (credential id and
  user handle, D45), but only those that pass the gate below; D40 says to stop registering identities if
  iOS matches more broadly than D7. Suggestions above the keyboard come from
  `ASCredentialIdentityStore`, iOS decides which to show, and
  `provideCredentialWithoutUserInteraction(for:)` receives only the stored identity, not the page's
  domain, so the provider cannot re-run the matcher. Before any identity is registered, Phase 7 must
  test on a device, for each identifier type the API offers: a `git.example.com` identity on
  `drive.example.com`; an `example.com` identity on `login.example.com`; two private-suffix tenants
  (`alice.github.io` vs `bob.github.io`); an `https` identity on an `http` page; and the DC-17 pair
  `fass.example` / `faß.example`. Rules: register only identities whose observed behaviour equals this
  spec; never register D24 items, `http` entries, entries on non-unique hosts, or `domain`, `prefix` and
  `regex` entries; and when in doubt the provider answers `userInteractionRequired`, so the AutoFill
  sheet (where our matcher runs) opens instead. If no identifier type passes, QuickType stays unused.
  Passkey identities are offered by iOS under WebAuthn's RP ID rules, not D7 (§1); registering them is
  allowed by D45 and needs no extra matcher rule.

### 7.4 Domains converted by the platform (DC-17)

The core uses non-transitional UTS #46, as WHATWG does: `ß`, `ς`, ZWJ and ZWNJ are kept, so `faß.example`
(`xn--fa-hia.example`) and `fass.example` are different hosts and usually different owners. iOS service
identifiers and Android `webDomain` arrive already converted by the platform. A stack that still uses
transitional processing or IDNA2003 would report `faß.example` as `fass.example`, and the core would
then match a `fass.example` entry on someone else's site. The core cannot detect this from the input.

- Phase 7 and Phase 8 **must** measure what each platform hands over for `ß`, `ς` and ZWJ/ZWNJ hosts.
- The core keeps a per-source flag `folds_idna_deviations` (iOS, and each trusted Android browser).
  When it is set, a match from that source whose stored host contains `ss` or `σ` carries `copy_only`
  (picker, copy only). A `regex` entry has no stored host to inspect, so **every regex match from such a
  source** carries `copy_only`. Default: unset, pending the measurement. Cases idn-015..022 and ios-011/012 cover
  the core side.

### 7.5 Linux daemon

The hotkey "fill the app that asks" has no trustworthy URL. It searches by name; it never auto-selects
by window title. The extension reaching the daemon over native messaging uses §7.1 unchanged.

## 8. Item results, ranking and the sibling hint

### Per item

1. Evaluate every entry. The item's result is its best `match` by the sort key below.
2. If no entry matches, the item is a **sibling** if some `Web` entry with mode `host`, `host+port` or
   `prefix` (not `regex`, not `never`, not inert) has a stored host `S.host` such that:
   - `S.host != P.host`,
   - `rd(S.host)` and `rd(P.host)` are both `Some` and equal (so never for IPs, public suffixes,
     single-label hosts, or across private-suffix tenants such as two `github.io` sites),
   - the scheme policy is satisfied (no downgrade),
   - `P.host` is not a **no-sibling host** (DC-16).
   A `domain` entry cannot yield a sibling: anything in its registrable domain already matches.
3. Same host but different port or path is `no_match`, not `sibling`. "Sibling" means another subdomain.
4. Otherwise `no_match`.

### Ranking of matches

Sort key, in order:

| # | Key | Order |
|---|---|---|
| 1 | Tier of the best matching entry | `prefix` > `host+port` > `host` > `regex` > `domain` (`android_app` is its own context, tier = `host`) |
| 2 | Exact scheme vs http→https upgrade | exact first |
| 3 | Prefix length (normalised `path[?query]`), prefix tier only | longest first |
| 4 | `last_used` for this item | most recent first, never used last |
| 5 | Title, Unicode case-insensitive (simple case folding) | ascending |
| 6 | Item id | ascending (determinism) |

`domain` falling back to `host` (public suffix, IP) still ranks as `domain`. Sensitive entries (D24) rank
normally; the re-prompt happens at fill.

### Sibling hint (design brief item 1)

The **no-sibling list** (DC-16) is the core's bundled data file of hosts that serve content written by
other people on a sibling of a login host (form builders, site builders, document viewers, user
upload hosts; entries are exact hosts or `*.` wildcards). The account adds its own entries in settings
(encrypted with the account's settings, never in the public repo), e.g. the owner's `drive.*`,
`convert.*` and `hub.*` vhosts. On those page hosts no sibling is listed; explicit matches are not
affected. The bundled list is updated with the same review as the PSL (§9). It lives at
`crates/pvault-core/src/matcher/data/no_sibling_hosts.txt`. Phase 1 seeded it with the document, form and
site builders of the large providers (`docs.google.com`, `sites.google.com`, `script.google.com`,
`forms.office.com`, `forms.microsoft.com`, `sway.office.com`); the seed **needs a review** before
Phase 4 ships the extension (OPEN-11). Adding a host can only suppress hints, so the list fails safe.

- Siblings are returned in a separate list after the matches, ordered by keys 4–6.
- The toolbar badge counts matches only.
- A sibling **never** fills automatically, never appears in Android inline chips or the iOS QuickType bar,
  and is never the default selection. Using one takes a deliberate action: the user opens the quiet "1
  login for another subdomain" row, picks the item, and confirms a sheet that names both full hosts
  ("This login is for git.example.com. You are on drive.example.com."). "Fill once" is offered only from
  the toolbar popup (not the in-page dropdown, which a page can overlay). "Also use on
  drive.example.com" is permanent, so it needs a second confirmation in which the user types the page
  host's first label (`drive`).

### What the clients may do with results

- `match` without flags may be offered inline. Whether to fill on page load is a client policy; the
  recommendation is **never on load**, always on a user gesture (avoids silent fill into hidden forms).
- `insecure_page`, `cross_origin_frame` (without `copy_only`), `app_unpinned`, `non_unique_host`,
  `possibly_framed`: list in the picker only, never inline on focus, and fill only on a deliberate action
  with the reason shown. `possibly_framed` additionally blocks D24 items from inline display.
- `copy_only`: list with the reason; copy is allowed, fill is not.
- `sibling`: as above.

## 9. Public Suffix List

- **Source.** The upstream `public_suffix_list.dat`, vendored unmodified as
  `crates/pvault-core/src/matcher/data/public_suffix_list.dat`, with `PSL-VERSION` next to it recording
  the source URL, the upstream `VERSION` and `COMMIT` header lines, the date fetched and the file's
  SHA-256. It is embedded at build time (`include_str!`), so web, extension, iOS, Android and Linux agree
  for a given core version. No runtime download: a fetched list would be one more thing an attacker could
  tamper with, and the clients are tailnet-only.
- **Both sections** (ICANN and private) are used.
- **Update policy.** Update deliberately, in its own PR showing the diff, at least once per release and
  at least every 6 months. CI warns when the vendored list is older than 6 months. The PR reviewer reads
  added and removed private suffixes in particular.
- **Refresh steps.** (1) Download `https://publicsuffix.org/list/public_suffix_list.dat` (the only URL
  upstream supports) over the old file, unmodified. (2) Copy its `// VERSION:` and `// COMMIT:` header
  lines into `PSL-VERSION` (`list_version`, `repo_head_commit`), with today's date and the file's
  SHA-256. (3) Run `cargo test -p pvault-core`: a unit test checks that `PSL-VERSION` names the
  version in the file's header, and the URL table must not change; if a case changes, stop and ask.
  (4) In the PR, show the added and removed private-section suffixes. A script under `tools/` does
  steps 1–2.
- **Effect of a stale list.** A missing private suffix (a new hosting platform) makes two of its tenants
  share a registrable domain: a `domain` rule would match across tenants, and siblings would be offered
  across them. Default `host` entries are unaffected. This is why `host` is the default and `domain` is
  opt-in.
- **Version skew between clients** (an old APK, a new extension) can only differ for `domain` rules and
  sibling hints on recently changed suffixes. Accepted.
- **Licence.** The PSL is MPL-2.0. MPL-2.0 §3.3 allows combination with GPL code, and the list is not
  marked "Incompatible With Secondary Licenses". Keep its header and licence notice in the vendored file.
  Because the list is embedded in the binary, `pvault-core`'s licence is `GPL-3.0-or-later AND MPL-2.0`,
  and `cargo deny` allows MPL-2.0.
- **Table stability.** Test cases use only long-standing entries (`co.uk`, `*.ck`/`!www.ck`, `github.io`,
  `herokuapp.com`, `blogspot.com`). A PSL update must not change any expectation; if one does, the update
  PR stops and asks.

## 10. Security rationale

The matcher is the phishing defence (D7). Its rules are chosen to fail closed: when in doubt, return
`no_match` and let the user search by hand, which is visible and deliberate.

| Attack | Example | Defence | Cases |
|---|---|---|---|
| Lookalike IDN | `exаmple.com` (Cyrillic а) | Compare A-labels after UTS #46; no confusable folding, so a lookalike is a different host and a different registrable domain | idn-007..009, dom-027 |
| Punycode mixing | `xn--bcher-kva.example` vs `bücher.example` | Both sides converted to A-labels; same name matches, suffix tricks don't | idn-001, 002, 013 |
| Suffix append | `example.com.evil.test` | Exact host / registrable domain comparison, never `ends_with` on strings | host-016, dom-005 |
| Prefix/label boundary | `notexample.com`, `evilexample.com` | Same | host-018, dom-006 |
| Host in path or query | `evil.test/example.com`, `?next=https://example.com` | Structured comparison; regex is fully anchored | host-019..021, re-003 |
| Userinfo tricks | `https://example.com@evil.test`, `https://example.com:443@evil.test` | WHATWG parse gives host `evil.test`; userinfo is discarded | host-014, 015 |
| Fragment/query `@` | `https://evil.test#@example.com` | Same parser | host-023, 024 |
| Percent-encoded host | `example.com%2eevil.test`, `%40` | WHATWG decodes the host before IDNA; `@` is forbidden | host-025, 026 |
| Open redirect | `example.com/redirect?to=evil.test` | Match against the document that hosts the field, after any redirect | host-021, 022 |
| data:/blob:/javascript: | `data:text/html,<form>` | Scheme gate; opaque or inherited origins get nothing | sch-001..003, re-022 |
| Trailing-dot tricks | `example.com.` vs `example.com..` | Strip exactly one dot; reject empty labels | host-009..011 |
| Port confusion | `https://example.com:80`, other localhost ports | `host+port` compares effective ports; loopback always compares ports | hp-005, ip-014 |
| http downgrade | `http://example.com` for an https login | Scheme policy: no offer, no sibling | host-028, 037, pre-009 |
| IP obfuscation | `0xC0.0x00.0x02.0x0A`, `3221225994` | Canonical IPv4/IPv6 before compare | ip-002..004, 009 |
| Malicious frame | attacker iframe on a real site, real site framed by attacker | Frame URL is the context; cross-origin frames copy-only unless the item lists that frame origin for that top domain (D49) | frm-003, 004, 010..015 |
| Frame swapped between offer and fill | `iframe.src` changed in the same task as the approval | Fill addressed by `documentId`, origin re-checked in the content script (DC-8) | client test |
| AutoSpill | an app's in-app browser shows `evil.test` | Web content in a non-browser app gets no match at all (DC-9) | and-019, 020 |
| Multi-service and non-unique hosts | fake page on `192.0.2.64:9999`; a café's `192.168.1.1` | Port-strict hosts; non-unique hosts picker-only (DC-15) | ip-006, 011, 024..038 |
| User-content siblings | a form builder on `docs.example.net` asking for the `accounts.example.net` password | No-sibling list; "Fill once" only from the popup; permanent widening needs a typed confirmation (DC-16) | host-051..054, rank-007 |
| IDNA deviations | `faß.example` vs `fass.example`, `ς`/`σ`, ZWJ/ZWNJ | Non-transitional UTS #46 in the core; platform folding measured (DC-17) | idn-015..022, ios-011, 012 |
| Multi-tenant hosting | `alice.github.io` vs `bob.github.io` | PSL private section | host-042, dom-011 |
| Android domain spoof | an app setting `webDomain=example.com` | Only trusted browsers' web domains are honoured | and-014, 015 |
| Android package squatting | sideloaded app with the real package name | Pinned signer digest; unpinned entries need a deliberate action; pin prompt shows installer (DC-33) | and-003, and-001, and-021 |
| Over-broad regex | `.*`, unescaped dots | Full anchoring, canary rejection, lints | re-014..017 |
| ReDoS | catastrophic backtracking | Linear-time engine, size limits | re-021 |

Residual risks, stated plainly:

- A user can still widen a rule (`domain` on a shared platform, a sloppy regex). Mitigations are the
  editor's preview and warnings, not the matcher.
- A compromised page **on the matched host** (XSS on `example.com`) can read a filled password. No URL
  matcher defends against that.
- Lookalike sites still get nothing offered, but nothing stops the user typing the password by hand.
  OPEN-4 proposes a warning.

## 11. Crates

All GPL-3.0-compatible.

| Need | Crate | Licence | Notes |
|---|---|---|---|
| WHATWG URL parsing | `url` 2.5.x | MIT OR Apache-2.0 | Servo's implementation; tracks the WHATWG spec. Pin the minor version; the test table catches drift. |
| UTS #46 / punycode | `idna` 1.x (via `url`) | MIT OR Apache-2.0 | Uses `idna_adapter`; its default ICU4X backend is Unicode-3.0 (permissive, GPL-compatible). Check the WASM size cost in Phase 1; the `unicode-rs` adapter is the fallback. |
| PSL | `publicsuffix` 2.x with the vendored `.dat` | MIT OR Apache-2.0 (list: MPL-2.0) | Parses the list we ship, so the snapshot is explicit and reviewable. Alternative: `psl` (MIT OR Apache-2.0), which compiles a list into code at its own release cadence; rejected because the snapshot then follows that crate's releases. |
| Regex | `regex` 1.x | MIT OR Apache-2.0 | Linear time; `RegexBuilder` limits. |
| Confusable skeletons (OPEN-4 only) | `unicode-security` | MIT OR Apache-2.0 | UTS #39 skeleton and mixed-script detection. Not needed for matching. |
| IP canonical forms | `std::net` | — | For loopback checks and RFC 5952 output, after `url` has parsed. |

## 12. Core interface (sketch, not code)

```text
normalise(value: &str, is_stored: bool) -> Result<NormUrl, NormError>
validate_entry(entry: &UrlEntry) -> Result<(), EntryError>          // editor
lint_regex(pattern: &str) -> Vec<Lint>                               // editor
preview(entry, sample_urls: &[&str]) -> Vec<(String, Outcome)>       // editor live preview
match_items(items: &[ItemUrls], ctx: &Context) -> MatchResult
  MatchResult { matches: Vec<(ItemId, Tier, Flags)>, siblings: Vec<(ItemId, Flags)>,
                context_warning: Option<ContextWarning> }   // e.g. DC-9 web content in an app
explain(item: &ItemUrls, ctx) -> ItemExplanation                     // "why (not) offered", debug UI
```

`ItemUrls` carries the item id, title, `last_used`, the decrypted URL entries and the item's
`allowed_frame_origins` (§3, §7.1, D49), nothing else. The frame allowance is item-level, so the
matcher needs it to decide `copy_only`. `explain` takes the whole item for the same reason: it explains
the item's outcome and the frame allowance, with a reason per entry. The functions are pure: no I/O, no
clock, no network.

## 13. Test table

`url-matching-cases.json` is normative. Every client's CI runs it through its own binding (WASM in Node
for web and extension, UniFFI in XCTest and JUnit, native `cargo test`), so the binding glue is tested
too, not just the Rust.

Top level:

| Field | Meaning |
|---|---|
| `version` | Integer. Bump on any change of expectation. |
| `spec` | Path of this document. |
| `psl_snapshot` | Which PSL entries the cases rely on; see §9. |
| `fixtures.trusted_android_browsers` | The trusted-browser list used for the test run (synthetic). |
| `fixtures.no_sibling_hosts` | The no-sibling list used for the test run (synthetic). |
| `fixtures.regex_canaries` | The canary URLs of §6. |
| `cases` | Single-entry cases (below). |
| `ranking_cases` | Multi-item cases for §8. |

A case:

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Unique, stable. Prefix shows the area: `host`, `ip`, `idn`, `hp`, `dom`, `pre`, `re`, `nev`, `sch`, `and`, `ios`, `frm`. |
| `rule` | yes | `{ "mode", "value" }`; `mode` ∈ `host`, `host+port`, `domain`, `prefix`, `regex`, `never`, `android_app`. `android_app` uses `value` = package and optional `cert_sha256` (hex). |
| `page` | yes | A web URL; `android-app:<package>`; `ios-domain:<domain>`; or `ios-url:<url>`. |
| `page_signers` | no | Android: the app's current signer digest(s), hex. |
| `page_lineage` | no | Android: past signing certificates from the rotation lineage, hex. |
| `page_web_url` | no | Android: the web domain the app reports (with scheme if reported). |
| `page_webview` | no | Android: `true` if the focused node is inside a WebView (no domain reported). |
| `top` | no | Web: top-level URL when `page` is a frame. Absent = `page` is top-level. |
| `item_allowed_frame_origins` | no | The item's `allowed_frame_origins` (§3), as `[{ "origin", "top" }]`. |
| `expect` | yes | `match`, `sibling` or `no_match` for an item holding just this one entry. |
| `expect_flags` | no | Flags that must be set; absent means none. Values: `insecure_page`, `cross_origin_frame`, `copy_only`, `app_unpinned`, `non_unique_host`, `possibly_framed`. |
| `note` | yes | Why. |

A ranking case has `page`, `items` (each `{ id, title?, last_used?, rules[] }`), `expect_matches`
(ordered item ids) and `expect_siblings` (ordered item ids).

Expectations were written by hand from this spec, before any implementation. If Phase 1 disagrees with a
case, that is a spec question for the orchestrator, not a reason to edit the expectation.

The table is generated by `docs/spec/tools/gen_url_cases.py` (stdlib Python, run with
`python3 -I docs/spec/tools/gen_url_cases.py docs/spec/url-matching-cases.json`). Edit cases there,
never in the JSON by hand; the output is byte-for-byte reproducible.

Phase 1 fix (still version 3): `re-017` gained `expect_flags: ["non_unique_host"]`. Its page host
`example.com.evil.test` is under `.test`, which isn't in the PSL, so §2 makes it a non-unique host like
every other `.test` page in the table; the case had simply missed the flag. The match result didn't
change, and the version stays 3 so that bindings built against it keep loading the table. The
`psl_snapshot` text now names the vendored list's real path.

Counts at version 3: 279 single-entry cases and 7 ranking cases (frm-016..018 added in Phase 3 for the
§7.1 secure-top-page rule; 276 before). Version 2 had 273 and 7; version 1 had 235 and 6.

## 14. OPEN items

- **OPEN-1: iOS `.app` service identifiers.** Recent iOS releases may hand provider extensions an app
  identifier for apps without associated domains. If so, add an `IosApp { bundle_id, team_id }` entry
  kind mirroring `AndroidApp`. Recommendation: check against the iOS SDK in Phase 7; until then, iOS apps
  without associated domains get no matches, only search.
- **OPEN-2: closed by DC-15.** Private and intranet hosts keep `insecure_page` and also get
  `non_unique_host` (picker only) and port-strict matching.
- **OPEN-3: Web ↔ app association on Android.** Options: (a) none, user adds the app (current);
  (b) verify Digital Asset Links (`/.well-known/assetlinks.json`) on the device and treat a verified app
  like its domain. Recommendation: (a) for Phase 8, revisit after use; (b) needs network fetches and a
  cache on the device.
- **OPEN-4: Lookalike warning.** When the page's registrable domain is not stored anywhere but its UTS #39
  skeleton equals the skeleton of a stored registrable domain, show "This site looks like example.com but
  is not". It never fills. Recommendation: build it with the extension in Phase 4 (D51) as a separate
  core function with its own test table; it does not change matching.
- **OPEN-5: An exclusion mode.** `never` is inert, not a veto. A "never on this host" exclusion (for
  `domain` rules that should skip `admin.example.com`) is a possible later mode. Recommendation: defer
  until someone needs it.
- **OPEN-6: Android browsers without a reported scheme.** Taken as `http`, which blocks https logins in
  such a browser. Recommendation: measure Edge, Chrome, Firefox and Samsung Internet on Android 14+ in
  Phase 8; if a trusted browser never reports the scheme, add a per-browser "assume https" bit to the
  trusted list rather than changing the default.
- **OPEN-7: Who maintains the trusted Android browser list.** Options: our own small list, or derive it
  from Google's published privileged-browsers JSON at release time. Recommendation: our own list, seeded
  from Google's, reviewed in the same PR as other core data.
- **OPEN-8: Regex shape.** Kept as specified (full-URL regex) with anchoring, canaries and lints. A
  stricter alternative is "exact host + path regex", which removes the dot and slash hazards entirely
  but cannot express multi-host rules. Recommendation: keep full-URL regex, put it behind an "advanced"
  disclosure in the editor, and look at real use before tightening.
- **OPEN-9: closed by D49.** Cross-origin frames are copy-only by default; an item may allow fill into a
  listed frame origin (§3 `allowed_frame_origins`, §7.1).
- **OPEN-10: IDNA deviations on the platforms (DC-17).** Whether iOS or any trusted Android browser folds
  `ß`/`ς`/ZWJ is unmeasured. Recommendation: measure in Phase 7 and 8, set `folds_idna_deviations` per
  source (§7.4).
- **OPEN-11: Content of the bundled no-sibling list (DC-16).** Start small and well known (form, site
  and document builders of the big providers, common user-upload CDNs) and grow it from use.
  Recommendation: data file in `pvault-core`, reviewed like the PSL. Phase 1 seeded six Google and
  Microsoft builder hosts (§8); review that seed before Phase 4.
- **OPEN-12: Trusted Android browser list stays empty until Phase 8.** The bundled
  `trusted_android_browsers.txt` ships empty: its entries need the Phase 8 measurements (OPEN-6,
  OPEN-10, DC-29) and OPEN-7's seed source. Empty fails safe: every web domain an app reports is treated
  as web content in a non-browser app (§7.2, DC-9), so nothing is filled from Android browsers.
- **OPEN-13: WASM size of the matcher.** `idna`'s ICU4X backend, `regex` and the embedded PSL all add to
  the WASM module the extension loads. Measure once the WASM wrapper is wired (Phase 4); the
  `unicode-rs` IDNA adapter (§11) is the fallback if it is too large.

## 15. Concerns for the owner

1. **The iOS QuickType bar is matched by iOS, not by us**, and a QuickType fill cannot be re-checked by
   our matcher at all (DC-18). Decided (D40, D45): QuickType identities are allowed, passkeys included,
   and verified on a device in Phase 7 (§7.3); identities are registered only where iOS's observed
   behaviour equals this spec. If none passes, the owner loses the QuickType bar and uses the AutoFill
   sheet instead.
2. **Passkeys don't follow D7.** WebAuthn lets an RP ID be a registrable parent domain of the page, so a
   passkey for `example.com` works on `login.example.com` by design. That's the web platform's rule, and
   the browser or OS enforces it. Worth knowing so it isn't reported as a matcher bug.
3. **Imported logins will mostly show up as siblings at first.** Edge and Apple exports often store
   `www.` or a marketing host while the login form is on `login.`/`accounts.`. With exact-host default,
   the first visit gives "1 login for another subdomain" rather than a fill. That's D7 working; the
   "Also use on this host" button in the sibling sheet makes it a one-time cost per site (decided, D39).
   The rotation queue (Phase 6, D51) can do the same while the user is on the change-password page anyway.
4. **Regex is the one place a typo is a phishing hole.** Anchoring and canaries stop the worst cases, not
   all of them (cases re-016, re-017). Recommend hiding it behind an "advanced" control.
5. **https logins are never offered on http** (decided, D39). Old http-only devices need their entries
   stored as `http://`. The importer keeps whatever scheme the CSV had, so most will just work.
6. **`host` mode ignores the port only on public hostnames.** On IPs, loopback, single-label and
   intranet names it compares ports (DC-15). On a public hostname, two services on different ports share
   logins unless the user picks `host+port`. That follows browser cookie scope and D7's "exact host"
   (decided, D39).
7. **Cross-origin frames are copy-only by default** (D49). Embedded SSO or payment frames need a
   one-time "allow this frame inside this site" step per item (`allowed_frame_origins`).
8. **Logins in Android in-app browsers are never offered** (DC-9). A chat app opening a site in its own
   WebView gets copy only, even when the site is legitimate.

## 16. Review resolution

Round 1: `review/deploy-clients.md`, matcher-relevant findings, and `OWNER-DECISIONS.md` B18.

| Finding | Change |
|---|---|
| DC-8 | §7.1 "Fill binding": fills addressed by `documentId`, origin re-checked in the content script, `sender.documentId` checked on the ack. A client test, not a table case. |
| DC-9 | §7.2: web content (reported `webDomain` or WebView ancestor) in a non-browser app → `no_match` for everything, with a context warning. `in_webview` added to the Android context. Cases and-019, and-020; and-014 unchanged. |
| DC-13 / B18 | Decided by the owner (D49). §3 item field `allowed_frame_origins` (renamed from `frame_origins`, element `{ origin, top }`); §7.1 cross-origin fill copy-only by default, allowed per item for an exact frame origin under a named top registrable domain. OPEN-9 closed. frm-002, 004, 006, 007, 008 carry `copy_only`; frm-010..012, and frm-013..015 (cases v3). |
| DC-15 | §2 port-strict and non-unique hosts; loopback set extended (`0.0.0.0`, `[::]`, IPv4-mapped loopback); §5 `host` rewritten; `non_unique_host` flag (picker only). ip-006, ip-011, dom-019 → `no_match`; new ip-024, 025, 030..038. OPEN-2 closed. |
| DC-16 | §8 no-sibling list (bundled + per account); "Fill once" only from the toolbar popup; "Also use on" needs a typed confirmation. New host-051..054, rank-007, fixture `no_sibling_hosts`, OPEN-11. The review's real-world Google example became a synthetic `example.net` equivalent to keep the table synthetic. |
| DC-17 | New §7.4: platform-converted domains, measurement in Phase 7/8, per-source `folds_idna_deviations`. New idn-015..022, ios-011, ios-012, OPEN-10. |
| DC-18 / B9, B14 | Owner allowed QuickType identities incl. passkeys, verified in Phase 7 (D40, D45). §7.3: QuickType is a Phase 7 verification gate with the concrete test list; registration rules (no D24, http, non-unique, domain/prefix/regex entries); `userInteractionRequired` when in doubt. Concern 1 updated. |
| DC-29 | §7.2: only browsers with native autofill integration on the trusted list; `possibly_framed` flag on Android browser contexts (and-013, and-016); per-browser behaviour recorded. |
| DC-32 | §5 `prefix`: editor text saying it narrows suggestions and is not a boundary. |
| DC-33 | §5 Android apps step 4: pin prompt shows signer digest and installer package, warns on unexpected installers. |
| and-005 format | `page_certs` split into `page_signers` and `page_lineage`; and-005 now `signers [b]`, `lineage [a]`. New and-021 (two signers, one pinned → `no_match`) and and-022 (both pinned → `match`). |
| 12 proposed cases | All added: idn-015 (ß), ios-011 (platform folding), ip-024 (`0.0.0.0`), ip-025 (IPv4-mapped loopback), ip-026/027 (`localhost.` with both ports), ip-028 (IPv4 trailing dot), ip-029 (`1.2.3.4.5`), host-050 (`xn--zz`), host-049 (empty port), and-019 (AutoSpill), host-051 (user-content sibling, synthetic), ip-030 (`192.168.1.1:8443`). |

Nothing was rejected. Two adjustments to proposals: DC-16's real-world `google.com` case is synthetic
here, and DC-17's "treat `ss`/`σ` matches as unverified" applies only to sources measured as folding,
so it does not flag every host containing `ss` (`access`, `business`) before there is evidence.

## 17. Owner decisions applied (2026-11-12)

| Decision | What changed here |
|---|---|
| D38 | Header: the extension is the main caller of the matcher; the item editor (`validate_entry`, `lint_regex`, `preview`) lives in the native apps; the web viewer never fills or edits match rules. §7.1 is extension-only. §9 version-skew example now names the extension. |
| D39 | Scheme policy (§4), `host` port rule (§5) and the `www.` sibling path (concern 3) marked decided; concerns 3, 5, 6 reworded. No rule changed. |
| D40, D45 | §7.3: QuickType identities allowed, passkey identities (credential id, user handle) included, behind the Phase 7 verification gate. Concern 1 reworded. |
| D49 | §3 item field renamed `allowed_frame_origins` (`{ origin, top }`, serialized normalised origin); §7.1 rewritten as decided; OPEN-9 closed; test field `item_allowed_frame_origins`; new cases frm-013..015; cases file version 3 (276 + 7). |
| D51 | Rotation queue is Phase 6 (concern 3); lookalike warning (OPEN-4) goes with the extension in Phase 4. iOS Phase 7 and Android Phase 8 references were already right. |
| D7 | Unchanged. |

## 18. Phase 1 implementation feedback (2026-11-12)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| header | Module name is `matcher` | `src/matcher/mod.rs` |
| §4 | Scheme-less `host:port` parses as a scheme and is inert; the editor hints | `src/matcher/normalise.rs` (`has_scheme`) |
| §6 | **Security fix**: the pattern must compile on its own before it is anchored (closes the `)\|(?:` anchor escape) | `src/matcher/regex_rule.rs` (`compile`) |
| §8 | No-sibling list path and Phase 1 seed; seed needs review | `src/matcher/data/no_sibling_hosts.txt` |
| §9 | PSL at `src/matcher/data/`, `PSL-VERSION` fields, refresh steps, MPL-2.0 in the core's licence | `src/matcher/psl.rs`, `src/matcher/data/PSL-VERSION` |
| §12 | `ItemUrls` carries `allowed_frame_origins`; `explain` takes the item | `src/matcher/entry.rs` (`ItemUrls`), `src/matcher/engine.rs` (`explain`) |
| §13 | `re-017` gains `non_unique_host` (generator line fixed, JSON regenerated, still v3); `psl_snapshot` path | `docs/spec/tools/gen_url_cases.py`, `tests/matcher_cases.rs` (`KNOWN_FAILING` can go) |
| §14 | OPEN-11 notes the seed; new OPEN-12 (empty trusted-browser list until Phase 8), OPEN-13 (WASM size) | `src/matcher/data/trusted_android_browsers.txt` |
| §7.1 | **Security fix** (review 2026-11-12): an allowance never lifts `copy_only` when the top page is plain `http:` on a host that is neither loopback nor port-strict. Covered by `tests/matcher_api.rs` (`frame_allowance_needs_a_secure_top_page`); added to `url-matching-cases.json` in Phase 3 (run by `pvault-core/tests/matcher_cases.rs` and the wasm table): `frm-016` frame `https://login.example.net/`, top `http://www.example.com/`, allowance `{https://login.example.net, example.com}` → match, `cross_origin_frame` + `copy_only`; `frm-017` same with top `http://localhost:3000/`, allowance top `localhost` → match, `cross_origin_frame` only; `frm-018` same with top `http://192.168.1.20/`, allowance top `192.168.1.20` → `cross_origin_frame` only | `src/matcher/engine.rs` (`resolve_web`, `top_key`) |
| §7.4 | **Security fix** (review 2026-11-12): a regex match from a source that folds IDNA deviations carries `copy_only` (a pattern has no stored host to check for `ss`/`σ`) | `src/matcher/engine.rs` (`eval_web`), `tests/matcher_api.rs` |
| §3, §12 | **Security fix** (review 2026-11-12): `ItemUrls::from_overview` gates on `Overview::fill_eligible` (an overview needing a newer reader is never offered, data-model §1.2 rule 3); new `Details::fill_eligible` for the details part's own version, checked by the fill path before it uses the password | `src/matcher/entry.rs`, `src/model/item.rs` |
| §12 | WASM `matchWeb`: an `android_app` entry with a digest that doesn't parse is inert (`Unreadable`), never an unpinned entry | `crates/pvault-wasm/src/matching.rs` (`entry`) |
| §7.5 | Hotkey picker: search by name only (title, then username, then URL text; every query word must match); the window title is shown as the fill target, never used to filter or preselect | `crates/pvault-picker/src/search.rs` |
| §2, §5 domain | **Security fix** (orchestrator 2026-11-23, audit run 1 C6): domain mode keeps the port-strict rule on port-strict page hosts that have a registrable domain. dom-029..031 → `no_match`; controls dom-032 (same port, subdomain → match) and dom-033 (public host, other port → match, D39 untouched) | `src/matcher/engine.rs` (`eval_web`, `WebMode::Domain`) |
