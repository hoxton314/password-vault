#!/usr/bin/env python3
"""Generates docs/spec/url-matching-cases.json (spec: docs/spec/url-matching.md).

Run: python3 -I docs/spec/tools/gen_url_cases.py docs/spec/url-matching-cases.json
Expectations are hand-written spec values, not computed. Edit them here, never in the JSON.
"""
import json, sys, collections

A = "aa" * 32   # synthetic pinned app cert digest
B = "bb" * 32   # synthetic other digest
BR = "cc" * 32  # synthetic trusted-browser digest

cases = []
def c(id, mode, value, page, expect, note, **kw):
    rule = {"mode": mode, "value": value}
    if "cert_sha256" in kw:
        rule["cert_sha256"] = kw.pop("cert_sha256")
    d = {"id": id, "rule": rule, "page": page}
    for k in ("page_signers", "page_lineage", "page_web_url", "page_webview", "top", "item_allowed_frame_origins"):
        if k in kw:
            d[k] = kw.pop(k)
    d["expect"] = expect
    if "flags" in kw:
        d["expect_flags"] = kw.pop("flags")
    d["note"] = note
    assert not kw, kw
    cases.append(d)

EX = "https://example.com"

# ---------------- host ----------------
h = "host"
c("host-001", h, EX, "https://example.com/", "match", "Identical host.")
c("host-002", h, EX, "https://example.com/login?next=%2F#top", "match", "Path, query and fragment are ignored by host mode.")
c("host-003", h, "https://example.com/login", "https://example.com/other", "match", "Path of the stored URL is ignored by host mode.")
c("host-004", h, EX, "https://EXAMPLE.COM/", "match", "Hosts are lower-cased by the WHATWG parser.")
c("host-005", h, "https://Example.Com", "https://example.com/", "match", "Stored host is lower-cased too.")
c("host-006", h, "example.com", "https://example.com/", "match", "Scheme-less stored value gets https:// prepended.")
c("host-007", h, EX, "https://example.com:8443/", "match", "host mode ignores the port (non-loopback host).")
c("host-008", h, EX, "https://example.com:443/", "match", "Default port is dropped by the parser.")
c("host-009", h, EX, "https://example.com./", "match", "One trailing dot is stripped before comparison.")
c("host-010", h, "https://example.com.", "https://example.com/", "match", "Trailing dot on the stored side is stripped too.")
c("host-011", h, EX, "https://example.com../", "no_match", "Empty label after stripping one dot: host invalid.")
c("host-012", h, EX, "https://user:pw@example.com/", "match", "Userinfo is discarded; the connection still goes to example.com.")
c("host-013", h, "https://admin@example.com", "https://example.com/", "match", "Userinfo in the stored value is stripped (the editor warns).")
c("host-014", h, EX, "https://example.com@evil.test/", "no_match", "Userinfo trick: the host is evil.test.")
c("host-015", h, EX, "https://example.com:443@evil.test/", "no_match", "Userinfo that looks like a port: host is evil.test.")
c("host-016", h, EX, "https://example.com.evil.test/", "no_match", "Suffix trick: different registrable domain, not a sibling.")
c("host-017", h, EX, "https://example-com.evil.test/", "no_match", "Hyphen lookalike.")
c("host-018", h, EX, "https://notexample.com/", "no_match", "Label-boundary: notexample.com is not example.com.")
c("host-019", h, EX, "https://evil.test/example.com", "no_match", "Host in the path.")
c("host-020", h, EX, "https://evil.test/https://example.com/", "no_match", "Full URL in the path.")
c("host-021", h, EX, "https://evil.test/login?next=https://example.com/", "no_match", "Open-redirect parameter on the attacker's page.")
c("host-022", h, EX, "https://example.com/redirect?to=https://evil.test/", "match", "The form is on example.com itself; where it redirects later is irrelevant.")
c("host-023", h, EX, "https://evil.test#@example.com", "no_match", "Fragment containing @: host is evil.test.")
c("host-024", h, EX, "https://evil.test?@example.com", "no_match", "Query containing @: host is evil.test.")
c("host-025", h, EX, "https://example.com%2eevil.test/", "no_match", "Percent-decoded host becomes example.com.evil.test.")
c("host-026", h, EX, "https://example.com%40evil.test/", "no_match", "Percent-decoded @ is a forbidden host code point: parse failure.")
c("host-027", h, EX, "https://example.com\\@evil.test/", "match", "WHATWG treats \\ as / for special schemes: host is example.com, path /@evil.test. Same as the browser.")
c("host-028", h, EX, "http://example.com/", "no_match", "http downgrade of an https-stored login is never offered.")
c("host-029", h, "http://example.com", "https://example.com/", "match", "Upgrade (stored http, page https) is allowed.")
c("host-030", h, "http://example.com", "http://example.com/", "match", "http stored, http page.", flags=["insecure_page"])
c("host-031", h, EX, "https://www.example.com/", "sibling", "No www folding: www is a sibling subdomain.")
c("host-032", h, "https://git.example.com", "https://drive.example.com/", "sibling", "D7 case: git.* is never offered on drive.* automatically.")
c("host-033", h, "https://git.example.com", "https://example.com/", "sibling", "Apex of the same registrable domain is a sibling.")
c("host-034", h, "https://git.example.com", "https://a.b.git.example.com/", "sibling", "Deeper subdomain is a sibling, not a match.")
c("host-035", h, "https://git.example.com", "https://drive.example.com./", "sibling", "Trailing dot does not hide a sibling.")
c("host-036", h, "http://git.example.com", "https://drive.example.com/", "sibling", "Sibling with scheme upgrade.")
c("host-037", h, "https://git.example.com", "http://drive.example.com/", "no_match", "Downgrade blocks siblings too.")
c("host-038", h, EX, "https://example.net/", "no_match", "Different TLD.")
c("host-039", h, EX, "https://example.org/", "no_match", "Different TLD.")
c("host-040", h, "https://shop.example.co.uk", "https://example.co.uk/", "sibling", "co.uk is a public suffix; registrable domain example.co.uk.")
c("host-041", h, "https://foo.co.uk", "https://bar.co.uk/", "no_match", "Two registrable domains under co.uk.")
c("host-042", h, "https://alice.github.io", "https://bob.github.io/", "no_match", "PSL private section: github.io tenants are separate registrable domains, never siblings.")
c("host-043", h, "https://www.alice.github.io", "https://alice.github.io/", "sibling", "Same tenant (registrable alice.github.io).")
c("host-044", h, "https://alice.herokuapp.com", "https://mallory.herokuapp.com/", "no_match", "Private suffix herokuapp.com.")
c("host-045", h, "https://example.com/", "ftp://example.com/", "no_match", "Only http/https pages are matchable.")
c("host-046", h, "ftp://example.com", "https://example.com/", "no_match", "Non-http(s) stored value is inert.")
c("host-047", h, "not a url at all", "https://example.com/", "no_match", "Unparseable stored value is inert.")
c("host-048", h, "", "https://example.com/", "no_match", "Empty stored value is inert.")

# ---------------- IP literals and localhost ----------------
c("ip-001", h, "http://192.0.2.10", "http://192.0.2.10/", "match", "IPv4 literal.", flags=["insecure_page"])
c("ip-002", h, "http://192.0.2.10", "http://0xC0.0x00.0x02.0x0A/", "match", "Hex IPv4 parts canonicalise to 192.0.2.10.", flags=["insecure_page"])
c("ip-003", h, "http://192.0.2.10", "http://3221225994/", "match", "Single 32-bit number canonicalises to 192.0.2.10.", flags=["insecure_page"])
c("ip-004", h, "http://192.0.2.10", "http://0300.0.02.012/", "match", "Octal IPv4 parts canonicalise to 192.0.2.10.", flags=["insecure_page"])
c("ip-005", h, "http://192.0.2.10", "http://192.0.2.11/", "no_match", "Different IP; IPs never have siblings.")
c("ip-006", h, "http://192.0.2.10", "http://192.0.2.10:8080/", "no_match", "DC-15: IP literals are port-strict (one address, many services and local users).")
c("ip-007", h, "http://192.0.2.10", "http://[::ffff:192.0.2.10]/", "no_match", "IPv4-mapped IPv6 is not unified with IPv4.")
c("ip-008", h, "https://[2001:db8::1]", "https://[2001:DB8::1]/", "match", "IPv6 hex is lower-cased.")
c("ip-009", h, "https://[2001:db8::1]", "https://[2001:0db8:0000:0000:0000:0000:0000:0001]/", "match", "IPv6 is compressed to the RFC 5952 form.")
c("ip-010", h, "https://[2001:db8::1]", "https://[2001:db8::2]/", "no_match", "Different IPv6 address.")
c("ip-011", h, "https://[2001:db8::1]", "https://[2001:db8::1]:8443/", "no_match", "DC-15: IPv6 literals are port-strict too.")
c("ip-012", h, "https://[2001:db8::1]", "https://[fe80::1%25eth0]/", "no_match", "Zone identifiers are rejected by the WHATWG parser.")
c("ip-013", h, "http://localhost:3000", "http://localhost:3000/app", "match", "Loopback host, same port.")
c("ip-014", h, "http://localhost:3000", "http://localhost:5173/", "no_match", "Loopback: host mode also compares the port (any local process can bind a port).")
c("ip-015", h, "http://LOCALHOST:3000", "http://localhost:3000/", "match", "Case.")
c("ip-016", h, "http://localhost:3000", "http://127.0.0.1:3000/", "no_match", "No aliasing between localhost and 127.0.0.1.")
c("ip-017", h, "http://127.0.0.1:8080", "http://127.1:8080/", "match", "Short IPv4 form canonicalises to 127.0.0.1.")
c("ip-018", h, "http://127.0.0.1:8080", "http://127.0.0.1:9090/", "no_match", "Loopback port check.")
c("ip-019", h, "http://[::1]:8080", "http://[::1]:8080/", "match", "IPv6 loopback.")
c("ip-020", h, "http://[::1]:8080", "http://[::1]:8081/", "no_match", "IPv6 loopback port check.")
c("ip-021", h, "http://app.localhost:3000", "http://app.localhost:4000/", "no_match", "*.localhost is loopback: port compared.")
c("ip-022", h, "http://nas", "http://nas/", "match", "Single-label intranet host: not globally unique, picker only.", flags=["insecure_page", "non_unique_host"])
c("ip-023", h, "http://nas", "http://nas.evil.test/", "no_match", "Single-label host has no registrable domain, so no siblings.")

# ---------------- IDN ----------------
c("idn-001", h, "https://bücher.example", "https://xn--bcher-kva.example/", "match", "Unicode stored, punycode page: compared as A-labels.", flags=["non_unique_host"])
c("idn-002", h, "https://xn--bcher-kva.example", "https://bücher.example/", "match", "Punycode stored, Unicode page.", flags=["non_unique_host"])
c("idn-003", h, "https://bücher.example", "https://BÜCHER.example/", "match", "UTS #46 case mapping.", flags=["non_unique_host"])
c("idn-004", h, "https://bücher.example", "https://bücher.example/", "match", "NFD input is normalised to NFC by UTS #46.", flags=["non_unique_host"])
c("idn-005", h, "https://bücher.example", "https://bucher.example/", "no_match", "Dropping the diacritic is a different name.")
c("idn-006", h, "https://bücher.example", "https://XN--BCHER-KVA.example/", "match", "Upper-case A-label is lower-cased.", flags=["non_unique_host"])
c("idn-007", h, EX, "https://exаmple.com/", "no_match", "Lookalike: Cyrillic U+0430 in place of Latin a. Different A-label, different registrable domain.")
c("idn-008", h, EX, "https://ехаmple.com/", "no_match", "Mixed Cyrillic/Latin lookalike.")
c("idn-009", h, EX, "https://examplе.com/", "no_match", "Cyrillic U+0435 for e.")
c("idn-010", h, EX, "https://ｅｘａｍｐｌｅ.com/", "match", "Full-width Latin maps to ASCII under UTS #46; the browser navigates to example.com too.")
c("idn-011", h, EX, "https://example。com/", "match", "Ideographic full stop U+3002 maps to '.'.")
c("idn-012", h, EX, "https://exam­ple.com/", "match", "Soft hyphen is ignored by UTS #46; the browser navigates to example.com.")
c("idn-013", h, "https://xn--bcher-kva.example", "https://xn--bcher-kva.example.evil.test/", "no_match", "Punycode suffix trick.")
c("idn-014", h, "https://login.bücher.example", "https://konto.bücher.example/", "sibling", "Sibling under an IDN registrable domain.", flags=["non_unique_host"])

# ---------------- host+port ----------------
hp = "host+port"
c("hp-001", hp, "https://example.com:8443", "https://example.com:8443/x", "match", "Same host and port.")
c("hp-002", hp, "https://example.com:8443", "https://example.com/", "no_match", "Port mismatch (443 vs 8443).")
c("hp-003", hp, EX, "https://example.com:443/", "match", "Explicit default port equals the implicit one.")
c("hp-004", hp, EX, "https://example.com:8443/", "no_match", "Implicit 443 vs 8443.")
c("hp-005", hp, EX, "https://example.com:80/", "no_match", "Port confusion: https on port 80 is a different service.")
c("hp-006", hp, "http://example.com", "https://example.com/", "match", "Upgrade with both ports at their scheme default.")
c("hp-007", hp, "http://example.com:8080", "https://example.com:8080/", "match", "Upgrade, same explicit port.")
c("hp-008", hp, "https://example.com:8443", "http://example.com:8443/", "no_match", "Downgrade.")
c("hp-009", hp, "https://example.com:8443", "https://other.example.com:8443/", "sibling", "Different host, same registrable domain.")
c("hp-010", hp, "https://example.com:8443", "https://other.example.com:9443/", "sibling", "Sibling is about the host; the port does not matter for the hint.")
c("hp-011", hp, "https://[2001:db8::1]:8443", "https://[2001:db8:0::1]:8443/", "match", "IPv6 canonical form plus port.")
c("hp-012", hp, "http://192.0.2.10:8080", "http://192.0.2.10:8081/", "no_match", "IPv4 port mismatch.")
c("hp-013", hp, "https://example.com:8443", "https://example.com:08443/", "match", "Leading zeros in the port are parsed numerically.")
c("hp-014", hp, "https://example.com:8443", "https://example.com:70000/", "no_match", "Port out of range: parse failure.")

# ---------------- domain ----------------
d = "domain"
c("dom-001", d, "https://www.example.com", "https://login.example.com/", "match", "Same registrable domain.")
c("dom-002", d, "https://www.example.com", "https://example.com/", "match", "Apex.")
c("dom-003", d, "https://www.example.com", "https://a.b.c.example.com/", "match", "Deep subdomain.")
c("dom-004", d, "https://www.example.com", "https://example.net/", "no_match", "Different registrable domain.")
c("dom-005", d, "https://www.example.com", "https://example.com.evil.test/", "no_match", "Suffix trick.")
c("dom-006", d, "https://www.example.com", "https://evilexample.com/", "no_match", "Label boundary.")
c("dom-007", d, "https://www.example.com", "http://login.example.com/", "no_match", "Downgrade.")
c("dom-008", d, "https://www.example.com", "https://login.example.com.:8443/", "match", "Trailing dot and port are irrelevant in domain mode.")
c("dom-009", d, "https://shop.example.co.uk", "https://example.co.uk/", "match", "Registrable domain example.co.uk.")
c("dom-010", d, "https://shop.example.co.uk", "https://other.co.uk/", "no_match", "co.uk is a public suffix.")
c("dom-011", d, "https://alice.github.io", "https://bob.github.io/", "no_match", "Private-section suffix github.io separates tenants.")
c("dom-012", d, "https://alice.github.io", "https://docs.alice.github.io/", "match", "Same tenant.")
c("dom-013", d, "https://github.io", "https://github.io/", "match", "Stored host is itself a public suffix: falls back to exact host.")
c("dom-014", d, "https://github.io", "https://alice.github.io/", "no_match", "A public suffix never covers its tenants.")
c("dom-015", d, "https://co.uk", "https://example.co.uk/", "no_match", "ICANN suffix stored: exact host only.")
c("dom-016", d, "https://alice.blogspot.com", "https://bob.blogspot.com/", "no_match", "Private suffix blogspot.com.")
c("dom-017", d, "http://192.0.2.10", "http://192.0.2.10/", "match", "IP literal: domain mode degrades to exact host.", flags=["insecure_page"])
c("dom-018", d, "http://192.0.2.10", "http://192.0.2.11/", "no_match", "No registrable domain for IPs.")
c("dom-019", d, "https://[2001:db8::1]", "https://[2001:db8::1]:8443/", "no_match", "IP: domain mode falls back to host mode, which is port-strict on IPs (DC-15).")
c("dom-020", d, "https://shop.example.ck", "https://a.shop.example.ck/", "match", "Wildcard rule *.ck: registrable domain is shop.example.ck.")
c("dom-021", d, "https://shop.example.ck", "https://other.example.ck/", "no_match", "*.ck makes example.ck a public suffix.")
c("dom-022", d, "https://www.ck", "https://a.www.ck/", "match", "Exception rule !www.ck: www.ck is registrable.")
c("dom-023", d, "https://app.corp.test", "https://wiki.corp.test/", "match", "Not in the PSL: default rule '*' makes corp.test registrable. Non-PSL TLD: non-unique.", flags=["non_unique_host"])
c("dom-024", d, "http://nas", "http://nas/", "match", "Single-label host: no registrable domain, exact fallback.", flags=["insecure_page", "non_unique_host"])
c("dom-025", d, "http://nas", "http://x.nas/", "no_match", "Exact fallback does not cover subdomains.")
c("dom-026", d, "https://bücher.example", "https://shop.xn--bcher-kva.example/", "match", "IDN registrable domain compared as A-labels.", flags=["non_unique_host"])
c("dom-027", d, "https://www.example.com", "https://exаmple.com/", "no_match", "IDN lookalike.")
c("dom-028", d, "http://localhost:3000", "http://localhost:4000/", "no_match", "localhost has no registrable domain, so domain mode falls back to host mode, which compares ports on loopback hosts.")
c("dom-029", d, "http://app.localhost:3000", "http://app.localhost:4000/", "no_match", "*.localhost is port-strict: domain mode compares ports (audit run 1, C6).")
c("dom-030", d, "http://app.localhost:3000", "http://x.app.localhost:5555/", "no_match", "Port-strict page host: another port is refused even under the same registrable domain (C6).")
c("dom-031", d, "https://nas.lan:8443", "https://nas.lan:9999/", "no_match", "Special-use .lan is port-strict: domain mode compares ports (C6).")
c("dom-032", d, "http://app.localhost:3000", "http://x.app.localhost:3000/", "match", "Port-strict page host, same port: the same listener, so a subdomain still matches (C6 control).")
c("dom-033", d, "https://example.com", "https://www.example.com:8443/", "match", "Public hostname: domain mode still ignores the port (D39 untouched by C6).")

# ---------------- prefix ----------------
p = "prefix"
c("pre-001", p, "https://example.com/app", "https://example.com/app", "match", "Exact path.")
c("pre-002", p, "https://example.com/app", "https://example.com/app/", "match", "Segment boundary: trailing slash.")
c("pre-003", p, "https://example.com/app", "https://example.com/app/settings?x=1#y", "match", "Deeper path; page query and fragment ignored when the stored value has no query.")
c("pre-004", p, "https://example.com/app", "https://example.com/application", "no_match", "Segment-aware: /app does not cover /application.")
c("pre-005", p, "https://example.com/app", "https://example.com/App", "no_match", "Paths are case-sensitive.")
c("pre-006", p, "https://example.com/app", "https://example.com/", "no_match", "Shorter path.")
c("pre-007", p, "https://example.com/app/", "https://example.com/app", "no_match", "Stored trailing slash requires it on the page.")
c("pre-008", p, "https://example.com/app/", "https://example.com/app/x", "match", "Stored trailing slash, deeper page.")
c("pre-009", p, "https://example.com/app", "http://example.com/app", "no_match", "Downgrade.")
c("pre-010", p, "http://example.com/app", "https://example.com/app/x", "match", "Upgrade.")
c("pre-011", p, "https://example.com/app", "https://example.com:8443/app", "no_match", "Prefix pins the effective port.")
c("pre-012", p, "https://example.com:8443/app", "https://example.com:8443/app/x", "match", "Explicit port on both.")
c("pre-013", p, "https://example.com/app", "https://other.example.com/app", "sibling", "Host differs, same registrable domain.")
c("pre-014", p, "https://example.com/app", "https://example.com.evil.test/app", "no_match", "Suffix trick.")
c("pre-015", p, "https://example.com/%7Euser/", "https://example.com/~user/x", "match", "Percent-encoded unreserved characters are decoded before comparison.")
c("pre-016", p, "https://example.com/~user/", "https://example.com/%7euser/x", "match", "Lower-case escape of an unreserved character, decoded.")
c("pre-017", p, "https://example.com/a%2fb", "https://example.com/a/b", "no_match", "%2F is not decoded: it would change the segment structure.")
c("pre-018", p, "https://example.com/a%2fb", "https://example.com/a%2Fb/c", "match", "Remaining escapes are compared with upper-cased hex.")
c("pre-019", p, "https://example.com/app", "https://example.com/app/../admin", "no_match", "Dot segments resolve to /admin.")
c("pre-020", p, "https://example.com/app", "https://example.com/other/../app/x", "match", "Dot segments resolve to /app/x.")
c("pre-021", p, "https://example.com/app", "https://example.com/x/%2e%2e/app/y", "match", "WHATWG treats %2e%2e as a double-dot segment.")
c("pre-022", p, "https://example.com/app", "https://example.com\\app\\x", "match", "Backslashes become slashes for special schemes.")
c("pre-023", p, "https://example.com/login?tenant=acme", "https://example.com/login?tenant=acme&lang=pl", "match", "Stored query: page query must start with it at a parameter boundary.")
c("pre-024", p, "https://example.com/login?tenant=acme", "https://example.com/login?tenant=acmecorp", "no_match", "Not at a parameter boundary.")
c("pre-025", p, "https://example.com/login?tenant=acme", "https://example.com/login", "no_match", "Missing query.")
c("pre-026", p, "https://example.com/login?tenant=acme", "https://example.com/login/x?tenant=acme", "no_match", "With a stored query the path must be equal, not a prefix.")
c("pre-027", p, "https://example.com/app#/login", "https://example.com/app/x", "match", "Stored fragment is dropped at normalisation.")
c("pre-028", p, "https://user@example.com/app", "https://example.com/app", "match", "Stored userinfo stripped.")
c("pre-029", p, "https://example.com/app", "https://user:pw@example.com/app/x", "match", "Page userinfo stripped.")
c("pre-030", p, "https://example.com/app", "https://evil.test/https://example.com/app", "no_match", "Prefix compares structured parts, not raw strings.")
c("pre-031", p, "https://example.com/", "https://example.com/anything", "match", "Root prefix covers the whole origin.")
c("pre-032", p, "https://example.com", "https://example.com/x", "match", "Empty path normalises to / for special schemes.")

# ---------------- regex ----------------
r = "regex"
c("re-001", r, r"https://example\.com/(login|signin).*", "https://example.com/login", "match", "Basic regex.")
c("re-002", r, r"https://example\.com/(login|signin).*", "https://example.com/signin?x=1", "match", "Query is part of the matched string.")
c("re-003", r, r"https://example\.com/(login|signin).*", "https://evil.test/?u=https://example.com/login", "no_match", "Implicit full anchoring: the match must start at the beginning of the URL.")
c("re-004", r, r"example\.com", "https://example.com/", "no_match", "Implicit full anchoring: a substring pattern does not match.")
c("re-005", r, r"https://example\.com/login", "https://example.com/LOGIN", "no_match", "Case-sensitive by default.")
c("re-006", r, r"(?i)https://example\.com/login", "https://example.com/LOGIN", "match", "Inline case-insensitive flag.")
c("re-007", r, r"https://example\.com/login", "https://EXAMPLE.com:443/login", "match", "Matched against the normalised URL (lower-case host, default port dropped).")
c("re-008", r, r"https://example\.com/login", "https://user:pw@example.com/login", "match", "Userinfo removed before matching.")
c("re-009", r, r"https://example\.com/#/login", "https://example.com/#/login", "no_match", "Fragment removed before matching.")
c("re-010", r, r"https://xn--bcher-kva\.example/.*", "https://bücher.example/x", "match", "The matched string is ASCII: hosts are A-labels.", flags=["non_unique_host"])
c("re-011", r, r"https://bücher\.example/.*", "https://bücher.example/x", "no_match", "Non-ASCII literal can never match; the editor rejects it.")
c("re-012", r, r"https?://example\.com/.*", "http://example.com/x", "match", "The user's pattern explicitly allows http.", flags=["insecure_page"])
c("re-013", r, r"https://example\.com/.*", "http://example.com/x", "no_match", "Pattern pins https.")
c("re-014", r, r".*", "https://evil.test/", "no_match", "Rejected: the pattern matches the canary URLs, so the rule is inert.")
c("re-015", r, r"https://.*", "https://evil.test/", "no_match", "Rejected by the canary check.")
c("re-016", r, r"https://login.example.com/.*", "https://login-example.com/x", "match", "HAZARD, documented on purpose: unescaped dots match any character. The editor must lint this.")
c("re-017", r, r"https://example\.com.*", "https://example.com.evil.test/", "match", "HAZARD, documented on purpose: no / after the host. The editor must lint this.", flags=["non_unique_host"])
c("re-018", r, r"https://example\.com/(", "https://example.com/(", "no_match", "Invalid pattern: rule is inert.")
c("re-019", r, r"https://(a)\1\.example/", "https://aa.example/", "no_match", "Backreferences are unsupported by the regex crate: compile error, rule inert.")
c("re-020", r, r"https://example\.com/(?=x).*", "https://example.com/x", "no_match", "Look-around unsupported: compile error, rule inert.")
c("re-021", r, r"(?:(?:a{100}){100}){100}", "https://example.com/", "no_match", "Exceeds the compiled size limit: rule inert.")
c("re-022", r, r"https://example\.com/.*", "data:text/html,https://example.com/", "no_match", "Scheme gate runs before the regex.")
c("re-023", r, r"https://git\.example\.com/.*", "https://drive.example.com/", "no_match", "Regex rules never produce sibling hints.")
c("re-024", r, r"(?m)https://example\.com/x$", "https://example.com/x", "match", "Anchors are \\A..\\z, so (?m) cannot weaken them.")
c("re-025", r, r"https://example\.com/app/.*", "https://example.com/other/../app/x", "match", "Dot segments are resolved before matching.")
c("re-026", r, r"https://192\.0\.2\.10/.*", "https://3221225994/x", "match", "Canonical IPv4 is what the pattern sees.")

# ---------------- never ----------------
n = "never"
c("nev-001", n, EX, "https://example.com/", "no_match", "never matches nothing.")
c("nev-002", n, "https://git.example.com", "https://drive.example.com/", "no_match", "never produces no sibling hint.")
c("nev-003", n, "http://localhost:3000", "http://localhost:3000/", "no_match", "never on loopback.")

# ---------------- schemes ----------------
for i, (pg, why) in enumerate([
    ("data:text/html,<form><input type=password></form>", "data: has an opaque origin."),
    ("blob:https://example.com/0b6c4f0e-1111-4222-8333-944455556666", "blob: documents are not filled; the extension may offer copy instead."),
    ("javascript:alert(1)", "javascript: URLs are never a context."),
    ("file:///home/user/login.html", "Local files are never matched."),
    ("chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html", "Extension pages, including our own."),
    ("edge://settings/passwords", "Browser-internal pages."),
    ("about:blank", "about:blank has no URL of its own to match."),
    ("view-source:https://example.com/", "view-source is not a page context."),
    ("wss://example.com/socket", "WebSocket URLs are not page contexts."),
    ("android://com.example.app", "Bitwarden-style android:// strings are not web URLs; apps use android-app: contexts."),
], start=1):
    c(f"sch-{i:03d}", h, EX, pg, "no_match", why)

# ---------------- Android apps ----------------
aa = "android_app"
c("and-001", aa, "com.example.app", "android-app:com.example.app", "match", "Package only, no pinned cert: matches but needs a deliberate action and offers to pin.", page_signers=[A], flags=["app_unpinned"])
c("and-002", aa, "com.example.app", "android-app:com.example.app", "match", "Pinned cert present.", cert_sha256=[A], page_signers=[A])
c("and-003", aa, "com.example.app", "android-app:com.example.app", "no_match", "Same package, different signer: a sideloaded impostor.", cert_sha256=[A], page_signers=[B])
c("and-004", aa, "com.example.app", "android-app:com.example.app", "no_match", "Cert pinned but the client supplied none.", cert_sha256=[A], page_signers=[])
c("and-005", aa, "com.example.app", "android-app:com.example.app", "match", "Signing-key rotation: the pinned old cert is in the app's lineage; the current signer is new.", cert_sha256=[A], page_signers=[B], page_lineage=[A])
c("and-006", aa, "com.example.app", "android-app:com.example.app", "match", "Digest input with colons and upper case normalises to plain lower-case hex.", cert_sha256=[":".join(["AA"] * 32)], page_signers=[A])
c("and-007", aa, "com.example.app", "android-app:com.example.app.evil", "no_match", "Package prefix trick.", page_signers=[B])
c("and-008", aa, "com.example.app", "android-app:com.example.ap", "no_match", "Truncated package.", page_signers=[B])
c("and-009", aa, "com.example.app", "android-app:com.Example.app", "no_match", "Package names are case-sensitive.", page_signers=[B])
c("and-010", aa, "com.example.app", "android-app:com.example.other", "no_match", "App rules never produce sibling hints.", page_signers=[B])
c("and-011", aa, "com.example.app", "https://app.example.com/", "no_match", "App rule against a web page.")
c("and-012", h, EX, "android-app:com.example.app", "no_match", "No automatic web-to-app association (no Digital Asset Links lookup).", page_signers=[A])
c("and-013", h, EX, "android-app:com.example.browser", "match", "Trusted browser (fixture) reporting a web URL: evaluated as that web URL. Android cannot tell frames from the top (DC-29).", page_signers=[BR], page_web_url="https://example.com/login", flags=["possibly_framed"])
c("and-014", h, EX, "android-app:com.evil.app", "no_match", "Untrusted app claiming a web domain: the claim is ignored, context is the app.", page_signers=[B], page_web_url="https://example.com/login")
c("and-015", h, EX, "android-app:com.example.browser", "no_match", "Trusted browser package name but wrong signer: claim ignored.", page_signers=[B], page_web_url="https://example.com/login")
c("and-016", h, "https://git.example.com", "android-app:com.example.browser", "sibling", "Sibling through a trusted browser.", page_signers=[BR], page_web_url="https://drive.example.com/", flags=["possibly_framed"])
c("and-017", h, EX, "android-app:com.example.browser", "no_match", "Trusted browser that reports a domain but no scheme: treated as http://example.com/, so an https login is not offered.", page_signers=[BR], page_web_url="example.com")
c("and-018", aa, "not a package", "android-app:not", "no_match", "Invalid package grammar in the rule: inert.", page_signers=[B])

# ---------------- iOS ----------------
c("ios-001", h, EX, "ios-domain:example.com", "match", "Domain service identifier evaluated as https://example.com/.")
c("ios-002", h, EX, "ios-domain:EXAMPLE.com", "match", "Case.")
c("ios-003", h, EX, "ios-domain:login.example.com", "sibling", "Sibling from an app's associated domain.")
c("ios-004", h, EX, "ios-domain:example.com.evil.test", "no_match", "Suffix trick.")
c("ios-005", h, "https://bücher.example", "ios-domain:xn--bcher-kva.example", "match", "IDN.", flags=["non_unique_host"])
c("ios-006", p, "https://example.com/login", "ios-url:https://example.com/login/step1", "match", "URL service identifier keeps its path.")
c("ios-007", p, "https://example.com/login", "ios-domain:example.com", "no_match", "Domain identifiers are evaluated at path /.")
c("ios-008", h, EX, "ios-url:http://example.com/", "no_match", "Downgrade through a URL identifier.")
c("ios-009", aa, "com.example.app", "ios-domain:example.com", "no_match", "Android rules never match iOS contexts.", cert_sha256=[A])
c("ios-010", d, "https://www.example.com", "ios-domain:auth.example.com", "match", "domain mode with an iOS domain identifier.")

# ---------------- frames ----------------
c("frm-001", h, EX, "https://example.com/login", "match", "Same-origin frame: no flag.", top="https://example.com/")
c("frm-002", h, "https://login.example.net", "https://login.example.net/", "match", "Cross-origin frame, origin not allowed on the item: listed for copy only, no fill (D49).", top="https://example.com/", flags=["cross_origin_frame", "copy_only"])
c("frm-003", h, EX, "https://evil.test/", "no_match", "Field in an attacker frame on a legitimate page: the top-level URL is not used.", top="https://example.com/")
c("frm-004", h, EX, "https://example.com/login", "match", "Legitimate frame on an attacker page: copy only (D49).", top="https://evil.test/", flags=["cross_origin_frame", "copy_only"])
c("frm-005", h, EX, "about:srcdoc", "no_match", "srcdoc frames inherit an origin but have no URL to match.", top="https://example.com/")
c("frm-006", h, "https://accounts.example.com", "https://accounts.example.com/", "match", "Same-site but cross-origin: still copy only unless allowed on the item.", top="https://www.example.com/", flags=["cross_origin_frame", "copy_only"])
c("frm-007", h, EX, "https://example.com:8443/", "match", "Port difference makes it cross-origin.", top="https://example.com/", flags=["cross_origin_frame", "copy_only"])
c("frm-008", h, "https://git.example.com", "https://drive.example.com/", "sibling", "Sibling inside a cross-origin frame: copy only.", top="https://www.example.org/", flags=["cross_origin_frame", "copy_only"])
c("frm-009", h, EX, "https://example.com/", "no_match", "Top-level document is not http(s): nothing is offered.", top="file:///home/user/x.html")

# ---------------- review round 1 (deploy-clients.md DC-9, DC-15, DC-16, DC-17, B18/D49) ----------------
NUH = "non_unique_host"
c("host-049", h, EX, "https://example.com:/", "match", "Review: an empty port is valid and means the default.")
c("host-050", h, EX, "https://xn--zz.example.com/", "no_match", "Review: invalid punycode label (xn--zz cannot be decoded) is a parse failure, not a sibling.")
c("host-051", h, "https://accounts.example.net", "https://docs.example.net/forms/x", "no_match", "DC-16: docs.example.net is on the no-sibling list (user content); sibling suppressed.")
c("host-052", h, "https://accounts.example.net", "https://abc.usercontent.example.net/", "no_match", "DC-16: wildcard entry *.usercontent.example.net on the no-sibling list.")
c("host-053", h, "https://accounts.example.net", "https://mail.example.net/", "sibling", "Control for DC-16: a sibling not on the list is still hinted.")
c("host-054", h, "https://docs.example.net", "https://docs.example.net/forms/x", "match", "The no-sibling list never blocks a rule the user wrote for that host.")
c("ip-024", h, "http://0.0.0.0:3000", "http://0.0.0.0:5173/", "no_match", "DC-15: 0.0.0.0 reaches loopback; port-strict.")
c("ip-025", h, "http://[::ffff:127.0.0.1]:3000", "http://[::ffff:127.0.0.1]:4000/", "no_match", "DC-15: IPv4-mapped loopback (serialised [::ffff:7f00:1]); port-strict.")
c("ip-026", h, "http://localhost:3000", "http://localhost.:3000/", "match", "Trailing dot on a loopback name: same host, port rule kept.")
c("ip-027", h, "http://localhost:3000", "http://localhost.:4000/", "no_match", "Trailing dot does not escape the loopback port rule.")
c("ip-028", h, "http://192.0.2.10", "http://192.0.2.10./", "match", "WHATWG's IPv4 parser accepts one trailing dot.", flags=["insecure_page"])
c("ip-029", h, "http://192.0.2.10", "http://1.2.3.4.5/", "no_match", "Last label numeric: WHATWG IPv4 failure, never read as a domain.")
c("ip-030", h, "http://192.168.1.1", "http://192.168.1.1:8443/", "no_match", "DC-15: private-address multi-service host; port-strict.")
c("ip-031", h, "http://192.168.1.1", "http://192.168.1.1/", "match", "RFC 1918 address: every network has one. Picker only, never inline.", flags=["insecure_page", NUH])
c("ip-032", h, "http://router.lan", "http://router.lan:8443/", "no_match", "DC-15: non-public TLD .lan is port-strict.")
c("ip-033", h, "http://printer.home.arpa", "http://printer.home.arpa/", "match", ".home.arpa is non-unique by definition (RFC 8375).", flags=["insecure_page", NUH])
c("ip-034", h, "https://wiki.corp.test", "https://wiki.corp.test:8443/", "no_match", "DC-15: TLD not in the PSL is port-strict.")
c("ip-035", h, "http://0.0.0.0:3000", "http://0.0.0.0:3000/", "match", "0.0.0.0 counts as loopback: no insecure_page, not non-unique.")
c("ip-036", h, "https://10.0.0.5", "https://10.0.0.5/", "match", "RFC 1918.", flags=[NUH])
c("ip-037", h, "https://[fd00::5]", "https://[fd00::5]/", "match", "IPv6 unique-local fc00::/7.", flags=[NUH])
c("ip-038", h, "https://example.com", "https://example.com:8443/", "match", "Control for DC-15: a public, PSL-known hostname stays port-blind in host mode.")
c("idn-015", h, "https://fass.example", "https://faß.example/", "no_match", "DC-17: non-transitional UTS #46 keeps ß (xn--fa-hia.example).")
c("idn-016", h, "https://faß.example", "https://fass.example/", "no_match", "DC-17: the reverse direction.")
c("idn-017", h, "https://xn--fa-hia.example", "https://faß.example/", "match", "ß stored as its A-label.", flags=[NUH])
c("idn-018", h, "https://ασ.example", "https://ας.example/", "no_match", "DC-17: final sigma is a deviation character, kept distinct.")
c("idn-019", h, "https://ας.example", "https://ΑΣ.example/", "no_match", "DC-17: capital sigma maps to σ, not ς.")
c("idn-020", h, "https://ab.example", "https://a‌b.example/", "no_match", "DC-17: ZWNJ outside a valid joining context fails CheckJoiners (transitional processing would have dropped it and matched).")
c("idn-021", h, "https://ab.example", "https://a‍b.example/", "no_match", "DC-17: ZWJ without a preceding virama fails CheckJoiners.")
c("idn-022", h, "https://a‌b.example", "https://ab.example/", "no_match", "DC-17: the stored side with ZWNJ is invalid, so the entry is inert.")
c("ios-011", h, "https://faß.example", "ios-domain:fass.example", "no_match", "DC-17: a platform that folds ß to ss must not create a match.")
c("ios-012", h, "https://fass.example", "ios-domain:fass.example", "match", "DC-17: the false positive the core cannot see if iOS folded faß.example to fass.example. Phase 7 gate measures it.", flags=[NUH])
c("and-019", aa, "com.example.app", "android-app:com.example.app", "no_match", "DC-9 AutoSpill: web content inside a non-browser app; neither the app's entry nor the claimed domain is offered.", cert_sha256=[A], page_signers=[A], page_web_url="https://evil.test/")
c("and-020", aa, "com.example.app", "android-app:com.example.app", "no_match", "DC-9: focused node inside a WebView with no reported domain: still web content, no match.", cert_sha256=[A], page_signers=[A], page_webview=True)
c("and-021", aa, "com.example.app", "android-app:com.example.app", "no_match", "Two current signers, only one pinned: every current signer must be pinned.", cert_sha256=[A], page_signers=[B, A])
c("and-022", aa, "com.example.app", "android-app:com.example.app", "match", "Two current signers, both pinned.", cert_sha256=[A, B], page_signers=[A, B])
c("frm-010", h, "https://login.example.net", "https://login.example.net/", "match", "D49: frame origin listed in the item's allowed_frame_origins for this top-level registrable domain: fill allowed after a deliberate action.", top="https://www.example.com/", item_allowed_frame_origins=[{"origin": "https://login.example.net", "top": "example.com"}], flags=["cross_origin_frame"])
c("frm-011", h, "https://login.example.net", "https://login.example.net/", "match", "D49: frame origin allowed, but only under example.com; here the top is evil.test.", top="https://evil.test/", item_allowed_frame_origins=[{"origin": "https://login.example.net", "top": "example.com"}], flags=["cross_origin_frame", "copy_only"])
c("frm-012", h, "https://login.example.net", "https://login.example.net:8443/", "match", "D49: the allowance is for an exact frame origin; another port is another origin.", top="https://www.example.com/", item_allowed_frame_origins=[{"origin": "https://login.example.net", "top": "example.com"}], flags=["cross_origin_frame", "copy_only"])
c("frm-013", h, "https://login.example.net", "https://login.example.net/", "match", "D49: the listed origin is normalised like a URL (section 4), so an explicit default port is the same origin.", top="https://www.example.com/", item_allowed_frame_origins=[{"origin": "https://login.example.net:443", "top": "example.com"}], flags=["cross_origin_frame"])
c("frm-014", h, "https://login.example.net", "https://pay.example.org/", "no_match", "D49: an allowed frame origin only lifts copy_only on a match; it never creates a match for a host the item's URL entries do not cover.", top="https://www.example.com/", item_allowed_frame_origins=[{"origin": "https://pay.example.org", "top": "example.com"}])
c("frm-015", h, "http://login.example.net", "http://login.example.net/", "match", "D49: the allowance is for the https origin; the http frame is another origin, so copy only (and insecure_page).", top="https://www.example.com/", item_allowed_frame_origins=[{"origin": "https://login.example.net", "top": "example.com"}], flags=["insecure_page", "cross_origin_frame", "copy_only"])
# Review 2026-11-12 (url-matching.md §7.1 feedback): an allowance needs a secure top page, unless the
# top host is loopback or port-strict (a plain-http top page could be anyone on the path).
c("frm-016", h, "https://login.example.net", "https://login.example.net/", "match", "§7.1: the allowance never lifts copy_only under a plain-http top page on an ordinary host.", top="http://www.example.com/", item_allowed_frame_origins=[{"origin": "https://login.example.net", "top": "example.com"}], flags=["cross_origin_frame", "copy_only"])
c("frm-017", h, "https://login.example.net", "https://login.example.net/", "match", "§7.1: a plain-http loopback top page (port-strict) keeps the allowance.", top="http://localhost:3000/", item_allowed_frame_origins=[{"origin": "https://login.example.net", "top": "localhost"}], flags=["cross_origin_frame"])
c("frm-018", h, "https://login.example.net", "https://login.example.net/", "match", "§7.1: a plain-http private-address top page (port-strict) keeps the allowance.", top="http://192.168.1.20/", item_allowed_frame_origins=[{"origin": "https://login.example.net", "top": "192.168.1.20"}], flags=["cross_origin_frame"])

# ---------------- ranking (item-level) ----------------
ranking = [
    {"id": "rank-001", "page": "https://login.example.com/app/x",
     "items": [
        {"id": "dom", "rules": [{"mode": "domain", "value": "https://example.com"}], "last_used": 300},
        {"id": "host", "rules": [{"mode": "host", "value": "https://login.example.com"}], "last_used": 100},
        {"id": "pre", "rules": [{"mode": "prefix", "value": "https://login.example.com/app"}], "last_used": 0},
        {"id": "re", "rules": [{"mode": "regex", "value": r"https://login\.example\.com/.*"}], "last_used": 200},
        {"id": "sib", "rules": [{"mode": "host", "value": "https://git.example.com"}], "last_used": 999}],
     "expect_matches": ["pre", "host", "re", "dom"], "expect_siblings": ["sib"],
     "note": "Tier order prefix > host+port > host > regex > domain; siblings listed separately whatever their last use."},
    {"id": "rank-002", "page": "https://example.com/",
     "items": [
        {"id": "old", "title": "B", "rules": [{"mode": "host", "value": "https://example.com"}], "last_used": 10},
        {"id": "new", "title": "A", "rules": [{"mode": "host", "value": "https://example.com"}], "last_used": 20},
        {"id": "never-used", "title": "C", "rules": [{"mode": "host", "value": "https://example.com"}]}],
     "expect_matches": ["new", "old", "never-used"], "expect_siblings": [],
     "note": "Same tier: most recently used first; never used last."},
    {"id": "rank-003", "page": "https://example.com/",
     "items": [
        {"id": "z", "title": "Zeta", "rules": [{"mode": "host", "value": "https://example.com"}]},
        {"id": "a", "title": "alpha", "rules": [{"mode": "host", "value": "https://example.com"}]}],
     "expect_matches": ["a", "z"], "expect_siblings": [],
     "note": "Ties broken by case-insensitive title, then item id."},
    {"id": "rank-004", "page": "https://example.com/",
     "items": [
        {"id": "up", "rules": [{"mode": "host", "value": "http://example.com"}], "last_used": 50},
        {"id": "exact", "rules": [{"mode": "host", "value": "https://example.com"}], "last_used": 10}],
     "expect_matches": ["exact", "up"], "expect_siblings": [],
     "note": "Exact scheme ranks above an http-to-https upgrade within a tier."},
    {"id": "rank-005", "page": "https://drive.example.com/",
     "items": [
        {"id": "multi", "rules": [{"mode": "host", "value": "https://git.example.com"},
                                    {"mode": "host", "value": "https://drive.example.com"}]},
        {"id": "neveronly", "rules": [{"mode": "never", "value": "https://drive.example.com"},
                                       {"mode": "host", "value": "https://git.example.com"}]}],
     "expect_matches": ["multi"], "expect_siblings": ["neveronly"],
     "note": "An item matches if any rule matches; a match beats its own sibling. never is inert, it does not veto the other rules."},
    {"id": "rank-006", "page": "https://example.com/app/settings",
     "items": [
        {"id": "short", "rules": [{"mode": "prefix", "value": "https://example.com/"}]},
        {"id": "long", "rules": [{"mode": "prefix", "value": "https://example.com/app/settings"}]},
        {"id": "mid", "rules": [{"mode": "prefix", "value": "https://example.com/app"}]}],
     "expect_matches": ["long", "mid", "short"], "expect_siblings": [],
     "note": "Prefix tier ordered by normalised prefix length, longest first."},
    {"id": "rank-007", "page": "https://docs.example.net/forms/x",
     "items": [
        {"id": "acct", "rules": [{"mode": "host", "value": "https://accounts.example.net"}], "last_used": 50},
        {"id": "docs", "rules": [{"mode": "host", "value": "https://docs.example.net"}], "last_used": 10}],
     "expect_matches": ["docs"], "expect_siblings": [],
     "note": "DC-16: on a no-sibling host only explicit matches are listed."},
]

doc = collections.OrderedDict()
doc["version"] = 3
doc["spec"] = "docs/spec/url-matching.md"
doc["psl_snapshot"] = ("Cases depend only on long-standing PSL entries: ICANN co.uk, *.ck with !www.ck; "
                       "private github.io, herokuapp.com, blogspot.com. .test/.example/.com/.net/.org behave "
                       "by default rule or ordinary TLD. The vendored list's upstream commit is recorded in "
                       "crates/pvault-core/src/matcher/data/PSL-VERSION; a PSL update must not change any expectation here.")
doc["fixtures"] = {"trusted_android_browsers": [{"package": "com.example.browser", "cert_sha256": [BR]}],
                   "no_sibling_hosts": ["docs.example.net", "*.usercontent.example.net"],
                   "regex_canaries": ["https://canary.invalid/", "http://canary.invalid/", "https://canary.invalid/x?y=z"],
                   "now_note": "last_used values are opaque integers; larger is more recent."}
doc["cases"] = cases
doc["ranking_cases"] = ranking

ids = [x["id"] for x in cases] + [x["id"] for x in ranking]
assert len(ids) == len(set(ids)), "duplicate ids"
out = sys.argv[1]
with open(out, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
    f.write("\n")
cnt = collections.Counter(x["rule"]["mode"] for x in cases)
print(len(cases), "cases;", len(ranking), "ranking cases")
print(dict(cnt))
print(collections.Counter(x["expect"] for x in cases))
print(collections.Counter(x["id"].split("-")[0] for x in cases))
