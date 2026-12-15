#!/usr/bin/env python3
"""Writes the synthetic CSV fixtures (`*.csv.fixture`) for tests/import_csv.rs and import_fuzz.rs.

Every value is made up: example.com / example.org / example.net hosts, obviously fake passwords
("fake-…"), and the RFC 4648 / Google Authenticator documentation TOTP secret JBSWY3DPEHPK3PXP. Nothing
here comes from a real export (CLAUDE.md: exported CSVs are never committed). The header rows and
quoting mimic what Chromium (Edge) and Apple Passwords write, as far as rotation-agent.md §1.2/§1.3
describe them; see the module report for what still needs checking against real (synthetic-data)
exports.

Run from this directory: python3 -I gen_fixtures.py
"""

import csv
import io
import pathlib

HERE = pathlib.Path(__file__).resolve().parent

EDGE_HEADER = ["name", "url", "username", "password", "note"]
APPLE_HEADER = ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"]
TOTP = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"
TOTP2 = "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example"


def csv_text(rows, line_terminator="\r\n", quoting=csv.QUOTE_MINIMAL):
    out = io.StringIO()
    w = csv.writer(out, lineterminator=line_terminator, quoting=quoting)
    for r in rows:
        w.writerow(r)
    return out.getvalue()


def write(name, data: bytes):
    # `.csv.fixture`, not `.csv`: the repo's .gitignore ignores every *.csv (so a real export can't be
    # committed by accident), and that safety net stays as it is.
    (HERE / (name + ".fixture")).write_bytes(data)


# Edge, current Chromium layout (with `note`), CRLF, every §1.2/§1.5 situation once. Row numbers in the
# comments are what the tests expect (header = 1).
edge_rows = [
    EDGE_HEADER,
    ["login.example.com", "https://login.example.com/", "alice@example.com", "fake-Pass-1!", ""],  # 2
    ["shop.example.org", "https://shop.example.org/signin", "bob", 'fa,ke""pw-2', 'line one\nline "two", with comma'],  # 3
    ["Zażółć Bank ✓", "https://bank.example.com/", "użytkownik", "fake-hasło-ąę-3", "notatka: źdźbło 日本"],  # 4
    ["wifi.example.net", "https://wifi.example.net/", "", "fake-pw-4", ""],  # 5: empty username
    ["passkey.example.com", "https://passkey.example.com/", "carol", "", ""],  # 6: no password
    ["Example App", "android://ZmFrZS1jZXJ0LWhhc2gtZm9yLXRlc3RzLW9ubHktbm90LXJlYWwtYXQtYWxsLTEyMzQ1Ng==@com.example.app/", "dave", "fake-pw-5", ""],  # 7
    ["", "", "erin", "fake-pw-6", ""],  # 8: no URL, no title
    ["Files", "ftp://files.example.com/", "frank", "fake-pw-7", ""],  # 9: invalid URL
    ["login.example.com", "https://login.example.com/", "alice@example.com", "fake-Pass-1!", ""],  # 10: duplicate of 2
    ["www.example.com", "https://www.example.com/", "Alice@Example.com", "fake-Pass-1!", "from www"],  # 11: same domain as 2 → merged
    ["login.example.com", "https://login.example.com/account", "ALICE@example.com ", "fake-Different-8", ""],  # 12: conflict in export with 2
    ["other.example.net", "https://other.example.net/", "alice@example.com", "fake-Pass-1!", ""],  # 13: reuse with 2
    ["no-url titled", "", "gina", "fake-pw-9", ""],  # 14: no URL, titled
]
# Quote every cell that needs it; doubled quotes inside the password come from the "" above being
# written literally as two quote characters.
write("edge_basic.csv", csv_text(edge_rows).encode("utf-8"))

# Older Edge/Chromium export: four columns, no `note`, LF line endings, no trailing newline.
write(
    "edge_four_columns.csv",
    csv_text([EDGE_HEADER[:4], ["a.example.com", "https://a.example.com/", "u1", "fake-a"],
              ["b.example.com", "https://b.example.com/", "u2", "fake-b"]], "\n").rstrip("\n").encode(),
)

# Edge with an unknown extra column, header in another case and order.
write(
    "edge_extra_column.csv",
    csv_text([["URL", "Name", "Favicon", "Password", "Username"],
              ["https://c.example.com/", "c.example.com", "data:fake", "fake-c", "u3"]]).encode(),
)

# Apple Passwords: BOM, LF, every quote, multi-line notes, OTP (good and unparsable), passkey row,
# one item with two websites (two rows), empty URL.
apple_rows = [
    APPLE_HEADER,
    ["example.com (alice@example.com)", "https://example.com/", "alice@example.com", "fake-apple-1", "recovery hint:\nnot a real code", TOTP],  # 2
    ["Broken OTP", "https://broken.example.org/", "bo", "fake-apple-2", "", "otpauth://totp/Broken?secret=!!notbase32!!"],  # 3
    ["passkey.example.org", "https://passkey.example.org/", "pat", "", "", ""],  # 4: passkey / no password
    ["Example Group", "https://a.example.org/", "grp", "fake-apple-3", "", ""],  # 5
    ["Example Group", "https://b.example.org/", "grp", "fake-apple-3", "", ""],  # 6: merged with 5
    ["Local NAS", "", "admin", "fake-apple-4", "", ""],  # 7: no URL
    ["", "", "", "", "", ""],  # 8: empty row
    ["example.com (alice@example.com)", "https://example.com/", "alice@example.com", "fake-apple-1", "", TOTP2],  # 9: same key+pw as 2, other seed
]
write("apple_basic.csv", b"\xef\xbb\xbf" + csv_text(apple_rows, "\n", csv.QUOTE_ALL).encode("utf-8"))

# Apple with lone-CR line endings (old Mac style) and a CR inside a quoted note.
write(
    "apple_cr.csv",
    csv_text([APPLE_HEADER, ["cr.example.com", "https://cr.example.com/", "u", "fake-cr", "a\rb", ""]], "\r").encode(),
)

# Header only: a valid, empty export.
write("zero_rows.csv", csv_text([EDGE_HEADER]).encode())

# A CSV that is neither format (a made-up header, a data row that must never reach an error message).
write("wrong_header.csv", csv_text([["site", "login", "secret"], ["example.com", "u", "fake-never-echoed"]]).encode())

# Truncated mid-way through a quoted multi-line note (last column), so only the open quote shows it.
full = csv_text([EDGE_HEADER, ["t.example.com", "https://t.example.com/", "u", "fake-t", "first line\nsecond line"]])
write("truncated_quote.csv", full[: full.index("second")].encode())

# Truncated mid-row (fewer cells than the header).
write("truncated_row.csv", (csv_text([EDGE_HEADER, ["t.example.com", "https://t.example.com/", "u", "fake-t", ""]]) + "u.example.com,https://u.ex").encode())

# Windows-1250 (not UTF-8): what an Edge export re-saved by an old Polish Excel could look like.
write(
    "edge_cp1250.csv",
    csv_text([EDGE_HEADER, ["Łódź Poczta", "https://poczta.example.pl/", "jaźń", "fake-żółw-1", "zażółć gęślą"]]).encode("cp1250"),
)
