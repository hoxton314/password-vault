#!/usr/bin/env python3
"""Generates ../mp-strength.json: the master-password rule of D33 as refined by D56 (crypto.md §2.5).

Rule under test (src/strength/mod.rs module docs; revised 2026-11-12 after the security review's
finding that famous phrases passed, because the Rust crate's estimate saturates at 2^64):
- words: runs of ASCII letters (also split where an upper-case letter follows a lower-case one),
  lower-cased, that are EFF-long-list words (a '-'-joined pair counts once
  if the joined form is a listed hyphenated word); w = number of DISTINCT words;
- rest: the text pieces around the words, each trimmed of non-alphanumerics at its ends, concatenated;
- scan(text): the cheapest reading of the text (its first 100 characters) as a sequence of zxcvbn
  matches and bruteforce spans, minimising the SUM of log2(guesses) (no zxcvbn sequence penalty, no
  cap), with zxcvbn's floors (10 / 50 guesses for a match shorter than the text) and bruteforce at
  max(10^len, 11 or 51); adjacent bruteforce spans merged. "random" = bits of the bruteforce spans
  that contain a letter or digit; "patterns" = bits of every other match (dictionary at its rank,
  spatial, repeat, sequence, date, regex); a bruteforce span of only separators counts for nothing;
- (a) w >= 1: D = diceware_bits(w) = sum(log2(7776 - i) for i < w); accept iff D + random + patterns
  of scan(rest) >= 80, zxcvbn(MP) >= 2^64 (the Rust crate's cap), and (D >= 80 or patterns <= random);
- (b) w = 0: accept iff zxcvbn(MP) >= 2^64 (the Rust crate's estimate is at its cap), patterns <=
  random in scan(MP), and the OC-1 estimate >= 80: pool = sum of the classes used in the MP (a-z 26,
  A-Z 26, 0-9 10, other ASCII 33, any non-ASCII 128); in phrase mode (at least 2 whitespace-separated
  tokens of only letters, each >= 2 letters) every letter (str.isalpha, any script) counts 2 bits and
  whitespace 0; otherwise every maximal run of >= 5 letters counts 2 bits per character; every other character log2(pool) (OC-1, owner 2026-11-25,
  D81/D83 Q4; hybrid: orchestrator 2026-11-25, IP-1 Q5). Refused only because of this rule
  (length x log2(pool) >= 80) -> "letter_runs".
  The "zxcvbn >= 10^24" clause is retired (D56).

Independence (brief: no circular vectors): this script implements the rule itself over the EFF list
file and scores with the reference Python zxcvbn (dwolfhub/zxcvbn-python 4.5.0, MIT, unbounded
integers), never with the Rust code. Its scan is an exact dynamic programme over every match
`omnimatch` returns, unlike the Rust code (which reads pieces of at most 18 characters through the
Rust crate). Vectors are kept only when the outcome is clear-cut:
- the bit total is at least 0.5 bit away from 80 (small differences between zxcvbn ports);
- the whole-MP log2(guesses) is at least 66 (capped in Rust) or at most 62 (not capped), never in
  between, wherever the cap decides;
- where the pattern guard decides and the reading has any pattern, patterns and random differ by
  at least 4 bits.
All passwords are synthetic: random EFF words from a fixed seed, or textbook weak patterns.

Run (venv with zxcvbn==4.5.0):
  python -I strength_mp.py ../../../src/generator/wordlists/eff_large_wordlist.txt > ../mp-strength.json
"""

import json
import math
import random
import re
import sys
import unicodedata

from zxcvbn import matching, scoring, zxcvbn

WORDS = [line.split("\t")[1] for line in open(sys.argv[1], encoding="ascii").read().splitlines()]
assert len(WORDS) == 7776 and len(set(WORDS)) == 7776
LISTED = set(WORDS)


def diceware_bits(w: int) -> float:
    return sum(math.log2(7776 - i) for i in range(w))


def split_words(mp: str):
    # Runs of ASCII letters, also split where an upper-case letter follows a lower-case one.
    runs, start = [], None
    for i in range(len(mp) + 1):
        c = mp[i] if i < len(mp) else " "
        letter = c.isascii() and c.isalpha()
        camel = letter and start is not None and c.isupper() and mp[i - 1].islower()
        if start is not None and (not letter or camel):
            runs.append((start, i, mp[start:i].lower()))
            start = None
        if letter and start is None:
            start = i
    n = len(runs)

    def joinable(i):
        return (i + 1 < n and mp[runs[i][1] : runs[i + 1][0]] == "-"
                and f"{runs[i][2]}-{runs[i + 1][2]}" in LISTED)

    best = [0] * (n + 2)
    join = [False] * n
    for i in range(n - 1, -1, -1):
        single = (runs[i][2] in LISTED) + best[i + 1]
        joined = 1 + best[i + 2] if joinable(i) else 0
        join[i] = joined > 0 and joined >= single
        best[i] = max(single, joined)
    spans, distinct, i = [], [], 0
    while i < n:
        if join[i]:
            word, s, e, step = f"{runs[i][2]}-{runs[i + 1][2]}", runs[i][0], runs[i + 1][1], 2
        elif runs[i][2] in LISTED:
            word, s, e, step = runs[i][2], runs[i][0], runs[i][1], 1
        else:
            word, step = None, 1
        if word is not None:
            spans.append((s, e))
            if word not in distinct:
                distinct.append(word)
        i += step
    rest, pos = "", 0
    for s, e in spans + [(len(mp), len(mp))]:
        piece = mp[pos:s]
        rest += re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", piece)
        pos = e
    return len(distinct), rest


CLASSES = [(lambda c: "a" <= c <= "z", 26), (lambda c: "A" <= c <= "Z", 26),
           (lambda c: "0" <= c <= "9", 10), (lambda c: c.isascii(), 33), (lambda c: True, 128)]


def charset_bits(mp: str) -> float:
    used = set()
    for c in mp:
        used.add(next(i for i, (f, _) in enumerate(CLASSES) if f(c)))
    pool = sum(CLASSES[i][1] for i in used)
    return len(mp) * math.log2(pool) if pool else 0.0


def oc1_bits(mp: str) -> float:
    """OC-1, hybrid (owner 2026-11-25 D83 Q4; orchestrator 2026-11-25 IP-1 Q5):
    - phrase mode (split on whitespace, at least 2 tokens of only letters, each >= 2 letters): every
      letter (str.isalpha, any script) 2 bits, whitespace 0, every other character log2(pool);
    - otherwise: every maximal run of >= 5 letters 2 bits per character, the rest log2(pool)
      (whitespace an ordinary symbol).
    pool = the classes used in the whole MP."""
    if not mp:
        return 0.0
    per = charset_bits(mp) / len(mp)
    if sum(1 for t in mp.split() if len(t) >= 2 and t.isalpha()) >= 2:
        letters = sum(1 for c in mp if c.isalpha())
        spaces = sum(1 for c in mp if c.isspace())
        return 2.0 * letters + (len(mp) - letters - spaces) * per
    runs = [m.group(0) for m in re.finditer(r"[^\W\d_]+", mp)]
    long_chars = sum(len(r) for r in runs if len(r) >= 5)
    return (len(mp) - long_chars) * per + 2.0 * long_chars


def zx_bits(text: str) -> float:
    if not text:
        return 0.0
    return math.log2(zxcvbn(text, max_length=200)["guesses"])


def bf_bits(n: int) -> float:
    return max(n * math.log2(10), math.log2(11 if n == 1 else 51))


def scan(text: str):
    """(random, patterns) of the cheapest reading of `text`; see the module docstring."""
    text = text[:100]
    n = len(text)
    if n == 0:
        return 0.0, 0.0
    by_end = [[] for _ in range(n)]
    for m in matching.omnimatch(text):
        by_end[m["j"]].append(m)
    best = [(0.0, None)] + [(math.inf, None)] * n
    for j in range(1, n + 1):
        cand = (math.inf, None)
        for i in range(j):
            c = best[i][0] + bf_bits(j - i)
            if c < cand[0]:
                cand = (c, ("bf", i, j))
        for m in by_end[j - 1]:
            b = math.log2(scoring.estimate_guesses(m, text))
            c = best[m["i"]][0] + b
            if c < cand[0]:
                cand = (c, ("pattern", m["i"], j, b))
        best[j] = cand
    seq, j = [], n
    while j > 0:
        step = best[j][1]
        seq.append(step)
        j = step[1]
    seq.reverse()
    random_bits = patterns = 0.0
    run = None
    for step in seq + [("end", n, n)]:
        if step[0] == "bf":
            run = (run[0] if run else step[1], step[2])
            continue
        if run:
            if any(c.isalnum() for c in text[run[0]:run[1]]):
                random_bits += bf_bits(run[1] - run[0])
            run = None
        if step[0] == "pattern":
            patterns += step[3]
    return random_bits, patterns


rnd = random.Random(20261112)  # test data only, not a password generator
short = [w for w in WORDS if len(w) <= 4]
vectors = []


def add(name, mp, accepted, comment=None):
    mp_n = unicodedata.normalize("NFC", mp)
    w, rest = split_words(mp_n)
    whole = zx_bits(mp_n)
    capped = whole >= 64
    runs_only = False
    if mp == "":
        ok, bits, why = False, 0.0, "empty"
    elif w == 0:
        rnd_b, pat_b = scan(mp_n)
        if pat_b > rnd_b:
            assert pat_b - rnd_b >= 4, (name, "guard too close", rnd_b, pat_b)
            # Refused whichever side of the cap the Rust crate lands on: no cap margin needed.
            ok, bits, why = False, rnd_b + pat_b, f"patterns {pat_b:.1f} > random {rnd_b:.1f} bits"
        elif not capped:
            assert whole <= 62, (name, "too close to the cap", whole)
            ok, bits, why = False, whole, "zxcvbn below its cap"
        else:
            assert whole >= 66, (name, "too close to the cap", whole)
            bits = oc1_bits(mp_n)
            assert rnd_b - pat_b >= 4 or bits < 80, (name, "guard too close", rnd_b, pat_b)
            ok, why = bits >= 80, f"patterns {pat_b:.1f} <= random {rnd_b:.1f} bits, OC-1 {bits:.1f} bits"
            if not ok and charset_bits(mp_n) >= 80:
                runs_only = True
    else:
        rnd_b, pat_b = scan(rest)
        dice = diceware_bits(w)
        bits = dice + rnd_b + pat_b
        guard = dice >= 80 or pat_b <= rnd_b
        ok = capped and guard and bits >= 80
        assert abs(bits - 80) >= 0.5, (name, bits)
        if bits >= 80 and dice < 80 and pat_b > 0:
            assert abs(pat_b - rnd_b) >= 4, (name, "guard too close", rnd_b, pat_b)
        if bits >= 80 and guard:
            assert whole >= 66 or whole <= 62, (name, "too close to the cap", whole)
        why = f"rest: random {rnd_b:.1f} + patterns {pat_b:.1f} bits"
    assert ok == accepted, (name, w, rest, bits, whole)
    note = (f"reference: {w} distinct EFF words, estimate {bits:.2f} bits ({why}), "
            f"zxcvbn(MP) log10 = {whole / math.log2(10):.2f}")
    if accepted:
        expected = {"diceware_words": w, "method": "diceware" if w else "charset"}
        error = None
    else:
        expected = None
        error = "empty" if mp == "" else ("letter_runs" if runs_only else "too_weak")
    vectors.append({
        "name": name,
        "comment": f"{comment}; {note}" if comment else note,
        "inputs": {"mp": mp},
        "rng": [],
        "expected": expected,
        "error": error,
    })


def phrase(n, sep=" ", pool=WORDS):
    return sep.join(rnd.choice(pool) for _ in range(n))


# 7 random words: accepted, whatever the separator.
for i, sep in enumerate([" ", "-", ".", "_", " ", "-"]):
    add(f"dice7-{i}", phrase(7, sep), True)
add("dice7-short-words", phrase(7, " ", short), True, comment="only 3-4 letter words")
add("dice7-short-words-hyphen", phrase(7, "-", short), True)
add("dice7-camelcase", "".join(w.capitalize() for w in phrase(7).split(" ")), True,
    comment="runs split where upper case follows lower case")
add("dice7-capitalised", " ".join(w.capitalize() for w in phrase(7).split(" ")), True)
add("dice7-punctuated", "(" + phrase(7, ", ") + ")!", True)
add("dice7-hyphenated-word", "-".join([phrase(3, "-"), "t-shirt", phrase(3, "-")]), True,
    comment="t-shirt under '-' counts once: 7 words")
add("dice8", phrase(8), True)
add("dice10", phrase(10, "."), True)

# 6 random words: refused (77.55 bits), separators and punctuation add nothing.
for i, sep in enumerate([" ", "-", ".", "_"]):
    add(f"dice6-{i}", phrase(6, sep), False, comment="the reference zxcvbn alone would say ~10^40")
add("dice6-short-words", phrase(6, " ", short), False)
add("dice6-punctuated", "'" + phrase(6, "; ") + "!?'", False)
add("dice6-hyphenated-word", "-".join([phrase(2, "-"), "yo-yo", phrase(3, "-")]), False,
    comment="yo-yo is one word, so 6 in total")
add("dice6-drop-down", "-".join([phrase(2, "-"), "drop-down", phrase(3, "-")]), False,
    comment="drop-down is one word ('down' is listed too, never counted twice)")
_p6 = phrase(6)
add("dice6-plus-repeat", _p6 + " " + _p6.split(" ")[0], False,
    comment="a repeated word counts once")
add("dice5", phrase(5), False)
add("dice1", phrase(1), False)

# Words plus other text: the rest is scored by zxcvbn.
add("dice6-plus-digit", phrase(6, "-") + "-7", True, comment="77.55 + log2(11) = 81.0")
add("dice2-plus-random", phrase(2) + " Xq7#mV2$Lp9!Rz4&Kw8*Tn3^", True)
add("dice3-plus-year", phrase(3) + " 2026!", False)
add("dice6-plus-symbol", phrase(6) + " #", False, comment="a lone symbol is a separator: 77.55")
add("dice6-plus-digit-inside", phrase(3) + " 4 " + phrase(3), True,
    comment="a random digit between words counts like one at the end")
add("dice6-plus-name", phrase(6) + " Alex", False,
    comment="the rest is a dictionary word: its patterns outweigh its random part")
add("dice6-plus-keyboard", phrase(6) + " 2wsx3edc4rfv", False, comment="a keyboard pattern")
add("dice7-plus-name", phrase(7) + " Alex", True,
    comment="7 words reach 80 bits on their own; the guard doesn't apply")

# List words in a pattern.
add("pattern-repeat-word", " ".join(["abacus"] * 7), False, comment="1 distinct word")
add("pattern-password-x7", "-".join(["password"] * 7), False, comment="'password' is on the EFF list")
add("pattern-two-words-repeated", " ".join(["zoom", "secret"] * 4), False)

# Common patterns: refused.
for i, mp in enumerate([
    "password", "Password1!", "P@ssw0rd2026", "correcthorsebatterystaple", "Tr0ub4dor&3",
    "qwertyuiop", "1qaz2wsx3edc4rfv", "123456789012", "iloveyou!!", "aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "abcdefghijklmnopqrstuvwxyz", "19900101", "letmein123", "dragon2024!", "zażółćgęśląjaźń",
    "Summer2026!Summer2026!", "monkey-monkey-monkey", "qwerty qwerty qwerty qwerty",
]):
    add(f"common-{i}", mp, False)

add("empty", "", False)

# Famous phrases (security review 2026-11-12): each was accepted by the first Phase 1 code, because
# the Rust crate's estimate saturates at 2^64 on ~30 characters of dictionary words. All refused.
# Known limit (module docs): a phrase in a language zxcvbn has no dictionary for reads as random once
# it is long enough; the longer Polish pangram "Pchnąć w tę łódź jeża lub ośm skrzyń fig" passes (b).
FAMOUS = [
    "the quick brown fox jumps over the lazy dog",
    "My name is Alex and this is my password",
    "Never gonna give you up never gonna let you down",
    "All your base are belong to us",
    "thequickbrownfoxjumpsoverthelazydog",
    "tobeornottobethatisthequestion",
    "Jesus loves me this I know for the Bible tells me so",
    "To be, or not to be, that is the question",
    "Pack my box with five dozen liquor jugs",
    "Sphinx of black quartz, judge my vow",
    "How vexingly quick daft zebras jump",
    "The five boxing wizards jump quickly",
    "Jackdaws love my big sphinx of quartz",
    "zażółćgęśląjaźń",
    "Zażółć gęślą jaźń",
    "It was the best of times, it was the worst of times",
    "In the beginning God created the heaven and the earth",
    "Four score and seven years ago our fathers brought forth",
    "One small step for man, one giant leap for mankind",
    "Ask not what your country can do for you",
    "The only thing we have to fear is fear itself",
    "I have a dream that one day this nation will rise up",
    "May the Force be with you",
    "Life is like a box of chocolates",
    "Frankly, my dear, I don't give a damn",
    "Houston, we have a problem",
    "Elementary, my dear Watson",
    "Call me Ishmael",
    "Hello darkness, my old friend, I've come to talk with you again",
    "Is this the real life? Is this just fantasy?",
    "We are the champions, my friends",
    "Imagine all the people living life in peace",
    "Somewhere over the rainbow way up high",
    "Twinkle twinkle little star how I wonder what you are",
    "Mary had a little lamb, its fleece was white as snow",
    "Let it be, let it be, let it be, let it be",
    "Do or do not, there is no try",
    "Here's looking at you, kid",
    "ThisIsMyPasswordAndNobodyWillGuessIt",
    "iloveyouiloveyouiloveyouiloveyou",
]
for i, mp in enumerate(FAMOUS):
    add(f"phrase-{i}", mp, False, comment="famous phrase")

# D56 branch (b): no list words. zxcvbn must find no pattern (the Rust crate reaches its 2^64 cap only
# on about 20+ random characters), then length x log2(classes used) must reach 80 bits.
crnd = random.Random(20261112_56)  # test data only, a separate stream so the cases above don't move
LOWER, UPPER, DIGIT = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
SYMBOL = "".join(chr(c) for c in range(0x20, 0x7f) if not chr(c).isalnum())
assert len(SYMBOL) == 33
POLISH = "ąćęłńóśźż"


def random_string(n, alphabets, want_capped):
    """The first string from crnd of n characters drawn from the union of `alphabets`, using every
    one of them, with no EFF list word, whose reference rating is clearly on the wanted side of the
    cap (and, when capped, clearly passes the pattern guard)."""
    pool = "".join(alphabets)
    while True:
        mp = "".join(crnd.choice(pool) for _ in range(n))
        if not all(any(c in a for c in mp) for a in alphabets) or split_words(mp)[0]:
            continue
        b = zx_bits(mp)
        if not want_capped:
            if b <= 62:
                return mp
        elif b >= 66:
            rnd_b, pat_b = scan(mp)
            if rnd_b - pat_b >= 4:
                return mp


ALL4 = [LOWER, UPPER, DIGIT, SYMBOL]
add("charset-all4-24", random_string(24, ALL4, True), True,
    comment="24 random characters of all four ASCII classes: 24 x log2 95 = 157.7 bits")
add("charset-all4-20", random_string(20, ALL4, True), True,
    comment="20 random characters, at the cap: 131.4 bits")
add("charset-all4-14", random_string(14, ALL4, False), False,
    comment="14 random characters: 92.0 bits by classes, but zxcvbn is below its cap")
add("charset-all4-13", random_string(13, ALL4, False), False,
    comment="13 random characters: 85.4 bits by classes, below the cap")
add("charset-lower-22", random_string(22, [LOWER], True), False,
    comment="22 random lower-case letters: 22 x log2 26 = 103.4 bits by classes, accepted before "
            "OC-1; one letter run, 44 bits under OC-1")
add("charset-lower-18", random_string(18, [LOWER], False), False,
    comment="18 random lower-case letters: 84.6 bits by classes, but below the cap")
add("charset-digits-24", random_string(24, [DIGIT], True), False,
    comment="24 random digits: at the cap, but 24 x log2 10 = 79.7 bits")
add("charset-digits-25", random_string(25, [DIGIT], True), True,
    comment="25 random digits: 83.0 bits")
add("charset-non-ascii-22", random_string(22, [LOWER, POLISH], True), False,
    comment="Polish letters count as one class of 128: 22 x log2 154 = 159.9 bits by classes, "
            "accepted before OC-1; all letters, 44 bits under OC-1")
add("charset-keyboard-walk", "1qaz2wsx3edc4rfv5tgb6yhn", False,
    comment="keyboard walk: a pattern, never at the cap")
add("charset-repeat", "Xq7#" * 7, False, comment="a repeated block: a pattern")
add("charset-sequence", "abcdefghijklmnopqrstuvwxyz0123456789", False, comment="sequences")

# OC-1 (owner 2026-11-25, D81; numbers D83 Q4): letter runs of 5+ count 2 bits per character.
add("oc1-polish-pangram", "Pchnąć w tę łódź jeża lub ośm skrzyń fig", False,
    comment="passed (b) before OC-1; phrase mode (letter-only words): 32 letters at 2 bits, 8 spaces "
            "at 0 = 64 bits")
add("oc1-short-word-sentence", "ala ma kota i psa oraz rybki", False,
    comment="phrase mode: 22 letters at 2 bits = 44 bits")
add("oc1-polish-pangram-joined", "Pchnąćwtęłódźjeżalubośmskrzyńfig", False,
    comment="no spaces: one 32-letter run at 2 bits = 64 bits")
add("oc1-polish-short", "Zażółć gęślą jaźń", False)
add("oc1-lower-40", random_string(40, [LOWER], True), True,
    comment="40 random lower-case letters: one run, 40 x 2 = exactly 80 bits, accepted (crypto.md §2.5)")
add("oc1-lower-30", random_string(30, [LOWER], True), False,
    comment="30 random lower-case letters: 140.9 bits by classes, 60 bits under OC-1")
add("oc1-all4-26", random_string(26, ALL4, True), True,
    comment="26 random characters of all four ASCII classes: short letter runs, still accepted")

json.dump({
    "construction": "mp-strength",
    "spec": "crypto.md §2.5",
    "version": 1,
    "source": "tests/vectors/gen/strength_mp.py (own word count over the EFF list + Python zxcvbn 4.5.0)",
    "vectors": vectors,
}, sys.stdout, indent=1, ensure_ascii=False)
print()
