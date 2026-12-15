# Word lists

## `eff_large_wordlist.txt`

- **What**: the EFF "long" diceware list, 7,776 words (5 dice), one `ddddd<TAB>word` line each. Used by
  `generator` for passphrases (7 words for the `MP`, D33) and by `strength` to recognise them.
- **Source**: <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>, linked from
  <https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases> (Joseph Bonneau, EFF, 2016).
  Downloaded 2026-11-12, byte for byte unmodified.
- **SHA-256**: `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e` (checked by a unit test
  in `generator/wordlist.rs`).
- **Licence**: the article states no licence of its own; eff.org's copyright page puts original EFF
  material under **Creative Commons Attribution 4.0 International (CC BY 4.0)**
  (<https://www.eff.org/copyright>). CC BY 4.0 is one-way compatible with GPL-3.0 (the FSF lists it as
  compatible with all GPL versions), so it can ship inside this GPL-3.0-or-later crate with attribution.
  Attribution: "EFF Long Wordlist, © Electronic Frontier Foundation, CC BY 4.0,
  https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases". GPL projects ship the same
  file (Bitwarden, KeePassXC).
- **Notes**: four entries contain a hyphen (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`); the rest are
  3–9 lower-case ASCII letters. All 7,776 words are distinct. The list is in dice order, which is not
  byte order, so lookups don't binary-search it.
