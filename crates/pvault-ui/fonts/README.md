# Bundled fonts

All four families are under the SIL Open Font License 1.1, which allows bundling them in GPL-3.0
software. The licence text ships next to the files. The files are unmodified upstream static TTFs.

- Graphite and Signal: Space Grotesk (UI) and Fira Code (exact text). Neither licence file declares
  a Reserved Font Name.
- Kreatura: IBM Plex Mono (UI and exact text) and Amatic SC 700 (titles). **IBM Plex declares the
  Reserved Font Name "Plex"**, so a modified version (subset, re-hinted, converted) could not be
  called Plex: keep the Plex files byte-for-byte as released (no subsetting) and check them against
  the hashes below. Amatic SC declares no Reserved Font Name.

| File | Family, weight | Source | Version | SHA-256 |
|---|---|---|---|---|
| `SpaceGrotesk-Regular.ttf` | Space Grotesk Regular | https://github.com/floriankarsten/space-grotesk/releases/download/2.0.0/SpaceGrotesk-2.0.0.zip (`ttf/static/`) | 2.0.0 | `5ede28c4425f3fe4830c8f4754b39e9a87a93d0c3baa5e0a9924532aaa8a98bd` |
| `SpaceGrotesk-Medium.ttf` | Space Grotesk Medium | https://github.com/floriankarsten/space-grotesk/releases/download/2.0.0/SpaceGrotesk-2.0.0.zip (`ttf/static/`) | 2.0.0 | `3183b7eb0b4241476360e2cd8e527868616cc16d3ce332c4376505989b772b44` |
| `SpaceGrotesk-Bold.ttf` | Space Grotesk Bold | https://github.com/floriankarsten/space-grotesk/releases/download/2.0.0/SpaceGrotesk-2.0.0.zip (`ttf/static/`) | 2.0.0 | `7209bbb75fc0f5c546a5f5773b0db74ffc6abf04c2148c1105cace5765a96bdb` |
| `FiraCode-Regular.ttf` | Fira Code Regular | https://github.com/tonsky/FiraCode/releases/download/6.2/Fira_Code_v6.2.zip (`ttf/`) | 6.2 | `5992ab9640e2df491b2f609467b1de60e8bc39b2c28db184342a0592d98f6117` |
| `FiraCode-Medium.ttf` | Fira Code Medium | https://github.com/tonsky/FiraCode/releases/download/6.2/Fira_Code_v6.2.zip (`ttf/`) | 6.2 | `97091f90623661fb4f7979c10d188f30f4806d8ce326b0bc8d1acc79dcc20d8f` |
| `FiraCode-SemiBold.ttf` | Fira Code SemiBold | https://github.com/tonsky/FiraCode/releases/download/6.2/Fira_Code_v6.2.zip (`ttf/`) | 6.2 | `500c74eec6249b06d49aef922dd3e8fc754c70c3b3f7791cd7b1a09ca9a26140` |
| `IBMPlexMono-Regular.ttf` | IBM Plex Mono Regular | https://github.com/IBM/plex/releases/tag/%40ibm%2Fplex-mono%402.5.0 (`ibm-plex-mono.zip`, `fonts/complete/ttf/`) | 2.5.0 | `7c6fbddca4b700be918f5f6183d9bd4464fa427fe435f0b480d77fe2bb8c5a43` |
| `IBMPlexMono-Medium.ttf` | IBM Plex Mono Medium | https://github.com/IBM/plex/releases/tag/%40ibm%2Fplex-mono%402.5.0 (`ibm-plex-mono.zip`, `fonts/complete/ttf/`) | 2.5.0 | `98fbd727aae340b236955879dabed4d991aac9e8e90b3b2a67ce4a59221cc97c` |
| `IBMPlexMono-SemiBold.ttf` | IBM Plex Mono SemiBold | https://github.com/IBM/plex/releases/tag/%40ibm%2Fplex-mono%402.5.0 (`ibm-plex-mono.zip`, `fonts/complete/ttf/`) | 2.5.0 | `f04d7c488ddf7d1fa99f2574efc3406ea4cbe17bb1af3a1ab960f84d0c96a172` |
| `IBMPlexMono-Bold.ttf` | IBM Plex Mono Bold | https://github.com/IBM/plex/releases/tag/%40ibm%2Fplex-mono%402.5.0 (`ibm-plex-mono.zip`, `fonts/complete/ttf/`) | 2.5.0 | `74e5eedcfa4596497d34e19023cabdabd3a8c852b903007a5654a59591a72ffb` |
| `AmaticSC-Bold.ttf` | Amatic SC Bold | https://github.com/google/fonts/blob/aa235c2ef8d678e6f1d4797d1514fccfbe160c18/ofl/amaticsc/AmaticSC-Bold.ttf (`ofl/amaticsc/`) | google/fonts commit `aa235c2` | `d367beadee66efbb657d24d3d8f30f3b60633e9d5c8ded7385541cf775cabb4d` |

Licences: `OFL-SpaceGrotesk.txt` is `OFL.txt` from the Space Grotesk zip; `OFL-FiraCode.txt` is
`LICENSE` from the FiraCode repository at tag `6.2` (the release zip carries none);
`OFL-IBMPlexMono.txt` is `LICENSE.txt` from `ibm-plex-mono.zip` (release `@ibm/plex-mono@2.5.0`);
`OFL-AmaticSC.txt` is `ofl/amaticsc/OFL.txt` from google/fonts at the same commit.

Polish coverage (ą ć ę ł ń ó ś ź ż, upper and lower case) is checked for every file, including
IBM Plex Mono and Amatic SC (both cover latin and latin-ext), by the `fonts::tests` unit test,
which reads each font's `cmap` table. Space Grotesk and Fira Code fetched and checked 2026-11-16;
IBM Plex Mono and Amatic SC 2026-11-25.

Fira Code's programming ligatures (`->`, `==`, `0x` …) must never change how a secret reads: see
`src/fonts.rs` for how pvault-ui keeps them off. IBM Plex Mono (Kreatura) is
shaped the same way.
