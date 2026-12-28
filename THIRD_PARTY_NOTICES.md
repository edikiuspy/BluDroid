# Third-party notices and attribution

**Project:** BluDroid / PS5 Blu Autoloader (`edikiuspy/Ps5BluAutoloader`)
**Audit date:** 2026-12-28
**Upstream project:** [Darkatek7/ps5-blu-point-autoloader](https://github.com/Darkatek7/ps5-blu-point-autoloader)
at commit [`37be0d7e99408bc5031e41d605b0dd3111d5fcf5`](https://github.com/Darkatek7/ps5-blu-point-autoloader/commit/37be0d7e99408bc5031e41d605b0dd3111d5fcf5) (2026-12-27).

This file covers **third-party** components redistributed by BluDroid and does
not change or relicense them. The original BluDroid application code is
© 2026 Eduard (edikiuspy) and is licensed under the **MIT License** — see
[`LICENSE`](LICENSE). Bundled third-party components remain under their own
licenses as documented below.

## 1. Upstream project and its licensing

At the time of this audit, `Darkatek7/ps5-blu-point-autoloader` has **no root
`LICENSE` file** (GitHub API reports `license: null`). Its own
[`THIRD_PARTY_NOTICES.md`](https://github.com/Darkatek7/ps5-blu-point-autoloader/blob/main/THIRD_PARTY_NOTICES.md)
states: *"No single license is asserted over all files because upstream
components carry different or no explicit licenses."* The upstream notice is
reproduced verbatim in [Appendix A](#appendix-a--upstream-third_party_noticesmd).

The upstream tree combines:

| Component | Author / origin | License / terms |
| --- | --- | --- |
| DHCPv6 blu-point exploit chain (`ps5-blu-point/*.py`, `offsets.py`, `rop.py`, `kaslr_leak.py`, `poc.py`, `chains/*`, `external/*.c`) | [Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point) by Gl0ttis and contributors | **No explicit SPDX license declared** by upstream at audit time; treated as research code per upstream notice. |
| Relapse AIO multi-wait UAF, kernel R/W, wobkot techniques, additional offsets/fixes | [ufm42/wobkot](https://github.com/ufm42/wobkot) (ufm42); fixes by [Singh2996](https://github.com/Singh2996); testing/domain knowledge by [Dr.Yenyen](https://github.com/DrYenyen) | MIT where declared by ufm42; upstream fixes/contributions have no separate license file. |
| `ps5-blu-point/external/wobkot-kexp.bin` | [ufm42/kexp](https://github.com/ufm42/kexp) | **MIT** |
| `ps5-blu-point/external/wobkot-elfldr.elf` | Derived from [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr) / wobkot ecosystem | **GPL-3.0** |
| `autoloader.elf` (itsPLK `ps5-unified-autoloader` v0.1.8) | [itsPLK/ps5-unified-autoloader](https://github.com/itsPLK/ps5-unified-autoloader) | **GPL-3.0** |
| `autoload.txt` workflow / format | [itsPLK/ps5-y2jb-autoloader](https://github.com/itsPLK/ps5-y2jb-autoloader) | **GPL-3.0** (format/workflow inspiration) |
| `ps5-blu-point/external/post_esc.bin`, `post_return_repair.bin` | Compiled from the in-tree C sources (`post_esc.c`, `post_return_repair.c`, `post_return_repair.ld`) | Part of the upstream repo; no separate license asserted. |
| Wrapper scripts (`blu_autoload.py`, `scripts/collect_logs.py`, Docker/CI files) | Added by Darkatek7 | No explicit license file asserted in upstream. |
| Config hardening ideas | NotUncleBob (MergeConflict), [PR #2](https://github.com/Darkatek7/ps5-blu-point-autoloader/pull/2) | No separate license asserted. |

### 1.1 What BluDroid redistributes from upstream

- **`app/src/main/assets/seed.bin`** — gzipped tar of the official upstream
  `main` tree at commit `37be0d7e99408bc5031e41d605b0dd3111d5fcf5`, unpacked at
  the archive root (`blu_autoload.py`, `autoloader.elf`, `autoload.txt`,
  `README.md`, `THIRD_PARTY_NOTICES.md`, `CONFIRMED_FIRMWARES.md`, `tests/`,
  `scripts/`, `.github/`, `ps5-blu-point/{poc.py, exploit.py, offsets.py,
  kaslr_leak.py, rop.py, vuln_test.py, README.md}`, `ps5-blu-point/chains/*`,
  `ps5-blu-point/external/*` and `ps5-blu-point/tools/*`).
  This bundled copy is the unmodified upstream tree containing the merged
  4.00–6.50 fixes (PR #4) and the 6.x `node_mutex` offset fix (PR #7,
  `0x1A7F478`); it also includes upstream's own `THIRD_PARTY_NOTICES.md`.
- **`app/src/main/assets/compat/`** — fallback overlay copies of the
  upstream-derived Python files (`blu_autoload.py`, `ps5-blu-point/exploit.py`,
  `kaslr_leak.py`, `offsets.py`, `rop.py`, `chains/relapse.py`,
  `relapse_offsets.py`, `relapse_stages.py`), identical to their counterparts in
  `seed.bin`. Applied by the updater only when targeting older/custom forks
  that still lack the merged fixes.
- **Release APK** — contains `seed.bin` and `compat/`, therefore redistributes
  the compiled binaries `autoloader.elf` (**GPL-3.0**) and
  `wobkot-elfldr.elf` (**GPL-3.0**), `wobkot-kexp.bin` (**MIT**) and the
  upstream Python/C files.
- At runtime the in-app updater may additionally download newer upstream trees
  from GitHub; those remain under the upstream terms above.

## 2. Bundled Python runtime (`app/src/main/assets/runtime.bin`)

`runtime.bin` is a gzipped tar of Termux aarch64 Python 3.14 (`usr/`). It is
redistributed in the APK. The package metadata in the archive identifies:

| Component in `runtime.bin` | Version | License |
| --- | --- | --- |
| Python / libpython (`usr/lib/python3.14/`) | 3.14 | **PSF License** — `usr/lib/python3.14/LICENSE.txt` is bundled inside `runtime.bin` |
| OpenSSL (`libcrypto.so.3/.4`, `libssl.so.3/.4`, `openssl-3/`) | 4.1.1 | **Apache-2.0** (`licenses/Apache-2.0.txt`) |
| GNU Readline (`libreadline.so.8.3`, `libhistory.so.8.3`) | 8.3 | **GPL-3.0** (`licenses/GPL-3.0.txt`) |
| GDBM (`libgdbm.so`, `libgdbm_compat.so`) | Termux package | **GPL-3.0** |
| ncurses / readline UI libs (`libncurses*`, `libtinfo`, `libform*`, `libmenu*`, `libpanel*`) | 6.5 | MIT/X11-style ncurses license |
| zlib (`libz.so.1.4`) | 1.4 | zlib license |
| zstd (`libzstd.so.1.6.0`) | 1.6.0 | BSD-3-Clause (library) |
| SQLite (`libsqlite3.so.3.55.0`) | 3.55.0 | Public domain |
| liblzma / XZ Utils (`liblzma.so.5.8.5`) | 5.8.5 | Public domain / 0BSD (library) |
| libffi (`libffi.so`) | 3.8.3 | MIT |
| Expat (`libexpat.so.1.14.0`) | 2.11.0 | MIT |
| bzip2 (`libbz2.so.1.0.8`) | 1.0.8 | bzip2 license (BSD-style) |
| libxcrypt (`libcrypt.so`) | Termux package | LGPL-2.1 |
| `libandroid-support.so`, `libandroid-posix-semaphore.so` | Termux support libs | See Termux package definitions (permissive helper libraries) |

**Notice gap:** other than `usr/lib/python3.14/LICENSE.txt`, the runtime archive
does **not** carry the license/copyright texts for its shared libraries, and
neither the v0.1.0 APK nor the repo previously included them. The license texts
for the main copyleft/Apache components are now included in
[`licenses/`](licenses/). Full upstream license files for each Termux package
are available from the [Termux packages](https://github.com/termux/termux-packages)
repository (typically under each package's `LICENSE`/copyright files) and the
corresponding projects listed below.

## 3. Compliance notes and remaining obligations

- **GPL-3.0 components** (`autoloader.elf`, `wobkot-elfldr.elf`, and the
  runtime's Readline/GDBM libraries if conveyed as part of the same APK):
  recipients must receive the GPL-3.0 license text and be able to obtain the
  **corresponding source**. Source links:
  - itsPLK/ps5-unified-autoloader — <https://github.com/itsPLK/ps5-unified-autoloader> (binary corresponds to v0.1.8 per `blu_autoload.py`)
  - ps5-payload-dev/elfldr — <https://github.com/ps5-payload-dev/elfldr>
  - ufm42/wobkot — <https://github.com/ufm42/wobkot>
  - GNU Readline — <https://github.com/termux/termux-packages> (package `readline`) and <https://www.gnu.org/software/readline/>
  - GDBM — <https://github.com/termux/termux-packages> (package `gdbm`) and <https://www.gnu.org/software/gdbm/>
  These binaries are redistributed **unmodified**; if you patch and rebuild
  them, publish your modified sources. Under GPL-3.0 §6, conveying object code
  in a User Product (the phone) also calls for Installation Information where
  applicable; publishing reproducible sources/build instructions is the
  practical way to satisfy this.
- **Apache-2.0 (OpenSSL 4.1.1):** include a copy of the Apache-2.0 license
  (`licenses/Apache-2.0.txt`) and retain copyright/attribution notices.
- **GPL-3.0 license text** is included in [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt).
- **Unlicensed upstream portions:** the Gl0ttis blu-point code and Darkatek7's
  wrapper scripts have **no explicit license grant** in upstream. They are
  redistributed with attribution to the upstream project and authors; under
  default copyright law upstream's silence does not grant broader rights. This
  is inherited from upstream's own stated policy. Consider asking upstream
  (Darkatek7 / Gl0ttis) to add explicit LICENSE/SPDX headers.
- **`autoloader.elf` embedded assets:** the itsPLK autoloader embeds a web UI
  whose strings include notices for React (MIT), i18next (MIT), Twemoji v15.1.0
  (CC BY 4.0, <https://github.com/jdecked/twemoji>) and a file marked Mozilla
  Public License 2.0; those third-party notices travel with the itsPLK binary.
  Consult itsPLK/ps5-unified-autoloader for its full third-party notice list.
- **Release v0.1.0 APK** was built before this file existed and therefore ships
  without `THIRD_PARTY_NOTICES.md`/`licenses/`. For future releases, include
  this file (and `licenses/`) in the APK assets so the notices ship with the
  binary, and link to them from the release notes.

## Appendix A — upstream `THIRD_PARTY_NOTICES.md`

Retrieved 2026-12-28 from
<https://github.com/Darkatek7/ps5-blu-point-autoloader/blob/main/THIRD_PARTY_NOTICES.md>:

> # Third-party notices and provenance
>
> This repository combines the PS5 DHCPv6 blu-point research exploit with a
> boot-time autoloader wrapper. Upstream research code and binaries retain their
> own authorship and licenses; nothing here grants rights to third-party
> components beyond what their owners provide.
>
> ## Components
>
> - **PS5 blu-point exploit chain** — based on the public
>   [`Gl0ttis/ps5-blu-point`](https://github.com/Gl0ttis/ps5-blu-point) research
>   project by Gl0ttis and contributors (DHCPv6 OOB read, DNS stack overflow,
>   NetPool unsafe unlink, KASLR leak and ROP chain). The upstream repository did
>   not declare an SPDX license at the time this notice was written; treat that
>   code as research material and respect the upstream authors' terms. No Sony
>   firmware binaries are included in this repository.
> - **Relapse / AIO multi-wait UAF, kernel R/W and workarea techniques** —
>   ufm42 (`wobkot` and `kexp` projects, MIT licensed where declared) and
>   additional Relapse fixes/offsets from Singh2996 and testing/domain knowledge
>   from Dr.Yenyen.
> - **`ps5-blu-point/external/wobkot-elfldr.elf`** — ELF loader binary derived
>   from the PS5 payload-dev elfldr / wobkot ecosystem. Upstream elfldr is
>   GPL-3.0; source and license are available at
>   <https://github.com/ps5-payload-dev/elfldr> and
>   <https://github.com/ufm42/wobkot>.
> - **`ps5-blu-point/external/wobkot-kexp.bin`** — kexp payload from ufm42's
>   kexp project (MIT). Source: <https://github.com/ufm42/kexp>.
> - **`autoloader.elf`** — unified autoloader from itsPLK's
>   `ps5-unified-autoloader` project (GPL-3.0). Source:
>   <https://github.com/itsPLK/ps5-unified-autoloader>.
> - **`ps5-blu-point/external/post_esc.bin` and
>   `post_return_repair.bin`** — compiled from the C sources in the same
>   directory (`post_esc.c`, `post_return_repair.c`) as part of this repository.
> - **Autoloader projects by itsPLK** — [`ps5-unified-autoloader`](https://github.com/itsPLK/ps5-unified-autoloader)
>   (GPL-3.0, source of `autoloader.elf`) and
>   [`ps5-y2jb-autoloader`](https://github.com/itsPLK/ps5-y2jb-autoloader)
>   (GPL-3.0, autoload workflow and `autoload.txt` format convention).
> - **Diagnostic collector / wrapper scripts** (`blu_autoload.py`,
>   `scripts/collect_logs.py`, Docker files, tests) — added for this autoloader
>   repository by Darkatek7.
> - **Configuration hardening ideas** — environment-first defaults, EUI-64
>   link-local derivation from `PS5_MAC`, and exit-code-2 configuration
>   validation were contributed/inspired by NotUncleBob (MergeConflict) in
>   [PR #2](https://github.com/Darkatek7/ps5-blu-point-autoloader/pull/2)
>   (`refactor/env-driven-config`) and adapted to the current tree.
>
> ## Firmware binaries
>
> `libSceNet.sprx`, `libSceLibcInternal.sprx`, `libkernel.sprx` and memory dumps
> are Sony proprietary binaries. They are **not shipped** in this repository.
> Place your own legally obtained dumps under
> `ps5-blu-point/firmware/<version>/` if you want to run the NID/byte/emulator
> verification tiers locally; that directory is git-ignored.
>
> ## License
>
> No single license is asserted over all files because upstream components carry
> different or no explicit licenses. Third-party binaries remain under their
> respective upstream licenses; see the links above. If you redistribute this
> repository or a Docker image built from it, review those upstream terms and
> provide corresponding source where required (notably GPL-3.0 components).

## Appendix B — upstream README "Credits and license"

Retrieved 2026-12-28 from
<https://github.com/Darkatek7/ps5-blu-point-autoloader/blob/main/README.md>:

> ## Credits and license
>
> This autoloader wraps and builds on the work of others:
>
> - **Original DHCPv6 blu-point exploit chain:** [Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point) by Gl0ttis and contributors (ASLR/GOT leak, KASLR leak, ROP chain).
> - **Relapse AIO UAF / kernel R/W / wobkot:** [ufm42/wobkot](https://github.com/ufm42/wobkot) by ufm42; additional Relapse fixes by [Singh2996](https://github.com/Singh2996); testing and domain knowledge by [Dr.Yenyen](https://github.com/DrYenyen).
> - **kexp kernel payload:** [ufm42/kexp](https://github.com/ufm42/kexp) by ufm42 (MIT).
> - **ELF loader / payload delivery:** [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr) (GPL-3.0).
> - **Autoloader projects:** [itsPLK/ps5-unified-autoloader](https://github.com/itsPLK/ps5-unified-autoloader) (source of `autoloader.elf`, GPL-3.0) and [itsPLK/ps5-y2jb-autoloader](https://github.com/itsPLK/ps5-y2jb-autoloader) (autoload/`autoload.txt` workflow and format inspiration, GPL-3.0).
> - **Configuration hardening ideas:** [NotUncleBob](https://github.com/NotUncleBob) (MergeConflict) via [PR #2](https://github.com/Darkatek7/ps5-blu-point-autoloader/pull/2): env-driven defaults, `PS5_MAC` link-local derivation, config-error exit code.
>
> See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for provenance, third-party components and their licenses. No warranty is provided and use is at your own risk. This repository does not redistribute Sony firmware binaries.

## Appendix C — Full license texts

- **GNU General Public License v3.0** — [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt)
  (source: <https://www.gnu.org/licenses/gpl-3.0.txt>)
- **Apache License 2.0** — [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt)
  (source: <https://www.apache.org/licenses/LICENSE-2.0.txt>)
- **Python Software Foundation License** — included in the runtime at
  `usr/lib/python3.14/LICENSE.txt` and available at
  <https://docs.python.org/3/license.html>.
- **MIT** (kexp, libffi, Expat, React, i18next) and other permissive licenses —
  short texts are available at the linked project repositories; the MIT
  permission notice is reproduced for kexp below:

```text
MIT License

Copyright (c) ufm42 and contributors (kexp: https://github.com/ufm42/kexp)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
