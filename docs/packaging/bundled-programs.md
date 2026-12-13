# Programs carried by the full setup

Every program below is a separate program with its own licence, shipped unchanged. None is part of Unbreakable Forensics.

| Program | Version and file | Official source | Licence | Archive size (bytes) | Unpacked size (bytes) | SHA-256 |
|---|---|---|---|---|---|---|
| Python with Tk (python-build-standalone) | CPython 3.13.18, build 20261211, `cpython-3.13.18+20261211-x86_64-pc-windows-msvc-install_only.tar.gz` | https://github.com/astral-sh/python-build-standalone/releases/tag/20261211 | PSF licence for CPython, Tcl/Tk licence, and others for the libraries inside, their texts in the archive | 48,601,828 | 153,756,507 | `b2beeb6595d743546592a04c476f80b0f840073c04f281993b07499f7c80fa9e` |
| Java (Eclipse Temurin JDK) | 25.0.5.1+2, `OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip` | https://github.com/adoptium/temurin25-binaries/releases/tag/jdk-25.0.5.1%2B2 | GPL-2.0 with the Classpath Exception | 141,295,462 | 304,162,101 | `849d380ab0a64d9098e7d3a2de28beb73841c3b255c8284f019ccd8748c5eb5b` | <!-- privacy-check: allow -->
| Ghidra | 12.2, `ghidra_12.2_PUBLIC_20261016.zip` | https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build | Apache-2.0. Its `GPL` folder holds GPL programs with their source | 569,712,708 | 908,573,269 | `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67` |
| JADX | 1.5.7, `jadx-1.5.7.zip` | https://github.com/skylot/jadx/releases/tag/v1.5.7 | Apache-2.0 | 74,766,896 | 80,780,804 | `1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3` |
| The viewer (`ufviewer.exe`) | built from `viewer/` at the release commit | this repository | the tool's own `LICENSE` | not an archive | about 11.6 MB | built for each release, so not pinned. The release's `SHA256SUMS` covers the setup file |
| LEMON | v2.0, four release files | https://github.com/eurecom-s3/lemon/releases/tag/v2.0 | GPL-2.0 | 1,850,632 (each aarch64 file) and 2,133,640 (each x86_64 file) | as the archive | pinned in `unbreakableforensics/lemon_bundle.py` |

## Pinned files for the build

`installer/windows/build_local.py` reads the lines below, in the form of a `SHA256SUMS` file, and refuses any archive given with `--python`, `--java`, `--ghidra` or `--jadx` whose name is not here or whose SHA-256 differs.

```
b2beeb6595d743546592a04c476f80b0f840073c04f281993b07499f7c80fa9e  cpython-3.13.18+20261211-x86_64-pc-windows-msvc-install_only.tar.gz
849d380ab0a64d9098e7d3a2de28beb73841c3b255c8284f019ccd8748c5eb5b  OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip <!-- privacy-check: allow -->
2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67  ghidra_12.2_PUBLIC_20261016.zip
1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3  jadx-1.5.7.zip
3fb4af3a690f6c0f47462f3f813a8f09dc4a237f0c6ab462a764f15bc15313a7  OpenJDK25U-jdk-sources_25.0.5.1_2.tar.gz <!-- privacy-check: allow -->
```

The last line is the JDK's source, given with `--java-source`. It is not put in the setup file. The build copies it beside the setup file, and it is attached to each release as its own file.

## Licences, and what each needs shipped

Quotes are from the licence or the project's own page, read on 11 December 2026.

- Python: the PSF licence grants a licence to "reproduce, analyze, test, perform and/or display publicly, prepare derivative works, distribute" (https://docs.python.org/3/license.html). It needs the PSF licence and copyright notice kept. Tcl/Tk: "permission to use, copy, modify, distribute, and license this software" (https://www.tcl.tk/software/tcltk/license.html), with its notice kept verbatim. The python-build-standalone archive carries the licence texts of what it contains (https://gregoryszorc.com/docs/python-build-standalone/main/running.html). Its own build scripts are MPL-2.0 and are not shipped. Ships: the archive's own licence files, unchanged. Redistribution allowed.
- Java: Temurin is GPL-2.0 with the Classpath Exception (https://openjdk.org/legal/gplv2+ce.html). Adoptium says "You may freely use, modify, and share the code" (https://adoptium.net/docs/faq/). The exception covers programs that link to Java, not the JDK itself, so GPL-2.0 section 3 applies to the JDK binary. Ships: the `legal` folder and `NOTICE` inside the JDK, unchanged, and its source. The source is `OpenJDK25U-jdk-sources_25.0.5.1_2.tar.gz` (120,729,473 bytes, SHA-256 `3fb4af3a690f6c0f47462f3f813a8f09dc4a237f0c6ab462a764f15bc15313a7`) on the same Temurin release page. Redistribution allowed. <!-- privacy-check: allow -->
- Ghidra: Apache-2.0, "You may reproduce and distribute copies of the Work" (https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/LICENSE, section 4). Ships: `LICENSE`, the `licenses` folder (38 third-party licences) and the `GPL` folder, unchanged. The `GPL` folder holds DemanglerGnu and GnuDisassembler under GPL licences (https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.2_build/GPL). `GPL/DemanglerGnu` has its `src` folder, so the source ships with them. Redistribution allowed.
- JADX: Apache-2.0, the same section 4 clause (https://github.com/skylot/jadx/blob/v1.5.7/LICENSE). Ships: `LICENSE` and `NOTICE`, which are at the top of the zip. Redistribution allowed.
- LEMON: GPL-2.0 (https://github.com/eurecom-s3/lemon/blob/main/LICENSE). Ships: `LEMON-LICENSE.txt` and `lemon-v2.0-source.zip`.
- GPL-2.0 section 3 (https://www.gnu.org/licenses/old-licenses/gpl-2.0.html) asks that the binary is accompanied by "the complete corresponding machine-readable source code", or a written offer, and says that offering the source "from the same place" counts. The JDK's source archive and LEMON's source are attached to each release as their own files, beside the setup files.
