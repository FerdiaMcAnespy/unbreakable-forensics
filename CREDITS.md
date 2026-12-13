# Credits: other people's work used in this project

This lists every piece of work by someone else that Unbreakable Forensics uses, follows or relies on, how I use it, and whose terms it stays under. My own licence ([LICENSE](LICENSE)) covers only the parts I made. If something is missing here, that is my mistake and not a claim that it is mine.

## The phone storage feature and Kai's reiko_acquisition

The phone storage feature (`unbreakableforensics/phone/` and `unbreakableforensics/data/phone_profile.json`) follows Kai's [reiko_acquisition](https://github.com/Kaito-Yuzus/reiko_acquisition) (GitHub user Kaito-Yuzus): its method of streaming a root `tar` of app folders over adb, its list of app databases and settings files, its SQLite and XML readers and its WebKit time conversion. I use it with his permission. His repository has no licence file, so his own work in it stays his, and my licence gives no rights in it.

## Work my code follows or builds on

| Work | By | How I use it | Their terms |
|---|---|---|---|
| [reiko_acquisition](https://github.com/Kaito-Yuzus/reiko_acquisition) | Kai (GitHub user Kaito-Yuzus) | The phone storage part (`unbreakableforensics/phone/` and `data/phone_profile.json`) follows its method, app list, paths, tables and readers. Details are in the [phone guide](docs/guides/reading-files-from-phone-storage.md#credit). His adb and decryption programs are not included. | No licence file. Used with Kai's permission, given to me for this project. His work stays his. |
| [LiME](https://github.com/504ensicsLabs/LiME) | 504ensics Labs | My reader follows the LiME image format. None of its code is included. | GPL-2.0 |
| [LEMON](https://github.com/eurecom-s3/lemon) | EURECOM | Captures the RAM, as a separate program. It is not in this repository. The setup wizard carries a copy, fetched when the wizard is built, with its own licence. | GPL-2.0 |
| Adam Firman, "The curious case of the encoded SMS" ([MSAB blog, 28 April 2025](https://www.msab.com/blog/the-curious-case-of-the-encoded-sms-a-forensic-puzzle-in-7-bit-pdu/)) | Adam Firman, MSAB | The SMS search for 7-bit PDU messages follows this article, and some test vectors come from it. | Published article, cited |
| Mobile RAM white paper ([MSAB, 2021](https://www.msab.com/wp-content/uploads/2025/10/DaveLauderMSABRAM-1.pdf)) | Dave Lauder, MSAB | Background for the analysis. | Published paper, cited |
| 3GPP TS 23.038 and TS 23.040 | 3GPP | The GSM 7-bit alphabet, packing and SMS PDU layout. | Published standards, cited |
| [Wikipedia, GSM 03.40](https://en.wikipedia.org/wiki/GSM_03.40) | Wikipedia contributors | Worked examples used as test vectors. | CC BY-SA |
| [Volatility 3](https://github.com/volatilityfoundation/volatility3) | The Volatility Foundation | `kernel/isf.py` writes a symbol file in Volatility 3's format, so that Volatility 3 can read it. None of its code is included. | Volatility Software License |
| Android Open Source Project, `BinaryXmlSerializer.java` | Google and AOSP contributors | `phone/abx.py` reads Android binary XML by following the format this file defines. It is my own Python, not a copy of the Java. | Apache-2.0 |
| [STIX Version 2.1, OASIS Standard, 10 June 2021](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) | OASIS Cyber Threat Intelligence Technical Committee | The indicator file format that `indicator_file.py` reads: a bundle of `indicator` objects, each with a single-comparison pattern, and the `malware`, `report` and `relationship` objects that name collections. I learned the format from the specification. | Copyright OASIS Open. Its notice allows copying the document and making works that help to implement it, with the notice kept |
| Mobile Verification Toolkit, documentation of indicator files ([docs.mvt.re](https://docs.mvt.re/en/latest/iocs/), source [iocs.md](https://raw.githubusercontent.com/mvt-project/mvt/main/docs/iocs.md)) and README ([README.md](https://raw.githubusercontent.com/mvt-project/mvt/main/README.md)) | The Mobile Verification Toolkit's contributors (mvt-project) | The subset of STIX 2.1 that my reader accepts (one comparison per pattern, and the object paths the toolkit documents) was learned from this public documentation, and from reading its `indicators.py` (https://raw.githubusercontent.com/mvt-project/mvt/main/src/mvt/common/indicators.py) to see which patterns it accepts. No code from the toolkit is copied or included, and the tool does not run it. My tool downloads no indicator file. I download one myself. | The toolkit's code is under the MVT License 1.1 (an adaptation of the Mozilla Public License 2.0 with a consent clause), which does not bind my code because I use none of it. The clause is worth noting: I analyse only my own test devices. |
| The Linux kernel's BTF and kallsyms formats | Linux kernel contributors | `kernel/` reads these formats from the image. No kernel code is included. | GPL-2.0 (the kernel) |

## Programs used beside mine (not included)

| Program | By | What it does here |
|---|---|---|
| [Android Studio](https://developer.android.com/studio), its emulator, system images and adb | Google | adb talks to the phone, and `rebuild` drives the emulator and a Google APIs system image, under Google's terms. |
| [Magisk](https://github.com/topjohnwu/Magisk) | topjohnwu and contributors (GPL-3.0) | Roots both my test phones, the Pixel 6a and the OnePlus 11. |
| [APatch](https://github.com/bmax121/APatch) | bmax121 and contributors (GPL-3.0) | Roots my Pixel 6a from a temporary boot, with no partition flashed, for some captures and for the kernel hook tests. |
| [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | MobSF contributors (GPL-3.0) | Its JSON report can be imported to make search terms. |
| [Inno Setup](https://jrsoftware.org/isinfo.php) | Jordan Russell and Martijn Laan | Builds the Windows setup wizard. |
| Python and Tkinter | Python Software Foundation | The language and window toolkit (PSF licence). |

## Programs carried by the full setup

The full setup carries these programs. Each keeps its own licence and notice files, which the setup installs beside it, and none is covered by my licence. Exact versions and checksums are in [docs/packaging/bundled-programs.md](docs/packaging/bundled-programs.md).

| Program | By | What it does here | Their terms |
|---|---|---|---|
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | National Security Agency | Opens a native code object that the tool hands over, for disassembly and decompiling. | Apache-2.0. Its `GPL` folder holds two GPL programs with their source. |
| [JADX](https://github.com/skylot/jadx) | skylot and contributors | Opens an Android (DEX) code object that the tool hands over, as readable Java. | Apache-2.0 |
| [Eclipse Temurin](https://adoptium.net/temurin/) Java runtime | Eclipse Adoptium | Runs Ghidra and JADX. Its source is offered beside the setup. | GPL-2.0 with the Classpath Exception |
| [Python](https://www.python.org/) | Python Software Foundation | Runs the tool, so that the PC needs no Python of its own. | PSF licence |

## Libraries built into the viewer

The Rust viewer (`viewer/`) is built with these libraries. The full list with exact versions is in `viewer/Cargo.lock`.

| Library | Licence |
|---|---|
| [eframe, egui and egui_extras](https://github.com/emilk/egui) | MIT or Apache-2.0 |
| [rusqlite](https://github.com/rusqlite/rusqlite), with [SQLite](https://www.sqlite.org/) built in | MIT (SQLite is public domain) |
| [memmap2](https://github.com/RazrFalcon/memmap2-rs) | MIT or Apache-2.0 |
| [memchr](https://github.com/BurntSushi/memchr) | Unlicense or MIT |
| [regex](https://github.com/rust-lang/regex) | MIT or Apache-2.0 |
| [serde_json](https://github.com/serde-rs/json) | MIT or Apache-2.0 |
| [sha2](https://github.com/RustCrypto/hashes) | MIT or Apache-2.0 |
| [rfd](https://github.com/PolyMeilex/rfd) (Windows file dialogs) | MIT |
| [tempfile](https://github.com/Stebalien/tempfile) (tests only) | MIT or Apache-2.0 |
| [Leaflet](https://leafletjs.com/) 1.9.4, written into the street map page (`viewer/assets/leaflet/`, with its licence) | BSD 2-Clause |




