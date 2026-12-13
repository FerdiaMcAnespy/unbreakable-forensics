<p align="center">
  <img src="unbreakableforensics/gui/assets/hero-dark.png" alt="Unbreakable Forensics: a Minotaur examiner holding a lens over a phone" width="360">
</p>

<h1 align="center">Unbreakable Forensics</h1>

<p align="center">
  Android memory forensics that looks for signs of hidden malware and kernel tampering, and for everyday traces, then shows exactly where each one is so you can check it yourself.
</p>

<p align="center">
  Open source, under the Apache License 2.0.
</p>

<p align="center">
  <a href="https://github.com/FerdiaMcAnespy/unbreakable-forensics/releases"><img src="https://img.shields.io/badge/Download-releases-2ea44f?style=for-the-badge" alt="Download from the Releases page"></a>
  <a href="https://github.com/FerdiaMcAnespy/unbreakable-forensics"><img src="https://img.shields.io/badge/GitHub-source%20code-24292f?style=for-the-badge&logo=github" alt="Source code on GitHub"></a>
  <a href="https://github.com/FerdiaMcAnespy/unbreakable-forensics/issues"><img src="https://img.shields.io/badge/Report-an%20issue-d73a49?style=for-the-badge" alt="Report an issue"></a>
</p>

## Read this first

This is a research prototype and my final-year project. It is not validated or accredited for casework. A finding is a clue to investigate, not proof. A run with no findings does not prove a phone is clean. Unbreakable is the project's name, not a claim about the tool.

My project evaluated the frozen version 6.0.1. This is a later release.

## What it looks for

I built Unbreakable Forensics to read a RAM image of an Android phone or emulator and show what it holds, from signs that the phone's kernel has been tampered with to the everyday traces that apps leave in memory.

My own capture works only on rooted phones and Android emulators, and it uses no exploits. Most of the work is analysis, and the tool reads memory copies made by other tools too. Every finding is something to investigate, not proof.

### Signs of hidden malware and tampering

- Kernel hooks and changed kernel code, found by comparing the kernel word by word with a clean copy of the same build.
- Hidden processes, found by checking the kernel's process lists against each other.
- Kernel modules that nothing in the kernel's records explains.
- Executable memory that no file backs.
- Frida's hook in app processes, named as Frida.
- Matches against published indicator files of known spyware and attacks, in the STIX 2.1 form that the Mobile Verification Toolkit uses.

### Messages and communications

- Received SMS messages.
- Messages by app (WhatsApp, Telegram, Signal, Google Messages and others) from notifications, app database rows and objects in app memory. Some of these apps are tested on made-up data only so far.
- Email artefacts.

### Places and networks

- Wi-Fi networks, Bluetooth devices and cell towers.
- Locations, shown on a map.

### What the person typed and looked at

- Keyboard text and the clipboard.
- Searches and web addresses.
- Chrome history.

### Apps and pictures

- App databases (SQLite) and their rows.
- Pictures recovered from memory, tested mostly on made-up data. On my OnePlus 11, the first part of one test picture was recovered.
- Java objects in app memory.

### Inside the phone

- Processes, threads, memory regions and open files.
- Compressed memory (zram) decoded back into readable pages.
- Every page of memory labelled by what the kernel's own records say about it, and marked not explained where they say nothing.
- A timeline of every time found.

### Built for checking

- Every finding has its exact place in the image.
- The viewer, written in Rust, goes from a finding to its raw bytes.
- The image is read-only and is hashed before and after every step, so a changed image stops the run.
- Reports are in HTML, with a hash-chained case log and CSV and JSON files.
- One code object at a time can be handed to Ghidra or JADX.

A message that passes the structural checks is a candidate, not proof that the phone received it. A phone with no findings is not proven clean, because the capture is made through the phone's own kernel.

<p align="center">
  <img src="docs/images/how-it-works.svg" alt="How Unbreakable Forensics works, from capture to the viewer and the handover to Ghidra and JADX" width="820">
</p>

## What it can and cannot capture

- Capture needs a rooted phone or an Android emulator. The tool uses no exploits, so an unrooted phone cannot be captured with it.
- Capture uses LEMON, a separate program by EURECOM under its own licence, which the setup downloads or includes. It needs Linux 5.5 or later and a kernel built with BTF.
- Most of the work is analysis. The tool reads memory copies made by other tools: LiME images, padded and raw images and ELF core files. Qualcomm crash ramdumps, AVML and compressed kdump files are read too, but these three have been built and tested on synthetic data only.
- I have checked the kernel analysis on a small number of phones and emulators. It may not work on a phone I have not checked it on.
- It is not validated for casework.

## Which download you need

| Download | What it holds | Choose it when |
|---|---|---|
| Full setup, `UnbreakableForensics-Setup-<version>-<commit>.exe` (about 730 MB) | The tool, the desktop window, the viewer and LEMON, with their own Python, Java, Ghidra and JADX. Nothing else needs to be installed. | You want everything, including the handover to Ghidra and JADX, or the PC has no Python. |
| Light setup, `UnbreakableForensics-Light-Setup-<version>-<commit>.exe` | The tool, the desktop window, the viewer and LEMON. It needs Python 3.10 or later on the PC, installed with the "tcl/tk and IDLE" option, and stops without installing anything if none is found. | You already have Python and do not need Ghidra or JADX. |
| Viewer only, `UnbreakableForensics-Viewer-<version>.zip` | `ufviewer.exe`, `LICENSE` and `CREDITS.md`. Nothing is installed: unpack the ZIP and run `ufviewer.exe`. | Someone else ran the analysis and sent you the bundle (`viewer.sqlite`). The viewer cannot capture or analyse. |

All three are on the <a href="https://github.com/FerdiaMcAnespy/unbreakable-forensics/releases">Releases page</a> and are for Windows. The two setups install for one user and add Start menu entries for the window, the command line and the viewer.

### Check the download first

Each download has a line in the release's `SHA256SUMS` file. Download `SHA256SUMS` from the same release, put it in the same folder, and in PowerShell in that folder run:

```powershell
(Get-FileHash -Algorithm SHA256 .\UnbreakableForensics-Setup-<version>-<commit>.exe).Hash.ToLower()
Get-Content .\SHA256SUMS
```

Use the name of the file you downloaded. The first line printed must be the same as the hash on that file's line in `SHA256SUMS`. If it is not, do not run the file.

### The Windows warning

I do not code-sign the setups, so Windows SmartScreen may show "Windows protected your PC" when you start one. Check the hash as above first. If it matches, choose "More info", then "Run anyway". If it does not match, close the warning and delete the file.

## Quick start

There are two ways to start: try the tool on a synthetic example, which needs no phone, or run it on a real capture.

### Try it on the synthetic example

The `synth` command builds a small memory image with known contents and a manifest that lists what it planted. The same command always builds the same image, so the results below can be repeated exactly.

```text
unbreakableforensics synth demo\sms.lime --sms
unbreakableforensics sms demo\sms.lime --out demo\sms --case DEMO-02
```

The `sms` command should report 5 candidates. See the worked example below for what one of them means.

### With a real capture

A real phone or emulator capture needs more than the synthetic example:

- A memory copy in a format the tool reads (see "What it can and cannot capture" above), made by my capture helper on a rooted phone or an emulator, or by another acquisition tool.
- For the kernel checks, the RAM map and the process lists: the kernel's symbols (kallsyms) and type information (BTF). The tool recovers both from the image when the kernel holds them, or reads the files saved at capture time. A kernel built without BTF cannot be read this way.
- For the comparison with a clean kernel: a clean copy of the same kernel build, such as Google's published kernel for a Pixel, or the phone's own boot partition.
- A Windows PC with enough free space for a run folder about the size of the image.

Then, in the window:

1. Download and run the setup you chose.
2. Open "Unbreakable Forensics" from the Start menu.
3. Under "Source", choose "Process existing image" and pick a memory image, or choose "Capture from a device (LEMON)" for a rooted phone or an emulator.
4. Under "Case and output", give a case reference and an output folder. Each run gets a new folder inside it, and nothing earlier is replaced.
5. Press "Preflight". It checks the image, the output folder and the free space, and lists the steps without running anything.
6. Press "Start", then "Open report" when the run has finished.
7. To look through the results, open the run's bundle in "Unbreakable Forensics viewer".

### A worked example

This uses the synthetic image from "Try it on the synthetic example" above.

1. What was planted. The manifest `demo\sms.lime.manifest.json` lists a received text message at address `0x48002200`, from the made-up number +447700900123, with the text "Meet at the Riverside cafe 14:30 ref LR-QAG6XG".
2. The finding. The first line that `sms` prints is that message, found at address `0x48002200`. `demo\sms\sms_candidates.csv` gives the same address, the file offset 270912 (`0x42240`) in the image, the sender, the time stamp 2026-11-04T09:30:15+00:00, the text and the whole message in hexadecimal.
3. The raw bytes. This shows the first 64 bytes at that address:

```text
unbreakableforensics page demo\sms.lime 0x48002200 --length 64 --before 0
```

```text
range 1, address 0x48002200, file offset 0x42240, 64 bytes
0x000048002200 * 07 91 44 77 00 09 00 00 04 0c 91 44 77 00 09 10  |..Dw.......Dw...|
0x000048002210   32 00 00 62 11 40 90 03 51 00 2e cd 72 99 0e 0a  |2..b.@..Q...r...|
```

The bytes start with the service centre's number (`07 91 44 77 00 09 00 00`), then the message itself, with the sender's number (`0c 91 44 77 00 09 10 32`) and the packed text. The last line of the output confirms the image's SHA-256 is unchanged.

What this proves: these bytes, at this place in the image, have the exact structure of a received SMS message (an SMS-DELIVER PDU) with this sender, time and text. Anyone can check the decoding by hand from the bytes.

What it does not prove: that the phone received the message, when, or which app held it. A candidate is a byte sequence that passes structural checks. The same message can sit in several buffers, and the service centre's number is inferred from the bytes before the message, so it can be wrong. The service centre is never the sender or the recipient.

### From source

The package uses the Python standard library only and needs Python 3.10 or newer.

```text
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\python.exe -m pytest
```

The viewer is built with Rust: in the `viewer` folder, run `cargo build --release`, and its tests with `cargo test`.

## Screenshots

All of these show a synthetic image with no real data. The pictures were taken with version 6.1.0, so the run summary in the first one still shows the "output missing or unreadable" lines that 6.1.1 fixed.

<p align="center">
  <img src="docs/guides/images/gui-2-run.png" alt="The window after a completed run on a synthetic image, with the steps, the memory map and the run summary" width="820">
</p>

<p align="center">
  <img src="docs/guides/images/gui-7-map.png" alt="The memory map after a run on a synthetic image, with the details of one square open" width="820">
</p>

<p align="center">
  <img src="docs/guides/images/gui-3-sms.png" alt="The SMS candidates table on a synthetic image" width="620">
</p>

## Guides

- <a href="docs/guides/using-the-window-app.md">Using the window app</a>, step by step
- <a href="docs/guides/using-the-command-line.md">Using the command line</a>, every command
- <a href="docs/guides/looking-at-results-in-the-viewer.md">Looking at results in the viewer</a>
- <a href="docs/guides/reading-files-from-phone-storage.md">Reading files from phone storage</a>
- <a href="docs/guides/checking-for-known-spyware-signs.md">Checking for known spyware signs</a>
- <a href="docs/guides/how-the-tool-reads-a-memory-image.md">How the tool reads a memory image</a>
- <a href="docs/quality-and-testing.md">How I test it</a>

## Reporting an issue

Open an issue on <a href="https://github.com/FerdiaMcAnespy/unbreakable-forensics/issues">the issues page</a>. Say which version you ran (`unbreakableforensics --version`), which command or window step, and what you expected to happen.

Please do not attach a memory image, a run folder, a report or a screenshot of real results. These can hold messages, passwords, locations and other personal data. Describe the problem in words, or reproduce it on a synthetic image made with `unbreakableforensics synth`.

## Contributing

I do not accept outside code at the moment. I welcome issue reports, as described above. See <a href="CONTRIBUTING.md">CONTRIBUTING.md</a>.

To report a security problem, please do not open a public issue. <a href="SECURITY.md">SECURITY.md</a> says how to tell me privately.

## Licence

Unbreakable Forensics is open source. My own code and documents are under the <a href="LICENSE">Apache License 2.0</a>, and the <a href="NOTICE">NOTICE</a> file names me as the author.

- The licence gives no right to use the name Unbreakable Forensics or its logo for a changed version.
- The parts listed under the two headings below are not mine and keep their own terms.

## Credit to Kai

The phone storage feature (`unbreakableforensics/phone/` and `unbreakableforensics/data/phone_profile.json`) follows Kai's <a href="https://github.com/Kaito-Yuzus/reiko_acquisition">reiko_acquisition</a> (GitHub user Kaito-Yuzus). I follow his method of streaming a root `tar` of app folders over adb, his list of app databases and settings files, his SQLite and XML readers and his WebKit time conversion. I use it with his permission. His repository has no licence file, so his own work in it stays his, and my licence gives no rights in it.

## Third-party parts

Each part below keeps its own licence. None of them is covered by my licence.

- LEMON, which makes the captures, is under GPL-2.0. The setups carry it, and its source is offered beside the setup as `lemon-v2.0-source.zip`.
- Ghidra and JADX, carried by the full setup, are under the Apache License 2.0, with their own licence and notice files.
- The Java runtime (Eclipse Temurin), carried by the full setup, is under GPL-2.0 with the Classpath Exception. Its source is offered beside the setup.
- Python, carried by the full setup, is under the PSF licence.
- The viewer's Rust libraries keep their own licences, listed in `viewer/Cargo.lock`. Leaflet, used by the viewer's street map page, is under the BSD 2-Clause licence and is in `viewer/assets/leaflet/` with its licence.

Every other piece of work by someone else that I use or follow is listed, with its terms, in <a href="CREDITS.md">CREDITS.md</a>.
