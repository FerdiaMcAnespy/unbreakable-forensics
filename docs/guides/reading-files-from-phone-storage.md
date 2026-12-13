# Reading files from phone storage (and the combined report)

What this guide is for: I show here how to copy app files from a rooted test phone's storage, read them, and set them beside a memory run in one report.

This guide describes version 6.1.2.

Limits, before anything else. Unbreakable Forensics is a research prototype and my final-year project. It is not validated or accredited for casework. A finding is a clue to check, not proof, and a run with no findings does not prove a phone is clean. Root is needed: the tool uses no exploits and cannot get into a locked or unrooted phone. Everything in this guide has been tried only on made-up (synthetic) files and archives. I have no record of `phone-capture` being run on a real phone, and no combined report has been made from a real memory run. The two phones I test with, a Pixel 6a and a OnePlus 11, are set up for this project with test data only.

This part of the tool is built on Kai's [reiko_acquisition](https://github.com/Kaito-Yuzus/reiko_acquisition) (GitHub user Kaito-Yuzus). See [Credit](#credit).

## What it does

1. `phone-capture` asks a rooted phone, over adb (Android's debugging tool) and as root, which of the profile's paths exist, then streams one `tar` archive of those paths to the PC with `adb exec-out`. Nothing is written on the phone. It saves `01-capture/phone.tar`, its SHA-256 in `phone.tar.sha256`, and `capture.json` (the commands, the time, the phone's make, model, Android release, SDK level and security patch, but not the serial number).
2. `phone-process` reads an archive (`.tar`, `.tar.gz`, `.tgz`) or a folder copy of `/data` without changing it. It copies out each file the profile names, reads the SQLite tables, XML (including Android's binary XML), INI and plain files the profile lists, converts the times, and writes a new `phone-processing-<date>-<time>` folder.
3. `combine` compares the values from storage with the memory run's findings and writes a new `combined-<date>-<time>` folder inside the memory run, with a combined report and a viewer bundle that holds both.

## What to collect: the JSON files

What to collect and how to read it is in [`phone_profile.json`](../../unbreakableforensics/data/phone_profile.json), not in the code. Each artefact has an `id`, the `app`, a `category`, a `kind` (`sqlite`, `xml`, `ini`, `file` or `folder`), its `paths` on the phone and, for databases, the `tables` with their `columns`. It also says which columns are `times` (Unix seconds or milliseconds, or WebKit microseconds), which make the `summary`, which are compared with memory (`match`), which are `sensitive` (passwords and keys) and any `labels` for coded values.

How storage values are matched with memory findings is in [`phone_links.json`](../../unbreakableforensics/data/phone_links.json): seven kinds (text, word, phone, search, URL, Wi-Fi name, email), the memory finders each kind is compared with, and the shortest text that counts as a partial match (12 characters).

To add an app or change the matching, copy one of these files, edit the copy and pass it with `--profile` or `--links`. `phone-profile` lists what a profile collects and checks that both files load.

## Commands

`phone-profile [--profile FILE] [--links FILE]`

`phone-capture [--serial S] [--adb PATH] [--out OUT] [--profile FILE] [--capture-only] [--dry-run]`

`phone-process SOURCE [--out OUT] [--profile FILE] [--strip FOLDER]`

`combine RAM_RUN PHONE_RUN [--out OUT] [--links FILE]`

Run `phone-capture --dry-run` first: it prints the two commands it would send and sends nothing. Only capture a phone you are authorised to examine. The archive and the output folders hold private data, including saved Wi-Fi passwords and app keys, so keep them with the memory image and do not share them.

`phone-process` reads names in the archive as phone paths after removing `./`, a leading `/` and one folder above `data/` (for example `Dump/`). `--strip` removes another leading folder. Files saved on the PC have characters that Windows does not allow in names replaced with `_`.

## What it writes

The capture folder `01-capture` also gets `SHA256SUMS`, which lists the three files with their SHA-256, and a `case_log.jsonl` that records the archive's hash. The phone's `tar` sends its own error messages nowhere, so its exit code is the only sign that it could not read something. A code other than 0 is printed as a warning and written to `capture.json` and the case log. The archive is still kept and read. When `--out` is not given the folder is named in UTC, `phone-capture-<date>-<time>Z`.

A phone run (`phone-processing-<date>-<time>`, or `02-processing` inside a capture) holds:

| File | What it holds |
| --- | --- |
| `files/` | A copy of each collected file, by phone path |
| `files.csv` | Each file's artefact, phone path, name as saved, size, modified time, owner, mode and SHA-256 |
| `records.csv` | One row per record read: artefact, app, table, time, summary, every field, the values to match and which fields are sensitive |
| `phone.json` | What was read, from what, with which profile |
| `phone-report.html` | A readable report: files, then records by app, everything in full |

A combined folder (`combined-<date>-<time>`, inside the memory run) holds `links.csv`, `combined.json`, `combined-report.html` and `viewer.sqlite` with its SHA-256.

Each of these is one full report with no redacted copy. Everything read from the phone is shown in full, including the passwords and keys the profile marks as `sensitive` (for example the saved Wi-Fi passwords from `WifiConfigStore.xml`), each labelled "password or key". Full reports stay on my PC, and only reports made from synthetic data are shown to anyone else. Neither report runs scripts.

## Reading the combined report

Each value gets one of three labels:

- In RAM and on storage: the same value (exactly, or as part of a longer value of at least 12 characters) is in a memory finding and in a collected file.
- In RAM only: found in memory but not in the collected storage files. It may have been deleted, never saved, held in a file the profile does not collect, or be a false candidate. This label does not show that anything was deleted.
- On storage only: in a collected file but not among the memory findings. That does not show it was never in memory, because the memory finders look for only some kinds of value.

A match is a match of text, not proof that the memory copy came from that file. Phone numbers are compared on their last 10 digits, Wi-Fi names without quotes, and text without regard to case.

## In the viewer

Open the combined folder's `viewer.sqlite` in `ufviewer` (see the [viewer guide](looking-at-results-in-the-viewer.md)). The "Phone storage" tab lists the records, with a filter and details. Passwords and keys are masked on screen until "Show passwords and keys" is ticked. The box only masks the screen. The values are still in the bundle and the full reports. The "RAM and storage" tab lists each linked value with its label and jumps to the memory finding or the storage record. The Overview has a "RAM and phone storage" panel with the counts.

## One run from phone to viewer

In the window (see the [window guide](using-the-window-app.md#phone-storage)): choose the source "Combined full scan (RAM + phone storage + report)" or, on the device route, tick "Collect phone storage in parallel and build combined report". Choose the device, press Preflight, then Start. The window captures memory with LEMON, checks the image, collects phone storage, processes the image into the reports, and makes the combined report. Then press "Open in viewer", and in the viewer's Overview press "Rebuild phone in emulator...".

## Rebuild in an emulator

`rebuild` (or the viewer's button) sets up an Android Studio emulator that looks like the phone and copies its collected app files into it, so they can be seen in the apps themselves.

What it needs on the PC: Android Studio, and in its SDK Manager the Android Emulator, Android SDK Platform-Tools, Android SDK Command-line Tools and the "Google APIs" system image for the phone's Android version (`--install-image` installs a missing image with `sdkmanager`, once its licences have been accepted). The Google APIs image is needed because it allows `adb root`, and the "Google Play" image does not.

What it does:

1. Reads the phone's Android version and model from `capture.json`, and its memory size from the memory capture's `acquisition.json` (up to 8192 MiB, `--ram-mb` changes it).
2. Creates a new emulator in `rebuild-<date>-<time>/avd` inside the memory run and starts it.
3. Checks that the device is that emulator, and refuses to copy anything otherwise, so the phone is never written to.
4. Copies each collected file whose SHA-256 still matches `files.csv` into the same place, for apps the emulator has, with the emulator's own owner and permissions, then restarts it.
5. Writes `rebuild.json`, `running-at-capture.csv` and `README-REBUILD.txt`.

What it cannot do: a memory image cannot be loaded into an emulator. The phone's processor, kernel and hardware differ from the emulator's, so the programs that were running cannot be started, and the conversations in memory are not put back into apps. Those stay in the viewer and reports, and the processes found in memory are listed in `running-at-capture.csv`. Apps the emulator does not have (for example WhatsApp) get nothing, and an app may change a copied database when it opens it. The emulator is for viewing. The phone run's files are the evidence.

## Limits

- Tested only on made-up archives. `rebuild` has been tested only with stand-ins for adb, avdmanager and the emulator, and no emulator has been started by it. One real try on a synthetic combined folder stopped before creating anything, because Android SDK Command-line Tools (avdmanager) were not installed.
- The binary XML reader has been tested only on files written by my own test encoder, not on a phone's files.
- Encrypted WhatsApp backups are copied, not decrypted. Kai's repository includes a decryption tool, which I have not added.
- Root is needed. Paths differ between Android versions and makers. A path the phone does not have is skipped, and an artefact with none of its paths is listed as not found in `phone.json`.
- The capture is of files at the time of the capture, not a full file system image, and it is not a substitute for a validated tool.

## Credit

The method (a root `tar` of app folders streamed over adb, the list of app databases and settings files, the SQLite and XML readers and the WebKit time conversion) follows Kai's [reiko_acquisition](https://github.com/Kaito-Yuzus/reiko_acquisition) (by Kai, GitHub user Kaito-Yuzus), in particular `src/main.py`, `src/mobile_extraction.py`, `src/sqlite3_parser.py`, `src/xml_parser.py` and `bin/script.sh`. His repository has no licence file. Kai has said that the whole repository may be used in this project, and gave permission by sending me his repository and the JSON for it. The paths and tables for Chrome, Google Maps, Discord, WhatsApp, Bluetooth, Wi-Fi, Telegram, Snapchat and device information are adapted from his list. The Android SMS, call log, contacts and keyboard entries, the binary XML reader, the JSON profile, the reports and the links to memory findings were added here. His adb and decryption programs are not included. See also [CREDITS.md](../../CREDITS.md).
