# Using the command line

This guide lists every command that Unbreakable Forensics understands when it is typed in a terminal, with its options and the files it writes. Use it to script a run, or to look up exactly what one step does. If you prefer buttons, the [window app guide](using-the-window-app.md) covers the same work without typing, and [how the tool reads a memory image](how-the-tool-reads-a-memory-image.md) explains the method behind each step.

This guide describes version 6.1.2.

## What this tool is, and its limits

Unbreakable Forensics reads a copy of an Android phone's working memory (its RAM) and lists what it can find there: messages, network names, positions, app records, signs of hidden malware and much more. I built it as my final-year university project.

Please read these limits before you rely on anything it prints.

- It is a research prototype. It has not been validated or accredited for casework, and it should not be used as the basis of a legal or disciplinary decision.
- A finding is a clue to check, not proof. Every finder looks for known layouts of bytes, and bytes can match by chance, be left over from earlier, or have been written by something other than the app that seems to hold them.
- A run with no findings does not prove a phone is clean. The tool reads only the layouts it knows, and a copy of memory never holds everything (pages swapped out, compressed or never copied are missing).
- Results from made-up (synthetic) test images, from Android emulators and from real phones are kept separate throughout this guide. Where a feature has been tested on made-up data only, I say so. My real-phone results come from two test phones of my own, a Pixel 6a (Linux 6.1) and a OnePlus 11 (Linux 5.15).
- A received SMS-DELIVER message (the form in which a phone receives a text) is called "received". The service centre in such a message is never the sender or the recipient.
- Nothing is linked to anything just because the two sat close together in memory. A value the tool cannot read stays "unknown". Memory pages that the kernel's own records do not explain are labelled "not explained".

To install the tool, see the [README](../../README.md).

## Starting the program

The command is:

```
unbreakableforensics [--version] [--no-banner] COMMAND [OPTIONS] [IMAGE]
```

- After installing with the setup wizard on Windows, the Start menu has "Unbreakable Forensics command line". It opens a command prompt that prints the version and the installed commit, and where plain `unbreakableforensics` works. The command is one word because Windows commands cannot contain spaces.
- From a copy of the project folder on Windows, the program is `.\.venv\Scripts\unbreakableforensics.exe`.
- In any Python environment where the package is installed, `python -m unbreakableforensics` works too.

`--version` prints the version and the commit (the exact state of the source code) the program was built from. Every command has `-h` or `--help`, which lists its options.

## How every command behaves

A few rules hold for every command, so they are written here once.

- The memory image is only ever opened for reading. The analysing commands take its SHA-256 hash (a fingerprint of the file's exact bytes) before and after the work and stop with exit status 3 if the file changed.
- A command that writes results takes `--out FOLDER` and refuses a folder that already holds files. Nothing is ever written over, so give each run a new folder. Some commands still list `--overwrite` in their help. It is refused with a message and nothing is written.
- Each writing command adds an entry to `case_log.jsonl` in its output folder. Each entry holds the hash of the one before it (a hash chain), so a later edit to the log can be detected with `log verify`.
- Before an analysing command writes to `--out`, it checks the free space on the disk that will hold the folder. It refuses, with exit status 2 and both figures, when there is less than 64 MiB plus a tenth of the image's size. This is a guess, not a measurement, so a command that writes a lot (a large `process-export`, for example) can still fill the disk. If the free space cannot be read, the command goes ahead.
- The JSON summaries record the tool's version and commit, so a result can be traced to the code that made it.

## The menu

Typed with no command in a terminal, `unbreakableforensics` (or `python -m unbreakableforensics`) shows a banner and a numbered menu instead of a usage error. The banner is a minotaur head with the name in large block letters, a red line, the tool's description and a status line giving the version and whether `adb` and the viewer were found. The description reads: "Analyses Android memory copies. My own capture works only on rooted phones and emulators. It uses no exploits."

```
Version 6.1.2   adb found   viewer not found (needed only to open it)

 1  Analyse a memory copy
 2  Capture from a rooted phone or emulator
 3  Open the viewer
 4  Check an image
 5  Compare two captures
 6  Read the guide
 7  Quit
Choose 1 to 7: 4
Memory copy (image file): fixture.lime
Running: unbreakableforensics info fixture.lime --hash
```

Each choice asks for its inputs in plain words, offers a default in square brackets where there is a sensible one, prints the exact command after "Running:" and then runs it. The menu holds no analysis of its own, so it also teaches the real commands.

| Choice | Command it runs |
|---|---|
| 1. Analyse a memory copy | `survey IMAGE --out FOLDER` (default folder `survey-<image name>-<date>-<time>` in the current folder) |
| 2. Capture from a rooted phone or emulator | `acquire lemon --binary LEMON --out FOLDER [--serial SERIAL]`, only after you type y |
| 3. Open the viewer | `bundle RUN` when the run folder has no viewer bundle yet, then `ufviewer BUNDLE [IMAGE]` |
| 4. Check an image | `info IMAGE --hash` |
| 5. Compare two captures | `compare-runs FIRST SECOND --out FOLDER` |
| 6. Read the guide | `--help`, then where to find this guide |
| 7. Quit | nothing |

A mistake is explained in two lines, "Problem:" and "Try:", and the menu comes back. This covers a file or folder that is not there, an output folder that already holds files, a viewer that cannot be found, a choice that is not on the list, and a command that stopped with an error (with the `--help` command for it). Quotation marks around a pasted path are removed.

When the terminal cannot show block and box characters, the banner uses `#` letters and plain `+`, `-` and `|` lines. Colour is used only when the output is a terminal and the `NO_COLOR` environment variable is not set. Every meaning is also in the words, so nothing depends on colour. `--no-banner` shows the menu without the banner. With any command, or when the input or output is not a terminal (a script, a pipe or a redirected file), the menu is not shown and a missing command still gives the usage error with exit status 2.

## Common options and image formats

These options apply to every command that takes an IMAGE.

| Option | Meaning |
|---|---|
| `--format {auto,lime,padded,raw,elf,qualcomm,avml,kdump,regions,lime-zlib,emusnap}` | the image's layout. `auto`, the default, works it out from the file |
| `--base BASE` | the physical address of the first byte of a raw image |
| `--lenient` | read a cut-short or damaged LiME image as far as possible |
| `-h`, `--help` | show the command's help |

### Supported formats

| Format | Written by | Read | Not read |
|---|---|---|---|
| `lime` | LiME, LEMON, AVML without compression | range headers and physical addresses. LEMON's filler for pages it could not read is counted as not captured | |
| `lime-zlib` | LiME with `compress=1` | one zlib stream, inflated to a read-only temporary file | a stream cut short |
| `padded`, `raw` | LiME `format=padded` or `format=raw`, other raw dumps | as named by the examiner. `raw` takes `--base` | the physical addresses of a raw dump |
| `elf` | QEMU `dump-guest-memory`, kdump written as ELF, MediaTek mrdump, copies of `/proc/vmcore` and `/proc/kcore` | 64-bit and 32-bit little-endian core files | big-endian cores, overlapping segments that are not equal copies |
| `kdump` | makedumpfile, QEMU `dump-guest-memory -z`, `-l`, `-s` | zlib, LZO, Snappy and plain pages, flattened or not | zstd pages, split dumps, the old `DISKDUMP` form, 32-bit machines |
| `avml` | AVML with `--compress` | Snappy framed ranges, each checksum checked | |
| `qualcomm` | Qualcomm crash ramdump (a `load.cmm` set) | the folder, its `load.cmm`, or a zip of stored files | compressed or encrypted zip members |
| `regions` | Samsung upload mode files written by SUC, or any region files with a `regions.txt` | `name_start_end.lst` file names, or `FILE@ADDRESS` lines | files with no address and no list, overlapping areas |
| `emusnap` | Android Emulator snapshots | the guest's RAM block, whole or LZ4-compressed pages | other blocks such as video memory |

Notes:

- `elf`: each loaded segment is a physical range at its stated address. A segment that runs past the end of the file is refused unless `--lenient` is given. MediaTek full ramdumps (mrdump) should be read as `elf`, because the bootloader writes them as an ELF core file ([mrdump_elf.c in a public copy of MediaTek's LK bootloader source, not an official MediaTek release](https://github.com/svoboda18/lk/blob/37ec8bcbc4361c0e267617f517d154656804c17a/app/mt_boot/aee/mrdump_elf.c)). I have not tested this on any mrdump file.
- `kdump`: three kdump files written by QEMU for a Linux virtual machine gave the same bytes at the same addresses as an ELF dump of the same paused machine.
- `lime-zlib`: the stream is inflated into a read-only file in the system's temporary folder, which is deleted when the command ends. That folder needs space for the whole inflated image.
- `qualcomm` and `regions`: the before and after hashes cover the list file (`load.cmm` or `regions.txt`), or for a folder of Samsung upload mode files the largest file only, and the warnings say which. For a Qualcomm set, give the zip where the hash matters, as a zip is hashed whole.
- `emusnap`: IMAGE is a snapshot folder inside the emulator's folder, or its `ram.bin` or `ram.img`. Only the guest's RAM block (`pc.ram`) is read. A snapshot always counts as an emulator capture, so the PC-data guard (see [report](#report)) applies. The first real snapshot I read, from a 4 GiB x86_64 emulator, matched QEMU's own dump of the same paused emulator on every page.

The `qualcomm`, `avml`, `regions` and `lime-zlib` readers, and `kdump` other than as QEMU writes it, are built and tested on made-up files only so far, and their outputs say so. For the decoded formats, the offsets in the outputs are positions in the decoded data, not in a file, and `--lenient` does not apply: a damaged file is refused by name. VMware and VirtualBox saved states (other than ELF cores) and Windows crash dumps are not read.

## The commands at a glance

| Group | Commands |
|---|---|
| Look at an image | `info`, `quality`, `page`, `export`, `survey`, `scan`, `patterns` |
| Find traces | `sms`, `wifi`, `bluetooth`, `cell`, `keyboard`, `location`, `search`, `camera`, `appdb`, `messaging`, `email`, `carve`, `zram` |
| Reports and records | `report`, `explain`, `bundle`, `compare-runs`, `log` |
| The kernel and its processes | `profile`, `ram-map`, `kernel-readiness`, `clean-kernel`, `kernel-fingerprint`, `fetch-reference` |
| One app or process | `app-memory`, `java-objects`, `process-export`, `allocation`, `channels` |
| Follow up a finding | `collect-list`, `pull`, `native-libs`, `import-process-dump`, `match-dump-indicators`, `reverse-process`, `reverse-hook`, `reverse-tools`, `reverse-handover` |
| Capture | `lemon-files`, `acquire`, `device` |
| Phone storage | `phone-profile`, `phone-capture`, `phone-process`, `combine`, `rebuild` |
| Testing the tool | `synth`, `validate`, `accuracy`, `rules`, `score`, `seed`, `mobsf-import` |

## Looking at an image

### info

`info [--hash] [--save-hash] IMAGE`

Shows the image's size, layout and memory ranges. `--hash` adds SHA-256 and MD5 and checks any hash file that came with a LiME image (`IMAGE.sha256`). `--save-hash`, used with `--hash`, writes the hash files that are missing, for an image that arrived without them. It never writes over one that is already there: a hash file that matches is left alone, and one that does not match is reported instead.

```
Size:    524,352 bytes
Format:  lime (addresses are physical)
Ranges:  2, 524,288 bytes of memory
  [  0] 0x000040000000 - 0x00004003ffff         262,144  file offset 0x20
  [  1] 0x000048000000 - 0x00004803ffff         262,144  file offset 0x40040
SHA-256: bfd7caaa769ccda9e57be4f7ffef9da261b3d429308f0b224333523c9a204fc0
```

This and the other example outputs in this guide come from made-up test images unless the text says otherwise.

### quality

`quality [--samples N] [--seed N] [--full] [--json FILE] IMAGE`

A quick check for bit rot (damaged or decayed bytes) on a sample of pages. `--full` examines every page. `--json FILE` writes the result to a new file. An existing file is refused before the image is read. The verdict comes from a sample and is not proof that the image is intact.

```
No strong bit-rot indicators in the examined pages. This is a sample, not proof of integrity.
pages examined: 56, flags: {"all-zero": 22, "high-entropy": 18}
```

### page

`page [--offset] [--length N] [--before N] [--whole-page] IMAGE ADDRESS`

Shows the bytes at one physical address as hexadecimal and text, with the address marked. With `--offset`, ADDRESS is a position in the file instead. `--length` and `--before` set how much to show after and before the address, and `--whole-page` shows the whole 4 KiB page.

```
range 1, address 0x480021c0, file offset 0x42200, 128 bytes
0x000048002200 * 07 91 44 77 00 09 00 00 04 0c 91 44 77 00 09 10  |..Dw.......Dw...|
image SHA-256 before and after: bfd7caaa...204fc0 (unchanged)
```

### export

`export --out OUT [--layout raw|padded] [--case CASE] [--examiner NAME] [--quiet] IMAGE`

Writes a copy of the image for other tools to read. The default, `raw`, writes `memory.raw` with the memory ranges back to back and no headers. `padded` writes `memory.padded` with each byte at its physical address and zeros in the gaps, which is much larger when RAM starts at a high address, as on the Pixel. `ranges.csv` gives each range's start and end address, size and position in the copy, so physical addresses can be worked out from a raw copy. `export.json` holds the copy's SHA-256 and the image's hashes before and after.

```
Wrote OUT/memory.raw (2,683,776,000 bytes, 2 range(s), raw) in 10.2 s
```

### survey

`survey --out OUT [--case CASE] [--show-values] [--no-patterns] [--no-sms] [--quiet] IMAGE`

Sorts every 4 KiB page into a class (empty, filled, text, compressed, binary and so on) and writes `report.html`, `survey.md`, `survey.json` and `blocks.csv`. It gives counts and addresses only, unless `--show-values` adds example values. `--no-patterns` and `--no-sms` skip the built-in pattern search and the SMS search. A page made wholly of LEMON's filler text ("LEMON FAIL READ " or "QUALCOMM SECURE ", repeated) is labelled not captured and is never counted as data or as explained.

```
128 pages in 0.1 s: empty 41.4%, filled 0.0%, text 0.0%, text-utf16 0.0%, compressed 31.2%, binary 27.3%, not-captured-lemon 0.0%, not-captured-qualcomm 0.0%
```

### scan

`scan --out OUT [--case CASE] [--examiner NAME] [--patterns FILE] [--no-builtin] [--all-patterns] [--only NAME ...] [--keyword WORD] [--keywords-file FILE] [--ignore-case] [--encodings LIST] [--carve] [--no-quality] [--quality-samples N] [--top N] [--chunk-mib N] [--quiet] IMAGE`

Searches the whole image for patterns and keywords.

- `--patterns FILE` adds a pattern file (JSON, repeatable). `--no-builtin` leaves out the built-in patterns, `--all-patterns` adds the optional built-in ones, and `--only` keeps only the named patterns.
- `--keyword` (repeatable) and `--keywords-file` (one keyword per line) search for literal text. `--ignore-case` ignores ASCII letter case.
- `--encodings` is a comma list of `ascii` and `utf-16le` (the default pair), and `gsm7`, `gsm7-hex` and `gsm7-hex-utf16le`, the forms text messages are stored in, which apply to keywords only.
- `--carve` also carves JPEG and PNG pictures into `OUT/carved`. `--no-quality` skips the bit rot check and `--quality-samples` sets its sample size. `--top` sets how many values per pattern the report shows.

It writes `report.md`, a JSON summary and `hits.csv`. `ram-map --hits` can later say which process or file held each hit.

### patterns

`patterns [--file FILE] [-v]`

Lists and checks the built-in patterns, and with `--file` also checks an extra pattern file. `-v` shows more detail.

## Finding traces

The finders below read the image for one kind of record each. They share some options:

| Option | Meaning |
|---|---|
| `--out OUT` | the new output folder |
| `--case CASE`, `--examiner NAME` | a case reference and an examiner name, recorded in the outputs |
| `--forms LIST` | which encodings to search, as a comma list (each finder lists its own) |
| `--top N` | how many candidates are printed and kept in the JSON summary |
| `--chunk-mib N` | how much of the image is read at a time |
| `--quiet` | no progress output |

Each finder writes a CSV and a JSON file of candidates (possible records that pass the finder's checks). Each row gives where in the image the candidate was found, so it can be looked at with `page` or in the viewer. These files hold the recovered values in full, so keep them as safely as the image itself.

A candidate is a record of bytes with the right shape. It is never, on its own, proof that a communication, a visit or an action took place, or of when it took place.

### sms

`sms --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--top N] [--chunk-mib N] [--quiet] IMAGE`

Finds candidates for received text messages, stored as SMS-DELIVER PDUs (the binary form a phone receives a text in). `--forms` is a comma list of `binary`, `hex-text` and `hex-text-utf16le`. It writes `sms_candidates.csv` and `sms_candidates.json`, and it prints and writes the decoded message text. A candidate passes structural checks only. The service centre is never the sender or the recipient.

```
5 SMS-DELIVER candidates in 0.0 s {"binary": 3, "hex-text": 1, "hex-text-utf16le": 1}
```

### wifi

`wifi --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--top N] [--chunk-mib N] [--quiet] IMAGE`

Finds Wi-Fi network names (SSIDs) and access point addresses (BSSIDs) in the layouts that Android, its Wi-Fi service and wpa_supplicant are known to write. These include the Wi-Fi status record, scan results, signal checks, the quick settings label, saved network entries, wpa_supplicant connection lines and radio beacons. `--forms` is a comma list of `text`, `text-utf16le` and `binary`. It writes `wifi_candidates.csv` and `wifi_candidates.json`, the second with a summary for each network name. It never reads passwords or keys. A candidate does not show that the phone connected to the network, or when. Scan results and beacons show only that a network was in range.

```
3 Wi-Fi candidates for 1 network name(s) in 0.0 s {"wifi-status": 1, "signal-poll": 1, "beacon": 1}
```

### bluetooth

`bluetooth --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--top N] [--chunk-mib N] [--quiet] IMAGE`

Finds Bluetooth device addresses and names in layouts that the Android source documents: the bonded device list printed by `dumpsys bluetooth_manager`, its status block for the phone's own adapter, and the Bluetooth stack's bonded device store (`bt_config.conf`). `--forms` is a comma list of `text` and `text-utf16le`. It writes `bluetooth_candidates.csv` and `bluetooth_candidates.json`, the second with a summary for each device. Link keys and every other stored secret are never read. A bonded device entry shows that a pairing was recorded at some time. It says nothing about any later connection, and entries can remain after a device is removed. Tested on made-up data only so far.

```
4 Bluetooth candidates for 3 device(s) in 0.0 s {"adapter-status": 1, "bonded-dump": 2, "config-device": 1}
```

### cell

`cell --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--top N] [--chunk-mib N] [--quiet] IMAGE`

Finds mobile phone mast (cell) identity records in the text forms that Android's `CellIdentityLte` (4G), `CellIdentityNr` (5G), `CellIdentityGsm` (2G) and `CellIdentityWcdma` (3G) classes write. `--forms` is a comma list of `text` and `text-utf16le`. The "unavailable" values Android writes are left empty, and a record with neither a valid cell identifier nor a valid country and network code is ignored. A record whose country code is not three digits, or whose network code is not two or three digits, cannot have been written by Android, so it is not a candidate. It goes into `cell_failed_checks.csv` with the reason, and the run report lists such records apart from the candidates. The candidates are in `cell_candidates.csv` and `cell_candidates.json`, with a summary for each cell. A record places the phone somewhere within a cell's coverage area at some time, not at a point, and it does not show when. Neighbouring cells use the same layout as the serving cell and are not told apart. Tested on made-up data only so far.

```
0 cell-tower candidates for 0 cell(s) in 0.0 s {}
```

### keyboard

`keyboard --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--chunk-mib N] [--quiet] IMAGE`

Finds keyboard and login candidates in layouts that Gboard, apps and browsers are known to write: typed words, the last word before the cursor, suggested words, clipboard text, learned words, key presses, and the text of password, PIN, token and user name fields. `--forms` is a comma list of `text` and `text-utf16le`. Only quoted or tagged values are reported, and values that look like code or placeholders (such as `password = %s`) are rejected. Clipboard text is kept whole, over several lines and up to 4,096 bytes, and Android's own clip record (`ClipData { ... }`) is read too. It writes `keyboard_candidates.csv` and `keyboard_candidates.json`. A candidate does not show what was typed, when, or that a login or screen lock was ever used. The run report shows these values in full, passwords included.

```
4 keyboard and login candidates in 45.5 s {"password": 1, "username": 3}
```

### location

`location --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--chunk-mib N] [--quiet] IMAGE`

Finds positions in the layouts that GPS receivers, Android and location services are known to write: NMEA sentences from the GPS receiver, Android's `Location[...]` record, labelled latitude and longitude pairs, JSON `lat` and `lng` pairs, Google location history pairs (`latitudeE7` and `longitudeE7`, with their time when present) and map addresses (Google Maps links, `geo:` links and similar). In the `binary` form it also looks for Android `Location` objects in app memory, a method tested on made-up bytes only so far. Positions outside the valid range of latitude and longitude are rejected, and the binary form also rejects values that tend to match by chance (near zero, whole degrees, or latitude equal to longitude). It writes `location_candidates.csv` and `location_candidates.json`, with a UTC time or a time since the phone started where the record holds one. A candidate does not show that the phone was at that place, or when. A cached or estimated position looks the same as a measured one.

```
0 location candidates in 29.9 s {}
```

### search

`search --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--chunk-mib N] [--quiet] IMAGE`

Finds search terms in layouts that search apps are known to write: Google search addresses (with the query decoded), YouTube search addresses, YouTube video addresses, and labelled query fields, as 8-bit and UTF-16LE text. It writes `search_candidates.csv` and `search_candidates.json`. Queries that are placeholders, carry Android link fragments or are mostly unprintable are rejected, which can also reject a real query. A candidate does not show who searched, or when. A suggestion, a history entry and a search that was actually made look the same in these layouts.

```
53 search candidates in 63.3 s {"youtube-video": 53}
```

### camera

`camera --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--chunk-mib N] [--quiet] IMAGE`

Finds signs of photos and videos: camera file paths under `/storage/emulated/0/DCIM` or `Pictures` whose name starts with a camera prefix (IMG, PXL, VID, Screenshot and others), other picture and video paths in shared storage whose name holds a date, and EXIF dates (the date a camera writes into a photo) checked as real calendar dates between 1980 and 2035. It writes `camera_candidates.csv` and `camera_candidates.json`. The pictures themselves are recovered by `carve`. A candidate does not show that a photo was taken, viewed or sent, or when. A path can stay in memory long after its file is gone.

```
2 camera candidates in 129.0 s {"exif-datetime": 2}
```

### appdb

`appdb --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--chunk-mib N] [--quiet] IMAGE`

Finds rows from the SQLite databases that Android apps keep their records in, which covers many apps, the messaging apps among them, with one reader. It looks for database header pages and table pages, and decodes every cell of a table page as a row. A page where any cell fails to decode is rejected whole. Text columns are joined with a pipe. Rows with no readable text are not reported, and rows larger than one page are not read. It writes `appdb_candidates.csv` and `appdb_candidates.json`.

Some row shapes are recognised and named:

- `sms-row`: a row with the shape of Android's own SMS table, with its direction (received, sent, draft, outbox, failed or queued, taken from Android's `type` column), the other party's number, dates, thread, read flag and text. The run report lays these out by thread under "SMS conversations". Tested on made-up data only so far.
- `messages-draft-conversation` and `messages-draft-message`: draft messages in the layout of the AOSP Messaging app ([DatabaseHelper.java](https://android.googlesource.com/platform/packages/apps/Messaging/+/refs/heads/main/src/com/android/messaging/datamodel/DatabaseHelper.java)). Google Messages is closed source and is not confirmed to use this layout. Tested on made-up data only so far.
- `chrome-url-row`, `chrome-visit`, `chrome-search-term` and `omnibox-shortcut`: rows of the History and Shortcuts tables of Chrome and other browsers built on Chromium, with addresses, titles, visit counts, how a page was reached and the text typed in the address bar. Chrome's times are converted to UTC, and each visit and search term is linked to its address through the table's own id.
- `table-row-blob-text`: short text found inside binary columns (such as the Protocol Buffers data some apps store). This is a guess at a text field, not a decoded message.

A row is a record the app kept. It does not show that a message was sent, received or read, or by whom, or when. The database's file name is not in the page, so a row is linked to an app only through the process that held the page, and that link has not been validated.

```
79321 appdb candidates in 15.0 s {"database-header": 114, "table-row": 79207}
```

### messaging

`messaging --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--chunk-mib N] [--quiet] IMAGE`

Finds the telltale text of messaging apps, by app: WhatsApp (phone number addresses, group addresses and database names), WeChat (user ids and database names), Facebook Messenger, Telegram and Snapchat (package names, addresses and database names), as 8-bit and UTF-16LE text. It writes `messaging_candidates.csv` and `messaging_candidates.json`, and the run report has a "Messaging app markers" section. A candidate is not proof of a conversation, an account, a sender or a recipient. `appdb` is the wider net for app records, and this finder is the narrower net for text that names an app. The messages themselves, where they can be read, come from `java-objects`.

### email

`email --out OUT [--case CASE] [--examiner NAME] [--forms LIST] [--chunk-mib N] [--quiet] IMAGE`

Finds email addresses, email header lines (`From:`, `To:`, `Cc:` and `Subject:` at the start of a line) and the package names of common email apps, as 8-bit and UTF-16LE text. Addresses ending in a file extension, Android system names, chat addresses and phone call header lines are left out. It writes `email_candidates.csv` and `email_candidates.json`. An address in memory may come from a web page, a contact list, a setting or app code. It does not show that an email was sent, received or read, or that the address belongs to the phone's user.

### carve

`carve --out OUT [--types LIST] [--max-mib N] [--max-files N] [--no-partial] [--kallsyms FILE --btf FILE] [--show-paths] IMAGE`

Recovers JPEG and PNG pictures from the image into `OUT/carved` and writes `OUT/carve.json`, which lists every picture header tried, with its status, size and SHA-256. `--types` chooses the kinds (`jpeg,png` by default) and `--max-mib` sets the largest file size looked for (20 MiB by default).

- A PNG whose checksums all match is `complete`. A JPEG whose structure reads through to its end marker is `structure complete`, not `complete`, because JPEG picture data accepts almost any bytes, so pages that did not belong together can still pass.
- A JPEG whose data breaks on a byte that cannot be there is `partial`: the bytes up to the page boundary before the break are saved as a `.partial` file and the rest is not claimed. `--no-partial` saves no cut-short or partial files.
- `--max-files` is the number of files saved for each kind (1,000 by default). Every header is listed whether or not its file is saved. Identical bytes are saved once, and complete files are saved first, then the largest.
- With `--kallsyms` and `--btf` (the kernel files saved with the capture, see [acquire](#acquire)), carve also reads the kernel's records of cached files and rebuilds each picture file in the file cache from its pages, in the order the kernel recorded, into `OUT/page-cache`. `OUT/page-cache-pictures.csv` gives each picture's inode, size, whether it is whole or partial, which pages are present and the SHA-256 of the copy. Paths are withheld unless `--show-paths` is given. A missing page is zeros in the copy, and what it held is unknown. The order is the kernel's own record, but a page freed and reused while the capture was taken can still hold other bytes.

Memory holds no file name for a carved picture, so each is named by its address.

### zram

`zram --out OUT [--case CASE] [--kallsyms FILE --btf FILE | --page-runs CSV] [--workers N] [--keyword TEXT ...] [--keywords-file FILE] [--patterns FILE] [--builtin] [--ignore-case] [--encodings LIST] [--indicators FILE ...] [--carve] [--quiet] IMAGE`

Decodes compressed memory. Android moves little-used memory into zram, a compressed area kept in RAM, so a RAM image holds that memory only in compressed form. `zram` finds the compressed objects from their own bytes, decodes each LZ4 block that gives exactly one 4 KiB page, and writes the decoded pages to a new file. The image is only read.

Which pages are read: with `--kallsyms` and `--btf`, the pool pages that the kernel's own page records name. With `--page-runs`, the `zsmalloc` rows of a `ram-map` `page-runs.csv`. With neither, every page of the image. `--workers N` sets the number of worker processes (half the processors by default).

Outputs, in a new folder:

- `zram-pages.bin`: the decoded pages one after another, 4,096 bytes each, made read-only. It can be searched again with `scan --format raw`, but its pages were not next to each other in memory, so a hit that crosses a page edge means nothing.
- `zram-pages.csv`: one row per decoded page, with its place in the file, the physical address of the compressed object, the compressed length, a check that the object's own pointer names the page it was found on (`agrees`, `disagrees` or `not checked`), the SHA-256 of the page, the owner and a note.
- `zram-hits.csv`, `zram-indicator-hits.csv` and `zram-carve.csv`: keyword and pattern hits (`--keyword`, `--keywords-file`, `--patterns`, `--builtin`), domain names and IPv4 addresses from an indicator file (`--indicators`), and carved pictures (`--carve`). Each row says `compressed memory` and gives both places, in the decoded file and in the image. Nothing is searched or carved across two decoded pages.
- `zram.json` and `zram.md`: the counts, the image's hashes before and after, the tool version and commit, and what the results mean.

The owner: with the kernel files, a decoded page is tied to a process only when the whole chain of kernel records closes, from the process's page table to the zram slot to this exact object. Otherwise the owner is `owner unknown` and the note says why.

Not decoded: pages compressed with another method (LZO, zstd, or the Pixel 6a's `lz77eh`), objects that run into the next page, freed objects and pages written out to flash storage. All of these stay not explained. A decoded page does not show when it was written or that a communication happened. Tested on made-up data, and run on two OnePlus 11 captures.

## Reports and records

### report

`report RUN_FOLDER [--out DIR] [--known-message TEXT] [--known-value TEXT ...] [--confirm TEXT --examiner ID] [--emulator]`

Builds the run report from a run folder's saved outputs. It does not read the image and does not change the run folder. It writes into a new `report-<date>-<time>` folder, or into `--out`, which must be new or empty. The run folder can be one made by the window app or by command line steps. For a command line folder, the steps are worked out from each finder's summary file in the folder and its direct subfolders, the report says their exit status was not recorded, and a step found in two folders stops the report.

```
Run report: ...\report-20261108-120000\run-report.html
This report shows everything recovered from the memory image in full: messages, numbers, identifiers, Wi-Fi names, locations, searches, email, clipboard, typed text and passwords. Keep it on this PC. Only reports made from synthetic (test) images are shown to anyone else.
SMS step: completed, candidates found; 4 occurrences in 3 groups
Wi-Fi step: completed, candidates found; 3 occurrences
```

What the report folder holds:

- `run-report.html`, the one full report. There is no redacted copy: everything recovered is shown in full, including messages, numbers, the phone's serial number and SIM identifiers, Wi-Fi names, positions, search terms, email, clipboard text, typed fields and passwords. Treat it as being as sensitive as the image.
- `timeline.html`: every time found in the candidates, oldest first, on one UTC scale, with a "How sure" label for each time, the phone's start time and the capture's start time for reference, and a link from each row to its section. A time since the phone started is given as "at or before" when the phone's clock was not recorded at capture.
- `explained.json`, `report.json`, and plain pages showing them (`explained.html`, `report.html`).
- `locations.kml` and `locations.geojson` (for Google Earth and other map programs) and `locations.html`, when there are positions. These are as sensitive as the full report.
- `SHA256SUMS` over every file of the report, and a `case_log.jsonl` whose `report` entry records its hash.

What the report shows, from the top:

- A "Phone" panel: model, build, Android version, security patch, serial number, kernel, and each SIM's ICCID, phone number and IMSI, as the phone reported them just before the capture.
- Fact cards (capture start, how long the phone had been on at least, apps and processes, how much memory is explained) and a small memory map.
- "What the tool worked out": numbered findings in plain words, each with what it is based on, how strong that is and what it does not show.
- "How believable the candidates are": every candidate sorted as believable, uncertain or unlikely by fixed rules about where it sits and whether its text reads as ordinary text. This is a sorting by rules, not proof.
- A section for each finder, one row per value. Where the run has a RAM map, a "Page owner (not validated)" column names the process or cached file that held the value's pages. That is the kernel's record of who held a page, not proof of which app wrote the bytes.
- Process indicators, kernel integrity checks and, when an indicator file was used, indicator file matches. Each is an indicator to investigate, not proof. A run with no indicator file says that no indicator check was made and that this is not a clean result.
- "Every position recorded" on one map, with links to Google Maps and OpenStreetMap. Map pictures are loaded from OpenStreetMap only when you press the button for them. Positions assessed as unlikely stay in the table and are left off the map.
- Carved pictures (at most 60, largest first), "Messages by app" from `java-objects`, and every limitation in one panel at the end.

Options:

- `--known-message TEXT` compares a message the examiner already knows with every SMS candidate.
- `--known-value TEXT` (repeat it, or separate values with `;`) takes values planted on the phone before the capture. "Known test values", near the top, gives each as "found" (with the sections and number of occurrences), "found, letter case differs" or "not found in the candidates". Not found in the candidates does not mean the value is not in memory: the finders read only the layouts they know. Use `scan --keyword` to search the whole image. `report.json` and the printed lines number the values instead of showing them.
- `--confirm TEXT --examiner ID` stores an examiner's note about a value in `annotations.json`, for that report only.
- `--emulator` marks the capture as an emulator's (see below).

```
Known test values: 1 of 2 found in the candidates
  value 1: found (Messaging 3)
  value 2: not found in the candidates
```

Exit status 1 means the report was not written. The run's other files are unchanged.

#### Emulator captures and the PC-data guard

An Android emulator on a PC can pick up data from that PC, such as text copied there (clipboard sharing), the adb key, the graphics card's name and file paths. So for an emulator capture, `report`, `explain` and `bundle` leave out every clipboard result, whatever it holds, and every other candidate row that looks like PC data, and show only how many they left out in each section. A phone capture is shown in full. The report then opens with "Emulator capture: PC data hidden", why the capture counts as an emulator's, and one line per section with the counts and the kind of pattern that matched, never the values. The hidden rows are left out before anything else is worked out, so the findings, timeline, maps and JSON files do not hold them either. The finders' own CSV and JSON files are not changed and still hold every row.

A capture counts as an emulator's, in this order:

1. when I mark it: `--emulator`, the window app's "This is an emulator capture" box, or a file `capture-kind.json` holding `{"kind": "emulator"}` in the run folder or its case folder
2. when the window app's run record has an adb serial starting with `emulator-`
3. when the phone identity recorded at capture has `ro.kernel.qemu = 1` or names an emulator build (`sdk_gphone`, `emu64`, `ranchu`, `goldfish` or `generic_x86`).

An identity with none of these is a phone. With no identity record the capture kind is unknown and nothing is hidden unless it is marked. The command then prints a warning that nothing was hidden and how to mark an emulator capture, and the warning is stronger when the kernel recorded is x86_64.

A row is hidden when any of its cells matches one of the generic patterns in [hostguard.py](../../unbreakableforensics/hostguard.py): a Windows or PC user folder path (Android's own `/data/system/users/0` is not matched), any other Windows path, the shape of an adb key, a program name ending in `.exe`, the emulator's renderer name or a PC graphics card name (a phone's Adreno, Mali or PowerVR is not matched), or a word from your own `hidden-words.txt`. That file, one word per line, lives in the same folder as the window app's settings (on Windows the `UnbreakableForensics` folder under `%APPDATA%`, otherwise `.config/unbreakableforensics` in your home folder), or wherever the environment variable `UF_HIDDEN_WORDS` points. Words shorter than three characters are ignored.

A match is a reason to hide a row, not a finding that the row came from the PC. The guard reads text only: carved pictures, the survey report and the pattern search's own `report.md` are not filtered. Turn clipboard sharing off before capturing an emulator.

### explain

`explain RUN_FOLDER [--emulator]`

Prints the same numbered findings as the top of the run report, without reading the image or writing any file. It prints the fact cards first and always shows the values. For an emulator capture it first prints the emulator notice and the counts of hidden rows. `--emulator` marks the capture as an emulator's. Exit status 2 means the folder has no run record.

On a folder holding only the `survey` and `sms` outputs for the made-up SMS test image (long lines shortened with `...`):

```
Believable candidates: 5
Uncertain candidates: 0
Unlikely candidates: 0

1. How believable the SMS candidates are
   Of 5 SMS candidates: 5 believable, 0 uncertain, 0 unlikely. The believable ones sit in: page owner not known (no RAM map) (5). ...
   Based on: sms_candidates.csv with the RAM map's page owners. Strength: several independent signs, combined by fixed rules.
   Does not show: Proof either way. ...

2. No RAM map in this run
   This run has no completed RAM map, so the tool cannot say which app or file holds each candidate, which apps were running or how long the phone had been on. ...
   Based on: the run's record. Strength: a count of this run's outputs.
```

With a RAM map, the first finding is "How much of the memory is explained": the share of the image's pages that the kernel's own records explain. When the image holds pages LEMON could not read, that share is a lower bound.

### bundle

`bundle RUN_FOLDER [--out FOLDER] [--emulator]`

Joins a run folder's outputs into `viewer.sqlite` for the viewer, without reading the image or changing any file it reads. Each finding gets a memory label (physical RAM, zram, page cache, not in this image, or not explained) and the basis for it, taken from the RAM map when the run has one. It also says whether the data was held only in memory, in freed memory or in a copy of a file, and which app's memory held it. The default folder is `viewer-<date>-<time>` inside the run folder, and a folder that already holds files is refused (exit status 2). The folder also holds `viewer.sqlite.sha256`, `SHA256SUMS` and a case log.

The bundle holds the same values as the CSV files, so it is as sensitive as the full report. The viewer opens it with `ufviewer viewer.sqlite image.lime`, and `ufviewer --check viewer.sqlite image.lime` checks both hashes without opening the window. See [looking at results in the viewer](looking-at-results-in-the-viewer.md). The window app's "Open in viewer" button runs `bundle` itself when the run has no bundle yet.

Besides the candidates, the bundle carries the process indicators, the kernel checks, indicator file matches, changed code pages, kernel page permissions and carved pictures (the pictures themselves are not copied in, only their details and where they are saved). Its format is `unbreakableforensics-viewer/12`, and the viewer still opens older bundles. A run folder holding more than one `kernel-checks.json` is refused. If the same candidate file name is in more than one folder of the run, the command prints a note naming the folders. The bundle keeps every copy, but the run report reads only one, so the two can differ.

For an emulator capture, every clipboard row and any other row that looks like PC data is never written into the bundle, so the viewer cannot show it. The command prints the counts, and the viewer's overview shows the notice.

### compare-runs

`compare-runs FIRST SECOND --out FOLDER [--first-channels DIR --second-channels DIR] [--allow-different]`

Lists the differences between the saved outputs of two runs of the same phone, without reading either image. Each run folder is a `ram-map` output folder, or a run folder that holds exactly one. Two images are never compared, only what the two runs wrote.

Each folder is checked first against its own hashes, and a missing or changed file refuses it. Two runs whose kernel build or phone identity differ are refused with exit status 2, naming the fields that differ but not their values, unless `--allow-different` is given. When no phone identity is recorded for both, whether they are the same phone stays unknown and the output says so.

The tables compared are processes, kernel modules, kernel check states, hook tables and kprobes, the system call table, kernel code results, kernel page permissions, changed code pages and open files. A table missing from one run is not compared, and the output says so. To compare `channels` output too, name each run's channels folder with `--first-channels` and `--second-channels`. Each run's "Read this first" warnings and capture trust state are compared as well. Unless both runs are known to be from a phone, a cell that looks like PC data is withheld in the output (after the comparison, so no difference is lost).

Outputs, in a new folder: `differences.csv` (columns `table`, `key`, `difference`, `field`, `first`, `second`), `compare.json`, `SHA256SUMS` and a case log entry. A row says "only in the first reading", "only in the second reading" or "read differently". A difference is a difference between two readings. The output never says what happened between the two captures, or why. Tested on made-up run folders only so far.

### log

`log verify FOLDER [EXPECTED_SHA256]`

`log note FOLDER TEXT`

`log share FOLDER --out FILE`

`log verify` checks a folder's `case_log.jsonl` hash chain and prints the last entry's SHA-256. Write that value down somewhere else at the time. Given EXPECTED_SHA256, it exits with 1 when the last entry's hash is not that value. The chain alone cannot show that the whole log was not written again from the start, but a hash noted elsewhere at the time can.

`log note` adds a note to a case log.

`log share` writes a copy of the case log made to be shown to others: the `user` and `examiner` fields read "withheld", and every home folder in a path becomes `%USERPROFILE%`. The full log is not changed and stays as the evidence. The copy's first line says that its entry hashes are the original's, so verify the original, not the copy. FILE must not exist.

## The kernel and its processes

These commands read the kernel's own records in the image: its list of processes, its page tables (the maps from each process's addresses to physical memory) and its records of every physical page. To do that the tool needs the kernel's symbols (kallsyms, the names and addresses of its functions and variables) and its type information (BTF, the layout of its data structures).

Which kernel releases are accepted:

| Release | Status |
|---|---|
| Linux 6.1 | checked on a phone (Pixel 6a) |
| Linux 5.15 | checked on a phone (OnePlus 11) |
| Linux 6.6, 5.10, 6.12, 6.8 | accepted as "experimental, synthetic only" |

For an experimental release every command prints a warning, every output records the release's status under `release_support`, and the RAM map report opens with a line saying to read every result as untested on a real capture of that release. Only kernels built with BTF can be read without extra files, so Google's android12-5.10 kernels, which have none, are refused unless a symbol file is given (below).

Page sizes: `ram-map`, `process-export`, `allocation` and `app-memory` first read the kernel's page size from the kernel's own build settings in the image. Kernels with 4 KiB pages are the normal case. An arm64 kernel with 16 KiB pages, and 32-bit ARM and 32-bit x86 kernels, are read, but none has been read from an Android capture, so every output carries a label saying so (the 16 KiB walk has been tested on a real Linux kernel under QEMU, not on an Android phone, and the 32-bit walks on made-up data only). A kernel with 64 KiB pages is refused. When the build settings cannot be read, the page size is recorded as unknown and 4 KiB is assumed.

Options shared by the kernel commands:

| Option | Meaning |
|---|---|
| `--kallsyms FILE --btf FILE` | the kernel files saved with the capture by `acquire lemon --profile-inputs` (always both or neither). They are used only if the image confirms them: the BTF must be in the image byte for byte. This is how an arm64 phone kernel is read |
| `--symbol-file PATH` | a Volatility 3 symbol file (`.json` or `.json.xz`) made for this exact kernel, for a kernel built without BTF. Not with `--btf`. It is used only when its kernel banner is in the image where kallsyms puts it, the first process reads correctly through its types, and at least 99% of its symbols sit at one offset. Every output then says "types from a symbol file, not from the capture", with the file's SHA-256 |
| `--show-paths`, `--show-values` | file names and command lines that could identify a person are withheld unless these are given |

### profile

`profile --out OUT [--kallsyms FILE --btf FILE | --symbol-file PATH] [--clean-kernel PATH [--clean-system-map PATH] [--test-clean-fallback]] IMAGE`

Recovers the kernel's types (BTF) and symbols (kallsyms) from the image and checks them. It writes a profile report (`profile.json` and `profile.md`), a Volatility 3 symbol file and a `System.map`. Volatility 3 is a widely used open-source memory analysis framework. arm64 has run on Pixel 6a captures (Linux 6.1, not independently validated). The symbol file gives a type to every symbol that BTF has a variable record for. On arm64, when the profile has established the size of the kernel's virtual addresses, the symbol file also holds a symbol `__lemon_va_bits` whose address is that number, which the [arm64 Volatility 3 fork](https://github.com/eurecom-s3/volatility3-arm64) reads instead of guessing.

Every refusal has a name. The line after the error gives it as `refusal: <name>`, and the case log records it. The names for a damaged image include `kallsyms_not_found`, `kallsyms_truncated`, `kallsyms_damaged`, `kallsyms_ambiguous`, `btf_not_found`, `btf_header_damaged`, `btf_length_mismatch`, `btf_unparsable` and `anchors_disagree`. The full list is `REFUSALS` in [profile.py](../../unbreakableforensics/kernel/profile.py).

```
error: no complete kallsyms table found
refusal: kallsyms_not_found
the kernel analysis supports Linux 6.1, 5.15, 6.6, 5.10, 6.12 and 6.8 on x86_64 and arm64 so far; the plain search commands (scan, survey, sms) still work on this image
for an arm64 phone kernel, give the kallsyms and btf_symb files saved with the capture (--kallsyms and --btf)
```

`--clean-kernel` (with `--clean-system-map` where needed) is a fallback for when the image's own tables and the saved files are both missing or refused. It is never used otherwise. It takes the symbols and types from a clean copy of the same kernel build, finds where that kernel sits in the image, and accepts it only when the kernel's own page tables agree, exactly one place fits, and the build ID in the image equals the clean kernel's. `profile.json` then says `"source": "clean kernel fallback"` with the evidence. `--test-clean-fallback` forces the fallback even when the image's own tables work, so the two results can be compared. It is for testing the tool, not for casework. The fallback is tested on made-up images only so far.

### ram-map

`ram-map --out OUT [--case CASE] [--show-paths] [--show-values] [--hits HITS.csv] [--kallsyms FILE --btf FILE | --symbol-file PATH] [--module-baseline FILE] [--write-module-baseline FILE] [--clean-kernel PATH [--clean-system-map PATH] [--clean-image PATH]] [--pulled PULL_FOLDER] [--indicators FILE]... [--quiet] IMAGE`

The main kernel command. It labels every physical page from the kernel's own records, lists processes, memory regions, threads and open files, runs the kernel integrity checks, and counts every repair it made for memory that changed while the capture was taken. Pages the kernel's records do not explain are labelled "not explained".

- `--hits HITS.csv` places each hit from `scan`: which process or cached file held its page.
- `--module-baseline FILE` compares the loaded kernel modules with a saved list for the same kernel build, and `--write-module-baseline FILE` saves one, never writing over a file. A loaded `lime` module is listed as expected only when its symbol table holds LiME's own functions, and otherwise as worth a look.
- `--clean-kernel`, `--clean-system-map` and `--clean-image` compare the kernel's code with a clean copy of the same build (see [Comparing kernel code with a clean kernel](#comparing-kernel-code-with-a-clean-kernel)).
- `--pulled PULL_FOLDER` compares cached code pages with the files fetched by `pull` (see [Code changed in RAM](#code-changed-in-ram)).
- `--indicators FILE` (repeatable) checks an indicator file of known spyware signs (see [Indicator files](#indicator-files)).

#### Main outputs

- `ram-map.json` and `ram-map.md`: the summary, opening with "Read this first".
- `page-runs.csv`: the label of every run of physical pages.
- `processes.csv`: each process with its parent, user, credentials and capabilities (the powers the kernel gives it), its chain of parents up to the first process, the file it was started from (`exe_path`), its age at the capture, and `found_by`, which says whether the kernel's process list or only its process ID table held it.
- `regions.csv`, `open-files.csv` (with a `category` column: Binder, shared memory, BPF object, socket, pipe, file and so on) and `threads.csv` (each thread and where its program counter was when it last entered the kernel).
- `kernel-checks.json` and the files of each check below.
- `capture-trust.json`.

#### Processes and the hidden process check

A capture of a running phone is not taken in one instant, so the walk of the kernel's process list can be cut part way. When it is, the reports say so and how many processes were listed, and `ram-map` walks the list backwards and onwards from other entries to reach the rest. A process that is not listed is not shown to be absent.

`ram-map`, `app-memory`, `process-export` and `allocation` also list every process that the kernel's process ID table holds and the list walk did not reach. `processes.csv` marks it as "PID table only". Such a process is an indicator to investigate together with the hidden process check, never proof of hiding.

The hidden process check compares the process ID table with the process list. A difference is an indicator, but the check also reads the kernel's own fields to judge whether capture timing could explain it:

- a process that had begun to exit is marked "possibly capture timing (not explained)" and still counted as an indicator
- a process that started during the capture (judged from the capture's length in `acquisition.json` and the process's start time) is marked "consistent with capture timing", with low confidence
- a process whose start time is after the end of the capture is marked "not possible: it started after the capture ended (not explained)"
- a run of two or more processes that the list as copied skips, with their own links intact, is "not explained" and not counted as an indicator. Clean emulator captures show such runs, and a rootkit that unlinked a block of processes would look the same.

Each indicator row lists the kernel fields that do or do not support capture timing. A tool that unlinks a process with the kernel's own functions leaves the same values, so none of this proves anything either way.

`process-indicators.csv` lists processes that match fixed rules: apps running as root, apps holding capabilities, split or mismatched credentials, user IDs that do not fit the parent, shells started by apps and unexpected children of `adbd`. Known root tools (`magiskd`, `ksud`, `su` and their children) are labelled `root tool (by name only; not verified)`, because a process can take any name. The zygote (the process every Android app starts from) is recognised by its records (user 0, parent 1 and started from `app_process`), not by its name. A rooted test phone is expected to trigger some of these indicators.

#### Read this first, and capture trust

`ram-map.json` holds `run_status`, and `ram-map.md` opens with "Read this first": plain sentences a reader must know before trusting the run. They include the capture's partial reasons, an incomplete process list, an experimental kernel release, checks stopped by an internal error, warnings from a `--lenient` read, checks whose layouts were read against Linux 6.1 only, a capture record beside the image that does not match the image's SHA-256, and a phone clock that differs from the PC's by more than 60 seconds (which clock was right is not known).

`capture-trust.json` lists kernel records that the tool can read two ways and whether the two agree: free pages that a process still maps, the process list against the process ID table, the pages of every vmalloc area (a kind of kernel memory) against the kernel's count, and the back links of the process, module and vmalloc lists. A disagreement means the records were not consistent as copied. Change during the capture, tampering or a reading error can each cause it, and the check does not say which. For each back link that disagrees, it gives how far apart the two records lie in the image: the capture copies in ascending order, so records far apart were copied at different moments. A careful unlink fixes both directions, so this finds change during capture and careless tampering only. Each kernel check built on a record that disagreed carries a `capture_trust` mark. When more than 1% of all pages are free but still mapped, "Read this first" says the phone was busy while it was copied and that results built on page records are less certain.

#### Kernel integrity checks

`kernel-checks.json` holds these checks. Each result is an indicator to investigate, not proof. A check that raises an error inside the tool says "unknown", with a reason starting "internal error in ...", so a fault in the tool is never mistaken for a reading of the capture. A list that cannot be walked completely makes its check partial or unknown, never "none found".

- System call table (`syscall-table.csv`): each entry and where it points. An entry pointing outside the kernel's own code is an indicator. On x86_64 the first bytes of each expected target are read too, and the result notes when the kernel sends system calls through a compiled switch instead of the table.
- SELinux: whether it was enforcing.
- Hidden processes and module memory: the check above, and kernel memory allocated by module code that belongs to no listed module ("module memory with no module (not explained)"). A known kernel allocation pattern (the page list of another module area) is listed as explained.
- Exception vectors (arm64): each processor's recorded vector table must be one of the kernel's own. A rootkit that writes the processor register directly without changing these records is not seen.
- Hook tables (arm64, layouts checked against Linux 6.1): security module (LSM) hooks, the `/proc` root's operation tables, netfilter (network filter) hooks, kprobes (kernel probes, which tracing tools use) and ftrace callbacks. A registered kprobe is not an indicator by itself. An armed one without its breakpoint, or with a handler outside kernel or module code, is. A hook target inside kernel code that is not the start of a function is a weaker flag, counted apart. On another release the summary ends "not verified". Removed hooks, static calls, eBPF programs and `/proc` below its root are not covered.
- Code with no file behind it (`unbacked-exec.csv`): every executable memory region with no ordinary file behind it, in any process. Known normal ones (such as the Android runtime's compiled code cache) are labelled with the source of that knowledge, never hidden. The page that LEMON's capture program uses is labelled "acquisition tool footprint (expected)".
- Unusual process trees (`process-trees.csv`): a shell or other interpreter whose parent is an app, and an app process whose parent is neither the zygote nor the same app.
- Writable and executable memory (`writable-executable.csv`): every region that is both.
- Linker settings (`linker-environment.csv`): only `LD_PRELOAD` and `LD_LIBRARY_PATH` are read from each process's starting environment. `LD_PRELOAD` is an indicator. No other environment value is read.
- Kernel page permissions (`kernel-page-permissions.csv`): the permissions in the kernel's own page tables. A mapping that is writable and executable is listed. With `--clean-kernel`, a mapping looser than the clean build's section (writable where it should be read-only, or executable where it should not be) is "differs from the clean build". Other results are "as expected", "not compared" and "unknown". A table that points outside the image is treated as read while it changed, and its entries are "unknown", never indicators. An empty list is never reported as a clean result.

Open descriptors of BPF programs and maps are listed in `ram-map.json` as facts to read, not indicators.

#### Code changed in RAM

`code-pages.csv` lists pages of program code that are private copies of the file's code, that is, code changed in memory. Each row gives the process, the file (withheld unless `--show-paths`) and the offset in the file. A copy is explained when an armed uprobe (a user-space probe) sits on that page, or when a debugger is attached to the process. Otherwise it is "not explained", and only those are indicators. A changed page that holds Frida's injected code (Frida is a common hooking tool) is named "Frida hook", and is still an indicator. Each copy is also compared with the zygote's copy of the same page, which shows whether the change was inherited from the zygote (as an injection into every app would be) or made in the process itself. For the viewer's code view, the row also holds up to 256 bytes of the page as in RAM and as in what it was compared with.

With `--pulled PULL_FOLDER` (a `pull` folder from the same phone), `code-against-files.csv` compares each cached code page with the same bytes of the pulled file, each changed page is compared byte by byte with the file, and a `functions` column names the functions the page overlaps, from the file's own symbols. A function name is the file's label for those bytes, not proof of what the code does. Files read through the phone's file cache prove little, so each row says how its file was read (see [pull](#pull)).

#### Comparing kernel code with a clean kernel

With `--clean-kernel PATH`, `ram-map` first checks the clean reference against the capture as `clean-kernel` does. A refused reference is never compared, and the result is then "unknown" with the reason. An accepted reference's code, with the kernel's own relocations applied, is compared word by word with the kernel code in the capture. Each word is identical, explained, not explained, or not compared (the page could not be read, never counted as identical).

A word is explained only when one of the kernel's own boot-time mechanisms accounts for it and that mechanism's own records were read and agree exactly: relocation, alternatives (processor-specific code patches), jump labels, the dynamic shadow call stack, kprobes, ftrace and the KVM hypervisor relocations. Otherwise it stays "not explained" with the mechanism and the reason named. "Explained" means a kernel mechanism accounts for the change. It does not mean the change was judged harmless.

A not-explained run of words is a "possible inline hook" only when its bytes have the shape of a jump elsewhere and the target lies outside the kernel's code (or on code that is itself not explained or could not be read). That is a statement about the shape of the bytes, not proof of a hook. A not-explained word where the clean kernel has a pointer authentication instruction and the capture holds a NOP is labelled "pointer authentication removed". The tool does not decide who made such a change or why.

The run writes `kernel-text.json` (exact counts by result and by mechanism, the build checks and the offset) and `kernel-text-differences.csv` (one row per not-explained, possible hook or not-compared run, possible hooks first, at most 5,000 rows with the total stated).

Results on my phones, counts only: two OnePlus 11 captures about 16 hours apart, against the phone's own boot partition (a level 2 reference, not independent of the phone), read "none found in what was read", with 0 words not explained and 0 possible inline hooks. Two Pixel 6a captures against Google's `vmlinux` (level 3) read the same. "None found in what was read" is not a clean result. On the OnePlus it shows only that the capture and the phone's own copy agree.

#### Indicator files

`--indicators FILE` (repeatable) loads a STIX 2.1 indicator file (a standard format for sharing signs of known malware) and matches its package names, process names, file paths and file names against the kernel's records of each process: its name, the file it was started from, and its mapped and open files. It writes `indicator-matches.csv` and `indicator-matches.json`, whose header records the image's hashes, the tool version and commit, each indicator file's name, size and SHA-256, how many indicators of each kind were loaded and skipped, and every kind that was not checked, with the reason. A file the tool refuses is recorded with its reason and the rest of the run goes on.

A hit says that a value from the list equals a value the tool read. It does not show that the phone is compromised or that an app is malware. No hit is not a clean result: other kinds are not checked, compressed memory is not searched, and a list only knows what its authors published. I ran it on four captures of my phones: a file of invented values gave no hits, and a file of values every Android phone holds gave the expected hits on the process names. No real indicator list has been used. See [checking for known spyware signs](checking-for-known-spyware-signs.md).

### kernel-readiness

`kernel-readiness --kallsyms FILE --btf FILE [--clean-kernel PATH [--clean-system-map PATH]] --out OUT`

Lists every kernel symbol, type and field that the kernel checks look up, and says whether the `kallsyms` and `btf_symb` files saved with a capture provide each one. Use it so that an "unknown" or "record unavailable" in a result can be traced to the one missing item. It reads the files only, with no image and no phone. Each item is marked required (the check has no result without it) or optional (the check has a stated fallback, or the item exists only when the kernel has that feature), with what the check says without it. A name listed more than once counts as missing where a unique name is needed. Some data symbols are listed only when the kernel was built with `CONFIG_KALLSYMS_ALL`.

With `--clean-kernel`, it also checks the clean reference for the symbols the code comparison uses. It does not check that the reference is the capture's build, which `clean-kernel` does. It writes `kernel-readiness.json` and `readiness.txt`, and logs each input's hash in the case log. Tested on made-up files only so far.

### clean-kernel

`clean-kernel --clean-kernel PATH [--clean-system-map PATH] [--clean-image PATH] [--kallsyms FILE --btf FILE | --symbol-file PATH] --out OUT [IMAGE]`

Reads a clean kernel that you supply and checks that it is this capture's build. Nothing is downloaded and no kernel code is compared (that is `ram-map --clean-kernel`). `--clean-kernel` takes a `vmlinux`, an `Image`, an `Image.lz4`, an `Image.gz` or a `boot.img` (header version 3 or 4), and the type is found from the file's bytes.

- An `Image` with no `--clean-system-map` is read by first looking for its own symbol tables inside the file. If there are none, the capture's own symbols are used, and then the reference is accepted only when its build ID equals the capture's.
- `--clean-image` takes an `Image` or `boot.img` to check byte for byte against the `vmlinux` given as `--clean-kernel`.
- With IMAGE, the reference is checked against the capture: the kernel banner, the build ID, the symbol names that are unique on both sides (which must agree on one offset, with at least 1,000 names and 90% of the capture's unique names, thresholds that are my own judgement) and the kernel's size. Any failed check refuses the reference with the reason and exit status 1. Without IMAGE the reference is only described.

Every output names the reference level that ran: level 1 is an `Image` with the capture's own symbols, level 2 an `Image` whose symbols do not come from the capture (its own or a `System.map`), and level 3 a `vmlinux`. A damaged or hostile file is refused with a message, never a crash. It writes `clean-kernel.json` with each file's SHA-256, the banner, build ID, symbol counts and the record tables found. Tested on made-up files only so far, and used by `ram-map --clean-kernel` on my phones' captures.

### kernel-fingerprint

`kernel-fingerprint make --clean-kernel PATH [--clean-system-map PATH] --out OUT`

`kernel-fingerprint check --fingerprint FILE [--kallsyms FILE --btf FILE | --symbol-file PATH] --out OUT IMAGE`

A fingerprint is a small file that lets a capture's kernel code be checked without the whole clean kernel at hand.

`make` reads a clean kernel as `clean-kernel` does and writes `kernel-fingerprint.json`: the build identity, the reference level, the files it came from with their SHA-256, and for each function its name, offset, size and the SHA-256 of its clean bytes with the words that boot-time mechanisms may rewrite set to zero (masked). kprobes are not masked, since no table in the clean kernel lists where one can be armed. An `Image` with no symbols of its own (level 1) is refused. No capture is read and nothing is downloaded.

`check` refuses a damaged fingerprint file (exit status 2), then builds the capture's profile and refuses the fingerprint, with exit status 1, unless the banner, build ID and size match and every function name agrees on one offset. Each function is then "matches", `matches; masked positions not compared`, "differs" (not explained here) or "not compared" with the reason. A match says nothing about the masked words. Only `ram-map --clean-kernel` with the full reference can say what changed. It writes `kernel-fingerprint-check.json`.

On my phones, counts only: on two Pixel 6a captures, of 55,589 functions none differed. On two OnePlus 11 captures, of 97,716 functions 60 differed, the same 60 on both, and these are the functions holding an armed kprobe, the one mechanism the fingerprint does not mask. Each check took 12 to 17 seconds.

For both, OUT must not exist at all, not even as an empty folder.

### fetch-reference

`fetch-reference --build ID --out OUT [--target TARGET] [--dry-run]`

Downloads the clean kernel files of one Google GKI kernel build (Google's generic Android kernel), `vmlinux` and `System.map`, into a new folder, and writes `fetch-index.json`. It is the one command that downloads anything. Run it on a separate online PC, apart from the analysis. The analysis commands never call it and stay offline, and a test checks that.

- ID is a Google build number (for example `13202960`) or a kernel release or banner holding `-ab<number>`, from which the number is taken. Only that number goes into the address of the two requests. Each is a plain request to ci.android.com with a generic user agent, and no capture contents, device identifier or banner text are sent. A redirect to a host outside Google's official list is refused.
- `--target` chooses `kernel_aarch64` (the default, for phones), or `kernel_x86_64` or `kernel_virt_x86_64` for the x86_64 emulator kernels.
- `--dry-run` prints the two addresses and makes no request and no folder.
- A build with no `-ab<number>`, such as the OnePlus 11's vendor kernel, has no known official source. The tool prints "no official source", makes no request and exits with 1.

Each file is downloaded under a `.part` name and kept only when its size matches and its bytes have the right form (an ELF file for the right processor, or a symbol list and not a web page). The index records each file's source, size, SHA-256 and time. There is no published hash to check it against. Give the folder to `clean-kernel` or `ram-map` as `--clean-kernel OUT/vmlinux --clean-system-map OUT/System.map`. Tested with the network stubbed. A full real download has not yet been checked against files downloaded by hand.

## One app or process

### app-memory

`app-memory --out OUT [--case CASE] [--pid PID ...] [--name TEXT ...] [--keyboards] [--show-values] [--min-length N] [--finders LIST] [--indicators FILE]... [--kallsyms FILE --btf FILE | --symbol-file PATH] [--quiet] IMAGE`

Reads each process's writable memory in its own address order, through its page tables, and counts UTF-8, UTF-16LE and JSON text values per process and region.

- `--pid` and `--name` choose processes (each can be repeated). `--keyboards` also chooses every keyboard app (Gboard, Samsung Keyboard, SwiftKey, the AOSP keyboard and others).
- Values are withheld unless `--show-values` is given, which needs `--pid`, `--name` or `--keyboards` and writes `values.csv`. With `--keyboards --show-values` it writes the text held in each keyboard's own memory. That is text in address order, not a typing history.
- `--min-length` sets the shortest value (8 by default, at least 4).
- `--finders sms,search` (or either alone) also runs the SMS and search finders over each chosen process's memory in address order, so a record split across two physical pages that are not next to each other is found whole. It writes `app-memory-sms.csv` and `app-memory-search.csv`, with each record's process, region, virtual address and the physical address of its first and last byte. A page that is missing ends the run of memory, is listed in `app-memory-gaps.csv`, and nothing is joined across it. The found values are filled in only with `--show-values` and only for chosen processes. A page that several processes map appears under each of them, so the process column says which process maps the page, not who wrote it.
- `--indicators FILE` (repeatable) looks for the domain names and IPv4 addresses of an indicator file in each chosen process's writable memory, as whole words only, in single-byte and UTF-16LE text. A subdomain of an indicator is a hit with its own basis. It writes `indicator-matches.csv` and `indicator-matches.json`, in the same form as `ram-map --indicators`. A hit shows that bytes with that value were in memory the process maps. It does not show who wrote them, when, or that the name was contacted. No hit is never called clean: the output says how many pages were gaps, that compressed memory is not searched, and that only writable regions were read. On four captures of my phones, a file of invented values gave no hits, with the tool saying each time that this is not a clean result. Each run took between 11 and 17 minutes.

### java-objects

`java-objects --out OUT [--case CASE] [--pid PID ...] [--name TEXT ...] [--strings-for TEXT ...] [--kallsyms FILE --btf FILE | --symbol-file PATH] [--quiet] IMAGE`

Reads the Java objects in each process's memory through the process's own page tables, in address order, and follows the references between them. Android's runtime stores a Java string with a length, a stored hash and the characters ([string.h in the Android runtime source](https://android.googlesource.com/platform/art/+/refs/heads/main/runtime/mirror/string.h)). The string type is learned from the image itself, from strings whose stored hash equals the hash of their text. A string whose stored hash does not match is refused.

It writes `java_candidates.csv`, `java_candidates.json` and `java-objects.md`, with these kinds of record:

- `clipboard`: a clip ([ClipData.java](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/content/ClipData.java), [ClipDescription.java](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/content/ClipDescription.java)) with its text and the time it was set. The app it came from is filled in only when an object holding the clip also holds a package name.
- `notification`: a notification's title and text, read entry by entry as Android stores them ([Parcel.java](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/os/Parcel.java), [Notification.java](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/app/Notification.java), [StatusBarNotification.java](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/service/notification/StatusBarNotification.java)), with the app and the notification's times. Neither time shows when, or whether, anyone read it.
- `typing-copy`: in a keyboard process, copies of text that differ by one or two characters at the end, grouped into sequences of at least three. Copies are listed by length, which is not the order of typing, and a shorter copy does not prove that a character was deleted.
- `target-field`: the text field the keyboard was typing into, with the target app, its input type, hint and field name. `password_field` is yes when the input type is a password type ([InputType](https://developer.android.com/reference/android/text/InputType)), no for any other type, and unknown when the type was not given. A field is never tied to a copy or a word.
- Messages by app, with `kind` `message-whatsapp`, `message-telegram`, `message-google-messages`, `message-snapchat`, `message-signal`, `message-instagram`, `message-sms-store`, `message-other-app` or `message-unknown-app`. The column `source_kind` says where each came from: a `notification` message (the sender is the name the app put in it, and a message with no sender is labelled "from the device user, as the app labelled it"), a `database row` read from an app's own database pages in its own memory (Telegram, AOSP Messaging and Android's SMS table have named layouts, [SQLite file format](https://www.sqlite.org/fileformat2.html)), or a `heap object` (an unnamed object holding text and a time, low confidence, because which string is the body and who sent it are not known).

Each row has the image offset, physical address, process, region, virtual address, a `confidence` and its `basis`. Pages that no process read in order are also searched for clips and notifications. `--pid` and `--name` limit which processes are decoded. `--strings-for TEXT` (repeatable) writes every Java string of the processes whose name contains the text to `java-strings.csv`. Every value is written in full. On an emulator capture the report and bundle hide clipboard rows.

A record shows that an object with this structure was in memory at the capture. It does not show who copied, typed or read anything, or that a paste, a message or a login happened. A message record does not show that a message was sent, delivered or read, and a sender or recipient is never taken from what lies near a record. On a phone, one test message was found (as a notification message on the Pixel 6a) and one was missed. Telegram, Snapchat, Signal, Instagram and Messenger have been tested on made-up data only so far. Compressed memory, styled text and records that run into a page that is not next in memory are not decoded.

### process-export

`process-export --pid PID --out OUT [--max-bytes N] [--kallsyms FILE --btf FILE | --symbol-file PATH] [--quiet] IMAGE`

Writes one process's memory as plain files, so that its code and data can be opened in a disassembler such as Ghidra. The bytes are exactly as captured, nothing is filled in, and a refusal writes nothing. OUT must be a new folder. It holds:

- `runs/<start>-<end>.bin`: one file for each run of present pages that sit next to each other in one memory region, named by its start address. The first byte of a file is at its start address. A page that is not present (never touched, swapped, compressed or not in the image) ends the run.
- `pages.csv`: each present page and which run file holds it, and each stretch of pages that is not present, with the reason.
- `process.json`: the process ID, name, user, program path, the image's hashes, the tool's version and commit, the regions with their permissions and files, each run file with its SHA-256, the state of the process list walk, and the capture kind (emulator, phone or unknown, with why).
- `SHA256SUMS` over every other file, then `case_log.jsonl`.

It refuses when the process ID is not in the process list, when the process is a kernel thread or its page table cannot be read, when the present pages add up to more than 4 GiB (raise the limit with `--max-bytes`), and when OUT exists. Only the user half of the address space is exported. The export is a process's memory in full, so keep it as safely as the image. It has been run on captures of both of my phones, and every hash in `SHA256SUMS` matched when I recomputed it.

To load a run file into Ghidra, pick a code run (one in a region with permissions `r-xp`, usually backed by a library) and import it as a raw binary with the processor `AARCH64:LE:64:v8A` and the start address from its name as the base address, for example `analyzeHeadless <project folder> <project name> -import <run file> -loader BinaryLoader -loader-baseAddr <start address> -processor AARCH64:LE:64:v8A`. A raw binary has no entry point, so disassemble the whole block yourself: in my test with Ghidra 12.2 on a OnePlus 11 export, the first pass found about 9% of the code and a full disassembly about 94%. Messages such as "could not follow disassembly flow into non-existing memory" come from branches into pages in other run files or not in the capture. Strings are in the `r--p` runs. I have not tried IDA on these files.

### allocation

`allocation (--pid PID | --name NAME) --out OUT [--seed N] [--draws N] [--kallsyms FILE --btf FILE | --symbol-file PATH] [--quiet] IMAGE`

Measures how the kernel gave physical memory to one app: where its pages lie, not whether anything is linked to them. It finds the process (by ID, or by part of its name, refusing a name that matches more than one process) and reads the physical page frames its present pages occupy. It reports how many frames there are, how many runs of consecutive frames and their lengths, and how many of the app's frames sit next to another of its own. It gives the same figures for random spreads of the same number of frames over the image's RAM (`--draws` seeded draws, 100 by default, from `--seed`, 2026 by default) as the mean and the 5th and 95th percentiles. This is a measurement of how random placement varies, not a significance test. Each is given for all frames, private frames and shared file cache frames apart. It also counts, by class only, the kinds of page next to the app's frames. No contents are read.

A frame next to an app's frame says nothing about who owns it or about any link between the two. The kernel hands out free frames from anywhere and moves and compresses them, and both outputs say so. It writes `allocation.csv`, `allocation.json` and a case log into a new folder. Tested on made-up data only so far.

### channels

`channels --out OUT [--show-paths] [--kallsyms FILE --btf FILE | --symbol-file PATH] [--quiet] IMAGE`

Lists which processes hold a channel to which. It walks the kernel's process list and each process's open files and writes three kinds of link, each with the address of the kernel record that shows it:

- the same object open in two processes: a file, pipe, socket or shared memory object. An object held by more than 16 processes is listed once as widely held.
- a UNIX socket pair, where the two ends are held by two processes.
- Binder references (Android's main way for apps to call each other): which process holds a reference to an object owned by which process. Binder's structures differ between kernel versions, so every field is read by name from the kernel's type information. When one is missing this part is not read and the output names the missing field.

A link says that a process holds a reference to an object, or has the same object open as another process. It never says that two processes talked: the records show that a channel exists, not that anything passed through it or when. File names are withheld unless `--show-paths` is given. An experimental kernel's label and the capture trust checks this command can make are written with the links, and the PC-data guard applies unless the capture is known to be a phone's. It writes `channels.csv`, `channels.json`, `SHA256SUMS` and a case log into a new folder. The viewer's Channels page opens this folder. Tested on made-up data only so far.

## Following up a finding

These commands take a RAM map's findings further: fetching the files it points at from the phone, and preparing code found in memory for a closer look.

### collect-list

`collect-list RAM_MAP --out OUT [--storage-files FILES_CSV]`

Lists the files to fetch from the phone for every process the RAM map flagged: a process indicator, an unlabelled region of code with no file behind it, an unusual process tree or a hidden process indicator. For each it lists the program, open files, app install and data folders and its parents' programs. Deleted and memory-only files are listed and marked as not fetchable by path. After a kernel-level finding it adds the boot partitions and `/data/adb`. With a storage copy's `files.csv` (from `phone-process`), each path is marked present, with its SHA-256, or not present. It reads the RAM map folder only and writes `collect-list.csv`, `collect-list.md` and `collect-list.json` with a case log. Unsafe paths are left off. A file on the list is one the RAM map pointed at, not a finding.

### pull

`pull COLLECT_LIST --out OUT [--serial SERIAL] [--adb ADB] [--direct]`

Fetches the files of a collect list from a rooted phone over adb. For each file the phone computes its SHA-256, the bytes are streamed into `OUT/files`, and the PC hashes what arrived. Each file is recorded in `pull.csv` as match, differs (it changed between the two reads) or not read. Folders are expanded on the phone, at most 2,000 files each. Only `sha256sum`, `cat` and `find` are sent (and `stat` and `dd` with `--direct`), run as root, so nothing is written on the phone. Paths under `/proc`, `/sys` and `/dev` (apart from boot partitions), relative paths and `..` are refused without sending anything. Each row is written as its file finishes, so a disconnection keeps the record. An adb error on one file is recorded and the pull goes on, stopping after 5 errors in a row. The exit status is 1 when any file differs. `pull.json` records the tool, the commands sent and the counts, never the serial number.

`--direct` first tries to read each file past the phone's file cache (`dd iflag=direct`, using the BusyBox a root tool keeps on the phone) and accepts it only when it gives every byte. The `read` column says which read each file got. "Direct read accepted" does not prove the cache was bypassed, because some file systems quietly fall back to it. On the OnePlus 11, one file system (erofs) refused direct reads and another (f2fs) accepted them.

### native-libs

`native-libs PULL --out OUT`

Compares each extracted native library in a pull (`/data/app/.../lib/<folder>/<name>.so`) with the same library inside a pulled APK (app package) of the same app, by SHA-256. Each row of `native-libs.csv` is match, differs, or not compared with the reason. An APK is read as possibly hostile input. It is a storage check, not a memory check. It writes `native-libs.json`, `SHA256SUMS` and a case log, and the exit status is 1 when any library differs.

### import-process-dump

`import-process-dump DUMP --out OUT`

Reads a single-app memory dump made by fridump or memfetch and writes it as a process export (`runs/`, `process.json`, `SHA256SUMS`, case log), with the bytes copied exactly. Such a dump holds no kernel, so `process.json` marks every kernel-based check as not analysed.

### match-dump-indicators

`match-dump-indicators SOURCE --indicators FILE [--indicators FILE ...] --out OUT`

Matches the domain names and IPv4 addresses of an indicator file over a process export folder (including an imported dump) or a text file of strings, with the same matcher as `ram-map --indicators`. It writes `dump-indicators.json`, `dump-indicators.csv` and a case log. Other indicator kinds are listed as not checked.

### reverse-process

`reverse-process EXPORT --out OUT [--indicators FILE ...]`

Sorts through one process export (from `process-export` or `import-process-dump`). It checks the export against its `SHA256SUMS`, finds Android app code (DEX files, read across missing pages), native code (ELF files) and the runtime's compiled forms (listed, not read), and writes `triage.json`, `triage.html`, CSV files for the code objects, sensitive Android functions referred to, references, strings, indicator hits and what was not analysed, and `SHA256SUMS`. Every row is an indicator to investigate. A reference is not a call, and nothing can be concluded from the absence of rows. For an emulator capture, or one whose kind is unknown, strings, references and indicator matches that look like PC data or clipboard text are hidden and only counted.

### reverse-hook

`reverse-hook IMAGE --ram-map DIR --out OUT [--kallsyms FILE --btf FILE | --symbol-file PATH] [--clean-kernel PATH [--clean-system-map PATH]]`

Takes each possible inline hook from a RAM map's `kernel-text-differences.csv`, reads the whole hooked function from the capture, and follows the hook's target for up to 4 jumps, naming what holds each one (kernel code, a module, a kernel memory area with the code that allocated it, or "not explained"). It writes `hook-NNN/function-ram.bin`, `hook-NNN/hop-N.bin`, `hook.json` and `SHA256SUMS`. With `--clean-kernel`, it also writes each function as the clean kernel has it and as the boot-time mechanisms predict it (`clean.bin` and `predicted.bin`), or says why it could not. It does not decide that a hook exists or who placed it.

### reverse-tools

`reverse-tools [--set TOOL PATH] [--keep-set] [--check]`

Keeps the paths of Ghidra's `analyzeHeadless`, JADX (a tool that turns Android app code back into readable Java) and Java in `reverse-tools.json` beside the window app's settings. `--check` checks each without starting it (the path is set, it is a regular file, its SHA-256 and its version). `--set TOOL PATH` sets a path, and with `--keep-set` only when that tool has none yet, which the setup wizard uses to point at its own bundled copies without changing paths you set yourself.

### reverse-handover

`reverse-handover TRIAGE --export EXPORT --object ADDRESS --tool ghidra|jadx --out JOB [--dry-run] [--timeout SECONDS]`

Prepares a job folder for one code object of a `reverse-process` folder: the object's bytes copied read-only into `input/` and hashed, `job.json` with the command, and `SHA256SUMS`. Ghidra takes native objects as raw code at their own address, and JADX takes whole DEX files only.

With `--dry-run`, it prints the command to run by hand and starts nothing. Without it, it starts the program after checking that the program's SHA-256 is still the one recorded (set Java first with `reverse-tools --set java PATH`). The program runs in the job folder at below-normal priority with a cut-down environment, and is stopped after `--timeout` seconds (2,400 by default), after 16 MiB of output, or on Ctrl+C. Afterwards every file it wrote is hashed into `SHA256SUMS`, and `job.json` records the outcome (`finished`, `finished with errors`, `failed: exit code N`, or `stopped` with the reason). A Ghidra job also runs the tool's own script, which writes `output/ghidra.json` with the functions, imports and strings.

Ghidra writes the PC's library path and Windows user name into its log and project, so keep a job folder on the PC where it was made. The tool passes no network option to either program but cannot stop one from connecting. A firewall rule for the Java they use does that.

## Capturing memory

The tool's own capture uses LEMON, a memory capture program by other authors that runs on the phone through adb (Android's debugging bridge) and needs root. LEMON is used as its authors release it, and nothing inside it is changed. These commands send commands to a device. Use `--dry-run` first to print the commands without running them, and only run them on a device you are authorised to examine.

### lemon-files

`lemon-files`

Lists the LEMON files the setup wizard installed (in `%LOCALAPPDATA%\Programs\Unbreakable Forensics\lemon` on Windows) and whether each SHA-256 matches the release. It exits with 3 if one differs. Pass the one for the phone's processor to `acquire lemon --binary`.

### acquire

`acquire lemon --binary LEMON --out OUT [--serial S] [--adb PATH] [--mode {network,disk}] [--port N] [--device-dir DIR] [--profile-inputs] [--keep-on-device] [--leave-kptr-restrict] [--measure] [--second-pass] [--log-key FILE] [--sign-key FILE] [--temporary-boot] [--case C] [--examiner E] [--exhibit X] [--dry-run]`

`acquire verify IMAGE [--log FILE] [--log-key FILE] [--allowed-signers FILE --signer NAME] [--ram-map DIR] [--paused FILE] [--paused-before FILE] [--control FILE FILE] [--out FILE]`

`acquire lemon` is the capture on its own. It writes `memory.lime`, `acquisition.json` and `memory.lime.sha256`, and analyses nothing. Every analysis command then reads `OUT/memory.lime` read-only and writes to its own new folder, so the same capture can be processed again later without capturing again. Run `info --hash` first and compare its SHA-256 with `acquisition.json`.

The options:

- `--binary LEMON`: the LEMON program for the phone's processor (see `lemon-files`).
- `--serial S` and `--adb PATH`: which device, and where adb is if it is not on the PATH.
- `--mode network` (the default) streams the image to the PC as it is read. `--mode disk` writes it to the phone's storage first and then copies it. `--port N` sets the network port (0 picks a free one), and `--device-dir DIR` the folder on the phone (`/data/local/tmp` by default).
- `--profile-inputs` also saves the kernel's `kallsyms` and `btf_symb` files, which the kernel commands need on an arm64 phone. They are written on the phone by the root shell, copied and hashed on both sides. A copy whose hash differs is kept as `.rejected` and not used.
- `--keep-on-device` leaves LEMON on the phone. Otherwise it is removed afterwards.
- `--leave-kptr-restrict`: by default the capture sets the kernel setting `kptr_restrict` to 0 (so kernel addresses are visible) and puts the old value back afterwards. This option leaves it alone.
- `--case`, `--examiner` and `--exhibit` are identifiers of your choosing. They are written into `acquisition.json` and the case log, and the run report shows them. `log share` withholds the examiner.
- `--temporary-boot` records that root came from a boot image started once without flashing (see [Capture without installing root](#capture-without-installing-root)).
- `--measure`, `--second-pass`, `--log-key` and `--sign-key` add the measuring layer (below).
- `--dry-run` prints the commands without sending them.

Before any command is sent, it prints the list of what it reads and changes on the device. It refuses with exit status 2 when the image would not fit on the PC (or, in disk mode, on the phone). It records the phone's identity (model, build, Android version, security patch, serial number, SIM identifiers), its clock beside the PC's, and its battery level, with a warning under 30% when not charging. A capture that fails or is interrupted still leaves `acquisition.json`, marked `failed: true` with the reason, after cleaning up on the phone. Existing capture files are never replaced, and a folder that already holds a capture is refused before the phone is touched.

`acquire lemon` exits with 4 when the image was saved but the capture is partial, and prints each reason on a "partial:" line. The reasons are the capture record's own (including a broken or stalled stream), a collector that exited with an error, memory coverage under the whole of the phone's RAM, and a saved file whose SHA-256 differs from that of the stream as it arrived. Exit status 0 means none of these was seen. It does not prove the image whole.

If `adb reverse` fails with "cannot bind listener", the error says that no RAM was read and suggests `adb kill-server`, then `adb start-server`, and trying again. The tool does not retry or restart adb itself.

The measuring layer records what reaches the PC. Without its options the capture runs exactly as before. It has been tested on made-up images with adb stubbed.

- `--measure` writes `acquisition_log.jsonl` beside the image: one entry for each 16 MiB of the stream with its SHA-256 and arrival time, each entry holding the hash of the one before it. The serial number and SIM identifiers are not in the log. It also reads the phone's memory counters before and after.
- `--second-pass` (network mode only, and it turns on `--measure`) runs LEMON a second time straight after the capture and hashes one page in every 64 from the second stream, without storing a second image. The count of sampled pages that changed is an upper bound on change during the capture. The capture takes about twice as long.
- `--log-key FILE` closes the log with a keyed hash (HMAC-SHA256). The key file is made if it is not there and refused if it is inside the case folder. `--sign-key FILE` also asks OpenSSH's `ssh-keygen -Y sign` ([ssh-keygen manual](https://man.openbsd.org/ssh-keygen)) for a detached signature.

`acquire verify` uses no device. It reads the image beside its log and reports the first 16 MiB chunk that does not match. It checks the keyed hash with `--log-key` and the signature with `--allowed-signers` and `--signer`. With `--ram-map` it counts changed pages by kind and gives the capture's own footprint as "at least" figures. For an emulator, `--paused`, `--paused-before` and `--control` compare the live capture, and paused copies taken before, after and with no capture between them, page by page. `--out FILE` writes the result. It exits with 0 when everything checked passes and 3 when something does not.

Limits: nothing is signed on the phone, so a kernel rootkit can change what is sent before it reaches the PC. The keyed hash shows, to someone who holds the key, that the log has not changed since it was closed. It does not show who made it or when ([hmac, Python documentation](https://docs.python.org/3/library/hmac.html)).

### device

`device context --out OUT [--serial S] [--adb PATH] [--full] [--root] [--answer-key] [--dry-run]`

Saves the device's context through adb: its properties and state. `--full` adds the activity, package and recent log listings. `--root` adds the physical memory layout and the `kptr_restrict` setting (it needs root). `--answer-key`, with `--root` and after a capture, also saves the processes, threads, region counts, network connections and kernel memory listings, so that a RAM map can be checked against them.

### Capture without installing root

`acquire lemon` needs root on the phone only while the capture runs. Root does not have to be installed. I captured my Pixel 6a three times with APatch started from a temporary boot: the phone ran a patched boot image sent over USB with `fastboot boot`, and no partition was written. This is a physical-device result on one phone, one Android build and one APatch release. Other phones and builds are not tested.

What it needs:

- An unlocked bootloader. Unlocking is done once and wipes the phone: Android's documentation says "all state transitions wipe the data partitions" ([Verified Boot device state](https://source.android.com/docs/security/features/verifiedboot/device-state)). A phone that is already unlocked is not wiped again by a temporary boot.
- The stock `boot.img` of exactly the build the phone runs, from the maker's factory image (for a Pixel, [Factory images](https://developers.google.com/android/images)), checked against its published SHA-256.
- APatch from its official releases ([APatch releases](https://github.com/bmax121/APatch/releases)), with the app's SHA-256 checked, or another root tool that can patch a boot image without flashing it. A boot loop on a Pixel 6a has been reported for earlier APatch versions ([APatch issue 1334](https://github.com/bmax121/APatch/issues/1334)). I saw none in my trials.
- `adb` and `fastboot` from SDK Platform-Tools ([Platform-Tools](https://developer.android.com/tools/releases/platform-tools)) and the LEMON file for the phone's processor (`lemon-files`).

The steps, in order:

1. Check the build with `adb shell getprop ro.build.fingerprint` and `adb shell uname -r`. Use the stock `boot.img` of that build only.
2. Install APatch, copy the stock `boot.img` to the phone with `adb push`, patch it in the APatch app following APatch's own instructions, and copy the patched image back with `adb pull`. Record the SHA-256 of both images.
3. `adb reboot bootloader`, then `fastboot getvar unlocked` (it must say yes) and `fastboot getvar current-slot`.
4. `fastboot boot PATCHED.img`. Never run `fastboot flash` on this route. `fastboot boot` sends the image to RAM and starts it once.
5. When Android has started, open APatch, check that it shows the kernel patch working, and grant root to Shell only. `adb shell su -c id` should give `uid=0`.
6. `python -m unbreakableforensics acquire lemon --binary LEMON --out NEW_CASE_FOLDER --profile-inputs --temporary-boot`. `--temporary-boot` writes `root_route` into `acquisition.json` and the case log, saying that root came from a patched boot image started with `fastboot boot` and that this is the examiner's declaration, not checked on the phone. Without it `root_route` is "not declared". `acquisition.json` also keeps the phone's own verified boot state and bootloader lock properties.
7. Restart the phone normally. It starts from its own unchanged boot partition and the root is gone.

What it changes on the phone:

- No partition is written. The patched image lives in RAM until the next restart.
- Files are written to the phone's user storage: the APatch app and its data, the boot images while they are patched, and LEMON in `/data/local/tmp`, which `acquire lemon` removes afterwards unless `--keep-on-device` is given.
- `acquire lemon` sets `kptr_restrict` to 0 for the capture and puts the old value back afterwards.
- The restart for the temporary boot ends the running session, so the capture holds only what happened after it. Anything only in memory before the restart is not in the capture.

Why a locked phone without root cannot be captured: kernel memory can be read only by code running in the kernel, which needs root. Android leaves out `/dev/mem` and `/proc/kcore` and hides kernel addresses ([android-base.config](https://android.googlesource.com/kernel/configs/+/refs/heads/main/v/android-6.1/android-base.config), [Security enhancements](https://source.android.com/docs/security/enhancements)). SELinux denies anything not explicitly allowed, even to root ([SELinux](https://source.android.com/docs/security/features/selinux)). Verified Boot refuses a changed boot image while the bootloader is locked, and unlocking wipes the phone. What remains is an exploit of a kernel or bootloader flaw, which this project does not build or use, or hardware access that opens or destroys the phone. Neither is supported.

## Phone storage

These commands copy and read files from a rooted phone's storage and join them with a RAM run. They are based on [reiko_acquisition](https://github.com/Kaito-Yuzus/reiko_acquisition) by Kai. The [phone storage guide](reading-files-from-phone-storage.md) has the detail.

### phone-profile

`phone-profile [--profile FILE] [--links FILE]`

Lists what the phone profile collects and checks that the profile and links files load.

### phone-capture

`phone-capture [--serial S] [--adb PATH] [--out OUT] [--profile FILE] [--capture-only] [--dry-run]`

Asks a rooted phone which of the profile's paths exist and streams one `tar` archive of them as root into `OUT/01-capture/phone.tar`, with `phone.tar.sha256`, `capture.json`, `SHA256SUMS` and a case log entry. Then, unless `--capture-only` is given, it reads the archive into `OUT/02-processing`. Nothing is written on the phone. A `tar` that exits with an error is recorded as a warning, because the archive may then be missing files. The default folder is `phone-capture-<date>-<time>Z` (in UTC) in the current folder. Use `--dry-run` first.

### phone-process

`phone-process SOURCE [--out OUT] [--profile FILE] [--strip FOLDER]`

Reads an archive or folder copy of `/data` without changing it and writes a new `phone-processing-<date>-<time>` folder beside the source, with `files/`, `files.csv`, `records.csv`, `phone.json` and `phone-report.html`. `--strip FOLDER` removes a leading folder from the stored paths.

### combine

`combine RAM_RUN PHONE_RUN [--out OUT] [--links FILE] [--indicators FILE ...]`

Writes a new `combined-<date>-<time>` folder inside the RAM run with `links.csv`, `combined.json`, `combined-report.html` (the one full report) and `viewer.sqlite`, linking what was found in memory with what is on storage.

`--indicators FILE` (repeatable) also matches an indicator file over the storage copy (stored paths, file hashes, and domain names and IPv4 addresses in each stored file) and over the RAM map's processes and open files, and links the hits both ways by equal paths. It writes `storage-indicators.csv` and `storage-indicators.json`, and the combined report has a panel "Indicators in RAM and on storage". What could not be read is listed as "not read". See [checking for known spyware signs](checking-for-known-spyware-signs.md).

### rebuild

`rebuild SOURCE [--phone PHONE_RUN] [--out OUT] [--sdk FOLDER] [--api N] [--ram-mb N] [--install-image] [--dry-run]`

Sets up an Android Studio emulator with the phone's Android version and RAM size and copies the phone run's app files into it. SOURCE is a combined folder or its `viewer.sqlite`, or a RAM run with `--phone`. `--sdk` names the Android SDK folder, `--api` the Android API level when the capture does not record it, `--ram-mb` the emulator's RAM (the phone's by default, at most 8192), and `--install-image` installs the system image if it is missing. It writes a new `rebuild-<date>-<time>` folder in the RAM run. It refuses to copy to any device that does not report itself as an emulator. It is a reconstruction for viewing, not the phone, and the RAM image is not run in it.

## Testing the tool

These commands build made-up test images and measure the tool against them. Passing them shows that the code meets its own made-up checks. It is not validation on a real phone. More on how the tool is tested is in [quality and testing](../quality-and-testing.md).

### synth

`synth [--seed N] [--blank] [--decay-range N] [--sms] OUT`

Builds a made-up test image. `--blank` writes background only, `--decay-range` simulates bit rot in a range, and `--sms` builds the SMS test image instead (524,352 bytes with seed 2026).

### validate

`validate [--out OUT] [--keep FOLDER] [--seed N] [--seeds-from-commit HASH] [--test-results FILE ...]`

Runs the validation suite on freshly built test images and writes `validation.md`, `validation.json` and `assessment.md`. Give `--out` a new folder (the default is `.validation`). `--keep` keeps the test images. The checks include that no finder changes the image, that two runs write the same outputs, that each reader refuses a damaged input by name, and that the acquisition log catches a changed byte.

`assessment.md` gives each acceptance criterion an outcome of "met", "not met" or "not tested". A criterion that names tests is met only when every test it names passed in the pytest result files given with `--test-results` (written with `pytest --junitxml`, one per Python version). Without `--seeds-from-commit` the accuracy criterion is not tested. Every emulator and physical-phone criterion is not tested, because this command reads no capture. "Not tested" is never counted as met.

```
python -m pytest -q --junitxml results-py313.xml
python -m unbreakableforensics validate --out NEW_FOLDER --seeds-from-commit HASH --test-results results-py310.xml results-py313.xml
```

### accuracy

`accuracy --out OUT [--seed N | --seeds-from-commit HASH]`

Measures each finder on a labelled made-up collection of test images. It builds the collection into `OUT/corpus/`, one small LiME image and one manifest (`limereport-manifest/1`) per finder, runs each finder on its own image and writes:

- `accuracy.md` and `accuracy.csv`: one row per finder, as counts. Planted, right (reported at the planted address with the planted value), wrong, silent (planted and not reported), extra (reported where nothing was planted), near misses reported and decoys reported. Precision is right divided by everything reported, and recall is right divided by planted, each with its counts.
- `accuracy_items.csv`: one row per planted item with its outcome.
- `accuracy.json`: the same, with the tool version, commit, seeds, each image's SHA-256 and the sources each layout was built from.

The thirteen finders scored are received SMS, Wi-Fi, Bluetooth, cell identities, keyboard and login text, locations, searches, camera paths, app database rows, messaging markers, email, carved pictures and the built-in patterns. For each, the collection holds valid items, one across a page edge, near misses with one field made invalid, one cut at the end of a memory range, and decoys. The same seed always gives the same collection.

`--seeds-from-commit HASH` is the scored run: 10 seeds, each taken from the SHA-256 of `HASH:i` for i from 0 to 9, so they are fixed by the commit and cannot be chosen. Each seed's results go in `OUT/seed-00/` to `OUT/seed-09/`, and the totals add the counts up and never average them. Without it the run uses one development seed, which is not an outcome.

The numbers are shares of the items planted in this made-up collection. They are not detection rates for a phone or an emulator. I wrote both the collection and the finders. The collection builder is written from each format's published description and does not use the finder it tests (a test checks this), which reduces the risk that it flatters the finders but does not remove it.

### rules

`rules --manifest MANIFEST --out OUT [--window SECONDS] IMAGE`

Scores a trial image against its seed manifest with two counting rules for planted text messages found by plain search. `--window` is the time allowed either side of the planted second (5 by default).

### score

`score --manifest MANIFEST --out OUT [--no-patterns] [--encodings LIST] [--results-csv FILE] IMAGE`

Scores an image against a trial manifest: which planted items were found. `--no-patterns` counts literal matches only, and `--results-csv` adds one row per item to a CSV file.

### seed

`seed plan --trial ID --out OUT [--categories LIST] [--per-category N] [--decoys N] [--kind {device,emulator}] [--condition KEY=VALUE]`

`seed run MANIFEST [--serial S] [--adb PATH] [--dry-run] [--pause SECONDS] [--after {home,none}] [--non-interactive] [--log-dir DIR]`

Plans and plants known test values on a test device before a capture. `seed plan` writes a trial manifest. The categories are `google_search`, `url`, `sms_draft`, `email_draft`, `adb_text`, `keyboard_text` and `sms_received` (which uses the emulator console and needs `--kind emulator`). `--condition` records an experimental condition and can be repeated. `seed run` carries out a manifest on the device through adb, with `--pause` seconds between actions and `--non-interactive` to skip steps that need typing by hand. Use it only on a test device.

### mobsf-import

`mobsf-import REPORT --out OUT [--max N]`

Turns a MobSF JSON report (MobSF is a mobile app security scanner) into a file of literal patterns for one app, at most `--max` of them (200 by default), and prints the `scan --patterns` command that uses it.

## Exit status

| Status | Meaning |
|---|---|
| 0 | success |
| 1 | a check failed or the request could not be met (for example an address not in the image, or `profile` refusing a kernel) |
| 2 | usage or input error, including a missing option, an unreadable image or an output folder that already holds files |
| 3 | the image's hash changed during analysis (also: `lemon-files` found a file that differs, or `acquire verify` found a problem) |
| 4 | `acquire lemon`: the image was saved, but the capture is partial |
| 130 | interrupted |

## Files

| File | Written by |
|---|---|
| `case_log.jsonl` | every writing command |
| `report.html`, `survey.md`, `survey.json`, `blocks.csv` | `survey` |
| `<finder>_candidates.csv`, `<finder>_candidates.json` | each finder |
| `hits.csv`, `report.md` | `scan` |
| `run-report.html`, `timeline.html`, `explained.json`, `report.json`, `SHA256SUMS` | `report` |
| `viewer.sqlite`, `viewer.sqlite.sha256`, `SHA256SUMS` | `bundle` |
| `capture-kind.json` (optional, written by you: `{"kind": "emulator"}`) | read by `report`, `explain` and `bundle` |
| `memory.lime`, `memory.lime.sha256`, `acquisition.json`, and with options `kallsyms`, `btf_symb`, `acquisition_log.jsonl` | `acquire lemon` |
| `phone.tar`, `phone.tar.sha256`, `capture.json`, `SHA256SUMS` | `phone-capture` |
| `files/`, `files.csv`, `records.csv`, `phone.json`, `phone-report.html` | `phone-process` |
| `links.csv`, `combined.json`, `combined-report.html`, and with `--indicators` `storage-indicators.csv`, `storage-indicators.json` | `combine` |
| `avd/`, `rebuild.json`, `running-at-capture.csv`, `README-REBUILD.txt`, `emulator.log` | `rebuild` |
| `validation.md`, `validation.json`, `assessment.md` | `validate` |
| `kernel-fingerprint.json` | `kernel-fingerprint make` |
| `kernel-fingerprint-check.json` | `kernel-fingerprint check` |
| `vmlinux`, `System.map`, `fetch-index.json` | `fetch-reference` |

## Examples

These examples are for PowerShell, from the Start menu's command line. The paths are examples: a capture made by `acquire lemon` in `D:\captures\case-1`, and one run folder `D:\runs\run-1` with a subfolder for each step.

Hash and describe the image, then compare the SHA-256 with `acquisition.json`:

```powershell
unbreakableforensics info --hash "D:\captures\case-1\memory.lime"
```

Survey the image, counts only:

```powershell
unbreakableforensics survey "D:\captures\case-1\memory.lime" --out "D:\runs\run-1\survey"
```

Find received text messages:

```powershell
unbreakableforensics sms "D:\captures\case-1\memory.lime" --out "D:\runs\run-1\sms"
```

Search for a keyword in every form:

```powershell
unbreakableforensics scan "D:\captures\case-1\memory.lime" --out "D:\runs\run-1\scan" --keyword Riverside --encodings ascii,utf-16le,gsm7,gsm7-hex
```

Map the memory with the kernel files saved at capture, and say which process held each hit:

```powershell
unbreakableforensics ram-map "D:\captures\case-1\memory.lime" --out "D:\runs\run-1\ram-map" --hits "D:\runs\run-1\scan\hits.csv" --kallsyms "D:\captures\case-1\kallsyms" --btf "D:\captures\case-1\btf_symb"
```

Build the run report from the run folder, then the viewer bundle:

```powershell
unbreakableforensics report "D:\runs\run-1"
```

```powershell
unbreakableforensics bundle "D:\runs\run-1"
```

Each of these is safe to repeat: a second run into the same folder is refused rather than written over. Use a new folder name for each run.

## See also

- [Using the window app](using-the-window-app.md)
- [Looking at results in the viewer](looking-at-results-in-the-viewer.md)
- [Reading files from phone storage](reading-files-from-phone-storage.md)
- [Checking for known spyware signs](checking-for-known-spyware-signs.md)
- [How the tool reads a memory image](how-the-tool-reads-a-memory-image.md)
- [Quality and testing](../quality-and-testing.md)
- [Credits](../../CREDITS.md)
