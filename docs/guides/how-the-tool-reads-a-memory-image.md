# How the tool reads a memory image

This guide explains in plain words what Unbreakable Forensics does with a copy of a phone's memory, from the capture to the results, and how each step decides what it shows. Read it to understand a result before relying on it. The detail of each command is in the [command-line guide](using-the-command-line.md).

This guide describes version 6.1.2.

Limits first. This is a research prototype and my final-year project. It has not been validated or accredited for casework. A finding is a clue to check, not proof. A run with no findings does not prove a phone is clean, because the capture is made through the phone's own kernel, and a kernel that has been tampered with can affect what is copied. The tool looks for signs of hidden malware or kernel tampering. It does not promise to find them. Results from synthetic (made-up) images, from Android emulators and from physical phones are kept separate, and every paragraph below says which kind it rests on. Where something has been tested on synthetic data only, I say so.

"Unbreakable" is the project's name. It is not a claim that the tool is tamper-proof, infallible, accredited or able to recover everything.

## How it works, in plain words

The whole program on one page, in eleven steps, from capture to the report and the viewer:

![How the program works in eleven steps, from capture to the report and the viewer](../images/how-it-works.svg)

1. Capture. The phone's memory is copied to a PC as one file. LEMON is started by the tool over USB (through adb, Android's debugging bridge). LiME is a kernel module loaded by hand. Both need root, so a memory capture works only on a rooted phone or an emulator. An image made by another tool can be brought in instead: raw, padded and ELF core files, and also Qualcomm ramdump sets, folders of region files such as Samsung's upload-mode areas, AVML and compressed kdump. None of these last four has yet been read from a real phone. The saved memory of an Android Emulator snapshot can be read as well.
2. Hash and survey. The image is opened read-only, and its SHA-256 fingerprint (a hash) is taken before and after every analysis. A changed image stops the run. A sample checks for bit rot (damage in storage), and every 4 KiB page is sorted as empty, text, compressed or other.
3. Kernel rebuild. The kernel, the core of the phone's system, keeps a description of its own data types (BTF) and a table of its own names (kallsyms). The tool finds both inside the image and checks them. A kernel it cannot read is refused by name, and the steps that need it do not run.
4. Page labelling. Every page is matched to the kernel's own records: free, file cache, a process's memory, or the kernel itself. A page the records do not explain is labelled "not explained".
5. Processes, regions and modules. The list of running processes is walked forwards and backwards and checked against the kernel's table of process IDs. Each process's memory regions, threads and open files are rebuilt, and so are the loaded kernel modules.
6. Kernel self-checks. Do the kernel's records agree with each other? The tool checks the system call table, the hook tables, the page permissions and hidden processes, and, given a clean kernel of the same build, compares the kernel's code with it word by word.
7. Compressed memory. Android squeezes idle pages into compressed memory (zram). Each page is decoded into a separate side file, so the searches read it too. This works on any image. With the kernel, each page's owner is named too.
8. Java objects. App objects are read through each process's own page tables: the clipboard, notifications and the keyboard's text. Each string is checked against the hash Java stored with it.
9. Messaging apps. Messages by app (WhatsApp, Telegram, Signal, Google Messages and others) from notifications, database rows and objects. The sender is only what the app named.
10. Traces. Finders for SMS, Wi-Fi, Bluetooth, cell towers, keyboard and logins, locations, searches, pictures, app databases and email. Each result is a candidate with its exact address, not proof of an event. They work on any image.
11. Report and viewer. The run report opens with "Read this first", which says what limits this run. The bundle for the viewer carries its own hash, and the viewer goes from any finding to its raw bytes. One code object at a time can be handed to Ghidra or JADX, two free reverse-engineering programs.

The tags in the diagram say what each step needs, in colour, icon and words: root for the capture, nothing more for the steps that work on any image, and a kernel the tool can read for steps 3 to 6, 8 and 9. On an image without one, such as the synthetic images in the [window guide](using-the-window-app.md), they do not run.

The same idea in five steps:

![How Unbreakable Forensics works: the phone's memory is copied, the kernel in it is compared with Google's clean copy, and anything that does not match becomes a warning to investigate](images/how-it-works-overview.svg)

1. The phone: everything running on it, including anything hidden, is held in its memory. The phone must be rooted, or be an emulator.
2. The memory copy: LEMON or LiME copies that memory to a PC as one file. The tool only reads the file.
3. The check: malware that reaches the kernel can hide from everything above it. So instead of only looking for known malware, the tool checks whether the kernel still agrees with itself (do its lists of running programs match, do its tables point where they should) and compares its code, word by word, with a clean copy of the same build. It also reads the apps in memory: compressed pages, Java objects and messages.
4. The warnings: anything the kernel's own records cannot explain is flagged, with its exact place. No warnings does not mean the phone is clean.
5. The examiner: each warning can be opened in the viewer, disassembled, or exported to Ghidra or IDA.

On my test Pixel 6a, rooted with APatch, this comparison found every hook APatch placed in the kernel code, and reported no hook on the same phone before the change, in this one test (physical-device result). On my OnePlus 11 the same comparison, against the phone's own boot partition, explained every changed word of the kernel code and found no possible inline hook. That reference is the phone's own copy and not independent, as explained under [Comparing kernel code with a clean kernel](#comparing-kernel-code-with-a-clean-kernel).

## The modules, in detail

![Pipeline of the modules, from image file to the report and the viewer](images/pipeline.png)

The tool never writes to the image. Every command opens it read-only, and the commands that analyse it check its SHA-256 before and after and report whether it changed. Each section names the source file that does the work, under [the package folder](../../unbreakableforensics/).

## 1. Reading the image

Source: [`lime.py`](../../unbreakableforensics/lime.py), [`imageformats.py`](../../unbreakableforensics/imageformats.py), [`emusnap.py`](../../unbreakableforensics/emusnap.py).

A LiME image is a sequence of ranges of physical memory. Each range starts with a 32-byte header:

| Bytes | Field | Meaning |
|---|---|---|
| 0-3 | magic | `0x4C694D45` ("EMiL" when read as text, little-endian) |
| 4-7 | version | 1 |
| 8-15 | `s_addr` | first physical address in the range |
| 16-23 | `e_addr` | last physical address in the range (inclusive, so length is `e_addr - s_addr + 1`) |
| 24-31 | reserved | zero |

The header is followed by the range's bytes. The reader walks the headers, checks that each one is complete and that its range fits in the file, and builds a table from physical address to file offset. Every later step asks this table for "the bytes at physical address X", so nothing else needs to know the layout. Three layouts are understood directly:

- `lime`: the format above (the default, detected from the magic number).
- `padded`: one flat file in which file offset equals physical address, with gaps filled with zeros.
- `raw`: one flat file with no headers. The `--base` option gives the address of its first byte.

Four more are read. `elf` is an ELF64 core file. Three others are built and tested on synthetic data only, and no real capture has tested them:

- `qualcomm`: a crash ramdump set, whose `load.cmm` file gives each region file's physical address.
- `avml`: LiME-style headers with each range compressed as a Snappy framed stream.
- `kdump`: the compressed form written by makedumpfile, with a bitmap of dumped pages and one descriptor per page.

For these three, a handle that decodes on demand stands in for the file, so every later step reads them the same way as LiME. Snappy is decoded by [`snappy.py`](../../unbreakableforensics/snappy.py), written from Google's published description, and every length is checked before anything is copied.

An Android Emulator snapshot is read from its `ram.bin` with its index, its LZ4-compressed pages and `ram.img`, with the guest's memory placed at its physical addresses.

A truncated or damaged LiME file is refused unless `--lenient` is given. In that case it is read as far as it can be and the decision is recorded. An image with more than 100,000 range headers is treated the same way, to stop a crafted file using far more memory than its size. The most ranges I have seen in a real capture is 14.

On the synthetic SMS image, `info` shows two ranges of 262,144 bytes each, at 0x40000000 and 0x48000000, with headers at file offsets 0x0 and 0x40020.

## 2. Hashes and the record of each run

Source: [`integrity.py`](../../unbreakableforensics/integrity.py), [`caselog.py`](../../unbreakableforensics/caselog.py).

`info --hash` computes SHA-256 and MD5 in one pass. LiME's `digest=` option writes a sidecar file named after the image with the algorithm appended. If a sidecar such as `image.lime.sha256` sits beside the image, its value is compared and the result printed. A sidecar is never replaced: the tool refuses to write over one that is already there.

The hashes go into each case log (`case_log.jsonl`), which records every command, its options and its result, each entry chained by hash to the one before. `log verify` checks the chain later. The run report, bundle and phone storage folders each end with a `SHA256SUMS` file. These records sit in the folder they describe, so they show a later change to a file but not who made it, and someone who rewrites the files can rewrite the records too. The outside anchor is the last entry hash, noted somewhere else at the time and later given to `log verify`. Tested on synthetic images.

### The measuring layer around the capture

Source: [`collect/acqlog.py`](../../unbreakableforensics/collect/acqlog.py), [`collect/smear.py`](../../unbreakableforensics/collect/smear.py), [`kernel/footprint.py`](../../unbreakableforensics/kernel/footprint.py).

LEMON is used as its authors release it. An optional measuring layer (`acquire lemon --measure` or `--second-pass`, or the tick boxes in the capture window) changes nothing inside it and records what the capture did from outside. It has been tested on synthetic images and a simulated adb only.

- The acquisition log writes one hash-chained entry for each 16 MiB of the incoming stream. When a key file is given, the closing entry carries a keyed hash (HMAC-SHA256). That shows the log was not changed by someone without the key, not who made it or when. Since anyone can rewrite an unkeyed chain, `acquire verify` fails a log that should carry a keyed hash and does not.
- The second pass bounds smear, memory that changed while it was being copied. Reading each page twice inside the acquirer, as [Pagani, Fedorov and Balzarotti (2019)](https://doi.org/10.1145/3310355) did, needs a changed acquirer, which I do not make. Instead LEMON runs a second time, one page in every 64 is hashed from the second stream and compared with the saved image. The count is an upper bound for the sampled pages, not the smear itself, and on a busy phone it says more about the phone's activity than about the capture.
- The footprint of the capture is measured three ways and reported apart: from the image (pages the capture program and `adbd` hold, given as "at least"), from the phone's coarse memory counters before and after, and, on an emulator only, against paused copies, with a control pair taken with no capture between them. The two counts are shown side by side and never subtracted. Anything that cannot be read is "not measured", never 0.

## 3. Bit-rot triage

Source: [`quality.py`](../../unbreakableforensics/quality.py).

`quality` looks for signs that pages were damaged in storage or transfer. It does not read the whole image unless `--full` is given. It examines the first, middle and last page of each range plus a number of seeded random pages, so the same seed gives the same sample. For each page it measures the share of zero bytes and of 0xFF bytes, the share of bits set to 1, and the byte entropy (how random the bytes look).

The flags are fixed thresholds:

| Flag | Rule | Counts as bit rot |
|---|---|---|
| `all-zero` | every byte is zero | no |
| `high-entropy` | entropy at least 7.8 bits per byte | no (compressed or encrypted data looks like this) |
| `high-set-bits` | at least 70% of bits are 1 | yes |
| `mostly-ff` | at least 50% of bytes are 0xFF | yes |

Only the last two count as possible bit rot. The first two describe normal content. On the synthetic SMS image, 56 pages were examined: 22 all-zero, 18 high-entropy and none flagged as bit rot. The output says "This is a sample, not proof of integrity", because that is what it is.

## 4. Whole-image survey

Source: [`survey.py`](../../unbreakableforensics/survey.py).

`survey` reads every 4 KiB page once and puts it in one class:

| Class | Rule of thumb |
|---|---|
| ZERO | every byte is zero |
| FILL | one repeated byte value other than zero |
| TEXT | mostly printable 8-bit characters |
| TEXT16 | mostly printable characters each followed by a zero byte (UTF-16LE) |
| COMPRESSED | entropy near 8 bits per byte (compressed or encrypted) |
| BINARY | anything else |
| not captured: LEMON could not read this memory | every byte is LEMON's filler text `LEMON FAIL READ `, repeated |
| not captured: Qualcomm secure memory (LEMON did not read it) | every byte is LEMON's filler text `QUALCOMM SECURE `, repeated |

The filler text is from LEMON's source ([`dump.c`](https://github.com/eurecom-s3/lemon/blob/c5924fdc/dump.c), lines 17 and 18). A page that was not captured is never counted as data or as explained. A page with the filler text in only part of it keeps its ordinary class.

The survey also records known file signatures, runs the built-in patterns and the SMS search, and draws a block map with one cell per MiB. By default the report holds counts and addresses only, and `--show-values` adds example values. On the synthetic SMS image: 128 pages, 41.4% empty, 31.2% compressed, 27.3% binary.

The survey works on any image because it only looks at content. It cannot say which process a page belonged to. That is what the kernel route is for.

## 5. Pattern and keyword search

Source: [`scanner.py`](../../unbreakableforensics/scanner.py), [`patterns.py`](../../unbreakableforensics/patterns.py), [`gsm7.py`](../../unbreakableforensics/gsm7.py).

`scan` reads the image in chunks that overlap, so a match across a chunk boundary is not lost, and runs:

- the built-in patterns (regular expressions in the package's `data/` folder), plus any extra JSON pattern file,
- literal keywords, from `--keyword` or `--keywords-file`.

Each is searched as 8-bit text and as UTF-16LE by default. Keywords can also be searched as GSM 7-bit packed text (the alphabet used by SMS), as that text written in hexadecimal, and as that hexadecimal stored in UTF-16LE, at all 8 bit offsets. Every hit goes to `hits.csv` with its physical address, file offset, pattern, category and encoding.

## 6. The finders

Each finder looks for one kind of trace. The same rule holds for all of them: a finder reads only layouts whose structure some source documents, and a candidate is a byte pattern that passes checks, not proof of an event. They work on any image, with or without a kernel the tool can read. Each is a command with its own section in the [command-line guide](using-the-command-line.md).

### SMS-DELIVER candidates

Source: [`sms_pdu.py`](../../unbreakableforensics/sms_pdu.py).

`sms` looks for SMS-DELIVER PDUs, the form in which a phone receives a text message ([3GPP TS 23.040, summarised here](https://en.wikipedia.org/wiki/GSM_03.40)). It does not look for SMS-SUBMIT (messages being sent). A candidate is accepted only when every field parses and the fields agree with each other: service-centre address, first octet with message type DELIVER, originating address, protocol identifier, data-coding scheme, a time stamp with valid digits, and a user-data length that matches the bytes that follow. It looks in three forms: binary, the PDU written as hexadecimal text, and that hexadecimal text in UTF-16LE.

How the result is worded matters:

- A received SMS-DELIVER PDU means the message was received. It does not mean the device sent it.
- The service centre is the network's relay. It is never the sender or the recipient.
- The originating address (TP-OA) is the sender recorded in the PDU. A number near a message in memory is not linked to it unless the PDU itself links them.
- A candidate is a byte sequence that passes structural checks. It is not proof that this phone received the message or that a communication took place.

On the synthetic SMS image `sms` finds 5 candidates (3 binary, 1 hexadecimal text, 1 hexadecimal text in UTF-16LE), matching the planted ones. One validation check confirms that every planted PDU is found and that none is found in a blank image or in 16 MiB of random bytes. More on the checks is in [quality and testing](../quality-and-testing.md).

### Wi-Fi network candidates

Source: [`wifi.py`](../../unbreakableforensics/wifi.py).

`wifi` looks for network names (SSIDs) and access-point addresses (BSSIDs) only inside layouts with a known structure, never as bare names. Each layout starts with fixed text the tool searches for first, and the name must be 1 to 32 bytes with no control characters (the 802.11 limit).

The layouts are the Wi-Fi service's status record (`SSID: "name", BSSID: ...`, the current network), scan results (in range during a scan), signal checks (the network in use), the quick-settings label, saved-network entries, wpa_supplicant's connection messages, and 802.11 beacons, which must have the SSID element followed by a valid supported-rates element. A status record with `Supplicant state: COMPLETED` means connected when it was written. A beacon or scan result means only that the network was in range.

Text layouts are searched as 8-bit text and as UTF-16LE. Passwords and keys are never read. On two Android 14 emulator copies (emulator result, counts only), every candidate named the emulator's known network, "AndroidWifi": 2,654 in one copy and 485 in the other. Plain copies of the name with no layout around them are not reported.

### Bluetooth device candidates

Source: [`bluetooth.py`](../../unbreakableforensics/bluetooth.py).

`bluetooth` looks for device addresses and names only inside layouts that Android's open source code (AOSP) documents, never as bare names or addresses.

The layouts are the paired-device list and adapter status in the Bluetooth service's dump (starting `Bonded devices:` and `Bluetooth Status`), and the paired-device and adapter entries of the saved store, `bt_config.conf`. Text layouts are searched as 8-bit text and as UTF-16LE. Link keys, PIN lengths and every other store entry are never read. A paired-device entry shows a pairing was recorded at some time. It says nothing about any later connection, and entries can remain after a device is removed. Tested on synthetic images only.

### Other finders

| Finder | What it looks for | What it cannot say |
|---|---|---|
| `keyboard` | typed words, suggestions, clipboard text and password, PIN and user-name fields in the layouts Gboard and apps write | what was typed, when, or that a login was used |
| `location` | NMEA sentences, Android `Location` records, labelled coordinate pairs, location-history pairs and map addresses | that the phone was there, or when. A cached position looks like a measured one |
| `search` | Google and YouTube search addresses and labelled query fields | who searched, or when |
| `camera`, `carve` | camera file paths and EXIF dates, and JPEG and PNG files cut out of memory | that a photo was taken, viewed or sent |
| `appdb` | rows of the SQLite databases that apps keep, including Android's SMS table | which app a row belongs to, except through the page owner (not validated) |
| `messaging`, `email`, `cell` | app marker text, email addresses and headers, cell-tower identity records | a conversation, a sent email, or where the phone was inside the cell |
| `app-memory` | a process's writable memory in address order, so a record split across two pages that are not next to each other in physical memory is found whole | who wrote the bytes |
| `java-objects` | Java objects in each process, followed by reference: clipboard and notification records, the keyboard's text, password fields, and messages by app | who copied, typed or read anything, that a paste, message or login happened, and any sender or recipient the record does not name |

A record that has the layout of a cell identity but holds a country code (MCC) or network code (MNC) that Android does not write is not reported as a cell identity. Android writes three digits, two or three digits, or `null`. The `cell` command writes such a record to `cell_failed_checks.csv` with its physical address, the raw text and the reason, and the run report lists it apart from the candidates.

The run is then put together by `report` (one full report with a timeline, a memory map and a table of every position), `explain` (the numbered findings in plain words) and `bundle` (a `viewer.sqlite` file that the viewer opens). The viewer is described in [looking at results in the viewer](looking-at-results-in-the-viewer.md), and the phone storage commands in [reading files from phone storage](reading-files-from-phone-storage.md). The report shows everything recovered in full, so treat it as sensitive. For an emulator capture, every clipboard result and anything that looks like data from the PC is hidden.

### Measured accuracy per finder

Source: [`corpus.py`](../../unbreakableforensics/corpus.py), [`score.py`](../../unbreakableforensics/score.py).

The `accuracy` command gives each finder a measured error rate. It builds a labelled synthetic set of test images (a corpus), runs the finder on it and counts what it got right, got wrong, missed and reported without cause.

The corpus is one small LiME image per finder. Each image holds five kinds of content: planted artefacts at known addresses, which the finder should report, artefacts split across a page edge, which it should also report, near misses with one field made invalid (a month of 13 or a latitude of 95 degrees, for example) and decoys never planted, which it should not report, and artefacts cut off at the end of a memory range, which it should not report as whole. The rest of each image is a background of zero, random and identifier-like pages, where anything a finder reports counts as extra. The same seed always gives the same corpus.

Each layout is built from its published description, not from the finder's code: for example 3GPP TS 23.040 for SMS, Android's own source for Wi-Fi, cell, clipboard, location and Bluetooth records (such as [`WifiInfo`](https://android.googlesource.com/platform/packages/modules/Wifi/+/refs/heads/android14-release/framework/java/android/net/wifi/WifiInfo.java)), [NMEA sentences](https://gpsd.gitlab.io/gpsd/NMEA.html), the email RFCs ([RFC 5322](https://www.rfc-editor.org/rfc/rfc5322.txt)), the [SQLite file format](https://www.sqlite.org/fileformat2.html) and [PNG](https://www.w3.org/TR/png/). Every corpus lists its sources. Three kinds of layout have no published description and follow this tool's own guide instead, which is weaker: the keyboard's labels, the binary Location object and the Google search address form.

The scorer turns each finder's candidates into an address and a value and applies one counting rule to all of them. A planted artefact is right when a report has its address and its value, wrong when a report touches its bytes without both, and missed otherwise. A report that touches no labelled bytes is extra. Precision is right / (right + wrong + extra + near misses reported), and recall is right / planted, both written with their counts. For a scored run, `accuracy --seeds-from-commit HASH` takes the seeds from a commit hash, by a rule fixed in the code before the hash exists, so the finders cannot be tuned to those seeds in advance.

The limits:

- The numbers are shares on this synthetic corpus. They are not detection rates for a phone or an emulator.
- I wrote both the corpus and the finders. Building from published descriptions reduces the risk that the corpus flatters them, but does not remove it, because I chose which layouts and near misses to build.
- Each finder is scored on fewer layouts than it reads, every artefact sits on an otherwise empty page (so artefacts surrounded by other text are not measured), and near misses are planted as 8-bit text or binary only.
- A right result is a structural match on data I made. It does not show that a message was received or that any event happened.

## 7. Kernel profile

Source: [`kernel/profile.py`](../../unbreakableforensics/kernel/profile.py), [`kernel/btf.py`](../../unbreakableforensics/kernel/btf.py), [`kernel/kallsyms.py`](../../unbreakableforensics/kernel/kallsyms.py), [`kernel/isf.py`](../../unbreakableforensics/kernel/isf.py).

To read kernel records, the tool needs the layout of each structure and the address of each global variable. Together these are called a profile. `profile` recovers both from the image itself:

- Types come from BTF, the kernel's own compact type description.
- Symbols (the names and addresses of functions and variables) come from the kernel's compressed symbol table, kallsyms. Two layouts of that table are read, and a table is used only when exactly one fits.

Then five checks must all pass:

| Check | What it shows |
|---|---|
| `btf_parses` | the BTF parses completely, with no unknown kinds or missing types |
| `kallsyms_unique` | exactly one complete symbol table was found |
| `btf_length_matches_symbols` | the BTF has the length given by the symbols that mark its start and end |
| `anchors_agree` | one address offset puts the BTF start, the kernel's version text (`linux_banner`) and the first task (`init_task`, PID 0) in the right places |
| `kernel_page_tables_agree` | the kernel's own page tables translate `init_task` to the same physical address |

If one of the first four fails, the tool stops and says which. If the fifth fails, or cannot be run because the page-table format is not implemented, `profile` marks it FAILED and `ram-map` refuses. It refuses rather than guesses, because a wrong layout gives answers that look right. `profile` also writes a Volatility 3 symbol file and a `System.map`, so the profile can be checked with another tool. The synthetic SMS image has no kernel in it, so on that image `profile` correctly stops with "no complete kallsyms table found".

For a kernel built without BTF, types can be read from a Volatility 3 symbol file instead. The page size is read from the kernel's own configuration.

## 8. The RAM map

Source: [`kernel/rammap.py`](../../unbreakableforensics/kernel/rammap.py), with `pages.py`, `tasks.py`, `memory.py`, `files.py`, `vmalloc.py` and `modules.py` in the same folder.

With a profile, `ram-map` labels every page in the image:

- Pages. Linux keeps one record (`struct page`) per physical page. Each one is read and classed: free, file cache (and which file), shared memory, process memory, zram, kernel object caches, page tables, kernel code and data, reserved, vmalloc (and which function asked for it), kernel pages mapped into a process, and kernel pages "not explained". The totals are compared with the kernel's own counters, and differences are reported, not hidden.
- Processes. The task list is followed from `init_task`. Then every process that the kernel's table of process IDs holds and that walk did not reach is added, marked "PID table only" in the `found_by` column. A live capture is not taken all at one instant, so the newest processes can be missing from the task list. When the forward walk is cut, the list is also walked backwards and followed on from entries in the PID table. A process none of these walks reach stays unknown, not absent. For each process the tool reads its ID, parent, user ID, name, memory regions and open files, and walks its page tables to see which physical pages it maps. File paths are rebuilt the way the kernel itself does it.
- Memory that changed during capture. LEMON copies memory while the phone runs, so some nodes of the tree that holds a process's memory regions are freed while still in use. The tool checks each node's parent record, accepts moved nodes, repairs a freed node only when exactly one plausible replacement exists, and counts every moved, repaired, ambiguous and missing node in the report. Repairs use only what is in the image. An overwritten node cannot be brought back.
- Hits. `ram-map --hits hits.csv` says, for each search hit, the page class, the processes that map it and at which virtual address, and for file cache which file. It never reads the value found.

By default command lines are not shown, and paths under shared storage, or with an `@` or six or more digits, are written as `[name withheld]`. `--show-paths` and `--show-values` lift this.

### Where the memory went and the page explorer

"Where the memory went" puts every run of physical pages in one owner group: a process when the kernel's record names exactly one, "shared by more than one process" when it names more, the file cache and shared memory, compressed swap, the kernel, reserved or offline, and free memory. A run whose record names no owner (a kernel page not explained, an unreadable page record, or anonymous memory no process maps) is in the group "not explained", never in another. The finders' candidates are counted in the group whose page holds them and never change its size. The run report shows it as a table, and the viewer as a treemap, with the same rule and names.

The page explorer in the viewer cuts the RAM map's addresses into at most 320 squares, opens a square as one cell per page, and opens a page with its record, its candidates and its bytes. Both views are tested on synthetic page runs. I have not yet run them on a capture.

### Comparing two runs of the same phone

Source: [`compare.py`](../../unbreakableforensics/compare.py).

`compare` compares the saved outputs of two runs, never two images. It checks each folder against its `SHA256SUMS`, or a `ram-map` folder against the output hashes its own case log recorded, and refuses a changed folder. It refuses two runs whose kernel build or phone identity differ unless told, naming the fields and not their values. A phone identity that is not recorded for both runs stays unknown.

Each table is keyed (a process by its ID, name and start time, for example), and every key is put in one of three states: only in the first reading, only in the second, or read differently, with both values. A difference is a difference between two readings. Nothing is said about what happened between them or why, so a process found only in the second reading is not called "a new process". Tested on synthetic run folders only.

## 9. Kernel checks

These checks ask whether the kernel still agrees with itself, or with a clean copy of the same build, or with published lists. Every row they write is an indicator to investigate, never proof.

### Indicator files

Source: [`indicator_file.py`](../../unbreakableforensics/indicator_file.py), [`indicator_match.py`](../../unbreakableforensics/indicator_match.py), [`indicator_text.py`](../../unbreakableforensics/indicator_text.py).

This step asks a different question from the rest: is a value that someone else has published, because it was seen in known malware, present in what the tool read? The tool reads a STIX 2.1 indicator file that the examiner downloads (it never downloads or ships one), in the subset that the Mobile Verification Toolkit documents. `ram-map --indicators` compares package names, process names, file paths and file names with the kernel's records for each process. `app-memory --indicators` looks for domain names and IPv4 addresses as whole words in each process's writable memory. `process-export` writes one process's present pages as plain files for Ghidra or IDA.

A hit is an indicator to investigate and not proof, because a process chooses its own name and bytes in memory do not show who wrote them. No hit does not mean the phone is clean: a list knows only what its authors published, some kinds of indicator are not checked, and only writable memory is searched. Tested on synthetic images and invented values. On four captures of my two test phones (physical-device result), a file of four invented values gave 0 hits, and a file of four values that every Android phone holds (two process names and two Google domains) gave 5 hits in `ram-map` on each capture, on the two process names. No real indicator list and no real malware has been used. The user guide is [checking for known spyware signs](checking-for-known-spyware-signs.md).

### Kernel integrity checks

`ram-map` writes `kernel-checks.json`. Each check gives one of "none found in what was read", "indicator", "partial" or "unknown". None of them says a phone is clean.

- Process credentials and capabilities, with seven rules over them. Known root tools are labelled by name only, because a process can take any name.
- The system call table, and whether SELinux was enforcing.
- The PID table against the task list, for hidden processes, and module memory against the module list. A live capture is not taken all at one instant, so a process that starts or ends during it can be in one list only. When the copied task list does not lead back to its start, the part read is kept and compared, the result is "partial" with the reason and the number of tasks read, and a process in the PID table but not in that part is listed and not counted as hidden. A process missing from a partial list is not evidence of hiding.
- The exception vectors, by the records the kernel keeps, since the processor register itself is not in a capture.
- Hook tables (on arm64, checked against Linux 6.1 and Android's 6.1 kernel): the security module hook lists, the `/proc` root's operation tables, netfilter hooks, registered kprobes (kernel probes used for tracing) and, where ftrace is built, the registered ftrace callbacks with where each lies.

Three things I learned from my two test phones (physical-device results):

- Clang's control-flow integrity. On the OnePlus 11's kernel, some hook table pointers led to the jump-table stub (`.cfi_jt`) of the expected function, not to the function itself. The check accepts a pointer only when the symbol at that exact address is the expected function's name plus `.cfi_jt`. Anything else is still an indicator.
- Module areas that no module explains. On both phones, some module areas belonging to no listed module held only the page list of another module area. The kernel source gives the cause: a large page list is allocated as an area of its own ([mm/vmalloc.c at v6.1](https://raw.githubusercontent.com/torvalds/linux/v6.1/mm/vmalloc.c), lines 3019 to 3027). The tool reports such an area as "page array of another module area" only when every slot matches in order. Anything else stays "module memory with no module (not explained)".
- Kprobes, as one example. A registered kprobe is not an indicator by itself, since tracing uses them. The OnePlus 11 has 61 registered, the same 61 on two captures about 16 hours apart. The Pixel 6a has none. Every one has a handler in a loaded kernel module, mostly vendor modules with OnePlus names, and the hook table check found no indicator. I did not read the handlers' code, and I cannot say whether the modules are part of the phone's stock software, since a capture shows which modules were loaded and not who put them there.

### Two checks for unlisted malware

These look for behaviour instead of known values, from records `ram-map` already reads. Both are tested on synthetic data, and the first has also met a real case on my Pixel 6a (physical-device result, below).

- Executable memory that no file backs (source: [`kernel/unbacked.py`](../../unbreakableforensics/kernel/unbacked.py), output `unbacked-exec.csv`). Code normally runs from files on the phone. For every process, the tool lists each executable region with no ordinary file behind it: anonymous, memfd (a file that exists only in memory, [memfd.c](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/mm/memfd.c?h=v6.1)) or ashmem. It also names the threads whose last saved program counter lies in such a region. Known normal cases, such as the vdso and the Android runtime's JIT code cache ([jit_memory_region.cc](https://android.googlesource.com/platform/art/+/refs/heads/main/runtime/jit/jit_memory_region.cc)), are labelled with their source and stay in the list. A process chooses its own region names, so a JIT name alone is not enough: the region must also have the mapping pattern the runtime makes, or it stays unlabelled and its `not_explained` column says why. On my Pixel 6a, a hooking framework's library injected into a private memfd named `jit-cache` stays unlabelled for that reason. Why it may matter: injected or downloaded code can run from memory like this and never touch storage. How to check by hand: compare with `/proc/PID/maps` of the same app on a clean phone of the same build, then export and disassemble the region.
- Unusual process trees (output `process-trees.csv`). Two rules: a shell or other interpreter (such as `sh`, `toybox`, `busybox` or `su`) whose parent is an app process, and a process with an app user ID whose parent is neither zygote (the Android process that starts apps) nor a process of the same app. Each row gives the chain of names and process IDs up to init. A parent missing from the process list is counted as unchecked, not as a hit. Why it may matter: apps are started by zygote and seldom start shells. Terminal apps, apps that run commands and some crash handlers do this normally, so a row is a question, not an answer. How to check by hand: run the same app on a clean phone and compare `ps -A -o PID,PPID,UID,NAME`.

### Comparing kernel code with a clean kernel

Source: [`kernel/textcmp.py`](../../unbreakableforensics/kernel/textcmp.py), [`kernel/cleanref.py`](../../unbreakableforensics/kernel/cleanref.py), [`kernel/bootimg.py`](../../unbreakableforensics/kernel/bootimg.py).

With `--clean-kernel`, `ram-map` compares the capture's kernel code, from `_stext` to `_etext` plus the code kept in read-only data, word by word with a clean copy of the same build. The reference is checked first, by its version text, build ID, symbol names and size. A reference that fails is never compared, and the result is then "unknown" with the reason.

Reference levels (the level is in every output):

| Level | Reference | Source of its symbols |
|---|---|---|
| 0 | none | not built |
| 1 | an `Image` | the capture's own kallsyms, so the build ID must match |
| 2 | an `Image` or boot image | the Image's own kallsyms tables, or a `System.map` |
| 3 | a `vmlinux` | its own |

For the OnePlus 11 I could find no firmware package for the phone's build, so the reference is the phone's own boot partition, accepted at level 2 with all 160,803 unique symbol names agreeing. I label it "phone's own copy, not independent": it comes from the same phone as the capture, so a match shows that the capture and the partition hold the same build, not that either is unmodified. I do not know whether that partition is patched by Magisk. The Pixel 6a's reference is Google's GKI `vmlinux` of the same build (level 3), which I downloaded by hand.

Each word is identical, explained by a boot-time mechanism, not explained, or not compared. A not-explained run is a "possible inline hook" only when its bytes have a hook shape and its target is outside kernel text or on text that is itself not explained. That says what the bytes look like, not that someone hooked the kernel. The kernel patches its own code at boot, so a word counts as explained only when a mechanism's own records were read and agree: relocation, alternatives (including their callbacks), jump labels, the KVM hypervisor relocations, the dynamic shadow call stack rewrite, ftrace and kprobes. The replacement words come from the clean kernel or from the kernel's own encodings, never from the capture.

The tool also models how Linux 5.15 differs from Linux 6.1 (alternative callbacks, relocation tables that 5.15 does not name, and no shadow call stack rewrite), from the [5.15 source](https://github.com/torvalds/linux/tree/v5.15). Google's GKI builds of Linux 5.10, 6.6 and 6.12 are accepted as "experimental, synthetic only". No phone capture of those three has been analysed.

Results on my two test phones (physical-device results, each phone kept apart, counts only). On the OnePlus 11 against its own boot partition, the tool gives 6,961,325 words identical, 264,019 explained and 0 not explained. By mechanism that is alternatives 196,882, jump labels 66,991, relocation 78, KVM hypervisor relocations 8 and armed kprobes 60, with no possible inline hook. Two captures about 16 hours apart gave the same counts. The Pixel 6a captures, against Google's `vmlinux`, give 127,043 and 127,041 words explained (mostly the dynamic shadow call stack rewrite) and none not explained. "None found in what was read" is not a clean result. On the OnePlus it means that the capture and the phone's own boot partition agree once the kernel's own patching is allowed for.

### Kernel page permissions

Source: [`kernel/pageperms.py`](../../unbreakableforensics/kernel/pageperms.py).

An attacker can leave kernel code as it is and change the permissions in the page tables instead, for example to make read-only data writable or data executable. PageDumper records such changes on a running system by reading page table entries ([Parida and Das, 2021](https://link.springer.com/article/10.1007/s10207-020-00520-9). I have read the abstract only). The code comparison above reads the bytes of kernel code and would not see a change of this kind. This check, part of `ram-map`, reads the permissions from the image.

It reads every mapping under the kernel's top-level page table, on arm64 and x86_64, combining the permission bits at every level as the processor does. No table is walked twice, so a crafted table cannot multiply the work. Layouts it does not read are refused by name, and the result is then "unknown".

Each row in `kernel-page-permissions.csv` gives a range, its permissions, the clean build's section and the permissions that section predicts, and is one of five words:

- "as expected": the mapping lies in a text or read-only section of the clean build and has the permissions that section predicts.
- "writable and executable": the kernel can both write and run the mapping. Each such row says it is not explained, because no source I have found names a normal kernel mapping of this kind.
- "differs from the clean build": the mapping is looser than its section, writable where the section is read-only, or executable where it is not.
- "not compared": no clean kernel was accepted, no section covers the address, the mapping is stricter than its section, or the row is another mapping of the kernel image's physical pages, for which the rule is not written yet. Most rows on a phone are of this last kind.
- "unknown": a table could not be read, or it looks as if it changed while being copied (see below).

A stricter mapping is not a difference, because section flags say how the build marked a section, not how the running kernel maps it. Linux 6.1 on arm64 has one such section, `.rodata.text`, marked executable but mapped as not executable ([vmlinux.lds.S at v6.1](https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/vmlinux.lds.S), lines 186 to 194). On a Pixel 6a capture with Google's `vmlinux` of the same build (physical-device result), 2 rows were stricter in this way and none differed from the clean build.

Tables read while they changed. On a live capture of an Android 13 emulator (emulator result), one table read as 364 writable and executable mappings, 310 of them pointing outside the image, and a paused copy taken straight after had none. My reading is that a page-table page was reused while LEMON copied it. So a table with any writable and executable entry pointing outside the image is "unknown" as a whole, and never an indicator. Because that could hide a real change in the same table, the check counts such entries, and the summary and viewer say how many mappings were "not judged". Rows are kept up to 5,000 of each kind and the rest counted.

Limits. An empty list is never a clean result. Processor settings that change what the entries mean are not in the image and are taken as Linux sets them. A real kernel may map memory writable and executable for its own reasons. A permission change made and undone before the capture leaves nothing to find. Evidence: synthetic page tables, emulator captures and one Pixel 6a capture, each kept apart.

### What repeat runs on the Pixel 6a taught the checks

Repeat captures of my Pixel 6a (physical-device results) left four things the tool flagged without saying why. I changed the tool only where the evidence was clear, and every row is still written.

- Frida's Zygote payload. With frida-server running, each Zygote had one changed code page holding the name `/frida-zymbiote-`, its own address and two function addresses, which is the layout of Frida 17's Zymbiote ([zymbiote.c](https://github.com/frida/frida-core/blob/a41028792cc784852bf36b527760a1b11db3412f/src/linux/helpers/zymbiote.c)). Such a page is now named "Frida hook", only when both the name and its own address are there in Frida's layout. It stays an indicator.
- The capture program's own page. LEMON uses uprobes on itself, so the kernel maps a one-page `[uprobes]` page into it ([uprobes.c](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/kernel/events/uprobes.c?h=v6.1)). In the capture program only, a page of exactly that shape is labelled "acquisition tool footprint (expected)" and stays listed. A kernel module named `lime` is "expected" only when its own symbols include LiME's functions ([main.c](https://raw.githubusercontent.com/504ensicsLabs/LiME/master/src/main.c)). That part is synthetic only, because no LiME capture has been tested.
- The kernel's header. On arm64 the kernel maps its image from `_stext`, not `_text` ([mmu.c](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/arch/arm64/mm/mmu.c?h=v6.1)), so the 64 KiB between them can hold other memory. Rows there are "not compared", but an executable mapping there is still an indicator.
- A thread born during the capture. A task in the PID table but not in the task list can be marked "consistent with capture timing", with low confidence, only when the capture's length is known, the task's start falls inside the capture and the kernel's second start time agrees. A start after the capture ended is marked "not possible". It stays an indicator in every case, because a tool that hides a task can write these values too.

### Kernel fingerprints and the fetch command

Source: [`kernel/fingerprint.py`](../../unbreakableforensics/kernel/fingerprint.py), [`fetchref.py`](../../unbreakableforensics/fetchref.py).

`kernel-fingerprint make` reads a clean kernel once and writes a small file for that build: its version text, its build ID and, for each function, a hash of its clean bytes with the words that a boot-time mechanism may rewrite set to zero. `kernel-fingerprint check` then compares a later capture of the same build function by function, without the full reference. A function is "matches", "matches, masked positions not compared", "differs" or "not compared", and a match says nothing about the masked words. A level 1 reference is refused. Kprobes are not masked, so a function holding a kprobe reads "differs". On my four captures, the Pixel 6a differs in 0 of 55,589 functions and the OnePlus 11 in 60 of 97,716, and the 60 are the armed kprobe sites above. Only `ram-map --clean-kernel` can say what changed.

`fetch-reference` is a separate command for an online PC, run apart from the analysis and from the PC that took the capture. It downloads one Google GKI build's `vmlinux` and `System.map` from ci.android.com and records each file's source, size and SHA-256. It sends only the public build number, which every phone on that build shares. It is the only network code in the package, the analysis commands never import it (a test checks this), and the analysis stays offline. A vendor build such as the OnePlus 11's gets "no official source" and no request. It is tested offline only: no real download has been run, and one download address is still unverified.

## 10. More about processes and code

Every row these steps write is an indicator to investigate, never proof.

- Capture trust ([`kernel/trust.py`](../../unbreakableforensics/kernel/trust.py), `capture-trust.json`). A capture is copied while the phone runs. The kernel keeps some records twice, and when two such records disagree, they were not consistent as copied. The tool counts the disagreements and marks every result built on a record that disagrees. A mark never lowers or hides an indicator, and it does not say whether change during the capture, tampering or a reading fault caused it.
- Code changed in memory ([`kernel/codepages.py`](../../unbreakableforensics/kernel/codepages.py), `code-pages.csv`). A process that writes to code mapped from a file gets a private copy of that page. The tool lists those copies, explains one only when an armed uprobe or an attached tracer accounts for it, and groups each under its Zygote. On a Pixel 6a capture (physical-device result) it listed 17 copies not explained, in two apps. On one x86_64 Android 13 emulator (emulator result), a test app of mine changed one code page, and the tool reported that page, in that process, as a private copy of file code, not explained. There is no planted test of this kind on arm64.
- The code view. For each changed code page the viewer shows up to 256 bytes around the first difference beside the same bytes of the phone's file or the Zygote's page, decoded on arm64 and as hex on x86_64, with no judgement added. On an emulator capture, a window that looks like PC data is withheld. Tested on synthetic images only.
- Code against the phone's own files (`pull`, `ram-map --pulled`). Files a RAM map points at are copied read-only from a rooted phone with hashes, and cached code pages are compared with them. A match proves little, because a kernel rootkit can filter any read on a live phone.
- Threads, open files and sockets by kind, memory that is both writable and executable, and environment variables that change what the linker loads, are listed per process.
- Reverse-engineering triage ([`reverse/`](../../unbreakableforensics/reverse/)). `reverse-process` lists the code objects (DEX and arm64 ELF) in one process export with their imports, strings and references to sensitive APIs. `reverse-hook` shows a hooked kernel function as the clean kernel has it and as it was in memory. `reverse-handover` passes one code object to Ghidra or JADX, which the examiner installs, and records the program, the command and the hash of every file written. The tool cannot keep another program off the network, so its record says "no network option", never "no network". Run on synthetic objects and on one capture of my Pixel 6a (physical-device result).
- Who holds a channel to whom (`channels`, [`kernel/ipc.py`](../../unbreakableforensics/kernel/ipc.py)). From records the kernel already keeps, the tool writes links between processes: two open files that point to the same object (a file, a pipe, a socket or shared memory), the two ends of a UNIX socket pair, and Binder references (Android's main messaging system between processes) to objects another process owns. Every link carries the address of the record that shows it. A link says that a channel exists, never that two processes talked. Tested on synthetic structures only.

### More kernels

The kernel route reads Linux 6.1 and 5.15 on x86_64 and arm64 with 4 KiB pages. Linux 5.10, 6.6 and 6.12 are accepted as "experimental, synthetic only". Readers for arm64 with 16 KiB pages, 32-bit ARM and 32-bit x86 also exist, and every output they produce is labelled experimental. The 16 KiB walk has read a real Debian 6.12.117 kernel booted under QEMU, and its label says "tested on a real Linux kernel under QEMU (Debian 6.12.117, arm64 with 16 KiB pages), not on an Android phone". The 32-bit ARM and 32-bit x86 readers are tested on synthetic data only. No Google emulator image runs a 32-bit x86 kernel the tool accepts. Any other kernel is refused by name, and the plain search commands (`scan`, `survey`, `sms`) still work on that image. The source is [`kernel/releases.py`](../../unbreakableforensics/kernel/releases.py).

## 11. Compressed memory

Source: [`zram.py`](../../unbreakableforensics/zram.py).

Android swaps memory to zram, a RAM disk whose pages are compressed one at a time and kept in a pool (zsmalloc). So a swapped page is in the image only in compressed form. `zram` reads it back from the bytes.

An allocated zsmalloc object starts with its own handle, a tagged kernel address, and the compressed page follows 8 bytes later ([zsmalloc.c at v5.15](https://raw.githubusercontent.com/torvalds/linux/v5.15/mm/zsmalloc.c), lines 1294, 1368 and 1384). zram compresses one 4 KiB page per call, so an LZ4 object is one LZ4 block that decodes to exactly 4,096 bytes ([LZ4 block format](https://raw.githubusercontent.com/lz4/lz4/v1.10.0/doc/lz4_Block_format.md)). The decoder is pure Python and refuses anything that does not end exactly as the format requires, so random bytes that happen to look like a header do not give a page. The handle names the page its object is on, which gives a back-pointer check from the bytes alone.

With the kernel's records, a decoded page is tied to a process only when the chain closes: from a swap entry (in a page table, or in a shared memory file's page index), through the zram table entry, which must hold this object's handle and size. Otherwise its owner is unknown. Decoded pages go to a read-only side file with a map back to each object's place in the image, and the keyword, indicator and picture-carving passes run over them, each hit saying "compressed memory" with both positions.

Other compressors (LZO, zstd and the Pixel 6a's `lz77eh`) are not decoded. Tested on synthetic LZ4 blocks and a synthetic zsmalloc page, and run on two OnePlus 11 captures (physical-device result). `ram-map`, `app-memory` and the indicator text check do not themselves decompress zram.

## 12. Limits

- The kernel route has run on Linux 6.1 x86_64 (the Android 14 emulator), on Linux 6.1 arm64 on captures of one Pixel 6a, and on Linux 5.15 arm64 on captures of one OnePlus 11. These are emulator and physical-device results, kept apart from each other and from synthetic results. Two phones is a small sample, and each has one kernel. None of this has been independently validated.
- The OnePlus 11's reference is the phone's own boot partition ("phone's own copy, not independent"). I have found no independent clean kernel for its build. Reference level 0 (no reference) is not built.
- Not run on a real capture: a real indicator list, real malware, the fetch command, and phone captures of Linux 5.10, 6.6 or 6.12.
- Not read: Binder transactions, and what sockets and pipes carry. `channels` reads who holds a channel, not what passed through it.
- A passing synthetic test is not real-phone validation.
- Every reader of outside bytes (an image, a pulled file, a bundle, an export, a job folder) is meant to give a named refusal or a recorded problem on crafted input, not a crash. This has been tested on the inputs tried, and some kinds of input are still open, so it is a tested property and not a guarantee.
- Around the capture, free-space figures are estimates, the phone's clock is compared only with the PC's, case identifiers are not checked, and a failed capture's record says why the tool stopped, not what state the phone's memory was left in. These parts are tested on synthetic images and a simulated adb only.
- Same input, same output: a test runs the main commands twice on one synthetic image, in two Python processes, and finds every file byte-identical apart from a listed set of fields that record times, durations and output folders. This shows the commands are repeatable on one PC. It was not run on a capture, and two different PCs or Python versions were not compared.

More on how the tool is tested is in [quality and testing](../quality-and-testing.md). The tools and sources this project builds on are listed in [the credits](../../CREDITS.md), and an overview is in the [README](../../README.md).
