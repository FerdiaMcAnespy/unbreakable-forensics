# Looking at results in the viewer (ufviewer)

This guide explains the viewer, a separate program I wrote that opens the results of a run so you can browse, filter and check them. The viewer only looks. It never changes the results or the memory image.

This guide describes version 6.1.2.

The viewer is written in Rust. The main Python tool still does the capture and the processing. The viewer opens the `viewer.sqlite` file (the bundle) that the `bundle` command writes (see the [command-line guide](using-the-command-line.md)) and, if you give it, the memory image the run came from.

## Limits to keep in mind

Unbreakable Forensics is a research prototype and my final-year project. It is not validated or accredited for casework. Every row in the viewer is a candidate that the Python tool found and recorded, and the viewer adds no interpretation of its own. A finding is a clue to check, not proof. A run with no findings does not prove a phone is clean. Keyboard text is raw text in the order it sits in memory, not a decoded typing history.

The viewer has been tested on synthetic fixtures made by the Python tool and on made-up images, by automated tests and by hand on Windows. Where a page was tested on hand-built or synthetic data only, I say so below. More on testing is in [Quality and testing](../quality-and-testing.md).

## Getting it

- With the setup wizard: it installs `ufviewer.exe` in the `viewer` folder of the install folder and adds "Unbreakable Forensics viewer" to the Start menu. From a Command Prompt: `"%LOCALAPPDATA%\Programs\Unbreakable Forensics\viewer\ufviewer.exe" viewer.sqlite image.lime`.
- On its own: the release's `UnbreakableForensics-Viewer-<version>.zip` holds `ufviewer.exe`, `LICENSE` and `CREDITS.md`. Unpack it and run `ufviewer.exe`. Nothing is installed and Python is not needed, but without the main program the buttons that start it or a rebuild cannot work. See [Which download do I need?](../../README.md#which-download-you-need) in the README.
- From GitHub Actions: the `viewer` workflow builds `ufviewer.exe` on every push. Open the run and download the `ufviewer-windows` artifact.
- Or build it yourself: install Rust from [rustup.rs](https://rustup.rs/), then in the [viewer](../../viewer/) folder run `cargo build --release`. The program is `viewer\target\release\ufviewer.exe`.

## Checking a case without the window

`ufviewer --check viewer.sqlite image.lime` opens both files read-only, checks the bundle against `viewer.sqlite.sha256` and the image against the SHA-256 recorded in the bundle, and prints the counts. SHA-256 is a fingerprint of a file: if one byte changes, the fingerprint changes. The command exits with 0 when everything matches, 1 when a hash differs or has no record, and 2 when a file cannot be opened. `ufviewer --version` prints the version.

## Opening a case

1. Make the bundle: `unbreakableforensics bundle RUN_FOLDER`. It goes into a new `viewer-<date>-<time>` folder inside the run folder.
2. Open it: `ufviewer RUN_FOLDER\viewer-DATE-TIME\viewer.sqlite image.lime`. Or start `ufviewer` and use the "Open..." menu, which has a box for the bundle and one for the RAM image, or drop the files on the window.

The main window can do both steps. After a run, "Open in viewer" uses the run's newest bundle (or makes one, without reading the image) and opens the viewer on it and the run's image. In the viewer, the "Capturer" button starts the main window. Each program finds the other through `UF_VIEWER` (the viewer's path) or `UF_GUI` (the main window's path) if set, then in the install folder, then on the `PATH`. `ufviewer --where-main` prints where the viewer finds the main window.

The status line at the bottom says when the image has been hashed. The Overview then says whether the bundle matches `viewer.sqlite.sha256` and whether the image matches the SHA-256 recorded in the bundle. A mismatch is shown in red. I do not rely on a finding until both match.

For an emulator capture, the Overview shows in amber that clipboard results, and results which looked like data from the PC the emulator ran on, were hidden, why the capture counts as an emulator's, and how many rows each finder left out. Those rows are not in the bundle at all (see [bundle](using-the-command-line.md#bundle)).

The Overview opens with a "Read this first" box when the run's RAM map records its run status. The RAM map is the tool's record of what each page of memory was used for. The box lists problems such as a partial capture, a process list cut short, an experimental kernel release, a check stopped by an internal error, or processes the hidden process check could not explain. When there are none, the box has one line saying so.

The "Detected on PC" menu lists cases found in this PC's folders. Its "Scan this PC's folders" switch, turned off, hides them, so case folder names are not shown during a demonstration or screen share. Setting the environment variable `UFVIEWER_NO_DISCOVERY=1` starts the viewer with it off.

## Layout

The layout follows commercial forensic tools such as XAMN, Magnet Axiom and Cellebrite:

- Left, "Analysed data": quick views (typing, clipboard and logins, held only in memory, in freed memory, tagged by me), then categories, where in memory, temporary data, and apps and processes. Each has a count. Clicking one filters the Findings view.
- Middle: the views listed below.
- Right, "Details": everything about the selected row.

The viewer is always dark. There is no light mode.

<img src="images/viewer-1-overview.png" alt="The viewer's Overview of a run on a 64 MiB synthetic image, with numbered callouts">

The screenshots in this guide were taken on a bundle made from a run on a 64 MiB synthetic image from the tool's own generator. They show no real data.

| No. | Part | What it shows |
|---|---|---|
| 1 | Integrity | Whether the bundle's SHA-256 matches its sidecar file and the image's SHA-256 matches the one recorded in the bundle. |
| 2 | Findings by category | A card for each kind of finding with its count. Here there are two searches and six email addresses. |
| 3 | Where in memory | How many findings sit in each kind of memory. On this image there is no kernel, so every finding is in memory the kernel's records do not explain. |
| 4 | Views | The list of views, grouped as RAM only, Phone image and Combined, each with its count. |
| 5 | Read-only and hash state | The case name between the READ-ONLY and HASH MATCHES badges. |

A circled "i" beside each Inspector section and at the top right of each view explains, when you point at it, what it shows and what it does not.

## Views

| View | What it shows |
| --- | --- |
| Overview | Integrity, findings by category, where in memory, temporary data, and the image size and ranges |
| Findings | Every finding in a sortable table, with a text filter and CSV export |
| Messages | SMS PDUs (the raw form a text message travels in) grouped by sender, and app database SMS rows grouped by the other party, oldest first. Each bubble is one copy found in memory, so repeats are copies, not separate messages. A PDU's bubble shows the service-centre number labelled "Service centre (not the sender)". The service centre is the network relay, never the sender or recipient |
| Timeline | Findings with a time, counted per day (UTC). Clicking a day filters the table. The time is the one written in the record |
| Map | Location candidates as pins (see [The Map view](#the-map-view)) |
| Processes | PID (process number), parent PID, UID (user number), threads and mappings, with each process's findings. Selecting a process opens [its page](#the-per-process-page) |
| Threat checks | Kernel checks and process indicators (see [Threat checks](#threat-checks)) |
| Kernel code | The clean kernel comparison (see [Kernel code](#kernel-code)) |
| Hook triage | A `reverse-hook` folder (see [Hook triage](#hook-triage)) |
| Process triage | A `reverse-process` folder (see [Process triage](#process-triage)) |
| Compare runs | A `compare-runs` folder (see [Compare runs](#compare-runs)) |
| Channels | A `channels` folder (see [Channels](#channels)) |
| Memory map | The RAM map's page runs to scale, and two memory views (see [The memory views](#the-memory-views)) |
| Search | Search over the raw image (see [Searching the image](#searching-the-image)) |
| Raw data | A hex and text view of the image (see [Raw data](#raw-data)) |
| Phone storage | In a bundle made by `combine`: records read from the phone's storage, with a filter and details. Passwords and keys are masked on screen until "Show passwords and keys" is ticked. This only masks the screen, the full reports show them |
| Images & media | Pictures carved from memory and image files and paths (see [Images & media](#images--media)) |
| Passwords & logins | Passwords, PINs, tokens and user names (see [Passwords & logins](#passwords--logins)) |
| RAM and storage | Each value found in both RAM and storage, in RAM only, or on storage only, with links to both. "In RAM only" does not show that anything was deleted |
| Sources | Every source file the bundle was made from, with its SHA-256, and the bundle's metadata |
| Rebuild in emulator | Sets up an Android Studio emulator from a combined run (see [Rebuild in emulator](#rebuild-in-emulator)) |
| External tools | The paths of Ghidra, JADX and Java (see [External tools](#external-tools)) |
| Jobs | Jobs started from this window (see [Jobs](#jobs)) |

This viewer reads bundles in format `unbreakableforensics-viewer/12` and older. In an older bundle, tables it lacks stay empty and pages say what was not recorded, which is not the same as nothing being found. A viewer older than a bundle's format refuses it.

## Findings and the details pane

### Where a finding was found

The details pane gives, for each finding:

- Found in: the finder, the source CSV file, the row and the file's SHA-256.
- Where in memory: the physical address, the virtual address (for `app-memory` values), the file offset in the image, the LiME range, the memory label and the reason for it. LiME is the memory image format the tool reads. Physical RAM is ordinary RAM. zram is compressed swap held in RAM. Page cache is a copy of a file on storage.
- Process: PID, name, app, role, parent PID, UID and thread count, when the RAM map names exactly one process for the page.

Identical findings show as one row with a count such as `x1050`. Untick `Group identical` to see every row. `Hide OS/schema noise` hides Android system paths, `androidx` class names and SQLite schema text. Nothing is deleted, and Export CSV always writes every matching row.

The Overview warns when the bundle holds candidate files of the same name from more than one folder of the run. The bundle keeps every copy, but the run report reads at most one, so the viewer can show findings the report does not.

### How believable a finding is

Above the table, `Believable`, `Uncertain` and `Unlikely` show the verdict the run report gives each candidate, from the same fixed rules: where the bytes sit, whether the text reads as ordinary text and, for SMS, whether the time stamp and sender are ones phones use. Believable means every check agreed, not that the value is proven. Unlikely means at least one strong sign of a chance match, not that it is certainly false. `Not assessed` holds pattern hits, app-memory values and rows of very old bundles. Under Assessment the Inspector lists every sign the rules weighed for the selected row, marked For, Against or Neither.

The Inspector's "What this is" section gives plain-words readings of the value, the same ones the run report uses. A search address becomes the site and its search words, a Unix time becomes a UTC date, and a number becomes a phone number in +44 form (a number starting 07 is marked as an assumed UK reading). These are mechanical readings and do not show that the value is genuine.

### Tags

- Tags. In the Inspector, under the value, you can label a finding Key evidence, Relevant, Check further or Not relevant and add a note. Tags go to `viewer-tags.json` beside the bundle, never into it.
- Suggested tags. Fixed rules mark findings as a Message, a Login or secret, a Place, a Contact identifier, Seen by more than one finder, or Believable, and say why when you point at the mark. Strong cases are suggested as key evidence, shown as `S` in the table and listed in a Quick view. Suggestions are never saved. You decide what to tag.

The top bar names the run folder and says HASH MATCHES, HASH CHANGED or NOT VERIFIED. A match shows the bundle is unchanged since its hash was written, not that its contents are true.

### Jumping to a finding's bytes

"Show in raw data", double-clicking a finding, or pressing Enter on it opens the Raw data view at the exact offset with the finding's bytes highlighted. A line above the bytes gives the offset and where to look next: the process and PID when the RAM map names exactly one owner (otherwise "no single owning process"), the memory region with its permissions and backing file, the physical page, and for a page-cache page the file it belongs to. The Inspector shows the same line under Where in memory. Anything not recorded is said to be unknown.

## The per-process page

Selecting a process in Processes opens its page under the table. It shows:

- name, PID, user ID, threads, state and whether it is a kernel thread
- the parent chain, nearest parent first, each parent a link to its own page. A chain that cannot be followed says why
- started from: the file the kernel records the process was started from (`mm->exe_file`), or "not read" or "unknown" with why
- the app package, always labelled "guessed from the name"
- when it started (seconds after boot) and its age at the capture, with the basis, or "at least" when only a lower bound is known
- its open files, listed when the bundle has `open-files.csv`, otherwise the count
- the process indicator rules it matched and the hidden process check's rows for its PID
- "Indicator file matches for this process", kept apart from the rule matches.

An indicator file is a list of known signs of spyware that you can give a run (see [Checking for known spyware signs](checking-for-known-spyware-signs.md)). Each hit shows the kind, the listed value, how and where it matched, and the file's collection and note, under "An indicator to investigate, not proof." A text hit only shows the bytes were in memory the process maps, not who wrote them, when, or that the name was contacted. A run with no indicator file says "No indicator file was given for this run, so no indicator check was made". A process with no hit is told that this is not a clean result. The limits and the kinds not checked are listed beneath.

No line is left blank: a value that is not known says so. The Memory mappings tab has the regions table.

### Jobs

A process page has a button "Start reverse engineering...". It is off, with the reason beside it, when no RAM image is open, the command-line program is not found or the new folder already exists. Pressing it shows the plan first: the new folder (`reverse-pid<PID>-<Unix time>` beside the bundle) and the two commands, `process-export` then `reverse-process`. Start runs them as one job. The Jobs page lists each job with its state, step, time taken, folder and output. Cancel stops the job and everything it started. What it wrote so far stays in its folder.

## Threat checks

The Threat checks view lists the kernel checks one row each: system call table, SELinux, hidden processes, modules, permissive SELinux domains, exception vectors and hook tables, and, when ram-map was given a clean kernel, kernel code and kernel page permissions. Each row gives the state in plain words, the number of indicators and the check's detail and caveats. Below them are the process indicators: PID, name, rule, whether the row is an indicator or a label for a known root tool, its strength and what matched. A check that could not run shows "unknown", never zero. The view also says how many process rule checks could not be made.

Each result is an indicator to look into, not proof. A rooted test phone is expected to trigger some, and known root tools are labelled. The capture went through the phone's own kernel, which a rootkit could have changed.

A check that names an address shows it in an Address column, with three buttons: "Go to" opens Raw data at that address, "Disassemble here" decodes 256 bytes from it, and "Export for Ghidra/IDA" fills in the export row. These are kernel virtual addresses, and the viewer places them in the image only with the kernel's `kimage_voffset` from the RAM map, which holds only inside the kernel image. An address outside the recorded kernel image bounds is refused with "outside the kernel image". Without bounds the address is placed with a caution, and without `kimage_voffset` it cannot be placed.

## Kernel code

When ram-map was given a clean kernel of the same build, the Kernel code view lists each run of kernel code that differs: not explained, a possible inline hook, or not compared. An inline hook is a small change to kernel code that sends it somewhere else. Possible inline hooks come first. Each row shows the result, symbol and offset, length, address, Shape and the Python tool's note.

Selecting a row shows three columns side by side: the clean file's words, the predicted words (the clean words with relocations applied) and the RAM words, each decoded as instructions. A word where RAM differs from the prediction is marked "RAM differs" and coloured. At most 64 bytes of each column are shown. The 8-byte literal after a literal jump is labelled "literal: jump target 0x..." instead of being decoded. Other data words are still decoded as if they were instructions, so they must not be read as code. "Go to in Raw data", "Disassemble here", "Export for Ghidra/IDA" and "Go to hook target" work as in Threat checks.

The Shape column shows a hook shape with its target, or a change shape such as "pointer authentication removed (NOP where the clean kernel has PACIASP)". Pointer authentication is a processor feature that protects return addresses, and NOP is an instruction that does nothing. Such a change is not explained by the kernel's own records and weakens the protection there. It does not say who made it.

A possible inline hook is a shape of the bytes, not proof that anything hooked the kernel. Unknown and not explained results are expected wherever a boot-time mechanism that changes kernel code (alternatives, jump labels, dynamic SCS, ftrace, kprobes and hypervisor relocations) cannot be read from the capture. The viewer adds no judgement of its own.

### Changed code pages in processes

"Changed code pages in processes" lists each private copy of file code in a process, from `code-pages.csv`. Selecting a row shows up to 256 bytes of RAM around the first difference (After (RAM)) beside the same bytes of the pulled file or of the Zygote's page (Before). arm64 words are decoded as instructions. x86_64 pages are shown as hex only, because the viewer has no x86 decoder. When there is nothing to compare with, Before reads "(none)" with the reason. On an emulator capture, or one of unknown kind, a page whose bytes look like PC data is withheld with the note "Before: withheld: looks like PC data (emulator capture)." A phone capture is shown in full.

### Kernel page permissions

"Kernel page permissions" lists what ram-map read from the kernel's own page tables. Each row shows its state (writable and executable, differs from the clean build, as expected, not compared, unknown), virtual range, physical address, the clean build's section, the permissions that section predicts (Expected), the permissions found (Found) and the reason. You can narrow the list to one state or by text. A row is an indicator to investigate or a record of what was read, never proof.

## Hook triage

The Hook triage page opens a folder written by `reverse-hook` (type or browse to the folder, then Open). It needs no bundle. Every file the folder names is first checked against `SHA256SUMS`. A missing, unlisted, changed or oversized file refuses the whole folder with the reason in the status bar.

For the chosen hook the page shows the whole function in the three columns (clean, predicted and RAM), with virtual and physical addresses. Below it, each hop of the chain from the hook's target is listed, with the owner the Python tool named and how the chain ended. Without a clean kernel the clean and predicted columns read "(not read)". The page does not say who placed a hook or what the target code does.

## Process triage

The Process triage page opens a folder written by `reverse-process`, either from Open triage in the Jobs panel or by typing or browsing to the folder. Every file is checked against `SHA256SUMS` first, and a changed or unlisted file refuses the folder.

The page shows the process, its export, the image and the capture's kind (emulator, phone or unknown, with why). Then come six tables, one at a time: code objects, sensitive API references, indicator file matches, references, strings and what was not analysed, with a text filter. Every row is an indicator to investigate, not a verdict, and a reference is not a call. Nothing can be concluded from a table with no rows.

### The handover to Ghidra and JADX

Ghidra and JADX are free reverse-engineering programs you install yourself. Ghidra reads native code (ELF files) and JADX reads Android app code (DEX files).

"Hand over to Ghidra or JADX" lists each code object that can be handed over, each with a "Hand over to ..." button. It is off, with the reason, when the process export is not beside the triage folder, the command-line program is not found or the job folder exists. Pressing it shows the plan first: the tool, the new folder (`jobs/<tool>-<address>-<Unix time>`) and the command. Start runs `reverse-handover`, which copies the object, starts the tool on the copy and records the run (see [reverse-tools and reverse-handover](using-the-command-line.md#reverse-handover)). Cancel in Jobs stops it, and its `job.json` then stays at "running". I have tried the handover on synthetic objects and on one capture from a test phone, but not on an emulator capture.

"Handover results beside each object" shows what each job recorded: the tool, its version and SHA-256, the state, the input copy's SHA-256 and whether it was unchanged, the times, the exit code and the image's SHA-256. For a Ghidra job it adds the functions, imports and API names in strings, at most 500 rows of each. Files are checked against the job's `SHA256SUMS` first. "Reload handover results" reads the folders again. A name is Ghidra's label for the bytes, and an API name in a string is not a call.

### External tools

The External tools page keeps the paths of Ghidra's `support/analyzeHeadless`, JADX's `bin/jadx` and Java's `bin/java`. Type a path and press Save, which runs `reverse-tools --set` and checks every tool. Check alone runs `reverse-tools --check`. The page shows for each tool whether the file is there, its version and its SHA-256. Nothing is started from this page.

## Compare runs

The Compare runs page opens a folder written by `compare-runs` (type or browse to the folder, then Open). It needs no bundle. Every file is checked against `SHA256SUMS` first.

The page shows the two runs, whether each run record field is the same, differs or was not recorded, each run's "read this first" warnings and capture trust state (lines starting "First run:" or "Second run:"), then the differences as one filterable table. A difference is a difference between two readings. The page does not say what happened between them or why. This page has been tested on hand-built folders only.

## Channels

The Channels page opens a folder written by `channels`. It needs no bundle. `channels.json` is checked against `SHA256SUMS` first.

The page shows the image, whether it was unchanged by the run, the state of each part (shared objects, socket pairs and Binder, Android's main way for apps to talk to each other), the folder's warnings and notes, and how many processes with open files are in no edge. A part that was not read says why. Below is one filterable table, one row per edge: a process holds a reference to an object, or has the same object open as another process. A channel that exists is not a sign that anything passed through it, and an owner the records do not name is unknown. This page has been tested with hand-built folders only.

## The memory views

The Memory map page has three tabs: Page runs, Where the memory went and Page explorer.

- Where the memory went is a treemap: one rectangle per owner group, sized by its bytes. The groups are owners the kernel's own records name: each process, memory more than one process maps, the file cache and shared memory, compressed swap, the kernel, reserved or offline pages and free memory. Pages the records do not explain are their own group, "not explained". Groups are owners, not kinds of data: a page that holds an SMS is not "message memory". Pointing at a rectangle gives its size and the candidates in it, for example "process 4242 com.android.messaging: 24.0 KiB, 2 sms candidates". That does not show which app wrote them. The layout code is in [memview.rs](../../viewer/src/memview.rs).
- Page explorer starts from a map of squares in address order, so the whole RAM map fits in at most 320. Clicking a square opens its pages as a grid coloured by what the kernel used each page for. Clicking a cell shows the page: its physical address, offset in the image, use, owner group, the kernel's record, the candidates in it and its bytes in hex.
- The views are linked. Choosing a group lights up its pages and shades each square by how much of it the group holds, with the total in words.

Every page is labelled, including the ones marked "not explained". The run report has the same grouping as a table. These views have been tested on synthetic page runs only.

## The Map view

The Map view shows every location candidate as a pin, one shape and colour per kind of record, with north up. Kinds can be switched off with the checkboxes. Clicking a pin shows the provider, the time (UTC, when recorded), the kind of memory that held it, the physical address and an "Open in Google Maps" link. A pin is a candidate position, not proof the phone was at that place, or when.

Privacy of the maps:

- The "Open in Google Maps" link opens your browser at that one pin's coordinates, only when you click it.
- "Write a street map page and open it" writes `viewer-map.html` beside the bundle only when you ask for it, and the page stays on your PC. When the page is opened it fetches OpenStreetMap map pictures for the area it shows, which tells OpenStreetMap that area.
- Apart from that page and the Google Maps link, the viewer never touches the network.

## Images & media

This view lists pictures carved from memory, image files listed in a phone storage run, and image paths found in RAM. Carving means finding a file inside memory by its known start and end markers. Each complete PNG or JPEG carved is listed as "Carved from memory", with its address, size, SHA-256, the saved file (with an "Open picture" button) and whether that file still matches its recorded SHA-256. A carved picture passed structure checks, and it may be a thumbnail or a cached copy. Truncated pictures are not listed, but the count beside the page's name includes them.

## Passwords & logins

This view shows passwords, PINs, tokens and user names from the keyboard finder and from phone storage, only when you choose to show them. Beside each value is what was recorded with it: a Wi-Fi network or site from the same record, or the app whose memory held it. Text found close to a RAM value is shown as "Text near it in memory". It is only what sat close by, not proof of what the value is for.

## Rebuild in emulator

The `Rebuild in emulator` item under Combined says what the rebuild does and whether the open bundle can be rebuilt. Only a bundle in a combined folder, with `combined.json` beside it, can be. `Preview commands (dry run)` lists every command and creates nothing. `Start rebuild...` asks first, then runs `unbreakableforensics rebuild` and shows its output. The Overview of a combined bundle also has a "Rebuild phone in emulator..." button. See the [phone guide](reading-files-from-phone-storage.md#rebuild-in-an-emulator).

## Searching the image

The Search view looks for:

- ASCII text, with or without ignoring case
- UTF-16LE text, the form Java and Android apps keep strings in
- hex bytes, with `??` for any byte, for example `FF D8 FF ??`
- a regular expression (a text pattern) over the bytes.

The search can cover the whole image, one memory label, one process's anonymous pages or one LiME range. Each match shows its file offset, physical address, memory label and page owner. A match never joins two LiME ranges. "Export CSV" writes the matches with the image and bundle hashes and the query.

## Raw data

<img src="images/viewer-2-hex.png" alt="The Raw data view opened at a search finding, with numbered callouts">

| No. | Part | What it shows |
|---|---|---|
| 1 | The finding | The selected finding in the details panel, with its value and its place. |
| 2 | Its bytes | The finding's bytes highlighted in the hex and the text column. |
| 3 | Where it is | The file offset and the physical address of the cursor, and the findings on this page. |
| 4 | Data inspector | The bytes at the cursor read as numbers, a time, UTF-8, UTF-16LE and GSM 7-bit text. |
| 5 | Export for Ghidra or IDA | Described under [Export for Ghidra or IDA](#export-for-ghidra-or-ida). |

The picture was opened with `ufviewer viewer.sqlite synthetic-64.lime --at 2957133 --len 39`. In general, `ufviewer BUNDLE IMAGE --at OFFSET [--len N]` opens the Raw data view at that file offset (hexadecimal with 0x, or decimal) with N bytes highlighted. The main window and the run report use this command to open a finding's bytes.

The view shows 16 bytes a line, 64 KiB at a time. You can go to a file offset or a physical address, and step to the next or previous header or footer of a common file type such as JPEG or PNG. `< Prev 64 KiB`, `Next 64 KiB >`, the position slider and the `LiME range` list move through the file. Ctrl+F opens a find bar. Enter finds the next match and Shift+Enter the previous one. Every byte is shown here, whatever the findings filters.

### Export for Ghidra or IDA

A row in the Raw data view exports a range of the image for study in Ghidra or IDA. Give a start and a length, or press "Use cursor", and choose a folder. The export goes into a new folder named for the range, and an existing folder is never overwritten. It holds:

- `region.bin`: the exact bytes from the image.
- `region.json`: the image's name and SHA-256, the start address and whether it is physical or virtual, the length, the region's SHA-256, the viewer version and the time.
- `ghidra-symbols.txt` and `ida-symbols.idc`: kernel symbol names for Ghidra and IDA.

Symbols (names of kernel functions and data) come only from a `kallsyms` file beside the image, as `acquire lemon --profile-inputs` saves it. A physical export has no symbols, and a virtual export works only within the page of the selected finding. A range that crosses a gap in the capture or runs past the end of the file is refused, because leaving bytes out or filling them would put later bytes at the wrong address. Raw images cannot be exported. The exported files have not yet been opened in a real copy of Ghidra or IDA.

### Disassembly

"Disassemble" on the same row shows the chosen range (up to 64 KiB) as arm64 instructions with its addresses and words.

- Branch and address targets are worked out where the virtual address is known, and named from the `kallsyms` file beside the image only.
- A word that is not a valid instruction is shown as `.word` with a note, never hidden.
- Decoding stops at a gap in the capture.
- The pair `LDR X17, #8` and `BR X17` is marked as an absolute jump through a literal, a shape inline hooks use (for example APatch's KernelPatch). It is a shape, not a verdict.
- System registers and named operations are shown by name, checked against Linux 6.1 and LLVM 18.

The decoder is the yaxpeax-arm crate, with some instructions formatted by the viewer itself because the crate gets them wrong. The first line of every listing warns that some reserved encodings can show as instructions, so data must not be read as code from the listing alone. The decoder has been cross-checked against llvm-objdump 18.1.3.
