# Using the window app (the main program)

What this guide is for: I show here how to use the Unbreakable Forensics window, the main program, to analyse a copy of a phone's memory (a RAM image) step by step. Read it if you prefer buttons and screens to typing commands.

This guide describes version 6.1.2.

Limits, before anything else. Unbreakable Forensics is a research prototype and my final-year project. It is not validated or accredited for casework. A finding is a clue to check, not proof, and a run with no findings does not prove a phone is clean. The tool looks for signs, including signs of hidden malware, but it cannot show that a phone has none. Its own capture works only on rooted phones and on emulators and uses no exploits, so it cannot get into a locked or unrooted phone. Every picture in this guide was taken on synthetic (made-up) images made by the tool's own generator, or with stand-in devices and a stand-in capture folder. No picture shows a real phone, an emulator or anything from my PC.

The window (`unbreakableforensics-gui`, or the Start menu shortcut after installing) is a front end for the same commands described in [the command-line guide](using-the-command-line.md). It runs each command as a separate program, shows its progress and writes everything into a new run folder. It never overwrites an earlier run and never writes to the image.

## Setting up a run

![Setup side of the window, with numbered callouts](images/gui-1-setup.png)

| No. | Control | What it does |
|---|---|---|
| 1 | Source | Process existing image (shown) analyses an image already on disk. No device command runs on this route. Redo earlier capture and Capture device RAM are described in [Capture now, process later](#capture-now-process-later) and [Capturing from a device](#capturing-from-a-device). Capture device image and Combined full scan are in [Phone storage](#phone-storage). |
| 2 | Image file | Path to the image. Paths with spaces are fine. |
| 3 | Check | Reads the headers only and fills in 5. Nothing is hashed yet. |
| 4 | Format | `auto` detects LiME, the usual Android memory image format. Choose `padded` or `raw` for flat files. Raw base (hex) is the address of the first byte of a raw image. |
| 5 | Image details | Size, layout and number of ranges, from Check. |
| 6 | Case reference | Used in the run folder name and the report title. |
| 7 | Output folder | Each run gets a new folder `<case>-<date>-<time>Z` inside it, named in UTC. A folder that does not exist yet is created when I press Start, and Preflight says so. A path under a file is refused. |
| 8 | Examiner and Exhibit | Optional. On the device route they reach `acquisition.json`, the case log and the run report. |
| 9 | Optional finders | One tick box for each finder, all ticked by default, with All and None. A finder is a step that looks for one kind of item, such as SMS messages or Wi-Fi networks. |
| 10 | Pattern scan, sensitive values, lenient | The built-in pattern scan adds the `scan` step, which writes the values it matched. Write sensitive values adds `--show-values` and `--show-paths`. It is off by default, so only counts and addresses are written. The lenient box reads a truncated or damaged LiME image as far as possible, and the choice is recorded. Further down are the known test message and values, the emulator box, the clean kernel and the indicator file. |
| 11 | Preflight | Checks the image, the output folder and free space, and lists the steps without running anything. The list (the Preflight review) is at the bottom of the setup column and is not in the picture. |
| 12 | Start | Runs the steps. Enabled only after a preflight that passed. While it is greyed out a note beside it says why: "Run Preflight first", "Preflight found a problem" or "A run is in progress". |
| 13 | Reduce motion | Stops the animation. It follows the system setting by default. |
| 14 | Memory map | Laid out as soon as Check succeeds: one square for each part of the image. See [The memory map](#the-memory-map). |

The optional finders are SMS messages, Wi-Fi networks, Bluetooth devices, Cell towers, Keyboard and logins, Locations, Searches and URLs, Camera and photos, App databases (SQLite), Messaging apps and Email artefacts. The steps run in this order: `info --hash`, `quality`, `survey`, each ticked finder, `scan` if ticked, `profile`, then `ram-map` and the Java objects step only if the kernel profile passed, and the run report last. Each step writes into its own numbered folder.

Preflight and Start stay at the bottom while the settings scroll. On a window less than 900 pixels high the animation strip and step dots are hidden and the live log starts closed. On a window less than 1200 pixels wide the memory map is hidden until "Show memory map" is ticked.

### Emulator captures

An Android emulator runs on a PC, and some of the PC's data can reach its memory: copied text (clipboard sharing), the adb key, the graphics card name, Windows paths and files dragged in. That data is not about the phone. Section 3 has the box "This is an emulator capture (hide results that look like data from this PC)". Its information badge says:

> This is an emulator capture. An emulator on your PC can pick up data from the PC, such as text you copied (clipboard sharing), the adb key, the graphics card name and file paths. Every clipboard result is hidden, and so are other results that look like PC data. Turn clipboard sharing off before capturing an emulator.

A capture is also treated as an emulator's when the device's adb name starts with `emulator-`, or when its `acquisition.json` says so (for example `ro.kernel.qemu` is 1). If nothing says either way, nothing is hidden unless I tick the box. A phone capture is shown in full.

For an emulator capture the Run summary shows the notice and the reason, and the Findings tab, the run report and the viewer bundle leave out the hidden rows and say how many, for example "3 clipboard results hidden: on an emulator they may be text copied on the PC". The finders' own CSV and JSON files are not changed, so they still hold every row and should not be shared. The guard reads text only (see `report` in the [command-line guide](using-the-command-line.md#report)), so turning clipboard sharing off before the capture is still the first protection.

## During and after a run

![Run side of the window after a completed run, with numbered callouts](images/gui-2-run.png)

| No. | Control | What it does |
|---|---|---|
| 1 | State line | Idle, Preflight passed, Running, Completed, Cancelled or Failed, with the step in progress underneath. |
| 2 | Track and step pips | The minotaur runs while a step is working. The pips show each step (green finished, amber running, red failed) with "Step N of M". Decoration only. |
| 3 | Progress bar | Moves with the steps and each step's own progress output. |
| 4 | Cancel | Stops the current step and lets its clean-up run. Force stop appears if a step does not stop in time and ends it at once, without clean-up. Both are recorded in `gui-run.json`. |
| 5 | Open in viewer | Opens the evidence viewer on this run, making a viewer bundle first if needed (the image is not read). It is off while a run is going. See the [viewer guide](looking-at-results-in-the-viewer.md). |
| 6 | Open folder | Opens the run folder. |
| 7 | Open report and report choice | Opens the report chosen in the list beside it: the run report first, then the survey, pattern search, kernel profile and RAM map reports, as far as each was written. |
| 8 | Step table | One row per step with its status and any reason or note the step recorded. On this synthetic image there is no kernel, so the kernel profile is "Not available" and the RAM map and the Java objects step do not run. |
| 9 | Memory map | Filled in as the survey reads the image. See below. |
| 10 | Map colours and key | Content, Kernel use or Findings, and the Key. |
| 11 | Results tabs | Run summary (shown), Findings and Processes. |
| 12 | Live log | "Show live log" opens each command's own output as it runs. |

### The memory map

![Memory map after a run on a 64 MiB synthetic image, coloured by Findings, with the details window of the first square open](images/gui-7-map.png)

The memory map reads nothing new from the image. It uses the image's range headers and the files the steps have already written.

| No. | Part | What it shows |
|---|---|---|
| 1 | Squares | The whole image, in order, in at most 320 squares. Read squares turn grey while the survey runs. When it finishes, each square takes the class that covers most of its pages, with a small mark inside so that colour is not the only cue. An amber ring means the square holds an SMS-DELIVER candidate (a possible received text message) or a pattern hit. |
| 2 | Words | What the run is doing now (for example "Survey: read 65 of 98 squares"). Hovering over a square shows its addresses and main class here. |
| 3 | Content, Kernel use or Findings | Content colours by the survey's page classes. Kernel use, available after the RAM map, colours by what the kernel's own records say the pages were used for: free, file cache, process memory, compressed swap, kernel, or reserved and other. Findings, available after any finder, colours by the kind of candidate that occurs most in each square. |
| 4 | Key | Opens the list of colours and marks. |
| 5 | Square details | Opens when you click a square: its address range, page classes, file signatures, candidates and, after the RAM map, its kernel page classes. |
| 6 | Hex view | Asks first, because the bytes can include personal data, then shows 256 bytes from the square's first candidate or hit, or from its start. Nothing is written to the run folder. |

The colours summarise page counts from fixed rules and from the kernel's records. They do not show what a person did, and an SMS candidate is a structural match, not proof that a message was received.

### Findings tab

The Result type list picks the candidate table of any finder that completed, including Java objects. The Filter box narrows the rows as I type, and Clear empties it. No value is shown until a type is chosen, because values can include private data. The table shows the first 200 rows of the run's CSV file. A row is a candidate, not proof of an event.

Double-clicking a row, or selecting it and pressing Enter, shows the raw bytes the finding came from, so I can check it myself. When the evidence viewer is installed it opens at the row's file offset with the bytes highlighted (see the [viewer guide](looking-at-results-in-the-viewer.md#raw-data)). Without the viewer a read-only hex panel opens with about 512 bytes around the offset. For Qualcomm ramdump sets, AVML and compressed kdump images the offset is in the decoded data, not in the file, so the window says it cannot show the bytes.

![Findings tab showing the SMS candidates of the synthetic SMS fixture](images/gui-3-sms.png)

The numbers and names in this picture are planted test values from the synthetic SMS test image (`synth --sms`).

![A search candidate in the Findings tab, and the read-only hex panel it opens when the viewer is not installed](images/gui-9-finding-hex.png)

| No. | Part | What it shows |
|---|---|---|
| 1 | The chosen row | Double-click it, or select it and press Enter. |
| 2 | Where it is | The file offset in hexadecimal and decimal, the number of bytes highlighted, the physical address and page, the LiME range and the CSV file the row came from. |
| 3 | The finding's bytes | Highlighted in the hex and in the text column. Only these bytes and those around them are read. |

Two rules apply to every SMS candidate. A candidate passes structural checks, which is not proof that this phone received the message. SMS-DELIVER means received, and the service centre is the network relay, never the sender or the recipient.

### A worked example

Anyone can repeat this, because the synthetic image is the same every time it is built.

1. In the command line from the Start menu, run `unbreakableforensics synth demo\sms.lime --sms`. This builds the image and a manifest, `demo\sms.lime.manifest.json`, that lists what was planted. One planted item is a received text message at address `0x48002200`, from the made-up number +447700900123, with the text "Meet at the Riverside cafe 14:30 ref LR-QAG6XG".
2. In the window, choose "Process existing image", pick `demo\sms.lime`, give a case reference and an output folder, press Preflight and then Start.
3. When the run has finished, choose the SMS candidates in the Findings tab. The first row is the planted message, at address `0x48002200`, file offset 270912 (`0x42240`).
4. Double-click the row. The bytes start with `07 91 44 77 00 09 00 00`, the service centre's number, followed by `04 0c 91 44 77 00 09 10 32`, the start of the message with the sender's number, and then the packed text.

What this proves: these bytes, at this place in the image, have the exact structure of a received SMS message with this sender, time and text, and the decoding can be checked by hand from the bytes. What it does not prove: that the phone received the message, when, or which app held it. The same message can sit in several places in memory, and the service centre's number is inferred, so it can be wrong.

### Processes tab

This tab fills only when `ram-map` completed on a supported kernel: Linux 6.1 or 5.15, on x86_64 or arm64. Linux 5.15 and 48-bit arm64 addresses have been checked on synthetic kernels only. Otherwise it says "No process table: the RAM map was not available or did not complete."

### Run report

The last step of every run is the run report, in its own `NN-report` folder. It is built from what the other steps wrote and never reads the image again. "Open report" lists it first.

There is one full report and no redacted copy. Everything recovered from the phone is shown in full, including messages, phone numbers, SIM identifiers, Wi-Fi names, locations, clipboard text and passwords. The list shown before Start says so. Full reports stay on my PC, and only reports made from synthetic images are shown to anyone else. On an emulator capture the hidden results stay hidden.

What the report holds:

- The header line "Research prototype. Not validated for casework." and a "Read this first" box when the RAM map records a limit, such as a partial capture or processes the hidden process check could not explain. The window's Run summary lists the same sentences.
- Fact cards, a small memory map, and "What the tool worked out": numbered findings in plain words, each saying what it is based on, how strong that is and what it does not show.
- "How believable the candidates are", which sorts candidates as believable, uncertain or unlikely, with a "Show" filter, and "Apps in memory".
- A "Phone" panel with the model, build, serial number and SIM values the capture read, and whether each SIM value is in the candidates.
- Every SMS candidate in full, with the inferred service-centre number labelled separately. Copies are grouped only when their message bytes are identical. Counts are occurrences, and many occurrences are not many deliveries.
- A check against the Known test message and Known test values fields: found exactly, found in part, found with a different letter case, or not found. A match is never called verified receipt.
- For every finding, its file offset and a command to copy, `ufviewer viewer.sqlite memory.lime --at OFFSET --len N`, which opens the viewer at those bytes when the run's own bundle and image paths are put in.
- Readable values first in each table, with unreadable values in a closed list underneath, a "What it says" column, and "Connections between findings". Values recorded together are not proof they belong together.
- "SMS conversations", when the App database step finds rows of Android's own SMS table, each marked sent, received, draft, failed or queued as Android recorded it.
- Wi-Fi networks, with what was found for each name. None of this proves the phone connected to a network at a given time.
- "Every position recorded" with a "When and where" list. "Show a street map here" loads an OpenStreetMap map only when selected.
- "Pictures carved from memory", when the camera step is ticked: complete PNG and structure-complete JPEG pictures as thumbnails. Structure-complete means the JPEG's markers read through to the end, not that its pages were next to each other in the original file.
- "Java objects in app memory" and "Messages by app", from the Java objects step.
- After a completed RAM map, a "Page owner (not validated)" column and "Where the findings are held". This is the kernel's record of who held the page, not proof of which app wrote the bytes.
- Every limitation, gathered at the end.

The report folder also has `report.html`, `explained.html` and `locations.html`, linked at the top of the report and as sensitive as it. If the report step fails, the run is marked "Completed with warnings", not failed. For a run made by an earlier version, run `unbreakableforensics report` on its folder (see the [command-line guide](using-the-command-line.md#report)).

## Phone storage

The window can also copy app files from a rooted phone's storage and set them beside a RAM run in one combined report. See the [phone storage guide](reading-files-from-phone-storage.md), which also says what has been tested.

- Source "Capture device image" collects phone storage over adb with root, with no RAM image. The window asks first, then copies app files from the chosen phone into a new `phone-<date>-<time>` folder in the output folder and reads them.
- Source "Combined full scan (RAM + phone storage + report)" captures RAM first, then runs the RAM analysis and the phone storage collection side by side and builds the combined report. On the device route the tick box "Collect phone storage in parallel and build combined report" does the same. If a phone step fails, the RAM analysis still runs.

Section "4. Combine and archive tools" has two buttons, each running one command with its own record and logs:

| Button | What it does |
|---|---|
| Process phone archive | Asks for a `.tar` or `.tar.gz` file (Cancel, then a folder) and runs `phone-process` into a new `phone-<date>-<time>` folder in the output folder. |
| Make combined report | Asks for a RAM run, uses its own phone run or asks for one, then runs `combine` into `combined-<date>-<time>` in the RAM run. |

To rebuild a phone in an emulator, open the combined report in the viewer and use its "Rebuild phone in emulator..." button. The buttons are greyed out while a run is going.

## Capturing from a device

![Device route with stand-in devices, with numbered callouts](images/gui-6-device.png)

| No. | Control | What it does |
|---|---|---|
| 1 | Capture device RAM | Switches to the device route. The capture uses LEMON, a small program that reads a rooted phone's memory. |
| 2 | Refresh devices | Asks adb (Android's debugging tool) on this PC for the device list. It sends nothing to a device. |
| 3 | How to connect a phone | Shows the steps for what adb sees: how to turn on Developer options and USB debugging, how to accept the prompt on the phone, or how to reconnect. While no device is ready the list refreshes every 4 seconds for up to 10 minutes. Only the person holding the phone can turn USB debugging on, and the tool cannot. |
| 4 | Device list | Serial, model and state. Only the selected device is ever used, and an unauthorised device cannot be chosen. The two devices in the picture are stand-ins. |
| 5 | Check requirements | Asks before each command it sends, then shows kernel version, root, memory size and the battery. It warns when the kernel is not Linux 6.1 or 5.15 on x86_64 or arm64, because the RAM map will refuse it and the process list will be missing. A low battery not on power is a warning, never a block. |
| 6 | Requirement results | What Check requirements found. Passing it does not show that LEMON will work on this device. |
| 7 | LEMON binary and transfer mode | Described below the table. |
| 8 | Capture pipeline | The tick boxes described below the table. |
| - | Clean kernel, Indicator file | Optional fields in section 3, not in the picture. A clean kernel of the same build (vmlinux, Image or boot.img) lets the RAM map compare the kernel code. An indicator file is described in the [spyware signs guide](checking-for-known-spyware-signs.md). |

The settings below these:

- LEMON binary. If it is left empty, Check requirements fills in the copy the setup wizard installed, after checking its hash.
- Transfer mode. "Network stream" sends the memory to this PC over USB without writing it on the phone. "Device disk" writes it to the phone's storage first, then pulls it.
- "Collect kernel profile inputs (kallsyms and BTF)" reads the kernel's symbol and structure information during capture, so the RAM map can read kernel structures.
- `Capture only (skip analysis; process later)`, see [Capture now, process later](#capture-now-process-later).
- "Measuring layer (acquisition log and memory counters)" hashes the image in 16 MiB chunks as it arrives, into `acquisition_log.jsonl`, and reads the phone's memory counters before and after.
- `Second pass (sample the pages again; twice the time)` runs LEMON a second time and hashes a sample of pages, which gives an upper bound on what changed during the capture. It needs network mode.

The measuring layer and the second pass have been tested with a stand-in device only. Keyed or signed logs and captures from a temporary boot are set on the command line, see the [command-line guide](using-the-command-line.md).

Safeguards on the device route:

- Every command sent to the device is confirmed first and recorded. Only capture a device you are authorised to examine.
- Start stays off until Check requirements has been run for the selected device.
- The capture refuses before LEMON is copied when the image would not fit on this PC or, in disk mode, on the phone.
- A capture that is cancelled or fails records the reason. A capture whose saved file differs from the stream as it arrived is marked incomplete, and the window asks before analysing it ("Analyse incomplete (lenient)...").
- The run folder gets its own `case_log.jsonl`, which ties the step logs into one chain that `log verify` checks.

## Capture now, process later

The capture and the processing are two stages, each with its own result in `gui-run.json`. A failed analysis step marks the processing as failed, never the capture, for example "Capture: Completed. Processing: Failed.".

![Earlier capture route on a synthetic stand-in capture folder, with numbered callouts](images/gui-8-process.png)

| No. | Control | What it does |
|---|---|---|
| 1 | Redo earlier capture | Switches to processing a capture made earlier. |
| 2 | Case folder | The capture's run folder, the one holding `01-capture`. |
| 3 | Check | Reads `acquisition.json` and `memory.lime.sha256` only. Nothing is hashed yet. |
| 4 | Folder details | Case, image size, recorded SHA-256, whether the hash file matches, and the kernel profile inputs saved with the capture. |
| 5 | Case and output | Greyed out: the case reference comes from the capture's folder, and the results go to a new `processing-<date>-<time>` folder inside it. |
| 6 | Preflight and Start | Preflight lists the new folder and the steps, starting with a re-check of the image. |

- Tick `Capture only (skip analysis; process later)` on the device route to stop once the capture has passed its check. The phone is then only needed for the capture.
- To analyse it, choose "Redo earlier capture" and pick the capture's run folder.
- Start first hashes the image again and compares it with the recorded hashes. If either differs, nothing is analysed.
- Nothing in `01-capture` or an earlier `processing-...` folder is written, so a capture can be processed again with a newer version as often as needed.

## Files in a run folder

| File | From |
|---|---|
| `gui-run.json` | the window: steps, options, versions, timings, cancel or force stop, and the results of the capture and the processing |
| `processing-<date>-<time>/` | a later processing of the same capture |
| `case_log.jsonl` | each command's own log in its step folder, and one for the whole run |
| `gui-run-log.txt` | the live log |
| `logs/` | each step's standard output and error |
| `01-info`, `02-quality`, ... | one folder per step, holding that command's outputs |
| `NN-camera/pictures` | the pictures carved from memory, when the camera step is ticked |
| `NN-java` | the Java objects step: clipboard and notification records, the keyboard's text copies, target fields and messages by app (see `java-objects` in the [command-line guide](using-the-command-line.md)) |
| `NN-report` | the run report: `run-report.html` and `report.json` |
| `viewer-<date>-<time>` | the viewer bundle, `viewer.sqlite`, and its SHA-256 |

## Taskbar icon on Windows

The window and the installer's shortcuts set the same Windows application identity, so that the taskbar can show the minotaur icon rather than the Python one.

## Check for updates

"Check for updates" runs only when I click it. The window never checks on its own. It asks GitHub's public API for the latest published release of the public repository, `FerdiaMcAnespy/unbreakable-forensics`, at https://api.github.com/repos/FerdiaMcAnespy/unbreakable-forensics/releases/latest. It needs no GitHub login, sends only a fixed User-Agent, `UnbreakableForensics-update-check`, and nothing about the user, the PC or any data. It waits at most 10 seconds.

A draft or a pre-release is never offered. An update is offered only when the release's version number is higher than the installed one and the release carries a setup wizard and a `SHA256SUMS` file. When the check cannot be made, it says "Could not check for updates. Your copy still works. Check the releases page by hand." and offers to open https://github.com/FerdiaMcAnespy/unbreakable-forensics/releases.

The download fetches only the release's `SHA256SUMS` and its setup wizard, from that repository's own release downloads. The setup wizard's SHA-256 is checked against `SHA256SUMS` before it is used. If the hash is missing or does not match, the window refuses to run it. Otherwise it says whether Windows reports a digital signature, for information only, and asks before running the setup wizard. The update check has been tested with stand-ins for the network only.
