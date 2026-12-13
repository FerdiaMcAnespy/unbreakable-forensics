# Checking for known spyware signs (indicator files)

What this guide is for: an indicator file is a list, published by security researchers, of names and addresses seen in known spyware or attacks. In this guide I show how I give such a file to the tool so that it checks whether any of those known signs are in a phone's memory.

This guide describes version 6.1.2.

Limits, before anything else. Unbreakable Forensics is a research prototype and my final-year project. It is not validated or accredited for casework. A match with an indicator file is a lead to investigate, not proof that a phone is compromised. No match does not mean there is no spyware: a list knows only what its authors published, and the tool checks only part of what a list can hold. The tool looks for signs of known malware. It cannot show that a phone is clean. Its own capture works only on rooted phones and on emulators and uses no exploits, so it cannot get into a locked or unrooted phone. Everything here has been tested on synthetic (made-up) images and invented values, and on my two test phones with invented indicator files only. It has never been run with a real indicator list or on real malware.

## What an indicator file is

An indicator file is a list of values that other researchers have published because they were seen in a known piece of malware or a known attack: package names, process names, file names and paths, domain names, IP addresses and file hashes. Each value is an indicator. Matching a list does not look for anything new. It asks whether a value that someone else has already written down is present in what the tool read from the memory image.

The tool never downloads a list and ships none. I download a file myself, from a source whose terms allow it, and give it to the tool with `--indicators FILE`. The option can be repeated to give more than one file. The tool makes no network call of its own, and a test reads the matching code's imports to show that it opens no connection. In the window, the indicator file field in section 3 passes the file to the RAM map step (see the [window guide](using-the-window-app.md#capturing-from-a-device)).

## The accepted format

The tool reads one format: a STIX 2.1 bundle in the subset that the Mobile Verification Toolkit documents. STIX is a standard JSON format for sharing threat information. The standard is the [STIX Version 2.1 OASIS Standard of 10 June 2021](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html). The subset is described in the toolkit's own page on indicator files, [docs.mvt.re/en/latest/iocs/](https://docs.mvt.re/en/latest/iocs/) (source: [iocs.md](https://raw.githubusercontent.com/mvt-project/mvt/main/docs/iocs.md)). A file written for that toolkit, with the extension `.stix2` or `.json`, can be used unchanged.

What the tool accepts:

- The file is JSON, in UTF-8, with `"type": "bundle"` and a list called `objects`.
- From each object of type `indicator` the tool reads its `id`, its `pattern` and its `pattern_type`, which must be `stix`.
- The pattern must be exactly one comparison in square brackets, for example `[domain-name:value='x.example']`. A pattern with more than one comparison, another operator, an escaped quote or an object path the tool does not know is skipped and counted under its own named reason. It is never repaired or guessed.
- The object paths read are `app:id` (a package name), `process:name`, `file:path`, `file:name`, `domain-name:value`, `ipv4-addr:value`, `url:value`, `email-addr:value`, `android-property:name`, `configuration-profile:id`, the file hashes (`file:hashes.md5`, `file:hashes.sha1`, `file:hashes.sha256`) and the app certificate hashes (`app:cert.md5`, `app:cert.sha1`, `app:cert.sha256`). Reading a kind is not the same as checking it. The sections below say which kinds are checked.
- `malware` and `report` objects supply the names of collections, tied to indicators by `relationship` objects of type `indicates` or by a report's `object_refs`. A hit says which collection the file lists the value under, as the file author's claim: "listed in FILE under NAME". An indicator tied to nothing says "no collection named".
- Everything else in the file is ignored. No address in the file is followed or shown as a link.

The file is untrusted input. It is read once and refused by name when it is not a regular file, is larger than 64 MiB, is not UTF-8, is not JSON, is nested too deeply, is not a bundle, holds more than 500,000 objects or holds no usable indicator. An indicator value longer than 2,048 characters, or holding a control character, is skipped. Each kind has its own check, and duplicates are counted once. A file the tool refuses is recorded with its reason and stops nothing else in the run. The output records the file's name (never its folder), its size and its SHA-256.

## Running it

Four commands take part. Each writes into a new output folder and never overwrites an old one. The command options are in the [command-line guide](using-the-command-line.md).

1. The kernel's records, with `ram-map`:

   `unbreakableforensics ram-map --out OUT --indicators FILE IMAGE`

   The tool matches package names, process names, file paths and file names against what the kernel recorded for each process: its name, its short name (`comm`), its program file, its mapped files and its open files. The match is made before any path is withheld for privacy, so a path that `ram-map` does not show without `--show-paths` still matches, and the result says it was withheld.

2. Text in memory, with `app-memory`:

   `unbreakableforensics app-memory --out OUT --indicators FILE IMAGE`

   The tool looks for domain names and IPv4 addresses in each process's writable memory, as plain text and as UTF-16 text. It matches whole names only, without regard to case, so `notexample.org` and `example.org.uk` are not hits for `example.org`. A subdomain of a listed domain is a hit with its own basis, "subdomain of the indicator". A name split across two pages that are next to each other in the process is found whole. Nothing is joined across a page that is missing.

3. One process's memory, with `process-export`:

   `unbreakableforensics process-export --pid PID --out OUT IMAGE`

   When a hit names a process, this writes that process's present pages as plain files, so that its code can be opened in a disassembler such as Ghidra or IDA: `runs/<start>-<end>.bin` for each run of present pages, `pages.csv`, `process.json` and `SHA256SUMS`. The bytes are exactly as captured. A page that is not present is listed and never filled in. It refuses, writing nothing, for a process ID not in the process list, a kernel thread, a page table it cannot read, more than 4 GiB of present pages (raise the limit with `--max-bytes`) and an output folder that already exists. There is no ELF core file. The export is a process's memory in full, so it stays on my PC and is never shared.

   To pick a code run from `process.json`, take the runs whose `region_start` is the start of a region with permissions `r-xp`, largest first. The other runs are data. A code run from a OnePlus 11 export loads in Ghidra 12.2 as a Raw Binary file at its true address (AArch64, little-endian). I did not try IDA.

4. The phone's storage copy, linked to memory, with `combine`:

   `unbreakableforensics combine RAM_RUN PHONE_RUN --indicators FILE`

   PHONE_RUN is the `phone-process` folder (see the [phone storage guide](reading-files-from-phone-storage.md)). On storage, each stored file's phone path is matched for package folders, file paths and file names, and each stored file's bytes are searched for domain names and IPv4 addresses. In memory, the process and open-file tables that `ram-map` wrote are matched with the same file. Each hit is then linked to the other side by equal paths only. It writes `storage-indicators.csv` and `storage-indicators.json` into the combined folder. Rows marked "not read" say what could not be read, for example a database that is not plain SQLite (it may be encrypted) or a memory run with no `ram-map` tables. None of these is counted as clean. Only the app files the phone profile names are in the copy, and stored files are not yet compared with file hash indicators. Shown on synthetic folders only.

Then run `report` and `bundle` as usual. They find the `indicator-matches.json` files in the run folder.

## How to read the outputs

`ram-map --indicators` and `app-memory --indicators` each write `indicator-matches.csv` and `indicator-matches.json` into their own output folders. The JSON records the image's SHA-256 before and after, the tool version, the options, each indicator file's name, size and SHA-256, how many indicators were loaded and skipped, each kind as checked or not checked, and the limits as sentences.

Each hit has:

- the process and its process ID.
- the kind and the listed value.
- the basis. For a package name it is "package folder in a path", "process name" or "differs only in case" (a weaker hit, because Android package names are case-sensitive). For a process name it is "exact" or "truncated" (the kernel keeps 15 bytes of a name, so the rest is unknown). For a path it is "whole path" or "folder the path is inside". For text it is "exact host" or "subdomain of the indicator".
- where it was found: the program file, a mapped file, an open file, the name, or memory (with the region and the addresses of the first and last byte).
- the collection and a note on the basis.
- the strength. A match on a path the kernel recorded is stronger than a match on a name the process chose.

In the run report the hits are in a panel "Indicator file matches", kept apart from the process checks based on the kernel's own records, because one comes from a published list and the other from the kernel, and the two should not be added together. In the viewer the same hits are on the per-process page, under their own heading (see the [viewer guide](looking-at-results-in-the-viewer.md)). The viewer does not read the indicator file.

Every output has one of three states, and they are never mixed:

- No indicator file was given. The report says "No indicator file was given for this run, so no indicator check was made". That is neither a clean result nor a no-hit result.
- A file was given and could not be read. It is said so, with the reason. It is not shown as no hits.
- A file was read and nothing matched. The wording is "No indicator from this file matched what the tool could read. That is not a clean result", followed by the number of kinds not checked, that compressed swap is not read, and, for the text search, the number of pages that were gaps.

On an emulator capture a hit that looks like data from the PC is counted and not shown.

## What a hit means

Every hit carries this wording: "An indicator to investigate, not proof. This value from the indicator file equals a value the tool read from the RAM image. It does not show that the phone is compromised, that the app or process is malware, or that a connection was made."

A text hit adds: "Bytes with this value were in memory this process maps at the capture. That does not show who wrote them, when, or that the name was ever contacted."

In practice:

- A process chooses its own name, and malware can take any name. An innocent app can share a package name, a file name or a domain with a listed one. A match on a name alone is the weakest basis.
- Domain text in memory can come from a browser, a name lookup cache or an advertising or blocklist app. A page that several processes map is reported under each of them: the process is who maps the page, not who wrote to it.
- No hit is tied to another finding because the two are near each other in memory.
- The next step after a match is to export the process and look at it, and to check the collection's source, not to call the phone compromised.

## What no hit means

No hit never means the phone is clean. A list knows only what its authors published. The toolkit's own README says that public indicators are not enough to call a device clean and can miss recent traces ([README](https://raw.githubusercontent.com/mvt-project/mvt/main/README.md)). The capture is also made through the phone's own kernel, which malware could interfere with. Besides that, the tool checks only part of what a list can hold:

- Kinds that are not checked are each counted in the output with the reason, and never counted as no match: file hashes (the tool hashes nothing out of memory), app certificate hashes (not decoded from memory), `url:value` and `email-addr:value` (not built), `android-property:name` (the property area is not read) and `configuration-profile:id` (an iPhone record).
- Text is searched in writable memory only. A name that sits only in an app's read-only code or resources is not found unless the app copied it into its own memory.
- Compressed swap (zram) is not decompressed. A page swapped there is a gap, so text held only there is not found.
- A page that is not present, or that the image does not hold, is a gap. Nothing is joined across it, and the gaps are counted per process.
- Kernel threads have no memory of their own and are not searched.
- An installed app with no running process is not seen. Apps on an adopted storage volume (`/mnt/expand/...`) are not matched.
- The package folder layouts were checked against the Android 14 source (android-14.0.0_r1). The older flat `/data/app/PKG-N` folder was not checked.
- Only domains and IPv4 addresses are searched as text. Names are compared as written: no international domain names in their encoded form, no escaped or split names, no compressed or encrypted text. A domain indicator with no dot is never found.

## Speed and memory

One measurement, on a synthetic memory region and not on a phone image: about 13 MiB of writable memory per second on 64 MiB and on 256 MiB regions, the same time for 12 and for 20,002 indicators, and memory use that follows a window of 16 MiB, not the size of the region. At that speed 1 GiB would take about 80 seconds and 8 GiB about ten minutes. That is an estimate I have not measured on full phone images.

## What has been shown on a real capture

These are results from my two test phones, with invented indicator files only. Counts only.

- Pixel 6a, one capture: a file of invented values that cannot match gave 0 hits on 731 processes. The same file with one ordinary package name and one ordinary process name from the capture added gave 4 rows on 2 processes, for exactly those 2 planted names. `app-memory --indicators` with the first file gave 0 hits in 251 processes and took 654 seconds.
- OnePlus 11, one capture: 0 hits on 931 processes for the file that cannot match, and 5 rows on 2 processes for exactly the 2 planted names. `app-memory --indicators` gave 0 hits in 295 processes and took 1,109 seconds.
- `process-export` ran on one process of each phone.
- The viewer's per-process page has been looked at with synthetic bundles only, not with a real capture.

Not shown: any real indicator list, and any real malware. None has been run. Synthetic, emulator and physical-device results are kept separate.

## Sources

- STIX Version 2.1, OASIS Standard, 10 June 2021: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
- Mobile Verification Toolkit, indicators of compromise: https://docs.mvt.re/en/latest/iocs/ and https://raw.githubusercontent.com/mvt-project/mvt/main/docs/iocs.md
- Mobile Verification Toolkit, README: https://raw.githubusercontent.com/mvt-project/mvt/main/README.md
- Credit for how the format was learned: [CREDITS.md](../../CREDITS.md).
