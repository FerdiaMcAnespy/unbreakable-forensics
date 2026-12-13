"""The process triage.

Over one process export (``process-export``, or ``import-process-dump`` for a single-app dump), following


1. the export is checked: its format and every file's SHA-256 in ``SHA256SUMS``;
2. code objects are found by their magic at the start of each page of each run: a DEX header, an ELF header, and
   the compact DEX, VDEX, OAT and ART containers (listed, ``container_not_supported``, not read);
3. each DEX is read whole, partly or as a header only (reverse/dex.py), and each ELF image through its load
   segments (reverse/elfmem.py);
4. each DEX gives the sensitive API rows (reverse/sensitive_apis.py) and its strings; the strings of every code
   object are matched against indicator files when given (the text matcher of milestone 2.5a);
5. what was not analysed is listed with its reason: containers, executable memory with no file and no header,
   regions whose bytes look compressed or encrypted, pages not present, and DEX files whose names look shortened.

The honesty rules of the design's section 4 hold: every row is an indicator to investigate, never a verdict; not
analysed is not clean; a reference is a reference. Standard library only.
"""

from __future__ import annotations

import bisect
import collections
import hashlib
import json
import math
from pathlib import Path

from ..integrity import hash_file
from . import dex as dex_mod
from . import elfmem, sensitive_apis
from .. import jsonfile

PAGE = 4096
FORMAT = "unbreakableforensics-reverse-triage/1"
EXPORT_FORMAT = "unbreakableforensics-process-export/1"
MAX_OBJECTS = 4096
# places off a page start whose bytes begin with the DEX magic, tried in one triage; a refused header was not
# counted against MAX_OBJECTS, so a run of repeated magic cost about 3 s and 10 MB for each MiB (open item O4)
MAX_DEX_PLACES = 16384
MAX_STRINGS = 500_000
# per code object, so one large object cannot push every other object's rows past MAX_STRINGS
MAX_PER_OBJECT = 50_000
# the run files of one export read into memory together: decision 8's export limit (kernel/procexport.py,
# DEFAULT_MAX_BYTES); an export made with a larger --max-bytes is refused here by name
MAX_EXPORT_BYTES = 4 * 1024 ** 3
# the bytes all DEX objects of one triage may gather together, as a multiple of the export's own bytes
BUDGET_FACTOR = 4
ENTROPY_THRESHOLD = 7.5  # bits per byte over a 4 KiB window, averaged over the region's present windows
CONTAINERS = {b"cdex": "compact DEX", b"vdex": "VDEX", b"oat\n": "OAT", b"art\n": "ART"}
CODE_FILE_ENDINGS = (".apk", ".dex", ".vdex", ".odex", ".oat", ".art", ".jar", ".so")
NOT_CLEAN = ("Nothing can be concluded from the absence of rows: a code object may be partial, packed, loaded at run "
             "time or in a part of memory that was not present.")
VERDICT_WORDS = ("malicious", "malware", "clean", "safe", "benign")


class TriageRefused(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def _load(export: Path) -> tuple[dict, list[tuple[int, Path]]]:
    document_path = export / "process.json"
    if not document_path.is_file():
        raise TriageRefused("export_format_not_supported", f"{export.name} has no process.json")
    try:
        document = jsonfile.loads(document_path.read_bytes().decode("utf-8", "replace"))
    except (ValueError, RecursionError) as error:
        raise TriageRefused("export_format_not_supported", f"process.json is not JSON this tool reads "
                            f"({type(error).__name__})") from None
    if not isinstance(document, dict):
        raise TriageRefused("export_format_not_supported", "process.json is not a JSON object")
    if document.get("format") != EXPORT_FORMAT:
        raise TriageRefused("export_format_not_supported", f"format {document.get('format')!r}")
    sums = export / "SHA256SUMS"
    if not sums.is_file():
        raise TriageRefused("export_hash_mismatch", "no SHA256SUMS")
    for line in sums.read_bytes().decode("utf-8", "replace").splitlines():
        digest, _, name = line.partition("  ")
        if hash_file(_inside(export, name), ("sha256",))["sha256"] != digest:
            raise TriageRefused("export_hash_mismatch", f"{name} does not match SHA256SUMS")
    try:
        runs = [(int(run["start"], 16), _inside(export, run["file"])) for run in document.get("runs", [])]
    except (KeyError, TypeError, ValueError, AttributeError):
        raise TriageRefused("export_format_not_supported", "a run in process.json has no usable start or file") \
            from None
    total = sum(path.stat().st_size for _start, path in runs)
    if total > MAX_EXPORT_BYTES:
        raise TriageRefused("export_too_large", f"the runs hold {total:,} bytes, more than the {MAX_EXPORT_BYTES:,} "
                            "that are read into memory at once")
    return document, sorted(runs)


def _inside(export: Path, name: str) -> Path:
    """The file ``name`` of the export, refused unless it resolves to a file inside the export folder. resolve()
    follows links and Windows junctions on Python 3.10 too, so a junction to another folder is refused here."""
    target = (export / name).resolve()
    if export.resolve() not in target.parents or not target.is_file():
        raise TriageRefused("export_hash_mismatch", f"{name} is not a file of this export")
    return target


def _entropy(window: bytes) -> float:
    if not window:
        return 0.0
    counts = collections.Counter(window)
    total = len(window)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def _gather(read_at, address: int, header: bytes, budget: dict | None = None) -> tuple[bytes, list]:
    """The bytes of a DEX at ``address`` across every run that holds part of it, and the (start, end) offsets that
    are present. Pages that are not present stay zero in the buffer and are never read by the DEX reader."""
    import struct

    size = struct.unpack_from("<I", header, 0x20)[0] if len(header) >= 0x24 else len(header)
    size = max(len(header), min(size, dex_mod.MAX_OBJECT))
    if budget is not None:
        if size > budget["bytes"]:
            raise dex_mod.DexRefused("object_budget", "the DEX objects of this export claim more bytes than "
                                     f"{BUDGET_FACTOR} times the export holds; this one is not gathered")
        budget["bytes"] -= size
    buffer, ranges = bytearray(size), []
    at = 0
    while at < size:
        length = min(PAGE - ((address + at) % PAGE), size - at)
        piece = read_at(address + at, length)
        if piece is not None:
            buffer[at:at + length] = piece
            if ranges and ranges[-1][1] == at:
                ranges[-1] = (ranges[-1][0], at + length)
            else:
                ranges.append((at, at + length))
        at += length
    return bytes(buffer), ranges


def _usable_region(region) -> bool:
    """Whether a region record of process.json has the types the export writes (the file is hostile input)."""
    if not isinstance(region, dict):
        return False
    try:
        int(region.get("start") or "0", 16), int(region.get("end") or "0", 16)
    except (TypeError, ValueError):
        return False
    return (all(isinstance(region.get(key) or "", str) for key in ("permissions", "name", "backing_file"))
            and type(region.get("pages_not_written") or 0) is int)


def triage(export, indicator_files=None) -> dict:
    """The triage document for the process export in folder ``export``."""
    export = Path(export)
    document, runs = _load(export)
    data = {start: path.read_bytes() for start, path in runs}
    run_starts = sorted(data)
    budget = {"bytes": BUDGET_FACTOR * sum(len(blob) for blob in data.values())}
    cut = {"strings": 0, "references": 0}

    def read_at(va: int, length: int):
        place = bisect.bisect_right(run_starts, va) - 1
        if place >= 0:
            start = run_starts[place]
            blob = data[start]
            if va + length <= start + len(blob):
                return blob[va - start:va - start + length]
        return None

    def keep(rows: list, new: list, name: str, address: str) -> None:
        """Add one object's rows within the per-object and overall caps, and say what was left out."""
        room = max(0, min(MAX_PER_OBJECT, MAX_STRINGS - len(rows)))
        rows.extend(new[:room])
        if len(new) > room:
            cut[name] += len(new) - room
            not_analysed.append({"what": address, "reason": f"{len(new) - room:,} {name} not listed: at most "
                                 f"{MAX_PER_OBJECT:,} per object and {MAX_STRINGS:,} in all (row_cap)"})

    listed = document.get("regions")
    listed = listed if isinstance(listed, list) else []
    regions = [r for r in listed if _usable_region(r)]
    objects, apis, references, strings, not_analysed, notes = [], [], [], [], [], []
    if len(regions) < len(listed):
        not_analysed.append({"what": f"{len(listed) - len(regions):,} regions",
                             "reason": "their records in process.json are not what the export writes: left out"})
    stopped = False
    dex_places, dex_stopped_at = 0, None
    for start, blob in data.items():
        if stopped:
            break  # the object cap stops the search over every run, with one note
        # DEX files inside an APK are aligned to 4 bytes, not to pages, so the DEX magic is looked for at every
        # 4-byte offset; ELF images and containers start a mapping, so only page starts are looked at for those.
        candidates = set(range(0, len(blob), PAGE))
        found_at = blob.find(b"dex\n")
        while found_at >= 0 and dex_stopped_at is None:
            if found_at % 4 == 0 and found_at % PAGE:
                if dex_places == MAX_DEX_PLACES:
                    dex_stopped_at = start + found_at
                    break
                candidates.add(found_at)
                dex_places += 1
            found_at = blob.find(b"dex\n", found_at + 1)
        for offset in sorted(candidates):
            head = blob[offset:offset + 8]
            on_page = offset % PAGE == 0
            kind = ("DEX" if dex_mod.is_dex(head) else "ELF" if on_page and elfmem.is_elf(head)
                    else CONTAINERS.get(head[:4]) if on_page else None)
            if kind is None:
                continue
            if kind == "DEX" and not on_page:
                try:
                    dex_mod.read(blob[offset:offset + 0x70 + 0x1000])
                except dex_mod.DexRefused as refused:
                    if refused.code in ("dex_bad_magic", "dex_version_not_supported", "dex_reverse_endian",
                                        "dex_header_size", "dex_count_too_large", "object_too_large"):
                        continue  # text that starts like a DEX header but is not one
            if len(objects) >= MAX_OBJECTS:
                notes.append(f"more than {MAX_OBJECTS:,} code objects: the search stopped at {start + offset:#x}"
                             "; the rest are neither counted nor read (too_many_objects)")
                stopped = True
                break
            address = start + offset
            row = {"address": f"{address:#x}", "kind": kind, "state": "", "detail": ""}
            if kind == "DEX":
                try:
                    found = dex_mod.read(*_gather(read_at, address, blob[offset:offset + 0x70], budget))
                    row["state"] = "whole" if found.whole else "partial"
                    row["detail"] = (f"version {found.version}; {found.present:,} of {found.file_size:,} bytes; "
                                     f"{len(found.classes):,} classes, {len(found.imports):,} imported methods")
                    for api in sensitive_apis.match(found):
                        apis.append(dict(api, object=row["address"]))
                    keep(references, [{"object": row["address"], "class": owner, "member": name}
                                      for owner, name in found.imports], "references", row["address"])
                    keep(strings, [(row["address"], text) for text in found.strings], "strings", row["address"])
                    simple = [c.rsplit("/", 1)[-1].rstrip(";") for c in found.classes]
                    if simple and sum(1 for name in simple if len(name) <= 2) > len(simple) / 2:
                        not_analysed.append({"what": row["address"], "reason": "names look shortened; this is common "
                                             "in ordinary apps built with a shrinker, and it limits what the lists show"})
                    if not found.whole:
                        not_analysed.append({"what": row["address"], "reason": "partial DEX: tables outside the "
                                             f"bytes present are not read ({found.not_present})"})
                except dex_mod.DexRefused as refused:
                    row["state"], row["detail"] = "not read", refused.code
                    not_analysed.append({"what": row["address"], "reason": f"DEX not read: {refused.code}"})
            elif kind == "ELF":
                try:
                    image = elfmem.read(read_at, address)
                    row["state"] = "read"
                    row["detail"] = (f"{image.kind}; needs {len(image.needed)}; {len(image.imports):,} imports, "
                                     f"{len(image.exports):,} exports; {image.symbol_count_basis}")
                    keep(references, [{"object": row["address"], "class": "", "member": name}
                                      for name in image.imports], "references", row["address"])
                except elfmem.ElfRefused as refused:
                    row["state"], row["detail"] = "not read", refused.code
                    if refused.code != "elf_not_arm64":
                        not_analysed.append({"what": row["address"], "reason": f"ELF not read: {refused.code}"})
                    else:
                        not_analysed.append({"what": row["address"], "reason": "a 32-bit or other machine's ELF: "
                                             "listed, not read (elf_not_arm64)"})
            else:
                row["state"] = "listed"
                row["detail"] = "container_not_supported"
                not_analysed.append({"what": row["address"], "reason": f"{kind} container: recognised, not read "
                                     "(container_not_supported)"})
            objects.append(row)
    if dex_stopped_at is not None:
        not_analysed.append({"what": f"from {dex_stopped_at:#x}", "reason": f"{MAX_DEX_PLACES:,} places off a page "
                             "start whose bytes begin with the DEX magic were tried; the search for more stopped here, "
                             "and the rest are neither counted nor read (dex_place_cap)"})
    starts = {row["address"] for row in objects}
    for region in regions:
        perms, name = region.get("permissions", ""), region.get("name", "")
        if "x" in perms and not region.get("backing_file") and region.get("start") not in starts:
            not_analysed.append({"what": f"region {region.get('start')} {name or '[anon]'}",
                                 "reason": "executable memory with no file and no code header: listed, sized and "
                                           "not read"})
            windows = []
            begin, end = int(region.get("start") or "0", 16), int(region.get("end") or "0", 16)
            # only the pages the runs hold are visited: the region's own bounds are untrusted and may span 2**64
            for run_start, blob in data.items():
                first = max(begin, run_start)
                first += (begin - first) % PAGE
                for va in range(first, min(end, run_start + len(blob)), PAGE):
                    window = read_at(va, PAGE)
                    if window is not None:
                        windows.append(_entropy(window))
            if windows and sum(windows) / len(windows) > ENTROPY_THRESHOLD:
                not_analysed.append({"what": f"region {region.get('start')}",
                                     "reason": f"may be packed or encrypted (byte entropy above {ENTROPY_THRESHOLD} "
                                               "bits per byte); not analysed"})
    missing = [region for region in regions if region.get("pages_not_written")]
    if missing:
        not_analysed.append({"what": f"{len(missing):,} regions",
                             "reason": f"{sum(r['pages_not_written'] for r in missing):,} pages not present (not "
                                       "touched, swapped, in zram or not in the image); pages.csv of the export lists "
                                       "them"})
    code_files = sorted({region.get("backing_file") for region in regions
                         if (region.get("backing_file") or "").endswith(CODE_FILE_ENDINGS)})
    hits = []
    if indicator_files:
        from .. import indicator_text

        index = indicator_text.build_index(indicator_files)
        text = "\n".join(value for _object, value in strings).encode("utf-8", "replace")
        hits = [{"kind": h.kind, "value": h.value, "basis": h.basis, "listed": h.listed}
                for h in indicator_text.scan(text, index)]
    kind = document.get("capture_kind") if isinstance(document.get("capture_kind"), dict) else {}
    kind = {"kind": kind.get("kind") or "unknown", "basis": kind.get("basis") or "not recorded in the export"}
    string_rows = [{"object": obj, "string": value} for obj, value in strings[:MAX_STRINGS]]
    reference_rows = references[:MAX_STRINGS]
    guard = {"applied": False}
    if kind["kind"] != "phone":
        # an emulator capture can hold text from the PC it ran on: hide it, as the run report does; an unknown kind
        # is treated as carefully as an emulator, since an ELF core alone no longer proves one
        from .. import hostguard

        words = hostguard.extra_words()
        guard = {"applied": True, "rule": "rows that look like PC data or clipboard text are hidden; counts only"}
        for name, rows in (("strings", string_rows), ("references", reference_rows), ("indicator_hits", hits)):
            kept, hidden, by_pattern, clipboard = hostguard.hide_rows(rows, words)
            rows[:] = kept
            guard[name] = {"hidden": hidden, "by_pattern": by_pattern, "clipboard": clipboard}
    return {
        "format": FORMAT,
        "capture_kind": kind, "host_guard": guard,
        "export": {"folder": export.name, "process": document.get("process", {}),
                   "source": document.get("source") or {"image": (document.get("image") if isinstance(document.get("image"), dict) else {}).get("name")}},
        "objects": objects, "sensitive_apis": apis, "references": reference_rows,
        "strings": string_rows,
        "indicator_hits": hits, "code_files_mapped": code_files, "not_analysed": not_analysed,
        "not_analysed_note": NOT_CLEAN, "notes": notes,
        "wording": "every row is an indicator to investigate; a reference is not a call",
    }


TABLES = {
    "objects.csv": ("objects", ["address", "kind", "state", "detail"]),
    "sensitive-apis.csv": ("sensitive_apis", ["object", "family", "class", "member", "basis", "wording", "reference",
                                              "checked"]),
    "references.csv": ("references", ["object", "class", "member"]),
    "strings.csv": ("strings", ["object", "string"]),
    "not-analysed.csv": ("not_analysed", ["what", "reason"]),
    "indicator-hits.csv": ("indicator_hits", ["kind", "value", "basis", "listed"]),
}


def _html(document: dict) -> str:
    """A page for reading outside the viewer; every value is escaped and nothing from the export becomes a link."""
    from html import escape

    def table(title, rows, columns):
        head = "".join(f"<th>{escape(c)}</th>" for c in columns)
        body = "".join("<tr>" + "".join(f"<td>{escape(str(row.get(c, '')))}</td>" for c in columns) + "</tr>"
                       for row in rows[:2000])
        more = f"<p>{len(rows) - 2000:,} more rows in the CSV file.</p>" if len(rows) > 2000 else ""
        return f"<h2>{escape(title)}</h2><table><tr>{head}</tr>{body}</table>{more}"

    return ("<!DOCTYPE html><html lang='en-GB'><head><meta charset='utf-8'><title>Process triage</title>"
            "<style>body{font-family:sans-serif;margin:2em}table{border-collapse:collapse}td,th{border:1px solid #ccc;"
            "padding:4px 8px;text-align:left;vertical-align:top}</style></head><body>"
            f"<h1>Process triage</h1><p>{escape(document['wording'])}.</p>"
            f"<p>Capture kind: {escape(document['capture_kind']['kind'])} "
            f"({escape(document['capture_kind']['basis'])})"
            + (". PC-data guard applied: rows that look like PC data or clipboard text are hidden."
               if document["host_guard"]["applied"] else "") + "</p>"
            f"<p>Export: {escape(document['export']['folder'])}</p>"
            + table("Not analysed", document["not_analysed"], ["what", "reason"])
            + f"<p>{escape(document['not_analysed_note'])}</p>"
            + table("Code objects", document["objects"], ["address", "kind", "state", "detail"])
            + table("Sensitive API rows", document["sensitive_apis"], ["object", "family", "class", "member", "basis",
                                                                        "wording", "reference"])
            + table("Indicator file matches", document["indicator_hits"], ["kind", "value", "basis", "listed"])
            + "</body></html>\n")


def write(document: dict, out: Path) -> list[str]:
    """Write the triage folder; returns the file names. The folder must not exist (no overwrite)."""
    import csv

    from ..report import csv_safe

    out = Path(out)
    if out.exists():
        raise TriageRefused("output_folder_exists", f"{out} already exists; choose a new folder")
    out.mkdir(parents=True)
    names = ["triage.json", "triage.html"]
    (out / "triage.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    (out / "triage.html").write_text(_html(document), encoding="utf-8")
    for name, (key, columns) in TABLES.items():
        with open(out / name, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(columns)
            for row in document[key]:
                writer.writerow([csv_safe(str(row.get(c, ""))) for c in columns])
        names.append(name)
    lines = "".join(f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}\n" for n in sorted(names))
    (out / "SHA256SUMS").write_text(lines, encoding="utf-8", newline="\n")
    return names + ["SHA256SUMS"]
