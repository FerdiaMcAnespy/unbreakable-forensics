"""combine --indicators: the indicator file over the phone's storage copy, linked to RAM both ways.

(decided 4 December 2026). Nothing here is a new
matcher: the storage paths go through indicator_match.match_records (package folder, file path, file
name) and the bytes of each saved file through indicator_text.scan (domain names and IPv4 addresses).
The RAM side is ram-map's processes.csv and open-files.csv in the RAM run, matched with the same
records matcher, and any indicator-matches.csv ram-map wrote there.

Links, by path equality only (no association by proximity):

* a storage hit lists the processes whose open-files.csv row names the same path;
* a RAM hit on a path lists the storage file at that path, or the stored files inside that folder;
  a RAM hit on a package lists the stored files in that package's data folder.

/data/user/0/PKG is the same folder as /data/data/PKG for user 0 (AOSP installd utils.cpp,
create_data_user_ce_path, cited in indicator_match.py), so the two spellings are compared as one.

Every row is an indicator to investigate, not proof. What could not be read is listed as "not read";
it is never counted as clean. Neither run folder is changed.
"""

from __future__ import annotations

import csv
import dataclasses
import json
from pathlib import Path

from .. import build_commit, indicator_match, indicator_text, tool_id
from ..bundle import _files
from ..indicator_outputs import load
from .process import read_files
from .. import jsonfile

FORMAT = "unbreakableforensics-storage-indicators/1"
WORDING = ("An indicator to investigate, not proof. A value from the indicator file equals a value the tool read "
           "from the phone's storage copy or the RAM run. It does not show that the phone is compromised, that an "
           "app is malware, or that a connection was made.")
FIELDS = ("side", "kind", "value", "basis", "source", "matched_text", "pid", "process", "link",
          "listed", "indicator_file", "indicator_file_sha256", "wording")
LIMITS = (
    "Only the app files the phone profile names were copied from the phone; the rest of its storage was not read.",
    "Text in stored files was searched for domain names and IPv4 addresses only, as single-byte and UTF-16LE "
    "whole tokens; compressed or encrypted content is not read.",
    "A RAM path withheld for privacy in open-files.csv cannot be linked to a storage path.",
    "A link is equality of paths only. Nothing is linked because two values lie near each other.",
    "file:hashes.sha256 is compared with the SHA-256 of each stored file as it was copied off the phone; nothing "
    "in RAM is hashed, and a file that changed after the copy is not covered.",
)
CHUNK = 8 << 20
LEAD = 1024   # longer than any domain name written as UTF-16LE (253 characters)
SQLITE_MAGIC = b"SQLite format 3\x00"


def same_path(path: str) -> str:
    return "/data/data/" + path[len("/data/user/0/"):] if path.startswith("/data/user/0/") else path


def scan_file(path: Path, index) -> list:
    """indicator_text.scan over a file in chunks; a token across a chunk edge is found once, whole."""
    hits = []
    with open(path, "rb") as handle:
        start = 0
        while True:
            handle.seek(max(0, start - LEAD))
            lead = start - max(0, start - LEAD)
            data = handle.read(lead + CHUNK + LEAD)
            for hit in indicator_text.scan(data, index):
                # a token starting in the lead may be the cut tail of a longer one; the chunk before has it whole
                if lead <= hit.offset < lead + CHUNK:
                    # the scanner counts from the buffer; the record wants the byte in the file
                    hits.append(dataclasses.replace(hit, offset=hit.offset + start - lead))
            if len(data) <= lead + CHUNK:
                return hits
            start += CHUNK


def _ram_tables(ram_run: Path):
    """(processes, open files, indicator-matches rows, notes). Each table row keeps its relative source."""
    processes, opened, earlier, notes = {}, [], [], []
    for path in _files(ram_run, lambda n: n == "processes.csv"):
        rel = path.parent.relative_to(ram_run).as_posix()
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                if _is_pid(row.get("pid")):
                    processes.setdefault(int(row["pid"]), (row, rel))
        files = path.parent / "open-files.csv"
        if not files.is_file():
            notes.append(f"not read: {rel}/open-files.csv is missing, so no storage hit can be linked to an open "
                         "file from that folder")
            continue
        withheld = 0
        with open(files, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                if "[name withheld]" in (row.get("name") or ""):
                    withheld += 1
                if _is_pid(row.get("pid")):
                    opened.append((int(row["pid"]), row.get("process") or "", row.get("name") or "", rel))
        if withheld:
            notes.append(f"not read: {withheld} path(s) in {rel}/open-files.csv are withheld for privacy and "
                         "cannot be linked to storage")
    if not processes:
        notes.append("not read: the RAM run holds no ram-map processes.csv, so nothing in RAM was matched or linked")
    for path in _files(ram_run, lambda n: n == "indicator-matches.csv"):
        rel = path.relative_to(ram_run).as_posix()
        with open(path, newline="", encoding="utf-8") as handle:
            earlier += [(row, rel) for row in csv.DictReader(handle)]
    return processes, opened, earlier, notes


def _storage_link(phone_path: str, opened: list) -> tuple[str, str, str]:
    """(pids, processes, link text) for a stored file: the processes holding the same path open in RAM."""
    key = same_path(phone_path)
    holders = sorted({(pid, name, rel) for pid, name, path, rel in opened if same_path(path) == key})
    if not holders:
        return "", "", "no process in the RAM run's open-files.csv held this path open"
    return (";".join(str(p) for p, _, _ in holders), ";".join(n for _, n, _ in holders),
            "held open in RAM by " + "; ".join(f"PID {p} {n} ({r}/open-files.csv)" for p, n, r in holders))


def _ram_link(kind: str, value: str, matched: str, basis: str, stored: list) -> str:
    """Where a RAM hit's file should be in the storage copy."""
    if matched.startswith("/"):
        key = same_path(matched)
        exact = [f for f in stored if same_path(f["phone_path"]) == key]
        if exact:
            return "in the storage copy: " + "; ".join(f"{f['phone_path']} (saved as {f['saved_as']}, SHA-256 "
                                                       f"{f['sha256']})" for f in exact)
        inside = [f for f in stored if same_path(f["phone_path"]).startswith(key.rstrip("/") + "/")]
        if inside:
            return (f"{len(inside)} stored file(s) inside this folder, first: "
                    + "; ".join(f["phone_path"] for f in inside[:5]))
        if "[name withheld]" in matched:
            return "not known: the RAM path is withheld for privacy, so it was not compared with storage"
        return ("not in the storage copy (the profile did not collect it, it is outside /data, or it was not there "
                "when storage was copied)")
    if kind == "app:id":
        mine = [f for f in stored if value in indicator_match.package_folders(f["phone_path"])]
        if mine:
            return (f"{len(mine)} stored file(s) in this package's data folder, first: "
                    + "; ".join(f["phone_path"] for f in mine[:5]))
        return "no stored file in this package's data folder (the profile may not collect it)"
    return f"not linked: a {basis} hit names no file"


def _is_pid(text) -> bool:
    """A process ID cell: ASCII digits only (str.isdigit alone also accepts digits int() refuses)."""
    text = text or ""
    return text.isascii() and text.isdigit() and len(text) <= 10


def _count(value) -> int:
    return value if type(value) is int else 0


def run(ram_run: str | Path, phone_run: str | Path, indicator_paths: list) -> dict:
    ram_run, phone_run = Path(ram_run), Path(phone_run)
    loaded, refused = load(indicator_paths)
    try:
        stored = read_files(phone_run)
    except (csv.Error, UnicodeDecodeError) as error:
        raise ValueError(f"files.csv in {phone_run.name} cannot be read as CSV: {error}") from None
    # a short row or a missing column reads as empty text, never as None or a KeyError
    stored = [{**dict.fromkeys(("artefact", "phone_path", "saved_as", "sha256"), ""),
               **{key: value or "" for key, value in row.items() if isinstance(key, str)}} for row in stored]
    try:
        summary_doc = jsonfile.loads((phone_run / "phone.json").read_text(encoding="utf-8"))
    except RecursionError:
        summary_doc = None
    if not isinstance(summary_doc, dict):
        raise ValueError(f"phone.json in {phone_run.name} is not the summary a phone run writes")
    artefacts = summary_doc.get("artefacts")
    kinds = {name: state.get("kind") for name, state in (artefacts if isinstance(artefacts, dict) else {}).items()
             if isinstance(state, dict)}
    processes, opened, earlier, notes = _ram_tables(ram_run)
    rows: list[dict] = []
    seen = set()

    def add(side, kind, value, basis, source, matched, pid, process, link, listed, ifile, isha):
        rows.append({"side": side, "kind": kind, "value": value, "basis": basis, "source": source,
                     "matched_text": matched, "pid": pid, "process": process, "link": link, "listed": listed,
                     "indicator_file": ifile, "indicator_file_sha256": isha, "wording": WORDING})

    not_read = list(notes)
    gap = _count(summary_doc.get("files_in_capture")) - _count(summary_doc.get("files_taken"))
    if gap > 0:
        not_read.append(f"not read: {gap} file(s) in the storage capture are not in the phone profile and were "
                        "not taken out")
    if loaded:
        # storage paths: one record holding every stored path, so the records matcher sees each once
        record = indicator_match.ProcessRecord(pid=0, open_files=tuple(f["phone_path"] for f in stored))
        for hit in indicator_match.match_records([record], loaded).hits:
            pids, names, link = _storage_link(hit.matched_text, opened)
            add("storage", hit.kind, hit.value, hit.basis, "storage path " + hit.matched_text, hit.matched_text,
                pids, names, link, hit.listed, hit.indicator_file, hit.indicator_file_sha256)
        index = indicator_text.build_index(loaded)
        inside = phone_run.resolve()
        for item in stored:
            saved = phone_run / (item.get("saved_as") or "")
            # files.csv is read back from disk: a saved_as that leaves the phone run is not opened
            if not item.get("saved_as") or inside not in saved.resolve().parents:
                not_read.append(f"not read: {item.get('phone_path') or ''} (its saved copy is not inside the phone "
                                "run)")
                continue
            try:
                with open(saved, "rb") as handle:
                    head = handle.read(len(SQLITE_MAGIC))
                hits = scan_file(saved, index) if index else []
            except OSError as error:
                not_read.append(f"not read: {item['phone_path']} (the saved copy could not be opened: "
                                f"{error.__class__.__name__})")
                continue
            if (kinds.get(item["artefact"]) == "sqlite" and not item["phone_path"].endswith(("-wal", "-journal",
                                                                                             "-shm"))
                    and head != SQLITE_MAGIC):
                not_read.append(f"not read: {item['phone_path']} is not a plain SQLite file (it may be encrypted); "
                                "its bytes were searched but text inside it may not be readable")
            pids, names, link = _storage_link(item["phone_path"], opened)
            for hit in hits:
                add("storage", hit.kind, hit.value, hit.basis,
                    f"storage file {item['phone_path']} at byte {hit.offset} ({hit.encoding} text)", hit.token,
                    pids, names, link, hit.listed, hit.indicator_file, hit.indicator_file_sha256)
        # file hashes: the stored copy's SHA-256 (files.csv) against file:hashes.sha256 indicators
        by_hash = {}
        for item in stored:
            if item.get("sha256"):
                by_hash.setdefault(item["sha256"].lower(), []).append(item)
        for ifile in loaded:
            for ind in ifile.indicators:
                if ind.kind != "file:hashes.sha256":
                    continue
                listed = ("listed in %s under %s" % (ifile.file_name, "; ".join(ind.collections)) if ind.collections
                          else "listed in %s (no collection named)" % ifile.file_name)
                for item in by_hash.get(ind.value.lower(), []):
                    pids, names, link = _storage_link(item["phone_path"], opened)
                    add("storage", ind.kind, ind.value, "the SHA-256 of the stored file is the same",
                        f"storage file {item['phone_path']} (SHA-256 of the copy taken off the phone)",
                        item["sha256"], pids, names, link, listed, ifile.file_name, ifile.sha256)
        # RAM: the same indicator file over ram-map's processes and open-files tables
        files_of = {}
        for pid, _name, path, _rel in opened:
            files_of.setdefault(pid, []).append(path)
        records = [indicator_match.ProcessRecord(pid=pid, name=row.get("name") or "",
                                                 exe_path=row.get("exe_path") or "",
                                                 open_files=tuple(dict.fromkeys(files_of.get(pid, ()))))
                   for pid, (row, _rel) in sorted(processes.items())]
        for hit in indicator_match.match_records(records, loaded).hits:
            rel = processes[hit.pid][1]
            table = "open-files.csv" if hit.subject == "open file" else "processes.csv"
            seen.add((str(hit.pid), hit.kind, hit.value, hit.matched_text))
            add("RAM", hit.kind, hit.value, hit.basis, f"RAM table {rel}/{table} ({hit.subject})", hit.matched_text,
                hit.pid, hit.process_name, _ram_link(hit.kind, hit.value, hit.matched_text, hit.basis, stored),
                hit.listed, hit.indicator_file, hit.indicator_file_sha256)
    for row, rel in earlier:   # ram-map --indicators rows, matched before paths were withheld
        key = (row.get("pid", ""), row.get("kind", ""), row.get("value", ""), row.get("matched_text", ""))
        if key in seen:
            continue
        seen.add(key)
        add("RAM", row.get("kind", ""), row.get("value", ""), row.get("basis", ""),
            f"RAM table {rel} ({row.get('where_found', '')})", row.get("matched_text", ""), row.get("pid", ""),
            row.get("process", ""),
            _ram_link(row.get("kind", ""), row.get("value", ""), row.get("matched_text", ""), row.get("basis", ""),
                      stored),
            row.get("listed", ""), row.get("indicator_file", ""), row.get("indicator_file_sha256", ""))
    for text in not_read:
        add("not read", "", "", "", text.split(": ", 1)[-1], "", "", "", "", "", "", "")
    hits = sum(1 for r in rows if r["side"] != "not read")
    if not loaded:
        summary = ("No indicator file could be read, so nothing was matched. This is not a clean result and not a "
                   "no-hit result.")
    elif hits:
        summary = f"{hits} hit(s). {WORDING}"
    else:
        summary = ("No indicator matched what the tool could read in the storage copy or the RAM tables. That is not "
                   f"a clean result: {len(not_read)} item(s) were not read, and a list only knows what its authors "
                   "published.")
    return {"format": FORMAT, "tool": tool_id(), "commit": build_commit() or "unknown",
            "ram_run": ram_run.name, "phone_run": phone_run.name, "summary": summary, "hit_wording": WORDING,
            "indicator_files": [{"file_name": Path(f.file_name).name, "sha256": f.sha256,
                                 "indicators_loaded": len(f.indicators)} for f in loaded],
            "refused_files": refused, "limits": list(LIMITS), "not_read": not_read,
            "hits": hits, "rows": rows}


def write(document: dict, out: Path) -> None:
    from ..report import csv_safe

    with open(out / "storage-indicators.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(FIELDS)
        for row in document["rows"]:
            writer.writerow([csv_safe(str(row[f])) for f in FIELDS])
    (out / "storage-indicators.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
