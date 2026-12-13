"""compare-runs: the differences between the saved outputs of two runs of the same phone.

Two run folders are compared, never two images: the RAM map's processes, modules, kernel checks, hook tables,
hook table parts, registered kprobes, syscall table, kernel code results, kernel page permissions, code pages and
open descriptors. The channels are compared when each run's channels folder is named (the ``channels`` command writes into a folder of its own, so it is never inside the RAM
map folder): each is checked against its own ``SHA256SUMS`` and must be of the same image as its run.
Nothing here opens an image.

What a reader must know first about each run travels with the comparison: each run's "read
this first" warnings (``run_status`` in its ``ram-map.json``, which carries the experimental label) and its capture
trust state are copied into ``compare.json``, and where the two runs differ in them the difference is a row. Unless
both runs are known to be a phone's, a key or value that looks like PC data (hostguard.py) is replaced by
``WITHHELD`` and counted (B4).

Each folder is checked first. A folder with ``SHA256SUMS`` is checked against it; a RAM map folder, which has
none, is checked against the output hashes its own case log recorded in the ``ram-map-finish`` entry, after the
log's hash chain is verified. A missing, unlisted or changed file refuses the folder. Every file read afterwards
is hashed again as it is read.

Two runs of different phones or kernel builds are refused unless the examiner says otherwise
(``allow_different``), and the refusal names the fields that differ, never their values. The phone is read from
an ``acquisition.json`` that records the same image SHA-256 as the run; when none is found, whether the phones are
the same stays unknown and the output says so.

Wording rule (F4): a difference is a difference between two readings. The outputs say in which reading a row was
found, or that a field was read differently; they never say what happened between the two captures, or why.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath

from . import build_commit, tool_id
from .caselog import LOG_NAME, utc_now, verify
from . import hostguard
from .hostguard import IDENTITY_FIELDS
from .report import csv_safe
from . import jsonfile

FORMAT = "unbreakableforensics-compare/1"
WORDING = ("Each row is a difference between two readings: the first run's saved outputs and the second run's. "
           "A row says in which reading it was found, or which field was read differently. It does not say what "
           "happened between the two captures, or why.")
FIRST = "only in the first reading"
SECOND = "only in the second reading"
DIFFERS = "read differently"
COLUMNS = ("table", "key", "difference", "field", "first", "second")
WITHHELD = "withheld: looks like PC data"
NO_CHANNELS = ("not compared: name each run's channels folder with --first-channels and --second-channels")
SKIP_PREFIXES = ("viewer-", "combined-", "phone-", "rebuild-", "gui-", "compare-", "report-")

# (table, file, key columns, value columns); an empty key means every column is the key.
CSV_TABLES = (
    ("processes", "processes.csv", ("pid", "name", "start_seconds"),
     ("ppid", "uid", "euid", "cap_effective", "cap_permitted", "exe_path")),
    ("descriptors", "open-files.csv", ("pid", "process", "fd"), ("kind", "name")),
    ("code pages", "code-pages.csv", ("pid", "process", "file", "file_offset"),
     ("state", "bytes_differing", "first_difference")),
    ("syscall table", "syscall-table.csv", ("table", "index"), ("target", "classification", "symbol", "flag")),
    ("kernel code", "kernel-text-differences.csv", ("region", "address"),
     ("result", "kind", "ram_sha256", "hook_shape", "hook_target")),
    ("kernel page permissions", "kernel-page-permissions.csv", ("virtual_start", "virtual_end", "section"),
     ("result", "physical_address", "level", "writable", "executable", "expected", "reason")),
)


class CompareRefused(ValueError):
    pass


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def ram_map_folder(folder: Path) -> Path:
    """The folder holding ram-map.json: the run folder itself, or the one step folder below it that has one."""
    folder = Path(folder)
    if not folder.is_dir():
        raise CompareRefused(f"{folder} is not a folder")
    if (folder / "ram-map.json").is_file():
        return folder
    found = [p.parent for p in sorted(folder.rglob("ram-map.json"))
             if not any(part.startswith(SKIP_PREFIXES) for part in p.relative_to(folder).parts[:-1])]
    if len(found) != 1:
        raise CompareRefused(f"{folder.name} holds {len(found)} RAM map folders; give the one to compare")
    return found[0]


def _sums(path: Path) -> dict:
    """{file name: SHA-256} from a SHA256SUMS file."""
    listed = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        if name.strip():
            listed[name.strip()] = digest.strip().lower()
    return listed


def channels_rows(folder, image_sha256: str) -> list[dict]:
    """The rows of a channels folder's channels.csv, after channels.csv and channels.json are checked against the
    folder's own SHA256SUMS and channels.json is seen to record the run's image SHA-256."""
    folder = Path(folder)
    if not (folder / "SHA256SUMS").is_file():
        raise CompareRefused(f"the channels folder {folder.name} has no SHA256SUMS")
    listed = _sums(folder / "SHA256SUMS")
    data = {}
    for name in ("channels.csv", "channels.json"):
        if name not in listed or not (folder / name).is_file():
            raise CompareRefused(f"{name} is not listed in SHA256SUMS of {folder.name}, or is not in the folder")
        data[name] = (folder / name).read_bytes()
        if hashlib.sha256(data[name]).hexdigest() != listed[name]:
            raise CompareRefused(f"{name} in {folder.name} does not match SHA256SUMS: the folder was changed")
    document = jsonfile.loads(data["channels.json"].decode("utf-8"))
    image = document.get("image") if isinstance(document, dict) else None
    if not isinstance(image, dict) or not image_sha256 or image.get("sha256") != image_sha256:
        raise CompareRefused(f"the channels folder {folder.name} is not of the image of the run it was given for "
                             "(the image SHA-256 it records is not the run's)")
    return _csv(data["channels.csv"])


def checked_files(folder: Path) -> tuple[str, dict]:
    """(basis, {file name: SHA-256}) after every listed file is checked; CompareRefused on any problem."""
    sums = folder / "SHA256SUMS"
    if sums.is_file():
        basis = "SHA256SUMS"
        listed = _sums(sums)
    else:
        ok, problems, _count = verify(folder / LOG_NAME)
        if not ok:
            raise CompareRefused(f"{folder.name} has no SHA256SUMS and its case log does not verify: "
                                 + "; ".join(problems[:3]))
        basis = "the output hashes in the case log's ram-map-finish entry"
        listed = None
        for line in (folder / LOG_NAME).read_text(encoding="utf-8").splitlines():
            entry = jsonfile.loads(line) if line.strip() else {}
            if entry.get("action") == "ram-map-finish" and isinstance(entry.get("outputs"), dict):
                listed = dict(entry["outputs"])
        if not listed:
            raise CompareRefused(f"{folder.name} has no SHA256SUMS and its case log records no RAM map outputs")
    if "ram-map.json" not in listed:
        raise CompareRefused(f"ram-map.json in {folder.name} is not listed in {basis}")
    for name, digest in listed.items():
        path = folder / name
        if not _inside_name(name) or not path.is_file():
            raise CompareRefused(f"{name} is listed in {basis} of {folder.name} but is not in the folder")
        if _sha256(path) != digest:
            raise CompareRefused(f"{name} in {folder.name} does not match {basis}: the folder was changed")
    return basis, listed


def _inside_name(name: str) -> bool:
    """True for a name that stays inside the folder on every system: no drive, no root and no '..'. On Windows a
    rooted name without a drive, such as \\x, is not absolute and would otherwise leave the folder (open item O7
    of the hostile-input review)."""
    return not (PureWindowsPath(name).anchor or PurePosixPath(name).anchor or ".." in PureWindowsPath(name).parts)


def _read(folder: Path, listed: dict, name: str) -> bytes | None:
    """A checked file's bytes, hashed again as read; None when the run has no such file."""
    if name not in listed:
        if (folder / name).exists():
            raise CompareRefused(f"{name} in {folder.name} is not covered by the folder's hash record")
        return None
    data = (folder / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != listed[name]:
        raise CompareRefused(f"{name} in {folder.name} changed while it was read")
    return data


def _identity(folder: Path, image_sha256: str) -> dict | None:
    """The device identity of the acquisition.json that records this run's image SHA-256, or None.

    Looked for in the run folder and up to two folders above it, beside them and in their 01-capture folders (the
    window's case layout), then beside the image path the run's case log recorded when that path lies inside the
    highest of those folders. A path the case log names outside it is not followed, since the log is part of the
    folder being compared and anyone could have written it (open item O7)."""
    places = []
    bases = [folder, *list(folder.parents)[:2]]
    for base in bases:
        places += [base / "acquisition.json", base / "01-capture" / "acquisition.json"]
    top = Path(os.path.abspath(bases[-1]))  # by text only: resolving a network name would reach it
    try:
        for line in (folder / LOG_NAME).read_text(encoding="utf-8").splitlines():
            entry = jsonfile.loads(line) if line.strip() else {}
            if isinstance(entry, dict) and entry.get("action") == "ram-map-start" and isinstance(entry.get("image"), str):
                beside = Path(entry["image"]).parent
                if beside.is_absolute() and Path(os.path.abspath(beside)).is_relative_to(top):
                    places.append(beside / "acquisition.json")
    except (OSError, ValueError):
        pass
    for place in places:
        try:
            record = jsonfile.loads(place.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        image = record.get("image") if isinstance(record, dict) else None
        if isinstance(image, dict) and image.get("sha256") == image_sha256 and isinstance(record.get("identity"), dict):
            return record["identity"]
    return None


def _trust(document: dict) -> dict:
    """A run's capture trust, from the table in its ram-map.json: the state, the checks that disagreed, the
    results that carry the mark, and each check's state and count."""
    table = document.get("capture_trust")
    if not isinstance(table, dict) or not isinstance(table.get("checks"), list):
        return {"state": "not recorded", "disagreeing": [], "marked_results": [], "checks": []}
    checks = [{"check": str(row.get("check", "")), "state": str(row.get("state", "")),
               "count": "" if row.get("count") is None else str(row.get("count"))}
              for row in table["checks"] if isinstance(row, dict)]
    disagreeing = [row["check"] for row in checks if row["state"] == "disagree"]
    state = ("disagree" if disagreeing else "agree" if any(row["state"] == "agree" for row in checks)
             else "not read")
    marks = table.get("marks") if isinstance(table.get("marks"), dict) else {}
    return {"state": state, "disagreeing": disagreeing, "marked_results": sorted(str(name) for name in marks),
            "checks": checks}


def _kind(document: dict, identity: dict | None) -> str:
    """The capture's kind for the PC-data guard: as ram-map recorded it with capture trust, else from the device
    identity found for the run; unknown when neither says."""
    table = document.get("capture_trust") if isinstance(document.get("capture_trust"), dict) else {}
    recorded = table.get("capture_kind") if isinstance(table.get("capture_kind"), dict) else {}
    if recorded.get("kind") in (hostguard.EMULATOR, hostguard.PHONE):
        return recorded["kind"]
    return hostguard.identity_kind(identity)[0]


def read_run(folder, channels=None) -> dict:
    """One run: its checked RAM map folder and the run record's fields. Values of the phone's identity are kept in
    memory for the comparison and never written. ``channels`` is the run's channels folder, or None."""
    given = Path(folder)
    where = ram_map_folder(given)
    basis, listed = checked_files(where)
    document = jsonfile.loads(_read(where, listed, "ram-map.json").decode("utf-8"))
    if not isinstance(document, dict):
        raise CompareRefused(f"ram-map.json in {where.name} is not a JSON object")
    kernel = document.get("kernel") if isinstance(document.get("kernel"), dict) else {}
    image_sha256 = str(document.get("image_sha256") or "")
    identity = _identity(where, image_sha256)
    props = (identity or {}).get("properties") if isinstance((identity or {}).get("properties"), dict) else {}
    status = document.get("run_status") if isinstance(document.get("run_status"), dict) else {}
    warnings = status.get("warnings")
    return {"read_first": [str(w) for w in warnings] if isinstance(warnings, list) else None,
            "capture_trust": _trust(document), "kind": _kind(document, identity),
            "channels": None if channels is None else channels_rows(channels, image_sha256),
            "channels_name": None if channels is None else Path(channels).name,
            "folder": where, "name": given.name, "ram_map": str(where.relative_to(given)) if where != given else ".",
            "basis": basis, "listed": listed, "document": document,
            "version": str(document.get("tool") or ""), "commit": str(document.get("commit") or ""),
            "kernel_build": str(kernel.get("banner") or ""), "image_sha256": image_sha256,
            "identity": None if identity is None else {f: str(props.get(f) or "") for f in IDENTITY_FIELDS}}


def run_record(first: dict, second: dict) -> list[dict]:
    """Each run record field compared: same, differ or not recorded. Only the field names and the state."""
    rows = []
    for field, label in (("version", "tool version"), ("commit", "tool commit"),
                         ("kernel_build", "kernel build (banner)"), ("image_sha256", "image SHA-256")):
        a, b = first[field], second[field]
        rows.append({"field": label, "state": "not recorded" if not a or not b else "same" if a == b else "differ"})
    if first["identity"] is None or second["identity"] is None:
        rows.append({"field": "phone identity", "state": "not recorded"})
    else:
        for name in IDENTITY_FIELDS:
            a, b = first["identity"][name], second["identity"][name]
            rows.append({"field": f"phone {name}",
                         "state": "not recorded" if not a or not b else "same" if a == b else "differ"})
    return rows


def refused_fields(record: list[dict]) -> list[str]:
    """The fields that make two runs different phones or kernel builds."""
    return [r["field"] for r in record
            if r["state"] == "differ" and (r["field"].startswith("phone ") or r["field"].startswith("kernel build"))]


def _keyed(rows: list[dict], key: tuple) -> dict:
    """Rows by their key text; a repeated key gets " #2", " #3" so no row is lost."""
    out = {}
    last: dict = {}  # the number last given to each key, so a key repeated n times costs n steps, not n squared
    for row in rows:
        columns = key or tuple(row)
        text = " ".join(f"{c}={row.get(c, '')}" for c in columns)
        number, unique = last.get(text, 1), text
        while unique in out:
            number += 1
            unique = f"{text} #{number}"
        last[text] = number
        out[unique] = row
    return out


def diff_rows(table: str, first: list[dict], second: list[dict], key: tuple, values: tuple) -> list[dict]:
    a, b = _keyed(first, key), _keyed(second, key)
    out = []
    for k in sorted(set(a) | set(b)):
        if k not in b:
            out.append({"table": table, "key": k, "difference": FIRST, "field": "", "first": "", "second": ""})
        elif k not in a:
            out.append({"table": table, "key": k, "difference": SECOND, "field": "", "first": "", "second": ""})
        else:
            for column in values:
                x, y = str(a[k].get(column, "")), str(b[k].get(column, ""))
                if x != y:
                    out.append({"table": table, "key": k, "difference": DIFFERS, "field": column,
                                "first": x, "second": y})
    return out


def _csv(data: bytes) -> list[dict]:
    return [{k: (v or "") for k, v in row.items() if k is not None}
            for row in csv.DictReader(io.StringIO(data.decode("utf-8")))]


def _json_tables(document: bytes | None, ram_map: dict) -> dict:
    """The tables read from JSON: modules from ram-map.json, check states and hook table rows from kernel-checks."""
    modules = [{"name": str(m.get("name", "")), "size": str(m.get("size", ""))}
               for m in ram_map.get("modules") or [] if isinstance(m, dict)]
    checks = jsonfile.loads(document.decode("utf-8")) if document is not None else None
    if not isinstance(checks, dict):
        return {"modules": modules}
    states = [{"check": name, "status": str(section.get("status", ""))}
              for name, section in checks.items() if isinstance(section, dict)]
    hooks = checks.get("hook_tables") if isinstance(checks.get("hook_tables"), dict) else {}
    hook_rows = [{"list": kind, **{k: str(v) for k, v in item.items()}}
                 for kind in ("indicators", "weak_flags") for item in hooks.get(kind) or [] if isinstance(item, dict)]
    # each part's state and counts, and each registered kprobe: a kprobe is a note, not an indicator, so it is in
    # neither list above (Pixel 6a ground truth)
    parts = hooks.get("parts") if isinstance(hooks.get("parts"), dict) else {}
    part_rows = [{"part": name, "status": str(part.get("status", "")),
                  "counts": ", ".join(f"{k}={v}" for k, v in sorted(part["counts"].items()))
                  if isinstance(part.get("counts"), dict) else ""}
                 for name, part in sorted(parts.items()) if isinstance(part, dict)]
    kprobes = parts.get("kprobes") if isinstance(parts.get("kprobes"), dict) else {}
    kprobe_rows = [{k: str(v) for k, v in item.items()} for item in kprobes.get("kprobes") or []
                   if isinstance(item, dict)]
    return {"modules": modules, "kernel checks": states, "hook tables": hook_rows, "hook table parts": part_rows,
            "registered kprobes": kprobe_rows}


JSON_TABLES = (("modules", ("name",), ("size",)), ("kernel checks", ("check",), ("status",)),
               ("hook tables", ("list", "part", "where", "target"), ("symbol", "detail")),
               ("hook table parts", ("part",), ("status", "counts")),
               ("registered kprobes", ("address", "symbol"),
                ("state", "saved_opcode", "pre_handler", "pre_handler_owner", "post_handler", "post_handler_owner")))


def differences(first: dict, second: dict) -> tuple[list[dict], list[dict]]:
    """(difference rows, one state row per table)."""
    rows, tables = [], []
    for table, name, key, values in CSV_TABLES:
        a = _read(first["folder"], first["listed"], name)
        b = _read(second["folder"], second["listed"], name)
        if a is None or b is None:
            state = ("not in either run" if a is None and b is None else
                     f"not in the {'first' if a is None else 'second'} run's outputs, so not compared")
            tables.append({"table": table, "file": name, "state": state, "differences": 0})
            continue
        found = diff_rows(table, _csv(a), _csv(b), key, values)
        rows += found
        tables.append({"table": table, "file": name, "state": "compared", "differences": len(found)})
    a, b = first.get("channels"), second.get("channels")
    if a is None or b is None:
        state = NO_CHANNELS if a is None and b is None else (
            f"not compared: a channels folder was given for the {'second' if a is None else 'first'} run only")
        tables.append({"table": "channels", "file": "channels.csv", "state": state, "differences": 0})
    else:
        found = diff_rows("channels", a, b, (), ())
        rows += found
        tables.append({"table": "channels", "file": "channels.csv", "state": "compared", "differences": len(found)})
    # what a reader must know first about each run, compared like any other table (review B3)
    for table, key, values, pick in (
            ("read this first", ("warning",), (), lambda run: None if run.get("read_first") is None else
             [{"warning": w} for w in run["read_first"]]),
            ("capture trust", ("check",), ("state", "count"), lambda run: (run.get("capture_trust") or {}).get("checks")
             or None)):
        a, b = pick(first), pick(second)
        if a is None or b is None:
            tables.append({"table": table, "file": "ram-map.json", "state": "not in both runs' outputs, so not compared",
                           "differences": 0})
            continue
        found = diff_rows(table, a, b, key, values)
        rows += found
        tables.append({"table": table, "file": "ram-map.json", "state": "compared", "differences": len(found)})
    json_a = _json_tables(_read(first["folder"], first["listed"], "kernel-checks.json"), first["document"])
    json_b = _json_tables(_read(second["folder"], second["listed"], "kernel-checks.json"), second["document"])
    for table, key, values in JSON_TABLES:
        source = "ram-map.json" if table == "modules" else "kernel-checks.json"
        if table not in json_a or table not in json_b:
            tables.append({"table": table, "file": source, "state": "not in both runs' outputs, so not compared",
                           "differences": 0})
            continue
        found = diff_rows(table, json_a[table], json_b[table], key, values)
        rows += found
        tables.append({"table": table, "file": source, "state": "compared", "differences": len(found)})
    return rows, tables


def _side(run: dict) -> dict:
    """One run as compare.json records it. ``read_first`` is None when the run's ram-map.json has no run status."""
    trust = run["capture_trust"]
    return {"folder": run["name"], "ram_map_folder": run["ram_map"], "checked_against": run["basis"],
            "version": run["version"], "commit": run["commit"] or "not recorded", "image_sha256": run["image_sha256"],
            "capture_kind": run["kind"], "read_first": run["read_first"],
            "capture_trust": {key: trust[key] for key in ("state", "disagreeing", "marked_results")},
            "channels_folder": run["channels_name"]}


def side_lines(name: str, side: dict) -> list[str]:
    """The lines the command prints for one run: its "read this first" warnings and its capture trust state."""
    trust = side.get("capture_trust") or {}
    lines = ([f"{name} run: no run status is recorded in its ram-map.json"] if side.get("read_first") is None
             else [f"{name} run: {warning}" for warning in side["read_first"]])
    detail = ""
    if trust.get("disagreeing"):
        detail = (f" ({', '.join(trust['disagreeing'])}); results carrying the mark: "
                  f"{', '.join(trust.get('marked_results') or [])}")
    return lines + [f"{name} run: capture trust: {trust.get('state', 'not recorded')}{detail}"]


def _guard(rows: list[dict], sides: list[dict]) -> int:
    """The PC-data guard: a key or value cell, or a copied warning, that looks like PC data is replaced by
    WITHHELD. Returns how many were withheld."""
    words, count = hostguard.extra_words(), 0
    for row in rows:
        for cell in ("key", "first", "second"):
            if hostguard.matches(row[cell], words):
                row[cell] = WITHHELD
                count += 1
    for side in sides:
        for index, warning in enumerate(side["read_first"] or []):
            if hostguard.matches(warning, words):
                side["read_first"][index] = WITHHELD
                count += 1
    return count


def compare(first_folder, second_folder, allow_different: bool = False, first_channels=None,
            second_channels=None) -> dict:
    """The comparison document; CompareRefused when a folder fails its check, a run file is damaged, or the runs
    are of different phones or kernel builds without ``allow_different``. ``first_channels`` and
    ``second_channels`` name each run's channels folder, when the channels are to be compared."""
    try:
        return _compare(first_folder, second_folder, allow_different, first_channels, second_channels)
    except CompareRefused:
        raise
    except (RecursionError, TypeError, AttributeError, KeyError, csv.Error, ValueError, OverflowError) as error:
        # a run file whose hash matched but whose contents are not what this tool writes
        raise CompareRefused(f"a run file is damaged or not this tool's: {type(error).__name__}: "
                             f"{str(error)[:200]}") from None


def _compare(first_folder, second_folder, allow_different: bool, first_channels=None, second_channels=None) -> dict:
    first, second = read_run(first_folder, first_channels), read_run(second_folder, second_channels)
    record = run_record(first, second)
    differ = refused_fields(record)
    if differ and not allow_different:
        raise CompareRefused("the two runs are not of the same phone and kernel build; these fields differ: "
                             + ", ".join(differ) + ". Give --allow-different to compare them anyway")
    rows, tables = differences(first, second)
    notes = []
    if any(r["field"] in ("tool version", "tool commit") and r["state"] == "differ" for r in record):
        notes.append("The two runs were read by different versions or commits of the tool; read each difference "
                     "with that in mind.")
    if not any(r["field"].startswith("phone") and r["state"] == "same" for r in record):
        notes.append("No phone identity is recorded for both runs, so whether they are of the same phone is not "
                     "known.")
    if differ:
        notes.append("Compared with --allow-different although these fields differ: " + ", ".join(differ) + ".")
    sides = [_side(first), _side(second)]
    guarded = not (first["kind"] == second["kind"] == hostguard.PHONE)
    withheld = _guard(rows, sides) if guarded else 0
    if withheld:
        notes.append(f"{withheld:,} cell{'' if withheld == 1 else 's'} withheld: "
                     f"{'it looks' if withheld == 1 else 'they look'} like PC data, and at least one run is not "
                     "known to be a phone's.")
    return {"format": FORMAT, "tool": tool_id(), "commit": build_commit() or "", "created_utc": utc_now(),
            "wording": WORDING, "first": sides[0], "second": sides[1], "run_record": record,
            "pc_data_guard": {"applied": guarded, "withheld_cells": withheld},
            "allowed_different": bool(differ), "notes": notes, "tables": tables,
            "counts": {FIRST: sum(r["difference"] == FIRST for r in rows),
                       SECOND: sum(r["difference"] == SECOND for r in rows),
                       DIFFERS: sum(r["difference"] == DIFFERS for r in rows)},
            "differences": rows}


def write(document: dict, out: Path) -> list[str]:
    """differences.csv (through csv_safe), compare.json and SHA256SUMS (written last, over the other two)."""
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "differences.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(COLUMNS)
        for row in document["differences"]:
            writer.writerow([csv_safe(row[c]) for c in COLUMNS])
    (out / "compare.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    names = ["compare.json", "differences.csv"]
    (out / "SHA256SUMS").write_text("".join(f"{_sha256(out / n)}  {n}\n" for n in names), encoding="utf-8",
                                    newline="\n")
    return names + ["SHA256SUMS"]
